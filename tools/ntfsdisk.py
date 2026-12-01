"""A data disk holding an NTFS 3.1 volume, and independent host verification
after a boot.

The disk is a raw 64 MiB GPT image with one 62 MiB partition at sector 2048
(`START`), 126976 sectors long (`LENGTH`), formatted with `mkfs.ntfs` (4 KiB
clusters, NTFS 3.1, label `NKNTFS`) and populated unprivileged via `ntfscp`.
Post-boot verification extracts the partition and validates structural
integrity with `ntfsfix -n` and `fls`, and file/ADS contents with `ntfscat`.
"""

import os
import struct
import subprocess
import tempfile
from pathlib import Path

import datadisk

MIB = 64
START = 2048
LENGTH = 126976
CLUSTER = 4096
DISK_GUID = "4E4B0000-0000-4000-8000-000000000011"
PARTITION_GUID = "4E4B0000-0000-4000-8000-000000000012"
BASIC_DATA = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"
LABEL = "NKNTFS"

LAYOUTS = {
    "ntfs-gpt": (
        f"label: gpt\nlabel-id: {DISK_GUID}\n"
        f"start={START}, size={LENGTH}, type={BASIC_DATA}, "
        f"uuid={PARTITION_GUID}, name=\"NKNTFS\"\n"
    ),
}

CHECKS = {
    "ntfs-unchanged",
    "ntfs-written",
    "ntfs-recovery",
    "ntfs-crash-replay",
    "ntfs-pagefile",
}


def pattern(length):
    """Deterministic pattern bytes matching `fatdisk.pattern`."""
    whole = (length + datadisk.SECTOR - 1) // datadisk.SECTOR
    return datadisk.sectors(0, whole, datadisk.ORIGINAL)[:length]


# Initial files populated on every `ntfs-gpt` disk:
# - resident $DATA (HELLO.TXT)
# - alternate data stream (HELLO.TXT:stream1)
# - non-resident $DATA spanning 5 clusters (PATTERN.BIN)
# - long Unicode filename (Long File Name.txt)
# - zero-length file (EMPTY.TXT)
FILES = {
    "HELLO.TXT": b"NK reads NTFS\r\n",
    "PATTERN.BIN": pattern(32 * datadisk.SECTOR + 100),  # 16 KiB + 100 bytes
    "Long File Name.txt": b"a name longer than 8.3 on NTFS\r\n",
    "EMPTY.TXT": b"",
}

ADS_STREAMS = {
    ("HELLO.TXT", "stream1"): b"NK NTFS ADS payload\r\n",
}

# Expected bytes written by `ntfs.write` (kernel/selftest/ntfs.rs).
WRITE_FROM, WRITE_TO = 64 * 1024, 160 * 1024
OVERWRITE_AT, OVERWRITE = 100 * 1024, 1024
CUT_TO = 140 * 1024
SUBDIR_CHILD = b"created inside NTFS subdir\r\n"
RECOVERY_CONTENT = b"ntfs-committed-record-v1\r\n"
CRASH_LOG_CONTENT = b"ntfs-crash-seeded-record-v1\r\n"
CRASH_NESTED_CONTENT = b"nested-crash-entry\r\n"
CRASH_RECOVERED_CONTENT = b"ntfs-post-crash-replay-ok\r\n"
PAGEFILE_BYTES = 16 * 1024 * 1024


def written_file():
    """`NKWRITE.BIN`'s expected bytes as `ntfs.write` leaves them."""
    data = bytearray(CUT_TO)
    for at in range(WRITE_FROM, CUT_TO):
        data[at] = (at * 7 + 3) % 251
    data[OVERWRITE_AT:OVERWRITE_AT + OVERWRITE] = b"\xee" * OVERWRITE
    return bytes(data)


def _run(cmd, **kwargs):
    return subprocess.run(cmd, capture_output=True, check=True, **kwargs)


def create(path, layout="ntfs-gpt"):
    """Build a 64 MiB GPT raw disk image containing an NTFS 3.1 partition."""
    if layout not in LAYOUTS:
        raise ValueError(f"unknown NTFS layout {layout!r}")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        f.truncate(MIB << 20)

    _run(["sfdisk", "--quiet", str(path)], input=LAYOUTS[layout].encode())

    part_bytes = LENGTH * datadisk.SECTOR
    with tempfile.TemporaryDirectory(dir=path.parent) as tmpdir:
        tmp = Path(tmpdir)
        part = tmp / "part.ntfs"
        with open(part, "wb") as f:
            f.truncate(part_bytes)
        _run([
            "mkfs.ntfs",
            "-F",
            "-Q",
            "-L", LABEL,
            "-c", str(CLUSTER),
            "-s", str(datadisk.SECTOR),
            "-p", str(START),
            str(part),
        ])
        for name, data in sorted(FILES.items()):
            src = tmp / "src.bin"
            src.write_bytes(data)
            _run(["ntfscp", "-f", str(part), str(src), name])
        for (name, stream), data in sorted(ADS_STREAMS.items()):
            src = tmp / "ads.bin"
            src.write_bytes(data)
            _run(["ntfscp", "-f", "-a", "0x80", "-N", stream, str(part), str(src), name])
        with open(path, "r+b") as dst, open(part, "rb") as src_f:
            dst.seek(START * datadisk.SECTOR)
            while True:
                chunk = src_f.read(1 << 20)
                if not chunk:
                    break
                dst.write(chunk)


def _extract_partition(disk_path, out_path):
    part_bytes = LENGTH * datadisk.SECTOR
    with open(disk_path, "rb") as src, open(out_path, "wb") as dst:
        src.seek(START * datadisk.SECTOR)
        rem = part_bytes
        while rem > 0:
            chunk = src.read(min(rem, 1 << 20))
            if not chunk:
                break
            dst.write(chunk)
            rem -= len(chunk)


def _ntfscat(part, name, stream=None):
    cmd = ["ntfscat"]
    if stream is not None:
        cmd.extend(["-n", stream])
    cmd.extend([str(part), name])
    r = subprocess.run(cmd, capture_output=True)
    if r.returncode != 0:
        return None
    return r.stdout


def _fls_entries(part):
    """Return dict mapping entry name (or path) to inode number string from `fls -r`."""
    r = subprocess.run(["fls", "-r", "-p", str(part)], capture_output=True, text=True)
    if r.returncode != 0:
        return None
    entries = {}
    for line in r.stdout.splitlines():
        if "\t" not in line:
            continue
        meta, name = line.split("\t", 1)
        parts = meta.split()
        if len(parts) < 2:
            continue
        inode = parts[-1].rstrip(":")
        # Ignore deleted entries marked with `*`.
        if "*" in parts:
            continue
        entries[name] = inode
    return entries


def _logfile_restart_areas(part):
    """Parse both 4 KiB `RSTR` restart pages from `$LogFile`.

    Returns a list of `(cur_lsn, client_in_use_list, flags)` tuples sorted by
    `cur_lsn` descending (latest restart area first).
    """
    lf = _ntfscat(part, "$LogFile")
    if lf is None or len(lf) < 8192:
        return []
    areas = []
    for off in (0, 4096):
        if lf[off:off + 4] != b"RSTR":
            continue
        ra_off = struct.unpack_from("<H", lf, off + 0x18)[0]
        if ra_off < 0x20 or ra_off + 0x10 > 4096:
            continue
        cur_lsn, _clients, _free, inuse, flags = struct.unpack_from("<QHHHH", lf, off + ra_off)
        areas.append((cur_lsn, inuse, flags))
    areas.sort(key=lambda t: t[0], reverse=True)
    return areas


def verify_logfile_dirty(path):
    """Confirm Boot 1 left `$LogFile` genuinely unclean (active client and
    `RESTART_VOLUME_IS_CLEAN` bit 0x2 clear on the latest `RSTR` page)."""
    path = Path(path)
    with tempfile.TemporaryDirectory(dir=path.parent) as tmpdir:
        part = Path(tmpdir) / "part.ntfs"
        _extract_partition(path, part)
        areas = _logfile_restart_areas(part)
        if not areas:
            return ["NTFS disk (boot 1): $LogFile has no valid RSTR restart areas"]
        cur_lsn, inuse, flags = areas[0]
        if cur_lsn == 0 or inuse == 0xFFFF or (flags & 0x2) != 0:
            return [
                f"NTFS disk (boot 1): expected dirty $LogFile before replay, "
                f"got lsn={cur_lsn:#x} inuse={inuse:#x} flags={flags:#x}"
            ]
    return []


def verify(path, expect):
    """Verify the NTFS partition on `path` against `expect`. Returns error strings."""
    if expect not in CHECKS:
        return [f"NTFS disk: unknown check {expect!r}"]
    path = Path(path)
    errors = []
    with tempfile.TemporaryDirectory(dir=path.parent) as tmpdir:
        part = Path(tmpdir) / "part.ntfs"
        _extract_partition(path, part)

        fix = subprocess.run(["ntfsfix", "-n", str(part)], capture_output=True, text=True)
        if fix.returncode != 0:
            errors.append(
                f"NTFS disk: ntfsfix -n failed ({fix.returncode}): "
                f"{(fix.stdout + fix.stderr).strip()}"
            )
            return errors

        entries = _fls_entries(part)
        if entries is None:
            errors.append("NTFS disk: fls failed to read volume")
            return errors

        if expect == "ntfs-unchanged":
            for name, want in FILES.items():
                got = _ntfscat(part, name)
                if got is None:
                    errors.append(f"NTFS disk: {name} is gone")
                elif got != want:
                    errors.append(
                        f"NTFS disk: {name} differs (got {len(got)} bytes, want {len(want)})"
                    )
            for (name, stream), want in ADS_STREAMS.items():
                got = _ntfscat(part, name, stream=stream)
                if got is None:
                    errors.append(f"NTFS disk: {name}:{stream} is gone")
                elif got != want:
                    errors.append(f"NTFS disk: {name}:{stream} differs")

        elif expect == "ntfs-written":
            if _ntfscat(part, "HELLO.TXT") is not None:
                errors.append("NTFS disk: HELLO.TXT was not deleted")
            if _ntfscat(part, "EMPTY.TXT") is not None:
                errors.append("NTFS disk: EMPTY.TXT was not renamed")
            if _ntfscat(part, "RENAMED.TXT") != b"":
                errors.append("NTFS disk: RENAMED.TXT missing or non-empty")
            got_write = _ntfscat(part, "NKWRITE.BIN")
            want_write = written_file()
            if got_write != want_write:
                errors.append(
                    f"NTFS disk: NKWRITE.BIN mismatch (got "
                    f"{None if got_write is None else len(got_write)}, want {len(want_write)})"
                )
            got_link = _ntfscat(part, "HARDLINK.BIN")
            if got_link != want_write:
                errors.append("NTFS disk: HARDLINK.BIN content mismatch")
            # Confirm HARDLINK.BIN shares the same MFT record number as NKWRITE.BIN.
            w_inode = entries.get("NKWRITE.BIN", "").split("-")[0]
            l_inode = entries.get("HARDLINK.BIN", "").split("-")[0]
            if not w_inode or w_inode != l_inode:
                errors.append(
                    f"NTFS disk: HARDLINK.BIN MFT inode {l_inode!r} != NKWRITE.BIN {w_inode!r}"
                )
            got_child = _ntfscat(part, "SUBDIR/CHILD.TXT")
            if got_child != SUBDIR_CHILD:
                errors.append(f"NTFS disk: SUBDIR/CHILD.TXT mismatch ({got_child!r})")

        elif expect == "ntfs-recovery":
            got_rec = _ntfscat(part, "COMMITTED.TXT")
            if got_rec != RECOVERY_CONTENT:
                errors.append(f"NTFS disk: COMMITTED.TXT mismatch ({got_rec!r})")

        elif expect == "ntfs-crash-replay":
            areas = _logfile_restart_areas(part)
            if not areas or (areas[0][2] & 0x2) == 0:
                errors.append(
                    f"NTFS disk: $LogFile not marked clean after crash replay ({areas!r})"
                )
            for path_name, want in (
                ("CRASH_LOG.TXT", CRASH_LOG_CONTENT),
                ("CRASH_DIR/ITEM.TXT", CRASH_NESTED_CONTENT),
                ("RECOVERED.TXT", CRASH_RECOVERED_CONTENT),
                ("HELLO.TXT", FILES["HELLO.TXT"]),
            ):
                got = _ntfscat(part, path_name)
                if got != want:
                    errors.append(f"NTFS disk: {path_name} mismatch ({got!r})")

        elif expect == "ntfs-pagefile":
            pf = _ntfscat(part, "pagefile.sys")
            if pf is None:
                errors.append("NTFS disk: pagefile.sys is missing")
            elif len(pf) != PAGEFILE_BYTES:
                errors.append(
                    f"NTFS disk: pagefile.sys size {len(pf)} != expected {PAGEFILE_BYTES}"
                )

    return errors
