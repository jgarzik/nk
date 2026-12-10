#!/usr/bin/env python3
"""Build a flat-boot Microsoft Windows PE GPT/FAT32 disk image.

Supports two boot payloads on the same single-partition GPT FAT32 volume:
  - `nk`:      \\EFI\\BOOT\\BOOTX64.EFI (nkload) + \\NK\\nkkrnl.exe (+ cmdline.txt)
  - `windows`: \\EFI\\BOOT\\BOOTX64.EFI (bootmgfw.efi from the WIM) + \\EFI\\Microsoft\\Boot\\BCD

No Microsoft binaries are committed to the repository. The WIM comes from
`--wim`, `$NK_WINPE_WIM`, `~/.cache/nk/winpe/Winre.wim`, or read-only
extraction from `~/.cache/nk/winvm/base.qcow2`. When unavailable, callers
treat the WinPE scenario as skipped.
"""

import argparse
import hashlib
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import mkesp

ROOT = Path(__file__).resolve().parent.parent
CACHE = Path(os.environ.get("NK_CACHE", Path.home() / ".cache" / "nk"))
WINPE_CACHE = CACHE / "winpe"
ISO_CACHE = CACHE / "iso"

SECTOR = 512
IMAGE_MIB = 4096
PART_START = 2048
# Leave 2048 trailing sectors for GPT backup header + entries.
PART_SECTORS = (IMAGE_MIB * 1024 * 1024 // SECTOR) - (PART_START * 2)
PART_OFFSET = PART_START * SECTOR

DISK_GUID = "4E4B5750-0000-4000-8000-000000000001"
PART_GUID = "4E4B5750-0000-4000-8000-000000000002"
# Microsoft Basic Data partition: OVMF boots \EFI\BOOT\BOOTX64.EFI from it AND
# Windows mountmgr assigns it a drive letter (unlike hidden ESP partitions).
BASIC_DATA_GUID = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"
VOLUME_SERIAL = "4e4b5750"
VOLUME_LABEL = "WINPE"
BASE_VERSION = "v1"


def _mtools(*args):
    env = {**os.environ, "MTOOLS_SKIP_CHECK": "1"}
    r = subprocess.run(args, env=env, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"{' '.join(map(str, args))} failed:\n{r.stderr or r.stdout}")
    return r


def _mmd_p(volume, rel_dir):
    """Create nested directories on a FAT volume, ignoring existing ones."""
    cur = ""
    for part in rel_dir.strip("/").split("/"):
        if not part:
            continue
        cur = f"{cur}/{part}" if cur else part
        subprocess.run(
            ["mmd", "-D", "s", "-i", volume, f"::{cur}"],
            env={**os.environ, "MTOOLS_SKIP_CHECK": "1"},
            capture_output=True,
        )


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _stop_fuse(proc: subprocess.Popen):
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
    finally:
        if proc.stderr is not None:
            proc.stderr.close()


def _export_fuse(args, mountpoint: Path):
    node = args[-1].split("node-name=")[1].split(",")[0]
    proc = subprocess.Popen(
        [
            "qemu-storage-daemon",
            *args,
            "--export",
            f"fuse,id=e,node-name={node},mountpoint={mountpoint},writable=off",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    return wait_fuse(proc, mountpoint)


def wait_fuse(proc: subprocess.Popen, mountpoint: Path):
    """Wait until `proc`'s FUSE export at `mountpoint` serves data; return `proc`."""
    for _ in range(100):
        rc = proc.poll()
        if rc is not None:
            err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            if proc.stderr:
                proc.stderr.close()
            raise RuntimeError(f"qemu-storage-daemon FUSE export exited ({rc}): {err.strip()}")
        if mountpoint.stat().st_size > 0:
            return proc
        time.sleep(0.1)
    _stop_fuse(proc)
    raise RuntimeError("qemu-storage-daemon FUSE export timed out")


def extract_winre_from_vm(dest: Path, qcow: Path | None = None) -> Path | None:
    """Read-only extraction of Recovery\\WindowsRE\\Winre.wim from the local WinVM."""
    qcow = qcow or (CACHE / "winvm" / "base.qcow2")
    if not qcow.exists():
        return None
    if (
        not shutil.which("qemu-storage-daemon")
        or not shutil.which("ntfscat")
        or not shutil.which("ntfsls")
    ):
        return None
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f"{dest.name}.tmp.{os.getpid()}")
    with tempfile.TemporaryDirectory(prefix="nk-winre-") as td:
        td = Path(td)
        raw = td / "raw"
        raw.touch()
        q = _export_fuse(
            [
                "--blockdev",
                f"file,node-name=f,filename={qcow},read-only=on",
                "--blockdev",
                "qcow2,node-name=q,file=f,read-only=on",
            ],
            raw,
        )
        try:
            with open(raw, "rb") as f:
                f.seek(SECTOR)
                hdr = f.read(92)
                if len(hdr) < 92 or hdr[0:8] != b"EFI PART":
                    return None
                ent_lba, n, esz = struct.unpack_from("<QII", hdr, 72)
                f.seek(ent_lba * SECTOR)
                ents = f.read(n * esz)
                ntfs_parts = []
                for i in range(n):
                    e = ents[i * esz : (i + 1) * esz]
                    first, last = struct.unpack_from("<QQ", e, 32)
                    if first == 0:
                        continue
                    f.seek(first * SECTOR)
                    if f.read(16)[3:11] == b"NTFS    ":
                        ntfs_parts.append((i, first, last))
            for i, first, last in ntfs_parts:
                mnt = td / f"p{i}"
                mnt.touch()
                pp = _export_fuse(
                    [
                        "--blockdev",
                        f"file,node-name=f,filename={qcow},read-only=on",
                        "--blockdev",
                        "qcow2,node-name=q,file=f,read-only=on",
                        "--blockdev",
                        f"raw,node-name=p{i},file=q,offset={first * SECTOR},"
                        f"size={(last - first + 1) * SECTOR},read-only=on",
                    ],
                    mnt,
                )
                try:
                    for d in ("Recovery/WindowsRE", "Windows/System32/Recovery"):
                        r = subprocess.run(
                            ["ntfsls", "-f", str(mnt), "-p", "/" + d],
                            capture_output=True,
                            text=True,
                        )
                        if r.returncode != 0:
                            continue
                        for line in r.stdout.splitlines():
                            if line.strip().lower() == "winre.wim":
                                try:
                                    with open(tmp, "wb") as out:
                                        subprocess.run(
                                            ["ntfscat", "-f", str(mnt), f"/{d}/{line.strip()}"],
                                            stdout=out,
                                            check=True,
                                        )
                                    os.replace(tmp, dest)
                                except BaseException:
                                    tmp.unlink(missing_ok=True)
                                    raise
                                return dest
                finally:
                    _stop_fuse(pp)
        finally:
            _stop_fuse(q)
    return None


def _udf_decode_dstring(raw: bytes) -> str:
    """Decode an OSTA CS0 compressed Unicode filename."""
    if not raw:
        return ""
    comp = raw[0]
    if comp == 8:
        return raw[1:].decode("latin-1")
    if comp == 16:
        return raw[1:].decode("utf-16-be", errors="replace")
    return ""


def _udf_parse_fe(raw: bytes) -> tuple[int, int, list[tuple[int, int]] | bytes]:
    """Parse a UDF File Entry (261) or Extended File Entry (266).
    Returns `(info_len, alloc_type, extents_or_inline)` where extents are
    `(lba_in_partition, byte_len)` pairs."""
    tag = struct.unpack_from("<H", raw, 0)[0]
    icb_flags = struct.unpack_from("<H", raw, 34)[0]
    alloc_type = icb_flags & 7
    info_len = struct.unpack_from("<Q", raw, 56)[0]
    if tag == 261:
        l_ea, l_ad = struct.unpack_from("<II", raw, 168)
        ad_off = 176 + l_ea
    elif tag == 266:
        l_ea, l_ad = struct.unpack_from("<II", raw, 208)
        ad_off = 216 + l_ea
    else:
        raise ValueError(f"unexpected UDF file entry tag {tag}")
    ad = raw[ad_off : ad_off + l_ad]
    if alloc_type == 3:
        return info_len, alloc_type, ad[:info_len]
    extents: list[tuple[int, int]] = []
    step = 8 if alloc_type == 0 else 16
    for off in range(0, len(ad) - step + 1, step):
        el_raw = struct.unpack_from("<I", ad, off)[0]
        etype = el_raw >> 30
        elen = el_raw & 0x3FFF_FFFF
        eloc = struct.unpack_from("<I", ad, off + 4)[0]
        if elen == 0:
            break
        if etype == 0:
            extents.append((eloc, elen))
    return info_len, alloc_type, extents


def _udf_extract_files(iso_path: Path, mapping: dict[str, Path]) -> bool:
    """Pure-Python read-only UDF (ECMA-167) extraction of case-insensitive
    paths (e.g. `sources/boot.wim`, `boot/boot.sdi`) from a Windows ISO."""
    sec = 2048
    with open(iso_path, "rb") as f:
        f.seek(256 * sec)
        avdp = f.read(sec)
        if len(avdp) < 24 or struct.unpack_from("<H", avdp, 0)[0] != 2:
            return False
        vds_len, vds_loc = struct.unpack_from("<II", avdp, 16)
        part_start = None
        fsd_loc = None
        block_size = sec
        for i in range(max(1, vds_len // sec)):
            f.seek((vds_loc + i) * sec)
            d = f.read(sec)
            if len(d) < sec:
                break
            tag = struct.unpack_from("<H", d, 0)[0]
            if tag == 8:
                break
            if tag == 5:
                part_start = struct.unpack_from("<I", d, 188)[0]
            elif tag == 6:
                block_size = struct.unpack_from("<I", d, 212)[0]
                fsd_loc = struct.unpack_from("<I", d, 252)[0]
        if part_start is None or fsd_loc is None or block_size == 0:
            return False

        f.seek((part_start + fsd_loc) * block_size)
        fsd = f.read(block_size)
        if len(fsd) < 416 or struct.unpack_from("<H", fsd, 0)[0] != 256:
            return False
        root_icb = struct.unpack_from("<I", fsd, 404)[0]

        def read_fe_bytes(icb_loc: int) -> tuple[int, int, list[tuple[int, int]] | bytes]:
            f.seek((part_start + icb_loc) * block_size)
            return _udf_parse_fe(f.read(block_size))

        def read_dir(icb_loc: int) -> dict[str, int]:
            info_len, alloc_type, data_or_ext = read_fe_bytes(icb_loc)
            if alloc_type == 3:
                buf = data_or_ext
            else:
                chunks = bytearray()
                rem = info_len
                for eloc, elen in data_or_ext:
                    take = min(rem, elen)
                    f.seek((part_start + eloc) * block_size)
                    chunks.extend(f.read(take))
                    rem -= take
                buf = bytes(chunks)
            entries: dict[str, int] = {}
            pos = 0
            while pos + 38 <= len(buf):
                if struct.unpack_from("<H", buf, pos)[0] != 257:
                    break
                chars = buf[pos + 18]
                l_fi = buf[pos + 19]
                child_icb = struct.unpack_from("<I", buf, pos + 24)[0]
                l_iu = struct.unpack_from("<H", buf, pos + 36)[0]
                name_off = pos + 38 + l_iu
                name = _udf_decode_dstring(buf[name_off : name_off + l_fi])
                step = (38 + l_iu + l_fi + 3) & ~3
                pos += step
                if (chars & 0x08) == 0 and name:
                    entries[name.lower()] = child_icb
            return entries

        for rel_path, dest in mapping.items():
            cur_icb = root_icb
            parts = [p.lower() for p in rel_path.strip("/").split("/") if p]
            for part in parts:
                try:
                    cur_dir = read_dir(cur_icb)
                except (ValueError, struct.error):
                    return False
                if part not in cur_dir:
                    return False
                cur_icb = cur_dir[part]
            try:
                info_len, alloc_type, data_or_ext = read_fe_bytes(cur_icb)
            except (ValueError, struct.error):
                return False
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp = dest.with_name(f"{dest.name}.tmp.{os.getpid()}")
            try:
                if alloc_type == 3:
                    if len(data_or_ext) < info_len:
                        return False
                    with open(tmp, "wb") as out:
                        out.write(data_or_ext[:info_len])
                else:
                    rem = info_len
                    with open(tmp, "wb") as out:
                        for eloc, elen in data_or_ext:
                            f.seek((part_start + eloc) * block_size)
                            take = min(rem, elen)
                            while take > 0:
                                chunk = f.read(min(1 << 20, take))
                                if not chunk:
                                    break
                                out.write(chunk)
                                take -= len(chunk)
                                rem -= len(chunk)
                    if rem != 0:
                        tmp.unlink(missing_ok=True)
                        return False
                os.replace(tmp, dest)
            except BaseException:
                tmp.unlink(missing_ok=True)
                raise
    return True


def extract_boot_wim_and_sdi_from_iso(
    wim_dest: Path, sdi_dest: Path, iso: Path | None = None
) -> tuple[Path, Path] | None:
    """Read-only extraction of `sources/boot.wim` and `boot/boot.sdi` from a
    cached Windows 10 ISO."""
    candidates: list[Path] = []
    if iso is not None:
        candidates.append(iso)
    env_iso = os.environ.get("NK_WINPE_ISO")
    if env_iso:
        candidates.append(Path(env_iso))
    candidates.append(ISO_CACHE / "win10-22h2-eval-x64.iso")
    if ISO_CACHE.is_dir():
        candidates.extend(sorted(ISO_CACHE.glob("*.iso")))
    iso_path = next((p for p in candidates if p.is_file()), None)
    if iso_path is None:
        return None
    if _udf_extract_files(
        iso_path,
        {"sources/boot.wim": wim_dest, "boot/boot.sdi": sdi_dest},
    ):
        return (wim_dest, sdi_dest)
    return None


def find_boot_wim_and_sdi(
    explicit_wim: str | Path | None = None,
    explicit_sdi: str | Path | None = None,
    *,
    allow_extract: bool = True,
) -> tuple[Path, Path] | None:
    """Locate untouched `boot.wim` and `boot.sdi` for Phase 11b RAM-disk boot."""
    wim_cands = []
    sdi_cands = []
    if explicit_wim:
        wim_cands.append(Path(explicit_wim))
    if explicit_sdi:
        sdi_cands.append(Path(explicit_sdi))
    if env_w := os.environ.get("NK_WINPE_BOOT_WIM"):
        wim_cands.append(Path(env_w))
    if env_s := os.environ.get("NK_WINPE_BOOT_SDI"):
        sdi_cands.append(Path(env_s))
    wim_cands.append(WINPE_CACHE / "boot.wim")
    sdi_cands.append(WINPE_CACHE / "boot.sdi")
    wim = next((p for p in wim_cands if p.is_file()), None)
    sdi = next((p for p in sdi_cands if p.is_file()), None)
    if wim is not None and sdi is not None:
        return (wim, sdi)
    if allow_extract:
        extracted = extract_boot_wim_and_sdi_from_iso(
            WINPE_CACHE / "boot.wim", WINPE_CACHE / "boot.sdi"
        )
        if extracted is not None:
            return (wim or extracted[0], sdi or extracted[1])
    return None


def find_wim(explicit: str | Path | None = None, *, allow_extract: bool = True) -> Path | None:
    """Locate a WinPE/WinRE WIM without failing when absent."""
    candidates = []
    if explicit:
        candidates.append(Path(explicit))
    env = os.environ.get("NK_WINPE_WIM")
    if env:
        candidates.append(Path(env))
    candidates.append(WINPE_CACHE / "Winre.wim")
    for p in candidates:
        if p.is_file():
            return p
    if allow_extract:
        return extract_winre_from_vm(WINPE_CACHE / "Winre.wim")
    return None


def remove_winpeshl_ini(tree: Path) -> bool:
    """Delete Windows/System32/winpeshl.ini (case-insensitive) per Microsoft's
    documented WinPE customization so winpeshl launches cmd /k startnet.cmd."""
    sys32 = None
    for child in tree.iterdir():
        if child.is_dir() and child.name.lower() == "windows":
            for sub in child.iterdir():
                if sub.is_dir() and sub.name.lower() == "system32":
                    sys32 = sub
                    break
    if sys32 is None:
        return False
    for f in sys32.iterdir():
        if f.is_file() and f.name.lower() == "winpeshl.ini":
            f.unlink()
            return True
    return False


def format_gpt_fat32(image: Path, size_mib: int = IMAGE_MIB) -> str:
    """Create a raw GPT image with one FAT32 Basic Data partition and return its
    mtools `image@@offset` specifier."""
    part_sectors = (size_mib * 1024 * 1024 // SECTOR) - (PART_START * 2)
    image.parent.mkdir(parents=True, exist_ok=True)
    with open(image, "wb") as f:
        f.truncate(size_mib * 1024 * 1024)
    layout = (
        f"label: gpt\n"
        f"label-id: {DISK_GUID}\n"
        f"start={PART_START}, size={part_sectors}, "
        f"type={BASIC_DATA_GUID}, uuid={PART_GUID}, name=\"{VOLUME_LABEL}\"\n"
    )
    subprocess.run(
        ["sfdisk", "--quiet", "--no-reread", str(image)],
        input=layout,
        text=True,
        check=True,
        capture_output=True,
    )
    volume = f"{image}@@{PART_OFFSET}"
    _mtools(
        "mformat",
        "-i",
        volume,
        "-F",
        "-c",
        "8",
        "-v",
        VOLUME_LABEL,
        "-N",
        VOLUME_SERIAL,
        "-T",
        str(part_sectors),
        "::",
    )
    return volume


_SHORT_VALID = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789$%'-_@~`!(){}^#&")


def _lfn_checksum(short11: bytes) -> int:
    s = 0
    for b in short11:
        s = (((s & 1) << 7) + (s >> 1) + b) & 0xFF
    return s


def _make_short_name(name: str, used: set[bytes]) -> tuple[bytes, bool]:
    """Return (11-byte 8.3 name, needs_lfn) with O(1) collision avoidance."""
    stripped = name.strip(" .")
    dot = stripped.rfind(".")
    if dot > 0:
        raw_base, raw_ext = stripped[:dot], stripped[dot + 1 :]
    else:
        raw_base, raw_ext = stripped, ""

    def clean(s: str, limit: int) -> tuple[bytes, bool]:
        out = bytearray()
        lossy = False
        for ch in s:
            if ch in (" ", "."):
                lossy = True
                continue
            b = ch.upper().encode("ascii", "replace")
            if len(b) == 1 and b[0] in _SHORT_VALID:
                out.append(b[0])
            else:
                out.append(ord("_"))
                lossy = True
            if len(out) == limit:
                break
        if len(s) > limit:
            lossy = True
        return bytes(out), lossy

    base, lossy_b = clean(raw_base, 8)
    ext, lossy_e = clean(raw_ext, 3)
    if not base:
        base = b"_"
        lossy_b = True
    exact_83 = (
        not lossy_b
        and not lossy_e
        and name == (f"{base.decode()}.{ext.decode()}" if ext else base.decode())
    )
    cand = base.ljust(8, b" ") + ext.ljust(3, b" ")
    if exact_83 and cand not in used:
        used.add(cand)
        return cand, False
    for n in range(1, 1_000_000):
        suf = f"~{n}".encode("ascii")
        prefix = base[: 8 - len(suf)]
        cand = (prefix + suf).ljust(8, b" ") + ext.ljust(3, b" ")
        if cand not in used:
            used.add(cand)
            return cand, True
    raise RuntimeError(f"exhausted 8.3 short names for {name!r}")


def _utf16_units(name: str) -> list[int]:
    raw = name.encode("utf-16-le")
    units = list(struct.unpack(f"<{len(raw) // 2}H", raw))
    if not units or len(units) > 255:
        raise ValueError(f"FAT32 LFN length out of range ({len(units)} UTF-16 units): {name!r}")
    return units


def _encode_lfn(name: str, checksum: int) -> bytes:
    units = _utf16_units(name)
    n_entries = (len(units) + 12) // 13
    if len(units) % 13 != 0:
        units.append(0x0000)
        while len(units) % 13 != 0:
            units.append(0xFFFF)
    out = bytearray()
    for seq in range(n_entries, 0, -1):
        chunk = units[(seq - 1) * 13 : seq * 13]
        order = seq | (0x40 if seq == n_entries else 0)
        entry = bytearray(32)
        entry[0] = order
        for i, u in enumerate(chunk[:5]):
            struct.pack_into("<H", entry, 1 + 2 * i, u)
        entry[11] = 0x0F
        entry[13] = checksum
        for i, u in enumerate(chunk[5:11]):
            struct.pack_into("<H", entry, 14 + 2 * i, u)
        for i, u in enumerate(chunk[11:13]):
            struct.pack_into("<H", entry, 28 + 2 * i, u)
        out.extend(entry)
    return bytes(out)


def _dir_entry(short11: bytes, attr: int, first_cluster: int, size: int) -> bytes:
    # Fixed deterministic FAT timestamp: 2020-01-01 00:00:00
    fdate = ((2020 - 1980) << 9) | (1 << 5) | 1
    return struct.pack(
        "<11sBBBHHHHHHHL",
        short11,
        attr,
        0,
        0,
        0,
        fdate,
        fdate,
        (first_cluster >> 16) & 0xFFFF,
        0,
        fdate,
        first_cluster & 0xFFFF,
        size,
    )


def populate_gpt_fat32(image: Path, tree: Path, size_mib: int = IMAGE_MIB) -> str:
    """Create a GPT image with one FAT32 Basic Data partition and stream `tree`
    directly into it (O(N), passes `fsck.fat -n`)."""
    spc = 8  # 4 KiB clusters
    csize = spc * SECTOR
    reserved = 32
    num_fats = 2
    part_sectors = (size_mib * 1024 * 1024 // SECTOR) - (PART_START * 2)

    fat_sectors = 1
    while True:
        data_sectors = part_sectors - reserved - num_fats * fat_sectors
        total_clusters = data_sectors // spc
        need = ((total_clusters + 2) * 4 + SECTOR - 1) // SECTOR
        if need <= fat_sectors:
            break
        fat_sectors = need
    if total_clusters < 65525:
        raise ValueError(
            f"FAT32 requires >= 65525 clusters (size_mib={size_mib} yields {total_clusters})"
        )
    data_offset = PART_OFFSET + (reserved + num_fats * fat_sectors) * SECTOR

    image.parent.mkdir(parents=True, exist_ok=True)
    with open(image, "wb") as f:
        f.truncate(size_mib * 1024 * 1024)
    layout = (
        f"label: gpt\n"
        f"label-id: {DISK_GUID}\n"
        f"start={PART_START}, size={part_sectors}, "
        f"type={BASIC_DATA_GUID}, uuid={PART_GUID}, name=\"{VOLUME_LABEL}\"\n"
    )
    subprocess.run(
        ["sfdisk", "--quiet", "--no-reread", str(image)],
        input=layout,
        text=True,
        check=True,
        capture_output=True,
    )

    fat = bytearray((total_clusters + 2) * 4)
    struct.pack_into("<II", fat, 0, 0x0FFFFFF8, 0x0FFFFFFF)
    next_cluster = 2

    def alloc_chain(n: int) -> int:
        nonlocal next_cluster
        if n == 0:
            return 0
        if next_cluster + n > total_clusters + 2:
            raise RuntimeError(f"FAT32 image ({size_mib} MiB) out of clusters")
        first = next_cluster
        for c in range(first, first + n - 1):
            struct.pack_into("<I", fat, c * 4, c + 1)
        struct.pack_into("<I", fat, (first + n - 1) * 4, 0x0FFFFFFF)
        next_cluster += n
        return first

    # Pre-order allocate directory clusters so every directory knows its own & parent cluster.
    root_cluster = alloc_chain(1)  # placeholder; multi-cluster dirs rewrite chain below
    # Actually emit directories bottom-up so each dir's exact byte length is known before
    # allocating its contiguous cluster chain; reserve cluster 2 for root (if root needs >1
    # cluster, chain into newly allocated clusters).
    next_cluster = 3  # cluster 2 reserved for root

    with open(image, "r+b") as out:

        def write_clusters(first: int, data: bytes):
            rem = memoryview(data)
            c = first
            while rem:
                if not (2 <= c < total_clusters + 2):
                    raise RuntimeError(f"FAT32 cluster chain out of bounds: {c:#x}")
                chunk = rem[:csize]
                out.seek(data_offset + (c - 2) * csize)
                out.write(chunk)
                if len(chunk) < csize:
                    out.write(b"\x00" * (csize - len(chunk)))
                rem = rem[csize:]
                if rem:
                    c = struct.unpack_from("<I", fat, c * 4)[0]

        def write_file(path: Path) -> tuple[int, int]:
            sz = path.stat().st_size
            if sz == 0:
                return 0, 0
            n_cl = (sz + csize - 1) // csize
            first = alloc_chain(n_cl)
            out.seek(data_offset + (first - 2) * csize)
            with open(path, "rb") as src:
                shutil.copyfileobj(src, out, length=1 << 20)
            pad = n_cl * csize - sz
            if pad:
                out.write(b"\x00" * pad)
            return first, sz

        def emit_dir(path: Path, is_root: bool, parent_cl: int) -> int:
            entries = bytearray()
            used: set[bytes] = set()
            if is_root:
                entries.extend(_dir_entry(VOLUME_LABEL.ljust(11).encode("ascii"), 0x08, 0, 0))
                my_cl = 2
            else:
                my_cl = -1  # assigned once child sizes are known
            # Reserve slot for `.` and `..` in non-root dirs (filled once my_cl is known).
            dot_off = len(entries)
            if not is_root:
                entries.extend(b"\x00" * 64)

            children = sorted(path.iterdir(), key=lambda p: p.name.lower())
            child_specs = []
            for child in children:
                # Skip symlinks (e.g. extracted Windows junctions/reparse points)
                # and special files so we never emit orphan LFN entries or recurse.
                try:
                    st = child.lstat()
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    continue
                is_dir = stat.S_ISDIR(st.st_mode)
                is_file = stat.S_ISREG(st.st_mode)
                if not is_dir and not is_file:
                    continue
                short11, needs_lfn = _make_short_name(child.name, used)
                child_specs.append((child, is_dir, short11, needs_lfn))

            # Assign my_cl before recursing into subdirs so subdirs know their `..` cluster.
            if not is_root:
                est_bytes = len(entries)
                for child, _, _, needs_lfn in child_specs:
                    if needs_lfn:
                        n_units = len(_utf16_units(child.name))
                        est_bytes += ((n_units + 12) // 13) * 32
                    est_bytes += 32
                n_cl = max(1, (est_bytes + csize - 1) // csize)
                my_cl = alloc_chain(n_cl)
                entries[dot_off : dot_off + 32] = _dir_entry(b".          ", 0x10, my_cl, 0)
                entries[dot_off + 32 : dot_off + 64] = _dir_entry(
                    b"..         ", 0x10, 0 if parent_cl == 2 else parent_cl, 0
                )

            for child, is_dir, short11, needs_lfn in child_specs:
                if needs_lfn:
                    entries.extend(_encode_lfn(child.name, _lfn_checksum(short11)))
                if is_dir:
                    c_cl = emit_dir(child, False, my_cl)
                    entries.extend(_dir_entry(short11, 0x10, c_cl, 0))
                else:
                    f_cl, f_sz = write_file(child)
                    entries.extend(_dir_entry(short11, 0x20, f_cl, f_sz))

            if is_root:
                n_cl = max(1, (len(entries) + csize - 1) // csize)
                if n_cl == 1:
                    struct.pack_into("<I", fat, 2 * 4, 0x0FFFFFFF)
                else:
                    rest = alloc_chain(n_cl - 1)
                    struct.pack_into("<I", fat, 2 * 4, rest)
            write_clusters(my_cl, entries)
            return my_cl

        emit_dir(tree, True, 0)

        # Write FAT32 boot sector (sector 0 & backup sector 6).
        bpb = bytearray(512)
        bpb[0:3] = b"\xeb\x58\x90"
        bpb[3:11] = b"MSWIN4.1"
        struct.pack_into("<HBHBHHBHHHII", bpb, 11, SECTOR, spc, reserved, num_fats, 0, 0, 0xF8, 0, 63, 255, PART_START, part_sectors)
        struct.pack_into("<IHHIHH", bpb, 36, fat_sectors, 0, 0, root_cluster, 1, 6)
        bpb[64] = 0x80
        bpb[66] = 0x29
        struct.pack_into("<I", bpb, 67, int(VOLUME_SERIAL, 16))
        bpb[71:82] = VOLUME_LABEL.ljust(11).encode("ascii")
        bpb[82:90] = b"FAT32   "
        bpb[510:512] = b"\x55\xaa"

        # Write FSInfo (sector 1 & backup sector 7).
        free_clusters = (total_clusters + 2) - next_cluster
        fsi = bytearray(512)
        struct.pack_into("<I", fsi, 0, 0x41615252)
        struct.pack_into("<III", fsi, 484, 0x61417272, free_clusters, next_cluster)
        fsi[510:512] = b"\x55\xaa"

        for sec, buf in ((0, bpb), (1, fsi), (6, bpb), (7, fsi)):
            out.seek(PART_OFFSET + sec * SECTOR)
            out.write(buf)

        # Write both FAT copies, padded to fat_sectors * SECTOR.
        fat_pad = bytearray(fat_sectors * SECTOR - len(fat))
        for i in range(num_fats):
            out.seek(PART_OFFSET + (reserved + i * fat_sectors) * SECTOR)
            out.write(fat)
            if fat_pad:
                out.write(fat_pad)

    return f"{image}@@{PART_OFFSET}"


def build_base_image(wim_path: Path, cache_dir: Path = WINPE_CACHE) -> Path:
    """Apply `wim_path` onto a cached GPT FAT32 flat-boot base image."""
    digest = _sha256_file(wim_path)[:16]
    cached = cache_dir / f"base-{BASE_VERSION}-{digest}.img"
    if cached.exists():
        return cached
    cache_dir.mkdir(parents=True, exist_ok=True)
    tmp_img = cache_dir / f"base-{BASE_VERSION}-{digest}.img.tmp.{os.getpid()}"
    try:
        with tempfile.TemporaryDirectory(prefix="nk-winpe-apply-", dir=cache_dir) as td:
            tree = Path(td) / "root"
            tree.mkdir()
            subprocess.run(
                ["wimlib-imagex", "apply", str(wim_path), "1", str(tree), "--no-acls"],
                check=True,
                capture_output=True,
            )
            remove_winpeshl_ini(tree)
            populate_gpt_fat32(tmp_img, tree)
        os.replace(tmp_img, cached)
    except BaseException:
        tmp_img.unlink(missing_ok=True)
        raise
    return cached


def install_nk_payload(
    image: Path,
    *,
    arch: str = "x86_64",
    kernel_variant: str = "os",
    cmdline: str = "winpe=1",
    startnet_extra: str | None = None,
):
    """Install nkload + nkkrnl (+ cmdline.txt) onto a flat-boot WinPE FAT32 image."""
    loader, kernel = mkesp.binaries(arch, kernel_variant)
    for path in (loader, kernel):
        if not path.exists():
            raise FileNotFoundError(f"missing NK binary: {path} (build it first)")
    volume = f"{image}@@{PART_OFFSET}"
    _mmd_p(volume, "EFI/BOOT")
    _mmd_p(volume, "NK")
    _mtools("mcopy", "-i", volume, "-o", str(loader), f"::EFI/BOOT/{mkesp.BOOT_NAME[arch]}")
    _mtools("mcopy", "-i", volume, "-o", str(kernel), "::NK/nkkrnl.exe")
    if cmdline:
        with tempfile.NamedTemporaryFile("wb", delete=False) as f:
            f.write(cmdline.encode("ascii"))
            tmp_cmd = Path(f.name)
        try:
            _mtools("mcopy", "-i", volume, "-o", str(tmp_cmd), "::NK/cmdline.txt")
        finally:
            tmp_cmd.unlink(missing_ok=True)
    if startnet_extra is not None:
        patch_startnet(image, startnet_extra)


def install_windows_payload(
    image: Path,
    bcd_path: Path,
    *,
    startnet_extra: str | None = None,
):
    """Install Windows EFI bootmgr + BCD onto a flat-boot WinPE FAT32 image."""
    if not bcd_path.is_file():
        raise FileNotFoundError(f"missing Windows BCD: {bcd_path}")
    volume = f"{image}@@{PART_OFFSET}"
    _mmd_p(volume, "EFI/BOOT")
    _mmd_p(volume, "EFI/Microsoft/Boot")
    with tempfile.TemporaryDirectory(prefix="nk-winpe-efi-") as td:
        bootmgfw = Path(td) / "bootmgfw.efi"
        _mtools("mcopy", "-i", volume, "::Windows/Boot/EFI/bootmgfw.efi", str(bootmgfw))
        _mtools("mcopy", "-i", volume, "-o", str(bootmgfw), "::EFI/BOOT/BOOTX64.EFI")
        _mtools("mcopy", "-i", volume, "-o", str(bootmgfw), "::EFI/Microsoft/Boot/bootmgfw.efi")
    _mtools("mcopy", "-i", volume, "-o", str(bcd_path), "::EFI/Microsoft/Boot/BCD")
    if startnet_extra is not None:
        patch_startnet(image, startnet_extra)


def patch_startnet(image: Path, extra: str):
    """Replace Windows/System32/startnet.cmd with `extra` (CRLF line endings)."""
    volume = f"{image}@@{PART_OFFSET}"
    content = extra.replace("\r\n", "\n").replace("\n", "\r\n").encode("ascii")
    with tempfile.NamedTemporaryFile("wb", delete=False) as f:
        f.write(content)
        tmp = Path(f.name)
    try:
        _mtools("mcopy", "-i", volume, "-o", str(tmp), "::Windows/System32/startnet.cmd")
    finally:
        tmp.unlink(missing_ok=True)


def build_wim_base_image(
    wim_path: Path, sdi_path: Path, cache_dir: Path = WINPE_CACHE
) -> Path:
    """Build a cached GPT FAT32 disk image holding untouched `boot/boot.sdi`
    and `sources/boot.wim` for Phase 11b RAM-disk boot."""
    digest = hashlib.sha256(
        f"{_sha256_file(wim_path)}:{_sha256_file(sdi_path)}".encode("ascii")
    ).hexdigest()[:16]
    cached = cache_dir / f"wim-base-{BASE_VERSION}-{digest}.img"
    if cached.exists():
        return cached
    cache_dir.mkdir(parents=True, exist_ok=True)
    tmp_img = cache_dir / f"wim-base-{BASE_VERSION}-{digest}.img.tmp.{os.getpid()}"
    total_mib = (wim_path.stat().st_size + sdi_path.stat().st_size) // (1024 * 1024)
    size_mib = max(768, total_mib + 128)
    try:
        with tempfile.TemporaryDirectory(prefix="nk-winpe-wim-", dir=cache_dir) as td:
            tree = Path(td) / "root"
            (tree / "boot").mkdir(parents=True)
            (tree / "sources").mkdir(parents=True)
            for src, dst in (
                (sdi_path.resolve(), tree / "boot" / "boot.sdi"),
                (wim_path.resolve(), tree / "sources" / "boot.wim"),
            ):
                try:
                    os.link(src, dst)
                except OSError:
                    shutil.copyfile(src, dst)
            populate_gpt_fat32(tmp_img, tree, size_mib=size_mib)
        os.replace(tmp_img, cached)
    except BaseException:
        tmp_img.unlink(missing_ok=True)
        raise
    return cached


def build_wim_image(
    out: Path,
    *,
    wim: str | Path | None = None,
    sdi: str | Path | None = None,
    arch: str = "x86_64",
    kernel_variant: str = "os",
    cmdline: str = "winpe=1",
    allow_extract: bool = True,
) -> Path | None:
    """Build `out` from the cached untouched `boot.wim` + `boot.sdi` base image
    and install `nkload` + `nkkrnl` (+ `cmdline.txt`)."""
    found = find_boot_wim_and_sdi(wim, sdi, allow_extract=allow_extract)
    if found is None:
        return None
    wim_path, sdi_path = found
    base = build_wim_base_image(wim_path, sdi_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(base, out)
    install_nk_payload(
        out,
        arch=arch,
        kernel_variant=kernel_variant,
        cmdline=cmdline,
    )
    return out


def build_flat_image(
    out: Path,
    *,
    payload: str = "nk",
    wim: str | Path | None = None,
    kernel_variant: str = "os",
    cmdline: str = "winpe=1",
    bcd: Path | None = None,
    startnet_extra: str | None = None,
    allow_extract: bool = True,
) -> Path | None:
    """Build `out` from the cached WinPE base image and install `payload`.
    Returns `None` when no WinPE WIM is available."""
    wim_path = find_wim(wim, allow_extract=allow_extract)
    if wim_path is None:
        return None
    base = build_base_image(wim_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(base, out)
    if payload == "nk":
        install_nk_payload(
            out,
            kernel_variant=kernel_variant,
            cmdline=cmdline,
            startnet_extra=startnet_extra,
        )
    elif payload == "windows":
        bcd_path = bcd or (WINPE_CACHE / "BCD")
        install_windows_payload(out, bcd_path, startnet_extra=startnet_extra)
    else:
        raise ValueError(f"unknown payload: {payload!r}")
    return out


def main():
    ap = argparse.ArgumentParser(description="Build flat-boot WinPE GPT/FAT32 disk image.")
    ap.add_argument("output", type=Path, help="Output raw disk image path")
    ap.add_argument("--wim", type=Path, default=None, help="Path to Winre.wim / boot.wim")
    ap.add_argument("--payload", choices=("nk", "windows"), default="nk")
    ap.add_argument("--kernel", choices=("os", "default"), default="os")
    ap.add_argument("--cmdline", default="winpe=1")
    ap.add_argument("--bcd", type=Path, default=None, help="BCD store for --payload windows")
    ap.add_argument("--startnet", type=Path, default=None, help="Override startnet.cmd from file")
    args = ap.parse_args()

    extra = args.startnet.read_text(encoding="utf-8") if args.startnet else None
    result = build_flat_image(
        args.output,
        payload=args.payload,
        wim=args.wim,
        kernel_variant=args.kernel,
        cmdline=args.cmdline,
        bcd=args.bcd,
        startnet_extra=extra,
    )
    if result is None:
        print("winpe: SKIP (no WinPE WIM available; set NK_WINPE_WIM)", file=sys.stderr)
        return 2
    print(f"winpe: built {result} (payload={args.payload})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
