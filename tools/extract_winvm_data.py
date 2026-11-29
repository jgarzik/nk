#!/usr/bin/env python3
"""Extract Windows 10 22H2 non-symbol-server data files from the local
reference VM (`~/.cache/nk/winvm/base.qcow2`) into `~/.cache/nk/extracted/`.

Microsoft's public symbol server hosts PE executables and DLLs, but does not
serve `.mui` language packs or `.nls` locale/sort tables. This helper mounts
`base.qcow2` read-only via `qemu-storage-daemon` FUSE export (no root needed),
locates the Windows NTFS partition from the GPT, extracts the needed files with
`ntfscat`, and verifies their SHA-256 hashes.

Extracted files stay outside the repository under `~/.cache/nk/extracted/`.
"""

import argparse
import hashlib
import os
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

DEFAULT_QCOW2 = Path.home() / ".cache" / "nk" / "winvm" / "base.qcow2"
DEFAULT_OUT = Path.home() / ".cache" / "nk" / "extracted"

# (relative path in ~/.cache/nk/extracted, NTFS path inside C:\, expected sha256)
FILES: list[tuple[str, str, str | None]] = [
    (
        "en-US/cmd.exe.mui",
        "Windows/System32/en-US/cmd.exe.mui",
        "58362a1f45dcd4a2065b2fe3046e6bbf0aade39c46637301d5dcdff4bd721269",
    ),
    (
        "locale.nls",
        "Windows/System32/locale.nls",
        "1171025ac4dc2569a63d2a2169dc964073afb4f5cdd4e7bb816bf590a1b1eb40",
    ),
    (
        "SortDefault.nls",
        "Windows/Globalization/Sorting/SortDefault.nls",
        "903067cfd5eeb976d94e39f649a99212c8dd707cd2452a54bdb66cf99a13b294",
    ),
    (
        "apisetschema.dll",
        "Windows/System32/apisetschema.dll",
        "c9da9efa9292018a9bc7503c66b391b078cb25377cce2afe78cff0a3cb9203e0",
    ),
]


def ensure_extracted(out_dir: Path = DEFAULT_OUT, qcow2: Path = DEFAULT_QCOW2) -> dict[str, Path]:
    """Return `{rel: path}` for all verified extracted files present on disk
    (extracting lazily from `qcow2` if available); returns `{}` if unavailable."""
    if not all((out_dir / rel).exists() for rel, _, _ in FILES):
        if qcow2.exists():
            extract_all(qcow2, out_dir, force=False)
    out: dict[str, Path] = {}
    for rel, _, want in FILES:
        p = out_dir / rel
        if p.exists():
            if want is None or sha256_bytes(p.read_bytes()) == want:
                out[rel] = p
    return out


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_ntfs_partition_offset(raw_img: Path) -> int:
    """Parse the GPT of `raw_img` and return the byte offset of the NTFS
    Basic Data partition (identified by the `NTFS    ` OEM ID at offset 3)."""
    with open(raw_img, "rb") as f:
        f.seek(512)
        hdr = f.read(92)
        if hdr[:8] != b"EFI PART":
            raise RuntimeError("base.qcow2 does not have a valid GPT header at LBA 1")
        part_lba = struct.unpack_from("<Q", hdr, 72)[0]
        num_parts, entry_size = struct.unpack_from("<II", hdr, 80)
        f.seek(part_lba * 512)
        entries = f.read(num_parts * entry_size)
        for i in range(num_parts):
            off = i * entry_size
            type_guid = entries[off:off + 16]
            if type_guid == b"\x00" * 16:
                continue
            first_lba, last_lba = struct.unpack_from("<QQ", entries, off + 32)
            if first_lba == 0 or last_lba < first_lba:
                continue
            byte_off = first_lba * 512
            f.seek(byte_off)
            boot = f.read(512)
            if boot[3:11] == b"NTFS    ":
                return byte_off
    raise RuntimeError("No NTFS partition found in base.qcow2 GPT")


def extract_all(qcow2: Path, out_dir: Path, force: bool = False) -> bool:
    if not force and all((out_dir / rel).exists() for rel, _, _ in FILES):
        ok = True
        for rel, _, want in FILES:
            if want is not None and sha256_bytes((out_dir / rel).read_bytes()) != want:
                ok = False
                break
        if ok:
            return True

    if not qcow2.exists():
        print(f"extract_winvm_data: {qcow2} not found; skipping extraction", file=sys.stderr)
        return False

    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="nk-winvm-extract-") as tmp:
        raw_mount = Path(tmp) / "disk.raw"
        raw_mount.touch()
        qsd = subprocess.Popen(
            [
                "qemu-storage-daemon",
                "--blockdev", f"file,node-name=f,filename={qcow2},read-only=on",
                "--blockdev", "qcow2,node-name=q,file=f,read-only=on",
                "--export", f"fuse,id=e,node-name=q,mountpoint={raw_mount},writable=off",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            # Wait for FUSE export to populate file size.
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                if qsd.poll() is not None:
                    err = qsd.stderr.read().decode(errors="replace")
                    raise RuntimeError(f"qemu-storage-daemon exited early: {err}")
                if raw_mount.stat().st_size > 0:
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError("timed out waiting for qemu-storage-daemon FUSE export")

            ntfs_off = find_ntfs_partition_offset(raw_mount)
            # Extract via a second FUSE export sliced to the NTFS partition? Even simpler:
            # use qemu-storage-daemon's `raw` blockdev with `offset`? Wait: `ntfscat`
            # accepts a plain file, so we can spawn a quick raw-offset export OR check
            # whether `ntfscat` supports `--offset`. Let's use raw-offset FUSE export!
            ntfs_mount = Path(tmp) / "ntfs.raw"
            ntfs_mount.touch()
            part_size = raw_mount.stat().st_size - ntfs_off
            qsd2 = subprocess.Popen(
                [
                    "qemu-storage-daemon",
                    "--blockdev", f"file,node-name=f,filename={qcow2},read-only=on",
                    "--blockdev", "qcow2,node-name=q,file=f,read-only=on",
                    "--blockdev", f"raw,node-name=p,file=q,offset={ntfs_off},size={part_size},read-only=on",
                    "--export", f"fuse,id=e,node-name=p,mountpoint={ntfs_mount},writable=off",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline:
                    if qsd2.poll() is not None:
                        err = qsd2.stderr.read().decode(errors="replace")
                        raise RuntimeError(f"qemu-storage-daemon(part) exited early: {err}")
                    if ntfs_mount.stat().st_size > 0:
                        break
                    time.sleep(0.05)
                else:
                    raise RuntimeError("timed out waiting for NTFS partition FUSE export")

                for rel, ntfs_path, want in FILES:
                    res = subprocess.run(
                        ["ntfscat", str(ntfs_mount), ntfs_path],
                        capture_output=True,
                        check=True,
                    )
                    data = res.stdout
                    digest = sha256_bytes(data)
                    if want is not None and digest != want:
                        raise RuntimeError(
                            f"{rel}: SHA-256 mismatch (got {digest}, expected {want})"
                        )
                    dst = out_dir / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_bytes(data)
                    print(f"extracted {rel}: {len(data)} bytes sha256={digest}")
            finally:
                qsd2.terminate()
                try:
                    qsd2.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    qsd2.kill()
                    qsd2.wait()
        finally:
            qsd.terminate()
            try:
                qsd.wait(timeout=5)
            except subprocess.TimeoutExpired:
                qsd.kill()
                qsd.wait()
    return True


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--qcow2", type=Path, default=DEFAULT_QCOW2)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    return 0 if extract_all(args.qcow2, args.out, force=args.force) else 1


if __name__ == "__main__":
    sys.exit(main())
