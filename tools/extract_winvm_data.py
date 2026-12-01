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
        "en-US/ipconfig.exe.mui",
        "Windows/System32/en-US/ipconfig.exe.mui",
        "a4e1479127f0a6412677560fd4d9b82e41b0ea8183a9b47fb0e2ef97406b9ada",
    ),
    (
        "en-US/route.exe.mui",
        "Windows/System32/en-US/route.exe.mui",
        "c2a6053319d6a20bc90bee1ddd7ef18e7eaffbb8caccf6757835ce42f132e6a7",
    ),
    (
        "en-US/nslookup.exe.mui",
        "Windows/System32/en-US/nslookup.exe.mui",
        "3cbe8d02824b0a6a276c1604cebb8175860c54a55815569eb83b7d9b18b4ed42",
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
    # Phase 10: WinSxS SystemDefault (SystemCompatible + IsolationAutomation)
    # and Common-Controls v6 & v5.82 manifests
    (
        "WinSxS/Manifests/amd64_microsoft.windows.systemcompatible_6595b64144ccf1df_6.0.19041.1_none_bcf22701031bcbf3.manifest",
        "Windows/WinSxS/Manifests/amd64_microsoft.windows.systemcompatible_6595b64144ccf1df_6.0.19041.1_none_bcf22701031bcbf3.manifest",
        "492ed3c2d43a312b14092296d0623907e151f819a0c1b42704a3fc74b4467359",
    ),
    (
        "WinSxS/Manifests/amd64_microsoft.windows.isolationautomation_6595b64144ccf1df_1.0.19041.746_none_7b8e643649cc7ccc.manifest",
        "Windows/WinSxS/Manifests/amd64_microsoft.windows.isolationautomation_6595b64144ccf1df_1.0.19041.746_none_7b8e643649cc7ccc.manifest",
        "44238ea65184fe54bf1b48c7255cd37679ae0e3b364f747c182b3c8c0b4829c7",
    ),
    (
        "WinSxS/Manifests/amd64_microsoft.windows.i..utomation.proxystub_6595b64144ccf1df_1.0.19041.1_none_5f3561098cddf682.manifest",
        "Windows/WinSxS/Manifests/amd64_microsoft.windows.i..utomation.proxystub_6595b64144ccf1df_1.0.19041.1_none_5f3561098cddf682.manifest",
        "c0f1fd141c9a299b5dff9ce7c6cd9c411021db3e40f8e93e67bb23ed038ae87c",
    ),
    (
        "WinSxS/Manifests/amd64_microsoft.windows.common-controls_6595b64144ccf1df_6.0.19041.1110_none_60b5254171f9507e.manifest",
        "Windows/WinSxS/Manifests/amd64_microsoft.windows.common-controls_6595b64144ccf1df_6.0.19041.1110_none_60b5254171f9507e.manifest",
        "2ff58d907e7eae45b769276b3a38f9f54e6dcb50da113d06604ef5efd87376d8",
    ),
    (
        "WinSxS/Manifests/amd64_microsoft.windows.common-controls_6595b64144ccf1df_5.82.19041.1110_none_792d1c772443f647.manifest",
        "Windows/WinSxS/Manifests/amd64_microsoft.windows.common-controls_6595b64144ccf1df_5.82.19041.1110_none_792d1c772443f647.manifest",
        "8cc8ffc42e946cb5cafa83b6e908b242c799ce8bba3000f4cb9b3f977da2912a",
    ),
    (
        "WinSxS/Manifests/amd64_microsoft.windows.c..-controls.resources_6595b64144ccf1df_5.82.19041.1_en-us_6144a36069349598.manifest",
        "Windows/WinSxS/Manifests/amd64_microsoft.windows.c..-controls.resources_6595b64144ccf1df_5.82.19041.1_en-us_6144a36069349598.manifest",
        "f9483ba991a895fe13a14d8942d4fa019277882259377dcb2553aad7771c67d1",
    ),
    (
        "WinSxS/Manifests/amd64_microsoft.windows.c..-controls.resources_6595b64144ccf1df_6.0.19041.1_en-us_cb612d02732b0fd9.manifest",
        "Windows/WinSxS/Manifests/amd64_microsoft.windows.c..-controls.resources_6595b64144ccf1df_6.0.19041.1_en-us_cb612d02732b0fd9.manifest",
        "be9d9d83d7eba950112cc98615283102a7fd3c3e0b8e249093cbaa6d4b8b3034",
    ),
    # Phase 10: Fonts required by win32k GRE_Initialize, fontdrvhost, DWM, and conhost
    (
        "Fonts/consola.ttf",
        "Windows/Fonts/consola.ttf",
        "c6e6ce8119fdd47ec6a5449a08e2d2ad7f41ea03143aae193068ed9fa58eaebc",
    ),
    (
        "Fonts/consolab.ttf",
        "Windows/Fonts/consolab.ttf",
        "8fa803e5abc7fff0c78c62cd22d07c705f3273c53312380c36ff484246ed3c1b",
    ),
    (
        "Fonts/lucon.ttf",
        "Windows/Fonts/lucon.ttf",
        "2ca2cfde263fa420e8d39420f075ee9ac80bc0794272c53ac4571a88f8a075a6",
    ),
    (
        "Fonts/segoeui.ttf",
        "Windows/Fonts/segoeui.ttf",
        "ba32a222b23d727267cf1aba4e5296fe84ce99b9d910915103fc085d7931bc88",
    ),
    (
        "Fonts/tahoma.ttf",
        "Windows/Fonts/tahoma.ttf",
        "b890858df485549d20fcb0a2c519dffe9c5c155d16b55e0b9252d6e66db555e5",
    ),
    (
        "Fonts/marlett.ttf",
        "Windows/Fonts/marlett.ttf",
        "b7397adf2dcc24ca790348a3c26deb2122b45e5728fd25fc588de4cf5a75b469",
    ),
    (
        "Fonts/micross.ttf",
        "Windows/Fonts/micross.ttf",
        "3f557479a768a1d9924af0f29d0d842e8c41988738ce891f6be3abb0f008b0d5",
    ),
    (
        "Fonts/arial.ttf",
        "Windows/Fonts/arial.ttf",
        "c9b76220a5be42ead4733611e417cd65c5fd8aeaa33eb56576ac378a37d130a1",
    ),
    (
        "Fonts/cour.ttf",
        "Windows/Fonts/cour.ttf",
        "93c3ff526c19d03496c01c6a1bfd1031f97af021a13e859a89dfc717a0b6b6ec",
    ),
    (
        "Fonts/8514fix.fon",
        "Windows/Fonts/8514fix.fon",
        "9d79657757c94d0c8ce4de56f4a3b9faa8087d651961dbea9eaa201513c05389",
    ),
    (
        "Fonts/8514sys.fon",
        "Windows/Fonts/8514sys.fon",
        "dc7e1c9bb168e22b7a8b1a10c5d9555d71ea8486dc0d628fa17d117698bae61b",
    ),
    (
        "Fonts/8514oem.fon",
        "Windows/Fonts/8514oem.fon",
        "7e2d2fd03615a83a8246efb5d3df60c120f23a9ae0e31f73c44721ce57cea83e",
    ),
    (
        "Fonts/vgafix.fon",
        "Windows/Fonts/vgafix.fon",
        "57402d1e89dc0d8368cde612d720ab4a6a813bfe5e243e9da2775013e06f2b0f",
    ),
    (
        "Fonts/vgasys.fon",
        "Windows/Fonts/vgasys.fon",
        "7baefa14ef8ef2355374d0b5061043dd5f4f8c33ff57680366e4a725f91646f8",
    ),
    (
        "Fonts/vgaoem.fon",
        "Windows/Fonts/vgaoem.fon",
        "011326f65e151d83c157ef6fdd23a2d851e8d0f2662d8409ea0b4a142e343a13",
    ),
    (
        "Fonts/dosapp.fon",
        "Windows/Fonts/dosapp.fon",
        "0da0d4ed89fd1e8810c7f2cdb5372abfb02cb3d031acacc1a5bbc853f879c2bd",
    ),
    # Phase 10: en-US .mui language resources
    (
        "en-US/Conhost.exe.mui",
        "Windows/System32/en-US/Conhost.exe.mui",
        "6dc8c9ef1d1631e360cb20daa8c1b28f7135cade33e7082a118dbc1edaf538c1",
    ),
    (
        "en-US/winlogon.exe.mui",
        "Windows/System32/en-US/winlogon.exe.mui",
        "e7a040e600a345c70a78f4d93e71b98fdeab5d824388eaab655d6f73a257383b",
    ),
    (
        "en-US/user32.dll.mui",
        "Windows/System32/en-US/user32.dll.mui",
        "6921a8d82bd3586df770d2854dc9c538f6de996a64c63c29e31b1e84be040f4a",
    ),
    (
        "en-US/winsrv.dll.mui",
        "Windows/System32/en-US/winsrv.dll.mui",
        "12a6d6a6dd9a20989ef28760cb5c82a941e94d10072ec5277c268210406e8bf8",
    ),
    (
        "en-US/dwm.exe.mui",
        "Windows/System32/en-US/dwm.exe.mui",
        "552f18a52636aedd011b3cc31e06928531ba1c7c8e1a7f7f182d8b503141366c",
    ),
    (
        "en-US/dwmcore.dll.mui",
        "Windows/System32/en-US/dwmcore.dll.mui",
        "46bab20dba8065e499c521272d0211fe7524ffc9a2d990a9f560253692aa9335",
    ),
    (
        "en-US/KernelBase.dll.mui",
        "Windows/System32/en-US/KernelBase.dll.mui",
        "8ee07b74eb586c6051ae264a94017459f817d21c59e6c22f0cce3ae80a1a4605",
    ),
    (
        "en-US/kernel32.dll.mui",
        "Windows/System32/en-US/kernel32.dll.mui",
        "19190089745e18fbea713928ac932359fa363f4c299984b069edcb7d0eb29359",
    ),
    (
        "en-US/comctl32.dll.mui",
        "Windows/System32/en-US/comctl32.dll.mui",
        "4ef7a0d62cff8aa515d6f5e466eb4ab431cca135a40fc85b6a8e71f4c4c5453b",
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
