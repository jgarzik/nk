#!/usr/bin/env python3
"""Install NK onto an installed Windows 10 disk image through a boot bundle.

UEFI firmware reads only FAT, and an installed Windows keeps its SYSTEM hive
and boot drivers on NTFS. Like a Linux initramfs, NK boots from a bundle on
the EFI System Partition: a `\\NK\\boot\\Windows\\...` mirror of the
install's SYSTEM hive and the closure of its boot-start drivers (what winload
would read). `nkload` hands the bundle to the kernel, and Microsoft's own
storage drivers and `ntfs.sys` then mount the NTFS system volume
(`doc/BOOT.md`).

`build_image` writes a throwaway qcow2 overlay of the install (the install
itself is never written), so the NTFS partition stays exactly as Setup left
it and only the ESP gains NK:

    \\EFI\\BOOT\\BOOTX64.EFI          nkload
    \\NK\\nkkrnl.exe                  the kernel
    \\NK\\cmdline.txt                 kernel words
    \\NK\\boot\\Windows\\System32\\...  SYSTEM hive + boot-start closure

The bundle is read from the install with `ntfsls`/`ntfscat` (ntfs-3g) through
`qemu-storage-daemon` FUSE exports; no root needed. The boot-start list comes
from `bootset` and the import closure from `peinfo`, the same Rust code the
loader uses, so the bundle holds exactly what `nkload` will look for.

Usage: win10.py <out.qcow2> [--install <base.qcow2>] [--kernel os|default]
"""

import argparse
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mkesp  # noqa: E402
import winpe  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CACHE = Path(os.environ.get("NK_CACHE", Path.home() / ".cache" / "nk"))
INSTALL = CACHE / "winvm" / "base.qcow2"
BOOTSET = ROOT / "target" / "debug" / "bootset"
PEINFO = ROOT / "target" / "debug" / "peinfo"
SECTOR = 512
ESP_TYPE = bytes.fromhex("28732ac11ff8d211ba4b00a0c93ec93b")  # C12A7328-F81F-11D2-BA4B-00A0C93EC93B
BUNDLE = "NK/boot"
# Boot-volume file systems nkload adds to the Start=0 set (doc/BOOT.md).
BOOT_FS = ("System32\\drivers\\fastfat.sys", "System32\\drivers\\ntfs.sys")


def find_install(explicit: str | Path | None = None) -> Path | None:
    """The installed Windows 10 qcow2 to boot, or None if absent."""
    path = Path(explicit) if explicit else INSTALL
    return path if path.is_file() else None


def gpt_partitions(read) -> list[tuple[bytes, int, int]]:
    """[(type GUID bytes, byte offset, byte length)] of a GPT disk, where
    `read(offset, length)` returns disk bytes."""
    hdr = read(SECTOR, 92)
    if hdr[:8] != b"EFI PART":
        raise RuntimeError("disk has no GPT header at LBA 1")
    part_lba = struct.unpack_from("<Q", hdr, 72)[0]
    count, size = struct.unpack_from("<II", hdr, 80)
    table = read(part_lba * SECTOR, count * size)
    parts = []
    for i in range(count):
        entry = table[i * size:(i + 1) * size]
        if entry[:16] == b"\0" * 16:
            continue
        first, last = struct.unpack_from("<QQ", entry, 32)
        if first and last >= first:
            parts.append((entry[:16], first * SECTOR, (last - first + 1) * SECTOR))
    return parts


def find_layout(read) -> tuple[int, int]:
    """(ESP offset, NTFS system partition offset) of a Windows GPT disk."""
    esp = ntfs = None
    for kind, off, _ in gpt_partitions(read):
        if kind == ESP_TYPE and esp is None:
            esp = off
        elif read(off + 3, 8) == b"NTFS    " and ntfs is None:
            ntfs = off
    if esp is None or ntfs is None:
        raise RuntimeError("disk has no EFI System Partition or no NTFS partition")
    return esp, ntfs


def is_virtual_kernel_import(dll: str) -> bool:
    """Imports the kernel serves itself; mirrors nkload's filter."""
    d = dll.lower()
    return d in ("ntoskrnl.exe", "hal.dll") or d.startswith(("api-ms-", "ext-ms-"))


def closure(start: list[str], fetch, imports) -> dict[str, bytes]:
    """Walk the boot-start closure as nkload does: `start` holds
    `\\Windows\\`-relative paths, `fetch(rel_or_name)` returns
    `(rel_path, bytes)` or None, `imports(bytes)` the imported DLL names.
    Returns {`\\Windows\\`-relative path: bytes}."""
    queue = list(start)
    seen: set[str] = set()
    out: dict[str, bytes] = {}
    while queue:
        spec = queue.pop(0)
        leaf = spec.replace("/", "\\").rsplit("\\", 1)[-1].lower()
        if not leaf or is_virtual_kernel_import(leaf) or leaf in seen:
            continue
        seen.add(leaf)
        got = fetch(spec)
        if got is None:
            continue
        rel, data = got
        out[rel] = data
        queue.extend(d for d in imports(data) if d.lower() not in seen)
    return out


class Ntfs:
    """Case-insensitive read access to an NTFS volume image via ntfs-3g."""

    def __init__(self, volume: Path):
        self.volume = volume
        self.listings: dict[str, dict[str, str]] = {}

    def _names(self, dir_path: str) -> dict[str, str]:
        if dir_path not in self.listings:
            r = subprocess.run(["ntfsls", "-p", "/" + dir_path, str(self.volume)],
                               capture_output=True, text=True)
            self.listings[dir_path] = {n.lower(): n for n in r.stdout.splitlines() if n}
        return self.listings[dir_path]

    def resolve(self, rel: str) -> str | None:
        """Real-case path of a `/`-separated path, or None."""
        real = []
        for part in rel.strip("/").split("/"):
            name = self._names("/".join(real)).get(part.lower())
            if name is None:
                return None
            real.append(name)
        return "/".join(real)

    def read(self, real: str) -> bytes:
        r = subprocess.run(["ntfscat", str(self.volume), "/" + real], capture_output=True)
        if r.returncode != 0:
            raise RuntimeError(f"ntfscat {real}: {r.stderr.decode(errors='replace').strip()}")
        return r.stdout


def peinfo_imports(data: bytes) -> list[str]:
    with tempfile.NamedTemporaryFile(suffix=".pe") as f:
        f.write(data)
        f.flush()
        r = subprocess.run([str(PEINFO), f.name], capture_output=True, text=True)
    return sorted({ln.split()[1] for ln in r.stdout.splitlines() if ln.startswith("import ")})


def windows_fetch(ntfs: Ntfs):
    """`fetch` for `closure`: open a `\\Windows\\`-relative path, else the
    leaf in System32\\drivers then System32, as nkload's flat loader does."""
    def fetch(spec: str):
        spec = spec.replace("\\", "/")
        leaf = spec.rsplit("/", 1)[-1]
        cands = (["Windows/" + spec] if "/" in spec else []) + [
            "Windows/System32/drivers/" + leaf, "Windows/System32/" + leaf]
        for cand in cands:
            real = ntfs.resolve(cand)
            if real is not None:
                return real.split("/", 1)[1], ntfs.read(real)
        return None
    return fetch


def read_bundle(ntfs: Ntfs) -> dict[str, bytes]:
    """{`\\Windows\\`-relative path: bytes} of the install's boot bundle."""
    hive_real = ntfs.resolve("Windows/System32/config/SYSTEM")
    if hive_real is None:
        raise RuntimeError("install has no Windows/System32/config/SYSTEM")
    hive = ntfs.read(hive_real)
    with tempfile.NamedTemporaryFile(suffix=".hive") as f:
        f.write(hive)
        f.flush()
        r = subprocess.run([str(BOOTSET), f.name], capture_output=True, text=True, check=True)
    start = [ln.split(" ", 2)[2] for ln in r.stdout.splitlines() if ln.startswith("boot ")]
    files = closure(start + list(BOOT_FS), windows_fetch(ntfs), peinfo_imports)
    files[hive_real.split("/", 1)[1]] = hive
    return files


class Fuse:
    """A `qemu-storage-daemon` FUSE export of block-device args, as a file."""

    def __init__(self, args: list[str], mountpoint: Path, writable: bool):
        mountpoint.touch()
        node = args[-1].split("node-name=")[1].split(",")[0]
        self.proc = subprocess.Popen(
            ["qemu-storage-daemon", *args, "--export",
             f"fuse,id=e,node-name={node},mountpoint={mountpoint},"
             f"writable={'on' if writable else 'off'}"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        winpe.wait_fuse(self.proc, mountpoint)

    def close(self):
        winpe._stop_fuse(self.proc)


def build_image(out: Path, *, install: Path, kernel_variant: str = "os",
                cmdline: str = "") -> Path:
    """Write `out`: a qcow2 overlay of `install` whose ESP holds nkload, the
    kernel and the install's boot bundle."""
    for tool in (BOOTSET, PEINFO):
        if not tool.exists():
            subprocess.run(["cargo", "build", "-q", "-p", tool.name], check=True, cwd=ROOT)
    loader, kernel = mkesp.binaries("x86_64", kernel_variant)
    for path in (loader, kernel):
        if not path.exists():
            raise FileNotFoundError(f"missing NK binary: {path} (build it first)")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.unlink(missing_ok=True)
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2",
                    "-b", str(install.resolve()), str(out)], check=True)
    with tempfile.TemporaryDirectory(prefix="nk-win10-", dir=out.parent) as td:
        td = Path(td)
        raw = td / "disk.raw"
        disk = Fuse(["--blockdev", f"file,node-name=f,filename={out}",
                     "--blockdev", "qcow2,node-name=q,file=f"], raw, writable=True)
        try:
            with open(raw, "rb") as f:
                def read(off, n):
                    f.seek(off)
                    return f.read(n)
                esp_off, ntfs_off = find_layout(read)
            vol = td / "ntfs.raw"
            part = Fuse(["--blockdev", f"file,node-name=r,filename={raw},read-only=on",
                         "--blockdev", f"raw,node-name=p,file=r,offset={ntfs_off},read-only=on"],
                        vol, writable=False)
            try:
                files = read_bundle(Ntfs(vol))
            finally:
                part.close()
            tree = td / "tree"
            for rel, data in files.items():
                dst = tree / "Windows" / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(data)
            (td / "cmdline.txt").write_bytes(cmdline.encode("ascii"))
            esp = f"{raw}@@{esp_off}"
            for d in ("EFI/BOOT", "NK", BUNDLE):
                winpe._mmd_p(esp, d)
            winpe._mtools("mcopy", "-i", esp, "-o", str(loader), "::EFI/BOOT/BOOTX64.EFI")
            winpe._mtools("mcopy", "-i", esp, "-o", str(kernel), "::NK/nkkrnl.exe")
            winpe._mtools("mcopy", "-i", esp, "-o", str(td / "cmdline.txt"), "::NK/cmdline.txt")
            winpe._mtools("mcopy", "-i", esp, "-o", "-s", str(tree / "Windows"), f"::{BUNDLE}/")
        finally:
            disk.close()
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("out", type=Path)
    ap.add_argument("--install", type=Path)
    ap.add_argument("--kernel", default="os")
    ap.add_argument("--cmdline", default="")
    a = ap.parse_args()
    install = find_install(a.install)
    if install is None:
        print("win10: no installed Windows 10 image (see tools/oracle.py)", file=sys.stderr)
        return 1
    build_image(a.out, install=install, kernel_variant=a.kernel, cmdline=a.cmdline)
    print(a.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
