"""A data disk holding a FAT32 volume, and the check of it after a boot.

The disk is a raw 64 MiB image with one partition, in an MBR or a GPT
(`LAYOUTS`), at sector 2048 and 126976 sectors long. The volume is
FAT32 with one sector a cluster, which gives it more clusters than FAT16
can count, and holds the files of `FILES`, written by mtools: a nested
one, an empty one and one with a long name among them. Every
identifier is fixed (the disk's signature or GUID, the partition's GUID,
the volume's serial), so a boot sees the same disk each time.

After the boot the image is checked with the host's tools: fsck.fat
finds the volume clean, and the files are what they were. Microsoft's
volume drivers find the partition and NK's tests read it, but nothing
writes it yet: "fat-unchanged" is the one check.

doc/TESTING.md states these numbers; the kernel's volume tests rely on
them.
"""

import hashlib
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

import datadisk
import extract_winvm_data
import mkesp

MIB = 64
DUAL_MIB = 128
GUI_MIB = 256
START = 2048            # the first partition's first sector
LENGTH = 126976         # its sectors: 62 MiB, clear of a GPT's backup
GUI_LENGTH = 520192     # 254 MiB for full Phase 10 GUI + DWM + Fonts + WinSxS closure
START2 = START + LENGTH # second partition's first sector (for two-partition disks)
LENGTH2 = 126976        # second partition's sectors: 62 MiB
SIGNATURE = 0x4E4B0001  # the MBR's disk signature
DISK_GUID = "4E4B0000-0000-4000-8000-000000000001"
PARTITION_GUID = "4E4B0000-0000-4000-8000-000000000002"
PARTITION2_GUID = "4E4B0000-0000-4000-8000-000000000003"
BASIC_DATA = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"
SERIAL = "4e4b0002"
SERIAL2 = "4e4b0003"
LABEL = "NKVOL"
LABEL2 = "NKDATA2"

LAYOUTS = {
    "fat32-mbr": f"label: dos\nlabel-id: {SIGNATURE:#x}\nstart={START}, size={LENGTH}, type=c\n",
    "fat32-gpt": (f"label: gpt\nlabel-id: {DISK_GUID}\nstart={START}, size={LENGTH}, "
                  f"type={BASIC_DATA}, uuid={PARTITION_GUID}, name=\"NKDATA\"\n"),
    "fat32-sys-gpt": (f"label: gpt\nlabel-id: {DISK_GUID}\nstart={START}, size={LENGTH}, "
                      f"type={BASIC_DATA}, uuid={PARTITION_GUID}, name=\"NKSYS\"\n"),
    "fat32-smss-gpt": (f"label: gpt\nlabel-id: {DISK_GUID}\nstart={START}, size={LENGTH}, "
                       f"type={BASIC_DATA}, uuid={PARTITION_GUID}, name=\"NKSYS\"\n"),
    "fat32-win32-gpt": (f"label: gpt\nlabel-id: {DISK_GUID}\nstart={START}, size={LENGTH}, "
                        f"type={BASIC_DATA}, uuid={PARTITION_GUID}, name=\"NKSYS\"\n"),
    "fat32-winsock-gpt": (f"label: gpt\nlabel-id: {DISK_GUID}\nstart={START}, size={LENGTH}, "
                          f"type={BASIC_DATA}, uuid={PARTITION_GUID}, name=\"NKSYS\"\n"),
    "fat32-display-gpt": (f"label: gpt\nlabel-id: {DISK_GUID}\nstart={START}, size={LENGTH}, "
                          f"type={BASIC_DATA}, uuid={PARTITION_GUID}, name=\"NKSYS\"\n"),
    "fat32-gui-gpt": (f"label: gpt\nlabel-id: {DISK_GUID}\nstart={START}, size={GUI_LENGTH}, "
                      f"type={BASIC_DATA}, uuid={PARTITION_GUID}, name=\"NKSYS\"\n"),
    "fat32-console-gpt": (f"label: gpt\nlabel-id: {DISK_GUID}\nstart={START}, size={GUI_LENGTH}, "
                          f"type={BASIC_DATA}, uuid={PARTITION_GUID}, name=\"NKSYS\"\n"),
    "fat32-autochk-dirty-gpt": (
        f"label: gpt\nlabel-id: {DISK_GUID}\n"
        f"start={START}, size={LENGTH}, type={BASIC_DATA}, uuid={PARTITION_GUID}, name=\"NKSYS\"\n"
        f"start={START2}, size={LENGTH2}, type={BASIC_DATA}, uuid={PARTITION2_GUID}, name=\"NKDATA2\"\n"
    ),
}

# What a scenario's `disk_expect` may name for such a disk.
CHECKS = {
    "fat-unchanged",
    "fat-written",
    "fat-lazy",
    "fat-pagefile",
    "fat-fsrtl",
    "fat-clfs-ktm",
    "sys-clean",
    "autochk-dirty",
    "smss-hive",
    "win32-cmd",
    "win32-gui",
    "win32-console",
}


def pattern(length):
    """`length` bytes of the data disk's original pattern: a misplaced
    cluster of a file shows."""
    whole = (length + datadisk.SECTOR - 1) // datadisk.SECTOR
    return datadisk.sectors(0, whole, datadisk.ORIGINAL)[:length]


# The files of the volume: path (`/` between names) and contents.
FILES = {
    "HELLO.TXT": b"NK reads FAT\r\n",
    "PATTERN.BIN": pattern(3 * datadisk.SECTOR + 100),
    "DIR1/NESTED.TXT": b"nested\r\n",
    "Long File Name.txt": b"a name longer than 8.3\r\n",
    "EMPTY.TXT": b"",
}


# What the kernel's fat.write test leaves (kernel/selftest/fat.rs): a new
# file written from 192 KiB to 392 KiB over a hole of zeros, 1 KiB at
# 300 KiB written again with 0xEE, cut to 350 KiB; EMPTY.TXT renamed;
# HELLO.TXT deleted.
WRITE_FROM, WRITE_TO = 192 * 1024, 392 * 1024
OVERWRITE_AT, OVERWRITE = 300 * 1024, 1024
CUT_TO = 350 * 1024
# What fat.lazy leaves: a new file of the same pattern, never flushed.
LAZY_LENGTH = 100 * 1024


def written_file():
    """NKWRITE.BIN's bytes as fat.write leaves them."""
    data = bytearray(CUT_TO)
    for at in range(WRITE_FROM, CUT_TO):
        data[at] = (at * 7 + 3) % 251
    data[OVERWRITE_AT:OVERWRITE_AT + OVERWRITE] = b"\xee" * OVERWRITE
    return bytes(data)


def expected(expect):
    """The files the volume must hold after a boot checked as `expect`."""
    if expect == "fat-unchanged":
        return dict(FILES)
    if expect == "fat-lazy":
        files = dict(FILES)
        files["LAZY.BIN"] = bytes((at * 7 + 3) % 251 for at in range(LAZY_LENGTH))
        return files
    files = {name: data for name, data in FILES.items() if name not in ("HELLO.TXT", "EMPTY.TXT")}
    files["RENAMED.TXT"] = FILES["EMPTY.TXT"]
    files["NKWRITE.BIN"] = written_file()
    return files


def _mtools(*args, data=None):
    env = dict(os.environ, MTOOLS_SKIP_CHECK="1")
    return subprocess.run(args, input=data, capture_output=True, check=True, env=env).stdout


def _volume(path, start=START):
    return f"{path}@@{start * datadisk.SECTOR}"


def _populate_files(path, volume, files):
    for name in sorted(files):
        parts = name.split("/")
        for depth in range(1, len(parts)):
            directory = "::" + "/".join(parts[:depth])
            if subprocess.run(["mdir", "-i", volume, directory], capture_output=True,
                              env=dict(os.environ, MTOOLS_SKIP_CHECK="1")).returncode != 0:
                _mtools("mmd", "-i", volume, directory)
        with tempfile.NamedTemporaryFile(dir=Path(path).parent) as f:
            f.write(files[name])
            f.flush()
            _mtools("mcopy", "-i", volume, f.name, "::" + name)


WIN32_SYSTEM32_FIXTURES = (
    ("csrss.exe", "csrss"),
    ("csrsrv.dll", "csrsrv"),
    ("basesrv.dll", "basesrv"),
    ("sxssrv.dll", "sxssrv"),
    ("sxs.dll", "sxs"),
    ("kernelbase.dll", "kernelbase"),
    ("kernel32.dll", "kernel32"),
    ("msvcrt.dll", "msvcrt"),
    ("ucrtbase.dll", "ucrtbase"),
    ("rpcrt4.dll", "rpcrt4"),
    ("combase.dll", "combase"),
    ("cmd.exe", "cmd"),
    ("cmdext.dll", "cmdext"),
    ("sechost.dll", "sechost"),
    ("msvcp_win.dll", "msvcp_win"),
    ("bcrypt.dll", "bcrypt"),
    ("bcryptprimitives.dll", "bcryptprimitives"),
    ("cryptbase.dll", "cryptbase"),
    ("advapi32.dll", "advapi32"),
)

WINSOCK_SYSTEM32_FIXTURES = (
    ("ws2_32.dll", "ws2_32"),
    ("mswsock.dll", "mswsock"),
    ("wshtcpip.dll", "wshtcpip"),
    ("wship6.dll", "wship6"),
    ("nsi.dll", "nsi"),
    ("winnsi.dll", "winnsi"),
    ("dnsapi.dll", "dnsapi"),
    ("iphlpapi.dll", "iphlpapi"),
    ("dhcpcsvc.dll", "dhcpcsvc"),
    ("dhcpcsvc6.dll", "dhcpcsvc6"),
    ("sspicli.dll", "sspicli"),
    ("ipconfig.exe", "ipconfig"),
    ("route.exe", "route"),
    ("nslookup.exe", "nslookup"),
)

WIN32K_SYSTEM32_FIXTURES = (
    ("win32k.sys", "win32k"),
    ("win32kbase.sys", "win32kbase"),
    ("win32kfull.sys", "win32kfull"),
)

GUI_SYSTEM32_FIXTURES = (
    ("actxprxy.dll", "actxprxy"),
    ("apphelp.dll", "apphelp"),
    ("avrt.dll", "avrt"),
    ("cabinet.dll", "cabinet"),
    ("cfgmgr32.dll", "cfgmgr32"),
    ("clbcatq.dll", "clbcatq"),
    ("coloradapterclient.dll", "coloradapterclient"),
    ("comctl32.dll", "comctl32"),
    ("conhost.exe", "conhost"),
    ("coremessaging.dll", "coremessaging"),
    ("coreuicomponents.dll", "coreuicomponents"),
    ("crypt32.dll", "crypt32"),
    ("cryptsp.dll", "cryptsp"),
    ("d2d1.dll", "d2d1"),
    ("d3d10warp.dll", "d3d10warp"),
    ("d3d11.dll", "d3d11"),
    ("d3dcompiler_47.dll", "d3dcompiler_47"),
    ("dcomp.dll", "dcomp"),
    ("dispbroker.desktop.dll", "dispbroker_desktop"),
    ("dispbroker.dll", "dispbroker"),
    ("dpapi.dll", "dpapi"),
    ("dsreg.dll", "dsreg"),
    ("dwm.exe", "dwm"),
    ("dwmapi.dll", "dwmapi"),
    ("dwmcore.dll", "dwmcore"),
    ("dwmghost.dll", "dwmghost"),
    ("dwminit.dll", "dwminit"),
    ("dwmredir.dll", "dwmredir"),
    ("dxcore.dll", "dxcore"),
    ("dxgi.dll", "dxgi"),
    ("firewallapi.dll", "firewallapi"),
    ("fontdrvhost.exe", "fontdrvhost"),
    ("fwbase.dll", "fwbase"),
    ("gameinput.dll", "gameinput"),
    ("gdi32.dll", "gdi32"),
    ("gdi32full.dll", "gdi32full"),
    ("gpapi.dll", "gpapi"),
    ("hid.dll", "hid"),
    ("imagehlp.dll", "imagehlp"),
    ("imm32.dll", "imm32"),
    ("ism.dll", "ism"),
    ("kernel.appcore.dll", "kernel_appcore"),
    ("mpr.dll", "mpr"),
    ("msasn1.dll", "msasn1"),
    ("mscms.dll", "mscms"),
    ("msctf.dll", "msctf"),
    ("msvcp110_win.dll", "msvcp110_win"),
    ("ninput.dll", "ninput"),
    ("ntmarta.dll", "ntmarta"),
    ("oleaut32.dll", "oleaut32"),
    ("onecoreuapcommonproxystub.dll", "onecoreuapcommonproxystub"),
    ("powrprof.dll", "powrprof"),
    ("profapi.dll", "profapi"),
    ("profext.dll", "profext"),
    ("propsys.dll", "propsys"),
    ("rsaenh.dll", "rsaenh"),
    ("shcore.dll", "shcore"),
    ("shell32.dll", "shell32"),
    ("sspicli.dll", "sspicli"),
    ("textinputframework.dll", "textinputframework"),
    ("textshaping.dll", "textshaping"),
    ("twinapi.appcore.dll", "twinapi_appcore"),
    ("udwm.dll", "udwm"),
    ("uianimation.dll", "uianimation"),
    ("umpdc.dll", "umpdc"),
    ("user32.dll", "user32"),
    ("userenv.dll", "userenv"),
    ("usermgrcli.dll", "usermgrcli"),
    ("uxtheme.dll", "uxtheme"),
    ("win32u.dll", "win32u"),
    ("windowmanagementapi.dll", "windowmanagementapi"),
    ("windows.gaming.input.dll", "windows_gaming_input"),
    ("windows.graphics.dll", "windows_graphics"),
    ("windowscodecs.dll", "windowscodecs"),
    ("winlogon.exe", "winlogon"),
    ("winsrv.dll", "winsrv"),
    ("winsrvext.dll", "winsrvext"),
    ("wintrust.dll", "wintrust"),
    ("wintypes.dll", "wintypes"),
    ("wtsapi32.dll", "wtsapi32"),
    ("xmllite.dll", "xmllite"),
)

COMCTL_V6_DIR = "amd64_microsoft.windows.common-controls_6595b64144ccf1df_6.0.19041.1110_none_60b5254171f9507e"


def _collect_system32_plan(
    include_smss=False,
    include_win32=False,
    include_winsock=False,
    include_win32k=False,
    include_gui=False,
    include_console=False,
):
    """Return `(dirs, copies)` for staging `\\Windows\\...` onto a FAT32 volume."""
    dirs = ["::Windows", "::Windows/System32"]
    copies = [  # (src_path, dst_mtools_path)
        (mkesp.user_fixture("ntdll"), "::Windows/System32/ntdll.dll"),
        (mkesp.user_fixture("autochk"), "::Windows/System32/autochk.exe"),
        (
            mkesp.ROOT / "target" / "x86_64-unknown-uefi" / "release" / "nkt.efi",
            "::Windows/System32/nkt.exe",
        ),
    ]
    gui_like = include_gui or include_console
    win32_like = include_win32 or include_winsock or gui_like
    if include_smss or win32_like:
        copies.append((mkesp.user_fixture("smss"), "::Windows/System32/smss.exe"))
    if win32_like:
        for dst_name, fx_name in WIN32_SYSTEM32_FIXTURES:
            copies.append((mkesp.user_fixture(fx_name), f"::Windows/System32/{dst_name}"))
    if include_winsock or gui_like:
        for dst_name, fx_name in WINSOCK_SYSTEM32_FIXTURES:
            copies.append((mkesp.user_fixture(fx_name), f"::Windows/System32/{dst_name}"))
    if gui_like:
        for dst_name, fx_name in GUI_SYSTEM32_FIXTURES:
            copies.append((mkesp.user_fixture(fx_name), f"::Windows/System32/{dst_name}"))
        copies.append((mkesp.kernel_fixture("cdd"), "::Windows/System32/cdd.dll"))
        copies.append((mkesp.user_fixture("kbdus"), "::Windows/System32/kbdus.dll"))
        if include_console:
            nkcon = mkesp.ROOT / "target" / "x86_64-unknown-uefi" / "release" / "nkcon.efi"
            copies.append((nkcon, "::Windows/System32/nkcon.exe"))
            copies.append((nkcon, "::Windows/System32/wininit.exe"))
        else:
            nkgui = mkesp.ROOT / "target" / "x86_64-unknown-uefi" / "release" / "nkgui.efi"
            copies.append((nkgui, "::Windows/System32/nkgui.exe"))
            copies.append((nkgui, "::Windows/System32/wininit.exe"))
    elif include_winsock:
        copies.append(
            (
                mkesp.ROOT / "target" / "x86_64-unknown-uefi" / "release" / "nkws.efi",
                "::Windows/System32/wininit.exe",
            )
        )
    elif include_win32:
        copies.append(
            (
                mkesp.ROOT / "target" / "x86_64-unknown-uefi" / "release" / "nkwin.efi",
                "::Windows/System32/wininit.exe",
            )
        )
    if include_win32k or gui_like:
        for dst_name, fx_name in WIN32K_SYSTEM32_FIXTURES:
            copies.append((mkesp.kernel_fixture(fx_name), f"::Windows/System32/{dst_name}"))
        dirs.append("::Windows/System32/drivers")
        copies.append((mkesp.kernel_fixture("condrv"), "::Windows/System32/drivers/condrv.sys"))
        if gui_like:
            for drv_name, fx_name in (
                ("dxgmms1.sys", "dxgmms1"),
                ("dxgmms2.sys", "dxgmms2"),
                ("hidparse.sys", "hidparse"),
            ):
                copies.append((mkesp.kernel_fixture(fx_name), f"::Windows/System32/drivers/{drv_name}"))
    if include_smss or win32_like:
        dirs.append("::Windows/System32/Config")
        hive_path, _ = mkesp.hive()
        copies.append((hive_path, "::Windows/System32/Config/SYSTEM"))
    if win32_like:
        dirs.extend(["::Windows/WinSxS", "::Windows/WinSxS/Manifests"])
        extracted = extract_winvm_data.ensure_extracted()
        if "en-US/cmd.exe.mui" in extracted:
            dirs.append("::Windows/System32/en-US")
            copies.append((extracted["en-US/cmd.exe.mui"], "::Windows/System32/en-US/cmd.exe.mui"))
        if include_winsock or gui_like:
            for mui in ("en-US/ipconfig.exe.mui", "en-US/route.exe.mui", "en-US/nslookup.exe.mui"):
                if mui in extracted:
                    if "::Windows/System32/en-US" not in dirs:
                        dirs.append("::Windows/System32/en-US")
                    copies.append((extracted[mui], f"::Windows/System32/{mui}"))
        if "locale.nls" in extracted:
            copies.append((extracted["locale.nls"], "::Windows/System32/locale.nls"))
        if "SortDefault.nls" in extracted:
            dirs.extend(["::Windows/Globalization", "::Windows/Globalization/Sorting"])
            copies.append(
                (
                    extracted["SortDefault.nls"],
                    "::Windows/Globalization/Sorting/SortDefault.nls",
                )
            )
        if gui_like:
            dirs.extend(["::Windows/Fonts", f"::Windows/WinSxS/{COMCTL_V6_DIR}"])
            copies.append(
                (
                    mkesp.user_fixture("comctl32_v6"),
                    f"::Windows/WinSxS/{COMCTL_V6_DIR}/comctl32.dll",
                )
            )
            for rel, p in sorted(extracted.items()):
                if rel.startswith("Fonts/"):
                    copies.append((p, f"::Windows/{rel}"))
                elif rel.startswith("WinSxS/Manifests/"):
                    copies.append((p, f"::Windows/{rel}"))
                elif rel.startswith("en-US/") and rel != "en-US/cmd.exe.mui":
                    if "::Windows/System32/en-US" not in dirs:
                        dirs.append("::Windows/System32/en-US")
                    copies.append((p, f"::Windows/System32/{rel}"))
    # Filter to existing source files, deduplicating target paths.
    seen = set()
    final_copies = []
    for src, dst in copies:
        if src is not None and src.exists() and dst.lower() not in seen:
            seen.add(dst.lower())
            final_copies.append((src, dst))
    return dirs, final_copies


def _stage_system32(volume, dirs, copies):
    for d in dirs:
        _mtools("mmd", "-i", volume, d)
    # Batch mcopy by target directory to minimize subprocess overhead.
    by_dir = {}
    for src, dst in copies:
        parent, fname = dst.rsplit("/", 1)
        by_dir.setdefault(parent, []).append((src, fname))
    for parent, items in by_dir.items():
        # Files whose source basename matches target basename can be copied in one batch.
        same_name = [str(src) for src, fname in items if src.name == fname]
        if same_name:
            _mtools("mcopy", "-i", volume, *same_name, parent + "/")
        for src, fname in items:
            if src.name != fname:
                _mtools("mcopy", "-i", volume, str(src), f"{parent}/{fname}")


def corrupt_fat32_partition(path, start=START2):
    """Deliberately corrupt a FAT32 partition in-place: clear the clean-shutdown
    bit (bit 27 of FAT[1]) and link a 2-cluster orphan chain in both FAT copies
    with no directory entry referencing it, so `fsck.fat -n` reports damage and
    `autochk.exe` must repair it."""
    base = start * datadisk.SECTOR
    with open(path, "r+b") as f:
        f.seek(base)
        bpb = f.read(512)
        bytes_per_sector = struct.unpack_from("<H", bpb, 11)[0]
        reserved = struct.unpack_from("<H", bpb, 14)[0]
        num_fats = bpb[16]
        fat_sectors = struct.unpack_from("<I", bpb, 36)[0]
        fat_bytes = fat_sectors * bytes_per_sector

        # Set Windows fastfat.sys's boot-sector dirty flag (BS_Reserved1 / CurrentHead
        # bit 0 at offset 0x41) AND clear FAT[1] ClnShutBitMask (bit 27).
        bpb_mut = bytearray(bpb)
        bpb_mut[0x41] |= 0x01
        f.seek(base)
        f.write(bpb_mut)

        # Read FAT 0, clear ClnShutBitMask (0x0800_0000) in entry 1, and find
        # two free clusters to link into an orphaned chain.
        fat0_off = base + reserved * bytes_per_sector
        f.seek(fat0_off)
        fat = bytearray(f.read(fat_bytes))

        entry1 = struct.unpack_from("<I", fat, 4)[0]
        struct.pack_into("<I", fat, 4, entry1 & ~0x0800_0000)

        free = []
        for clus in range(16, min(len(fat) // 4, 4096)):
            val = struct.unpack_from("<I", fat, clus * 4)[0] & 0x0FFF_FFFF
            if val == 0:
                free.append(clus)
                if len(free) == 2:
                    break
        assert len(free) == 2, "FAT32 volume has fewer than 2 free clusters"
        c0, c1 = free
        struct.pack_into("<I", fat, c0 * 4, c1)
        struct.pack_into("<I", fat, c1 * 4, 0x0FFF_FFFF)

        for fat_idx in range(num_fats):
            f.seek(base + (reserved + fat_idx * fat_sectors) * bytes_per_sector)
            f.write(fat)


DISK_CACHE_DIR = mkesp.ROOT / "target" / "qemu" / ".disk-cache"


def _fast_copy(src: Path, dst: Path):
    """Copy `src` to `dst`, preferring CoW reflink when the host FS supports it."""
    res = subprocess.run(
        ["cp", "--reflink=auto", str(src), str(dst)],
        capture_output=True,
    )
    if res.returncode != 0:
        shutil.copyfile(src, dst)


def _plan_fingerprint(layout, dirs, copies):
    h = hashlib.sha256()
    h.update(f"v1|{layout}|{LAYOUTS[layout]}".encode())
    for d in dirs:
        h.update(f"D:{d}\n".encode())
    for src, dst in copies:
        st = src.stat()
        h.update(f"F:{dst}|{src}|{st.st_size}|{st.st_mtime_ns}\n".encode())
    return h.hexdigest()[:16]


def create(path, layout):
    """Write the image for `layout` (a key of LAYOUTS), caching identical
    staged templates under `target/qemu/.disk-cache/`."""
    dual = layout == "fat32-autochk-dirty-gpt"
    gui = layout == "fat32-gui-gpt"
    console = layout == "fat32-console-gpt"
    gui_size = gui or console
    size_mib = GUI_MIB if gui_size else (DUAL_MIB if dual else MIB)
    part_len = GUI_LENGTH if gui_size else LENGTH
    spc = "8" if gui_size else "1"
    has_sys = layout in (
        "fat32-sys-gpt",
        "fat32-smss-gpt",
        "fat32-win32-gpt",
        "fat32-winsock-gpt",
        "fat32-display-gpt",
        "fat32-gui-gpt",
        "fat32-console-gpt",
        "fat32-autochk-dirty-gpt",
    )
    dirs, copies = (
        _collect_system32_plan(
            include_smss=(layout == "fat32-smss-gpt"),
            include_win32=(layout == "fat32-win32-gpt"),
            include_winsock=(layout == "fat32-winsock-gpt"),
            include_win32k=(layout == "fat32-display-gpt"),
            include_gui=gui,
            include_console=console,
        )
        if has_sys
        else ([], [])
    )

    cache_path = None
    if has_sys:
        DISK_CACHE_DIR.mkdir(parents=True, exist_ok=True)
        fp = _plan_fingerprint(layout, dirs, copies)
        cache_path = DISK_CACHE_DIR / f"{layout}-{fp}.img"
        if cache_path.exists():
            _fast_copy(cache_path, Path(path))
            return

    build_target = (
        Path(tempfile.mktemp(dir=DISK_CACHE_DIR, prefix=f".tmp-{layout}-"))
        if cache_path is not None
        else Path(path)
    )
    try:
        with open(build_target, "wb") as f:
            f.truncate(size_mib << 20)
        subprocess.run(
            ["sfdisk", "-q", str(build_target)],
            input=LAYOUTS[layout].encode(),
            capture_output=True,
            check=True,
        )
        volume = _volume(build_target, START)
        _mtools(
            "mformat", "-i", volume, "-F", "-c", spc, "-T", str(part_len),
            "-H", str(START), "-v", LABEL, "-N", SERIAL, "::",
        )
        _populate_files(build_target, volume, FILES)
        if has_sys:
            _stage_system32(volume, dirs, copies)
        if dual:
            vol2 = _volume(build_target, START2)
            _mtools(
                "mformat", "-i", vol2, "-F", "-c", "1", "-T", str(LENGTH2),
                "-H", str(START2), "-v", LABEL2, "-N", SERIAL2, "::",
            )
            _populate_files(build_target, vol2, {"DATA.TXT": b"second FAT32 volume\r\n"})
            corrupt_fat32_partition(build_target, START2)
        if cache_path is not None:
            os.replace(build_target, cache_path)
            _fast_copy(cache_path, Path(path))
    except BaseException:
        if cache_path is not None and build_target.exists():
            build_target.unlink(missing_ok=True)
        raise


def _fsck_partition(path, start, length, label):
    with tempfile.TemporaryDirectory(dir=Path(path).parent) as scratch:
        part = Path(scratch) / "volume.img"
        with open(path, "rb") as src, open(part, "wb") as dst:
            src.seek(start * datadisk.SECTOR)
            dst.write(src.read(length * datadisk.SECTOR))
        fsck = subprocess.run(["fsck.fat", "-n", str(part)], capture_output=True, text=True)
        if fsck.returncode != 0:
            last = (fsck.stdout.strip().splitlines() or ["(no output)"])[-1]
            return f"FAT disk ({label}): fsck.fat finds the volume damaged: {last}"
    return None


MARVIN32_SEED = 0x82EF_4D88_7A4E_55C5


def _regf_checksum(block: bytes) -> int:
    words = struct.unpack_from("<127I", block, 0)
    xor_sum = 0
    for w in words:
        xor_sum ^= w
    if xor_sum == 0:
        return 1
    if xor_sum == 0xFFFF_FFFF:
        return 0xFFFF_FFFE
    return xor_sum


def _marvin32(data: bytes, seed: int = MARVIN32_SEED) -> int:
    lo = seed & 0xFFFF_FFFF
    hi = (seed >> 32) & 0xFFFF_FFFF

    def mix(p: int, q: int) -> tuple[int, int]:
        q ^= p
        p = ((p << 20) | (p >> 12)) & 0xFFFF_FFFF
        p = (p + q) & 0xFFFF_FFFF
        q = ((q << 9) | (q >> 23)) & 0xFFFF_FFFF
        q ^= p
        p = ((p << 27) | (p >> 5)) & 0xFFFF_FFFF
        p = (p + q) & 0xFFFF_FFFF
        q = ((q << 19) | (q >> 13)) & 0xFFFF_FFFF
        return p, q

    full = len(data) & ~3
    for off in range(0, full, 4):
        lo = (lo + struct.unpack_from("<I", data, off)[0]) & 0xFFFF_FFFF
        lo, hi = mix(lo, hi)

    tail = data[full:]
    if len(tail) == 0:
        final_word = 0x0000_0080
    elif len(tail) == 1:
        final_word = 0x0000_8000 | tail[0]
    elif len(tail) == 2:
        final_word = 0x0080_0000 | tail[0] | (tail[1] << 8)
    else:
        final_word = 0x8000_0000 | tail[0] | (tail[1] << 8) | (tail[2] << 16)

    lo = (lo + final_word) & 0xFFFF_FFFF
    lo, hi = mix(lo, hi)
    lo, hi = mix(lo, hi)
    return lo | (hi << 32)


def verify_hvle_log(log_bytes: bytes) -> bool:
    """Return True iff `log_bytes` is a valid Windows 10 HvLE transaction log
    with valid base-block checksum, entry framing, and Marvin32 Hash1/Hash2."""
    if len(log_bytes) < 1024 or log_bytes[:4] != b"regf":
        return False
    seq1, seq2 = struct.unpack_from("<II", log_bytes, 4)
    if seq1 == 0 or seq1 != seq2:
        return False
    if struct.unpack_from("<I", log_bytes, 0x1C)[0] != 6:
        return False
    if struct.unpack_from("<I", log_bytes, 0x1FC)[0] != _regf_checksum(log_bytes[:512]):
        return False
    entry = log_bytes[512:]
    if len(entry) < 512 or entry[:4] != b"HvLE":
        return False
    size, _flags, seq_num, bins_size, dirty_count = struct.unpack_from("<IIIII", entry, 4)
    if (
        size < 40
        or (size % 512) != 0
        or size > len(entry)
        or seq_num == 0
        or bins_size == 0
        or (bins_size % 4096) != 0
    ):
        return False
    hash1, hash2 = struct.unpack_from("<QQ", entry, 24)
    if hash1 != _marvin32(entry[40:size]) or hash2 != _marvin32(entry[:32]):
        return False
    desc_end = 40 + dirty_count * 8
    if desc_end > size:
        return False
    payload_total = 0
    for i in range(dirty_count):
        off, length = struct.unpack_from("<II", entry, 40 + i * 8)
        if (off % 4096) != 0 or (length % 4096) != 0 or length == 0 or off + length > bins_size:
            return False
        payload_total += length
    return desc_end + payload_total <= size


def verify(path, expect, console_nonce=None):
    """Compare the image with `expect` (a member of CHECKS). Returns the
    problems found; none means it passed."""
    assert expect in CHECKS
    problems = []
    part_len = GUI_LENGTH if (Path(path).stat().st_size >> 20) >= GUI_MIB else LENGTH
    err = _fsck_partition(path, START, part_len, "part1")
    if err:
        problems.append(err)
        return problems
    if expect == "sys-clean":
        return problems
    if expect == "fat-fsrtl":
        volume = _volume(path)
        for fname in ("OPLOCK.TXT", "NOTIFYME.TXT"):
            try:
                _mtools("mdir", "-i", volume, f"::{fname}")
            except subprocess.CalledProcessError:
                problems.append(f"FAT disk: {fname} was not created by fat.fsrtl")
        return problems
    if expect == "fat-pagefile":
        volume = _volume(path)
        try:
            pf = _mtools("mtype", "-i", volume, "::PAGEFILE.SYS")
        except subprocess.CalledProcessError:
            problems.append("FAT disk: PAGEFILE.SYS was not created")
            return problems
        if not (4 * 1024 * 1024 <= len(pf) <= 8 * 1024 * 1024):
            problems.append(
                f"FAT disk: PAGEFILE.SYS length {len(pf)} not in [4 MiB, 8 MiB]"
            )
        elif not any(pf) or not any(pf[2 * 1024 * 1024:]):
            problems.append(
                "FAT disk: PAGEFILE.SYS has no swapped data past its 2 MiB minimum"
            )
        return problems
    if expect == "win32-gui":
        volume = _volume(path)
        extracted = extract_winvm_data.ensure_extracted()
        if "Fonts/consola.ttf" not in extracted or "en-US/winlogon.exe.mui" not in extracted:
            return problems
        try:
            data = _mtools("mtype", "-i", volume, "::nk/gui_log.txt")
        except subprocess.CalledProcessError:
            problems.append("FAT disk: nk/gui_log.txt was not written")
            return problems
        for needle in (
            b"WIN32-GUI-SESSION=1",
            b"WIN32-GUI-WNDPROC=OK",
            b"WIN32-GUI-NEST=OK",
            b"WIN32-GUI-JOB=OK",
            b"WIN32-GUI-ACTCTX-V6=OK",
            b"WIN32-GUI-ACTCTX-NEG=OK",
            b"WIN32-GUI-OK",
        ):
            if needle not in data:
                problems.append(f"FAT disk: nk/gui_log.txt missing {needle!r} (got {data!r})")
        return problems
    if expect == "win32-console":
        volume = _volume(path)
        extracted = extract_winvm_data.ensure_extracted()
        if (
            "Fonts/consola.ttf" not in extracted
            or "en-US/winlogon.exe.mui" not in extracted
            or "en-US/cmd.exe.mui" not in extracted
        ):
            return problems
        try:
            data = _mtools("mtype", "-i", volume, "::nk/con_log.txt")
        except subprocess.CalledProcessError:
            problems.append("FAT disk: nk/con_log.txt was not written")
            return problems
        for needle in (
            b"WIN32-CON-SESSION=1",
            b"WIN32-CON-EXIT=7",
            b"WIN32-CON-OK",
        ):
            if needle not in data:
                problems.append(f"FAT disk: nk/con_log.txt missing {needle!r} (got {data!r})")
        try:
            p10 = _mtools("mtype", "-i", volume, "::nk/p10.txt")
        except subprocess.CalledProcessError:
            problems.append("FAT disk: nk/p10.txt was not written by interactive cmd.exe")
            return problems
        want_disk = f"NKDISK_{console_nonce}".encode("ascii") if console_nonce else b"NKDISK_"
        if want_disk not in p10:
            problems.append(f"FAT disk: nk/p10.txt missing {want_disk!r} (got {p10!r})")
        return problems
    if expect == "fat-clfs-ktm":
        volume = _volume(path)
        for blf_name, min_cont_size, prefix in (
            ("KTM.BLF", 512 * 1024, "KTM"),
            ("MIXED.BLF", 1024 * 1024, "MIXED"),
        ):
            try:
                blf_bytes = _mtools("mtype", "-i", volume, f"::{blf_name}")
            except subprocess.CalledProcessError:
                problems.append(f"FAT disk: {blf_name} CLFS base log file was not written")
                continue
            if len(blf_bytes) < 64 * 1024 or not any(blf_bytes[:512]):
                problems.append(
                    f"FAT disk: {blf_name} is truncated or uninitialized ({len(blf_bytes)} bytes)"
                )
            elif blf_bytes[:4] == b"NKTM":
                problems.append(
                    f"FAT disk: {blf_name} has raw NKTM fallback header instead of CLFS BLF"
                )
            for idx in (0, 1):
                cname = f"{prefix}.cont{idx}"
                try:
                    cdata = _mtools("mtype", "-i", volume, f"::{cname}")
                except subprocess.CalledProcessError:
                    problems.append(f"FAT disk: CLFS container {cname} was not created")
                    continue
                if len(cdata) < min_cont_size:
                    problems.append(
                        f"FAT disk: CLFS container {cname} length {len(cdata)} < {min_cont_size}"
                    )
        return problems
    if expect == "smss-hive":
        volume = _volume(path)
        try:
            sys_hiv = _mtools("mtype", "-i", volume, "::Windows/System32/Config/SYSTEM")
        except subprocess.CalledProcessError:
            problems.append("FAT disk: Windows/System32/Config/SYSTEM is absent")
            return problems
        if len(sys_hiv) < 8192 or sys_hiv[:4] != b"regf":
            problems.append("FAT disk: SYSTEM hive is truncated or missing regf signature")
            return problems
        xor_sum = _regf_checksum(sys_hiv[:512])
        stored_sum = struct.unpack_from("<I", sys_hiv, 0x1FC)[0]
        seq1, seq2 = struct.unpack_from("<II", sys_hiv, 4)
        if stored_sum != xor_sum:
            problems.append(f"FAT disk: SYSTEM hive bad checksum ({stored_sum:#x} != {xor_sum:#x})")
        if seq1 != seq2 or seq1 < 2:
            problems.append(f"FAT disk: SYSTEM hive was not cleanly flushed (seq1={seq1}, seq2={seq2})")
        # Verify at least one Windows 10 HvLE transaction log (.LOG1 or .LOG2)
        # exists and passes base-block checksum + Marvin32 Hash1/Hash2 checks.
        found_hvle = False
        for log_name in ("SYSTEM.LOG1", "SYSTEM.LOG2"):
            try:
                log_bytes = _mtools("mtype", "-i", volume, f"::Windows/System32/Config/{log_name}")
            except subprocess.CalledProcessError:
                continue
            if verify_hvle_log(log_bytes):
                found_hvle = True
                break
        if not found_hvle:
            problems.append("FAT disk: no valid Windows 10 HvLE .LOG1/.LOG2 transaction log written")
        for marker, expect_txt in (
            ("SMSS_BOOTEXEC.TXT", b"BOOTEXEC-OK"),
            ("SMSS_SUBSYS.TXT", b"SUBSYS-OK"),
        ):
            try:
                data = _mtools("mtype", "-i", volume, f"::{marker}")
            except subprocess.CalledProcessError:
                problems.append(f"FAT disk: {marker} was not written")
                continue
            if expect_txt not in data:
                problems.append(f"FAT disk: {marker} missing {expect_txt!r} (got {data!r})")
        return problems
    if expect == "win32-cmd":
        volume = _volume(path)
        extracted = extract_winvm_data.ensure_extracted()
        if "en-US/cmd.exe.mui" not in extracted:
            # Extracted WinVM data absent (e.g. CI without local WinVM): kernel
            # test SKIPs cleanly, so only require fsck cleanliness.
            return problems
        want_banner = b"Microsoft Windows [Version 10.0.19045.2006]"
        for rel, needle in (
            ("nk/ver.txt", want_banner),
            ("nk/a.txt", b"nk_phase9"),
            ("nk/dir.txt", b"a.txt"),
            ("nk/type.txt", b"nk_phase9"),
            ("nk/child.txt", want_banner),
            ("nk/win32_log.txt", b"WIN32-CMD-OK"),
        ):
            try:
                data = _mtools("mtype", "-i", volume, f"::{rel}")
            except subprocess.CalledProcessError:
                problems.append(f"FAT disk: {rel} was not written")
                continue
            hay = data.lower() if rel == "nk/dir.txt" else data
            if needle not in hay:
                problems.append(f"FAT disk: {rel} missing {needle!r} (got {data!r})")
        return problems
    if expect == "autochk-dirty":
        err2 = _fsck_partition(path, START2, LENGTH2, "part2")
        if err2:
            problems.append(err2)
            return problems
        # Check that autochk.exe wrote a non-empty BOOTEX.LOG on partition 2 (or 1).
        bootex = b""
        for start in (START2, START):
            try:
                bootex = _mtools("mtype", "-i", _volume(path, start), "::BOOTEX.LOG")
                if bootex:
                    break
            except subprocess.CalledProcessError:
                continue
        if not bootex:
            problems.append("FAT disk: BOOTEX.LOG is absent or empty after autochk repair")
        return problems
    volume = _volume(path)
    files = expected(expect)
    for name, want in sorted(files.items()):
        try:
            got = _mtools("mtype", "-i", volume, "::" + name)
        except subprocess.CalledProcessError:
            problems.append(f"FAT disk: {name} is gone")
            continue
        if got != want:
            problems.append(f"FAT disk: {name} holds other bytes than it was given")
    listing = _mtools("mdir", "-i", volume, "-b", "-/", "::").decode(errors="replace")
    names = {line.strip().removeprefix("::/").upper() for line in listing.splitlines()
             if line.strip() and not line.strip().endswith("/")}
    extra = names - {n.upper() for n in files}
    if extra:
        problems.append(f"FAT disk: files no one wrote: {', '.join(sorted(extra))}")
    return problems
