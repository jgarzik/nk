"""Unit tests for tools/winpe.py (no WIM or QEMU required)."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import winpe


class TestWinpeHelpers(unittest.TestCase):
    def test_remove_winpeshl_ini_case_insensitive(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sys32 = root / "WINDOWS" / "System32"
            sys32.mkdir(parents=True)
            ini = sys32 / "Winpeshl.INI"
            ini.write_text("[LaunchApps]\r\nrecenv.exe\r\n")
            self.assertTrue(winpe.remove_winpeshl_ini(root))
            self.assertFalse(ini.exists())
            self.assertFalse(winpe.remove_winpeshl_ini(root))

    def test_find_wim_skips_cleanly_when_absent(self):
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "missing.wim"
            with (
                mock.patch.dict(os.environ, {"NK_WINPE_WIM": str(missing)}),
                mock.patch.object(winpe, "WINPE_CACHE", Path(td)),
            ):
                self.assertIsNone(winpe.find_wim(allow_extract=False))

    def test_find_wim_prefers_explicit_over_env(self):
        with tempfile.TemporaryDirectory() as td:
            a = Path(td) / "a.wim"
            b = Path(td) / "b.wim"
            a.write_bytes(b"A")
            b.write_bytes(b"B")
            with mock.patch.dict(os.environ, {"NK_WINPE_WIM": str(b)}):
                self.assertEqual(winpe.find_wim(a, allow_extract=False), a)
                self.assertEqual(winpe.find_wim(None, allow_extract=False), b)

    def test_find_boot_wim_and_sdi_skips_when_absent_and_finds_explicit(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            with (
                mock.patch.dict(
                    os.environ,
                    {"NK_WINPE_BOOT_WIM": str(d / "no.wim"), "NK_WINPE_BOOT_SDI": str(d / "no.sdi")},
                ),
                mock.patch.object(winpe, "WINPE_CACHE", d),
            ):
                self.assertIsNone(winpe.find_boot_wim_and_sdi(allow_extract=False))
                w = d / "boot.wim"
                s = d / "boot.sdi"
                w.write_bytes(b"MSWIM\0\0\0")
                s.write_bytes(b"$SDI0001")
                self.assertEqual(winpe.find_boot_wim_and_sdi(allow_extract=False), (w, s))
                self.assertEqual(winpe.find_boot_wim_and_sdi(w, s, allow_extract=False), (w, s))

    def test_udf_extract_rejects_corrupt_or_truncated_iso(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            bad_iso = d / "bad.iso"
            bad_iso.write_bytes(b"\x00" * 4096)
            out = d / "out.wim"
            self.assertFalse(winpe._udf_extract_files(bad_iso, {"sources/boot.wim": out}))
            self.assertFalse(out.exists())

    def test_format_gpt_fat32_and_patch_startnet(self):
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / "small.img"
            vol = winpe.format_gpt_fat32(img, size_mib=64)
            winpe._mmd_p(vol, "Windows/System32")
            winpe.patch_startnet(img, "wpeinit\necho ok\n")
            r = subprocess.run(
                ["mtype", "-i", vol, "::Windows/System32/startnet.cmd"],
                env={**os.environ, "MTOOLS_SKIP_CHECK": "1"},
                capture_output=True,
                check=True,
            )
            self.assertEqual(r.stdout, b"wpeinit\r\necho ok\r\n")


    def test_populate_gpt_fat32_passes_fsck_and_mcopy(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            tree = td / "tree"
            (tree / "Windows" / "System32").mkdir(parents=True)
            (tree / "Windows" / "System32" / "startnet.cmd").write_bytes(b"wpeinit\r\n")
            (tree / "Windows" / "System32" / "Long File Name.txt").write_bytes(b"hello fat32\n")
            (tree / "Windows" / "System32" / "empty.bin").write_bytes(b"")
            # Non-BMP UTF-16 surrogate pair filename (tests UTF-16LE LFN encoding).
            (tree / "Windows" / "System32" / "icon_\U0001F600.txt").write_bytes(b"emoji\n")
            # Dangling symlink and directory-loop symlink must be skipped cleanly
            # without emitting orphan LFN entries or recursing infinitely.
            os.symlink("does-not-exist", tree / "Windows" / "Dangling Link.lnk")
            os.symlink(str(tree / "Windows"), tree / "Windows" / "System32" / "LoopLink")
            img = td / "pop.img"
            size_mib = 260
            vol = winpe.populate_gpt_fat32(img, tree, size_mib=size_mib)
            # Extract partition slice in chunks for fsck.fat -n verification.
            part = td / "part.fat"
            remaining = (size_mib * 1024 * 1024) - 2 * winpe.PART_OFFSET
            with open(img, "rb") as src, open(part, "wb") as dst:
                src.seek(winpe.PART_OFFSET)
                while remaining > 0:
                    chunk = src.read(min(1 << 20, remaining))
                    if not chunk:
                        break
                    dst.write(chunk)
                    remaining -= len(chunk)
            r = subprocess.run(["fsck.fat", "-n", str(part)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"fsck.fat failed:\n{r.stdout}\n{r.stderr}")
            r = subprocess.run(
                ["mtype", "-i", vol, "::Windows/System32/Long File Name.txt"],
                env={**os.environ, "MTOOLS_SKIP_CHECK": "1"},
                capture_output=True,
                check=True,
            )
            self.assertEqual(r.stdout, b"hello fat32\n")

    def test_populate_gpt_fat32_handles_2048_mib_and_rejects_too_small(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            tree = td / "tree"
            tree.mkdir()
            (tree / "probe.txt").write_bytes(b"ok")
            with self.assertRaises(ValueError):
                winpe.populate_gpt_fat32(td / "tiny.img", tree, size_mib=32)
            # 2048 MiB previously oscillated in fat_sectors fixed-point and raised ValueError.
            img = td / "2g.img"
            vol = winpe.populate_gpt_fat32(img, tree, size_mib=2048)
            r = subprocess.run(
                ["mtype", "-i", vol, "::probe.txt"],
                env={**os.environ, "MTOOLS_SKIP_CHECK": "1"},
                capture_output=True,
                check=True,
            )
            self.assertEqual(r.stdout, b"ok")


if __name__ == "__main__":
    unittest.main()
