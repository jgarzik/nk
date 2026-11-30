"""Checks on tools/fatdisk.py: a made disk passes its check, and a disk
whose volume changed fails it, naming what changed. Run by `make test`;
needs the host's sfdisk, mtools and fsck.fat."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import fatdisk

TARGET = Path(__file__).resolve().parent.parent / "target"
TOOLS = ("sfdisk", "mformat", "mcopy", "mtype", "mdir", "mdel", "mren", "fsck.fat")


@unittest.skipUnless(all(shutil.which(t) for t in TOOLS), "host disk tools absent")
class FatDisk(unittest.TestCase):
    def setUp(self):
        TARGET.mkdir(exist_ok=True)
        self.dir = tempfile.TemporaryDirectory(dir=TARGET)
        self.addCleanup(self.dir.cleanup)

    def image(self, layout):
        path = Path(self.dir.name) / f"{layout}.img"
        fatdisk.create(path, layout)
        return path

    def test_each_layout_passes_as_made(self):
        for layout in ("fat32-mbr", "fat32-gpt"):
            with self.subTest(layout=layout):
                path = self.image(layout)
                self.assertEqual(fatdisk.verify(path, "fat-unchanged"), [])
                table = subprocess.run(["sfdisk", "-d", str(path)], capture_output=True,
                                       text=True, check=True).stdout
                self.assertIn(f"start=        {fatdisk.START}, size=      {fatdisk.LENGTH}", table)

    def test_sys_and_dirty_autochk_layouts(self):
        sys_img = self.image("fat32-sys-gpt")
        self.assertEqual(fatdisk.verify(sys_img, "sys-clean"), [])

        dirty_img = self.image("fat32-autochk-dirty-gpt")
        # Partition 1 is clean, partition 2 is deliberately corrupted until repaired.
        self.assertEqual(fatdisk.verify(dirty_img, "sys-clean"), [])
        errs = fatdisk.verify(dirty_img, "autochk-dirty")
        self.assertTrue(errs and "part2" in errs[0], errs)

    def test_winsock_layout_is_registered(self):
        self.assertIn("fat32-winsock-gpt", fatdisk.LAYOUTS)
        staged = {dest for dest, _fixture in fatdisk.WINSOCK_SYSTEM32_FIXTURES}
        for name in ("ws2_32.dll", "mswsock.dll", "wshtcpip.dll", "wship6.dll", "nsi.dll", "winnsi.dll", "dnsapi.dll", "iphlpapi.dll"):
            self.assertIn(name, staged)

    def test_the_volume_is_fat32(self):
        path = self.image("fat32-mbr")
        boot = path.read_bytes()[fatdisk.START * 512:][:512]
        self.assertEqual(boot[82:90], b"FAT32   ")
        self.assertEqual(int.from_bytes(boot[28:32], "little"), fatdisk.START)
        self.assertEqual(boot[510:512], b"\x55\xaa")

    def test_a_changed_file_is_named(self):
        path = self.image("fat32-mbr")
        data = bytearray(path.read_bytes())
        at = data.find(fatdisk.FILES["PATTERN.BIN"][:512], fatdisk.START * 512)
        self.assertGreater(at, 0)
        data[at] ^= 0xFF
        path.write_bytes(bytes(data))
        self.assertEqual(fatdisk.verify(path, "fat-unchanged"),
                         ["FAT disk: PATTERN.BIN holds other bytes than it was given"])

    def test_a_deleted_file_is_named(self):
        path = self.image("fat32-gpt")
        subprocess.run(["mdel", "-i", f"{path}@@{fatdisk.START * 512}", "::HELLO.TXT"],
                       check=True, env=dict(os.environ, MTOOLS_SKIP_CHECK="1"))
        self.assertEqual(fatdisk.verify(path, "fat-unchanged"), ["FAT disk: HELLO.TXT is gone"])


    def test_the_written_check_holds_the_image_to_fat_write(self):
        path = self.image("fat32-mbr")
        self.assertNotEqual(fatdisk.verify(path, "fat-written"), [])
        volume = f"{path}@@{fatdisk.START * 512}"
        env = dict(os.environ, MTOOLS_SKIP_CHECK="1")
        new = Path(self.dir.name) / "NKWRITE.BIN"
        new.write_bytes(fatdisk.written_file())
        for command in (["mcopy", "-i", volume, str(new), "::NKWRITE.BIN"],
                        ["mren", "-i", volume, "::EMPTY.TXT", "::RENAMED.TXT"],
                        ["mdel", "-i", volume, "::HELLO.TXT"]):
            subprocess.run(command, check=True, capture_output=True, env=env)
        self.assertEqual(fatdisk.verify(path, "fat-written"), [])
        self.assertNotEqual(fatdisk.verify(path, "fat-unchanged"), [])


class HvleVerification(unittest.TestCase):
    def _build_valid_log(self) -> bytearray:
        import struct

        base = bytearray(512)
        base[0:4] = b"regf"
        struct.pack_into("<II", base, 4, 2, 2)
        struct.pack_into("<I", base, 0x1C, 6)
        struct.pack_into("<I", base, 0x1FC, fatdisk._regf_checksum(bytes(base)))

        payload = b"\x5A" * 4096
        raw_len = 40 + 8 + len(payload)
        entry_size = (raw_len + 511) & ~511
        entry = bytearray(entry_size)
        entry[0:4] = b"HvLE"
        struct.pack_into("<IIIII", entry, 4, entry_size, 0, 2, 4096, 1)
        struct.pack_into("<II", entry, 40, 0, 4096)
        entry[48 : 48 + len(payload)] = payload
        hash1 = fatdisk._marvin32(bytes(entry[40:entry_size]))
        struct.pack_into("<Q", entry, 24, hash1)
        hash2 = fatdisk._marvin32(bytes(entry[:32]))
        struct.pack_into("<Q", entry, 32, hash2)
        return base + entry

    def test_valid_hvle_passes_and_corrupt_hashes_fail(self):
        good = self._build_valid_log()
        self.assertTrue(fatdisk.verify_hvle_log(bytes(good)))

        bad_checksum = bytearray(good)
        bad_checksum[0x1FC] ^= 0x01
        self.assertFalse(fatdisk.verify_hvle_log(bytes(bad_checksum)))

        bad_hash1 = bytearray(good)
        bad_hash1[512 + 48] ^= 0x80
        self.assertFalse(fatdisk.verify_hvle_log(bytes(bad_hash1)))

        bad_hash2 = bytearray(good)
        bad_hash2[512 + 32] ^= 0x01
        self.assertFalse(fatdisk.verify_hvle_log(bytes(bad_hash2)))


if __name__ == "__main__":
    unittest.main()
