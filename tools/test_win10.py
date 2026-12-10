"""Unit tests for tools/win10.py (no Windows install or QEMU required)."""

import struct
import unittest

import win10

NTFS_TYPE = bytes.fromhex("a2a0d0ebe5b9334487c068b6b72699c7")  # Basic Data


def gpt_disk(parts):
    """A sparse GPT disk as {offset: bytes}; `parts` = [(type, first_lba, last_lba, boot)]."""
    hdr = bytearray(92)
    hdr[:8] = b"EFI PART"
    struct.pack_into("<Q", hdr, 72, 2)
    struct.pack_into("<II", hdr, 80, 4, 128)
    table = bytearray(4 * 128)
    blocks = {512: bytes(hdr)}
    for i, (kind, first, last, boot) in enumerate(parts):
        table[i * 128:i * 128 + 16] = kind
        struct.pack_into("<QQ", table, i * 128 + 32, first, last)
        blocks[first * 512] = boot
    blocks[2 * 512] = bytes(table)

    def read(off, n):
        for base, data in blocks.items():
            if base <= off < base + len(data):
                return data[off - base:off - base + n].ljust(n, b"\0")
        return b"\0" * n
    return read


class TestLayout(unittest.TestCase):
    def test_finds_esp_and_ntfs_partitions(self):
        read = gpt_disk([
            (win10.ESP_TYPE, 2048, 206847, b"\xeb\x58\x90MSDOS5.0"),
            (NTFS_TYPE, 239616, 83884031, b"\xeb\x52\x90NTFS    "),
        ])
        self.assertEqual(win10.find_layout(read), (2048 * 512, 239616 * 512))

    def test_missing_ntfs_is_an_error(self):
        read = gpt_disk([(win10.ESP_TYPE, 2048, 206847, b"\xeb\x58\x90MSDOS5.0")])
        with self.assertRaises(RuntimeError):
            win10.find_layout(read)

    def test_no_gpt_is_an_error(self):
        with self.assertRaises(RuntimeError):
            win10.find_layout(lambda off, n: b"\0" * n)


class TestClosure(unittest.TestCase):
    def test_walks_imports_once_and_skips_kernel_imports(self):
        tree = {
            "System32\\drivers\\a.sys": b"A",
            "System32\\drivers\\b.sys": b"B",
            "System32\\c.dll": b"C",
        }
        imports = {b"A": ["ntoskrnl.exe", "B.SYS", "c.dll"], b"B": ["hal.dll", "c.dll"],
                   b"C": ["api-ms-win-core-x.dll", "ext-ms-win-y.dll"]}
        fetched = []

        def fetch(spec):
            fetched.append(spec)
            leaf = spec.rsplit("\\", 1)[-1].lower()
            for rel, data in tree.items():
                if rel.lower().endswith("\\" + leaf):
                    return rel, data
            return None
        got = win10.closure(["System32\\drivers\\a.sys", "System32\\drivers\\missing.sys"],
                            fetch, lambda d: imports[d])
        self.assertEqual(got, tree)
        self.assertEqual(sorted(f.lower() for f in fetched),
                         sorted(["system32\\drivers\\a.sys", "system32\\drivers\\missing.sys",
                                 "b.sys", "c.dll"]))

    def test_virtual_kernel_imports_match_nkload(self):
        for name in ("ntoskrnl.exe", "HAL.DLL", "api-ms-win-core-a.dll", "EXT-MS-win-b.dll"):
            self.assertTrue(win10.is_virtual_kernel_import(name), name)
        for name in ("storport.sys", "ci.dll", "kdcom.dll"):
            self.assertFalse(win10.is_virtual_kernel_import(name), name)


if __name__ == "__main__":
    unittest.main()
