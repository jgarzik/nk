"""Host unit tests for tools/ntfsdisk.py."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ntfsdisk  # noqa: E402


class NtfsDiskTests(unittest.TestCase):
    def test_create_and_verify_unchanged(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            img = Path(tmpdir) / "disk.img"
            ntfsdisk.create(img, "ntfs-gpt")
            self.assertEqual(img.stat().st_size, ntfsdisk.MIB << 20)
            self.assertEqual(ntfsdisk.verify(img, "ntfs-unchanged"), [])

            # Tampering a file must be caught by verify.
            part = Path(tmpdir) / "part.ntfs"
            ntfsdisk._extract_partition(img, part)
            tamper = Path(tmpdir) / "bad.bin"
            tamper.write_bytes(b"corrupted!")
            subprocess.run(
                ["ntfscp", "-f", str(part), str(tamper), "HELLO.TXT"],
                check=True,
                capture_output=True,
            )
            with open(img, "r+b") as dst, open(part, "rb") as src:
                dst.seek(ntfsdisk.START * 512)
                dst.write(src.read())
            errs = ntfsdisk.verify(img, "ntfs-unchanged")
            self.assertTrue(any("HELLO.TXT" in e for e in errs), errs)


if __name__ == "__main__":
    unittest.main()
