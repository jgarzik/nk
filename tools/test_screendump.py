"""Unit tests for `tools/screendump.py`."""

import tempfile
import unittest
from pathlib import Path

from tools import screendump


def _make_console_ppm(
    path: Path,
    lines: list[str],
    width: int = 640,
    height: int = 320,
    rect: tuple[int, int, int, int] = (32, 48, 511, 271),
    black_desktop: bool = False,
) -> None:
    """Synthesize a P6 PPM with window chrome and an 8x16 console grid."""
    x0, y0, x1, y1 = rect
    stride = width * 3
    if black_desktop:
        # Pure black desktop (as on WinSta0\Default without Explorer) with a
        # 2px gray window border and 20px title bar around `rect`.
        buf = bytearray(width * height * 3)
        for y in range(max(0, y0 - 20), min(height, y1 + 3)):
            row_off = y * stride
            for x in range(max(0, x0 - 2), min(width, x1 + 3)):
                i = row_off + x * 3
                buf[i] = 0xE0
                buf[i + 1] = 0xE0
                buf[i + 2] = 0xE0
    else:
        buf = bytearray([0x40, 0x60, 0x90] * (width * height))
    for y in range(y0, y1 + 1):
        row_off = y * stride
        for x in range(x0, x1 + 1):
            i = row_off + x * 3
            buf[i] = 0
            buf[i + 1] = 0
            buf[i + 2] = 0

    for row, text in enumerate(lines):
        ry = y0 + row * 16
        for col, ch in enumerate(text):
            cx = x0 + col * 8
            if ch in screendump._GLYPH_TEMPLATES:
                bits = screendump._GLYPH_TEMPLATES[ch]
            else:
                # Non-calibrated glyph: draw a distinct 6x6 block so it decodes as '?'.
                bits = (0, 0, 0, 0, 0, 0x7E, 0x42, 0x42, 0x42, 0x42, 0x7E, 0, 0, 0, 0, 0)
            for dy in range(16):
                row_bits = bits[dy]
                for dx in range(8):
                    if row_bits & (1 << (7 - dx)):
                        i = (ry + dy) * stride + (cx + dx) * 3
                        buf[i] = 0xCC
                        buf[i + 1] = 0xCC
                        buf[i + 2] = 0xCC

    header = f"P6\n{width} {height}\n255\n".encode("ascii")
    path.write_bytes(header + bytes(buf))


def _frame_with_white(count: int) -> tuple[int, int, bytes]:
    """A 1280x800 frame in Setup's desktop colour, `count` pixels of it white."""
    desktop = b"\x18\x00\x52"
    return 1280, 800, b"\xff" * (3 * count) + desktop * (1280 * 800 - count)


class ScreendumpTest(unittest.TestCase):
    def test_setup_window_is_told_from_what_comes_before_it(self):
        # What the page and a lone console window hold in a real boot.
        self.assertTrue(screendump.setup_window_visible(*_frame_with_white(15_292)))
        self.assertFalse(screendump.setup_window_visible(*_frame_with_white(2_005)))
        self.assertFalse(screendump.setup_window_visible(*_frame_with_white(0)))
        self.assertFalse(screendump.setup_window_visible(*_frame_with_white(1280 * 800)))

    def test_ascii_to_qcodes(self):
        self.assertEqual(
            screendump.ascii_to_qcodes("echo NKVID_A1>p.txt\n"),
            [
                ["e"], ["c"], ["h"], ["o"], ["spc"],
                ["shift", "n"], ["shift", "k"], ["shift", "v"], ["shift", "i"], ["shift", "d"],
                ["shift", "minus"], ["shift", "a"], ["1"],
                ["shift", "dot"], ["p"], ["dot"], ["t"], ["x"], ["t"], ["ret"],
            ],
        )

    def test_all_templates_distinct_and_16_rows(self):
        seen = set()
        for ch, bits in screendump._GLYPH_TEMPLATES.items():
            self.assertEqual(len(bits), 16, f"glyph {ch!r} must have 16 rows")
            self.assertNotIn(bits, seen, f"duplicate glyph bitmap for {ch!r}")
            seen.add(bits)
        for ch in "0123456789ABCDEFNKVIDS_> ":
            self.assertIn(ch, screendump._GLYPH_TEMPLATES)

    def test_verify_valid_console_frames_and_png_export(self):
        nonce = "BE01F9"
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            f0, f1, f2 = d / "f0.ppm", d / "f1.ppm", d / "f2.ppm"
            save = d / "out"
            _make_console_ppm(f0, ["Microsoft Windows", "C:>"])
            _make_console_ppm(
                f1,
                [
                    "Microsoft Windows",
                    f"C:>echo NKVID_{nonce}",
                    f"NKVID_{nonce}",
                    "C:>",
                ],
            )
            _make_console_ppm(
                f2,
                [
                    "Microsoft Windows",
                    f"C:>echo NKVID_{nonce}",
                    f"NKVID_{nonce}",
                    f"C:>echo NKDISK_{nonce}>p10.txt",
                    "C:>type p10.txt",
                    f"NKDISK_{nonce}",
                    "C:>",
                ],
            )
            problems = screendump.verify_console_frames(f0, f1, f2, nonce, save_dir=save)
            self.assertEqual(problems, [])
            for name in ("frame0_ready.png", "frame1_vid.png", "frame2_type.png"):
                data = (save / name).read_bytes()
                self.assertTrue(data.startswith(b"\x89PNG\r\n\x1a\n"))

    def test_rejects_wrong_nonce(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            f0, f1, f2 = d / "f0.ppm", d / "f1.ppm", d / "f2.ppm"
            _make_console_ppm(f0, ["Microsoft Windows", "C:>"])
            _make_console_ppm(f1, ["Microsoft Windows", "C:>echo NKVID_AAAAAA", "NKVID_AAAAAA"])
            _make_console_ppm(
                f2,
                [
                    "Microsoft Windows",
                    "C:>echo NKVID_AAAAAA",
                    "NKVID_AAAAAA",
                    "NKDISK_AAAAAA",
                ],
            )
            problems = screendump.verify_console_frames(f0, f1, f2, "BBBBBB")
            self.assertTrue(any("frame1_vid missing standalone" in p for p in problems))
            self.assertTrue(any("frame2_type missing standalone" in p for p in problems))

    def test_rejects_echoed_command_without_standalone_output(self):
        nonce = "0123AF"
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            f0, f1, f2 = d / "f0.ppm", d / "f1.ppm", d / "f2.ppm"
            _make_console_ppm(f0, ["Microsoft Windows", "C:>"])
            # Only the echoed command line appears, no standalone output line.
            _make_console_ppm(f1, ["Microsoft Windows", f"C:>echo NKVID_{nonce}"])
            _make_console_ppm(
                f2,
                [
                    "Microsoft Windows",
                    f"C:>echo NKVID_{nonce}",
                    f"C:>echo NKDISK_{nonce}>p10.txt",
                ],
            )
            problems = screendump.verify_console_frames(f0, f1, f2, nonce)
            self.assertTrue(any("frame1_vid missing standalone" in p for p in problems))
            self.assertTrue(any("frame2_type missing standalone" in p for p in problems))

    def test_rejects_unchanged_frames(self):
        nonce = "DEADB0"
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            f0, f1, f2 = d / "f0.ppm", d / "f1.ppm", d / "f2.ppm"
            _make_console_ppm(f0, ["Microsoft Windows", "C:>"])
            f1.write_bytes(f0.read_bytes())
            f2.write_bytes(f0.read_bytes())
            problems = screendump.verify_console_frames(f0, f1, f2, nonce)
            self.assertTrue(any("frame0->frame1 diff too small" in p for p in problems))
            self.assertTrue(any("frame1->frame2 diff too small" in p for p in problems))


    def test_finds_client_rect_on_black_desktop(self):
        nonce = "A5C390"
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            f0, f1, f2 = d / "f0.ppm", d / "f1.ppm", d / "f2.ppm"
            _make_console_ppm(f0, ["Microsoft Windows", "C:>"], black_desktop=True)
            _make_console_ppm(
                f1, ["Microsoft Windows", f"C:>echo NKVID_{nonce}", f"NKVID_{nonce}"],
                black_desktop=True,
            )
            _make_console_ppm(
                f2,
                [
                    "Microsoft Windows",
                    f"C:>echo NKVID_{nonce}",
                    f"NKVID_{nonce}",
                    f"NKDISK_{nonce}",
                ],
                black_desktop=True,
            )
            self.assertEqual(screendump.verify_console_frames(f0, f1, f2, nonce), [])


if __name__ == "__main__":
    unittest.main()
