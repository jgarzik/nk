"""Pure-Python QEMU `screendump` (PPM P6) reader, PNG writer, pixel-diff,
and deterministic raster glyph verifier for Phase 10 interactive console proofs.

Uses only the Python standard library (`struct`, `zlib`, `pathlib`).
"""

from pathlib import Path
import struct
import zlib

# ASCII -> QEMU QKeyCode chord mapping for `send-key`.
_SHIFT_MAP = {
    "_": "minus",
    ">": "dot",
    "<": "comma",
    ":": "semicolon",
    '"': "apostrophe",
    "!": "1",
    "@": "2",
    "#": "3",
    "$": "4",
    "%": "5",
    "^": "6",
    "&": "7",
    "*": "8",
    "(": "9",
    ")": "0",
    "+": "equal",
    "|": "backslash",
    "?": "slash",
}

_PLAIN_MAP = {
    " ": "spc",
    "\n": "ret",
    "\r": "ret",
    ".": "dot",
    ",": "comma",
    "-": "minus",
    "=": "equal",
    "/": "slash",
    "\\": "backslash",
    ";": "semicolon",
    "'": "apostrophe",
}


def ascii_to_qcodes(text: str) -> list[list[str]]:
    """Convert an ASCII command string into QEMU QMP `send-key` qcode chords."""
    chords: list[list[str]] = []
    for ch in text:
        if "a" <= ch <= "z" or "0" <= ch <= "9":
            chords.append([ch])
        elif "A" <= ch <= "Z":
            chords.append(["shift", ch.lower()])
        elif ch in _PLAIN_MAP:
            chords.append([_PLAIN_MAP[ch]])
        elif ch in _SHIFT_MAP:
            chords.append(["shift", _SHIFT_MAP[ch]])
        else:
            raise ValueError(f"unsupported ASCII key for QMP send-key: {ch!r}")
    return chords


def read_ppm(path: Path) -> tuple[int, int, bytes]:
    """Read a binary PPM (`P6`, maxval 255) image and return `(width, height, rgb)`."""
    data = Path(path).read_bytes()
    pos = 0
    n = len(data)
    tokens: list[bytes] = []

    while len(tokens) < 4:
        while pos < n and data[pos] in b" \t\r\n":
            pos += 1
        if pos >= n:
            raise ValueError(f"truncated PPM header in {path}")
        if data[pos] == ord("#"):
            while pos < n and data[pos] != ord("\n"):
                pos += 1
            continue
        start = pos
        while pos < n and data[pos] not in b" \t\r\n#":
            pos += 1
        tokens.append(data[start:pos])

    if tokens[0] != b"P6":
        raise ValueError(f"expected P6 PPM in {path}, got {tokens[0]!r}")
    width = int(tokens[1])
    height = int(tokens[2])
    maxval = int(tokens[3])
    if width <= 0 or height <= 0 or maxval != 255:
        raise ValueError(f"unsupported PPM parameters {width}x{height} maxval={maxval}")
    if pos >= n or data[pos] not in b" \t\r\n":
        raise ValueError(f"missing whitespace after PPM header in {path}")
    pos += 1
    expected = width * height * 3
    rgb = data[pos:pos + expected]
    if len(rgb) != expected:
        raise ValueError(f"truncated PPM pixel payload in {path}: {len(rgb)} != {expected}")
    return width, height, rgb


def _png_chunk(tag: bytes, payload: bytes) -> bytes:
    crc = zlib.crc32(tag + payload) & 0xFFFF_FFFF
    return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)


def write_png(path: Path, width: int, height: int, rgb: bytes) -> None:
    """Write an RGB8 PNG file using only stdlib `zlib` and `struct`."""
    stride = width * 3
    if len(rgb) != stride * height:
        raise ValueError(f"RGB buffer size mismatch: {len(rgb)} != {stride * height}")
    raw = bytearray((stride + 1) * height)
    for y in range(height):
        dst = y * (stride + 1)
        src = y * stride
        raw[dst] = 0  # filter type None
        raw[dst + 1:dst + 1 + stride] = rgb[src:src + stride]
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=6)
    png = (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_bytes(png)


def diff_pixels(
    rgb_a: bytes,
    rgb_b: bytes,
    width: int,
    height: int,
    threshold: int = 16,
) -> tuple[int, tuple[int, int, int, int] | None]:
    """Count pixels whose RGB channel diff exceeds `threshold`, returning `(count, bbox)`."""
    if len(rgb_a) != len(rgb_b) or len(rgb_a) != width * height * 3:
        raise ValueError("image dimensions do not match")
    count = 0
    min_x, min_y = width, height
    max_x, max_y = -1, -1
    mv_a = memoryview(rgb_a)
    mv_b = memoryview(rgb_b)
    for y in range(height):
        row = y * width * 3
        for x in range(width):
            i = row + x * 3
            if (
                abs(mv_a[i] - mv_b[i]) > threshold
                or abs(mv_a[i + 1] - mv_b[i + 1]) > threshold
                or abs(mv_a[i + 2] - mv_b[i + 2]) > threshold
            ):
                count += 1
                if x < min_x:
                    min_x = x
                if y < min_y:
                    min_y = y
                if x > max_x:
                    max_x = x
                if y > max_y:
                    max_y = y
    if count == 0:
        return 0, None
    return count, (min_x, min_y, max_x, max_y)


def non_black_pixels(rgb: bytes, threshold: int = 16) -> int:
    """Count pixels with any RGB component above `threshold`."""
    mv = memoryview(rgb)
    count = 0
    for i in range(0, len(mv), 3):
        if mv[i] > threshold or mv[i + 1] > threshold or mv[i + 2] > threshold:
            count += 1
    return count


def setup_window_visible(width: int, height: int, rgb: bytes) -> bool:
    """Whether Windows Setup has drawn its first page.

    The page is the colour of the desktop behind it; its white list boxes are
    what tells it apart. They hold far more white than the borders and buttons
    of a console window, and far less than a blank white screen.
    """
    white = sum(
        rgb[at : at + 3] == b"\xff\xff\xff" for at in range(0, width * height * 3, 3)
    )
    return 8_000 <= white <= width * height // 4


def find_console_client_rect(
    width: int,
    height: int,
    rgb: bytes,
    dark_threshold: int = 24,
) -> tuple[int, int, int, int] | None:
    """Locate the dark console client rectangle `(x0, y0, x1, y1)` (inclusive).

    Scans for the widest contiguous dark horizontal span across the framebuffer
    (at least 320 px wide, matching a live `conhost.exe` client window), then
    expands vertically across rows whose right-hand margin and overall interior
    stay dark.
    """
    mv = memoryview(rgb)
    stride = width * 3

    def is_dark(x: int, y: int) -> bool:
        i = y * stride + x * 3
        return mv[i] < dark_threshold and mv[i + 1] < dark_threshold and mv[i + 2] < dark_threshold

    best_len = 0
    best_span: tuple[int, int, int] | None = None  # (y, x0, x1)
    # Sample every 4th row for the widest dark span strictly bounded on both
    # left and right by non-dark window chrome (ignoring edge-to-edge black
    # desktop background outside the console window).
    for y in range(0, height, 4):
        run_start = -1
        for x in range(width):
            if is_dark(x, y):
                if run_start < 0:
                    run_start = x
            else:
                if run_start > 0:
                    length = x - run_start
                    if length > best_len:
                        best_len = length
                        best_span = (y, run_start, x - 1)
                run_start = -1

    if best_span is None or best_len < 320:
        return None
    y_seed, x0, x1 = best_span
    span_w = x1 - x0 + 1

    # A row belongs to the console client interior if its right margin (beyond
    # any left-aligned text) is dark and at least 80% of the span is dark
    # (window chrome / title bars are solid light colors across the full span).
    margin_w = min(64, span_w // 4)
    margin_x0 = x1 - margin_w + 1

    def row_is_client(y: int) -> bool:
        for x in range(margin_x0, x1 + 1, 2):
            if not is_dark(x, y):
                return False
        dark_samples = 0
        total_samples = 0
        for x in range(x0, x1 + 1, 8):
            total_samples += 1
            if is_dark(x, y):
                dark_samples += 1
        return dark_samples * 5 >= total_samples * 4

    y0 = y_seed
    while y0 > 0 and row_is_client(y0 - 1):
        y0 -= 1
    y1 = y_seed
    while y1 + 1 < height and row_is_client(y1 + 1):
        y1 += 1

    if y1 - y0 + 1 < 128:
        return None
    return (x0, y0, x1, y1)


def _extract_cell_bits(
    rgb: bytes,
    width: int,
    cx: int,
    ry: int,
    lit_threshold: int = 96,
) -> tuple[int, ...]:
    """Extract an 8x16 1-bit monochrome cell bitmap starting at `(cx, ry)`."""
    mv = memoryview(rgb)
    stride = width * 3
    rows: list[int] = []
    for dy in range(16):
        row_off = (ry + dy) * stride + cx * 3
        bits = 0
        for dx in range(8):
            i = row_off + dx * 3
            if mv[i] > lit_threshold or mv[i + 1] > lit_threshold or mv[i + 2] > lit_threshold:
                bits |= 1 << (7 - dx)
        rows.append(bits)
    return tuple(rows)


def decode_console_lines(
    width: int,
    height: int,
    rgb: bytes,
    rect: tuple[int, int, int, int] | None = None,
) -> list[str]:
    """Decode text rows from a live `conhost.exe` 8x16 monochrome cell grid.

    Cells matching a calibrated glyph template decode to that ASCII character;
    blank cells decode to `' '`; any uncalibrated non-blank cell decodes to `'?'`.
    Trailing spaces are stripped from each line.
    """
    if rect is None:
        rect = find_console_client_rect(width, height, rgb)
    if rect is None:
        return []
    x0, y0, x1, y1 = rect
    cols = (x1 - x0 + 1) // 8
    rows = (y1 - y0 + 1) // 16
    lines: list[str] = []
    for row in range(rows):
        ry = y0 + row * 16
        chars: list[str] = []
        for col in range(cols):
            cx = x0 + col * 8
            cell = _extract_cell_bits(rgb, width, cx, ry)
            ch = _GLYPH_LOOKUP.get(cell)
            if ch is None:
                chars.append("?")
            else:
                chars.append(ch)
        lines.append("".join(chars).rstrip())
    return lines


def verify_console_frames(
    frame0_ppm: Path,
    frame1_ppm: Path,
    frame2_ppm: Path,
    nonce: str,
    save_dir: Path | None = None,
) -> list[str]:
    """Verify the three QMP `screendump` frames captured during `x86_64-win32-console`.

    Proves:
    1. All three frames exist, share the same dimensions, and are non-blank.
    2. Pixels visibly change between frame0->frame1 and frame1->frame2.
    3. The live `conhost.exe` 8x16 raster client area decodes cleanly:
       - `frame0_ready` does NOT yet contain `NKVID_{nonce}` or `NKDISK_{nonce}`.
       - `frame1_vid` contains a standalone output line equal to `NKVID_{nonce}`
         (distinct from the echoed `C:\\nk>echo NKVID_{nonce}` command line)
         and does NOT yet contain `NKDISK_{nonce}`.
       - `frame2_type` contains a standalone output line equal to `NKDISK_{nonce}`
         (distinct from `C:\\nk>echo NKDISK_{nonce}>p10.txt` and `type p10.txt`).

    Returns a list of problem strings (empty on pass).
    """
    problems: list[str] = []
    frames: list[tuple[str, int, int, bytes]] = []
    for label, p in (
        ("frame0_ready", frame0_ppm),
        ("frame1_vid", frame1_ppm),
        ("frame2_type", frame2_ppm),
    ):
        if not p.exists():
            problems.append(f"screendump: missing {label} ({p})")
            return problems
        w, h, rgb = read_ppm(p)
        frames.append((label, w, h, rgb))
        if save_dir is not None:
            save_dir.mkdir(parents=True, exist_ok=True)
            (save_dir / f"{label}.ppm").write_bytes(p.read_bytes())
            write_png(save_dir / f"{label}.png", w, h, rgb)

    (_, w0, h0, rgb0), (_, w1, h1, rgb1), (_, w2, h2, rgb2) = frames
    if (w0, h0) != (w1, h1) or (w0, h0) != (w2, h2):
        problems.append(f"screendump: inconsistent frame sizes {(w0, h0)}, {(w1, h1)}, {(w2, h2)}")
        return problems

    lit0 = non_black_pixels(rgb0)
    if lit0 < 500:
        problems.append(f"screendump: frame0_ready is nearly blank (non-black pixels={lit0})")

    diff01, bbox01 = diff_pixels(rgb0, rgb1, w0, h0)
    diff12, bbox12 = diff_pixels(rgb1, rgb2, w0, h0)
    if diff01 < 50:
        problems.append(f"screendump: frame0->frame1 diff too small ({diff01} px, bbox={bbox01})")
    if diff12 < 50:
        problems.append(f"screendump: frame1->frame2 diff too small ({diff12} px, bbox={bbox12})")

    rect0 = find_console_client_rect(w0, h0, rgb0)
    rect1 = find_console_client_rect(w1, h1, rgb1)
    rect2 = find_console_client_rect(w2, h2, rgb2)
    if rect0 is None or rect1 is None or rect2 is None:
        problems.append(
            f"screendump: failed to locate console client rect "
            f"(rect0={rect0}, rect1={rect1}, rect2={rect2})"
        )
        return problems

    lines0 = decode_console_lines(w0, h0, rgb0, rect0)
    lines1 = decode_console_lines(w1, h1, rgb1, rect1)
    lines2 = decode_console_lines(w2, h2, rgb2, rect2)

    vid_token = f"NKVID_{nonce}"
    disk_token = f"NKDISK_{nonce}"

    if any(vid_token in line for line in lines0):
        problems.append(f"screendump: frame0_ready already contains {vid_token!r}")
    if any(disk_token in line for line in lines0):
        problems.append(f"screendump: frame0_ready already contains {disk_token!r}")
    if vid_token not in lines1:
        non_empty1 = [ln for ln in lines1 if ln]
        problems.append(
            f"screendump: frame1_vid missing standalone output line {vid_token!r} "
            f"(rect={rect1}, decoded={non_empty1!r})"
        )
    if any(disk_token in line for line in lines1):
        problems.append(f"screendump: frame1_vid already contains {disk_token!r}")
    if disk_token not in lines2:
        non_empty2 = [ln for ln in lines2 if ln]
        problems.append(
            f"screendump: frame2_type missing standalone output line {disk_token!r} "
            f"(rect={rect2}, decoded={non_empty2!r})"
        )
    return problems


# Exact 8x16 1-bit monochrome glyph bitmaps calibrated against live Windows 10
# 19045 `conhost.exe` + `fontdrvhost.exe` + `win32kfull.sys` raster output on NK.
_GLYPH_TEMPLATES: dict[str, tuple[int, ...]] = {
    " ": (0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00),
    "0": (0x00, 0x00, 0x00, 0x00, 0x3C, 0x24, 0x42, 0x46, 0x5A, 0x62, 0x42, 0x24, 0x3C, 0x00, 0x00, 0x00),
    "1": (0x00, 0x00, 0x00, 0x00, 0x08, 0x18, 0x28, 0x08, 0x08, 0x08, 0x08, 0x08, 0x3E, 0x00, 0x00, 0x00),
    "2": (0x00, 0x00, 0x00, 0x00, 0x3C, 0x42, 0x02, 0x02, 0x04, 0x0C, 0x18, 0x30, 0x7E, 0x00, 0x00, 0x00),
    "3": (0x00, 0x00, 0x00, 0x00, 0x78, 0x04, 0x04, 0x04, 0x38, 0x04, 0x04, 0x04, 0x78, 0x00, 0x00, 0x00),
    "4": (0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x28, 0x68, 0x48, 0x88, 0xFE, 0x08, 0x08, 0x00, 0x00, 0x00),
    "5": (0x00, 0x00, 0x00, 0x00, 0x7C, 0x40, 0x40, 0x40, 0x78, 0x04, 0x04, 0x0C, 0x78, 0x00, 0x00, 0x00),
    "6": (0x00, 0x00, 0x00, 0x00, 0x1C, 0x20, 0x40, 0x5C, 0x62, 0x42, 0x42, 0x66, 0x3C, 0x00, 0x00, 0x00),
    "7": (0x00, 0x00, 0x00, 0x00, 0x7E, 0x02, 0x04, 0x04, 0x08, 0x08, 0x10, 0x10, 0x30, 0x00, 0x00, 0x00),
    "8": (0x00, 0x00, 0x00, 0x00, 0x3C, 0x42, 0x42, 0x66, 0x18, 0x66, 0x42, 0x42, 0x3C, 0x00, 0x00, 0x00),
    "9": (0x00, 0x00, 0x00, 0x00, 0x3C, 0x66, 0x42, 0x42, 0x46, 0x3A, 0x02, 0x04, 0x38, 0x00, 0x00, 0x00),
    "A": (0x00, 0x00, 0x00, 0x00, 0x18, 0x28, 0x28, 0x6C, 0x44, 0x44, 0xFE, 0x82, 0x82, 0x00, 0x00, 0x00),
    "B": (0x00, 0x00, 0x00, 0x00, 0x7C, 0x42, 0x42, 0x46, 0x7C, 0x42, 0x42, 0x42, 0x7C, 0x00, 0x00, 0x00),
    "C": (0x00, 0x00, 0x00, 0x00, 0x1C, 0x22, 0x40, 0x40, 0x40, 0x40, 0x40, 0x22, 0x1C, 0x00, 0x00, 0x00),
    "D": (0x00, 0x00, 0x00, 0x00, 0x78, 0x44, 0x42, 0x42, 0x42, 0x42, 0x42, 0x44, 0x78, 0x00, 0x00, 0x00),
    "E": (0x00, 0x00, 0x00, 0x00, 0x7C, 0x40, 0x40, 0x40, 0x7C, 0x40, 0x40, 0x40, 0x7C, 0x00, 0x00, 0x00),
    "F": (0x00, 0x00, 0x00, 0x00, 0x7C, 0x40, 0x40, 0x40, 0x7C, 0x40, 0x40, 0x40, 0x40, 0x00, 0x00, 0x00),
    "I": (0x00, 0x00, 0x00, 0x00, 0x7C, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x7C, 0x00, 0x00, 0x00),
    "K": (0x00, 0x00, 0x00, 0x00, 0x42, 0x44, 0x48, 0x50, 0x60, 0x50, 0x48, 0x44, 0x42, 0x00, 0x00, 0x00),
    "N": (0x00, 0x00, 0x00, 0x00, 0x62, 0x62, 0x52, 0x52, 0x52, 0x4A, 0x4A, 0x46, 0x46, 0x00, 0x00, 0x00),
    "S": (0x00, 0x00, 0x00, 0x00, 0x3C, 0x40, 0x40, 0x60, 0x1C, 0x06, 0x02, 0x02, 0x7C, 0x00, 0x00, 0x00),
    "V": (0x00, 0x00, 0x00, 0x00, 0x41, 0x41, 0x63, 0x22, 0x22, 0x36, 0x14, 0x14, 0x18, 0x00, 0x00, 0x00),
    "_": (0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF),
    ">": (0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x20, 0x10, 0x08, 0x08, 0x10, 0x20, 0x40, 0x00, 0x00, 0x00),
}

_GLYPH_LOOKUP: dict[tuple[int, ...], str] = {bits: ch for ch, bits in _GLYPH_TEMPLATES.items()}
