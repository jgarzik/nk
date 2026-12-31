#!/usr/bin/env python3
"""Compiler-derived SEH unwind-cleanup audit for the NK kernel (`make unwind-audit`).

Reads a PE32+ kernel image built with the `unwind_audit` feature and
`tools/unwind_rustc_wrapper.sh` (which compiles `nkkernel` with `-C panic=unwind`
so LLVM emits `__CxxFrameHandler3` FuncInfo tables for every Rust destructor
live across an `extern "C-unwind"` call to `nk_guarded_call`).

Verifies:
  1. Every emitted `__CxxFrameHandler3` FuncInfo matches LLVM's expected
     format (`magic == 0x19930522`, `es_types == 0`), and every `?catch$`
     funclet (emitted by Rust 2024 for `extern "C"` nounwind barriers) is a
     verified abort-only pad calling exclusively `panic_cannot_unwind` /
     `panic_nounwind` (no arbitrary catch handlers).
  2. Every non-wrapper direct caller of `nk_guarded_call` / `kcore::seh::call` /
     `DriverCall::call` that holds a real Rust destructor (excluding verified
     abort-only `panic_cannot_unwind` / `panic_nounwind` pads) across the call
     is listed in `tools/unwind_audit_allowlist.toml`, with no stale entries.
"""

from __future__ import annotations

import argparse
import bisect
import collections
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_ALLOWLIST = ROOT / "tools" / "unwind_audit_allowlist.toml"

MACHINE_AMD64 = 0x8664
MACHINE_ARM64 = 0xAA64
FH3_MAGIC = 0x19930522
MAX_ABORT_PAD_BYTES = 0x28

# `kcore::seh::call`, mangled: the path's parts, each after its length.
SEH_CALL_RE = re.compile(r"5kcore3seh4call(?!_)")
WRAPPER_RE = re.compile(
    r"^kcore::seh::(?:drop_on_unwind(?:_preserving_user|_with)?|with_undo|system_service)(?!::(?:run|undo)(?:$|::|<))(?:$|::|<)"
)
LEGACY_HASH_RE = re.compile(r"::h[0-9a-f]{16}$")
DISAMBIGUATOR_RE = re.compile(r"(?<=[A-Za-z0-9_])\[[0-9a-f]{1,16}\]")
CONST_TYPE_RE = re.compile(r"(?<=\d): (?:[ui](?:8|16|32|64|128|size)|bool|char)\b")
LLVM_SUFFIX_RE = re.compile(r" \(\.[A-Za-z0-9_.]+\)$")
SINK_RE = re.compile(r"bugcheck|panic|5abort|9unhandled|12unsearchable|fatal")
DISASM_LINE_RE = re.compile(r"^\s*([0-9a-f]+):\s+(\S+)\s*(.*)$")


def _u16(buf: bytes, off: int) -> int:
    return struct.unpack_from("<H", buf, off)[0]


def _u32(buf: bytes, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def _i32(buf: bytes, off: int) -> int:
    return struct.unpack_from("<i", buf, off)[0]


class PE:
    """Minimal PE32+ reader for `.pdata`/`.xdata` and FuncInfo tables."""

    def __init__(self, data: bytes):
        self.data = data
        if len(data) < 0x40 or data[:2] != b"MZ":
            raise ValueError("not a PE image")
        pe = _u32(data, 0x3C)
        if data[pe : pe + 4] != b"PE\0\0":
            raise ValueError("missing PE signature")
        self.machine = _u16(data, pe + 4)
        nsec = _u16(data, pe + 6)
        optsz = _u16(data, pe + 20)
        opt = pe + 24
        self.base = struct.unpack_from("<Q", data, opt + 24)[0]
        ddir = opt + 112
        self.pdata_rva = _u32(data, ddir + 3 * 8)
        self.pdata_size = _u32(data, ddir + 3 * 8 + 4)
        self.secs: list[tuple[str, int, int, int, int]] = []
        s = opt + optsz
        for _ in range(nsec):
            name = data[s : s + 8].rstrip(b"\0").decode("ascii", errors="replace")
            vsz, va, rsz, ro = struct.unpack_from("<IIII", data, s + 8)
            self.secs.append((name, va, vsz, ro, rsz))
            s += 40

    def off(self, rva: int) -> int:
        for _, va, vsz, ro, rsz in self.secs:
            if va <= rva < va + max(vsz, rsz):
                return ro + (rva - va)
        raise ValueError(f"rva {rva:#x} is outside all PE sections")

    def rd(self, rva: int, n: int) -> bytes:
        o = self.off(rva)
        return self.data[o : o + n]

    def u32(self, rva: int) -> int:
        return _u32(self.data, self.off(rva))

    def i32(self, rva: int) -> int:
        return _i32(self.data, self.off(rva))


def x64_functions(pe: PE) -> list[dict]:
    out = []
    for o in range(0, pe.pdata_size, 12):
        b, e, ui = struct.unpack("<III", pe.rd(pe.pdata_rva + o, 12))
        if b == 0 and e == 0:
            continue
        hdr = pe.rd(ui, 4)
        flags = hdr[0] >> 3
        ncodes = hdr[2]
        handler = data = None
        if flags & 3:
            p = ui + 4 + ((ncodes + 1) & ~1) * 2
            handler = pe.u32(p)
            data = p + 4
        out.append({"begin": b, "end": e, "handler": handler, "data": data})
    return out


def arm64_functions(pe: PE) -> list[dict]:
    out = []
    for o in range(0, pe.pdata_size, 8):
        b, w = struct.unpack("<II", pe.rd(pe.pdata_rva + o, 8))
        if w & 3:
            out.append(
                {
                    "begin": b,
                    "end": b + ((w >> 2) & 0x7FF) * 4,
                    "handler": None,
                    "data": None,
                }
            )
            continue
        h = pe.u32(w)
        flen = (h & 0x3FFFF) * 4
        x = (h >> 20) & 1
        e = (h >> 21) & 1
        ecount = (h >> 22) & 0x1F
        cwords = (h >> 27) & 0x1F
        p = w + 4
        if ecount == 0 and cwords == 0:
            h2 = pe.u32(p)
            ecount = h2 & 0xFFFF
            cwords = (h2 >> 16) & 0xFF
            p += 4
        if not e:
            p += ecount * 4
        p += cwords * 4
        handler = data = None
        if x:
            handler = pe.u32(p)
            data = p + 4
        out.append({"begin": b, "end": b + flen, "handler": handler, "data": data})
    return out


def parse_funcinfo(pe: PE, rva: int) -> dict:
    raw = pe.rd(rva, 40)
    fields = (
        "magic",
        "max_state",
        "unwind_map",
        "n_try",
        "try_map",
        "n_ip",
        "ip_map",
        "unwind_help",
        "es_types",
        "eh_flags",
    )
    fi = dict(zip(fields, struct.unpack("<IiIIIIIiIi", raw)))
    fi["unwind"] = [
        (pe.i32(fi["unwind_map"] + 8 * i), pe.u32(fi["unwind_map"] + 8 * i + 4))
        for i in range(fi["max_state"])
    ]
    catch_handlers: list[int] = []
    for i in range(fi["n_try"]):
        entry = fi["try_map"] + 20 * i
        n_catches = pe.i32(entry + 12)
        handler_array = pe.u32(entry + 16)
        for j in range(n_catches):
            # MSVC FH3 HandlerType (x64/arm64, 20 bytes):
            # adjectives(u32), pType(u32), dispCatchObj(i32), addressOfHandler(u32), dispFrame(u32)
            addr = pe.u32(handler_array + 20 * j + 12)
            if addr:
                catch_handlers.append(addr)
    fi["catch_handlers"] = catch_handlers
    fi["ip2state"] = [
        (pe.u32(fi["ip_map"] + 8 * i), pe.i32(fi["ip_map"] + 8 * i + 4))
        for i in range(fi["n_ip"])
    ]
    return fi


def state_for(fi: dict, pc_rva: int) -> int:
    """Return the last IP-to-state entry at or below `pc_rva` (or `-1`)."""
    st = -1
    for ip, s in fi["ip2state"]:
        if ip <= pc_rva:
            st = s
        else:
            break
    return st


def find_demangler() -> str:
    """Locate an installed Rust-capable C++/Rust demangler (`llvm-cxxfilt` or `c++filt`)."""
    for tool in ("llvm-cxxfilt", "c++filt"):
        path = shutil.which(tool)
        if path:
            return path
    raise FileNotFoundError("neither `llvm-cxxfilt` nor `c++filt` found on PATH")


def demangle_batch(symbols: list[str], demangler: str | None = None) -> dict[str, str]:
    """Demangle Rust v0/legacy symbols in one batch via `llvm-cxxfilt` or `c++filt`."""
    mangled = sorted({s for s in symbols if s.startswith(("_R", "_ZN"))})
    if not mangled:
        return {}
    tool = demangler or find_demangler()
    proc = subprocess.run(
        [tool],
        input="\n".join(mangled) + "\n",
        capture_output=True,
        text=True,
        check=True,
    )
    out_lines = proc.stdout.splitlines()
    if len(out_lines) != len(mangled):
        raise RuntimeError(
            f"{tool} line count mismatch: expected {len(mangled)}, got {len(out_lines)}"
        )
    return dict(zip(mangled, out_lines))


def normalize_demangled(demangled: str) -> str:
    """Normalize a demangled Rust symbol to a crate-hash-free, tool-agnostic path."""
    # Strip trailing LLVM clone/numeric suffixes (` (.llvm.1234)` / ` (.0)`),
    # GNU `c++filt` `[<hex>]` v0 crate disambiguators and const-generic type
    # annotations (`16: usize`), legacy `::h<16hex>` hashes, and `nkkernel::`.
    cleaned = LLVM_SUFFIX_RE.sub("", demangled)
    cleaned = DISAMBIGUATOR_RE.sub("", cleaned)
    cleaned = CONST_TYPE_RE.sub("", cleaned)
    return LEGACY_HASH_RE.sub("", cleaned).replace("nkkernel::", "")


def normalize_symbol(mangled: str, demangled_map: dict[str, str] | None = None) -> str:
    """Normalize a mangled Rust symbol to a crate-hash-free readable path."""
    if not mangled.startswith(("_R", "_ZN")):
        return mangled
    if demangled_map is not None and mangled in demangled_map:
        dem = demangled_map[mangled]
    else:
        dem = demangle_batch([mangled]).get(mangled, mangled)
    return normalize_demangled(dem)


def is_abort_pad_targets(call_targets: set[int], pcu_targets: set[int], func_size: int) -> bool:
    """True iff a funclet is a small abort-only pad calling exclusively `panic_*unwind`."""
    return bool(call_targets) and call_targets <= pcu_targets and func_size <= MAX_ABORT_PAD_BYTES


def validate_funcinfo_header(fi: dict) -> bool:
    """True iff FuncInfo carries LLVM's expected FH3 magic and empty exception-spec list."""
    return fi["magic"] == FH3_MAGIC and fi["es_types"] == 0


def parse_map(map_text: str, image_base: int) -> dict[int, str]:
    names: dict[int, str] = {}
    for line in map_text.splitlines():
        parts = line.split()
        if len(parts) >= 3 and ":" in parts[0] and len(parts[2]) == 16:
            try:
                rva = int(parts[2], 16) - image_base
            except ValueError:
                continue
            if rva >= 0:
                names.setdefault(rva, parts[1])
    return names


def load_allowlist(path: pathlib.Path) -> set[str]:
    if not path.exists():
        return set()
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    entries = data.get("direct_callers", [])
    if not isinstance(entries, list) or not all(isinstance(x, str) for x in entries):
        raise ValueError(f"{path}: `direct_callers` must be a list of strings")
    return set(entries)


def write_allowlist(path: pathlib.Path, entries: list[str]) -> None:
    lines = [
        "# Exact-equality allowlist for `tools/unwind_audit.py` (`make unwind-audit`).",
        "# Every non-wrapper direct caller of `kcore::seh::call` / `nk_guarded_call`",
        "# that holds a real Rust destructor across the call must be listed here.",
        "# New entries fail the audit; fixed entries must be removed so this list",
        "# only shrinks.",
        "",
        "direct_callers = [",
    ]
    for item in sorted(entries):
        lines.append(f'    "{item}",')
    lines.append("]")
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def judge_allowlist(found: set[str], allowed: set[str]) -> tuple[list[str], list[str]]:
    """Return `(unexpected, stale)` compared to `allowed`."""
    return sorted(found - allowed), sorted(allowed - found)


def is_guarded_callee(name: str) -> bool:
    """Whether calling the function of this mangled `name` is calling a driver."""
    return not name.startswith("?") and (
        name == "nk_guarded_call"
        or SEH_CALL_RE.search(name) is not None
        or "10DriverCall4call" in name
    )


def analyze_image(image_path: pathlib.Path, map_path: pathlib.Path) -> dict:
    pe = PE(image_path.read_bytes())
    names = parse_map(map_path.read_text(encoding="utf-8", errors="replace"), pe.base)
    demangled_map = demangle_batch(list(names.values()))
    if pe.machine == MACHINE_AMD64:
        funcs = x64_functions(pe)
    elif pe.machine == MACHINE_ARM64:
        funcs = arm64_functions(pe)
    else:
        raise ValueError(f"unsupported PE machine {pe.machine:#x}")

    funcs.sort(key=lambda f: f["begin"])
    begins = [f["begin"] for f in funcs]

    def owner(rva: int) -> dict | None:
        i = bisect.bisect_right(begins, rva) - 1
        return funcs[i] if i >= 0 and rva < funcs[i]["end"] else None

    finfo: dict[int, dict] = {}
    funclets: set[int] = set()
    catch_funclets: set[int] = set()
    bad_funcinfo: list[str] = []
    for f in funcs:
        if f["handler"] and names.get(f["handler"], "") == "__CxxFrameHandler3":
            sym_raw = names.get(f["begin"], "")
            if sym_raw.startswith("?"):
                funclets.add(f["begin"])
                if sym_raw.startswith("?catch$"):
                    catch_funclets.add(f["begin"])
                continue
            fi = parse_funcinfo(pe, pe.u32(f["data"]))
            if not validate_funcinfo_header(fi):
                bad_funcinfo.append(
                    f"{normalize_symbol(sym_raw or hex(f['begin']), demangled_map)}: "
                    f"magic={fi['magic']:#x} n_try={fi['n_try']} es_types={fi['es_types']:#x}"
                )
            finfo[f["begin"]] = fi
            funclets.update(act for _, act in fi["unwind"] if act)
            funclets.update(fi["catch_handlers"])
            catch_funclets.update(fi["catch_handlers"])

    dis = subprocess.run(
        ["llvm-objdump", "-d", "--no-show-raw-insn", str(image_path)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout

    calls: dict[int, list[tuple[int, int]]] = collections.defaultdict(list)
    edges: dict[int, set[int]] = collections.defaultdict(set)
    pending: tuple[int, int] | None = None
    for line in dis.splitlines():
        m = DISASM_LINE_RE.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16) - pe.base
        if pending is not None:
            src, tgt = pending
            calls[src].append((addr, tgt))
            pending = None
        op, arg = m.group(2), m.group(3)
        if op in ("callq", "call", "jmp", "bl", "b") and arg.startswith("0x"):
            tgt = int(arg.split()[0], 16) - pe.base
            o, t = owner(addr), owner(tgt)
            if o and (
                (t and t["begin"] == tgt and tgt != o["begin"])
                or (t is None and tgt in names)
            ):
                edges[o["begin"]].add(tgt)
                if op not in ("jmp", "b"):
                    pending = (o["begin"], tgt)

    guarded = {r for r, n in names.items() if n == "nk_guarded_call"}
    if not guarded:
        raise RuntimeError("nk_guarded_call not found in link map")

    direct = {
        r
        for r, n in names.items()
        if is_guarded_callee(n)
    }
    if not any(SEH_CALL_RE.search(names[r]) for r in direct):
        raise RuntimeError(
            "kcore::seh::call not found in link map: SEH_CALL_RE no longer names it"
        )

    rev: dict[int, set[int]] = collections.defaultdict(set)
    for src, tgts in edges.items():
        for tgt in tgts:
            rev[tgt].add(src)
    sinks = {r for r, n in names.items() if SINK_RE.search(n)}
    reach = set(guarded)
    work = list(guarded)
    while work:
        cur = work.pop()
        for src in rev[cur]:
            if src not in reach and src not in sinks:
                reach.add(src)
                work.append(src)

    pcu = {
        r
        for r, n in names.items()
        if "panic_cannot_unwind" in n or "panic_nounwind" in n
    }
    fsize = {f["begin"]: f["end"] - f["begin"] for f in funcs}

    def is_abort_pad(fl: int) -> bool:
        # Include tail-call `jmp` edges (present in `edges[fl]`) as well as `call`
        # targets so every `?dtor$` and `?catch$` pad is verified by actual target.
        tgts = {t for _, t in calls.get(fl, ())} | edges.get(fl, set())
        return is_abort_pad_targets(tgts, pcu, fsize.get(fl, 999))

    # Every `?catch$` funclet must be a verified `extern "C"` nounwind abort pad;
    # any real catch handler fails the audit.
    for fl in sorted(catch_funclets):
        if not is_abort_pad(fl):
            bad_funcinfo.append(
                f"non-abort catch funclet {names.get(fl, hex(fl))} (size={fsize.get(fl, -1)})"
            )

    def real_actions(fi: dict, ret_rva: int) -> list[int]:
        st = state_for(fi, ret_rva)
        actions: list[int] = []
        while st != -1:
            to, act = fi["unwind"][st]
            if act and not is_abort_pad(act):
                actions.append(act)
            st = to
        return actions

    transitive_real: set[str] = set()
    direct_real_all: set[str] = set()
    direct_real_non_wrapper: set[str] = set()
    for fb, fi in finfo.items():
        if fb in funclets:
            continue
        sym = normalize_symbol(names.get(fb, hex(fb)), demangled_map)
        for ret, tgt in calls.get(fb, ()):
            if tgt in reach and real_actions(fi, ret):
                transitive_real.add(sym)
            if tgt in direct and real_actions(fi, ret):
                direct_real_all.add(sym)
                if not WRAPPER_RE.search(sym):
                    direct_real_non_wrapper.add(sym)

    n_abort = sum(1 for fl in funclets if is_abort_pad(fl))
    return {
        "parents": sum(1 for f in funcs if f["begin"] not in funclets),
        "with_funcinfo": len(finfo),
        "funclets": len(funclets),
        "abort_pads": n_abort,
        "real_funclets": len(funclets) - n_abort,
        "reach": len(reach),
        "transitive_real": sorted(transitive_real),
        "direct_real_all": sorted(direct_real_all),
        "direct_real_non_wrapper": sorted(direct_real_non_wrapper),
        "bad_funcinfo": bad_funcinfo,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("image", type=pathlib.Path, help="Path to unwind-audit nkkrnl.efi")
    ap.add_argument("map", type=pathlib.Path, help="Path to unwind-audit nkkrnl.map")
    ap.add_argument(
        "--allowlist",
        type=pathlib.Path,
        default=DEFAULT_ALLOWLIST,
        help="Path to allowlist TOML (default: tools/unwind_audit_allowlist.toml)",
    )
    ap.add_argument(
        "--write-allowlist",
        action="store_true",
        help="Write the observed non-wrapper direct callers to the allowlist file",
    )
    ap.add_argument(
        "--verbose",
        action="store_true",
        help="Print every observed direct caller with a real destructor",
    )
    args = ap.parse_args(argv)

    report = analyze_image(args.image, args.map)
    print(
        f"unwind-audit: functions={report['parents']} funcinfo={report['with_funcinfo']} "
        f"funclets={report['funclets']} (abort_pads={report['abort_pads']}, real={report['real_funclets']})"
    )
    print(
        f"unwind-audit: reach_guarded={report['reach']} "
        f"transitive_real={len(report['transitive_real'])} "
        f"direct_real_non_wrapper={len(report['direct_real_non_wrapper'])}"
    )

    if report["bad_funcinfo"]:
        for bad in report["bad_funcinfo"]:
            print(f"ERROR: invalid FuncInfo: {bad}", file=sys.stderr)
        return 1

    found = set(report["direct_real_non_wrapper"])
    if args.verbose:
        for sym in sorted(found):
            print(f"  direct-caller: {sym}")

    if args.write_allowlist:
        write_allowlist(args.allowlist, sorted(found))
        print(f"unwind-audit: wrote {len(found)} entry/entries to {args.allowlist}")
        return 0

    allowed = load_allowlist(args.allowlist)
    unexpected, stale = judge_allowlist(found, allowed)
    for sym in unexpected:
        print(
            f"ERROR: new direct caller of kcore::seh::call owns a real destructor across the call: {sym}",
            file=sys.stderr,
        )
    for sym in stale:
        print(
            f"ERROR: stale entry in {args.allowlist} (no longer owns a destructor across kcore::seh::call): {sym}",
            file=sys.stderr,
        )
    if unexpected or stale:
        return 1
    print("unwind-audit: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
