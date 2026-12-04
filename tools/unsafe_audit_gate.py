#!/usr/bin/env python3
"""Unsafe-code audit ratchet and structural gate for NK (`doc/UNSAFE.md`).

Enforces five mechanical invariants in `make gate-fast`:
  1. Per-subsystem ratchet ceilings (`tools/unsafe_ratchet.toml`) on
     `unsafe {`, `per the contract`, provenance round-trips, `.body()`,
     and `mode: i8` (counts may only stay flat or decrease).
  2. Every zero-unsafe leaf `.rs` file in `kernel/` and `lib/` carries
     `#![deny(unsafe_code)]` or `#![forbid(unsafe_code)]` (either directly
     or inherited from a crate root / parent module without `allow(unsafe_code)`).
  3. Zero `cfg(target_arch` outside `kernel/arch/` and `kernel/selftest/`.
  4. Zero `transmute` into `extern "C" fn` outside `kernel/ke/seh.rs` and
     selftest code.
  5. S1-shape check: non-`unsafe`, non-`extern` `pub`/`pub(...)` functions
     taking raw pointers whose body contains an `unsafe` block dereferencing
     that pointer must appear in `s1_allowlist` (which may only shrink).
"""

from __future__ import annotations

import argparse
import collections
import pathlib
import re
import sys
import tomllib

METRICS = (
    "unsafe_blocks",
    "per_the_contract",
    "provenance",
    "dot_body",
    "mode_i8",
)

DENY_OR_FORBID_RE = re.compile(
    r"#!\[(?:(?:deny|forbid)\(unsafe_code\)|cfg_attr\((?:[^()]|\([^()]*\))*,\s*(?:deny|forbid)\(unsafe_code\)\))\]"
)
UNSAFE_TOKEN_RE = re.compile(r"(?:\bunsafe\b|\b(?:global_asm|asm)!)")
EXT_SUBMOD_RE = re.compile(
    r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+[a-zA-Z0-9_]+\s*;"
)
FN_SIG_RE = re.compile(
    r"(?m)^(?P<indent>[ \t]*)"
    r"(?P<vis>pub(?:\([^)]*\))?\s+)"
    r"(?P<qual>(?:const\s+)?(?:async\s+)?)"
    r"(?P<unsafe>unsafe\s+)?"
    r"(?P<extern>extern\s+\"[^\"]+\"\s+)?"
    r"fn\s+(?P<name>[a-zA-Z0-9_]+)"
    r"(?:<[^>{;]*>)?"
    r"\s*\((?P<args>[^)]*)\)"
)
RAW_PTR_PARAM_RE = re.compile(
    r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*\*(?:const|mut)\b"
)
CFG_TARGET_ARCH_RE = re.compile(r"#\[cfg\([^]]*target_arch\b")
TRANSMUTE_EXTERN_FN_RE = re.compile(
    r"(?:\btransmute\b[^\n]*\bextern\s+\"C\"\s+fn\b|\bextern\s+\"C\"\s+fn\b[^\n]*\btransmute\b)"
)
LINE_COMMENT_RE = re.compile(r"//[^\n]*")
BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)


def strip_comments(src: str) -> str:
    """Remove Rust line and non-nested block comments for lexical checks."""
    return LINE_COMMENT_RE.sub("", BLOCK_COMMENT_RE.sub("", src))


def subsystem_of(rel_path: pathlib.Path) -> str:
    """Return subsystem bucket under `kernel/` (e.g. `mm`, `ke`, or `root`)."""
    parts = rel_path.parts
    if len(parts) >= 3 and parts[0] == "kernel":
        return parts[1]
    return "root"


def measure_metrics(repo: pathlib.Path) -> dict[str, dict[str, int]]:
    """Measure ratchet metrics per subsystem under `kernel/`."""
    counts: dict[str, collections.Counter[str]] = collections.defaultdict(
        collections.Counter
    )
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return {}
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        sub = subsystem_of(rel)
        txt = path.read_text(encoding="utf-8")
        counts[sub]["unsafe_blocks"] += len(re.findall(r"\bunsafe\s*\{", txt))
        counts[sub]["per_the_contract"] += len(
            re.findall(r"per the contract", txt, re.IGNORECASE)
        )
        counts[sub]["provenance"] += len(
            re.findall(r"(?:expose|with_exposed)_provenance", txt)
        )
        counts[sub]["dot_body"] += len(re.findall(r"\.body\(\)", txt))
        counts[sub]["mode_i8"] += len(re.findall(r"\bmode\s*:\s*i8\b", txt))
    return {
        sub: {m: counts[sub][m] for m in METRICS} for sub in sorted(counts)
    }


def check_ratchet(
    measured: dict[str, dict[str, int]], ratchet: dict
) -> tuple[list[str], list[str]]:
    """Compare measured counts against `tools/unsafe_ratchet.toml` ceilings."""
    errors: list[str] = []
    notes: list[str] = []
    subsystems = ratchet.get("subsystems", {})

    for sub, m in sorted(measured.items()):
        if sub not in subsystems:
            if any(m[k] > 0 for k in METRICS):
                errors.append(
                    f"ratchet: new kernel subsystem `{sub}` has non-zero unsafe metrics "
                    f"{m}; register it in tools/unsafe_ratchet.toml"
                )
            continue
        ceil = subsystems[sub]
        for k in METRICS:
            cur = m[k]
            limit = int(ceil.get(k, 0))
            if cur > limit:
                errors.append(
                    f"ratchet: kernel/{sub} `{k}` increased from ceiling {limit} to {cur}"
                )
            elif cur < limit:
                notes.append(
                    f"ratchet: kernel/{sub} `{k}` improved ({cur} < ceiling {limit})"
                )

    total_ceil = ratchet.get("total", {})
    if total_ceil:
        for k in METRICS:
            cur = sum(m[k] for m in measured.values())
            limit = int(total_ceil.get(k, 0))
            if cur > limit:
                errors.append(
                    f"ratchet: total `{k}` increased from ceiling {limit} to {cur}"
                )
    return errors, notes


def parent_covers_deny(repo: pathlib.Path, rel: pathlib.Path) -> bool:
    """Return True if an enclosing crate root or parent module denies unsafe_code."""
    parts = rel.parts
    mod_name = rel.stem
    outer_deny_re = re.compile(
        rf"#\[(?:deny|forbid)\(unsafe_code\)\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+{re.escape(mod_name)}\s*;"
    )
    allow_re = re.compile(
        rf"#\[allow\(unsafe_code\)\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+{re.escape(mod_name)}\s*;"
    )

    def _parent_denies(parent_file: pathlib.Path) -> bool:
        if not parent_file.exists() or parent_file == repo / rel:
            return False
        pcode = strip_comments(parent_file.read_text(encoding="utf-8"))
        if outer_deny_re.search(pcode):
            return True
        if DENY_OR_FORBID_RE.search(pcode) and not allow_re.search(pcode):
            return True
        return False

    if len(parts) >= 3 and parts[0] == "lib":
        if _parent_denies(repo / "lib" / parts[1] / "lib.rs"):
            return True
    if parts[0] == "kernel" and len(parts) >= 3:
        parent_dir = (repo / rel).parent
        for cand in (parent_dir.with_suffix(".rs"), parent_dir / "mod.rs"):
            if _parent_denies(cand):
                return True
    return False


def check_zero_unsafe_deny(repo: pathlib.Path) -> list[str]:
    """Require `#![deny(unsafe_code)]` / `#![forbid(unsafe_code)]` on zero-unsafe leaf files."""
    errors: list[str] = []
    for root_name in ("kernel", "lib"):
        root = repo / root_name
        if not root.exists():
            continue
        for path in sorted(root.rglob("*.rs")):
            rel = path.relative_to(repo)
            txt = path.read_text(encoding="utf-8")
            code = strip_comments(txt)
            if DENY_OR_FORBID_RE.search(code):
                continue
            if UNSAFE_TOKEN_RE.search(code):
                continue
            if parent_covers_deny(repo, rel):
                continue
            # Parent `mod.rs` / `lib.rs` / `list.rs` declaring child modules that contain
            # `unsafe` cannot carry `#![deny(unsafe_code)]` without propagating it.
            if EXT_SUBMOD_RE.search(code):
                continue
            errors.append(
                f"deny-unsafe: `{rel.as_posix()}` has zero `unsafe` but lacks "
                "`#![deny(unsafe_code)]` or `#![forbid(unsafe_code)]`"
            )
    return errors


def check_cfg_target_arch(repo: pathlib.Path) -> list[str]:
    """Forbid `#[cfg(...target_arch...)]` in `kernel/` outside `arch/` and `selftest/`."""
    errors: list[str] = []
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return errors
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        if len(rel.parts) >= 2 and rel.parts[1] in ("arch", "selftest"):
            continue
        txt = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(txt.splitlines(), 1):
            if CFG_TARGET_ARCH_RE.search(line):
                errors.append(
                    f"arch-cfg: `{rel.as_posix()}:{lineno}` uses `cfg(target_arch)` "
                    "outside `kernel/arch/` (ARCH-14)"
                )
    return errors


def check_transmute_extern_fn(repo: pathlib.Path) -> list[str]:
    """Forbid transmuting raw pointers into `extern \"C\" fn` outside `ke/seh.rs` and selftest."""
    errors: list[str] = []
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return errors
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        rel_str = rel.as_posix()
        if rel_str == "kernel/ke/seh.rs" or (
            len(rel.parts) >= 2 and rel.parts[1] == "selftest"
        ):
            continue
        txt = path.read_text(encoding="utf-8")
        # Track `#[cfg(feature = "selftest")]` functions/modules roughly by skipping
        # lines inside blocks preceded by `#[cfg(feature = "selftest")]`.
        lines = txt.splitlines()
        in_selftest_depth = 0
        pending_selftest = False
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if '#[cfg(feature = "selftest")]' in stripped:
                pending_selftest = True
            if pending_selftest:
                opens = line.count("{")
                closes = line.count("}")
                if opens > 0:
                    in_selftest_depth += opens - closes
                    pending_selftest = False
                    if in_selftest_depth <= 0:
                        in_selftest_depth = 0
                    continue
            elif in_selftest_depth > 0:
                in_selftest_depth += line.count("{") - line.count("}")
                if in_selftest_depth <= 0:
                    in_selftest_depth = 0
                continue
            if TRANSMUTE_EXTERN_FN_RE.search(line):
                errors.append(
                    f"driver-fn: `{rel_str}:{lineno}` transmutes into `extern \"C\" fn` "
                    "outside `kernel/ke/seh.rs` (use `DriverFn` / `seh::call`)"
                )
    return errors


def find_s1_candidates(repo: pathlib.Path) -> set[str]:
    """Find non-`unsafe`, non-`extern` pub functions dereferencing raw pointer params."""
    found: set[str] = set()
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return found
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        if len(rel.parts) >= 2 and rel.parts[1] == "selftest":
            continue
        txt = path.read_text(encoding="utf-8")
        for m in FN_SIG_RE.finditer(txt):
            if m.group("unsafe") or m.group("extern"):
                continue
            args = m.group("args")
            ptr_params = RAW_PTR_PARAM_RE.findall(args)
            if not ptr_params:
                continue
            # Find first `{` or `;` after signature; ignore declarations (`;`).
            brace_pos = -1
            for i in range(m.end(), len(txt)):
                ch = txt[i]
                if ch == ";":
                    break
                if ch == "{":
                    brace_pos = i
                    break
            if brace_pos == -1:
                continue
            depth = 0
            end = brace_pos
            for i in range(brace_pos, len(txt)):
                ch = txt[i]
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        end = i
                        break
            body = strip_comments(txt[brace_pos : end + 1])
            if "unsafe" not in body:
                continue
            for param in ptr_params:
                deref_re = re.compile(
                    rf"(?:\*{re.escape(param)}\b"
                    rf"|\b{re.escape(param)}\.(?:read|read_unaligned|read_volatile|"
                    rf"write|write_unaligned|write_volatile|as_ref|as_mut|"
                    rf"add|sub|offset|copy_to|copy_from)\b)"
                )
                if deref_re.search(body):
                    found.add(f"{rel.as_posix()}::{m.group('name')}")
                    break
    return found


def check_s1_shape(repo: pathlib.Path, ratchet: dict) -> list[str]:
    """Enforce zero new S1-shape functions and zero stale allowlist entries."""
    errors: list[str] = []
    allow = set(ratchet.get("s1_allowlist", []))
    found = find_s1_candidates(repo)
    for item in sorted(found - allow):
        errors.append(
            f"s1-shape: `{item}` is a safe `pub` fn that dereferences a raw pointer "
            "parameter (mark `unsafe fn` or convert to a safe owner)"
        )
    for stale in sorted(allow - found):
        errors.append(
            f"s1-shape: stale entry `{stale}` in tools/unsafe_ratchet.toml `s1_allowlist` "
            "(remove it to lock in the improvement)"
        )
    return errors


def format_ratchet_toml(
    measured: dict[str, dict[str, int]], s1_items: set[str]
) -> str:
    """Render `tools/unsafe_ratchet.toml` from current measurements."""
    lines = [
        "# Ratchet ceilings for `tools/unsafe_audit_gate.py` (doc/UNSAFE.md §7).",
        "# Counts may only stay flat or decrease; regenerate only to tighten ceilings.",
        "",
        "s1_allowlist = [",
    ]
    for item in sorted(s1_items):
        lines.append(f'    "{item}",')
    lines.append("]")
    lines.append("")
    lines.append("[total]")
    for k in METRICS:
        lines.append(f"{k} = {sum(m[k] for m in measured.values())}")
    lines.append("")
    for sub, m in sorted(measured.items()):
        lines.append(f"[subsystems.{sub}]")
        for k in METRICS:
            lines.append(f"{k} = {m[k]}")
        lines.append("")
    return "\n".join(lines)


def run_all_checks(
    repo: pathlib.Path, ratchet_path: pathlib.Path
) -> tuple[list[str], list[str]]:
    """Run all five unsafe-audit checks against `repo`."""
    ratchet = tomllib.loads(ratchet_path.read_text(encoding="utf-8"))
    measured = measure_metrics(repo)
    errors: list[str] = []
    notes: list[str] = []

    r_err, r_notes = check_ratchet(measured, ratchet)
    errors.extend(r_err)
    notes.extend(r_notes)
    errors.extend(check_zero_unsafe_deny(repo))
    errors.extend(check_cfg_target_arch(repo))
    errors.extend(check_transmute_extern_fn(repo))
    errors.extend(check_s1_shape(repo, ratchet))
    return errors, notes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent.parent,
        help="Repository root (defaults to parent of tools/)",
    )
    parser.add_argument(
        "--ratchet",
        type=pathlib.Path,
        default=None,
        help="Path to unsafe_ratchet.toml",
    )
    parser.add_argument(
        "--print-ratchet",
        action="store_true",
        help="Print current metrics as TOML to stdout and exit",
    )
    args = parser.parse_args(argv)
    repo = args.repo.resolve()
    ratchet_path = args.ratchet or (repo / "tools" / "unsafe_ratchet.toml")

    if args.print_ratchet:
        measured = measure_metrics(repo)
        s1_items = find_s1_candidates(repo)
        sys.stdout.write(format_ratchet_toml(measured, s1_items))
        return 0

    errors, notes = run_all_checks(repo, ratchet_path)
    for note in notes:
        print(note)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(
            f"unsafe-audit-gate: FAILED ({len(errors)} violation(s))",
            file=sys.stderr,
        )
        return 1
    print("unsafe-audit-gate: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
