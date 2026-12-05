#!/usr/bin/env python3
"""Unsafe-code audit ratchet and structural gate for NK (`doc/UNSAFE.md`).

Enforces mechanical invariants in `make gate-fast`:
  1. Per-subsystem ratchet ceilings (`tools/unsafe_ratchet.toml`).
  2. Trusted-base file manifest (`tools/unsafe_tcb.txt`): every production file
     in `kernel/` (excluding `kernel/selftest/`) and `lib/` containing `unsafe`
     or inline assembly must be listed; stale entries fail.
  3. Every zero-unsafe leaf `.rs` file in `kernel/` and `lib/` carries
     `#![deny(unsafe_code)]` or `#![forbid(unsafe_code)]` (directly or
     inherited from a crate root / parent module without `allow(unsafe_code)`).
  4. Zero `cfg(target_arch)` outside `kernel/arch/` and `kernel/selftest/`.
  5. Statement-scoped `transmute` check: `transmute` / `transmute_copy` into
     function pointers (including multi-line rustfmt breaks and type aliases)
     is forbidden outside `kernel/ke/seh.rs`, selftest, and the shrinking
     `transmute_allowlist`.
  6. Widened S1-shape check: non-`unsafe` functions of any visibility (including
     safe `extern "C"` functions) taking raw-pointer parameters used inside
     `unsafe` blocks (direct deref or forwarding), or casting `usize`/`u64`
     parameters to pointers, must appear in the shrinking `s1_allowlist`.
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
ALLOW_UNSAFE_RE = re.compile(r"#!?\[allow\(unsafe_code\)\]")
UNSAFE_TOKEN_RE = re.compile(r"(?:\bunsafe\b|\b(?:global_asm|asm)!)")
UNSAFE_CODE_RE = re.compile(
    r"(?:\bunsafe\s*(?:\{|fn\b|impl\b|trait\b|extern\b)|\b(?:global_asm|asm)!)"
)
EXT_SUBMOD_RE = re.compile(
    r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+[a-zA-Z0-9_]+\s*;"
)
FN_HEAD_RE = re.compile(
    r"(?m)^(?P<indent>[ \t]*)"
    r"(?P<vis>pub(?:\([^)]*\))?\s+)?"
    r"(?P<qual>(?:const\s+)?(?:async\s+)?)"
    r"(?P<unsafe>unsafe\s+)?"
    r"(?P<extern>extern\s+\"[^\"]+\"\s+)?"
    r"fn\s+(?P<name>[a-zA-Z0-9_]+)"
)
RAW_PTR_TYPE_RE = re.compile(r"\*(?:const|mut)\b|\bNonNull\b|\bPVOID\b")
CFG_TARGET_ARCH_RE = re.compile(r"#\[cfg\([^]]*target_arch\b")
TRANSMUTE_RE = re.compile(r"\btransmute(?:_copy)?\b")
NON_FN_TRANSMUTE_RE = re.compile(
    r"\btransmute\s*::\s*<\s*(?:GUID\s*,\s*\[\s*u8\s*;\s*16\s*\]"
    r"|Option<[^>]+>\s*,\s*\*(?:const|mut)\s+c_void)\s*>"
)


_COMMENT_OR_STRING_RE = re.compile(
    r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\[^'\n]{1,6}|[^'\\\n])'",
    re.DOTALL,
)
_COMMENT_KEEP_STR_RE = re.compile(
    r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\])*\"",
    re.DOTALL,
)


def _blank_keep_newlines(s: str) -> str:
    if "\n" not in s:
        return " " * len(s)
    return "".join("\n" if ch == "\n" else " " for ch in s)


def _strip_nested_block_comments(src: str) -> str:
    """Fallback for rare files containing nested `/* /* */ */` comments."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            end = src.find("\n", i)
            if end == -1:
                out.append(" " * (n - i))
                break
            out.append(" " * (end - i))
            i = end
        elif c == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
        elif c == '"':
            j = i + 1
            while j < n:
                if src[j] == "\\" and j + 1 < n:
                    j += 2
                elif src[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            out.append(src[i:j])
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def strip_comments(src: str) -> str:
    """Remove Rust line and block comments while preserving strings and newlines."""
    if "/*" in src and src.count("/*") > 1:
        # Handle potential nested block comments accurately.
        src = _strip_nested_block_comments(src)

    def _rep(m: re.Match[str]) -> str:
        tok = m.group(0)
        if tok.startswith('"'):
            return tok
        return _blank_keep_newlines(tok)

    return _COMMENT_KEEP_STR_RE.sub(_rep, src)


def strip_comments_and_strings(src: str) -> str:
    """Replace Rust comments, strings, and char literals with spaces (keeping newlines)."""
    if "/*" in src and src.count("/*") > 1:
        src = _strip_nested_block_comments(src)

    def _rep(m: re.Match[str]) -> str:
        tok = m.group(0)
        if tok.startswith('"'):
            return '"' + _blank_keep_newlines(tok[1:-1]) + '"'
        return _blank_keep_newlines(tok)

    return _COMMENT_OR_STRING_RE.sub(_rep, src)


def match_delim(s: str, pos: int, open_c: str, close_c: str) -> int:
    """Return index of matching closing delimiter for `s[pos] == open_c`, or -1."""
    depth = 0
    for i in range(pos, len(s)):
        ch = s[i]
        if ch == open_c:
            depth += 1
        elif ch == close_c:
            depth -= 1
            if depth == 0:
                return i
    return -1


def mask_cfg_test_items(raw: str, code: str) -> str:
    """Replace `#[cfg(feature = "selftest")]` / `#[cfg(test)]` items with spaces."""
    # Use comment-stripped text (keeping strings so cfg attr values stay intact).
    no_comments = strip_comments(raw)
    cfg_re = re.compile(r'#\[cfg\(\s*(?:feature\s*=\s*"selftest"|test)\s*\)\]')
    chars = list(code)
    for m in cfg_re.finditer(no_comments):
        i = m.end()
        # Skip subsequent attributes and whitespace before the annotated item.
        while i < len(no_comments):
            while i < len(no_comments) and no_comments[i].isspace():
                i += 1
            if i < len(no_comments) and no_comments[i : i + 2] == "#[":
                end_attr = match_delim(no_comments, i + 1, "[", "]")
                if end_attr == -1:
                    break
                i = end_attr + 1
            else:
                break
        # Find the item's terminating `;` or balanced `{ ... }`.
        brace = -1
        semi = -1
        j = i
        while j < len(code):
            ch = code[j]
            if ch == "{":
                brace = j
                break
            if ch == ";":
                semi = j
                break
            j += 1
        if brace != -1:
            end = match_delim(code, brace, "{", "}")
            if end == -1:
                end = len(code) - 1
        elif semi != -1:
            end = semi
        else:
            continue
        for k in range(m.start(), end + 1):
            if chars[k] != "\n":
                chars[k] = " "
    return "".join(chars)


def split_params(args: str) -> list[tuple[str, str]]:
    """Split a function parameter list into `(param_name, param_type)` pairs."""
    res: list[tuple[str, str]] = []
    cur: list[str] = []
    depth = 0
    for ch in args:
        if ch in "(<[{":
            depth += 1
        elif ch in ")>]}":
            depth -= 1
        elif ch == "," and depth == 0:
            part = "".join(cur).strip()
            cur = []
            if ":" in part:
                lhs, ty = part.split(":", 1)
                toks = lhs.strip().split()
                if toks:
                    name = toks[-1].lstrip("&")
                    if re.match(r"^[a-zA-Z_][a-zA-Z0-9_]*$", name):
                        res.append((name, ty.strip()))
            continue
        cur.append(ch)
    part = "".join(cur).strip()
    if ":" in part:
        lhs, ty = part.split(":", 1)
        toks = lhs.strip().split()
        if toks:
            name = toks[-1].lstrip("&")
            if re.match(r"^[a-zA-Z_][a-zA-Z0-9_]*$", name):
                res.append((name, ty.strip()))
    return res


def extract_unsafe_blocks(body: str) -> list[str]:
    """Return all top-level `unsafe { ... }` blocks inside `body`."""
    blocks: list[str] = []
    pos = 0
    for m in re.finditer(r"\bunsafe\s*\{", body):
        if m.start() < pos:
            continue
        brace = body.find("{", m.start())
        end = match_delim(body, brace, "{", "}")
        if end != -1:
            blocks.append(body[brace : end + 1])
            pos = end + 1
    return blocks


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
    return {sub: {m: counts[sub][m] for m in METRICS} for sub in sorted(counts)}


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


def file_forbids_unsafe(repo: pathlib.Path, rel: pathlib.Path, code: str) -> bool:
    """Return True if `rel` cannot contain unsafe code due to deny/forbid."""
    if DENY_OR_FORBID_RE.search(code) and not ALLOW_UNSAFE_RE.search(code):
        return True
    if parent_covers_deny(repo, rel) and not ALLOW_UNSAFE_RE.search(code):
        return True
    return False


def find_tcb_files(repo: pathlib.Path) -> set[str]:
    """Return production `.rs` files in `kernel/` (non-selftest) and `lib/` with `unsafe`/asm."""
    found: set[str] = set()
    for root_name in ("kernel", "lib"):
        root = repo / root_name
        if not root.exists():
            continue
        for path in sorted(root.rglob("*.rs")):
            rel = path.relative_to(repo)
            rel_str = rel.as_posix()
            if rel_str.startswith("kernel/selftest/"):
                continue
            raw = path.read_text(encoding="utf-8")
            no_comments = strip_comments(raw)
            if file_forbids_unsafe(repo, rel, no_comments):
                continue
            code = strip_comments_and_strings(raw)
            if UNSAFE_CODE_RE.search(code):
                found.add(rel_str)
    return found


def load_tcb_manifest(tcb_path: pathlib.Path) -> set[str]:
    """Load file paths from `tools/unsafe_tcb.txt` (ignoring blank lines and `#` comments)."""
    entries: set[str] = set()
    for raw in tcb_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        entries.add(line)
    return entries


def check_tcb_manifest(repo: pathlib.Path, tcb_path: pathlib.Path) -> list[str]:
    """Require exact match between `tools/unsafe_tcb.txt` and production unsafe files."""
    errors: list[str] = []
    manifest = load_tcb_manifest(tcb_path)
    actual = find_tcb_files(repo)
    for extra in sorted(actual - manifest):
        errors.append(
            f"tcb-manifest: `{extra}` contains `unsafe` or inline assembly but is "
            "not listed in tools/unsafe_tcb.txt"
        )
    for stale in sorted(manifest - actual):
        errors.append(
            f"tcb-manifest: stale entry `{stale}` in tools/unsafe_tcb.txt "
            "(remove it to lock in the improvement)"
        )
    return errors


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
                    "outside `kernel/arch/`"
                )
    return errors


def find_transmute_fn_sites(repo: pathlib.Path) -> set[str]:
    """Find statement-scoped `transmute` calls outside `ke/seh.rs` and selftest."""
    found: set[str] = set()
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return found
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        rel_str = rel.as_posix()
        if rel_str == "kernel/ke/seh.rs" or (
            len(rel.parts) >= 2 and rel.parts[1] == "selftest"
        ):
            continue
        raw = path.read_text(encoding="utf-8")
        code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
        for m in TRANSMUTE_RE.finditer(code):
            # Walk back/forward to the enclosing statement boundaries (`;`, `{`, `}`)
            # while ignoring `;` inside `[T; N]` array types.
            start = m.start()
            bdepth = 0
            while start > 0:
                ch = code[start - 1]
                if ch in ")]":
                    bdepth += 1
                elif ch in "([":
                    bdepth = max(0, bdepth - 1)
                elif bdepth == 0 and ch in ";{}":
                    break
                start -= 1
            end = m.end()
            bdepth = 0
            while end < len(code):
                ch = code[end]
                if ch in "([":
                    bdepth += 1
                elif ch in ")]":
                    bdepth = max(0, bdepth - 1)
                elif bdepth == 0 and ch in ";{}":
                    break
                end += 1
            stmt = code[start:end]
            if NON_FN_TRANSMUTE_RE.search(stmt):
                continue
            # Identify the enclosing function name so the allowlist stays stable
            # across line-number edits.
            fn_name = "<module>"
            for fm in FN_HEAD_RE.finditer(code, 0, m.start()):
                fn_name = fm.group("name")
            found.add(f"{rel_str}::{fn_name}")
    return found


def check_transmute_extern_fn(repo: pathlib.Path, ratchet: dict) -> list[str]:
    """Forbid new fn-pointer/alias transmutes outside `ke/seh.rs`, selftest, and allowlist."""
    errors: list[str] = []
    allow = set(ratchet.get("transmute_allowlist", []))
    found = find_transmute_fn_sites(repo)
    for item in sorted(found - allow):
        errors.append(
            f"driver-fn: `{item}` uses `transmute` outside `kernel/ke/seh.rs` "
            "(use `DriverFn` / `seh::call`)"
        )
    for stale in sorted(allow - found):
        errors.append(
            f"driver-fn: stale entry `{stale}` in tools/unsafe_ratchet.toml "
            "`transmute_allowlist` (remove it to lock in the improvement)"
        )
    return errors


def find_s1_candidates(repo: pathlib.Path) -> set[str]:
    """Find non-`unsafe` functions (any visibility, including `extern`) dereferencing/forwarding raw pointers or casting `usize` params to pointers."""
    found: set[str] = set()
    kernel_dir = repo / "kernel"
    if not kernel_dir.exists():
        return found
    for path in sorted(kernel_dir.rglob("*.rs")):
        rel = path.relative_to(repo)
        if len(rel.parts) >= 2 and rel.parts[1] == "selftest":
            continue
        raw = path.read_text(encoding="utf-8")
        code = mask_cfg_test_items(raw, strip_comments_and_strings(raw))
        for m in FN_HEAD_RE.finditer(code):
            if m.group("unsafe"):
                continue
            fn_name = m.group("name")
            idx = m.end()
            while idx < len(code) and code[idx].isspace():
                idx += 1
            if idx < len(code) and code[idx] == "<":
                idx = match_delim(code, idx, "<", ">")
                if idx == -1:
                    continue
                idx += 1
            while idx < len(code) and code[idx].isspace():
                idx += 1
            if idx >= len(code) or code[idx] != "(":
                continue
            arg_end = match_delim(code, idx, "(", ")")
            if arg_end == -1:
                continue
            args = code[idx + 1 : arg_end]
            brace = -1
            for j in range(arg_end + 1, len(code)):
                ch = code[j]
                if ch == ";":
                    break
                if ch == "{":
                    brace = j
                    break
            if brace == -1:
                continue
            body_end = match_delim(code, brace, "{", "}")
            if body_end == -1:
                continue
            body = code[brace : body_end + 1]
            ublocks = extract_unsafe_blocks(body)
            if not ublocks:
                continue
            ubody = "\n".join(ublocks)
            for name, ty in split_params(args):
                if name.startswith("_"):
                    continue
                if RAW_PTR_TYPE_RE.search(ty):
                    # Strip pure key-only operations (`p.addr()`, `p.is_null()`, `p as usize`).
                    cleaned = re.sub(
                        rf"\b{re.escape(name)}\s*\.\s*(?:addr|is_null)\s*\(\s*\)",
                        "",
                        ubody,
                    )
                    cleaned = re.sub(rf"\b{re.escape(name)}\s+as\s+usize\b", "", cleaned)
                    if re.search(rf"\b{re.escape(name)}\b", cleaned):
                        found.add(f"{rel.as_posix()}::{fn_name}")
                        break
                elif re.match(r"^(?:usize|u64)$", ty):
                    if re.search(
                        rf"(?:with_exposed_provenance|without_provenance)[^\n;]*\b{re.escape(name)}\b"
                        rf"|\b{re.escape(name)}\s+as\s+\*(?:const|mut)\b",
                        body,
                    ):
                        found.add(f"{rel.as_posix()}::{fn_name}")
                        break
    return found


def check_s1_shape(repo: pathlib.Path, ratchet: dict) -> list[str]:
    """Enforce zero new S1-shape functions and zero stale allowlist entries."""
    errors: list[str] = []
    allow = set(ratchet.get("s1_allowlist", []))
    found = find_s1_candidates(repo)
    for item in sorted(found - allow):
        errors.append(
            f"s1-shape: `{item}` is a safe fn that uses a raw pointer or "
            "integer-as-pointer parameter in `unsafe` (mark `unsafe fn` or convert to a safe owner)"
        )
    for stale in sorted(allow - found):
        errors.append(
            f"s1-shape: stale entry `{stale}` in tools/unsafe_ratchet.toml `s1_allowlist` "
            "(remove it to lock in the improvement)"
        )
    return errors


def format_tcb_manifest(tcb_files: set[str]) -> str:
    """Render `tools/unsafe_tcb.txt` from current measurements."""
    lines = [
        "# Trusted-base manifest for `tools/unsafe_audit_gate.py` (doc/UNSAFE.md Rule 12).",
        "# Every production `.rs` file in `kernel/` (non-selftest) and `lib/` containing",
        "# `unsafe` or inline assembly must appear here. This list may only shrink.",
        "",
    ]
    lines.extend(sorted(tcb_files))
    lines.append("")
    return "\n".join(lines)


def format_ratchet_toml(
    measured: dict[str, dict[str, int]],
    s1_items: set[str],
    transmute_items: set[str],
) -> str:
    """Render `tools/unsafe_ratchet.toml` from current measurements."""
    lines = [
        "# Ratchet ceilings for `tools/unsafe_audit_gate.py` (doc/UNSAFE.md).",
        "# Counts may only stay flat or decrease; regenerate only to tighten ceilings.",
        "",
        "s1_allowlist = [",
    ]
    for item in sorted(s1_items):
        lines.append(f'    "{item}",')
    lines.append("]")
    lines.append("")
    lines.append("transmute_allowlist = [")
    for item in sorted(transmute_items):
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
    repo: pathlib.Path,
    ratchet_path: pathlib.Path,
    tcb_path: pathlib.Path | None = None,
) -> tuple[list[str], list[str]]:
    """Run all unsafe-audit checks against `repo`."""
    ratchet = tomllib.loads(ratchet_path.read_text(encoding="utf-8"))
    measured = measure_metrics(repo)
    errors: list[str] = []
    notes: list[str] = []

    r_err, r_notes = check_ratchet(measured, ratchet)
    errors.extend(r_err)
    notes.extend(r_notes)
    tcb_file = tcb_path or (repo / "tools" / "unsafe_tcb.txt")
    if tcb_file.exists():
        errors.extend(check_tcb_manifest(repo, tcb_file))
    else:
        errors.append(f"tcb-manifest: missing `{tcb_file.as_posix()}`")
    errors.extend(check_zero_unsafe_deny(repo))
    errors.extend(check_cfg_target_arch(repo))
    errors.extend(check_transmute_extern_fn(repo, ratchet))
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
        "--tcb",
        type=pathlib.Path,
        default=None,
        help="Path to unsafe_tcb.txt",
    )
    parser.add_argument(
        "--print-ratchet",
        action="store_true",
        help="Print current metrics as TOML to stdout and exit",
    )
    parser.add_argument(
        "--print-tcb",
        action="store_true",
        help="Print current TCB file manifest to stdout and exit",
    )
    args = parser.parse_args(argv)
    repo = args.repo.resolve()
    ratchet_path = args.ratchet or (repo / "tools" / "unsafe_ratchet.toml")
    tcb_path = args.tcb or (repo / "tools" / "unsafe_tcb.txt")

    if args.print_tcb:
        sys.stdout.write(format_tcb_manifest(find_tcb_files(repo)))
        return 0

    if args.print_ratchet:
        measured = measure_metrics(repo)
        s1_items = find_s1_candidates(repo)
        transmute_items = find_transmute_fn_sites(repo)
        sys.stdout.write(format_ratchet_toml(measured, s1_items, transmute_items))
        return 0

    errors, notes = run_all_checks(repo, ratchet_path, tcb_path)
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
