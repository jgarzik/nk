#!/usr/bin/env python3
"""Architecture fitness checks for NK.

Run automatically by `make test` (`unittest discover -s tools -p 'test_*.py'`)
and directly via `python3 tools/test_arch.py`.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Explicit allowlist of non-arch/non-selftest kernel files permitted to contain
# `target_arch` bridges: `(ceiling, owner, target_phase, reason)` so new arch
# leaks cannot creep into portable kernel modules and exceptions carry expiry
# metadata (§9.7 & §9.10).
TARGET_ARCH_ALLOWLIST: dict[str, tuple[int, str, str, str]] = {
    "kernel/ke/time.rs": (1, "ke", "permanent", "KUSD arch-specific feature mask bridge"),
    "kernel/ldr/mod.rs": (1, "ldr", "permanent", "native PE machine type constant"),
    "kernel/mm/stack.rs": (1, "mm", "Phase 14", "guard-stack arch layout constant"),
    "kernel/ps/win32.rs": (1, "ps", "Phase 14", "Win32k x86-64-only gate"),
    "kernel/rtl/crt.rs": (2, "rtl", "permanent", "varargs / ABI bridge"),
    "kernel/rtl/mod.rs": (4, "rtl", "permanent", "native CPU feature query bridge"),
    "kernel/svc/shadow.rs": (1, "svc", "Phase 14", "shadow SSDT x86-64-only gate"),
}

# Shrinking allowlist of address-keyed global `SpinLock` tables (`§9.1` & `§9.10`).
# Every entry carries `(owner, target_phase, reason)`. May only shrink.
ADDR_TABLE_ALLOWLIST: dict[tuple[str, str], tuple[str, str, str]] = {
    (
        "kernel/io/interrupt.rs",
        "DEVICES",
    ): ("io", "permanent", "global relation mapping devices to interrupt registrations"),
    (
        "kernel/mm/map.rs",
        "LIVE",
    ): ("mm", "permanent", "global dynamic kernel VA -> mapping table"),
    (
        "kernel/mm/map.rs",
        "RESERVED",
    ): ("mm", "permanent", "global dynamic kernel VA -> reserved range table"),
    (
        "kernel/ps/silo.rs",
        "PROPERTIES",
    ): ("ps", "Phase 14", "silo/job/thread property side table pending own_front migration"),
}

# Shrinking ceilings for §9.5 (Implemented exports with `_`-prefixed parameters
# lacking an explicit ignored/unused doc rationale) and §9.6 (`cfg(feature = "selftest")`
# occurrences outside `kernel/selftest/`, `kernel/testhooks/`, `kernel/main.rs`, `kernel/rt.rs`).
MAX_UNDOCUMENTED_IMPL_IGNORED_PARAMS = 260
MAX_SELFTEST_CFG_OCCURRENCES = 335
MAX_SELFTEST_CFG_FILES = 123
VALID_TARGET_PHASES = {"Phase 12", "Phase 13", "Phase 14", "Phase 15", "permanent"}

# Canonical `OBJ_*` attribute constants live in `lib/ntabi/ob.rs` alone.
DUPLICATE_OBJ_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?const\s+"
    r"(OBJ_(?:PROTECT_CLOSE|INHERIT|PERMANENT|EXCLUSIVE|CASE_INSENSITIVE|"
    r"OPENIF|OPENLINK|KERNEL_HANDLE|FORCE_ACCESS_CHECK|VALID_ATTRIBUTES))\b"
)

# Upper subsystems that `kernel/ob/object.rs` must never reference directly;
# subsystems register their `ObjectType` procedures via `register_procedures`.
FORBIDDEN_OB_OBJECT_IMPORTS = (
    "crate::alpc",
    "crate::cm",
    "crate::tm",
    "crate::ex::tp",
    "crate::mm::section",
    "crate::io::file",
    "crate::io::completion",
    "crate::se::token",
    "crate::ps::job",
    "crate::ps::thread",
    "crate::ps::process::deleted",
    "crate::ke::thread",
)


class ArchitectureFitnessTests(unittest.TestCase):
    def test_ntabi_has_no_internal_runtime_dependencies(self) -> None:
        """`nk-ntabi` is the bottom-most ABI crate and must have zero `[dependencies]`."""
        cargo = (ROOT / "lib/ntabi/Cargo.toml").read_text(encoding="utf-8")
        in_deps = False
        deps_lines: list[str] = []
        for raw in cargo.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("["):
                in_deps = line == "[dependencies]"
                continue
            if in_deps:
                deps_lines.append(line)
        self.assertEqual(
            deps_lines,
            [],
            f"lib/ntabi/Cargo.toml [dependencies] must stay empty (found: {deps_lines})",
        )

    def test_ob_object_decoupled_from_subsystem_callbacks(self) -> None:
        """`kernel/ob/object.rs` must not import upper-subsystem type callbacks directly."""
        text = (ROOT / "kernel/ob/object.rs").read_text(encoding="utf-8")
        offenders: list[str] = []
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.lstrip()
            if stripped.startswith("//"):
                continue
            for forbidden in FORBIDDEN_OB_OBJECT_IMPORTS:
                if forbidden in line:
                    offenders.append(f"kernel/ob/object.rs:{lineno}: {forbidden}")
        self.assertEqual(
            offenders,
            [],
            "kernel/ob/object.rs directly references upper-subsystem callbacks:\n"
            + "\n".join(offenders),
        )

    def test_no_duplicate_obj_constants_in_kernel(self) -> None:
        """All `OBJ_*` constants in non-selftest kernel code must come from `nk_ntabi::ob`."""
        offenders: list[str] = []
        for path in sorted((ROOT / "kernel").rglob("*.rs")):
            rel = path.relative_to(ROOT).as_posix()
            if rel.startswith("kernel/selftest/"):
                continue
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                m = DUPLICATE_OBJ_RE.match(line)
                if m:
                    offenders.append(f"{rel}:{lineno}: duplicate const {m.group(1)}")
        self.assertEqual(
            offenders,
            [],
            "Duplicate OBJ_* constants found outside lib/ntabi/ob.rs:\n"
            + "\n".join(offenders),
        )

    def test_target_arch_confined_to_arch_and_allowlist(self) -> None:
        """Portable kernel modules must route arch differences through `kernel/arch/`."""
        counts: dict[str, int] = {}
        for path in sorted((ROOT / "kernel").rglob("*.rs")):
            rel = path.relative_to(ROOT).as_posix()
            if rel.startswith("kernel/arch/") or rel.startswith("kernel/selftest/"):
                continue
            n = sum(
                1
                for line in path.read_text(encoding="utf-8").splitlines()
                if "target_arch" in line and not line.lstrip().startswith("//")
            )
            if n > 0:
                counts[rel] = n

        unexpected = {
            rel: n
            for rel, n in counts.items()
            if rel not in TARGET_ARCH_ALLOWLIST or n > TARGET_ARCH_ALLOWLIST[rel][0]
        }
        self.assertEqual(
            unexpected,
            {},
            "Unexpected or grown `target_arch` usage outside kernel/arch/:\n"
            f"  offenders: {unexpected}\n  allowlist: {TARGET_ARCH_ALLOWLIST}",
        )

    def test_no_static_mut_in_kernel_or_lib(self) -> None:
        """NK forbids `static mut` across `kernel/` and `lib/`."""
        pattern = re.compile(r"\bstatic\s+mut\b")
        offenders: list[str] = []
        for root_dir in ("kernel", "lib"):
            for path in sorted((ROOT / root_dir).rglob("*.rs")):
                rel = path.relative_to(ROOT).as_posix()
                for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                    code = line.split("//", 1)[0]
                    if pattern.search(code):
                        offenders.append(f"{rel}:{lineno}: {code.strip()}")
        self.assertEqual(
            offenders,
            [],
            "Forbidden `static mut` found:\n" + "\n".join(offenders),
        )

    def test_no_duplicate_kernel_exports(self) -> None:
        """Every kernel export name in `kernel/export/list/*.rs` must be unique (LDR-3)."""
        seen: dict[str, str] = {}
        dups: list[str] = []
        for path in sorted((ROOT / "kernel/export/list").glob("*.rs")):
            text = re.sub(r"//[^\n]*", "", path.read_text(encoding="utf-8"))
            names: list[str] = []
            for m in re.finditer(r"export!\s*\(\s*\w+\s*,\s*([^)]+)\)", text):
                names.append(m.group(1).strip().split("::")[-1])
            for m in re.finditer(
                r'export_(?:variable|entry)!\s*\(\s*\w+\s*,\s*"([^"]+)"', text
            ):
                names.append(m.group(1))
            for m in re.finditer(r"trap_list!\s*\{([^}]*)\}", text, re.S):
                names.extend(re.findall(r"\b[A-Za-z_]\w*\b", m.group(1)))
            for name in names:
                if name in seen:
                    dups.append(f"{name}: {seen[name]} and {path.name}")
                else:
                    seen[name] = path.name
        self.assertGreater(len(seen), 100, "unexpectedly few kernel exports parsed")
        self.assertEqual(
            dups,
            [],
            "Duplicate kernel export names found:\n" + "\n".join(dups),
        )

    def test_no_new_address_keyed_global_spinlock_tables(self) -> None:
        """No new address-keyed global `SpinLock` tables outside allowlist (§9.1)."""
        addr_pat = re.compile(
            r"static\s+([A-Z0-9_]+)\s*:\s*SpinLock<[^;>]*(?:BTreeMap|Vec)<[^;>]*\b(?:usize|u64)\b"
        )
        found: set[tuple[str, str]] = set()
        for path in sorted((ROOT / "kernel").rglob("*.rs")):
            rel = path.relative_to(ROOT).as_posix()
            if rel.startswith("kernel/selftest/"):
                continue
            for m in addr_pat.finditer(path.read_text(encoding="utf-8")):
                found.add((rel, m.group(1)))
        unexpected = sorted(found - set(ADDR_TABLE_ALLOWLIST))
        self.assertEqual(
            unexpected,
            [],
            "New address-keyed global SpinLock table(s) outside ADDR_TABLE_ALLOWLIST:\n"
            + "\n".join(f"  {rel}: static {name}" for rel, name in unexpected),
        )

    def test_selftest_cfg_hooks_confined_and_non_growing(self) -> None:
        """`cfg(feature = \"selftest\")` outside selftest/testhooks must not grow (§9.6)."""
        counts: dict[str, int] = {}
        for path in sorted((ROOT / "kernel").rglob("*.rs")):
            rel = path.relative_to(ROOT).as_posix()
            if (
                rel.startswith("kernel/selftest/")
                or rel.startswith("kernel/testhooks/")
                or rel in ("kernel/main.rs", "kernel/rt.rs")
            ):
                continue
            n = sum(
                1
                for line in path.read_text(encoding="utf-8").splitlines()
                if 'feature = "selftest"' in line and not line.lstrip().startswith("//")
            )
            if n > 0:
                counts[rel] = n
        total = sum(counts.values())
        self.assertLessEqual(
            len(counts),
            MAX_SELFTEST_CFG_FILES,
            f"Too many non-selftest files with cfg(feature = \"selftest\"): "
            f"{len(counts)} > {MAX_SELFTEST_CFG_FILES}; put new hooks in kernel/testhooks/",
        )
        self.assertLessEqual(
            total,
            MAX_SELFTEST_CFG_OCCURRENCES,
            f"Too many non-selftest cfg(feature = \"selftest\") hooks: "
            f"{total} > {MAX_SELFTEST_CFG_OCCURRENCES}; put new hooks in kernel/testhooks/",
        )

    def test_implemented_exports_ignored_params_non_growing(self) -> None:
        """`Implemented` exports with undocumented `_`-prefixed parameters must not grow (§9.5)."""
        impl_exports: set[str] = set()
        for path in sorted((ROOT / "kernel/export/list").glob("*.rs")):
            text = re.sub(r"//[^\n]*", "", path.read_text(encoding="utf-8"))
            for m in re.finditer(r"export!\s*\(\s*Implemented\s*,\s*([^)]+)\)", text):
                impl_exports.add(m.group(1).strip().split("::")[-1])
        fn_pat = re.compile(
            r'pub\s+(?:unsafe\s+)?extern\s+"C"\s+fn\s+([A-Za-z_]\w*)\s*\(([^)]*)\)', re.S
        )
        ignored = 0
        for path in sorted((ROOT / "kernel").rglob("*.rs")):
            rel = path.relative_to(ROOT).as_posix()
            if rel.startswith("kernel/selftest/"):
                continue
            text = path.read_text(encoding="utf-8")
            for m in fn_pat.finditer(text):
                name, params = m.group(1), m.group(2)
                if name not in impl_exports:
                    continue
                if re.search(r"\b_[a-zA-Z0-9_]+\s*:", params):
                    # Exempt exports whose doc comment explicitly explains ignored/unused params.
                    preceding = text[max(0, m.start() - 600) : m.start()]
                    if not re.search(r"///.*\b(?:ignored|unused|reserved)\b", preceding, re.I):
                        ignored += 1
        self.assertLessEqual(
            ignored,
            MAX_UNDOCUMENTED_IMPL_IGNORED_PARAMS,
            f"Undocumented `_`-param Implemented exports grew: {ignored} > {MAX_UNDOCUMENTED_IMPL_IGNORED_PARAMS}",
        )

    def test_allowlist_exceptions_have_owner_and_target_phase(self) -> None:
        """Every architectural allowlist entry must carry owner, phase, and reason (§9.10)."""
        for rel, (ceiling, owner, phase, reason) in TARGET_ARCH_ALLOWLIST.items():
            self.assertGreater(ceiling, 0, rel)
            self.assertTrue(owner.strip(), rel)
            self.assertIn(phase, VALID_TARGET_PHASES, f"{rel}: invalid phase {phase!r}")
            self.assertTrue(reason.strip(), rel)
        for key, (owner, phase, reason) in ADDR_TABLE_ALLOWLIST.items():
            self.assertTrue(owner.strip(), str(key))
            self.assertIn(phase, VALID_TARGET_PHASES, f"{key}: invalid phase {phase!r}")
            self.assertTrue(reason.strip(), str(key))

    def test_no_zw_calls_inside_nt_syscalls(self) -> None:
        """`Nt*` syscall handlers must not call `Zw*` wrappers (prevents PreviousMode escalation, SEC-2)."""
        fn_re = re.compile(r'pub\s+(?:unsafe\s+)?extern\s+"C"\s+fn\s+(Nt[A-Za-z0-9_]+)\s*\(')
        offenders: list[str] = []
        for path in sorted((ROOT / "kernel").rglob("*.rs")):
            rel = path.relative_to(ROOT).as_posix()
            if rel.startswith("kernel/selftest/"):
                continue
            txt = path.read_text(encoding="utf-8")
            for m in fn_re.finditer(txt):
                i = txt.find("{", m.end())
                if i < 0:
                    continue
                depth = 0
                j = i
                while j < len(txt):
                    ch = txt[j]
                    if ch == "{":
                        depth += 1
                    elif ch == "}":
                        depth -= 1
                        if depth == 0:
                            break
                    j += 1
                body = re.sub(r"//[^\n]*", "", txt[i:j])
                body = re.sub(r'"(?:\\.|[^"\\])*"', '""', body)
                zws = sorted(set(re.findall(r"\b(Zw[A-Z][A-Za-z0-9_]+)\s*\(", body)))
                if zws:
                    offenders.append(f"{rel}: {m.group(1)} calls {', '.join(zws)}")
        self.assertEqual(
            offenders,
            [],
            "Nt* syscall handlers must not invoke Zw* wrappers (PreviousMode escalation risk):\n"
            + "\n".join(offenders),
        )

    def test_se_and_ob_layering_boundaries(self) -> None:
        """`kernel/se/` and `kernel/ob/` must stay decoupled from `crate::io::device` and `crate::cm`."""
        offenders: list[str] = []
        for subdir in ("kernel/se", "kernel/ob"):
            for path in sorted((ROOT / subdir).rglob("*.rs")):
                rel = path.relative_to(ROOT).as_posix()
                in_selftest = False
                for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                    code = line.split("//", 1)[0]
                    if 'cfg(feature = "selftest")' in code:
                        in_selftest = True
                    if in_selftest and rel == "kernel/ob/handle.rs":
                        continue
                    for forbidden in ("crate::io::device", "crate::cm"):
                        if re.search(rf"\b{re.escape(forbidden)}\b", code):
                            offenders.append(f"{rel}:{lineno}: references {forbidden}")
        self.assertEqual(
            offenders,
            [],
            "Layering violation in kernel/se or kernel/ob:\n" + "\n".join(offenders),
        )

    def test_ldr_view_confined_to_seh_and_unwind(self) -> None:
        """Raw `ldr::view(` must stay confined to SEH/unwind paths; callers use `ldr::with_module_view` (LDR-2)."""
        allowed = {
            "kernel/ke/seh.rs",
            "kernel/ke/unwind.rs",
        }
        offenders: list[str] = []
        for path in sorted((ROOT / "kernel").rglob("*.rs")):
            rel = path.relative_to(ROOT).as_posix()
            if rel.startswith("kernel/ldr/") or rel.startswith("kernel/selftest/") or rel in allowed:
                continue
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                code = line.split("//", 1)[0]
                if "ldr::view(" in code:
                    offenders.append(f"{rel}:{lineno}: {code.strip()}")
        self.assertEqual(
            offenders,
            [],
            "Raw `ldr::view(` used outside SEH/unwind:\n" + "\n".join(offenders),
        )

    def test_no_raw_obj_kernel_handle_literal(self) -> None:
        """Use `nk_ntabi::ob::OBJ_KERNEL_HANDLE` instead of raw `0x200` bitmasks in core subsystems."""
        pat = re.compile(r"&\s*0x0*200\b|\b0x0*200\s*&")
        offenders: list[str] = []
        for subdir in ("kernel/tm", "kernel/alpc", "kernel/ps", "kernel/ob"):
            for path in sorted((ROOT / subdir).rglob("*.rs")):
                rel = path.relative_to(ROOT).as_posix()
                for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                    code = line.split("//", 1)[0]
                    if pat.search(code):
                        offenders.append(f"{rel}:{lineno}: {code.strip()}")
        self.assertEqual(
            offenders,
            [],
            "Raw 0x200 OBJ_KERNEL_HANDLE literal found:\n" + "\n".join(offenders),
        )


if __name__ == "__main__":
    unittest.main()
