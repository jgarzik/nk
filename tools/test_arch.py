#!/usr/bin/env python3
"""Architecture fitness checks for NK.

Run automatically by `make test` (`unittest discover -s tools -p 'test_*.py'`)
and directly via `python3 tools/test_arch.py`.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Shrinking allowlist of address-keyed global `SpinLock` tables (`§9.1` & `§9.10`).
# Every entry carries `(owner, target_phase, reason)`. May only shrink.
ADDR_TABLE_ALLOWLIST: dict[tuple[str, str], tuple[str, str, str]] = {
    (
        "kernel/io/interrupt.rs",
        "DEVICES",
    ): ("io", "permanent", "global relation mapping devices to interrupt registrations"),
    (
        "kernel/memory/map.rs",
        "LIVE",
    ): ("memory", "permanent", "global dynamic kernel VA -> mapping table"),
    (
        "kernel/memory/map.rs",
        "RESERVED",
    ): ("memory", "permanent", "global dynamic kernel VA -> reserved range table"),
    (
        "kernel/process/silo.rs",
        "PROPERTIES",
    ): ("process", "Phase 14", "silo/job/thread property side table pending own_front migration"),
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

# Upper subsystems that `kernel/object/object.rs` must never reference directly;
# subsystems register their `ObjectType` procedures via `register_procedures`.
FORBIDDEN_OB_OBJECT_IMPORTS = (
    "crate::alpc",
    "crate::registry",
    "crate::transaction",
    "crate::executive::tp",
    "crate::memory::section",
    "crate::io::file",
    "crate::io::completion",
    "crate::security::token",
    "crate::process::job",
    "crate::process::thread",
    "crate::process::process::deleted",
    "crate::kcore::thread",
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
        """`kernel/object/object.rs` must not import upper-subsystem type callbacks directly."""
        text = (ROOT / "kernel/object/object.rs").read_text(encoding="utf-8")
        offenders: list[str] = []
        for lineno, line in enumerate(text.splitlines(), 1):
            stripped = line.lstrip()
            if stripped.startswith("//"):
                continue
            for forbidden in FORBIDDEN_OB_OBJECT_IMPORTS:
                if forbidden in line:
                    offenders.append(f"kernel/object/object.rs:{lineno}: {forbidden}")
        self.assertEqual(
            offenders,
            [],
            "kernel/object/object.rs directly references upper-subsystem callbacks:\n"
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

    def test_target_arch_confined_to_arch_and_selftest(self) -> None:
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

        self.assertEqual(
            counts,
            {},
            "Unexpected `target_arch` usage outside kernel/arch/ and kernel/selftest/:\n"
            f"  offenders: {counts}",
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
        """Every kernel export name in `kernel/export/defs/*.exp` must be unique."""
        seen: dict[str, str] = {}
        dups: list[str] = []
        for path in sorted((ROOT / "kernel/export/defs").glob("*.exp")):
            for raw in path.read_text(encoding="utf-8").splitlines():
                line = raw.strip()
                if not line or line.startswith("#") or line.startswith("use "):
                    continue
                if line.startswith("trap "):
                    name = line.split()[1].strip('"')
                else:
                    lhs = line.rsplit("=>", 1)[0].strip()
                    if "(" in lhs:
                        name = lhs.split("(", 1)[0].split()[-1]
                    else:
                        name = lhs.split()[-1].strip('"')
                if name in seen:
                    dups.append(f"{name}: {seen[name]} and {path.name}")
                else:
                    seen[name] = path.name
        self.assertGreater(len(seen), 1800, "unexpectedly few kernel exports parsed")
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
        for path in sorted((ROOT / "kernel/export/defs").glob("*.exp")):
            for raw in path.read_text(encoding="utf-8").splitlines():
                line = raw.split("#", 1)[0].strip()
                if not line.startswith("impl ") or "=>" not in line:
                    continue
                target = line.rsplit("=>", 1)[1].strip()
                impl_exports.add(target.split("::")[-1])
        self.assertGreater(
            len(impl_exports),
            1500,
            "unexpectedly few Implemented exports parsed from kernel/export/defs/*.exp",
        )
        fn_pat = re.compile(
            r'pub(?:\([^)]*\))?\s+(?:unsafe\s+)?extern\s+"C"\s+fn\s+([A-Za-z_]\w*)\s*\(([^)]*)\)',
            re.S,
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
        for key, (owner, phase, reason) in ADDR_TABLE_ALLOWLIST.items():
            self.assertTrue(owner.strip(), str(key))
            self.assertIn(phase, VALID_TARGET_PHASES, f"{key}: invalid phase {phase!r}")
            self.assertTrue(reason.strip(), str(key))

    def test_no_zw_calls_inside_nt_syscalls(self) -> None:
        """`Nt*` syscall handlers must not call `Zw*` wrappers (prevents PreviousMode escalation)."""
        fn_re = re.compile(
            r'pub(?:\([^)]*\))?\s+(?:unsafe\s+)?extern\s+"C"\s+fn\s+(Nt[A-Za-z0-9_]+)\s*\('
        )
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
        """`kernel/security/` and `kernel/object/` must stay decoupled from `crate::io::device` and `crate::registry`."""
        offenders: list[str] = []
        for subdir in ("kernel/security", "kernel/object"):
            for path in sorted((ROOT / subdir).rglob("*.rs")):
                rel = path.relative_to(ROOT).as_posix()
                in_selftest = False
                for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                    code = line.split("//", 1)[0]
                    if 'cfg(feature = "selftest")' in code:
                        in_selftest = True
                    if in_selftest and rel == "kernel/object/handle.rs":
                        continue
                    for forbidden in ("crate::io::device", "crate::registry"):
                        if re.search(rf"\b{re.escape(forbidden)}\b", code):
                            offenders.append(f"{rel}:{lineno}: references {forbidden}")
        self.assertEqual(
            offenders,
            [],
            "Layering violation in kernel/security or kernel/object:\n" + "\n".join(offenders),
        )

    def test_ldr_view_confined_to_seh_and_unwind(self) -> None:
        """Raw `ldr::view(` must stay confined to SEH/unwind paths; callers use `ldr::with_module_view`."""
        allowed = {
            "kernel/kcore/seh.rs",
            "kernel/kcore/unwind.rs",
        }
        offenders: list[str] = []
        for path in sorted((ROOT / "kernel").rglob("*.rs")):
            rel = path.relative_to(ROOT).as_posix()
            if rel.startswith("kernel/loader/") or rel.startswith("kernel/selftest/") or rel in allowed:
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
        for subdir in ("kernel/transaction", "kernel/alpc", "kernel/process", "kernel/object"):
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

    def test_kcore_upward_dependencies_non_growing(self) -> None:
        """`kernel/kcore/` upward references into higher subsystems may only shrink (Audit Finding 9)."""
        # Modules at or below Ring 1 `kcore` (plus crate-level helpers/macros).
        allowed_lower = {
            "kcore",
            "arch",
            "lib",
            "debug",
            "rt",
            "testhooks",
            "hal",
            "export",
            "define_right",
            "test",
        }
        # Per-subsystem monotonic ceilings for remaining upward `crate::<subsys>`
        # references from `kernel/kcore/`. Any new subsystem or count growth fails.
        max_by_subsystem: dict[str, int] = {
            "executive": 16,
            "memory": 27,
            "object": 26,
            "process": 18,
            "syscall": 9,
        }
        pat = re.compile(r"crate::([a-z_][a-z0-9_]*)")
        counts: dict[str, int] = {}
        for path in sorted((ROOT / "kernel/kcore").rglob("*.rs")):
            for line in path.read_text(encoding="utf-8").splitlines():
                code = line.split("//", 1)[0]
                for m in pat.finditer(code):
                    mod = m.group(1)
                    if mod not in allowed_lower:
                        counts[mod] = counts.get(mod, 0) + 1
        unexpected_mods = sorted(set(counts) - set(max_by_subsystem))
        self.assertEqual(
            unexpected_mods,
            [],
            f"kernel/kcore/ added upward dependency on forbidden higher subsystem(s): {unexpected_mods}",
        )
        grown = {
            mod: (n, max_by_subsystem[mod])
            for mod, n in sorted(counts.items())
            if n > max_by_subsystem[mod]
        }
        self.assertEqual(
            grown,
            {},
            "kernel/kcore/ upward dependency count grew (may only shrink): "
            + ", ".join(f"{m}: {got} > {cap}" for m, (got, cap) in grown.items()),
        )

    def test_no_uncited_pinned_kernel_in_lib(self) -> None:
        """Comments in `lib/` must cite WDK/PDB/oracle/BUGS.md instead of 'pinned kernel/build'."""
        pat = re.compile(r"\bpinned\s+(?:windows\s+)?(?:kernel|build)\b", re.IGNORECASE)
        offenders: list[str] = []
        for path in sorted((ROOT / "lib").rglob("*.rs")):
            rel = path.relative_to(ROOT).as_posix()
            # Collapse consecutive comment lines so line-wrapped "pinned\n/// kernel" is caught.
            block: list[str] = []
            block_start = 1
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                stripped = line.lstrip()
                if stripped.startswith("//"):
                    if not block:
                        block_start = lineno
                    text = re.sub(r"^//[/!]?\s*", "", stripped)
                    block.append(text)
                else:
                    if block:
                        joined = " ".join(block)
                        if pat.search(joined):
                            offenders.append(f"{rel}:{block_start}")
                        block.clear()
            if block and pat.search(" ".join(block)):
                offenders.append(f"{rel}:{block_start}")
        self.assertEqual(
            offenders,
            [],
            "Uncited 'pinned kernel/build' comment(s) in lib/:\n" + "\n".join(offenders),
        )


if __name__ == "__main__":
    unittest.main()
