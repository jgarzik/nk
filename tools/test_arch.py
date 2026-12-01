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
# `target_arch` bridges, mapped to their exact ceiling line count so new arch
# leaks cannot creep into portable kernel modules.
TARGET_ARCH_ALLOWLIST: dict[str, int] = {
    "kernel/ke/time.rs": 1,
    "kernel/ldr/mod.rs": 1,
    "kernel/mm/stack.rs": 1,
    "kernel/ps/win32.rs": 1,
    "kernel/rtl/crt.rs": 2,
    "kernel/rtl/mod.rs": 4,
    "kernel/svc/shadow.rs": 1,
}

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
            if rel not in TARGET_ARCH_ALLOWLIST or n > TARGET_ARCH_ALLOWLIST[rel]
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


if __name__ == "__main__":
    unittest.main()
