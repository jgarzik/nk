"""Unit tests for tools/unsafe_audit_gate.py."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import unsafe_audit_gate as gate

TARGET = pathlib.Path(__file__).resolve().parent.parent / "target"


def scratch_dir() -> tempfile.TemporaryDirectory[str]:
    TARGET.mkdir(exist_ok=True)
    return tempfile.TemporaryDirectory(dir=TARGET)


def make_repo(root: pathlib.Path, files: dict[str, str]) -> pathlib.Path:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return root


class UnsafeAuditGateTests(unittest.TestCase):
    def test_real_repo_passes(self) -> None:
        repo = pathlib.Path(__file__).resolve().parent.parent
        errors, _ = gate.run_all_checks(repo, repo / "tools" / "unsafe_ratchet.toml")
        self.assertEqual(errors, [])

    def test_ratchet_blocks_increase_and_notes_decrease(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/foo/bar.rs": "pub unsafe fn f() { unsafe { let _ = 1; } }\n",
                },
            )
            measured = gate.measure_metrics(repo)
            ratchet_ok = {
                "subsystems": {
                    "foo": {
                        "unsafe_blocks": 1,
                        "per_the_contract": 0,
                        "provenance": 0,
                        "dot_body": 0,
                        "mode_i8": 0,
                    }
                },
                "total": {
                    "unsafe_blocks": 1,
                    "per_the_contract": 0,
                    "provenance": 0,
                    "dot_body": 0,
                    "mode_i8": 0,
                },
            }
            errors, notes = gate.check_ratchet(measured, ratchet_ok)
            self.assertEqual(errors, [])
            self.assertEqual(notes, [])

            ratchet_lower = {
                "subsystems": {
                    "foo": {
                        "unsafe_blocks": 0,
                        "per_the_contract": 0,
                        "provenance": 0,
                        "dot_body": 0,
                        "mode_i8": 0,
                    }
                },
                "total": {
                    "unsafe_blocks": 0,
                    "per_the_contract": 0,
                    "provenance": 0,
                    "dot_body": 0,
                    "mode_i8": 0,
                },
            }
            errors, _ = gate.check_ratchet(measured, ratchet_lower)
            self.assertEqual(len(errors), 2)
            self.assertIn("unsafe_blocks", errors[0])

            ratchet_higher = {
                "subsystems": {
                    "foo": {
                        "unsafe_blocks": 2,
                        "per_the_contract": 0,
                        "provenance": 0,
                        "dot_body": 0,
                        "mode_i8": 0,
                    }
                },
            }
            errors, notes = gate.check_ratchet(measured, ratchet_higher)
            self.assertEqual(errors, [])
            self.assertEqual(len(notes), 1)

    def test_zero_unsafe_requires_deny(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/foo/safe_missing.rs": "pub fn add(a: u32, b: u32) -> u32 { a + b }\n",
                    "kernel/foo/safe_comment_only.rs": "// #![forbid(unsafe_code)]\npub fn f() {}\n",
                    "kernel/foo/safe_ok.rs": "#![deny(unsafe_code)]\npub fn ok() {}\n",
                    "kernel/foo/safe_cfg_attr.rs": "#![cfg_attr(not(test), forbid(unsafe_code))]\npub fn cfg_ok() {}\n",
                    "kernel/arch/x86_64/asm_file.rs": 'core::arch::global_asm!("nop");\n',
                    "lib/safe_crate/lib.rs": "#![forbid(unsafe_code)]\npub mod child;\n",
                    "lib/safe_crate/child.rs": "pub fn child_ok() {}\n",
                    "lib/cfg_crate/lib.rs": "#![cfg_attr(not(test), forbid(unsafe_code))]\npub mod sub;\n",
                    "lib/cfg_crate/sub.rs": "pub fn sub_ok() {}\n",
                },
            )
            errors = gate.check_zero_unsafe_deny(repo)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("kernel/foo/safe_missing.rs" in e for e in errors))
            self.assertTrue(any("kernel/foo/safe_comment_only.rs" in e for e in errors))

    def test_cfg_target_arch_restricted_to_arch_and_selftest(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/arch/mod.rs": '#[cfg(target_arch = "x86_64")]\nmod x;\n',
                    "kernel/selftest/x.rs": '#[cfg(target_arch = "aarch64")]\nfn t() {}\n',
                    "kernel/ke/bad.rs": '#[cfg(target_arch = "x86_64")]\nfn bad() {}\n',
                },
            )
            errors = gate.check_cfg_target_arch(repo)
            self.assertEqual(len(errors), 1)
            self.assertIn("kernel/ke/bad.rs:1", errors[0])

    def test_transmute_extern_fn_forbidden_outside_seh_and_selftest(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/ke/seh.rs": 'let f: extern "C" fn() = core::mem::transmute(p);\n',
                    "kernel/hal/ok.rs": '#[cfg(feature = "selftest")]\nfn t() {\n    let f: extern "C" fn() = core::mem::transmute(p);\n}\n',
                    "kernel/io/bad.rs": 'fn bad() { let f: extern "C" fn() = core::mem::transmute(p); }\n',
                },
            )
            errors = gate.check_transmute_extern_fn(repo)
            self.assertEqual(len(errors), 1)
            self.assertIn("kernel/io/bad.rs:1", errors[0])

    def test_s1_shape_detects_new_and_stale_entries(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/io/sample.rs": (
                        "pub fn bad(p: *mut u32) -> u32 { unsafe { *p } }\n"
                        "pub unsafe fn good_unsafe(p: *mut u32) -> u32 { unsafe { *p } }\n"
                        "pub fn good_key(p: *mut u32) -> usize { p.addr() }\n"
                        'unsafe extern "C" { pub fn ext_decl(p: *mut u32); }\n'
                    ),
                },
            )
            errors = gate.check_s1_shape(
                repo, {"s1_allowlist": ["kernel/io/sample.rs::stale"]}
            )
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("kernel/io/sample.rs::bad" in e for e in errors))
            self.assertTrue(any("stale" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
