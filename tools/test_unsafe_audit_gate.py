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

    def test_ratchet_enforces_exact_equality_and_separates_selftest(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/foo/bar.rs": (
                        "pub struct Bad { pub x: usize }\n"
                        "impl Bad { pub unsafe fn new(x: usize) -> Self { Self { x } } }\n"
                        "pub unsafe fn inner() {\n"
                        "    // SAFETY: per the contract.\n"
                        "    unsafe { let _ = 1; let _ = 2; }\n"
                        "}\n"
                        "pub fn safe_ptc(_u: UserIn) {\n"
                        "    // SAFETY: per the contract.\n"
                        "    unsafe { let _ = 3; }\n"
                        "}\n"
                        "static CNT: AtomicU32 = AtomicU32::new(0);\n"
                        "unsafe impl Send for Bad {}\n"
                    ),
                    "kernel/selftest/t.rs": "pub fn t() { unsafe { let _ = 1; } }\n",
                },
            )
            prod, st = gate.measure_metrics(repo)
            self.assertEqual(prod["foo"]["interior_unsafe_fn"], 1)
            self.assertEqual(prod["foo"]["unsafe_stmts"], 3)
            self.assertEqual(prod["foo"]["unsafe_impl_send_sync"], 1)
            self.assertEqual(prod["foo"]["missing_invariants"], 1)
            self.assertEqual(prod["foo"]["per_the_contract_safe"], 1)
            self.assertEqual(prod["foo"]["per_the_contract_interior"], 2)
            self.assertEqual(prod["foo"]["ignored_user_params"], 1)
            self.assertEqual(prod["foo"]["atomics"], 1)
            self.assertEqual(st["unsafe_stmts"], 1)

            exact = {
                "subsystems": {"foo": dict(prod["foo"])},
                "production": dict(prod["foo"]),
                "selftest": dict(st),
            }
            errors, _ = gate.check_ratchet(prod, st, exact)
            self.assertEqual(errors, [])

            # Increase fails.
            lower = {
                "subsystems": {"foo": {**prod["foo"], "unsafe_stmts": 2}},
                "production": {**prod["foo"], "unsafe_stmts": 2},
                "selftest": dict(st),
            }
            errors, _ = gate.check_ratchet(prod, st, lower)
            self.assertEqual(len(errors), 2)
            self.assertTrue(all("increased" in e for e in errors))

            # Slack (measured < ceiling) also fails so ceilings stay tight.
            higher = {
                "subsystems": {"foo": {**prod["foo"], "unsafe_stmts": 4}},
                "production": {**prod["foo"], "unsafe_stmts": 4},
                "selftest": dict(st),
            }
            errors, _ = gate.check_ratchet(prod, st, higher)
            self.assertEqual(len(errors), 2)
            self.assertTrue(all("improved" in e for e in errors))

    def test_ratchet_vs_base_blocks_ceiling_raise_and_allowlist_growth(self) -> None:
        base = {
            "production": {"unsafe_stmts": 10},
            "selftest": {"unsafe_stmts": 5},
            "subsystems": {"foo": {"unsafe_stmts": 10}},
            "s1_allowlist": ["kernel/foo/a.rs::f"],
            "transmute_allowlist": [],
        }
        head = {
            "production": {"unsafe_stmts": 11},
            "selftest": {"unsafe_stmts": 5},
            "subsystems": {"foo": {"unsafe_stmts": 11}},
            "s1_allowlist": ["kernel/foo/a.rs::f", "kernel/foo/b.rs::g"],
            "transmute_allowlist": [],
        }
        errors = gate.check_ratchet_vs_base(
            head,
            base,
            head_tcb={"kernel/foo/a.rs", "kernel/foo/new.rs"},
            base_tcb={"kernel/foo/a.rs"},
        )
        self.assertEqual(len(errors), 4)
        self.assertTrue(any("production.unsafe_stmts" in e for e in errors))
        self.assertTrue(any("subsystems.foo.unsafe_stmts" in e for e in errors))
        self.assertTrue(any("kernel/foo/b.rs::g" in e for e in errors))
        self.assertTrue(any("kernel/foo/new.rs" in e for e in errors))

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

    def test_review_id_tags_forbidden(self) -> None:
        with scratch_dir() as tmp:
            bad_tag = "SEC" + "-99"
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/ke/ok.rs": "// Enforce invariant on UTF-16 buffers.\n",
                    "kernel/ke/bad.rs": f"// Fix ({bad_tag}).\n",
                },
            )
            errors = gate.check_review_id_tags(repo)
            self.assertEqual(len(errors), 1)
            self.assertIn("kernel/ke/bad.rs:1", errors[0])

    def test_tcb_manifest_detects_missing_and_stale_entries(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/foo/listed.rs": "pub unsafe fn a() { unsafe {} }\n",
                    "kernel/foo/unlisted.rs": "pub fn b() { unsafe {} }\n",
                    "kernel/foo/safe.rs": "#![deny(unsafe_code)]\npub fn c() {}\n",
                    "kernel/selftest/st.rs": "pub fn d() { unsafe {} }\n",
                    "lib/ntabi/lib.rs": "#![forbid(unsafe_code)]\npub mod x;\n",
                    "lib/ntabi/x.rs": 'pub type Cb = unsafe extern "C" fn();\n',
                    "tools/unsafe_tcb.txt": "kernel/foo/listed.rs\nkernel/foo/stale.rs\n",
                },
            )
            errors = gate.check_tcb_manifest(repo, repo / "tools" / "unsafe_tcb.txt")
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("kernel/foo/unlisted.rs" in e for e in errors))
            self.assertTrue(any("kernel/foo/stale.rs" in e for e in errors))

    def test_transmute_extern_fn_forbidden_outside_seh_and_selftest(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/ke/seh.rs": 'fn ok() { let f: extern "C" fn() = core::mem::transmute(p); }\n',
                    "kernel/hal/ok.rs": '#[cfg(feature = "selftest")]\nfn t() {\n    let f: extern "C" fn() = core::mem::transmute(p);\n}\n',
                    "kernel/io/bad.rs": (
                        "fn multiline() {\n"
                        '    let f: extern "C" fn(\n'
                        "        usize,\n"
                        "    ) -> usize = core::mem::transmute(p);\n"
                        "}\n"
                        "fn alias() {\n"
                        "    let f: MyCb = core::mem::transmute(p);\n"
                        "}\n"
                        "fn data_ok(g: GUID) -> [u8; 16] {\n"
                        "    unsafe { core::mem::transmute::<GUID, [u8; 16]>(g) }\n"
                        "}\n"
                    ),
                },
            )
            errors = gate.check_transmute_extern_fn(
                repo, {"transmute_allowlist": ["kernel/io/bad.rs::stale"]}
            )
            self.assertEqual(len(errors), 3)
            self.assertTrue(any("kernel/io/bad.rs::multiline" in e for e in errors))
            self.assertTrue(any("kernel/io/bad.rs::alias" in e for e in errors))
            self.assertTrue(any("stale" in e for e in errors))

    def test_s1_shape_detects_new_and_stale_entries(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/io/sample.rs": (
                        "pub fn bad_pub(p: *mut u32) -> u32 { unsafe { *p } }\n"
                        "fn bad_priv(p: *const u16) -> u16 { unsafe { p.read() } }\n"
                        "fn bad_fwd(p: *mut u32) { unsafe { helper(p) } }\n"
                        "fn bad_usize(addr: usize) -> u32 { unsafe { *(addr as *const u32) } }\n"
                        'pub extern "C" fn bad_extern(p: *mut u32, _cb: Option<extern "C" fn()>) { unsafe { *p = 1; } }\n'
                        "pub unsafe fn good_unsafe(p: *mut u32) -> u32 { unsafe { *p } }\n"
                        "pub fn good_key(p: *mut u32) -> usize { unsafe { let _ = p.addr(); } p.addr() }\n"
                        'unsafe extern "C" { pub fn ext_decl(p: *mut u32); }\n'
                    ),
                },
            )
            errors = gate.check_s1_shape(
                repo, {"s1_allowlist": ["kernel/io/sample.rs::stale"]}
            )
            self.assertEqual(len(errors), 6)
            for name in ("bad_pub", "bad_priv", "bad_fwd", "bad_usize", "bad_extern", "stale"):
                self.assertTrue(any(name in e for e in errors), f"missing {name}: {errors}")


if __name__ == "__main__":
    unittest.main()
