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

    def test_zero_invariants_enforced_unconditionally_and_selftest_separated(
        self,
    ) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/foo/bar.rs": (
                        "pub struct Bad { pub x: usize }\n"
                        "impl Bad { pub unsafe fn new(x: usize) -> Self { Self { x } } }\n"
                        "pub fn safe_ptc(_u: UserIn) {\n"
                        "    // SAFETY: per the contract.\n"
                        "    unsafe { let _ = 3; }\n"
                        "}\n"
                    ),
                    "kernel/selftest/t.rs": "pub fn t() { let _ = x.body(); }\n",
                },
            )
            prod, st = gate.measure_metrics(repo)
            self.assertEqual(prod["foo"]["missing_invariants"], 1)
            self.assertEqual(prod["foo"]["per_the_contract_safe"], 1)
            self.assertEqual(prod["foo"]["ignored_user_params"], 1)
            self.assertEqual(st["dot_body"], 1)

            errors = gate.check_zero_invariants(prod, st)
            self.assertEqual(len(errors), 4, errors)
            self.assertTrue(any("missing_invariants" in e for e in errors))
            self.assertTrue(any("per_the_contract_safe" in e for e in errors))
            self.assertTrue(any("ignored_user_params" in e for e in errors))
            self.assertTrue(any("selftest `dot_body`" in e for e in errors))

    def test_ratchet_schema_and_base_monotonicity(self) -> None:
        base = {k: [] for k in gate.ALLOWLIST_KEYS}
        base["s1_allowlist"] = ["kernel/foo/a.rs::f"]
        head = {**base, "s1_allowlist": ["kernel/foo/a.rs::f", "kernel/foo/b.rs::g"]}
        errors = gate.check_ratchet_vs_base(
            head,
            base,
            head_tcb={
                "kernel/foo/a.rs": "foreign-abi",
                "kernel/foo/new.rs": "foreign-abi",
                "kernel/foo/exports.rs": "export-boundary",
                "kernel/foo/exports/part.rs": "export-boundary",
                "kernel/foo/bad_exports.rs": "export-boundary",
            },
            base_tcb={"kernel/foo/a.rs"},
        )
        self.assertEqual(len(errors), 3, errors)
        self.assertTrue(any("kernel/foo/b.rs::g" in e for e in errors))
        self.assertTrue(any("kernel/foo/new.rs" in e for e in errors))
        self.assertTrue(any("kernel/foo/bad_exports.rs" in e for e in errors))
        # Dedicated `exports.rs` / `exports/*.rs` tagged `export-boundary` are allowed.
        self.assertFalse(any("kernel/foo/exports.rs" in e for e in errors))
        self.assertFalse(any("kernel/foo/exports/part.rs" in e for e in errors))

        # Missing or unexpected allowlist keys in TOML fail closed.
        schema_errs = gate.check_ratchet_schema({"extra_key": []})
        self.assertTrue(any("missing `s1_allowlist`" in e for e in schema_errs))
        self.assertTrue(any("unexpected key `extra_key`" in e for e in schema_errs))

        # Unresolvable `--base` ref fails closed instead of silently passing.
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "tools/unsafe_tcb.txt": "",
                    "tools/unsafe_ratchet.toml": "".join(
                        f"{k} = []\n" for k in gate.ALLOWLIST_KEYS
                    ),
                },
            )
            bad_base_errs, _ = gate.run_all_checks(
                repo,
                repo / "tools" / "unsafe_ratchet.toml",
                repo / "tools" / "unsafe_tcb.txt",
                base_ref="nonexistent-ref-xyz",
            )
            self.assertTrue(any("ratchet-base" in e for e in bad_base_errs))

    def test_lexer_handles_char_quote_raw_strings_and_unicode_escapes(self) -> None:
        src = (
            "const Q: char = '\"';\n"
            "// unsafe { comment after char quote }\n"
            'const R1: &str = r#"has " unsafe quote"#;\n'
            'const R2: &str = r"\\";\n'
            "const U: char = '\\u{FFFD}';\n"
            "pub fn ok() -> &'static str { \"unsafe\" }\n"
        )
        no_comments = gate.strip_comments(src)
        self.assertNotIn("comment after char quote", no_comments)
        self.assertIn("pub fn ok", no_comments)
        stripped = gate.strip_comments_and_strings(src)
        self.assertNotIn("unsafe", stripped)
        self.assertIn("pub fn ok", stripped)

    def test_parser_edge_cases_generics_arrays_nested_fns_and_invariants(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/foo/edge.rs": (
                        # Generic with `->` and callback param with `->` before raw ptr param
                        'pub fn with_arrow<F: FnOnce() -> u32>(_cb: Option<extern "C" fn(usize) -> usize>, _p: *mut u32) -> [u8; 16] {\n'
                        "    unsafe { *_p = 1; }\n"
                        "    [0; 16]\n"
                        "}\n"
                        # Multi-line provenance cast in safe fn
                        "fn multiline_prov(addr: usize) {\n"
                        "    unsafe {\n"
                        "        let p = core::ptr::with_exposed_provenance_mut::<u32>(\n"
                        "            addr,\n"
                        "        );\n"
                        "        *p = 1;\n"
                        "    }\n"
                        "}\n"
                        # Nested extern fn's `per the contract` must not be charged to outer interior fn
                        "pub unsafe fn outer_fn() {\n"
                        '    unsafe extern "C" fn inner_ext() {\n'
                        "        // SAFETY: per the contract.\n"
                        "        unsafe { let _ = 1; }\n"
                        "    }\n"
                        "    let _ = inner_ext;\n"
                        "}\n"
                        # Selftest fn with `[u8; 64]` return type and `[AtomicU32; 3]` static must be masked
                        '#[cfg(feature = "selftest")]\n'
                        "pub fn st_arr() -> Option<([u8; 64], [u8; 64])> {\n"
                        "    unsafe { let _ = 1; let _ = 2; }\n"
                        "    None\n"
                        "}\n"
                        '#[cfg(feature = "selftest")]\n'
                        "static ST_ATOMS: [AtomicU32; 3] = [];\n"
                        # Production array atomic must be counted
                        "static PROD_ATOMS: [AtomicU32; 4] = [];\n"
                        # Invariants: single-line pub field fails even with `# Invariants`
                        "/// # Invariants\n"
                        "pub struct PubField { pub x: usize }\n"
                        "impl PubField { pub const unsafe fn new(x: usize) -> Self { Self { x } } }\n"
                        # Invariants: `# Invariants` above multi-line derive + private fields passes
                        "/// # Invariants\n"
                        "#[derive(\n"
                        "    Clone,\n"
                        "    Copy,\n"
                        ")]\n"
                        "pub struct GoodInv<F: Fn()> { f: F }\n"
                        "impl<F: Fn()> GoodInv<F> { pub unsafe fn new(f: F) -> Self { Self { f } } }\n"
                    ),
                },
            )
            prod, _ = gate.measure_metrics(repo)
            m = prod["foo"]
            self.assertEqual(m["per_the_contract_safe"], 0)
            self.assertEqual(m["missing_invariants"], 1)
            s1 = gate.find_s1_candidates(repo)
            self.assertIn("kernel/foo/edge.rs::with_arrow", s1)
            self.assertIn("kernel/foo/edge.rs::multiline_prov", s1)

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
                    "kernel/kcore/ok.rs": '// #[cfg(target_arch = "x86_64")] comment only\n',
                    "kernel/kcore/bad.rs": (
                        '#[cfg(\n    target_arch = "x86_64"\n)]\nfn bad1() {}\n'
                        'fn bad2() { let _ = cfg!(target_arch = "aarch64"); }\n'
                    ),
                },
            )
            errors = gate.check_cfg_target_arch(repo)
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("kernel/kcore/bad.rs:1" in e for e in errors))
            self.assertTrue(any("kernel/kcore/bad.rs:5" in e for e in errors))

    def test_review_id_tags_forbidden(self) -> None:
        with scratch_dir() as tmp:
            bad_tag = "SEC" + "-99"
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/kcore/ok.rs": "// Enforce invariant on UTF-16 buffers.\n",
                    "kernel/kcore/bad.rs": f"// Fix ({bad_tag}).\n",
                },
            )
            errors = gate.check_review_id_tags(repo)
            self.assertEqual(len(errors), 1)
            self.assertIn("kernel/kcore/bad.rs:1", errors[0])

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
                    "tools/unsafe_tcb.txt": (
                        "kernel/foo/listed.rs  # foreign-abi\n"
                        "kernel/foo/stale.rs  # foreign-abi\n"
                        "kernel/foo/badcat.rs  # bogus\n"
                        "kernel/foo/nocat.rs\n"
                    ),
                },
            )
            errors = gate.check_tcb_manifest(repo, repo / "tools" / "unsafe_tcb.txt")
            self.assertEqual(len(errors), 4, errors)
            self.assertTrue(any("kernel/foo/unlisted.rs" in e for e in errors))
            self.assertTrue(any("kernel/foo/stale.rs" in e for e in errors))
            self.assertTrue(any("unknown category `bogus`" in e for e in errors))
            self.assertTrue(any("kernel/foo/nocat.rs" in e for e in errors))

    def test_transmute_extern_fn_forbidden_outside_seh_and_selftest(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/kcore/seh.rs": 'fn ok() { let f: extern "C" fn() = core::mem::transmute(p); }\n',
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

    def test_no_interior_svc_thunks_blocks_prod_allows_export_and_selftest(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/process/bad.rs": (
                        "fn prod() { let _ = crate::syscall::zw::ZwClose; }\n"
                        "use crate::syscall::zw;\n"
                        "use crate::syscall::{capture, nt};\n"
                        "use crate::syscall::{capture::{Requestor}, zw};\n"
                        "use crate::syscall::{zw_export, nt_export};\n"
                        "#[cfg(feature = \"selftest\")]\n"
                        "pub use crate::syscall::zw::ZwClose;\n"
                    ),
                    "kernel/export/shims.rs": (
                        "const E: *const () = crate::syscall::zw_export::ZwClose;\n"
                    ),
                    "kernel/selftest/t.rs": (
                        "fn t() { let _ = crate::syscall::zw::ZwClose; }\n"
                    ),
                },
            )
            errors = gate.check_no_interior_svc_thunks(repo)
            self.assertEqual(len(errors), 5)
            self.assertTrue(all("kernel/process/bad.rs:" in e for e in errors))

    def test_no_mode_escape_hatches(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/process/bad.rs": (
                        "fn a(rq: &R) { let _ = rq.raw_mode(); }\n"
                        "fn b(rq: &R) { let _ = rq.handle_mode(); }\n"
                        "fn c() { let _ = capture::mode(); }\n"
                        "fn d(m: i8) { let _ = capture::is_user(m); }\n"
                        "fn e() { let _ = crate::lib::object::handles::Mode::Kernel; }\n"
                        "fn f() { let _ = Mode::User; }\n"
                        "use crate::lib::object::handles::{Attributes, Mode as HMode};\n"
                    ),
                    "kernel/object/handle.rs": (
                        "use crate::lib::object::handles::Mode;\n"
                        "fn ok() -> Mode { Mode::Kernel }\n"
                    ),
                },
            )
            errors = gate.check_no_mode_escape_hatches(repo)
            self.assertEqual(len(errors), 7)
            self.assertTrue(all("kernel/process/bad.rs" in e for e in errors))

    def test_atomics_tags_protocol_abi_write_only_and_seqcst(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "doc/LOCKING.md": (
                        "# Locking\n\n"
                        "### Valid Protocol\n"
                        "Documented protocol.\n"
                    ),
                    "kernel/foo/bad.rs": (
                        "struct S {\n"
                        "    untagged: AtomicU32,\n"
                        "    // ATOMIC(abi): invalid path\n"
                        "    bad_abi: AtomicU32,\n"
                        "    // ATOMIC(protocol(No Such Heading)): bad ref\n"
                        "    bad_proto: AtomicU32,\n"
                        "    // ATOMIC(protocol(Valid Protocol)): good ref\n"
                        "    ok_proto: AtomicU32,\n"
                        "    // ATOMIC(debt(MyLock)): retired class must be rejected\n"
                        "    debt_word: AtomicU32,\n"
                        "}\n"
                        "// ATOMIC(stat): write-only counter\n"
                        "static WO: AtomicU64 = AtomicU64::new(0);\n"
                        "// ATOMIC(stat): tail-return id generator\n"
                        "static ID_GEN: AtomicU64 = AtomicU64::new(1);\n"
                        "// ATOMIC(abi): exported pub static\n"
                        "pub static EXP_ABI: AtomicU8 = AtomicU8::new(0);\n"
                        "fn f() -> u64 {\n"
                        "    WO.fetch_add(1, Ordering::Relaxed);\n"
                        "    let _ = WO.fetch_sub(1, Ordering::Relaxed);\n"
                        "    WO.store(0, Ordering::Relaxed);\n"
                        "    let _ = ID_GEN.load(Ordering::SeqCst);\n"
                        "    // SeqCst: pairs with writer fence\n"
                        "    let _ = ID_GEN.load(Ordering::SeqCst);\n"
                        "    ID_GEN.fetch_add(1, Ordering::Relaxed)\n"
                        "}\n"
                        "#[cfg(feature = \"selftest\")]\n"
                        "static ST_UNTAGGED: AtomicU32 = AtomicU32::new(0);\n"
                    ),
                    "kernel/arch/x86_64/ok.rs": (
                        "// ATOMIC(abi): read by asm stub\n"
                        "static OK_ARCH_ABI: AtomicU8 = AtomicU8::new(0);\n"
                        "fn r() -> u8 { OK_ARCH_ABI.load(Ordering::Relaxed) }\n"
                    ),
                },
            )
            errors = gate.check_atomics(repo)
            self.assertEqual(len(errors), 6, errors)
            self.assertTrue(any("atomic-tag:" in e and "untagged" in e for e in errors))
            self.assertTrue(any("atomic-tag:" in e and "debt_word" in e for e in errors))
            self.assertTrue(any("atomic-abi:" in e and "bad_abi" in e for e in errors))
            self.assertTrue(any("atomic-protocol:" in e and "bad_proto" in e for e in errors))
            self.assertTrue(any("atomic-write-only:" in e and "WO" in e for e in errors))
            self.assertTrue(any("atomic-seqcst:" in e and "kernel/foo/bad.rs:22" in e for e in errors))

    def test_atomics_gate_bypasses_and_edge_cases(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "doc/LOCKING.md": "# Locking\n",
                    "kernel/foo/bypasses.rs": (
                        "use core::sync::atomic::Ordering::SeqCst;\n"
                        "// ATOMIC(abi): crate-private must not pass abi scope\n"
                        "pub(crate) static CRATE_PRIV: AtomicU8 = AtomicU8::new(0);\n"
                        "// no_mangle in comment must not pass abi scope\n"
                        "// ATOMIC(abi): fake no_mangle comment\n"
                        "static COMMENT_NM: AtomicU8 = AtomicU8::new(0);\n"
                        "#[allow(dead_code)] // no_mangle\n"
                        "// ATOMIC(abi): trailing comment on attr must not pass abi scope\n"
                        "static ATTR_TRAIL_NM: AtomicU8 = AtomicU8::new(0);\n"
                        "#[doc = \"no_mangle\"]\n"
                        "// ATOMIC(abi): doc string must not pass abi scope\n"
                        "static ATTR_DOC_NM: AtomicU8 = AtomicU8::new(0);\n"
                        "// ATOMIC(stat): swap-only write-only static\n"
                        "static SWAP_WO: AtomicU32 = AtomicU32::new(0);\n"
                        "// ATOMIC(stat): match-arm store write-only static\n"
                        "static MATCH_WO: AtomicU32 = AtomicU32::new(0);\n"
                        "pub struct UntaggedTuple(AtomicUsize);\n"
                        "fn f(x: u32) -> u8 {\n"
                        "    SWAP_WO.swap(x, Ordering::Release);\n"
                        "    match x {\n"
                        "        0 => MATCH_WO.store(1, Ordering::Relaxed),\n"
                        "        _ => MATCH_WO.store({ 2 }, Ordering::Relaxed),\n"
                        "    }\n"
                        "    CRATE_PRIV.load(SeqCst) ^ COMMENT_NM.load(Ordering::Relaxed) ^ ATTR_TRAIL_NM.load(Ordering::Relaxed) ^ ATTR_DOC_NM.load(Ordering::Relaxed)\n"
                        "}\n"
                    ),
                },
            )
            errors = gate.check_atomics(repo)
            self.assertTrue(
                any("atomic-abi:" in e and "CRATE_PRIV" in e for e in errors), errors
            )
            self.assertTrue(
                any("atomic-abi:" in e and "COMMENT_NM" in e for e in errors), errors
            )
            self.assertTrue(
                any("atomic-abi:" in e and "ATTR_TRAIL_NM" in e for e in errors), errors
            )
            self.assertTrue(
                any("atomic-abi:" in e and "ATTR_DOC_NM" in e for e in errors), errors
            )
            self.assertTrue(
                any("atomic-write-only:" in e and "SWAP_WO" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("atomic-write-only:" in e and "MATCH_WO" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("atomic-tag:" in e and "UntaggedTuple" in e for e in errors), errors
            )
            self.assertTrue(
                any("atomic-seqcst:" in e for e in errors), errors
            )

    def test_io_raw_deref_confinement(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/io/irp.rs": "fn ok(irp: *mut IRP) -> i8 { unsafe { (*irp).CurrentLocation } }\n",
                    "kernel/io/device.rs": "fn ok(dev: *mut DEVICE_OBJECT) -> i8 { unsafe { (*dev).StackSize } }\n",
                    "kernel/io/bad.rs": "fn bad(irp: *mut IRP) -> i8 { unsafe { (*irp).CurrentLocation } }\n",
                    "kernel/io/good.rs": "fn good(v: &DrvIrp<'_>) -> i8 { v.current_location_index() }\n",
                },
            )
            found = gate.find_io_raw_deref_files(repo)
            self.assertEqual(found, {"kernel/io/bad.rs"})

            errs = gate.check_io_raw_derefs(repo, {"io_raw_deref_allowlist": []})
            self.assertEqual(len(errs), 1)
            self.assertIn("kernel/io/bad.rs", errs[0])

            errs_stale = gate.check_io_raw_derefs(
                repo,
                {"io_raw_deref_allowlist": ["kernel/io/bad.rs", "kernel/io/good.rs"]},
            )
            self.assertEqual(len(errs_stale), 1)
            self.assertIn("stale entry", errs_stale[0])
            self.assertIn("kernel/io/good.rs", errs_stale[0])

            errs_ok = gate.check_io_raw_derefs(
                repo, {"io_raw_deref_allowlist": ["kernel/io/bad.rs"]}
            )
            self.assertEqual(errs_ok, [])

    def test_mode_lowering_excludes_extern_abi_but_catches_interior_and_bodies(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/foo/abi_only.rs": (
                        'unsafe extern "C" { pub fn nk_entry(access_mode: i8); }\n'
                        'pub unsafe extern "C" fn DdiExport(access_mode: i8) -> i32 { 0 }\n'
                    ),
                    "kernel/bar/bad_interior.rs": (
                        'pub unsafe extern "C" fn DdiWithBadBody(access_mode: i8) {\n'
                        "    let _ = Mode::Kernel;\n"
                        "}\n"
                        "fn interior_helper(mode: i8) {}\n"
                        "struct BadStruct { probe_mode: i8 }\n"
                    ),
                },
            )
            prod, _ = gate.measure_metrics(repo)
            self.assertEqual(prod["foo"]["mode_lowering"], 0)
            self.assertEqual(prod["bar"]["mode_lowering"], 3)

    def test_arch_set_irql_confinement(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/kcore/irql.rs": "pub fn ok() { unsafe { arch::set_irql(2) }; }\n",
                    "kernel/debug/mod.rs": "pub fn bugcheck() { unsafe { arch::set_irql(15) }; }\n",
                    "kernel/hal/bad.rs": "pub fn bad() { unsafe { crate::arch::set_irql(2) }; }\n",
                },
            )
            errs = gate.check_arch_set_irql_confinement(repo)
            self.assertEqual(len(errs), 1)
            self.assertIn("kernel/hal/bad.rs:1", errs[0])

    def test_ignored_user_params_path_qualified(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/foo/svc.rs": (
                        "pub fn a(_x: UserOut<'_, u32>, _y: crate::syscall::capture::Unsupported) {}\n"
                        "pub fn b(_z: capture::UserVa, ok: capture::Unsupported) {}\n"
                    ),
                },
            )
            prod, _ = gate.measure_metrics(repo)
            self.assertEqual(prod["foo"]["ignored_user_params"], 3)

    def test_interior_export_calls_counts_prod_and_skips_defs_and_export_dir(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/export/defs/sample.exp": (
                        "impl safe PsGetCurrentProcessId() -> usize => process::process::PsGetCurrentProcessId\n"
                        "impl unsafe ExFreePoolWithTag(*mut u8, u32) => memory::pool::ExFreePoolWithTag\n"
                        "impl svc ZwClose => syscall::zw_export::ZwClose\n"
                    ),
                    "kernel/export/shims.rs": (
                        "pub(super) extern \"C\" fn PsGetCurrentProcessId() -> usize { 0 }\n"
                    ),
                    "kernel/foo/caller.rs": (
                        "pub extern \"C\" fn PsGetCurrentProcessId() -> usize { 0 }\n"
                        "fn interior() {\n"
                        "    let _ = PsGetCurrentProcessId();\n"
                        "    unsafe { crate::memory::pool::ExFreePoolWithTag(core::ptr::null_mut(), 0) };\n"
                        "    // PsGetCurrentProcessId() in comment is ignored\n"
                        "    let _ = x.PsGetCurrentProcessId();\n"
                        "}\n"
                        "#[cfg(feature = \"selftest\")]\n"
                        "fn test_only() { let _ = PsGetCurrentProcessId(); }\n"
                    ),
                },
            )
            prod, _ = gate.measure_metrics(repo)
            self.assertEqual(prod["foo"]["interior_export_calls"], 2)
            self.assertEqual(prod["export"]["interior_export_calls"], 0)

    def test_region_guard_confinement_allows_extern_rejects_interior(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/foo/region.rs": (
                        "pub(crate) extern \"C\" fn KeEnterCriticalRegion() {\n"
                        "    enter_critical_region();\n"
                        "}\n"
                        "fn interior_bad() {\n"
                        "    enter_critical_region();\n"
                        "    leave_guarded_region();\n"
                        "}\n"
                    ),
                },
            )
            errs = gate.check_region_guard_confinement(repo)
            self.assertEqual(len(errs), 2)
            self.assertTrue(all("region-guard-confinement" in e for e in errs))

    def test_pool_free_confinement_rejects_raw_pool_free(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/rt.rs": "fn dealloc(p: *mut u8) { let _ = unsafe { pool::free(p) }; }\n",
                    "kernel/foo/bar.rs": (
                        "use crate::memory::pool::{free, PoolBlock};\n"
                        "fn bad(p: *mut u8) { unsafe { pool::free(p) }.ok(); }\n"
                        "fn good(p: *mut u8) { drop(unsafe { PoolBlock::adopt(p) }); }\n"
                    ),
                },
            )
            errs = gate.check_pool_free_confinement(repo)
            self.assertEqual(len(errs), 2)
            self.assertTrue(all("pool-free-confinement" in e for e in errs))

    def test_pool_alloc_confinement_rejects_raw_pool_alloc_and_aliases(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/memory/pool.rs": (
                        "fn ok() { let _ = pool::alloc(16, 0); let _ = pool::alloc_zeroed(16, 0); }\n"
                    ),
                    "kernel/rt.rs": (
                        "fn ok() { let _ = pool::alloc(16, 0); }\n"
                    ),
                    "kernel/foo/bad.rs": (
                        "use crate::memory::pool::{alloc_zeroed, PoolBlock};\n"
                        "use crate::memory::pool::alloc as raw_alloc;\n"
                        "use crate::memory::{pool::alloc_contiguous, paging};\n"
                        "use crate::memory::pool::*;\n"
                        "use crate::memory::pool as raw_pool;\n"
                        "use crate::memory::pool::{self as raw_self_pool};\n"
                        "fn bad() {\n"
                        "    let _ = pool::alloc(16, 0);\n"
                        "    let _ = crate::memory::pool::alloc_zeroed(16, 0);\n"
                        "    let _ = pool::alloc_with_tag(0, 16, 0);\n"
                        "    let f: fn(usize, u32) -> *mut u8 = pool::alloc;\n"
                        "    let _ = f;\n"
                        "    let _ = pool::PoolBlock::try_alloc(16, 0);\n"
                        "}\n"
                        "#[cfg(feature = \"selftest\")]\n"
                        "fn st_ok() { let _ = pool::alloc(16, 0); }\n"
                    ),
                },
            )
            prod, _ = gate.measure_metrics(repo)
            self.assertEqual(prod["foo"]["raw_pool_alloc"], 10)
            self.assertEqual(prod["memory"]["raw_pool_alloc"], 0)
            errs = gate.check_pool_alloc_confinement(repo)
            self.assertEqual(len(errs), 10, errs)
            self.assertTrue(all("pool-alloc-confinement" in e for e in errs))

    def test_raw_ob_ref_deref_counts_outside_object(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/object/object.rs": "fn f(p: *mut u8) { unsafe { object::dereference(p) }; }\n",
                    "kernel/foo/bar.rs": (
                        "fn f(p: *mut u8) {\n"
                        "    unsafe { object::reference(p) };\n"
                        "    unsafe { crate::object::object::dereference(p) };\n"
                        "}\n"
                    ),
                },
            )
            prod, _ = gate.measure_metrics(repo)
            self.assertEqual(prod["foo"]["raw_ob_ref_deref"], 2)
            self.assertEqual(prod["object"]["raw_ob_ref_deref"], 0)
            errs = gate.check_ob_ref_confinement(repo)
            self.assertEqual(len(errs), 2)
            self.assertTrue(all("ob-ref-confinement" in e for e in errs))
            (repo / "kernel/foo/alias.rs").write_text(
                "use crate::object::object::{reference, dereference};\n"
                "use crate::object::object::dereference as drop_raw;\n",
                encoding="utf-8",
            )
            errs_alias = gate.check_ob_ref_confinement(repo)
            self.assertEqual(len(errs_alias), 4)

    def test_frame_alloc_confinement_rejects_raw_frame_alloc_outside_memory(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/memory/space.rs": (
                        "fn ok() { let _ = alloc_frames(1); unsafe { free_frames(pa, 1) }; }\n"
                    ),
                    "kernel/foo/bad.rs": (
                        "use crate::memory::{alloc_frames, free_frames, OwnedFrame};\n"
                        "use crate::memory::alloc_frames_within as raw_within;\n"
                        "fn bad() {\n"
                        "    let _ = memory::alloc_frames(1);\n"
                        "    let _ = crate::memory::alloc_frames_within(2, &w);\n"
                        "    unsafe { memory::free_frames(pa, 1) };\n"
                        "    let _ = OwnedFrame::alloc();\n"
                        "}\n"
                    ),
                },
            )
            prod, _ = gate.measure_metrics(repo)
            self.assertEqual(prod["foo"]["raw_frame_alloc"], 5)
            self.assertEqual(prod["memory"]["raw_frame_alloc"], 0)
            errs = gate.check_frame_alloc_confinement(repo)
            self.assertEqual(len(errs), 5, errs)
            self.assertTrue(all("frame-alloc-confinement" in e for e in errs))

    def test_thread_current_confinement_rejects_raw_thread_current_outside_kcore(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/kcore/wait.rs": "fn ok() { let _ = thread::current(); }\n",
                    "kernel/foo/bad.rs": (
                        "use crate::kcore::thread::{current, CurrentThread};\n"
                        "fn bad() {\n"
                        "    let _ = thread::current();\n"
                        "    let _ = crate::kcore::thread::current();\n"
                        "    let _ = CurrentThread::current();\n"
                        "    let _ = thread::current_id();\n"
                        "}\n"
                    ),
                },
            )
            prod, _ = gate.measure_metrics(repo)
            self.assertEqual(prod["foo"]["raw_thread_current"], 3)
            self.assertEqual(prod["kcore"]["raw_thread_current"], 0)
            errs = gate.check_thread_current_confinement(repo)
            self.assertEqual(len(errs), 3, errs)
            self.assertTrue(all("thread-current-confinement" in e for e in errs))

    def test_process_current_confinement_rejects_raw_process_current_outside_process(
        self,
    ) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/process/ok.rs": (
                        "fn ok() {\n"
                        "    let _ = process::current_ptr();\n"
                        "    let _ = process::current_thread_process();\n"
                        "}\n"
                    ),
                    "kernel/foo/bad.rs": (
                        "use crate::process::process::{current_ptr, CurrentProcess};\n"
                        "fn bad() {\n"
                        "    let _ = process::current_ptr();\n"
                        "    let _ = crate::process::process::current_thread_process();\n"
                        "    let _ = CurrentProcess::get();\n"
                        "    let _ = process::active_address_space_id();\n"
                        "}\n"
                    ),
                },
            )
            prod, _ = gate.measure_metrics(repo)
            self.assertEqual(prod["foo"]["raw_process_current"], 3)
            self.assertEqual(prod["process"]["raw_process_current"], 0)
            errs = gate.check_process_current_confinement(repo)
            self.assertEqual(len(errs), 3, errs)
            self.assertTrue(all("process-current-confinement" in e for e in errs))

    def test_kernel_map_confinement_rejects_raw_map_ops_outside_memory(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/memory/ok.rs": (
                        "fn ok() {\n"
                        "    let _ = map::alloc_va(1);\n"
                        "    let _ = map::map(0, Pa::ZERO, 1, Prot::RW);\n"
                        "    unsafe { map::unmap(0, 1); map::free_va(0, 1); }\n"
                        "}\n"
                    ),
                    "kernel/foo/bad.rs": (
                        "use crate::memory::map::{alloc_va, KernelMapping};\n"
                        "fn bad() {\n"
                        "    let _ = map::map(0, Pa::ZERO, 1, Prot::RW);\n"
                        "    unsafe { crate::memory::map::unmap(0, 1); }\n"
                        "    let _ = KernelMapping::reserve(1);\n"
                        "}\n"
                    ),
                },
            )
            prod, _ = gate.measure_metrics(repo)
            self.assertEqual(prod["foo"]["raw_kernel_map"], 3)
            self.assertEqual(prod["memory"]["raw_kernel_map"], 0)
            errs = gate.check_kernel_map_confinement(repo)
            self.assertEqual(len(errs), 3, errs)
            self.assertTrue(all("kernel-map-confinement" in e for e in errs))

    def test_handle_open_confinement_rejects_raw_handle_open_outside_object(
        self,
    ) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/object/ok.rs": (
                        "fn ok() {\n"
                        "    let _ = unsafe { handle::open_with(p, 0, a, true) };\n"
                        "}\n"
                    ),
                    "kernel/foo/bad.rs": (
                        "use crate::object::handle::{open_with, KernelHandle};\n"
                        "fn bad() {\n"
                        "    let _ = unsafe { handle::open(p, 0) };\n"
                        "    let _ = unsafe { crate::object::handle::open_in_reason(pr, p, 0, a, true, 0) };\n"
                        "    let _ = KernelHandle::open(&r, 0, a);\n"
                        "}\n"
                    ),
                },
            )
            prod, _ = gate.measure_metrics(repo)
            self.assertEqual(prod["foo"]["raw_handle_open"], 3)
            self.assertEqual(prod["object"]["raw_handle_open"], 0)
            errs = gate.check_handle_open_confinement(repo)
            self.assertEqual(len(errs), 3, errs)
            self.assertTrue(all("handle-open-confinement" in e for e in errs))

    def test_resource_pushlock_confinement_rejects_raw_ops_outside_executive(
        self,
    ) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/executive/ok.rs": (
                        "fn ok() {\n"
                        "    unsafe { resource::acquire(r, true, None); }\n"
                        "    pushlock::acquire_exclusive(p);\n"
                        "    pushlock::release_any(p);\n"
                        "}\n"
                    ),
                    "kernel/foo/bad.rs": (
                        "use crate::executive::resource::{acquire, ResourceGuard};\n"
                        "use crate::executive::pushlock::{acquire_exclusive, PushLockExclusiveGuard};\n"
                        "fn bad() {\n"
                        "    unsafe { resource::release_for_thread(r, 0); }\n"
                        "    pushlock::release_any(p);\n"
                        "    let _ = PushLockExclusiveGuard::acquire(p);\n"
                        "}\n"
                    ),
                },
            )
            prod, _ = gate.measure_metrics(repo)
            self.assertEqual(prod["foo"]["raw_resource_pushlock"], 4)
            self.assertEqual(prod["executive"]["raw_resource_pushlock"], 0)
            errs = gate.check_resource_pushlock_confinement(repo)
            self.assertEqual(len(errs), 4, errs)
            self.assertTrue(all("resource-pushlock-confinement" in e for e in errs))

    def test_syscall_adapter_boundary_and_totality_lints(self) -> None:
        good_adapter = (
            "#![deny(unsafe_code)]\n"
            "#![deny(\n"
            "    clippy::unwrap_used,\n"
            "    clippy::expect_used,\n"
            "    clippy::panic,\n"
            "    clippy::indexing_slicing,\n"
            "    clippy::arithmetic_side_effects\n"
            ")]\n"
            "pub(crate) fn foo() {}\n"
        )
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/syscall/mod.rs": (
                        "register_services! {\n"
                        "    typed Implemented, NtFoo => crate::good::syscalls::foo, ZwFoo();\n"
                        "    typed Implemented, NtBar => crate::bad::core::bar, ZwBar();\n"
                        "    usermode_only Implemented, NtCallbackReturn => crate::arch::NtCallbackReturn, ZwCallbackReturn();\n"
                        "}\n"
                    ),
                    "kernel/good/syscalls.rs": good_adapter,
                    "kernel/weak/syscalls.rs": (
                        "#![deny(unsafe_code)]\n"
                        "#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]\n"
                        "#[allow(clippy::unwrap_used)]\n"
                        "pub(crate) fn oops() {}\n"
                    ),
                    "kernel/missing/syscalls.rs": (
                        "#![deny(unsafe_code)]\n"
                        "pub(crate) fn incomplete() {}\n"
                    ),
                },
            )
            errs = gate.check_syscall_adapter_boundary(repo)
            self.assertTrue(
                any("NtBar" in e and "syscall-adapter-boundary" in e for e in errs),
                errs,
            )
            self.assertFalse(any("NtCallbackReturn" in e for e in errs), errs)
            self.assertFalse(any("kernel/good/syscalls.rs" in e for e in errs), errs)
            self.assertTrue(
                any("kernel/weak/syscalls.rs" in e and "clippy::unwrap_used" in e for e in errs),
                errs,
            )
            self.assertTrue(
                any("kernel/missing/syscalls.rs" in e and "clippy::arithmetic_side_effects" in e for e in errs),
                errs,
            )

    def test_user_wrapper_confinement_blocks_non_adapter_production_files(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/syscall/capture.rs": "pub struct UserOut<T>(T);\n",
                    "kernel/foo/syscalls.rs": "fn ok(_x: UserOut<u32>, _y: KernelOnlyPtr<u8>) {}\n",
                    "kernel/foo/core.rs": (
                        "fn bad(_x: UserOut<u32>, _y: capture::Unsupported) {}\n"
                        "#[cfg(feature = \"selftest\")]\n"
                        "mod embedded_tests { fn test_ok(_z: UserIn<u32>) {} }\n"
                    ),
                    "kernel/io/secure.rs": "enum SddlError { Unsupported }\n",
                },
            )
            errs = gate.check_user_wrapper_confinement(repo)
            self.assertEqual(len(errs), 2, errs)
            self.assertTrue(all("kernel/foo/core.rs" in e for e in errs), errs)

    def test_ddi_capture_and_memory_user_confinement(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/object/mod.rs": "fn ok() { let _ = crate::syscall::capture::ddi::read; }\n",
                    "kernel/foo/bad_ddi.rs": (
                        "use crate::syscall::capture::{ddi};\n"
                        "fn bad() { let _ = crate::syscall::capture::ddi::read; }\n"
                    ),
                    "kernel/kcore/seh.rs": "fn ok() { let _ = crate::memory::user::UserRange::new; }\n",
                    "kernel/memory/bad_local.rs": "fn bad() { let _ = super::user::UserRange::new(0, 1); }\n",
                    "kernel/foo/bad_mu.rs": (
                        "fn bad() { let _ = crate::memory::user::UserRange::new(0, 1); }\n"
                        "#[cfg(feature = \"selftest\")]\n"
                        "mod t { fn ok() { let _ = crate::memory::user::UserRange::new(0, 1); } }\n"
                    ),
                },
            )
            ratchet = {
                "ddi_capture_allowlist": ["kernel/object/mod.rs", "kernel/stale/ddi.rs"],
                "memory_user_allowlist": ["kernel/kcore/seh.rs", "kernel/stale/mu.rs"],
            }
            ddi_errs = gate.check_ddi_capture_confinement(repo, ratchet)
            self.assertEqual(len(ddi_errs), 2, ddi_errs)
            self.assertTrue(any("kernel/foo/bad_ddi.rs" in e for e in ddi_errs), ddi_errs)
            self.assertTrue(any("stale entry `kernel/stale/ddi.rs`" in e for e in ddi_errs), ddi_errs)
            mu_errs = gate.check_memory_user_confinement(repo, ratchet)
            self.assertEqual(len(mu_errs), 3, mu_errs)
            self.assertTrue(any("kernel/foo/bad_mu.rs" in e for e in mu_errs), mu_errs)
            self.assertTrue(any("kernel/memory/bad_local.rs" in e for e in mu_errs), mu_errs)
            self.assertTrue(any("stale entry `kernel/stale/mu.rs`" in e for e in mu_errs), mu_errs)

    def test_user_half_requestor_fabrication_and_base_growth(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/process/user.rs": "fn ok() { let _ = crate::syscall::capture::UserHalf::new(); }\n",
                    "kernel/foo/bad_uh.rs": "fn bad() { let _ = crate::syscall::capture::UserHalf::new(); }\n",
                    "kernel/object/ext.rs": (
                        "pub(crate) unsafe extern \"C\" fn ObFoo() {\n"
                        "    let _ = unsafe { Requestor::kernel() };\n"
                        "}\n"
                    ),
                    "kernel/io/file/mod.rs": (
                        "pub(in crate::io::file) fn with_kernel_rq<R>(f: impl FnOnce(&Requestor<'_>) -> R) -> R {\n"
                        "    let rq = unsafe { Requestor::kernel() };\n"
                        "    f(&rq)\n"
                        "}\n"
                    ),
                    "kernel/alpc/bad_gadget.rs": (
                        "pub(super) fn with_kernel_rq<R>(f: impl FnOnce(&Requestor<'_>) -> R) -> R {\n"
                        "    let rq = unsafe { Requestor::kernel() };\n"
                        "    f(&rq)\n"
                        "}\n"
                    ),
                    "kernel/foo/bad_scoped_gadget.rs": (
                        "pub(in crate::foo) fn leak_rq() -> Requestor<'static> { loop {} }\n"
                    ),
                },
            )
            ratchet = {
                "user_half_allowlist": ["kernel/process/user.rs", "kernel/stale/uh.rs"],
                "requestor_fabrication_allowlist": ["kernel/io/file/mod.rs", "kernel/stale/rq.rs"],
            }
            uh_errs = gate.check_user_half_confinement(repo, ratchet)
            self.assertEqual(len(uh_errs), 2, uh_errs)
            self.assertTrue(any("kernel/foo/bad_uh.rs" in e for e in uh_errs), uh_errs)
            self.assertTrue(any("stale entry `kernel/stale/uh.rs`" in e for e in uh_errs), uh_errs)

            rq_errs = gate.check_requestor_fabrication_confinement(repo, ratchet)
            self.assertTrue(any("kernel/alpc/bad_gadget.rs" in e and "requestor-fabrication-confinement" in e for e in rq_errs), rq_errs)
            self.assertTrue(any("stale entry `kernel/stale/rq.rs`" in e for e in rq_errs), rq_errs)
            self.assertTrue(any("kernel/alpc/bad_gadget.rs" in e and "requestor-forge-gadget" in e for e in rq_errs), rq_errs)
            self.assertTrue(any("kernel/foo/bad_scoped_gadget.rs" in e and "requestor-forge-gadget" in e for e in rq_errs), rq_errs)
            self.assertFalse(any("kernel/object/ext.rs" in e for e in rq_errs), rq_errs)
            self.assertFalse(any("kernel/io/file/mod.rs" in e for e in rq_errs), rq_errs)

            base_ratchet = {
                "ddi_capture_allowlist": ["kernel/object/mod.rs"],
                "memory_user_allowlist": ["kernel/kcore/seh.rs"],
                "user_half_allowlist": ["kernel/process/user.rs"],
                "requestor_fabrication_allowlist": ["kernel/io/file/mod.rs"],
            }
            head_ratchet = {
                "ddi_capture_allowlist": ["kernel/object/mod.rs", "kernel/new/ddi.rs"],
                "memory_user_allowlist": ["kernel/kcore/seh.rs", "kernel/new/mu.rs"],
                "user_half_allowlist": ["kernel/process/user.rs", "kernel/new/uh.rs"],
                "requestor_fabrication_allowlist": ["kernel/io/file/mod.rs", "kernel/new/rq.rs"],
            }
            base_errs = gate.check_ratchet_vs_base(head_ratchet, base_ratchet)
            self.assertEqual(len(base_errs), 4, base_errs)

    def test_volatile_and_asm_confinement(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/memory/io.rs": "fn ok(p: *const u32) -> u32 { unsafe { p.read_volatile() } }\n",
                    "kernel/arch/x86_64/cpu.rs": 'fn ok() { unsafe { core::arch::asm!("nop"); } }\n',
                    "kernel/selftest/t.rs": 'fn st(p: *mut u8) { unsafe { p.write_volatile(1); core::arch::asm!("nop"); } }\n',
                    "kernel/kcore/ok_st.rs": '#[cfg(feature = "selftest")]\nfn st(p: *mut u8) { unsafe { p.write_volatile(1); } }\n',
                    "kernel/kcore/bad_vol.rs": "fn bad(p: *const u8) -> u8 { unsafe { p.read_volatile() } }\n",
                    "kernel/kcore/bad_asm.rs": 'fn bad() { unsafe { core::arch::asm!("nop"); } }\n',
                },
            )
            vol_errs = gate.check_volatile_confinement(
                repo, {"volatile_allowlist": ["kernel/kcore/stale.rs"]}
            )
            self.assertEqual(len(vol_errs), 2, vol_errs)
            self.assertTrue(any("bad_vol.rs" in e for e in vol_errs))
            self.assertTrue(any("stale.rs" in e for e in vol_errs))

            asm_errs = gate.check_asm_confinement(repo)
            self.assertEqual(len(asm_errs), 1, asm_errs)
            self.assertTrue(any("bad_asm.rs:1" in e for e in asm_errs))

    def test_export_adapter_boundary_and_tcb_category(self) -> None:
        with scratch_dir() as tmp:
            repo = make_repo(
                pathlib.Path(tmp),
                {
                    "kernel/export/defs/foo.exp": (
                        "impl fn FooOk => foo::exports::FooOk\n"
                        "impl var FooVar => foo::core::FooVar\n"
                        "impl svc ZwFoo => syscall::zw_export::ZwFoo\n"
                        "impl fn FooArch => arch::FooArch\n"
                        "impl fn FooBad => foo::core::FooBad\n"
                    ),
                    "kernel/foo/exports.rs": (
                        'pub(crate) extern "C" fn FooOk() { unsafe {} }\n'
                    ),
                    "kernel/foo/core.rs": (
                        'pub(crate) extern "C" fn FooBad() { unsafe {} }\n'
                        'pub(crate) extern "C" fn InternalCallback() {}\n'
                    ),
                    "tools/unsafe_tcb.txt": (
                        "kernel/foo/core.rs  # export-boundary\n"
                        "kernel/foo/exports.rs  # foreign-abi\n"
                    ),
                },
            )
            exp_errs = gate.check_export_adapter_boundary(repo)
            self.assertEqual(len(exp_errs), 2, exp_errs)
            self.assertTrue(any("routes `FooBad` to `foo::core::FooBad`" in e for e in exp_errs))
            self.assertTrue(any("defines exported ABI fn `FooBad` outside" in e for e in exp_errs))

            tcb_errs = gate.check_tcb_manifest(repo, repo / "tools/unsafe_tcb.txt")
            self.assertEqual(len(tcb_errs), 2, tcb_errs)
            self.assertTrue(any("kernel/foo/core.rs` is tagged `export-boundary`" in e for e in tcb_errs))
            self.assertTrue(any("kernel/foo/exports.rs` is an export boundary file" in e for e in tcb_errs))


if __name__ == "__main__":
    unittest.main()
