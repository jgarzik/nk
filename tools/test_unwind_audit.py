#!/usr/bin/env python3
"""Host unit tests for `tools/unwind_audit.py`."""

import pathlib
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import unwind_audit as ua


class UnwindAuditTests(unittest.TestCase):
    def test_state_for_picks_last_entry_at_or_below_pc(self):
        fi = {"ip2state": [(0x100, -1), (0x120, 0), (0x140, 1), (0x160, -1)]}
        self.assertEqual(ua.state_for(fi, 0x0F0), -1)
        self.assertEqual(ua.state_for(fi, 0x100), -1)
        self.assertEqual(ua.state_for(fi, 0x120), 0)
        self.assertEqual(ua.state_for(fi, 0x138), 0)
        self.assertEqual(ua.state_for(fi, 0x140), 1)
        self.assertEqual(ua.state_for(fi, 0x15F), 1)
        self.assertEqual(ua.state_for(fi, 0x160), -1)

    def test_normalize_symbol_is_invariant_across_crate_hashes(self):
        s1 = "_RNvNtNtCs4li8ZmIzc22_8nkkernel2po7thermal22PoDeleteThermalRequest"
        s2 = "_RNvNtNtCs7bCdEfGhIjK_8nkkernel2po7thermal22PoDeleteThermalRequest"
        self.assertEqual(ua.normalize_symbol(s1), "po::thermal::PoDeleteThermalRequest")
        self.assertEqual(ua.normalize_symbol(s1), ua.normalize_symbol(s2))
        self.assertEqual(ua.normalize_symbol("nk_guarded_call"), "nk_guarded_call")

        # Generic `drop_on_unwind::run` instantiation with differing crate hashes
        # for `nkkernel`, `alloc`, and `nk_ntabi` must produce identical output
        # containing zero crate-hash fragments.
        g1 = (
            "_RINvNvNtNtCs4li8ZmIzc22_8nkkernel2ke3seh14drop_on_unwind3run"
            "TNtNtCseRnkzYwpB8X_5alloc3vec3VecPtNtNtCs11111111111_8nk_ntabi2io3IRP"
            "ENCNvNtNtB8_5fsrtl6oplock19check_or_break_impls_0lEB8_"
        )
        g2 = (
            "_RINvNvNtNtCs9z8y7x6w5v4_8nkkernel2ke3seh14drop_on_unwind3run"
            "TNtNtCs5aBbCcDdEeF_5alloc3vec3VecPtNtNtCs22222222222_8nk_ntabi2io3IRP"
            "ENCNvNtNtB8_5fsrtl6oplock19check_or_break_impls_0lEB8_"
        )
        norm1 = ua.normalize_symbol(g1)
        norm2 = ua.normalize_symbol(g2)
        self.assertEqual(norm1, norm2)
        self.assertEqual(
            norm1,
            "ke::seh::drop_on_unwind::run::<(alloc::vec::Vec, *const u16, nk_ntabi::io::IRP), fsrtl::oplock::check_or_break_impl::{closure#1}, i32>",
        )
        # Inherent impl methods preserve their full receiver type path.
        m = "_RNvMsr_NtNtCs4li8ZmIzc22_8nkkernel2ob6handleNtB5_13PendingHandle10reserve_in"
        self.assertEqual(ua.normalize_symbol(m), "<ob::handle::PendingHandle>::reserve_in")
        # GNU `c++filt` disambiguators/const types and `llvm-cxxfilt` clone
        # suffixes normalize identically.
        self.assertEqual(
            ua.normalize_demangled(
                "<nkkernel[3297329a3bd8a7d8]::foo::Bar<[u8; 16: usize]>>::baz (.llvm.42)"
            ),
            "<foo::Bar<[u8; 16]>>::baz",
        )
        # If both `llvm-cxxfilt` and `c++filt` are installed, verify parity.
        if shutil.which("llvm-cxxfilt") and shutil.which("c++filt"):
            for sym in (s1, s2, g1, g2, m):
                d_llvm = ua.demangle_batch([sym], demangler="llvm-cxxfilt")
                d_gnu = ua.demangle_batch([sym], demangler="c++filt")
                self.assertEqual(
                    ua.normalize_symbol(sym, d_llvm),
                    ua.normalize_symbol(sym, d_gnu),
                )

    def test_judge_allowlist_reports_unexpected_and_stale(self):
        found = {"a::foo", "b::bar"}
        allowed = {"b::bar", "c::stale"}
        unexpected, stale = ua.judge_allowlist(found, allowed)
        self.assertEqual(unexpected, ["a::foo"])
        self.assertEqual(stale, ["c::stale"])

    def test_allowlist_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "allow.toml"
            ua.write_allowlist(path, ["z::last", "a::first"])
            self.assertEqual(ua.load_allowlist(path), {"a::first", "z::last"})

    def test_wrapper_regex_excludes_outer_wrapper_but_not_run_or_undo(self):
        self.assertIsNotNone(ua.WRAPPER_RE.search("kcore::seh::drop_on_unwind"))
        self.assertIsNotNone(ua.WRAPPER_RE.search("kcore::seh::drop_on_unwind::<Foo, Bar>"))
        self.assertIsNotNone(ua.WRAPPER_RE.search("kcore::seh::drop_on_unwind_preserving_user"))
        self.assertIsNotNone(ua.WRAPPER_RE.search("kcore::seh::drop_on_unwind_with::<Foo, Bar>"))
        self.assertIsNone(
            ua.WRAPPER_RE.search(
                "kcore::seh::drop_on_unwind_with::run::<Foo, rtl::counted::from_narrow::{closure#0}>"
            )
        )
        self.assertIsNone(
            ua.WRAPPER_RE.search(
                "kcore::seh::drop_on_unwind_with::undo::<core::cell::Cell<Option<PoolBlock>>>"
            )
        )
        self.assertIsNotNone(ua.WRAPPER_RE.search("kcore::seh::with_undo::<Foo>"))
        self.assertIsNotNone(ua.WRAPPER_RE.search("kcore::seh::system_service::<Foo>"))
        self.assertIsNone(
            ua.WRAPPER_RE.search(
                "kcore::seh::drop_on_unwind::run::<Foo, fsrtl::oplock::check_or_break_impl::{closure#0}>"
            )
        )
        self.assertIsNone(
            ua.WRAPPER_RE.search("kcore::seh::drop_on_unwind::undo::<object::handle::DrainedEntries>")
        )
        self.assertIsNone(ua.WRAPPER_RE.search("kcore::seh::with_undo::run::<io::driver>"))
        self.assertIsNone(ua.WRAPPER_RE.search("kcore::seh::system_service::run::<syscall>"))
        self.assertIsNone(ua.WRAPPER_RE.search("kcore::seh::drop_on_unwind_helper"))

    def test_seh_call_is_a_guarded_callee(self):
        for name in (
            "nk_guarded_call",
            "_RINvNtNtCsiNeTx80UJtT_8nkkernel5kcore3seh4callNtB2_10PackedArgsEB6_",
        ):
            self.assertTrue(ua.is_guarded_callee(name), name)
        for name in (
            "_RINvNtNtCsiNeTx80UJtT_8nkkernel5kcore3seh9call_onceEB6_",
            "?dtor$1@?0?_RINvNtNtCsiNeTx80UJtT_8nkkernel5kcore3seh4callEB6_",
        ):
            self.assertFalse(ua.is_guarded_callee(name), name)

    def test_funcinfo_and_abort_pad_validation(self):
        pcu = {0x1000, 0x1020}
        self.assertTrue(ua.is_abort_pad_targets({0x1000}, pcu, 0x20))
        # A catch funclet calling anything outside `panic_*unwind` is rejected.
        self.assertFalse(ua.is_abort_pad_targets({0x1000, 0x2000}, pcu, 0x20))
        self.assertFalse(ua.is_abort_pad_targets(set(), pcu, 0x10))
        self.assertFalse(ua.is_abort_pad_targets({0x1000}, pcu, 0x40))
        self.assertTrue(
            ua.validate_funcinfo_header({"magic": ua.FH3_MAGIC, "es_types": 0})
        )
        self.assertFalse(
            ua.validate_funcinfo_header({"magic": 0x19930521, "es_types": 0})
        )
        self.assertFalse(
            ua.validate_funcinfo_header({"magic": ua.FH3_MAGIC, "es_types": 0x40})
        )

    def test_transitive_classification_and_ratchet(self):
        self.assertEqual(
            ua.classify_transitive("kcore::seh::drop_on_unwind_with::<Foo, Bar>"),
            "wrapper",
        )
        self.assertEqual(
            ua.classify_transitive("core::ptr::drop_in_place::<alloc::vec::Vec<u8>>"),
            "stdlib",
        )
        self.assertEqual(
            ua.classify_transitive("<alloc::vec::Vec<u8> as core::ops::Drop>::drop"),
            "stdlib",
        )
        self.assertEqual(
            ua.classify_transitive("memory::fault::resolve_inner"),
            "kernel",
        )
        self.assertEqual(
            ua.canonical_transitive_key(
                "io::zwfile::nt_transfer_file_core::<syscall::capture::UserOut<u64>>::{closure#3}"
            ),
            "io::zwfile::nt_transfer_file_core::{closure}",
        )
        self.assertEqual(
            ua.canonical_transitive_key(
                "<executive::pushlock::WriteGuard<u32> as core::ops::Drop>::drop"
            ),
            "<executive::pushlock::WriteGuard as core::ops::Drop>::drop",
        )
        unexp, shrunk, exceeded = ua.judge_transitive_ratchet(
            {"a::foo", "b::new"},
            {"a::foo", "c::removed"},
            raw_count=101,
            max_raw=100,
        )
        self.assertEqual(unexp, ["b::new"])
        self.assertEqual(shrunk, ["c::removed"])
        self.assertTrue(exceeded)
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "allow.toml"
            ua.write_allowlist(
                path,
                [],
                max_transitive_real=42,
                transitive_kernel_callers=["z::bar", "a::foo"],
            )
            self.assertEqual(ua.load_allowlist(path), set())
            self.assertEqual(
                ua.load_transitive_policy(path),
                (42, {"a::foo", "z::bar"}),
            )

    def test_boot_hook_edges_connect_static_and_caller_hooks(self):
        names = {
            0x100: "kcore::object::WCP_HOOKS",
            0x120: "kcore::smp::PROCESSOR_ADD_HOOKS",
            0x200: "executive::tp::fire_wcp",
            0x210: "executive::callback::register_processor_add",
            0x220: "security::assign_default_sd",
            0x230: "syscall::shadow::on_thread_exit",
            0x240: "io::irp::cancel_thread_irps",
            0x250: "security::impersonate::thread_deleted",
            0x260: "process::silo::clear_properties",
            0x300: "<kcore::object::Woken>::ready_with_boost",
            0x310: "<kcore::object::ObjectLock>::satisfy",
            0x320: "kcore::exports::smp::KeRegisterProcessorChangeCallback",
            0x330: "kcore::thread::allocate",
            0x340: "kcore::thread::exit",
            0x350: "kcore::thread::deleted",
        }
        dm = {v: v for v in names.values()}
        edges = {r: set() for r in names}
        calls = {r: [] for r in names}
        static_refs = {
            "kcore::object::WCP_HOOKS": {0x300, 0x310},
            "kcore::smp::PROCESSOR_ADD_HOOKS": {0x320},
        }
        indirect_calls = {0x300: [0x308], 0x340: [0x348]}
        has_icall = {0x300, 0x310, 0x320, 0x340}
        added = ua.add_boot_hook_edges(
            names, dm, edges, calls, static_refs, indirect_calls, has_icall
        )
        self.assertEqual(added, 7)
        # `ready_with_boost` connects to `fire_wcp`; excluded `satisfy` does not.
        self.assertIn(0x200, edges[0x300])
        self.assertNotIn(0x200, edges[0x310])
        self.assertIn((0x308, 0x200), calls[0x300])
        # `KeRegisterProcessorChangeCallback` connects to `register_processor_add`.
        self.assertIn(0x210, edges[0x320])
        # Explicit `THREAD_HOOKS` callers connect to their targets and indirect calls.
        self.assertIn(0x220, edges[0x330])
        self.assertEqual(edges[0x340], {0x230, 0x240})
        self.assertIn((0x348, 0x240), calls[0x340])
        self.assertEqual(edges[0x350], {0x250, 0x260})


if __name__ == "__main__":
    unittest.main()
