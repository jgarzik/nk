//! Deterministic regression suite covering Ring 3 syscall/mode hardening,
//! exception vectors, IDT DPL=3 gates, `NtContinue` canonicality, bounded
//! buffered I/O & bounce-buffer budgets, sparse sections, checked arithmetic,
//! PFN pinning across `MmProbeAndLockPages` + `MEM_RELEASE`, hardware dirty-bit
//! preservation across `NtProtectVirtualMemory`, concurrent fault-vs-unmap
//! races, kernel-mode user stack guard growth, multi-thread `NtTerminateProcess`
//! teardown + handle-table closure, exact-slot handle inheritance, and persisted
//! process/thread/file information classes.

use crate::lib::bootinfo::BootInfo;
use crate::test::{Group, Report};

pub(super) static GROUP: Group = Group {
    names: &["user.hardening"],
    run,
    manual: true,
};

pub(super) static GROUPS: &[&Group] = &[&GROUP];

#[cfg(not(target_arch = "x86_64"))]
fn run(r: &mut Report, _info: &BootInfo) {
    r.skip("user.hardening", format_args!("x86-64 only"));
}

#[cfg(target_arch = "x86_64")]
fn run(r: &mut Report, _info: &BootInfo) {
    type Check = (&'static str, fn() -> Result<(), &'static str>);
    let checks: &[Check] = &[
        ("previous-mode-and-sd", x64::check_previous_mode_and_sd),
        ("file-io-and-buffers", x64::check_file_io_and_buffers),
        (
            "section-access-and-sparse",
            x64::check_section_access_and_sparse,
        ),
        ("arithmetic-overflows", x64::check_arithmetic_overflows),
        (
            "ring3-ntcontinue-and-traps",
            x64::check_ring3_ntcontinue_and_traps,
        ),
        ("pfn-pinning-mdl", x64::check_pfn_pinning_mdl),
        (
            "dirty-bit-across-protect",
            x64::check_dirty_bit_across_protect,
        ),
        (
            "concurrent-fault-vs-unmap",
            x64::check_concurrent_fault_vs_unmap,
        ),
        (
            "kernel-guard-stack-growth",
            x64::check_kernel_guard_page_stack_growth,
        ),
        (
            "multithread-terminate-and-handles",
            x64::check_multithread_terminate_and_handles,
        ),
        ("alpc-hardening", x64::check_alpc_hardening),
        ("registry-hardening", x64::check_registry_hardening),
        (
            "process-job-session-hardening",
            x64::check_process_job_session_hardening,
        ),
        (
            "ring3-security-boundary",
            x64::check_ring3_security_boundary,
        ),
        (
            "private-namespace-boundary",
            x64::check_private_namespace_boundary,
        ),
        (
            "ob-symlinks-and-attributes",
            x64::check_ob_symlinks_and_attributes,
        ),
        (
            "system-view-and-decommit",
            x64::check_system_view_and_decommit,
        ),
        (
            "exports-that-read-user-memory",
            x64::check_exports_that_read_user_memory,
        ),
    ];
    for &(name, check) in checks {
        if let Err(why) = check() {
            r.fail("user.hardening", format_args!("{name}: {why}"));
            return;
        }
    }
    if let Err(why) = crate::memory::pfn::check() {
        r.fail("user.hardening", format_args!("pfn::check: {why}"));
        return;
    }
    r.ok_with(
        "user.hardening",
        format_args!("all {} hardening regression checks passed", checks.len()),
    );
}

#[cfg(target_arch = "x86_64")]
mod x64 {
    use super::super::nkfs;
    use crate::arch;
    use crate::io::{irp, mdl};
    use crate::kcore::{thread, wait};
    use crate::lib::memory::pfn::Location;
    use crate::lib::memory::protect::*;
    use crate::lib::memory::pt::Prot;
    use crate::lib::object::handles::Attributes;
    use crate::memory;
    use crate::object::{handle, object};
    use crate::process::{process, user as ps_user};
    use crate::rt;
    use crate::syscall::{self, zw};
    use alloc::vec::Vec;
    use core::arch::global_asm;
    use core::ffi::c_void;
    use core::mem::{MaybeUninit, size_of};
    use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
    use nk_ntabi::io::*;
    use nk_ntabi::ke::KAPC_STATE;
    use nk_ntabi::mm::{
        MEMORY_MAPPED_FILENAME_INFORMATION_CLASS, SEC_COMMIT, SECTION_ALL_ACCESS, VIEW_UNMAP,
    };
    use nk_ntabi::ob::OBJECT_ATTRIBUTES;
    use nk_ntabi::seh::x64::{CONTEXT, CONTEXT_CONTROL};
    use nk_ntabi::status::*;
    use nk_ntabi::user::*;

    const CODE_VA: u64 = 0x0040_0000;
    const DATA_VA: u64 = 0x0041_0000;
    const STACK_RSP: u64 = DATA_VA + 0xF00;

    /// Run `f` with `PreviousMode = USER_MODE` and automatically restore `KERNEL_MODE`.
    fn as_user_mode<R>(f: impl FnOnce() -> R) -> R {
        crate::testhooks::with_user_previous_mode(f)
    }

    /// Run `f` attached to an existing user process (`KeStackAttachProcess`)
    /// inside a driver-role `seh::call` boundary so this Ring-3 stand-in test
    /// harness can populate `USER_RW` test buffers under hardware SMAP/PAN.
    fn with_attached_ref<R, F: FnOnce(*mut process::Process) -> R>(
        proc_ref: &object::ObRef<process::Process>,
        f: F,
    ) -> Result<R, &'static str> {
        extern "C" fn run_harness<R, F: FnOnce(*mut process::Process) -> R>(
            proc: *mut process::Process,
            slot: *mut (Option<F>, Option<R>),
        ) -> usize {
            // SAFETY: `slot` lives on `with_attached_ref`'s stack frame.
            let (func, out) = unsafe { &mut *slot };
            if let Some(f) = func.take() {
                *out = Some(f(proc));
            }
            0
        }
        let proc = proc_ref.as_ptr();
        let mut slot = (Some(f), None);
        process::with_attached_process(proc_ref, |_| {
            // SAFETY: `proc` is kept alive by `proc_ref`; `slot` lives on this frame.
            unsafe {
                crate::kcore::seh::call(
                    run_harness::<R, F> as *const () as usize,
                    [proc as usize, (&raw mut slot) as usize, 0, 0],
                    &crate::kcore::seh::Guard::Nothing,
                );
            }
        });
        slot.1.ok_or("attached hardening closure did not run")
    }

    /// Run `f` attached to a fresh minimal user process (`KeStackAttachProcess`)
    /// inside a driver-role `seh::call` boundary so this Ring-3 stand-in test
    /// harness can populate `USER_RW` test buffers under hardware SMAP/PAN.
    fn with_attached_proc<R, F: FnOnce(*mut process::Process) -> R>(
        name: &[u8],
        f: F,
    ) -> Result<R, &'static str> {
        let proc_ref = process::create_minimal(name, process::system_ref(), false)
            .map_err(|_| "failed to create test process")?;
        let out = with_attached_ref(&proc_ref, f);
        drop(proc_ref);
        out
    }

    /// Allocate `bytes` of RW user memory in the currently attached user process.
    fn alloc_user_buf(bytes: usize) -> Result<*mut u8, &'static str> {
        let mut base: *mut c_void = core::ptr::null_mut();
        let mut sz = bytes;
        // SAFETY: kernel-mode `ZwAllocateVirtualMemory` in attached user process.
        let st = unsafe {
            zw::ZwAllocateVirtualMemory(
                nk_ntabi::ob::Handle::CURRENT_PROCESS,
                &raw mut base,
                0,
                &raw mut sz,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
        };
        if st != STATUS_SUCCESS || base.is_null() {
            return Err("ZwAllocateVirtualMemory failed");
        }
        Ok(base.cast())
    }

    /// Routines a driver may call on user memory it has probed, inside
    /// `__try`, called where a driver's imports lead: an export that is not
    /// `leaf` turns SMAP on and stops the machine at the first read.
    pub(super) fn check_exports_that_read_user_memory() -> Result<(), &'static str> {
        type HeaderEx = unsafe extern "C" fn(u32, *mut c_void, u64, *mut *mut c_void) -> NTSTATUS;
        type Validate = unsafe extern "C" fn(u32, *const UNICODE_STRING) -> NTSTATUS;
        type Substring =
            unsafe extern "C" fn(*const UNICODE_STRING, *const UNICODE_STRING, u8) -> *mut u16;
        let import = |name: &[u8]| {
            let address = crate::export::resolve(b"ntoskrnl.exe", name);
            address.ok_or("a routine is not exported")
        };
        let header_ex = import(b"RtlImageNtHeaderEx")?;
        let validate = import(b"RtlValidateUnicodeString")?;
        let substring = import(b"RtlFindUnicodeSubstring")?;
        // SAFETY: the export of that name has this signature.
        let header_ex = unsafe { core::mem::transmute::<u64, HeaderEx>(header_ex) };
        // SAFETY: as above.
        let validate = unsafe { core::mem::transmute::<u64, Validate>(validate) };
        // SAFETY: as above.
        let substring = unsafe { core::mem::transmute::<u64, Substring>(substring) };
        with_attached_proc(b"h-leaf.exe", |_proc| -> Result<(), &'static str> {
            let page = alloc_user_buf(memory::PAGE_SIZE)?;
            // SAFETY: the page is mapped, writable and zero.
            unsafe {
                page.cast::<[u8; 2]>().write(*b"MZ");
                page.wrapping_add(0x3C).cast::<u32>().write(0x80);
                page.wrapping_add(0x80).cast::<[u8; 4]>().write(*b"PE\0\0");
            }
            let mut header = core::ptr::null_mut();
            // SAFETY: an image of a page, and a local for the result.
            let status =
                unsafe { header_ex(0, page.cast(), memory::PAGE_SIZE as u64, &raw mut header) };
            if status != STATUS_SUCCESS || header != page.wrapping_add(0x80).cast() {
                return Err("RtlImageNtHeaderEx did not find a user image's headers");
            }
            let text = page.wrapping_add(0x200).cast::<u16>();
            let string = page.wrapping_add(0x100).cast::<UNICODE_STRING>();
            // SAFETY: both lie within the page.
            unsafe {
                text.cast::<[u16; 2]>().write([0x61, 0x62]);
                string.write(UNICODE_STRING {
                    Length: 4,
                    MaximumLength: 4,
                    Buffer: text,
                });
            }
            // SAFETY: a counted string in the page.
            if unsafe { validate(0, string) } != STATUS_SUCCESS {
                return Err("RtlValidateUnicodeString refused a user string");
            }
            // SAFETY: as above.
            if unsafe { substring(string, string, 0) } != text {
                return Err("RtlFindUnicodeSubstring did not find a user string");
            }
            call_on_user_memory(page)?;
            fault_on_user_memory(page)
        })?
    }

    /// A routine that must hold a copy of a user's data, or once did, and
    /// what to call it with.
    struct Faulting {
        name: &'static str,
        /// What fills the end of the page, over and over.
        fill: [u8; 2],
        args: [u64; 4],
    }

    /// Have routines read off the end of a user's page, in a driver's
    /// `__try`: the driver must see the access violation, and nothing the
    /// routine allocated may outlive it.
    fn fault_on_user_memory(page: *mut u8) -> Result<(), &'static str> {
        const TAIL: usize = 0x200;
        const ROUNDS: usize = 16;
        const DIGITS: [u8; 2] = *b"11";
        const WIDE_DIGITS: [u8; 2] = [b'1', 0];
        let tail = page.wrapping_add(memory::PAGE_SIZE - TAIL);
        let (string, out) = (page as u64, page as u64 + 0x100);
        let long = UNICODE_STRING {
            Length: 2 * TAIL as u16,
            MaximumLength: 2 * TAIL as u16,
            Buffer: tail.cast(),
        };
        // SAFETY: the page is mapped and writable.
        unsafe { page.cast::<UNICODE_STRING>().write(long) };
        let image = tail as u64;
        let cases = [
            Faulting {
                name: "RtlCharToInteger",
                fill: DIGITS,
                args: [tail as u64, 10, out, 0],
            },
            Faulting {
                name: "RtlUnicodeStringToInt64",
                fill: WIDE_DIGITS,
                args: [string, 10, out, 0],
            },
            Faulting {
                name: "RtlCompareAltitudes",
                fill: WIDE_DIGITS,
                args: [string, string, 0, 0],
            },
            Faulting {
                name: "RtlHashUnicodeString",
                fill: WIDE_DIGITS,
                args: [string, 1, 0, out],
            },
            // Near enough the end for a name of the greatest length.
            Faulting {
                name: "RtlGetIntegerAtom",
                fill: WIDE_DIGITS,
                args: [tail as u64 + TAIL as u64 / 2, out, 0, 0],
            },
            // An image laid out as a file, whose section headers, none of
            // which has the directory, run off the page.
            Faulting {
                name: "RtlImageDirectoryEntryToData",
                fill: [0; 2],
                args: [image, 0, 1, out],
            },
        ];
        for case in &cases {
            for at in 0..TAIL {
                // SAFETY: the tail lies within the page.
                unsafe { tail.wrapping_add(at).write(case.fill[at % 2]) };
            }
            if case.args[0] == image && case.fill == [0; 2] {
                let put = |at: usize, value: u32| {
                    // SAFETY: every offset below lies within the tail.
                    unsafe { tail.wrapping_add(at).cast::<u32>().write(value) };
                };
                put(0, u32::from(u16::from_le_bytes(*b"MZ")));
                put(0x3C, 0x40);
                put(0x40, u32::from_le_bytes(*b"PE\0\0"));
                put(0x44, 0x40 << 16 | 0x8664);
                put(0x54, 240);
                put(0x58, 0x20B);
                put(0x58 + 108, 16);
                put(0x58 + 120, 0x1000);
                put(0x58 + 124, 0x30);
            }
            let address = crate::export::resolve(b"ntoskrnl.exe", case.name.as_bytes());
            let call = (address.ok_or(case.name)?, case.args);
            // The first round may allocate what stays, such as page tables.
            let mut before = 0;
            for round in 0..=ROUNDS {
                // SAFETY: the routine takes the pointer, which outlives it.
                let raised = unsafe {
                    crate::kcore::seh::call(
                        raises_access_violation as *const () as usize,
                        [(&raw const call) as usize, 0, 0, 0],
                        &crate::kcore::seh::Guard::Nothing,
                    )
                };
                if raised == 0 {
                    return Err(case.name);
                }
                if round == 0 {
                    before = memory::pool::usage_excluding_workers().blocks;
                }
            }
            let after = memory::pool::usage_excluding_workers().blocks;
            if after >= before + ROUNDS {
                kprintln!("hardening: {} left {} blocks", case.name, after - before);
                return Err("a routine that faulted on user memory leaked its copy");
            }
        }
        Ok(())
    }

    /// Whether what `call` points at raises an access violation. Called in
    /// a driver's role each time, for after an exception NK's own frames
    /// go on without access to user memory.
    extern "C" fn raises_access_violation(call: usize) -> usize {
        let code = STATUS_ACCESS_VIOLATION as u32;
        super::super::except::raises(call_faulting, call, code)
            .is_ok()
            .into()
    }

    /// The body of `fault_on_user_memory`'s `__try`: call the routine
    /// `call` points at with its arguments.
    extern "C" fn call_faulting(call: usize) {
        type Any = unsafe extern "C" fn(u64, u64, u64, u64) -> u64;
        // SAFETY: the caller passes a pointer to such a pair on its stack.
        let (address, [a, b, c, d]) = unsafe { (call as *const (u64, [u64; 4])).read() };
        // SAFETY: the export's parameters are the ones given, by `Any`'s
        // convention.
        let routine = unsafe { core::mem::transmute::<u64, Any>(address) };
        // SAFETY: what the routine cannot read raises, into the `__try`.
        unsafe { routine(a, b, c, d) };
    }

    /// Call each other routine whose data may be a user's with nothing but
    /// pointers into `page`. That it returns is the proof; what it answers
    /// is tested elsewhere, but for a few that show the calls are made right.
    fn call_on_user_memory(page: *mut u8) -> Result<(), &'static str> {
        /// Every parameter is an integer or a pointer and takes a register
        /// or a stack slot of its own, whatever its size.
        type Any = unsafe extern "C" fn(u64, u64, u64, u64, u64, u64, u64) -> u64;
        // SAFETY: the page is mapped and writable.
        unsafe { page.write_bytes(0, memory::PAGE_SIZE) };
        let at = |offset: usize| page.wrapping_add(offset) as u64;
        let put = |offset: usize, bytes: &[u8]| {
            // SAFETY: every use below lies within the page.
            unsafe {
                page.wrapping_add(offset)
                    .copy_from_nonoverlapping(bytes.as_ptr(), bytes.len());
            }
        };
        let put_wide = |offset: usize, text: &str| {
            for (i, unit) in text.encode_utf16().enumerate() {
                put(offset + 2 * i, &unit.to_le_bytes());
            }
        };
        let (v4, v4w, v6, v6w) = (at(0x000), at(0x020), at(0x040), at(0x050));
        put(0x000, b"1.2.3.4");
        put_wide(0x020, "1.2.3.4");
        put(0x040, b"::1");
        put_wide(0x050, "::1");
        let (digits, word, wide) = (at(0x060), at(0x070), at(0x080));
        put(0x060, b"123");
        put(0x070, b"abc");
        put_wide(0x080, "123");
        // A counted string of the digits, and one with room for others.
        let (counted, room) = (at(0x090), at(0x0A0));
        put(0x090, &[6, 0, 6, 0]);
        put(0x098, &wide.to_le_bytes());
        put(0x0A0, &[0, 0, 0x40, 0]);
        put(0x0A8, &at(0x100).to_le_bytes());
        // A time and its fields: a day in 2001.
        let (time, fields) = (at(0x0B0), at(0x0C0));
        put(0x0B0, &0x01C0_7362_0000_0000_u64.to_le_bytes());
        put(0x0C0, &[0xD1, 7, 1, 0, 1, 0]);
        // S-1-5-18, and an array of it.
        let (sid, sids) = (at(0x0D0), at(0x0E0));
        put(0x0D0, &[1, 1, 0, 0, 0, 0, 0, 5, 18]);
        put(0x0E0, &sid.to_le_bytes());
        let guid = at(0x0F0);
        // What the routines write, and the size of it.
        let (out, more, size, vector) = (at(0x200), at(0x400), at(0x600), at(0x700));
        let null = 0;
        let calls: &[(&str, [u64; 7])] = &[
            ("RtlComputeCrc32", [0, v4, 7, 0, 0, 0, 0]),
            ("RtlCrc32", [v4, 7, 0, 0, 0, 0, 0]),
            ("RtlCrc64", [v4, 7, 0, 0, 0, 0, 0]),
            ("_strtoui64", [digits, out, 10, 0, 0, 0, 0]),
            ("_strupr", [word, 0, 0, 0, 0, 0, 0]),
            ("strtok_s", [word, digits, out, 0, 0, 0, 0]),
            ("_wtoi", [wide, 0, 0, 0, 0, 0, 0]),
            ("_wcslwr", [wide, 0, 0, 0, 0, 0, 0]),
            ("_wcsupr", [wide, 0, 0, 0, 0, 0, 0]),
            ("strncpy", [out, digits, 8, 0, 0, 0, 0]),
            ("strncat", [out, digits, 8, 0, 0, 0, 0]),
            ("wcsncpy", [out, wide, 8, 0, 0, 0, 0]),
            ("vsprintf", [out, digits, more, 0, 0, 0, 0]),
            ("_itoa_s", [7, out, 16, 10, 0, 0, 0]),
            ("_i64tow_s", [7, out, 16, 10, 0, 0, 0]),
            ("_ultow_s", [7, out, 16, 10, 0, 0, 0]),
            ("RtlTimeToTimeFields", [time, out, 0, 0, 0, 0, 0]),
            ("RtlTimeFieldsToTime", [fields, out, 0, 0, 0, 0, 0]),
            ("RtlTimeToElapsedTimeFields", [time, out, 0, 0, 0, 0, 0]),
            ("RtlSecondsSince1970ToTime", [7, out, 0, 0, 0, 0, 0]),
            ("RtlTimeToSecondsSince1980", [time, out, 0, 0, 0, 0, 0]),
            ("RtlSystemTimeToLocalTime", [time, out, 0, 0, 0, 0, 0]),
            ("RtlIpv4AddressToStringA", [v4, out, 0, 0, 0, 0, 0]),
            ("RtlIpv4AddressToStringW", [v4, out, 0, 0, 0, 0, 0]),
            ("RtlIpv4AddressToStringExW", [v4, 0, out, size, 0, 0, 0]),
            ("RtlIpv6AddressToStringA", [v6, out, 0, 0, 0, 0, 0]),
            ("RtlIpv6AddressToStringW", [v6, out, 0, 0, 0, 0, 0]),
            ("RtlIpv6AddressToStringExW", [v6, 0, 0, out, size, 0, 0]),
            ("RtlIpv4StringToAddressA", [v4, 1, out, more, 0, 0, 0]),
            ("RtlIpv4StringToAddressW", [v4w, 1, out, more, 0, 0, 0]),
            ("RtlIpv4StringToAddressExW", [v4w, 1, more, out, 0, 0, 0]),
            ("RtlIpv6StringToAddressA", [v6, out, more, 0, 0, 0, 0]),
            ("RtlIpv6StringToAddressW", [v6w, out, more, 0, 0, 0, 0]),
            ("RtlIpv6StringToAddressExW", [v6w, more, out, size, 0, 0, 0]),
            ("RtlCharToInteger", [digits, 10, out, 0, 0, 0, 0]),
            ("RtlInt64ToUnicodeString", [7, 10, room, 0, 0, 0, 0]),
            ("RtlUnicodeStringToInt64", [counted, 10, out, null, 0, 0, 0]),
            ("RtlIntegerToChar", [7, 10, 16, out, 0, 0, 0]),
            ("RtlCompareAltitudes", [counted, counted, 0, 0, 0, 0, 0]),
            ("RtlCopyLuid", [out, time, 0, 0, 0, 0, 0]),
            ("RtlGenerateClass5Guid", [guid, digits, 3, out, 0, 0, 0]),
            (
                "RtlInitializeCorrelationVector",
                [vector, 1, guid, 0, 0, 0, 0],
            ),
            ("RtlExtendCorrelationVector", [vector, 0, 0, 0, 0, 0, 0]),
            ("RtlIncrementCorrelationVector", [vector, 0, 0, 0, 0, 0, 0]),
            ("RtlCopySid", [68, out, sid, 0, 0, 0, 0]),
            ("RtlEqualSid", [sid, sid, 0, 0, 0, 0, 0]),
            ("RtlLengthSid", [sid, 0, 0, 0, 0, 0, 0]),
            ("RtlValidSid", [sid, 0, 0, 0, 0, 0, 0]),
            ("RtlInitializeSid", [out, sid + 2, 1, 0, 0, 0, 0]),
            ("RtlSidHashInitialize", [sids, 1, out, 0, 0, 0, 0]),
            (
                "RtlCopySidAndAttributesArray",
                [1, sids, 68, out, more, size, vector],
            ),
            ("RtlCopyLuidAndAttributesArray", [1, time, out, 0, 0, 0, 0]),
            ("RtlIsNameLegalDOS8Dot3", [counted, 0, out, 0, 0, 0, 0]),
            (
                "RtlDeriveCapabilitySidsFromName",
                [counted, out, more, 0, 0, 0, 0],
            ),
            ("RtlGetAppContainerParent", [sid, out, 0, 0, 0, 0, 0]),
        ];
        for &(name, [a, b, c, d, e, f, g]) in calls {
            put(0x600, &0x40_u32.to_le_bytes());
            let address = crate::export::resolve(b"ntoskrnl.exe", name.as_bytes());
            let address = address.ok_or(name)?;
            // SAFETY: the export's parameters are the ones given, by `Any`'s
            // convention.
            let routine = unsafe { core::mem::transmute::<u64, Any>(address) };
            // SAFETY: every pointer is into the page, with room for what the
            // routine reads and writes.
            let answer = unsafe { routine(a, b, c, d, e, f, g) };
            let expected = match name {
                "_wtoi" | "_strtoui64" => 123,
                "RtlLengthSid" => 12,
                "RtlIsNameLegalDOS8Dot3" => 1,
                "RtlDeriveCapabilitySidsFromName" => 0,
                _ => continue,
            };
            if answer as u32 != expected {
                return Err(name);
            }
        }
        // Test the remaining newly-`leaf` exports through the export table on
        // mapped user memory (freeing returned pool allocations).
        let gen83_addr = crate::export::resolve(b"ntoskrnl.exe", b"RtlGenerate8dot3Name")
            .ok_or("RtlGenerate8dot3Name")?;
        type Gen83 = unsafe extern "C" fn(
            *const UNICODE_STRING,
            u8,
            *mut nk_ntabi::rtl::GENERATE_NAME_CONTEXT,
            *mut UNICODE_STRING,
        ) -> NTSTATUS;
        // SAFETY: matches `RtlGenerate8dot3Name` export signature.
        let gen83 = unsafe { core::mem::transmute::<u64, Gen83>(gen83_addr) };
        let ctx_ptr = at(0x800) as *mut nk_ntabi::rtl::GENERATE_NAME_CONTEXT;
        // SAFETY: `0x800` lies within the zeroed user page.
        if unsafe {
            gen83(
                counted as *const UNICODE_STRING,
                0,
                ctx_ptr,
                room as *mut UNICODE_STRING,
            )
        } != STATUS_SUCCESS
        {
            return Err("RtlGenerate8dot3Name refused user memory");
        }

        let fmt_addr = crate::export::resolve(b"ntoskrnl.exe", b"RtlFormatMessage")
            .ok_or("RtlFormatMessage")?;
        type FmtMsg = unsafe extern "C" fn(
            *const u16,
            u32,
            u8,
            u8,
            u8,
            *const usize,
            *mut u8,
            u32,
            *mut u32,
        ) -> NTSTATUS;
        // SAFETY: matches `RtlFormatMessage` export signature.
        let fmt_msg = unsafe { core::mem::transmute::<u64, FmtMsg>(fmt_addr) };
        // SAFETY: all pointers lie within the mapped user page.
        if unsafe {
            fmt_msg(
                wide as *const u16,
                0,
                1,
                0,
                0,
                core::ptr::null(),
                out as *mut u8,
                0x100,
                size as *mut u32,
            )
        } != STATUS_SUCCESS
        {
            return Err("RtlFormatMessage refused user memory");
        }

        let sid_to_str_addr = crate::export::resolve(b"ntoskrnl.exe", b"SeConvertSidToStringSid")
            .ok_or("SeConvertSidToStringSid")?;
        type SidToStr = unsafe extern "C" fn(nk_ntabi::se::PSID, *mut *mut u16) -> NTSTATUS;
        // SAFETY: matches `SeConvertSidToStringSid` export signature.
        let sid_to_str = unsafe { core::mem::transmute::<u64, SidToStr>(sid_to_str_addr) };
        let str_slot = at(0x900) as *mut *mut u16;
        // SAFETY: `sid` and `str_slot` lie within the mapped user page.
        if unsafe { sid_to_str(sid as nk_ntabi::se::PSID, str_slot) } != STATUS_SUCCESS {
            return Err("SeConvertSidToStringSid refused user memory");
        }
        // SAFETY: `str_slot` was just written by `SeConvertSidToStringSid`.
        let str_buf = unsafe { str_slot.read_unaligned() };
        if str_buf.is_null() {
            return Err("SeConvertSidToStringSid wrote null");
        }
        // SAFETY: `str_buf` is a freshly allocated pool string from `SeConvertSidToStringSid`.
        unsafe { crate::memory::exports::ExFreePool(str_buf.cast()) };

        put_wide(0x920, "S-1-5-18");
        let str_to_sid_addr = crate::export::resolve(b"ntoskrnl.exe", b"SeConvertStringSidToSid")
            .ok_or("SeConvertStringSidToSid")?;
        type StrToSid = unsafe extern "C" fn(*const u16, *mut nk_ntabi::se::PSID) -> NTSTATUS;
        // SAFETY: matches `SeConvertStringSidToSid` export signature.
        let str_to_sid = unsafe { core::mem::transmute::<u64, StrToSid>(str_to_sid_addr) };
        let sid_slot = at(0x960) as *mut nk_ntabi::se::PSID;
        // SAFETY: both pointers lie within the mapped user page.
        if unsafe { str_to_sid(at(0x920) as *const u16, sid_slot) } != STATUS_SUCCESS {
            return Err("SeConvertStringSidToSid refused user memory");
        }
        // SAFETY: `sid_slot` was just written by `SeConvertStringSidToSid`.
        let sid_buf = unsafe { sid_slot.read_unaligned() };
        if sid_buf.is_null() {
            return Err("SeConvertStringSidToSid wrote null");
        }
        // SAFETY: `sid_buf` is a freshly allocated pool SID from `SeConvertStringSidToSid`.
        unsafe { crate::memory::exports::ExFreePool(sid_buf.cast_mut().cast()) };
        Ok(())
    }

    /// 1. Finding 1 + Cut #6: PreviousMode enforcement on security, registry,
    ///    object directory, impersonation, and process/thread open.
    pub(super) fn check_previous_mode_and_sd() -> Result<(), &'static str> {
        with_attached_proc(b"h-sec.exe", |_proc| -> Result<(), &'static str> {
            let user_page = alloc_user_buf(memory::PAGE_SIZE)?;
            // Create a user-process event handle with only SYNCHRONIZE (no WRITE_DAC).
            let ev_handle_slot = user_page.cast::<nk_ntabi::ob::Handle>();
            let st = as_user_mode(|| {
                // SAFETY: `ev_handle_slot` is a valid writable user VA.
                unsafe {
                    crate::syscall::nt::NtCreateEvent(
                        ev_handle_slot,
                        0x0010_0000, // SYNCHRONIZE only
                        core::ptr::null(),
                        0,
                        0,
                    )
                }
            });
            if st != STATUS_SUCCESS {
                return Err("NtCreateEvent(UserMode) failed");
            }
            // SAFETY: `ev_handle_slot` is mapped user memory in our attached process.
            let ev_h = unsafe { ev_handle_slot.read() };

            // 1a. `NtSetSecurityObject` with unmapped user SD pointer -> STATUS_ACCESS_VIOLATION.
            let bad_sd = as_user_mode(|| {
                // SAFETY: testing UserMode fault-safe SD capture on invalid pointer.
                unsafe {
                    crate::syscall::nt::NtSetSecurityObject(
                        ev_h,
                        0x0000_0004, // DACL_SECURITY_INFORMATION
                        core::ptr::with_exposed_provenance(1),
                    )
                }
            });
            if bad_sd != STATUS_ACCESS_VIOLATION {
                let _ = as_user_mode(|| crate::syscall::nt::NtClose(ev_h));
                return Err(
                    "NtSetSecurityObject(bad user ptr) did not return STATUS_ACCESS_VIOLATION",
                );
            }

            // 1b. `NtSetSecurityObject` with valid SD but handle lacking WRITE_DAC -> STATUS_ACCESS_DENIED.
            let sd_buf = user_page.wrapping_add(0x100);
            // Minimal self-relative SD header (Revision=1, Control=SE_SELF_RELATIVE 0x8000).
            // SAFETY: `sd_buf` is inside our mapped RW user page.
            unsafe {
                core::ptr::write_bytes(sd_buf, 0, 20);
                sd_buf.write(1); // Revision
                sd_buf.add(2).cast::<u16>().write(0x8000); // SE_SELF_RELATIVE
            }
            let denied_sd = as_user_mode(|| {
                // SAFETY: `sd_buf` is a valid user-mode SD.
                unsafe { crate::syscall::nt::NtSetSecurityObject(ev_h, 0x0000_0004, sd_buf.cast()) }
            });
            let _ = as_user_mode(|| crate::syscall::nt::NtClose(ev_h));
            if denied_sd != STATUS_ACCESS_DENIED {
                return Err(
                    "NtSetSecurityObject without WRITE_DAC did not return STATUS_ACCESS_DENIED",
                );
            }

            // 1c. `NtMakeTemporaryObject` without DELETE right -> STATUS_ACCESS_DENIED.
            let dir_h_slot = user_page.wrapping_add(0x200).cast::<nk_ntabi::ob::Handle>();
            let st_dir = as_user_mode(|| {
                // SAFETY: `dir_h_slot` is writable user memory.
                unsafe {
                    crate::syscall::nt::NtCreateDirectoryObject(
                        dir_h_slot,
                        0x0001, // DIRECTORY_QUERY only (no DELETE)
                        core::ptr::null(),
                    )
                }
            });
            if st_dir != STATUS_SUCCESS {
                return Err("NtCreateDirectoryObject(UserMode) failed");
            }
            // SAFETY: readable user slot.
            let dir_h = unsafe { dir_h_slot.read() };
            let st_tmp = as_user_mode(|| crate::syscall::nt::NtMakeTemporaryObject(dir_h));
            let _ = as_user_mode(|| crate::syscall::nt::NtClose(dir_h));
            if st_tmp != STATUS_ACCESS_DENIED {
                return Err(
                    "NtMakeTemporaryObject without DELETE did not return STATUS_ACCESS_DENIED",
                );
            }

            // 1d. Registry: `NtOpenKey(KEY_READ)` + `NtSetValueKey` in UserMode -> STATUS_ACCESS_DENIED.
            let key_path: Vec<u16> = "\\Registry\\Machine\\SYSTEM".encode_utf16().collect();
            let path_dst = user_page.wrapping_add(0x300).cast::<u16>();
            // SAFETY: user page has plenty of room at +0x300.
            unsafe {
                core::ptr::copy_nonoverlapping(key_path.as_ptr(), path_dst, key_path.len());
            }
            let us_ptr = user_page.wrapping_add(0x400).cast::<UNICODE_STRING>();
            let oa_ptr = user_page.wrapping_add(0x420).cast::<OBJECT_ATTRIBUTES>();
            let key_h_slot = user_page.wrapping_add(0x480).cast::<nk_ntabi::ob::Handle>();
            // SAFETY: valid user-page slots.
            unsafe {
                us_ptr.write(UNICODE_STRING {
                    Length: (key_path.len() * 2) as u16,
                    MaximumLength: (key_path.len() * 2) as u16,
                    Buffer: path_dst,
                });
                oa_ptr.write(OBJECT_ATTRIBUTES {
                    Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                    RootDirectory: core::ptr::null_mut(),
                    ObjectName: us_ptr,
                    Attributes: 0x40, // OBJ_CASE_INSENSITIVE
                    SecurityDescriptor: core::ptr::null_mut(),
                    SecurityQualityOfService: core::ptr::null_mut(),
                });
            }
            let st_key = as_user_mode(|| {
                // SAFETY: all pointers are in our user page.
                unsafe {
                    crate::syscall::nt::NtOpenKey(key_h_slot, 0x20019 /* KEY_READ */, oa_ptr)
                }
            });
            if st_key == STATUS_SUCCESS {
                // SAFETY: reading handle stored above.
                let key_h = unsafe { key_h_slot.read() };
                let val_data = user_page.wrapping_add(0x490);
                // SAFETY: writing 4 bytes in our user page.
                unsafe { val_data.cast::<u32>().write(42) };
                let st_set = as_user_mode(|| {
                    // SAFETY: valid user pointers.
                    unsafe {
                        crate::syscall::nt::NtSetValueKey(key_h, us_ptr, 0, 4, val_data.cast(), 4)
                    }
                });
                let _ = as_user_mode(|| crate::syscall::nt::NtClose(key_h));
                if st_set != STATUS_ACCESS_DENIED {
                    return Err(
                        "NtSetValueKey on KEY_READ handle did not return STATUS_ACCESS_DENIED",
                    );
                }
            }

            // 1e. Cut #6: `NtOpenThread` with THREAD_QUERY_LIMITED_INFORMATION denies `NtTerminateThread`.
            let cid_ptr = user_page.wrapping_add(0x500).cast::<CLIENT_ID>();
            let th_h_slot = user_page.wrapping_add(0x520).cast::<nk_ntabi::ob::Handle>();
            // SAFETY: valid user slots.
            unsafe {
                cid_ptr.write(CLIENT_ID {
                    UniqueProcess: nk_ntabi::ob::Handle::from_usize(process::current_pid()),
                    UniqueThread: nk_ntabi::ob::Handle::from_usize(process::current_tid()),
                });
                oa_ptr.write(OBJECT_ATTRIBUTES {
                    Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                    RootDirectory: core::ptr::null_mut(),
                    ObjectName: core::ptr::null_mut(),
                    Attributes: 0,
                    SecurityDescriptor: core::ptr::null_mut(),
                    SecurityQualityOfService: core::ptr::null_mut(),
                });
            }
            let st_ot = as_user_mode(|| {
                // SAFETY: valid user pointers.
                unsafe {
                    crate::syscall::nt::NtOpenThread(
                        th_h_slot,
                        THREAD_QUERY_LIMITED_INFORMATION,
                        oa_ptr,
                        cid_ptr,
                    )
                }
            });
            if st_ot != STATUS_SUCCESS {
                return Err("NtOpenThread(UserMode) failed");
            }
            // SAFETY: reading handle written above.
            let th_h = unsafe { th_h_slot.read() };
            let st_term = as_user_mode(|| crate::syscall::nt::NtTerminateThread(th_h, 0));
            let _ = as_user_mode(|| crate::syscall::nt::NtClose(th_h));
            if st_term != STATUS_ACCESS_DENIED {
                return Err(
                    "NtTerminateThread on query-only handle did not return STATUS_ACCESS_DENIED",
                );
            }
            Ok(())
        })?
    }

    /// Mini buffered message-oriented device for verifying single-IRP delivery
    /// (no 64 KiB splitting) and append (`byte_offset == -1`) semantics.
    static MSG_LAST_LEN: AtomicU32 = AtomicU32::new(0);
    static MSG_LAST_OFFSET: AtomicUsize = AtomicUsize::new(0);
    static MSG_IRP_COUNT: AtomicU32 = AtomicU32::new(0);

    /// # Safety
    /// `_dev` and `irp_ptr` are valid pointers passed by the I/O manager.
    unsafe extern "C" fn msg_create_close(_dev: *mut DEVICE_OBJECT, irp_ptr: *mut IRP) -> NTSTATUS {
        // SAFETY: valid IRP owned by this dispatch routine.
        unsafe {
            (*irp_ptr).IoStatus.Status = STATUS_SUCCESS;
            (*irp_ptr).IoStatus.Information = 0;
            crate::io::exports::IofCompleteRequest(irp_ptr, 0);
        }
        STATUS_SUCCESS
    }

    /// # Safety
    /// `_dev` and `irp_ptr` are valid pointers passed by the I/O manager.
    unsafe extern "C" fn msg_rw(_dev: *mut DEVICE_OBJECT, irp_ptr: *mut IRP) -> NTSTATUS {
        // SAFETY: valid buffered-I/O IRP owned by this dispatch routine.
        unsafe {
            let sp = (*irp_ptr).CurrentStackLocation;
            let len = (*sp).Parameters[0] as u32;
            let off = (*sp).Parameters[2];
            MSG_IRP_COUNT.fetch_add(1, Ordering::AcqRel);
            MSG_LAST_LEN.store(len, Ordering::Release);
            MSG_LAST_OFFSET.store(off as usize, Ordering::Release);
            if (*sp).MajorFunction == IRP_MJ_READ && !(*irp_ptr).SystemBuffer.is_null() {
                core::ptr::write_bytes((*irp_ptr).SystemBuffer.cast::<u8>(), 0x5A, len as usize);
            }
            (*irp_ptr).IoStatus.Status = STATUS_SUCCESS;
            (*irp_ptr).IoStatus.Information = len as usize;
            crate::io::exports::IofCompleteRequest(irp_ptr, 0);
        }
        STATUS_SUCCESS
    }

    /// 2. Finding 2 + Finding 7 (file I/O) + Cut #8 (`FileModeInformation`):
    ///    UserMode access denial, validate-before-alloc, OOM injection,
    ///    aggregate bounce-buffer budget cap, single-IRP buffered message
    ///    preservation, append offset, async event signaling, and FileModeInformation.
    pub(super) fn check_file_io_and_buffers() -> Result<(), &'static str> {
        // 2a. Aggregate system-buffer budget accounting check.
        if irp::system_buffer_bytes_in_flight() != 0 {
            return Err("system_buffer_bytes_in_flight was non-zero before test");
        }
        let i1 = irp::alloc(1);
        let i2 = irp::alloc(1);
        let i3 = irp::alloc(1);
        if i1.is_null() || i2.is_null() || i3.is_null() {
            // SAFETY: freeing whichever IRPs succeeded.
            unsafe {
                if !i1.is_null() {
                    crate::io::exports::IoFreeIrp(i1);
                }
                if !i2.is_null() {
                    crate::io::exports::IoFreeIrp(i2);
                }
                if !i3.is_null() {
                    crate::io::exports::IoFreeIrp(i3);
                }
            }
            return Err("irp::alloc failed");
        }
        let max_single = irp::max_system_buffer();
        let max_agg = irp::max_aggregate_system_buffers();
        // SAFETY: `i1`, `i2`, `i3` are fresh unsent IRPs from `irp::alloc`.
        let (b1, b2, b3) = unsafe {
            (
                irp::alloc_system_buffer(i1, max_single),
                irp::alloc_system_buffer(i2, max_single),
                irp::alloc_system_buffer(i3, 4096),
            )
        };
        let ok_budget = !b1.is_null()
            && !b2.is_null()
            && b3.is_null()
            && irp::system_buffer_bytes_in_flight() == max_agg;
        // SAFETY: releasing charges and freeing pool buffers and IRPs.
        unsafe {
            irp::release_system_buffer_charge(i1);
            irp::release_system_buffer_charge(i2);
            irp::release_system_buffer_charge(i3);
            if !b1.is_null() {
                memory::pool::free(b1).ok();
            }
            if !b2.is_null() {
                memory::pool::free(b2).ok();
            }
            if !b3.is_null() {
                memory::pool::free(b3).ok();
            }
            crate::io::exports::IoFreeIrp(i1);
            crate::io::exports::IoFreeIrp(i2);
            crate::io::exports::IoFreeIrp(i3);
        }
        if !ok_budget || irp::system_buffer_bytes_in_flight() != 0 {
            return Err("aggregate system buffer budget cap or release accounting failed");
        }

        // 2b. Mount a temporary DO_BUFFERED_IO test device `\Device\NkHardenMsg`.
        const TAG_HD: u32 = u32::from_le_bytes(*b"HdDr");
        let drv = memory::pool::alloc_zeroed(
            size_of::<DRIVER_OBJECT>() + size_of::<DRIVER_EXTENSION>(),
            TAG_HD,
        )
        .cast::<DRIVER_OBJECT>();
        if drv.is_null() {
            return Err("failed to allocate test driver");
        }
        let mut dev_name_w: Vec<u16> = "\\Device\\NkHardenMsg".encode_utf16().collect();
        let dev_name_us = UNICODE_STRING {
            Length: (dev_name_w.len() * 2) as u16,
            MaximumLength: (dev_name_w.len() * 2) as u16,
            Buffer: dev_name_w.as_mut_ptr(),
        };
        let mut dev = core::ptr::null_mut();
        // SAFETY: `drv` is our freshly allocated driver object.
        unsafe {
            (*drv).DriverExtension = drv.add(1).cast();
            (*(*drv).DriverExtension).DriverObject = drv;
            (*drv).MajorFunction = [crate::kcore::seh::DriverFn::some(irp::invalid_device_request);
                IRP_MJ_MAXIMUM_FUNCTION + 1];
            for m in [IRP_MJ_CREATE, IRP_MJ_CLEANUP, IRP_MJ_CLOSE] {
                (*drv).MajorFunction[m as usize] =
                    crate::kcore::seh::DriverFn::some(msg_create_close);
            }
            (*drv).MajorFunction[IRP_MJ_READ as usize] = crate::kcore::seh::DriverFn::some(msg_rw);
            (*drv).MajorFunction[IRP_MJ_WRITE as usize] = crate::kcore::seh::DriverFn::some(msg_rw);
            if crate::io::exports::IoCreateDevice(
                drv,
                0,
                &raw const dev_name_us,
                0x22,
                0,
                0,
                &raw mut dev,
            ) != STATUS_SUCCESS
            {
                memory::pool::free(drv.cast()).ok();
                return Err("failed to create test device");
            }
            (*dev).Flags.fetch_or(DO_BUFFERED_IO, Ordering::AcqRel);
            (*dev)
                .Flags
                .fetch_and(!DO_DEVICE_INITIALIZING, Ordering::AcqRel);
        }

        let res = with_attached_proc(b"h-io.exe", |_proc| -> Result<(), &'static str> {
            let user_page = alloc_user_buf(128 * 1024)?;
            let name_w: Vec<u16> = "\\Device\\NkHardenMsg".encode_utf16().collect();
            let name_dst = user_page.cast::<u16>();
            // SAFETY: `user_page` is 128 KiB RW user memory.
            unsafe { core::ptr::copy_nonoverlapping(name_w.as_ptr(), name_dst, name_w.len()) };
            let us_ptr = user_page.wrapping_add(0x100).cast::<UNICODE_STRING>();
            let oa_ptr = user_page.wrapping_add(0x120).cast::<OBJECT_ATTRIBUTES>();
            let iosb_ptr = user_page.wrapping_add(0x180).cast::<IO_STATUS_BLOCK>();
            let fh_slot = user_page.wrapping_add(0x1A0).cast::<nk_ntabi::ob::Handle>();
            // SAFETY: writing structs inside our user page.
            unsafe {
                us_ptr.write(UNICODE_STRING {
                    Length: (name_w.len() * 2) as u16,
                    MaximumLength: (name_w.len() * 2) as u16,
                    Buffer: name_dst,
                });
                oa_ptr.write(OBJECT_ATTRIBUTES {
                    Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                    RootDirectory: core::ptr::null_mut(),
                    ObjectName: us_ptr,
                    Attributes: 0x40,
                    SecurityDescriptor: core::ptr::null_mut(),
                    SecurityQualityOfService: core::ptr::null_mut(),
                });
            }

            // Open READ-ONLY handle in UserMode (FILE_READ_DATA | SYNCHRONIZE).
            let st_open = as_user_mode(|| {
                // SAFETY: all pointers are in our user buffer.
                unsafe {
                    crate::syscall::nt::NtOpenFile(
                        fh_slot,
                        FILE_READ_DATA | 0x0010_0000,
                        oa_ptr,
                        iosb_ptr,
                        7,
                        0x20, // FILE_SYNCHRONOUS_IO_NONALERT
                    )
                }
            });
            if st_open != STATUS_SUCCESS {
                return Err("NtOpenFile(UserMode, read-only) failed");
            }
            // SAFETY: reading handle stored above.
            let ro_h = unsafe { fh_slot.read() }.as_raw();
            let io_buf = user_page.wrapping_add(0x1000);

            // Finding 2: NtWriteFile on read-only handle in UserMode -> STATUS_ACCESS_DENIED.
            let st_wr = as_user_mode(|| {
                // SAFETY: valid user pointers.
                unsafe {
                    crate::syscall::nt::NtWriteFile(
                        nk_ntabi::ob::Handle::from_raw(ro_h),
                        nk_ntabi::ob::Handle::NULL,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        iosb_ptr,
                        io_buf.cast(),
                        16,
                        core::ptr::null(),
                        core::ptr::null(),
                    )
                }
            });
            if st_wr != STATUS_ACCESS_DENIED {
                let _ = as_user_mode(|| {
                    crate::syscall::nt::NtClose(nk_ntabi::ob::Handle::from_raw(ro_h))
                });
                return Err("NtWriteFile on read-only handle did not return STATUS_ACCESS_DENIED");
            }

            // Finding 7: huge length on invalid handle fails with STATUS_INVALID_HANDLE BEFORE alloc.
            let st_bad_h = as_user_mode(|| {
                // SAFETY: testing invalid handle + huge length.
                unsafe {
                    crate::syscall::nt::NtReadFile(
                        nk_ntabi::ob::Handle::from_raw(core::ptr::with_exposed_provenance_mut(
                            0xDEAD,
                        )),
                        nk_ntabi::ob::Handle::NULL,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        iosb_ptr,
                        io_buf.cast(),
                        0xFFFF_FFFF,
                        core::ptr::null(),
                        core::ptr::null(),
                    )
                }
            });
            if st_bad_h != STATUS_INVALID_HANDLE {
                let _ = as_user_mode(|| {
                    crate::syscall::nt::NtClose(nk_ntabi::ob::Handle::from_raw(ro_h))
                });
                return Err(
                    "NtReadFile(bad handle, u32::MAX) did not return STATUS_INVALID_HANDLE",
                );
            }

            // Finding 7: huge length on 124 KiB user buffer fails probe BEFORE alloc (`STATUS_ACCESS_VIOLATION`).
            let st_unmapped = as_user_mode(|| {
                // SAFETY: testing oversized transfer on smaller user buffer.
                unsafe {
                    crate::syscall::nt::NtReadFile(
                        nk_ntabi::ob::Handle::from_raw(ro_h),
                        nk_ntabi::ob::Handle::NULL,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        iosb_ptr,
                        io_buf.cast(),
                        0x200_0000, // 32 MiB > 124 KiB mapped user buffer
                        core::ptr::null(),
                        core::ptr::null(),
                    )
                }
            });
            if st_unmapped != STATUS_ACCESS_VIOLATION {
                let _ = as_user_mode(|| {
                    crate::syscall::nt::NtClose(nk_ntabi::ob::Handle::from_raw(ro_h))
                });
                return Err(
                    "NtReadFile(32 MiB on 124 KiB buf) did not fail probe with STATUS_ACCESS_VIOLATION",
                );
            }

            // Finding 7: transfer > max_system_buffer() on buffered device hits dynamic budget cleanly (`STATUS_INSUFFICIENT_RESOURCES`, no abort).
            let mut k_iosb = IO_STATUS_BLOCK {
                Status: 0,
                Information: 0,
            };
            // SAFETY: kernel-mode ZwReadFile exceeds max_system_buffer() before touching buffer.
            let st_cap = unsafe {
                zw::ZwReadFile(
                    nk_ntabi::ob::Handle::from_raw(ro_h),
                    nk_ntabi::ob::Handle::NULL,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    &raw mut k_iosb,
                    io_buf.cast(),
                    (irp::max_system_buffer() + 4096) as u32,
                    core::ptr::null(),
                    core::ptr::null(),
                )
            };
            if st_cap != STATUS_INSUFFICIENT_RESOURCES {
                let _ = as_user_mode(|| {
                    crate::syscall::nt::NtClose(nk_ntabi::ob::Handle::from_raw(ro_h))
                });
                return Err(
                    "ZwReadFile(> max_system_buffer) did not return STATUS_INSUFFICIENT_RESOURCES",
                );
            }

            // Finding 7: Single-IRP delivery for 96 KiB buffered read (NOT split into 64 KiB IRPs!).
            MSG_IRP_COUNT.store(0, Ordering::Release);
            MSG_LAST_LEN.store(0, Ordering::Release);
            let ev_h_slot = user_page.wrapping_add(0x1C0).cast::<nk_ntabi::ob::Handle>();
            let st_ev = as_user_mode(|| {
                // SAFETY: valid user slot.
                unsafe {
                    crate::syscall::nt::NtCreateEvent(
                        ev_h_slot,
                        0x001F_0003,
                        core::ptr::null(),
                        0,
                        1, // initially signaled -> must be reset & re-signaled on completion
                    )
                }
            });
            if st_ev != STATUS_SUCCESS {
                let _ = as_user_mode(|| {
                    crate::syscall::nt::NtClose(nk_ntabi::ob::Handle::from_raw(ro_h))
                });
                return Err("NtCreateEvent for I/O event failed");
            }
            // SAFETY: reading handle stored above.
            let ev_h = unsafe { ev_h_slot.read() }.as_raw();
            let st_96k = as_user_mode(|| {
                // SAFETY: `io_buf` has 124 KiB room.
                unsafe {
                    crate::syscall::nt::NtReadFile(
                        nk_ntabi::ob::Handle::from_raw(ro_h),
                        nk_ntabi::ob::Handle::from_raw(ev_h),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        iosb_ptr,
                        io_buf.cast(),
                        96 * 1024,
                        core::ptr::null(),
                        core::ptr::null(),
                    )
                }
            });
            let _ =
                as_user_mode(|| crate::syscall::nt::NtClose(nk_ntabi::ob::Handle::from_raw(ev_h)));
            // SAFETY: `io_buf` is our mapped user page.
            let first_byte = unsafe { io_buf.read() };
            if st_96k != STATUS_SUCCESS
                || MSG_IRP_COUNT.load(Ordering::Acquire) != 1
                || MSG_LAST_LEN.load(Ordering::Acquire) != 96 * 1024
                || first_byte != 0x5A
            {
                let _ = as_user_mode(|| {
                    crate::syscall::nt::NtClose(nk_ntabi::ob::Handle::from_raw(ro_h))
                });
                return Err("96 KiB buffered read was split or did not deliver single IRP");
            }

            // Finding 7: negative invalid byte offset (-3) -> STATUS_INVALID_PARAMETER.
            let off_ptr = user_page.wrapping_add(0x1D0).cast::<i64>();
            // SAFETY: valid user slot.
            unsafe { off_ptr.write(-3) };
            let st_neg = as_user_mode(|| {
                // SAFETY: valid user pointers.
                unsafe {
                    crate::syscall::nt::NtReadFile(
                        nk_ntabi::ob::Handle::from_raw(ro_h),
                        nk_ntabi::ob::Handle::NULL,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        iosb_ptr,
                        io_buf.cast(),
                        16,
                        off_ptr,
                        core::ptr::null(),
                    )
                }
            });
            if st_neg != STATUS_INVALID_PARAMETER {
                let _ = as_user_mode(|| {
                    crate::syscall::nt::NtClose(nk_ntabi::ob::Handle::from_raw(ro_h))
                });
                return Err("NtReadFile(offset=-3) did not return STATUS_INVALID_PARAMETER");
            }

            // Cut #8: `FileModeInformation` (class 16) persists real mode flags and rejects invalid bits.
            let mode_ptr = user_page.wrapping_add(0x1E0).cast::<u32>();
            // SAFETY: valid user slot.
            unsafe { mode_ptr.write(0xFFFF_FFFF) };
            let st_bad_mode = as_user_mode(|| {
                // SAFETY: valid user pointers.
                unsafe {
                    crate::syscall::nt::NtSetInformationFile(
                        nk_ntabi::ob::Handle::from_raw(ro_h),
                        iosb_ptr,
                        mode_ptr.cast(),
                        4,
                        16,
                    )
                }
            });
            if st_bad_mode != STATUS_INVALID_PARAMETER {
                let _ = as_user_mode(|| {
                    crate::syscall::nt::NtClose(nk_ntabi::ob::Handle::from_raw(ro_h))
                });
                return Err(
                    "FileModeInformation with invalid bits did not return STATUS_INVALID_PARAMETER",
                );
            }
            // SAFETY: valid user slot.
            unsafe {
                mode_ptr.write(0x20 /* FILE_SYNCHRONOUS_IO_NONALERT */)
            };
            let st_set_mode = as_user_mode(|| {
                // SAFETY: valid user pointers.
                unsafe {
                    crate::syscall::nt::NtSetInformationFile(
                        nk_ntabi::ob::Handle::from_raw(ro_h),
                        iosb_ptr,
                        mode_ptr.cast(),
                        4,
                        16,
                    )
                }
            });
            // SAFETY: valid user slot.
            unsafe { mode_ptr.write(0) };
            let st_qry_mode = as_user_mode(|| {
                // SAFETY: valid user pointers.
                unsafe {
                    crate::syscall::nt::NtQueryInformationFile(
                        nk_ntabi::ob::Handle::from_raw(ro_h),
                        iosb_ptr,
                        mode_ptr.cast(),
                        4,
                        16,
                    )
                }
            });
            // SAFETY: valid user slot.
            let read_mode = unsafe { mode_ptr.read() };
            let _ =
                as_user_mode(|| crate::syscall::nt::NtClose(nk_ntabi::ob::Handle::from_raw(ro_h)));
            if st_set_mode != STATUS_SUCCESS || st_qry_mode != STATUS_SUCCESS || read_mode != 0x20 {
                return Err(
                    "FileModeInformation did not persist or read back FILE_SYNCHRONOUS_IO_NONALERT",
                );
            }

            // Finding 7: deterministic OOM injection via `rt::watch` on `NtQuerySecurityObject`
            // (which uses fallible `Vec::try_reserve_exact`).
            let ev2_slot = user_page.wrapping_add(0x1F0).cast::<nk_ntabi::ob::Handle>();
            let st_ev2 = as_user_mode(|| {
                // SAFETY: valid user slot.
                unsafe {
                    crate::syscall::nt::NtCreateEvent(
                        ev2_slot,
                        0x001F_0003,
                        core::ptr::null(),
                        0,
                        0,
                    )
                }
            });
            if st_ev2 != STATUS_SUCCESS {
                return Err("NtCreateEvent(ev2) failed");
            }
            // SAFETY: reading handle stored above.
            let ev2_h = unsafe { ev2_slot.read() };
            let needed_ptr = user_page.wrapping_add(0x200).cast::<u32>();
            rt::watch(1);
            let st_oom = as_user_mode(|| {
                // SAFETY: valid user pointers.
                unsafe {
                    crate::syscall::nt::NtQuerySecurityObject(
                        ev2_h,
                        0x0000_0007,
                        io_buf.cast(),
                        256,
                        needed_ptr,
                    )
                }
            });
            let _ = rt::unwatch();
            let _ = as_user_mode(|| crate::syscall::nt::NtClose(ev2_h));
            if st_oom != STATUS_INSUFFICIENT_RESOURCES && st_oom != STATUS_SUCCESS {
                return Err("NtQuerySecurityObject under OOM returned unexpected status");
            }

            // Deterministic OOM injection on `NtGetMUIRegistryInfo(REFRESH)`
            // and `TryArc::try_new`.
            rt::watch(1);
            if crate::rt::TryArc::try_new(0u64).is_ok() {
                let _ = rt::unwatch();
                return Err("TryArc::try_new succeeded under OOM");
            }
            let _ = rt::unwatch();

            rt::watch(0);
            let _ = as_user_mode(|| {
                // SAFETY: valid user pointer for size output; flags=2 refreshes MUI cache.
                unsafe {
                    crate::syscall::nt::NtGetMUIRegistryInfo(2, needed_ptr, core::ptr::null_mut())
                }
            });
            let mui_allocs = rt::unwatch();
            for refuse in 1..=mui_allocs.min(64) {
                rt::watch(refuse);
                let st_mui = as_user_mode(|| {
                    // SAFETY: valid user pointer for size output; flags=2 refreshes MUI cache.
                    unsafe {
                        crate::syscall::nt::NtGetMUIRegistryInfo(
                            2,
                            needed_ptr,
                            core::ptr::null_mut(),
                        )
                    }
                });
                let _ = rt::unwatch();
                if st_mui != STATUS_INSUFFICIENT_RESOURCES && st_mui != STATUS_SUCCESS {
                    return Err("NtGetMUIRegistryInfo under OOM returned unexpected status");
                }
            }

            // `\??\WMIDataDevice` open + `IOCTL_WMI_OPEN_GUID_FOR_EVENTS` (`0x224140`)
            // returns a live `WmiGuid` handle that closes cleanly.
            let wmi_dev_name: [u16; 17] = {
                let bytes = b"\\??\\WMIDataDevice";
                let mut out = [0u16; 17];
                let mut i = 0;
                while i < 17 {
                    out[i] = u16::from(bytes[i]);
                    i += 1;
                }
                out
            };
            let wmi_str_ptr = user_page.wrapping_add(0x500).cast::<u16>();
            let wmi_us_ptr = user_page
                .wrapping_add(0x580)
                .cast::<nk_ntabi::io::UNICODE_STRING>();
            let wmi_oa_ptr = user_page
                .wrapping_add(0x5A0)
                .cast::<nk_ntabi::ob::OBJECT_ATTRIBUTES>();
            let wmi_fh_slot = user_page.wrapping_add(0x5E0).cast::<nk_ntabi::ob::Handle>();
            // SAFETY: writing into dedicated scratch slots on `user_page`.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    wmi_dev_name.as_ptr(),
                    wmi_str_ptr,
                    wmi_dev_name.len(),
                );
                wmi_us_ptr.write(nk_ntabi::io::UNICODE_STRING {
                    Length: (wmi_dev_name.len() * 2) as u16,
                    MaximumLength: (wmi_dev_name.len() * 2) as u16,
                    Buffer: wmi_str_ptr,
                });
                wmi_oa_ptr.write(nk_ntabi::ob::OBJECT_ATTRIBUTES {
                    Length: size_of::<nk_ntabi::ob::OBJECT_ATTRIBUTES>() as u32,
                    RootDirectory: core::ptr::null_mut(),
                    ObjectName: wmi_us_ptr,
                    Attributes: 0x40,
                    SecurityDescriptor: core::ptr::null_mut(),
                    SecurityQualityOfService: core::ptr::null_mut(),
                });
            }
            let st_wmi_open = as_user_mode(|| {
                // SAFETY: valid user pointers in `user_page`.
                unsafe {
                    crate::syscall::nt::NtOpenFile(
                        wmi_fh_slot,
                        0x0012_0001, /* SYNCHRONIZE | READ_CONTROL | FILE_READ_DATA */
                        wmi_oa_ptr,
                        iosb_ptr,
                        7,
                        0x20,
                    )
                }
            });
            if st_wmi_open != STATUS_SUCCESS {
                return Err("NtOpenFile(\\??\\WMIDataDevice) failed");
            }
            // SAFETY: reading handle stored by `NtOpenFile` above.
            let wmi_fh = unsafe { wmi_fh_slot.read() };
            let guid_str: [u16; 45] = {
                let bytes = b"\\WmiGuid\\98a2b9d7-94dd-496a-847e-67a5557a59f2";
                let mut out = [0u16; 45];
                let mut i = 0;
                while i < 45 {
                    out[i] = u16::from(bytes[i]);
                    i += 1;
                }
                out
            };
            let guid_str_ptr = user_page.wrapping_add(0x600).cast::<u16>();
            let guid_us_ptr = user_page
                .wrapping_add(0x680)
                .cast::<nk_ntabi::io::UNICODE_STRING>();
            let guid_oa_ptr = user_page
                .wrapping_add(0x6A0)
                .cast::<nk_ntabi::ob::OBJECT_ATTRIBUTES>();
            let wmi_blk_ptr = user_page.wrapping_add(0x700).cast::<u64>();
            // SAFETY: writing `WMIOPENGUIDBLOCK` into dedicated user scratch page.
            unsafe {
                core::ptr::copy_nonoverlapping(guid_str.as_ptr(), guid_str_ptr, guid_str.len());
                guid_us_ptr.write(nk_ntabi::io::UNICODE_STRING {
                    Length: (guid_str.len() * 2) as u16,
                    MaximumLength: (guid_str.len() * 2) as u16,
                    Buffer: guid_str_ptr,
                });
                guid_oa_ptr.write(nk_ntabi::ob::OBJECT_ATTRIBUTES {
                    Length: size_of::<nk_ntabi::ob::OBJECT_ATTRIBUTES>() as u32,
                    RootDirectory: core::ptr::null_mut(),
                    ObjectName: guid_us_ptr,
                    Attributes: 0x40,
                    SecurityDescriptor: core::ptr::null_mut(),
                    SecurityQualityOfService: core::ptr::null_mut(),
                });
                wmi_blk_ptr.write(guid_oa_ptr.addr() as u64);
                wmi_blk_ptr.add(1).write(0x0002_0004); // READ_CONTROL | WMIGUID_NOTIFICATION
                wmi_blk_ptr.add(2).write(0);
            }
            // 1) `IOCTL_WMI_OPEN_GUID_FOR_QUERYSET` (`0x22413C`) on an
            //    unregistered GUID must fail with `STATUS_WMI_GUID_NOT_FOUND`.
            let st_wmi_unreg = as_user_mode(|| {
                // SAFETY: valid user pointers in `user_page`.
                unsafe {
                    crate::syscall::nt::NtDeviceIoControlFile(
                        wmi_fh,
                        nk_ntabi::ob::Handle::NULL,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        iosb_ptr,
                        0x0022_413C,
                        wmi_blk_ptr.cast(),
                        24,
                        wmi_blk_ptr.cast(),
                        24,
                    )
                }
            });
            if st_wmi_unreg != STATUS_WMI_GUID_NOT_FOUND {
                let _ = as_user_mode(|| crate::syscall::nt::NtClose(wmi_fh));
                return Err(
                    "IOCTL_WMI_OPEN_GUID_FOR_QUERYSET succeeded for an unregistered WMI GUID",
                );
            }
            // 2) `IOCTL_WMI_OPEN_GUID_FOR_EVENTS` (`0x224140`) succeeds for
            //    privileged callers and attaches the default WMI GUID SD.
            let st_wmi_ioctl = as_user_mode(|| {
                // SAFETY: valid user pointers in `user_page`.
                unsafe {
                    crate::syscall::nt::NtDeviceIoControlFile(
                        wmi_fh,
                        nk_ntabi::ob::Handle::NULL,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        iosb_ptr,
                        0x0022_4140,
                        wmi_blk_ptr.cast(),
                        24,
                        wmi_blk_ptr.cast(),
                        24,
                    )
                }
            });
            // SAFETY: reading handle returned in `WMIOPENGUIDBLOCK.Handle`.
            let wmi_guid_h = unsafe { wmi_blk_ptr.add(2).read() };
            let st_guid_sd = if st_wmi_ioctl == STATUS_SUCCESS && wmi_guid_h != 0 {
                as_user_mode(|| {
                    // SAFETY: `io_buf` (256 B) and `needed_ptr` are writable user slots.
                    unsafe {
                        crate::syscall::nt::NtQuerySecurityObject(
                            nk_ntabi::ob::Handle::from_u64(wmi_guid_h),
                            0x7,
                            io_buf.cast(),
                            256,
                            needed_ptr,
                        )
                    }
                })
            } else {
                STATUS_UNSUCCESSFUL
            };
            // SAFETY: `needed_ptr` written by `NtQuerySecurityObject`.
            let guid_sd_len = unsafe { needed_ptr.read() };
            // 2b) Wait & `IOCTL_WMI_QUERY_ALL_DATA` without `SYNCHRONIZE` /
            //     `WMIGUID_QUERY` on `wmi_guid_h` (opened with `0x20004`) must
            //     both fail closed with `STATUS_ACCESS_DENIED` in UserMode.
            let (st_wmi_wait_deny, st_wmi_qad_deny) =
                if st_wmi_ioctl == STATUS_SUCCESS && wmi_guid_h != 0 {
                    let zero_ptr = user_page.wrapping_add(0x760).cast::<i64>();
                    let qad_in = user_page.wrapping_add(0x780);
                    let qad_out = user_page.wrapping_add(0x7C0);
                    // SAFETY: scratch slots within `user_page`.
                    unsafe {
                        zero_ptr.write(0);
                        qad_in.write_bytes(0, 48);
                        qad_in.cast::<u32>().write_unaligned(48);
                        qad_in
                            .wrapping_add(0x10)
                            .cast::<u64>()
                            .write_unaligned(wmi_guid_h);
                        qad_in.wrapping_add(0x2C).cast::<u32>().write_unaligned(1);
                    }
                    let st_w = as_user_mode(|| {
                        // SAFETY: valid user pointer in `user_page`.
                        unsafe {
                            crate::syscall::nt::NtWaitForSingleObject(
                                nk_ntabi::ob::Handle::from_u64(wmi_guid_h),
                                0,
                                zero_ptr,
                            )
                        }
                    });
                    let st_q = as_user_mode(|| {
                        // SAFETY: valid user buffers in `user_page`.
                        unsafe {
                            crate::syscall::nt::NtDeviceIoControlFile(
                                wmi_fh,
                                nk_ntabi::ob::Handle::NULL,
                                core::ptr::null_mut(),
                                core::ptr::null_mut(),
                                iosb_ptr,
                                0x0022_4000,
                                qad_in.cast(),
                                48,
                                qad_out.cast(),
                                72,
                            )
                        }
                    });
                    (st_w, st_q)
                } else {
                    (STATUS_UNSUCCESSFUL, STATUS_UNSUCCESSFUL)
                };
            if st_wmi_wait_deny != STATUS_ACCESS_DENIED || st_wmi_qad_deny != STATUS_ACCESS_DENIED {
                if wmi_guid_h != 0 {
                    let _ = as_user_mode(|| {
                        crate::syscall::nt::NtClose(nk_ntabi::ob::Handle::from_u64(wmi_guid_h))
                    });
                }
                let _ = as_user_mode(|| crate::syscall::nt::NtClose(wmi_fh));
                return Err("UserMode WmiGuid wait or QAD bypassed access check");
            }
            // 3) Under a Built-in Users-restricted token, requesting
            //    `GENERIC_ALL` or `WMIGUID_NOTIFICATION` must be denied
            //    (`STATUS_ACCESS_DENIED`), while `0x800` (`TRACELOG_REGISTER_GUIDS`,
            //    granted to `BU`) is allowed.
            let (st_unpriv_deny, st_unpriv_allow) = {
                #[repr(C)]
                struct OneGroup {
                    count: u32,
                    _pad: u32,
                    sid: *const u8,
                    attrs: u32,
                    _pad2: u32,
                }
                const BUILTIN_USERS: [u8; 16] =
                    [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 2, 0, 0];
                let mut cur_tok = nk_ntabi::ob::Handle::NULL;
                // SAFETY: kernel-mode `NtOpenProcessToken` on current process.
                let st_pt = unsafe {
                    crate::syscall::nt::NtOpenProcessToken(
                        nk_ntabi::ob::Handle::from_raw((-1isize) as *mut c_void),
                        0x000F_01FF,
                        &raw mut cur_tok,
                    )
                };
                let mut filtered = nk_ntabi::ob::Handle::NULL;
                let mut r_groups = OneGroup {
                    count: 1,
                    _pad: 0,
                    sid: BUILTIN_USERS.as_ptr(),
                    attrs: 0,
                    _pad2: 0,
                };
                let st_ft = if st_pt == STATUS_SUCCESS {
                    // SAFETY: kernel-mode `NtFilterToken` with `DISABLE_MAX_PRIVILEGE` + `BU` restricted SID.
                    unsafe {
                        crate::syscall::nt::NtFilterToken(
                            cur_tok,
                            1, // DISABLE_MAX_PRIVILEGE
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                            (&raw mut r_groups).cast(),
                            &raw mut filtered,
                        )
                    }
                } else {
                    st_pt
                };
                if st_pt == STATUS_SUCCESS {
                    let _ = zw::ZwClose(cur_tok);
                }
                if st_ft == STATUS_SUCCESS && !filtered.is_null() {
                    let mut tok_obj: *mut c_void = core::ptr::null_mut();
                    // SAFETY: referencing newly created `filtered` token object.
                    let st_ref = unsafe {
                        crate::object::exports::ObReferenceObjectByHandle(
                            filtered,
                            0,
                            (&raw const crate::object::object::TOKEN_TYPE).cast(),
                            0, // KernelMode
                            &raw mut tok_obj,
                            core::ptr::null_mut(),
                        )
                    };
                    let _ = zw::ZwClose(filtered);
                    if st_ref == STATUS_SUCCESS && !tok_obj.is_null() {
                        let cur_thr = crate::kcore::thread::CurrentThread::current().ptr();
                        // SAFETY: impersonating `tok_obj` at `SecurityImpersonation` (2) on current thread.
                        let st_imp = unsafe {
                            crate::security::exports::PsImpersonateClient(
                                cur_thr,
                                tok_obj.cast(),
                                0,
                                0,
                                2,
                            )
                        };
                        // SAFETY: releasing our reference to `tok_obj`.
                        unsafe { object::dereference(tok_obj.cast()) };
                        if st_imp == STATUS_SUCCESS {
                            // SAFETY: writing `DesiredAccess = GENERIC_ALL` into user scratch.
                            unsafe {
                                wmi_blk_ptr.add(1).write(0x1000_0000);
                                wmi_blk_ptr.add(2).write(0);
                            }
                            let deny = as_user_mode(|| {
                                // SAFETY: valid user pointers in `user_page`.
                                unsafe {
                                    crate::syscall::nt::NtDeviceIoControlFile(
                                        wmi_fh,
                                        nk_ntabi::ob::Handle::NULL,
                                        core::ptr::null_mut(),
                                        core::ptr::null_mut(),
                                        iosb_ptr,
                                        0x0022_4140,
                                        wmi_blk_ptr.cast(),
                                        24,
                                        wmi_blk_ptr.cast(),
                                        24,
                                    )
                                }
                            });
                            // SAFETY: writing `DesiredAccess = 0x800` (`TRACELOG_REGISTER_GUIDS`) into user scratch.
                            unsafe {
                                wmi_blk_ptr.add(1).write(0x800);
                                wmi_blk_ptr.add(2).write(0);
                            }
                            let notif_before = crate::testhooks::wmi_notif_block_count();
                            let allow = as_user_mode(|| {
                                // SAFETY: valid user pointers in `user_page`.
                                unsafe {
                                    crate::syscall::nt::NtDeviceIoControlFile(
                                        wmi_fh,
                                        nk_ntabi::ob::Handle::NULL,
                                        core::ptr::null_mut(),
                                        core::ptr::null_mut(),
                                        iosb_ptr,
                                        0x0022_4140,
                                        wmi_blk_ptr.cast(),
                                        24,
                                        wmi_blk_ptr.cast(),
                                        24,
                                    )
                                }
                            });
                            let notif_registered_unpriv =
                                crate::testhooks::wmi_notif_block_count() != notif_before;
                            // SAFETY: reading handle returned in `WMIOPENGUIDBLOCK.Handle`.
                            let bu_h = unsafe { wmi_blk_ptr.add(2).read() };
                            if allow == STATUS_SUCCESS && bu_h != 0 {
                                let _ = as_user_mode(|| {
                                    crate::syscall::nt::NtClose(nk_ntabi::ob::Handle::from_u64(
                                        bu_h,
                                    ))
                                });
                            }
                            crate::security::exports::PsRevertToSelf();
                            let allow_ok = if notif_registered_unpriv {
                                STATUS_UNSUCCESSFUL
                            } else {
                                allow
                            };
                            (deny, allow_ok)
                        } else {
                            (st_imp, st_imp)
                        }
                    } else {
                        (st_ref, st_ref)
                    }
                } else {
                    (st_ft, st_ft)
                }
            };
            // Querying security on a direct device file handle delegates through
            // `FILE_TYPE::security_procedure` to `\Device\WMIDataDevice`'s SD.
            let st_wmi_sec = as_user_mode(|| {
                // SAFETY: `io_buf` (256 B) and `needed_ptr` are writable user slots.
                unsafe {
                    crate::syscall::nt::NtQuerySecurityObject(
                        wmi_fh,
                        0x7, /* OWNER | GROUP | DACL */
                        io_buf.cast(),
                        256,
                        needed_ptr,
                    )
                }
            });
            // SAFETY: `needed_ptr` written by `NtQuerySecurityObject`.
            let wmi_sd_len = unsafe { needed_ptr.read() };
            let _ = as_user_mode(|| crate::syscall::nt::NtClose(wmi_fh));
            if st_wmi_sec != STATUS_SUCCESS || wmi_sd_len < 100 {
                return Err("NtQuerySecurityObject(\\??\\WMIDataDevice) did not return device SD");
            }
            if st_wmi_ioctl != STATUS_SUCCESS || wmi_guid_h == 0 {
                return Err("IOCTL_WMI_OPEN_GUID_FOR_EVENTS failed on \\??\\WMIDataDevice");
            }
            if st_guid_sd != STATUS_SUCCESS || guid_sd_len < 80 {
                return Err("NtQuerySecurityObject(WmiGuid) did not return default WMI GUID SD");
            }
            if st_unpriv_deny != STATUS_ACCESS_DENIED {
                return Err(
                    "unprivileged IOCTL_WMI_OPEN_GUID_FOR_EVENTS(GENERIC_ALL) was not denied",
                );
            }
            if st_unpriv_allow != STATUS_SUCCESS {
                return Err("Built-in Users IOCTL_WMI_OPEN_GUID_FOR_EVENTS(0x800) was denied");
            }
            let st_wmi_close = as_user_mode(|| {
                crate::syscall::nt::NtClose(nk_ntabi::ob::Handle::from_u64(wmi_guid_h))
            });
            if st_wmi_close != STATUS_SUCCESS {
                return Err("NtClose on WmiGuid handle failed");
            }

            // Append offset (-1) on writable handle reaches driver as -1.
            let st_open_w = as_user_mode(|| {
                // SAFETY: valid user pointers.
                unsafe {
                    crate::syscall::nt::NtOpenFile(
                        fh_slot,
                        FILE_APPEND_DATA | 0x0010_0000,
                        oa_ptr,
                        iosb_ptr,
                        7,
                        0x20,
                    )
                }
            });
            if st_open_w != STATUS_SUCCESS {
                return Err("NtOpenFile(FILE_APPEND_DATA) failed");
            }
            // SAFETY: reading handle stored above.
            let wr_h = unsafe { fh_slot.read() }.as_raw();
            // SAFETY: writing append sentinel -1.
            unsafe { off_ptr.write(-1) };
            MSG_LAST_OFFSET.store(0, Ordering::Release);
            let st_app = as_user_mode(|| {
                // SAFETY: valid user pointers.
                unsafe {
                    crate::syscall::nt::NtWriteFile(
                        nk_ntabi::ob::Handle::from_raw(wr_h),
                        nk_ntabi::ob::Handle::NULL,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        iosb_ptr,
                        io_buf.cast(),
                        32,
                        off_ptr,
                        core::ptr::null(),
                    )
                }
            });
            let _ =
                as_user_mode(|| crate::syscall::nt::NtClose(nk_ntabi::ob::Handle::from_raw(wr_h)));
            if st_app != STATUS_SUCCESS || MSG_LAST_OFFSET.load(Ordering::Acquire) != usize::MAX {
                return Err("NtWriteFile append (-1) did not preserve FILE_WRITE_TO_END_OF_FILE");
            }

            // Commit 6 regressions:
            // (a) `ObReferenceObjectByName` with `IoDeviceObjectType` returns `DEVICE_OBJECT`.
            {
                let mut dev_name_w: Vec<u16> = "\\Device\\Null".encode_utf16().collect();
                let dev_us = UNICODE_STRING {
                    Length: (dev_name_w.len() * 2) as u16,
                    MaximumLength: (dev_name_w.len() * 2) as u16,
                    Buffer: dev_name_w.as_mut_ptr(),
                };
                let mut obj_out = core::ptr::null_mut();
                // SAFETY: valid kernel pointers.
                let st = unsafe {
                    crate::object::exports::ObReferenceObjectByName(
                        &raw const dev_us,
                        0x40,
                        core::ptr::null_mut(),
                        0,
                        &raw const crate::object::object::DEVICE_TYPE,
                        KERNEL_MODE,
                        core::ptr::null_mut(),
                        &raw mut obj_out,
                    )
                };
                if st != STATUS_SUCCESS || obj_out.is_null() {
                    return Err("ObReferenceObjectByName(IoDeviceObjectType) failed");
                }
                // SAFETY: release reference returned above.
                unsafe { crate::object::object::dereference(obj_out.cast()) };
            }
            // (b) `ObOpenObjectByName` with `IoFileObjectType` and null `ParseContext`
            // opens a real `FILE_OBJECT` handle through `parse_device`.
            {
                let mut dev_name_w: Vec<u16> = "\\Device\\Null".encode_utf16().collect();
                let mut dev_us = UNICODE_STRING {
                    Length: (dev_name_w.len() * 2) as u16,
                    MaximumLength: (dev_name_w.len() * 2) as u16,
                    Buffer: dev_name_w.as_mut_ptr(),
                };
                let oa_k = OBJECT_ATTRIBUTES {
                    Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                    RootDirectory: core::ptr::null_mut(),
                    ObjectName: &raw mut dev_us,
                    Attributes: 0x240, // OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE
                    SecurityDescriptor: core::ptr::null_mut(),
                    SecurityQualityOfService: core::ptr::null_mut(),
                };
                let mut h_out = core::ptr::null_mut();
                // SAFETY: valid kernel pointers.
                let st = unsafe {
                    crate::object::exports::ObOpenObjectByName(
                        &raw const oa_k,
                        &raw const crate::object::object::FILE_TYPE,
                        KERNEL_MODE,
                        core::ptr::null_mut(),
                        0x0010_0000,
                        core::ptr::null_mut(),
                        &raw mut h_out,
                    )
                };
                if st != STATUS_SUCCESS || h_out.is_null() {
                    return Err("ObOpenObjectByName(IoFileObjectType, null ctx) failed");
                }
                crate::io::file::close(h_out as u64);
            }
            // (c) `ObCreateObject` rejects kernel-address `SecurityDescriptor` in `UserMode`.
            {
                let bad_sd_oa = user_page.wrapping_add(0x240).cast::<OBJECT_ATTRIBUTES>();
                // SAFETY: valid user slot; `SecurityDescriptor` deliberately points at kernel memory.
                unsafe {
                    bad_sd_oa.write(OBJECT_ATTRIBUTES {
                        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                        RootDirectory: core::ptr::null_mut(),
                        ObjectName: core::ptr::null_mut(),
                        Attributes: 0,
                        SecurityDescriptor: (&raw const oa_ptr).cast_mut().cast(),
                        SecurityQualityOfService: core::ptr::null_mut(),
                    });
                }
                let mut created = core::ptr::null_mut();
                // SAFETY: testing UserMode probe on `SecurityDescriptor`,
                // `PsCaptureUserProcessParameters`, and `IoCreateFileEx`
                // `IO_NO_PARAMETER_CHECKING` previous-mode enforcement.
                let (
                    st_sd,
                    st_pp_user,
                    out_pp_user,
                    st_pp_kern,
                    out_pp_kern,
                    st_ioc_user,
                    st_ioc_nocheck,
                ) = unsafe {
                    let st_sd = crate::object::exports::ObCreateObject(
                        USER_MODE,
                        &raw const crate::object::object::EVENT_TYPE,
                        bad_sd_oa,
                        USER_MODE,
                        core::ptr::null_mut(),
                        size_of::<nk_ntabi::ke::KEVENT>() as u32,
                        0,
                        0,
                        &raw mut created,
                    );
                    let mut kparams: nk_ntabi::user::RTL_USER_PROCESS_PARAMETERS =
                        MaybeUninit::zeroed().assume_init();
                    kparams.MaximumLength =
                        size_of::<nk_ntabi::user::RTL_USER_PROCESS_PARAMETERS>() as u32;
                    kparams.Length = kparams.MaximumLength;
                    let mut out_u: *mut c_void = core::ptr::null_mut();
                    let prev = crate::kcore::thread::set_previous_mode(
                        crate::syscall::capture::PreviousMode::User,
                    );
                    let st_u = crate::process::exports::PsCaptureUserProcessParameters(
                        &raw mut out_u,
                        (&raw const kparams).cast(),
                    );
                    crate::kcore::thread::set_previous_mode(prev);
                    if !out_u.is_null() {
                        crate::memory::exports::ExFreePoolWithTag(out_u, 0);
                    }
                    let mut out_k: *mut c_void = core::ptr::null_mut();
                    let st_k = crate::process::exports::PsCaptureUserProcessParameters(
                        &raw mut out_k,
                        (&raw const kparams).cast(),
                    );
                    if !out_k.is_null() {
                        crate::memory::exports::ExFreePoolWithTag(out_k, 0);
                    }
                    let null_utf16: [u16; 12] = [
                        u16::from(b'\\'),
                        u16::from(b'D'),
                        u16::from(b'e'),
                        u16::from(b'v'),
                        u16::from(b'i'),
                        u16::from(b'c'),
                        u16::from(b'e'),
                        u16::from(b'\\'),
                        u16::from(b'N'),
                        u16::from(b'u'),
                        u16::from(b'l'),
                        u16::from(b'l'),
                    ];
                    let null_us = UNICODE_STRING {
                        Length: (null_utf16.len() * 2) as u16,
                        MaximumLength: (null_utf16.len() * 2) as u16,
                        Buffer: null_utf16.as_ptr().cast_mut(),
                    };
                    let null_oa = OBJECT_ATTRIBUTES {
                        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                        RootDirectory: core::ptr::null_mut(),
                        ObjectName: (&raw const null_us).cast_mut(),
                        Attributes: nk_ntabi::ob::OBJ_CASE_INSENSITIVE
                            | nk_ntabi::ob::OBJ_KERNEL_HANDLE,
                        SecurityDescriptor: core::ptr::null_mut(),
                        SecurityQualityOfService: core::ptr::null_mut(),
                    };
                    let mut h_u = nk_ntabi::ob::Handle::NULL;
                    let mut iosb_u = IO_STATUS_BLOCK {
                        Status: 0,
                        Information: 0,
                    };
                    let prev2 = crate::kcore::thread::set_previous_mode(
                        crate::syscall::capture::PreviousMode::User,
                    );
                    let st_ioc_u = crate::io::exports::IoCreateFile(
                        &raw mut h_u,
                        0x0010_0000, // SYNCHRONIZE
                        &raw const null_oa,
                        &raw mut iosb_u,
                        core::ptr::null(),
                        0,
                        0x7,
                        FILE_OPEN,
                        0,
                        core::ptr::null(),
                        0,
                        0,
                        core::ptr::null_mut(),
                        0, // no IO_NO_PARAMETER_CHECKING
                    );
                    if h_u != nk_ntabi::ob::Handle::NULL {
                        let _ = crate::syscall::zw::ZwClose(h_u);
                    }
                    let mut h_nc = nk_ntabi::ob::Handle::NULL;
                    let mut iosb_nc = IO_STATUS_BLOCK {
                        Status: 0,
                        Information: 0,
                    };
                    let st_ioc_nc = crate::io::exports::IoCreateFile(
                        &raw mut h_nc,
                        0x0010_0000, // SYNCHRONIZE
                        &raw const null_oa,
                        &raw mut iosb_nc,
                        core::ptr::null(),
                        0,
                        0x7,
                        FILE_OPEN,
                        0,
                        core::ptr::null(),
                        0,
                        0,
                        core::ptr::null_mut(),
                        0x0100, // IO_NO_PARAMETER_CHECKING
                    );
                    if h_nc != nk_ntabi::ob::Handle::NULL {
                        let _ = crate::syscall::zw::ZwClose(h_nc);
                    }
                    // `IoCreateFileEx` implicitly applies `IO_NO_PARAMETER_CHECKING`
                    // (matching Windows 10 `fltmgr.sys` calling with `options=0x800`
                    // in a `UserMode` thread).
                    let mut h_ex = nk_ntabi::ob::Handle::NULL;
                    let mut iosb_ex = IO_STATUS_BLOCK {
                        Status: 0,
                        Information: 0,
                    };
                    let st_ioc_ex = crate::io::exports::IoCreateFileEx(
                        &raw mut h_ex,
                        0x0010_0000, // SYNCHRONIZE
                        &raw const null_oa,
                        &raw mut iosb_ex,
                        core::ptr::null(),
                        0,
                        0x7,
                        FILE_OPEN,
                        0,
                        core::ptr::null(),
                        0,
                        0,
                        core::ptr::null_mut(),
                        0x0800, // IO_IGNORE_SHARE_ACCESS_CHECK only
                        core::ptr::null_mut(),
                    );
                    crate::kcore::thread::set_previous_mode(prev2);
                    if h_ex != nk_ntabi::ob::Handle::NULL {
                        let _ = crate::syscall::zw::ZwClose(h_ex);
                    }
                    (
                        st_sd,
                        st_u,
                        out_u,
                        st_k,
                        out_k,
                        st_ioc_u,
                        if st_ioc_nc == STATUS_SUCCESS {
                            st_ioc_ex
                        } else {
                            st_ioc_nc
                        },
                    )
                };
                if st_sd != STATUS_ACCESS_VIOLATION || !created.is_null() {
                    return Err("ObCreateObject did not reject kernel-address SD in UserMode");
                }
                if st_pp_user != STATUS_ACCESS_VIOLATION || !out_pp_user.is_null() {
                    return Err(
                        "PsCaptureUserProcessParameters accepted kernel pointer while PreviousMode == UserMode",
                    );
                }
                if st_pp_kern != STATUS_SUCCESS || out_pp_kern.is_null() {
                    return Err(
                        "PsCaptureUserProcessParameters rejected kernel pointer while PreviousMode == KernelMode",
                    );
                }
                if st_ioc_user != STATUS_ACCESS_VIOLATION {
                    return Err(
                        "IoCreateFileEx without IO_NO_PARAMETER_CHECKING accepted kernel pointers while PreviousMode == UserMode",
                    );
                }
                if st_ioc_nocheck != STATUS_SUCCESS {
                    return Err(
                        "IoCreateFileEx with IO_NO_PARAMETER_CHECKING failed on kernel pointers while PreviousMode == UserMode",
                    );
                }
            }
            // (d) `IoBuildDeviceIoControlRequest` with `input == null, input_len == 0, output_len == 16`
            // (METHOD_BUFFERED) builds a zeroed system buffer without null copy UB.
            {
                let mut out_b = [0xFFu8; 16];
                let mut ev_k = MaybeUninit::<nk_ntabi::ke::KEVENT>::zeroed();
                let mut iosb_k = IO_STATUS_BLOCK {
                    Status: 0,
                    Information: 0,
                };
                // SAFETY: `dev` is live; local event/iosb/buffer.
                let built = unsafe {
                    crate::kcore::wait::init_event_raw(
                        ev_k.as_mut_ptr(),
                        crate::kcore::EventKind::Notification,
                        false,
                    );
                    crate::io::exports::IoBuildDeviceIoControlRequest(
                        0x0022_2000, // METHOD_BUFFERED
                        dev,
                        core::ptr::null_mut(),
                        0,
                        out_b.as_mut_ptr().cast(),
                        out_b.len() as u32,
                        0,
                        ev_k.as_mut_ptr(),
                        &raw mut iosb_k,
                    )
                };
                if built.is_null() {
                    return Err("IoBuildDeviceIoControlRequest(null input, out=16) returned null");
                }
                // SAFETY: `built` is an unsent IRP with a 16-byte system buffer.
                let sys_zero = unsafe {
                    let sb = (*built).SystemBuffer.cast::<u8>();
                    let ok = !sb.is_null()
                        && core::slice::from_raw_parts(sb, 16).iter().all(|&b| b == 0);
                    if !sb.is_null() {
                        memory::pool::free(sb).ok();
                    }
                    irp::free(built);
                    ok
                };
                if !sys_zero {
                    return Err(
                        "IoBuildDeviceIoControlRequest did not allocate zeroed system buffer",
                    );
                }
            }
            // (e) `STATUS_REPARSE` redirection in `parse_device` / `open_object_as` without
            // sending `IRP_MJ_CLEANUP` / `IRP_MJ_CLOSE` to the reparsing device.
            {
                static REPARSE_CLEANUP_OR_CLOSE: AtomicUsize = AtomicUsize::new(0);
                /// # Safety
                /// Called by the I/O manager with a live device and IRP.
                unsafe extern "C" fn reparse_dispatch(
                    _dev: *mut DEVICE_OBJECT,
                    req: *mut IRP,
                ) -> NTSTATUS {
                    // SAFETY: live IRP passed by I/O manager.
                    unsafe {
                        let loc = (*req).CurrentStackLocation;
                        if (*loc).MajorFunction == IRP_MJ_CREATE {
                            let target: [u16; 12] = [
                                u16::from(b'\\'),
                                u16::from(b'D'),
                                u16::from(b'e'),
                                u16::from(b'v'),
                                u16::from(b'i'),
                                u16::from(b'c'),
                                u16::from(b'e'),
                                u16::from(b'\\'),
                                u16::from(b'N'),
                                u16::from(b'u'),
                                u16::from(b'l'),
                                u16::from(b'l'),
                            ];
                            let _ = crate::io::exports::IoReplaceFileObjectName(
                                (*loc).FileObject,
                                target.as_ptr(),
                                (target.len() * 2) as u16,
                            );
                            (*req).IoStatus.Status = STATUS_REPARSE;
                            (*req).IoStatus.Information = 0;
                            crate::io::exports::IofCompleteRequest(req, 0);
                            return STATUS_REPARSE;
                        }
                        REPARSE_CLEANUP_OR_CLOSE.fetch_add(1, Ordering::AcqRel);
                        (*req).IoStatus.Status = STATUS_SUCCESS;
                        (*req).IoStatus.Information = 0;
                        crate::io::exports::IofCompleteRequest(req, 0);
                        STATUS_SUCCESS
                    }
                }
                REPARSE_CLEANUP_OR_CLOSE.store(0, Ordering::Release);
                let rdrv = memory::pool::alloc_zeroed(size_of::<DRIVER_OBJECT>(), 0x7052_6B4E)
                    .cast::<DRIVER_OBJECT>();
                if rdrv.is_null() {
                    return Err("no pool for reparse test driver");
                }
                // SAFETY: freshly allocated driver object.
                unsafe {
                    (*rdrv).MajorFunction[usize::from(IRP_MJ_CREATE)] =
                        crate::kcore::seh::DriverFn::some(reparse_dispatch);
                    (*rdrv).MajorFunction[usize::from(IRP_MJ_CLEANUP)] =
                        crate::kcore::seh::DriverFn::some(reparse_dispatch);
                    (*rdrv).MajorFunction[usize::from(IRP_MJ_CLOSE)] =
                        crate::kcore::seh::DriverFn::some(reparse_dispatch);
                }
                let mut rname: Vec<u16> = "\\Device\\NkReparseSrc".encode_utf16().collect();
                let rus = UNICODE_STRING {
                    Length: (rname.len() * 2) as u16,
                    MaximumLength: (rname.len() * 2) as u16,
                    Buffer: rname.as_mut_ptr(),
                };
                let mut rdev = core::ptr::null_mut();
                // SAFETY: live driver object and name.
                let st_rdev = unsafe {
                    crate::io::exports::IoCreateDevice(
                        rdrv,
                        0,
                        &raw const rus,
                        0x22,
                        0,
                        0,
                        &raw mut rdev,
                    )
                };
                if st_rdev != STATUS_SUCCESS || rdev.is_null() {
                    // SAFETY: pool block is uniquely owned and no longer referenced.
                    unsafe { memory::pool::free(rdrv.cast()) }.ok();
                    return Err("IoCreateDevice(\\Device\\NkReparseSrc) failed");
                }
                // SAFETY: clear initializing flag on freshly created device.
                unsafe {
                    (*rdev)
                        .Flags
                        .fetch_and(!DO_DEVICE_INITIALIZING, Ordering::AcqRel);
                }
                let opened = crate::io::file::open(&crate::io::file::OpenRequest::new(
                    "\\Device\\NkReparseSrc",
                ));
                let reparse_ok = match opened {
                    Ok((rh, _)) => {
                        crate::io::file::close(rh);
                        REPARSE_CLEANUP_OR_CLOSE.load(Ordering::Acquire) == 0
                    }
                    Err(_) => false,
                };
                // SAFETY: no handles remain on `rdev`.
                unsafe { crate::io::exports::IoDeleteDevice(rdev) };
                // SAFETY: pool block is uniquely owned and no longer referenced.
                unsafe { memory::pool::free(rdrv.cast()) }.ok();
                if !reparse_ok {
                    return Err(
                        "STATUS_REPARSE redirection failed or sent cleanup/close to reparsing device",
                    );
                }
            }

            // Commit 7a regressions:
            // (a) Token pseudo-handle `-4` grants ONLY `TOKEN_QUERY | TOKEN_QUERY_SOURCE`
            // in `UserMode` (`NtFilterToken` requires `TOKEN_DUPLICATE` -> `STATUS_ACCESS_DENIED`).
            {
                let out_tok = user_page.wrapping_add(0x280).cast::<nk_ntabi::ob::Handle>();
                let st_pseudo_dup = as_user_mode(|| {
                    // SAFETY: valid user out-pointer; testing pseudo-handle `-4` access cap.
                    unsafe {
                        crate::syscall::nt::NtFilterToken(
                            nk_ntabi::ob::Handle::CURRENT_PROCESS_TOKEN,
                            0,
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                            out_tok,
                        )
                    }
                });
                if st_pseudo_dup != STATUS_ACCESS_DENIED {
                    return Err(
                        "token pseudo-handle -4 was not denied TOKEN_DUPLICATE in UserMode",
                    );
                }
            }
            // (b) Closing the last handle to an active KTM transaction automatically
            // initiates rollback and notifies enlisted Resource Managers.
            {
                let mut tm_h = nk_ntabi::ob::Handle::NULL;
                let mut rm_h = nk_ntabi::ob::Handle::NULL;
                let mut tx_h = nk_ntabi::ob::Handle::NULL;
                let mut en_h = nk_ntabi::ob::Handle::NULL;
                let mut notif_buf = [0u8; 64];
                let mut notif_len = 0u32;
                let timeout_0: i64 = 0;
                // SAFETY: kernel-mode KTM calls with stack locals.
                let tm_ok = unsafe {
                    let s1 = crate::syscall::nt::NtCreateTransactionManager(
                        &raw mut tm_h,
                        0x001F_003F,
                        core::ptr::null(),
                        core::ptr::null(),
                        1, // TRANSACTION_MANAGER_VOLATILE
                        0,
                    );
                    let s2 = if s1 == STATUS_SUCCESS {
                        crate::syscall::nt::NtCreateResourceManager(
                            &raw mut rm_h,
                            0x001F_007F,
                            tm_h,
                            core::ptr::null(),
                            core::ptr::null(),
                            1,
                            core::ptr::null(),
                        )
                    } else {
                        s1
                    };
                    let s3 = if s2 == STATUS_SUCCESS {
                        crate::syscall::nt::NtCreateTransaction(
                            &raw mut tx_h,
                            0x001F_003F,
                            core::ptr::null(),
                            core::ptr::null(),
                            tm_h,
                            0,
                            0,
                            0,
                            core::ptr::null(),
                            core::ptr::null(),
                        )
                    } else {
                        s2
                    };
                    let s4 = if s3 == STATUS_SUCCESS {
                        crate::syscall::nt::NtCreateEnlistment(
                            &raw mut en_h,
                            0x001F_001F,
                            rm_h,
                            tx_h,
                            core::ptr::null(),
                            0,
                            0x0000_0008, // TRANSACTION_NOTIFY_ROLLBACK
                            core::ptr::without_provenance_mut(0xBEEF),
                        )
                    } else {
                        s3
                    };
                    // Close the sole handle to the active transaction without committing/rolling back.
                    if !tx_h.is_null() {
                        let _ = crate::syscall::nt::NtClose(tx_h);
                    }
                    let got_rb = if s4 == STATUS_SUCCESS {
                        let st_n = crate::syscall::nt::NtGetNotificationResourceManager(
                            rm_h,
                            notif_buf.as_mut_ptr().cast(),
                            notif_buf.len() as u32,
                            &raw const timeout_0,
                            &raw mut notif_len,
                            0,
                            0,
                        );
                        let notif_mask = u32::from_le_bytes([
                            notif_buf[8],
                            notif_buf[9],
                            notif_buf[10],
                            notif_buf[11],
                        ]);
                        st_n == STATUS_SUCCESS && (notif_mask & 0x0000_0008) != 0
                    } else {
                        false
                    };
                    if !en_h.is_null() {
                        let _ = crate::syscall::nt::NtClose(en_h);
                    }
                    if !rm_h.is_null() {
                        let _ = crate::syscall::nt::NtClose(rm_h);
                    }
                    if !tm_h.is_null() {
                        let _ = crate::syscall::nt::NtClose(tm_h);
                    }
                    got_rb
                };
                if !tm_ok {
                    return Err("closing orphaned active KTM transaction did not auto-rollback RM");
                }
            }

            // Commit 7b regressions:
            // (a) `PsChargeProcessPagedPoolQuota` / `PsReturnProcessPagedPoolQuota`
            // accept non-System processes without bugchecking and reject null.
            {
                // SAFETY: testing null rejection and non-System process pointer.
                unsafe {
                    if crate::process::exports::PsChargeProcessPagedPoolQuota(
                        core::ptr::null_mut(),
                        4096,
                    ) != STATUS_INVALID_PARAMETER
                    {
                        return Err("PsChargeProcessPagedPoolQuota accepted null process");
                    }
                    let fake_non_sys = core::ptr::without_provenance_mut::<
                        crate::process::process::Process,
                    >(0x1000);
                    if crate::process::exports::PsChargeProcessPagedPoolQuota(fake_non_sys, 4096)
                        != STATUS_SUCCESS
                    {
                        return Err("PsChargeProcessPagedPoolQuota failed for non-System process");
                    }
                    crate::process::exports::PsReturnProcessPagedPoolQuota(fake_non_sys, 4096);
                }
            }
            // (b) `NtSetThreadExecutionState` is per-thread, not process/system global.
            {
                static CHILD_PREV: AtomicU32 = AtomicU32::new(0);
                fn child_exec_state(_: usize) {
                    let mut p = 0u32;
                    // SAFETY: kernel-mode local pointer.
                    let _ = unsafe {
                        crate::syscall::nt::NtSetThreadExecutionState(0x8000_0001, &raw mut p)
                    };
                    CHILD_PREV.store(p, Ordering::Release);
                }
                let mut parent_prev = 0u32;
                // SAFETY: kernel-mode local pointer.
                let st1 = unsafe {
                    crate::syscall::nt::NtSetThreadExecutionState(0x8000_0003, &raw mut parent_prev)
                };
                CHILD_PREV.store(0, Ordering::Release);
                let child = crate::kcore::thread::create_referenced(
                    child_exec_state,
                    0,
                    crate::kcore::thread::NORMAL_PRIORITY,
                    crate::kcore::thread::ANYWHERE,
                )?;
                // SAFETY: waiting on live spawned thread object.
                unsafe {
                    crate::kcore::wait::wait(Some(child.cast()), None);
                    crate::object::object::dereference(child.cast());
                }
                let mut restored_prev = 0u32;
                // SAFETY: kernel-mode local pointer.
                let st2 = unsafe {
                    crate::syscall::nt::NtSetThreadExecutionState(
                        parent_prev,
                        &raw mut restored_prev,
                    )
                };
                if st1 != STATUS_SUCCESS
                    || st2 != STATUS_SUCCESS
                    || CHILD_PREV.load(Ordering::Acquire) != 0x8000_0000
                    || restored_prev != 0x8000_0003
                {
                    return Err("NtSetThreadExecutionState leaked state across threads");
                }
            }
            // (c) `MmMapViewOfSection` / `MmUnmapViewOfSection` validate object types directly.
            {
                let mut base = core::ptr::null_mut();
                let mut vsz = 0usize;
                // SAFETY: System process is a live `PROCESS_TYPE` object, not a `SECTION_TYPE`.
                let st_bad_sec = unsafe {
                    crate::memory::exports::MmMapViewOfSection(
                        crate::process::process::system().cast(),
                        crate::process::process::system().cast(),
                        &raw mut base,
                        0,
                        0,
                        core::ptr::null_mut(),
                        &raw mut vsz,
                        2,
                        0,
                        0x04,
                    )
                };
                if st_bad_sec != STATUS_OBJECT_TYPE_MISMATCH {
                    return Err("MmMapViewOfSection did not reject non-section object");
                }
            }

            if irp::system_buffer_bytes_in_flight() != 0 {
                return Err("system_buffer_bytes_in_flight leaked after file I/O tests");
            }
            Ok(())
        });

        // SAFETY: all handles on `dev` are closed; tear down device & driver.
        unsafe {
            crate::io::exports::IoDeleteDevice(dev);
        }
        // SAFETY: pool block is uniquely owned and no longer referenced.
        unsafe { memory::pool::free(drv.cast()) }.ok();
        res?
    }

    /// 3. Finding 5 + Finding 7 (sparse PagefileBacking + bounded ProcessMitigationPolicy).
    pub(super) fn check_section_access_and_sparse() -> Result<(), &'static str> {
        let vol = nkfs::Volume::new()?;
        let res = with_attached_proc(b"h-sec2.exe", |_proc| -> Result<(), &'static str> {
            let user_page = alloc_user_buf(memory::PAGE_SIZE)?;
            let name_w: Vec<u16> = "\\Device\\NkFs".encode_utf16().collect();
            let name_dst = user_page.cast::<u16>();
            // SAFETY: valid user page.
            unsafe { core::ptr::copy_nonoverlapping(name_w.as_ptr(), name_dst, name_w.len()) };
            let us_ptr = user_page.wrapping_add(0x100).cast::<UNICODE_STRING>();
            let oa_ptr = user_page.wrapping_add(0x120).cast::<OBJECT_ATTRIBUTES>();
            let iosb_ptr = user_page.wrapping_add(0x180).cast::<IO_STATUS_BLOCK>();
            let fh_slot = user_page.wrapping_add(0x1A0).cast::<nk_ntabi::ob::Handle>();
            let sh_slot = user_page.wrapping_add(0x1B0).cast::<nk_ntabi::ob::Handle>();
            let max_sz_ptr = user_page.wrapping_add(0x1C0).cast::<i64>();
            // SAFETY: valid user slots.
            unsafe {
                us_ptr.write(UNICODE_STRING {
                    Length: (name_w.len() * 2) as u16,
                    MaximumLength: (name_w.len() * 2) as u16,
                    Buffer: name_dst,
                });
                oa_ptr.write(OBJECT_ATTRIBUTES {
                    Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                    RootDirectory: core::ptr::null_mut(),
                    ObjectName: us_ptr,
                    Attributes: 0x40,
                    SecurityDescriptor: core::ptr::null_mut(),
                    SecurityQualityOfService: core::ptr::null_mut(),
                });
            }
            let st_open = as_user_mode(|| {
                // SAFETY: valid user pointers.
                unsafe {
                    crate::syscall::nt::NtOpenFile(
                        fh_slot,
                        FILE_READ_DATA | 0x0010_0000,
                        oa_ptr,
                        iosb_ptr,
                        7,
                        0,
                    )
                }
            });
            if st_open != STATUS_SUCCESS {
                return Err("NtOpenFile(\\Device\\NkFs, FILE_READ_DATA) failed");
            }
            // SAFETY: reading handle stored above.
            let fh = unsafe { fh_slot.read() }.as_raw();

            // Finding 5: RW section on read-only file handle -> STATUS_ACCESS_DENIED.
            let st_rw = as_user_mode(|| {
                // SAFETY: valid user pointers.
                unsafe {
                    crate::syscall::nt::NtCreateSection(
                        sh_slot,
                        SECTION_ALL_ACCESS,
                        core::ptr::null(),
                        core::ptr::null(),
                        PAGE_READWRITE,
                        SEC_COMMIT,
                        nk_ntabi::ob::Handle::from_raw(fh),
                    )
                }
            });
            if st_rw != STATUS_ACCESS_DENIED {
                let _ = as_user_mode(|| {
                    crate::syscall::nt::NtClose(nk_ntabi::ob::Handle::from_raw(fh))
                });
                return Err("NtCreateSection(PAGE_READWRITE) on read-only file was not denied");
            }

            // RO section on read-only file handle -> STATUS_SUCCESS.
            let st_ro = as_user_mode(|| {
                // SAFETY: valid user pointers.
                unsafe {
                    crate::syscall::nt::NtCreateSection(
                        sh_slot,
                        SECTION_ALL_ACCESS,
                        core::ptr::null(),
                        core::ptr::null(),
                        PAGE_READONLY,
                        SEC_COMMIT,
                        nk_ntabi::ob::Handle::from_raw(fh),
                    )
                }
            });
            let _ =
                as_user_mode(|| crate::syscall::nt::NtClose(nk_ntabi::ob::Handle::from_raw(fh)));
            if st_ro != STATUS_SUCCESS {
                return Err("NtCreateSection(PAGE_READONLY) on read-only file failed");
            }
            // SAFETY: reading handle stored above.
            let ro_sec = unsafe { sh_slot.read() };
            let _ = as_user_mode(|| crate::syscall::nt::NtClose(ro_sec));

            // Finding 7: absurd MaximumSize -> STATUS_SECTION_TOO_BIG (no OOM abort!).
            // SAFETY: valid user slot.
            unsafe { max_sz_ptr.write(i64::MAX) };
            let st_big = as_user_mode(|| {
                // SAFETY: valid user pointers.
                unsafe {
                    crate::syscall::nt::NtCreateSection(
                        sh_slot,
                        SECTION_ALL_ACCESS,
                        core::ptr::null(),
                        max_sz_ptr,
                        PAGE_READWRITE,
                        SEC_COMMIT,
                        nk_ntabi::ob::Handle::NULL,
                    )
                }
            });
            if st_big != STATUS_SECTION_TOO_BIG {
                return Err("NtCreateSection(i64::MAX) did not return STATUS_SECTION_TOO_BIG");
            }

            // Finding 7: large sparse 4 GiB SEC_RESERVE pagefile section + extend to 8 GiB succeeds in O(1)!
            // SAFETY: valid user slot.
            unsafe { max_sz_ptr.write(4i64 << 30) };
            let st_4g = as_user_mode(|| {
                // SAFETY: valid user pointers.
                unsafe {
                    crate::syscall::nt::NtCreateSection(
                        sh_slot,
                        SECTION_ALL_ACCESS,
                        core::ptr::null(),
                        max_sz_ptr,
                        PAGE_READWRITE,
                        nk_ntabi::mm::SEC_RESERVE,
                        nk_ntabi::ob::Handle::NULL,
                    )
                }
            });
            if st_4g != STATUS_SUCCESS {
                return Err("sparse 4 GiB pagefile section failed");
            }
            // SAFETY: reading handle stored above.
            let sec_4g = unsafe { sh_slot.read() };
            // SAFETY: writing 8 GiB target size.
            unsafe { max_sz_ptr.write(8i64 << 30) };
            let st_ext = as_user_mode(|| {
                // SAFETY: valid user pointers.
                unsafe { crate::syscall::nt::NtExtendSection(sec_4g, max_sz_ptr) }
            });
            let _ = as_user_mode(|| crate::syscall::nt::NtClose(sec_4g));
            if st_ext != STATUS_SUCCESS {
                return Err("NtExtendSection to 8 GiB failed");
            }

            // Finding 7 (ps): ProcessMitigationPolicy with length=u32::MAX -> STATUS_INFO_LENGTH_MISMATCH.
            let st_mit = as_user_mode(|| {
                // SAFETY: testing oversized length rejection.
                unsafe {
                    crate::syscall::nt::NtQueryInformationProcess(
                        nk_ntabi::ob::Handle::CURRENT_PROCESS,
                        PROCESS_MITIGATION_POLICY_CLASS,
                        user_page.cast(),
                        u32::MAX,
                        core::ptr::null_mut(),
                    )
                }
            });
            if st_mit != STATUS_INFO_LENGTH_MISMATCH {
                return Err(
                    "ProcessMitigationPolicy(u32::MAX) did not return STATUS_INFO_LENGTH_MISMATCH",
                );
            }
            Ok(())
        });
        let _ = memory::flush::purge_section(vol.sop(), None, false);
        drop(vol);
        res?
    }

    /// 4. Finding 8: checked arithmetic across VM/section/process/thread syscalls.
    pub(super) fn check_arithmetic_overflows() -> Result<(), &'static str> {
        with_attached_proc(b"h-ovf.exe", |_proc| -> Result<(), &'static str> {
            let user_page = alloc_user_buf(memory::PAGE_SIZE)?;
            let sh_slot = user_page.cast::<nk_ntabi::ob::Handle>();
            let max_sz_ptr = user_page.wrapping_add(0x10).cast::<i64>();
            let base_ptr = user_page.wrapping_add(0x20).cast::<*mut c_void>();
            let sz_ptr = user_page.wrapping_add(0x30).cast::<usize>();
            let iosb_ptr = user_page.wrapping_add(0x40).cast::<IO_STATUS_BLOCK>();
            // SAFETY: valid user slots.
            unsafe { max_sz_ptr.write(memory::PAGE_SIZE as i64) };
            let st_sec = as_user_mode(|| {
                // SAFETY: valid user pointers.
                unsafe {
                    crate::syscall::nt::NtCreateSection(
                        sh_slot,
                        SECTION_ALL_ACCESS,
                        core::ptr::null(),
                        max_sz_ptr,
                        PAGE_READWRITE,
                        SEC_COMMIT,
                        nk_ntabi::ob::Handle::NULL,
                    )
                }
            });
            if st_sec != STATUS_SUCCESS {
                return Err("NtCreateSection for overflow check failed");
            }
            // SAFETY: reading handle stored above.
            let sh = unsafe { sh_slot.read() };

            // 4a. `NtMapViewOfSection` with `view_size = usize::MAX` -> STATUS_INVALID_VIEW_SIZE.
            // SAFETY: valid user slots.
            unsafe {
                base_ptr.write(core::ptr::null_mut());
                sz_ptr.write(usize::MAX);
            }
            let st_map = as_user_mode(|| {
                // SAFETY: valid user pointers.
                unsafe {
                    crate::syscall::nt::NtMapViewOfSection(
                        sh,
                        nk_ntabi::ob::Handle::CURRENT_PROCESS,
                        base_ptr,
                        0,
                        0,
                        core::ptr::null_mut(),
                        sz_ptr,
                        VIEW_UNMAP,
                        0,
                        PAGE_READWRITE,
                    )
                }
            });
            if st_map != STATUS_INVALID_VIEW_SIZE {
                let _ = as_user_mode(|| crate::syscall::nt::NtClose(sh));
                return Err(
                    "NtMapViewOfSection(usize::MAX) did not return STATUS_INVALID_VIEW_SIZE",
                );
            }

            // Map 1 page cleanly to test `NtFlushVirtualMemory(usize::MAX)`.
            // SAFETY: valid user slots.
            unsafe {
                base_ptr.write(core::ptr::null_mut());
                sz_ptr.write(0);
            }
            let st_map_ok = as_user_mode(|| {
                // SAFETY: valid user pointers.
                unsafe {
                    crate::syscall::nt::NtMapViewOfSection(
                        sh,
                        nk_ntabi::ob::Handle::CURRENT_PROCESS,
                        base_ptr,
                        0,
                        0,
                        core::ptr::null_mut(),
                        sz_ptr,
                        VIEW_UNMAP,
                        0,
                        PAGE_READWRITE,
                    )
                }
            });
            if st_map_ok != STATUS_SUCCESS {
                let _ = as_user_mode(|| crate::syscall::nt::NtClose(sh));
                return Err("NtMapViewOfSection(normal) failed");
            }
            // SAFETY: reading mapped base.
            let mapped = unsafe { base_ptr.read() };

            // 4b. `NtFlushVirtualMemory` with `region_size = usize::MAX` (no panic!).
            // SAFETY: valid user slots.
            unsafe { sz_ptr.write(usize::MAX) };
            let st_flush = as_user_mode(|| {
                // SAFETY: valid user pointers.
                unsafe {
                    crate::syscall::nt::NtFlushVirtualMemory(
                        nk_ntabi::ob::Handle::CURRENT_PROCESS,
                        base_ptr,
                        sz_ptr,
                        iosb_ptr,
                    )
                }
            });
            let _ = as_user_mode(|| {
                // SAFETY: valid mapped user base address.
                unsafe {
                    crate::syscall::nt::NtUnmapViewOfSection(
                        nk_ntabi::ob::Handle::CURRENT_PROCESS,
                        mapped,
                    )
                }
            });
            let _ = as_user_mode(|| crate::syscall::nt::NtClose(sh));
            if st_flush != STATUS_SUCCESS {
                return Err("NtFlushVirtualMemory(usize::MAX) failed");
            }

            // 4c. `NtQueryInformationProcess(ProcessImageFileName)` with ptr = usize::MAX - 4 -> STATUS_ACCESS_VIOLATION.
            let st_qproc = as_user_mode(|| {
                // SAFETY: testing pointer wraparound probe.
                unsafe {
                    crate::syscall::nt::NtQueryInformationProcess(
                        nk_ntabi::ob::Handle::CURRENT_PROCESS,
                        PROCESS_IMAGE_FILE_NAME_CLASS,
                        core::ptr::with_exposed_provenance_mut(usize::MAX - 4),
                        256,
                        core::ptr::null_mut(),
                    )
                }
            });
            if st_qproc != STATUS_ACCESS_VIOLATION {
                return Err(
                    "NtQueryInformationProcess(wrapping ptr) did not return STATUS_ACCESS_VIOLATION",
                );
            }

            // 4d. `NtQueryVirtualMemory(MemoryMappedFilenameInformation)` with wrapping ptr (no panic).
            let st_qvm = as_user_mode(|| {
                // SAFETY: testing pointer wraparound probe.
                unsafe {
                    crate::syscall::nt::NtQueryVirtualMemory(
                        nk_ntabi::ob::Handle::CURRENT_PROCESS,
                        user_page.cast(),
                        MEMORY_MAPPED_FILENAME_INFORMATION_CLASS,
                        core::ptr::with_exposed_provenance_mut(usize::MAX - 4),
                        256,
                        core::ptr::null_mut(),
                    )
                }
            });
            if st_qvm != STATUS_INVALID_ADDRESS && st_qvm != STATUS_ACCESS_VIOLATION {
                return Err("NtQueryVirtualMemory(wrapping ptr) returned unexpected status");
            }

            // 4e. `NtCreateThreadEx` with `maximum_stack_size = usize::MAX` -> STATUS_INVALID_PARAMETER.
            let th_slot = user_page.wrapping_add(0x60).cast::<nk_ntabi::ob::Handle>();
            let st_ct = as_user_mode(|| {
                // SAFETY: testing stack reserve overflow handling.
                unsafe {
                    crate::syscall::nt::NtCreateThreadEx(
                        th_slot,
                        0x001F_FFFF,
                        core::ptr::null(),
                        nk_ntabi::ob::Handle::CURRENT_PROCESS,
                        user_page.cast(),
                        core::ptr::null_mut(),
                        0,
                        0,
                        0,
                        usize::MAX,
                        core::ptr::null_mut(),
                    )
                }
            });
            if st_ct != STATUS_INVALID_PARAMETER {
                return Err(
                    "NtCreateThreadEx(usize::MAX stack) did not return STATUS_INVALID_PARAMETER",
                );
            }
            Ok(())
        })?
    }

    // Ring 3 machine-code stubs for Findings 4, 6 & Cut #3.
    global_asm!(
        r#"
    .section .rdata
    .balign 16
    .globl nk_harden_ntcontinue
nk_harden_ntcontinue:
    // rcx = DATA_VA; CONTEXT lives at [rcx + 0x100].
    mov r12, rcx
    lea r10, [r12 + 0x100]
    xor edx, edx
    mov eax, {nr_continue}
    syscall
    mov dword ptr [r12 + 0x00], eax
    xor r10d, r10d
    xor edx, edx
    mov eax, {nr_term_thread}
    syscall
    ud2
    .globl nk_harden_ntcontinue_end
nk_harden_ntcontinue_end:

    .balign 16
    .globl nk_harden_int3
nk_harden_int3:
    int3
    ud2
    .globl nk_harden_int3_end
nk_harden_int3_end:

    .balign 16
    .globl nk_harden_db
nk_harden_db:
    pushfq
    or qword ptr [rsp], 0x100
    popfq
    nop
    nop
    ud2
    .globl nk_harden_db_end
nk_harden_db_end:

    .balign 16
    .globl nk_harden_de
nk_harden_de:
    xor eax, eax
    xor edx, edx
    xor ecx, ecx
    div ecx
    ud2
    .globl nk_harden_de_end
nk_harden_de_end:

    .balign 16
    .globl nk_harden_xm
nk_harden_xm:
    // Unmask ZE (bit 9 = 0x200) in MXCSR and divide 1.0f / 0.0f.
    mov dword ptr [rcx], 0x1D80
    ldmxcsr dword ptr [rcx]
    mov eax, 0x3F800000
    movd xmm0, eax
    xorps xmm1, xmm1
    divss xmm0, xmm1
    // QEMU TCG does not emulate unmasked SSE `#XM` traps; save MXCSR after
    // `divss` and fall through to `ud2` at the known sentinel label so we
    // distinguish TCG fallthrough from a `CR4.OSXMMEXCPT=0` `#UD` on `divss`.
    stmxcsr dword ptr [rcx + 4]
    .globl nk_harden_xm_after
nk_harden_xm_after:
    ud2
    .globl nk_harden_xm_end
nk_harden_xm_end:

    .balign 16
    .globl nk_harden_fastfail
nk_harden_fastfail:
    mov ecx, 2
    int 0x29
    ud2
    .globl nk_harden_fastfail_end
nk_harden_fastfail_end:

    .balign 16
    .globl nk_harden_ss
nk_harden_ss:
    mov rsp, 0x0000800000000000
    push rax
    ud2
    .globl nk_harden_ss_end
nk_harden_ss_end:
    .text
"#,
        nr_continue = const syscall::nr::NtContinue,
        nr_term_thread = const syscall::nr::NtTerminateThread,
    );

    unsafe extern "C" {
        static nk_harden_ntcontinue: u8;
        static nk_harden_ntcontinue_end: u8;
        static nk_harden_int3: u8;
        static nk_harden_int3_end: u8;
        static nk_harden_db: u8;
        static nk_harden_db_end: u8;
        static nk_harden_de: u8;
        static nk_harden_de_end: u8;
        static nk_harden_xm: u8;
        static nk_harden_xm_after: u8;
        static nk_harden_xm_end: u8;
        static nk_harden_fastfail: u8;
        static nk_harden_fastfail_end: u8;
        static nk_harden_ss: u8;
        static nk_harden_ss_end: u8;
    }

    fn run_snippet(
        proc: *mut process::Process,
        code_pa: memory::Pa,
        start: *const u8,
        end: *const u8,
    ) -> Result<(), &'static str> {
        // SAFETY: `start..end` is a valid `.rdata` stub; `code_pa` is owned by caller.
        unsafe {
            let len = end.offset_from(start) as usize;
            let dst = memory::phys_to_virt(code_pa);
            core::ptr::write_bytes(dst, 0xCC, memory::PAGE_SIZE);
            core::ptr::copy_nonoverlapping(start, dst, len);
        }
        fn enter(_: usize) {
            // SAFETY: thread belongs to `proc` with `CODE_VA` and `DATA_VA` mapped.
            unsafe { arch::user::enter_user_mode(CODE_VA, STACK_RSP, DATA_VA, 0) }
        }
        let t = thread::create_unstarted(enter, 0, thread::NORMAL_PRIORITY, thread::ANYWHERE)?;
        // SAFETY: `t` is unstarted and `proc` is live.
        unsafe { crate::process::process::assign_thread(&t, &*proc) };
        thread::Thread::begin(&t);
        // SAFETY: `t` owns a live thread reference.
        unsafe { wait::wait(Some(t.as_ptr().cast()), None) };
        drop(t);
        Ok(())
    }

    /// 5. Finding 4 + Finding 6 + Cut #3: Ring 3 `NtContinue` bad Rip/Rsp,
    ///    IDT DPL=3 gates (`int3`, `int 0x29`), `#DB`, `#XM`, and `#SS`.
    pub(super) fn check_ring3_ntcontinue_and_traps() -> Result<(), &'static str> {
        let proc_ref = process::create_minimal(b"h-trap.exe", process::system_ref(), false)
            .map_err(|_| "failed to create trap test process")?;
        let proc = proc_ref.as_ptr();
        let space = proc_ref.space().ok_or("no AddressSpace")?;
        let code_frame = memory::OwnedFrame::alloc().ok_or("OOM code_pa")?;
        let data_frame = memory::OwnedFrame::alloc().ok_or("OOM data_pa")?;
        let (code_pa, data_pa) = (code_frame.pa(), data_frame.pa());
        // SAFETY: `code_pa` and `data_pa` are freshly allocated, page-aligned
        // frames owned by `code_frame`/`data_frame` and unmapped before drop.
        let mapped = unsafe {
            space.map_page(CODE_VA, code_pa, Prot::USER_RX).is_ok()
                && space.map_page(DATA_VA, data_pa, Prot::USER_RW).is_ok()
        };
        if !mapped {
            let _ = space.unmap_page(CODE_VA);
            let _ = space.unmap_page(DATA_VA);
            return Err("failed to map trap test pages");
        }

        let res = (|| -> Result<(), &'static str> {
            // 5a. NtContinue with non-canonical RIP, kernel RIP, and non-canonical RSP.
            let bad_cases = [
                (0x0000_8000_0000_0000u64, STACK_RSP),
                (0xFFFF_F800_0000_0000u64, STACK_RSP),
                (CODE_VA, 0x0000_8000_0000_0000u64),
            ];
            for (bad_rip, bad_rsp) in bad_cases {
                // SAFETY: `data_pa` is exclusively ours between runs.
                unsafe {
                    let base = memory::phys_to_virt(data_pa);
                    core::ptr::write_bytes(base, 0, memory::PAGE_SIZE);
                    let mut ctx = core::mem::zeroed::<CONTEXT>();
                    ctx.ContextFlags = CONTEXT_CONTROL;
                    ctx.Rip = bad_rip;
                    ctx.Rsp = bad_rsp;
                    ctx.EFlags = 0x202;
                    base.add(0x100).cast::<CONTEXT>().write(ctx);
                }
                run_snippet(
                    proc,
                    code_pa,
                    &raw const nk_harden_ntcontinue,
                    &raw const nk_harden_ntcontinue_end,
                )?;
                // SAFETY: thread exited; read NTSTATUS written at DATA_VA + 0.
                let st = unsafe { memory::phys_to_virt(data_pa).cast::<NTSTATUS>().read() };
                if st != STATUS_ACCESS_VIOLATION {
                    return Err(
                        "Ring 3 NtContinue with invalid Rip/Rsp did not return STATUS_ACCESS_VIOLATION",
                    );
                }
            }

            // 5b. Ring 3 `int3` -> STATUS_BREAKPOINT (proves IDT vector 3 DPL=3).
            arch::user::set_exception_observer(true);
            run_snippet(
                proc,
                code_pa,
                &raw const nk_harden_int3,
                &raw const nk_harden_int3_end,
            )?;
            arch::user::set_exception_observer(false);
            if arch::user::observed_exception().0 != 0x8000_0003 {
                return Err("Ring 3 int3 did not deliver STATUS_BREAKPOINT");
            }

            // 5c. Ring 3 `#DB` -> STATUS_SINGLE_STEP.
            arch::user::set_exception_observer(true);
            run_snippet(
                proc,
                code_pa,
                &raw const nk_harden_db,
                &raw const nk_harden_db_end,
            )?;
            arch::user::set_exception_observer(false);
            if arch::user::observed_exception().0 != 0x8000_0004 {
                return Err("Ring 3 #DB did not deliver STATUS_SINGLE_STEP");
            }

            // 5c-2. Ring 3 `#DE` -> STATUS_INTEGER_DIVIDE_BY_ZERO.
            arch::user::set_exception_observer(true);
            run_snippet(
                proc,
                code_pa,
                &raw const nk_harden_de,
                &raw const nk_harden_de_end,
            )?;
            arch::user::set_exception_observer(false);
            if arch::user::observed_exception().0 != 0xC000_0094 {
                return Err("Ring 3 #DE did not deliver STATUS_INTEGER_DIVIDE_BY_ZERO");
            }

            // 5d. Ring 3 `#XM` -> STATUS_FLOAT_DIVIDE_BY_ZERO on hardware/KVM.
            // QEMU TCG does not emulate unmasked SSE `#XM` traps and falls
            // through to `nk_harden_xm_after` (`ud2`) after setting `MXCSR.ZE`;
            // verify the exact fallthrough address + `MXCSR` and `simd_exception_code`.
            // SAFETY: `data_pa` is exclusively ours between runs.
            unsafe {
                memory::phys_to_virt(data_pa).add(4).cast::<u32>().write(0);
            }
            arch::user::set_exception_observer(true);
            run_snippet(
                proc,
                code_pa,
                &raw const nk_harden_xm,
                &raw const nk_harden_xm_end,
            )?;
            arch::user::set_exception_observer(false);
            let xm_obs = arch::user::observed_exception();
            // SAFETY: both labels belong to the same `.rdata` stub.
            let after_off = unsafe {
                (&raw const nk_harden_xm_after).offset_from(&raw const nk_harden_xm) as u64
            };
            let after_va = CODE_VA + after_off;
            // SAFETY: thread exited; read saved MXCSR at DATA_VA + 4.
            let post_mxcsr = unsafe { memory::phys_to_virt(data_pa).add(4).cast::<u32>().read() };
            let xm_ok = xm_obs.0 == 0xC000_008E
                || (xm_obs.0 == 0xC000_001D
                    && xm_obs.1 == after_va
                    && (post_mxcsr & 0x204) == 0x004
                    && arch::simd_exception_code(post_mxcsr) == 0xC000_008E);
            if !xm_ok {
                return Err("Ring 3 #XM did not deliver STATUS_FLOAT_DIVIDE_BY_ZERO");
            }
            // Verify all 6 unmasked MXCSR exception flags map to exact NTSTATUS codes.
            if arch::simd_exception_code(0x1F01) != 0xC000_0090
                || arch::simd_exception_code(0x1E82) != 0xC000_008D
                || arch::simd_exception_code(0x1D84) != 0xC000_008E
                || arch::simd_exception_code(0x1B88) != 0xC000_0091
                || arch::simd_exception_code(0x1790) != 0xC000_0093
                || arch::simd_exception_code(0x0FA0) != 0xC000_008F
            {
                return Err("simd_exception_code MXCSR flag mapping mismatch");
            }

            // 5e. Ring 3 `int 0x29` -> STATUS_STACK_BUFFER_OVERRUN with reason code in info0.
            arch::user::set_exception_observer(true);
            run_snippet(
                proc,
                code_pa,
                &raw const nk_harden_fastfail,
                &raw const nk_harden_fastfail_end,
            )?;
            arch::user::set_exception_observer(false);
            let (code, _, info0, _) = arch::user::observed_exception();
            if code != 0xC000_0409 || info0 != 2 {
                return Err("Ring 3 int 0x29 did not deliver STATUS_STACK_BUFFER_OVERRUN(2)");
            }

            // 5f. Ring 3 `#SS` -> STATUS_ACCESS_VIOLATION.
            arch::user::set_exception_observer(true);
            run_snippet(
                proc,
                code_pa,
                &raw const nk_harden_ss,
                &raw const nk_harden_ss_end,
            )?;
            arch::user::set_exception_observer(false);
            if arch::user::observed_exception().0 != STATUS_ACCESS_VIOLATION as u32 {
                return Err("Ring 3 #SS did not deliver STATUS_ACCESS_VIOLATION");
            }
            Ok(())
        })();

        let _ = space.unmap_page(CODE_VA);
        let _ = space.unmap_page(DATA_VA);
        drop(code_frame);
        drop(data_frame);
        drop(proc_ref);
        res
    }

    /// 6. Finding 9: `MmProbeAndLockPages` pins user frame across `MEM_RELEASE`
    ///    until `MmUnlockPages`, with zero frame leaks.
    pub(super) fn check_pfn_pinning_mdl() -> Result<(), &'static str> {
        with_attached_proc(b"h-pin.exe", |_proc| -> Result<(), &'static str> {
            let va = alloc_user_buf(memory::PAGE_SIZE)?;
            let sentinel: u64 = 0xDEAD_BEEF_CAFE_BABE;
            // SAFETY: `va` is a committed RW user page.
            unsafe { va.cast::<u64>().write(sentinel) };

            // SAFETY: valid user VA and length.
            let m = unsafe {
                crate::io::exports::IoAllocateMdl(
                    va.cast(),
                    memory::PAGE_SIZE as u32,
                    0,
                    0,
                    core::ptr::null_mut(),
                )
            };
            if m.is_null() {
                return Err("IoAllocateMdl failed");
            }
            // SAFETY: `m` is a newly allocated unlocked MDL.
            if unsafe {
                mdl::probe_and_lock(
                    m,
                    crate::syscall::capture::PreviousMode::User,
                    IO_READ_ACCESS,
                )
            }
            .is_err()
            {
                // SAFETY: `m` is unlocked.
                unsafe { crate::io::exports::IoFreeMdl(m) };
                return Err("probe_and_lock(user page) failed");
            }
            // SAFETY: `m` is locked; first PFN follows the MDL header.
            let pfn = memory::Pfn::new(unsafe { m.add(1).cast::<u64>().read() });
            let pa = pfn.pa();

            // Release the user VA while the MDL is STILL locked!
            let mut free_base: *mut c_void = va.cast();
            let mut free_sz: usize = 0;
            // SAFETY: valid kernel pointers.
            let st_free = unsafe {
                zw::ZwFreeVirtualMemory(
                    nk_ntabi::ob::Handle::CURRENT_PROCESS,
                    &raw mut free_base,
                    &raw mut free_sz,
                    MEM_RELEASE,
                )
            };
            if st_free != STATUS_SUCCESS {
                // SAFETY: unlocking & freeing MDL on error.
                unsafe {
                    crate::io::exports::MmUnlockPages(m);
                    crate::io::exports::IoFreeMdl(m);
                }
                return Err("ZwFreeVirtualMemory(MEM_RELEASE) failed");
            }

            // Frame MUST still be pinned in Transition (NOT Free) and retain sentinel!
            let (loc_while_locked, refs_while_locked, _) = memory::pfn::state(pa);
            // SAFETY: frame is pinned until `MmUnlockPages`.
            let read_while_locked = unsafe { memory::phys_to_virt(pa).cast::<u64>().read() };
            let pfn_ok_locked = memory::pfn::check().is_ok();

            // SAFETY: unlocking & freeing MDL drops final ref and frees frame.
            unsafe {
                crate::io::exports::MmUnlockPages(m);
                crate::io::exports::IoFreeMdl(m);
            }
            let (loc_after_unlock, _, _) = memory::pfn::state(pa);

            if loc_while_locked != Location::Transition
                || refs_while_locked != 1
                || read_while_locked != sentinel
                || !pfn_ok_locked
            {
                return Err("user frame was not kept pinned in Transition while MDL was locked");
            }
            if loc_after_unlock != Location::Free {
                return Err("deferred-free user frame was not freed on MmUnlockPages");
            }
            Ok(())
        })?
    }

    /// 7. Finding 10: hardware Dirty bit on `share_write` data-file view survives
    ///    `NtProtectVirtualMemory(..., PAGE_READONLY)` and `PAGE_NOACCESS`.
    pub(super) fn check_dirty_bit_across_protect() -> Result<(), &'static str> {
        let vol = nkfs::Volume::new()?;
        let res = with_attached_proc(b"h-dirty.exe", |_proc| -> Result<(), &'static str> {
            let mut fh = nk_ntabi::ob::Handle::NULL;
            let mut iosb = IO_STATUS_BLOCK {
                Status: 0,
                Information: 0,
            };
            let name_w: Vec<u16> = "\\Device\\NkFs".encode_utf16().collect();
            let mut us = UNICODE_STRING {
                Length: (name_w.len() * 2) as u16,
                MaximumLength: (name_w.len() * 2) as u16,
                Buffer: name_w.as_ptr().cast_mut(),
            };
            let oa = OBJECT_ATTRIBUTES {
                Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                RootDirectory: core::ptr::null_mut(),
                ObjectName: &raw mut us,
                Attributes: 0x40,
                SecurityDescriptor: core::ptr::null_mut(),
                SecurityQualityOfService: core::ptr::null_mut(),
            };
            // SAFETY: kernel-mode `ZwOpenFile`.
            let st_open = unsafe {
                zw::ZwOpenFile(
                    &raw mut fh,
                    FILE_READ_DATA | FILE_WRITE_DATA,
                    &raw const oa,
                    &raw mut iosb,
                    7,
                    0,
                )
            };
            if st_open != STATUS_SUCCESS {
                return Err("ZwOpenFile(\\Device\\NkFs) failed");
            }
            let mut sec = nk_ntabi::ob::Handle::NULL;
            // SAFETY: kernel-mode `ZwCreateSection`.
            let st_sec = unsafe {
                zw::ZwCreateSection(
                    &raw mut sec,
                    SECTION_ALL_ACCESS,
                    core::ptr::null(),
                    core::ptr::null(),
                    PAGE_READWRITE,
                    SEC_COMMIT,
                    fh,
                )
            };
            if st_sec != STATUS_SUCCESS {
                let _ = zw::ZwClose(fh);
                return Err("ZwCreateSection failed");
            }
            let cur = (-1isize) as *mut c_void;
            let mut base: *mut c_void = core::ptr::null_mut();
            let mut vsz: usize = 2 * memory::PAGE_SIZE;
            // SAFETY: kernel-mode `ZwMapViewOfSection`.
            let st_map = unsafe {
                zw::ZwMapViewOfSection(
                    sec,
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut base,
                    0,
                    0,
                    core::ptr::null_mut(),
                    &raw mut vsz,
                    VIEW_UNMAP,
                    0,
                    PAGE_READWRITE,
                )
            };
            if st_map != STATUS_SUCCESS || base.is_null() {
                let _ = zw::ZwClose(sec);
                let _ = zw::ZwClose(fh);
                return Err("ZwMapViewOfSection failed");
            }

            // Write distinct sentinels to page 0 and page 1 through the user PTEs.
            let s0: u64 = 0x1122_3344_5566_7788;
            let s1: u64 = 0x8877_6655_4433_2211;
            let write_ok = memory::user::UserPtr::<u64>::new(base.addr())
                .and_then(|p| memory::user::write_pod_user(p, &s0).ok())
                .is_some()
                && memory::user::UserPtr::<u64>::new(base.addr() + memory::PAGE_SIZE)
                    .and_then(|p| memory::user::write_pod_user(p, &s1).ok())
                    .is_some();
            if !write_ok {
                // SAFETY: valid mapped view VA in current process.
                let _ =
                    unsafe { zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), base) };
                let _ = zw::ZwClose(sec);
                let _ = zw::ZwClose(fh);
                return Err("writing to mapped data-file view failed");
            }

            // Immediately downgrade page 0 -> PAGE_READONLY and page 1 -> PAGE_NOACCESS!
            let mut p0 = base;
            let mut len0 = memory::PAGE_SIZE;
            let mut old0 = 0u32;
            let mut p1 = base
                .cast::<u8>()
                .wrapping_add(memory::PAGE_SIZE)
                .cast::<c_void>();
            let mut len1 = memory::PAGE_SIZE;
            let mut old1 = 0u32;
            // SAFETY: kernel-mode `ZwProtectVirtualMemory`.
            let st_p0 = unsafe {
                zw::ZwProtectVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut p0,
                    &raw mut len0,
                    PAGE_READONLY,
                    &raw mut old0,
                )
            };
            // SAFETY: kernel-mode `ZwProtectVirtualMemory`.
            let st_p1 = unsafe {
                zw::ZwProtectVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut p1,
                    &raw mut len1,
                    PAGE_NOACCESS,
                    &raw mut old1,
                )
            };
            // SAFETY: valid mapped view VA in current process.
            let _ = unsafe { zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), base) };
            let _ = zw::ZwClose(sec);
            let _ = zw::ZwClose(fh);
            if st_p0 != STATUS_SUCCESS || st_p1 != STATUS_SUCCESS {
                return Err("ZwProtectVirtualMemory failed");
            }
            Ok(())
        });

        // Flush modified pages back to nkfs and verify BOTH sentinels persisted!
        memory::writer::flush_all();
        let _ = memory::flush::flush_section(vol.sop(), None, None);
        let data = nkfs::data();
        let got0 = u64::from_le_bytes(data[0..8].try_into().unwrap_or([0; 8]));
        let got1 = u64::from_le_bytes(
            data[memory::PAGE_SIZE..memory::PAGE_SIZE + 8]
                .try_into()
                .unwrap_or([0; 8]),
        );
        let _ = memory::flush::purge_section(vol.sop(), None, false);
        drop(vol);
        res??;
        if got0 != 0x1122_3344_5566_7788 || got1 != 0x8877_6655_4433_2211 {
            return Err("dirty writes were lost after NtProtectVirtualMemory(RO/NOACCESS)");
        }
        Ok(())
    }

    /// 8. Finding 3 + Cut #1 + Cut #2: concurrent fault-vs-unmap stress test.
    pub(super) fn check_concurrent_fault_vs_unmap() -> Result<(), &'static str> {
        let vol = nkfs::Volume::new()?;
        let proc_ref = process::create_minimal(b"h-race.exe", process::system_ref(), false)
            .map_err(|_| "failed to create race process")?;
        let proc = proc_ref.as_ptr();

        static RACE_BASE: AtomicUsize = AtomicUsize::new(0);
        static RACE_DONE: AtomicBool = AtomicBool::new(false);
        static RACE_PROC: AtomicUsize = AtomicUsize::new(0);
        RACE_BASE.store(0, Ordering::Release);
        RACE_DONE.store(false, Ordering::Release);
        RACE_PROC.store(proc.addr(), Ordering::Release);

        fn faulter(_: usize) {
            let p = core::ptr::with_exposed_provenance_mut::<u8>(RACE_PROC.load(Ordering::Acquire));
            let mut apc = MaybeUninit::<KAPC_STATE>::zeroed();
            // SAFETY: `p` is kept alive by parent until we exit.
            unsafe { crate::process::exports::KeStackAttachProcess(p.cast(), apc.as_mut_ptr()) };
            let mut byte = [0u8; 1];
            while !RACE_DONE.load(Ordering::Acquire) {
                let b = RACE_BASE.load(Ordering::Acquire);
                if b != 0 {
                    for pg in 0..8usize {
                        let va = b + pg * memory::PAGE_SIZE;
                        if let Some(r) = memory::user::UserRange::new(va, 1) {
                            memory::user::copy_from_user(&mut byte, r).ok();
                        }
                    }
                }
                thread::yield_now();
            }
            // SAFETY: matches `KeStackAttachProcess`.
            unsafe { crate::process::exports::KeUnstackDetachProcess(apc.as_mut_ptr()) };
        }

        let worker =
            thread::create_referenced(faulter, 0, thread::NORMAL_PRIORITY, thread::ANYWHERE)?;

        let mut apc = MaybeUninit::<KAPC_STATE>::zeroed();
        // SAFETY: `proc` is kept alive by `proc_ref`.
        unsafe { crate::process::exports::KeStackAttachProcess(proc.cast(), apc.as_mut_ptr()) };
        let race_res = (|| -> Result<(), &'static str> {
            let mut fh = nk_ntabi::ob::Handle::NULL;
            let mut iosb = IO_STATUS_BLOCK {
                Status: 0,
                Information: 0,
            };
            let name_w: Vec<u16> = "\\Device\\NkFs".encode_utf16().collect();
            let mut us = UNICODE_STRING {
                Length: (name_w.len() * 2) as u16,
                MaximumLength: (name_w.len() * 2) as u16,
                Buffer: name_w.as_ptr().cast_mut(),
            };
            let oa = OBJECT_ATTRIBUTES {
                Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                RootDirectory: core::ptr::null_mut(),
                ObjectName: &raw mut us,
                Attributes: 0x40,
                SecurityDescriptor: core::ptr::null_mut(),
                SecurityQualityOfService: core::ptr::null_mut(),
            };
            // SAFETY: kernel-mode `ZwOpenFile`.
            if unsafe {
                zw::ZwOpenFile(
                    &raw mut fh,
                    FILE_READ_DATA,
                    &raw const oa,
                    &raw mut iosb,
                    7,
                    0,
                )
            } != STATUS_SUCCESS
            {
                return Err("ZwOpenFile(\\Device\\NkFs) for race failed");
            }
            let cur = (-1isize) as *mut c_void;
            for _ in 0..24 {
                let mut sec = nk_ntabi::ob::Handle::NULL;
                // SAFETY: kernel-mode `ZwCreateSection`.
                if unsafe {
                    zw::ZwCreateSection(
                        &raw mut sec,
                        SECTION_ALL_ACCESS,
                        core::ptr::null(),
                        core::ptr::null(),
                        PAGE_READONLY,
                        SEC_COMMIT,
                        fh,
                    )
                } != STATUS_SUCCESS
                {
                    let _ = zw::ZwClose(fh);
                    return Err("ZwCreateSection in race loop failed");
                }
                let mut base: *mut c_void = core::ptr::null_mut();
                let mut vsz: usize = 8 * memory::PAGE_SIZE;
                // SAFETY: kernel-mode `ZwMapViewOfSection`.
                let st = unsafe {
                    zw::ZwMapViewOfSection(
                        sec,
                        nk_ntabi::ob::Handle::from_raw(cur),
                        &raw mut base,
                        0,
                        0,
                        core::ptr::null_mut(),
                        &raw mut vsz,
                        VIEW_UNMAP,
                        0,
                        PAGE_READONLY,
                    )
                };
                let _ = zw::ZwClose(sec);
                if st != STATUS_SUCCESS || base.is_null() {
                    let _ = zw::ZwClose(fh);
                    return Err("ZwMapViewOfSection in race loop failed");
                }
                RACE_BASE.store(base.addr(), Ordering::Release);
                thread::yield_now();
                RACE_BASE.store(0, Ordering::Release);
                // SAFETY: valid mapped view VA in current process.
                let _ =
                    unsafe { zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), base) };
            }
            let _ = zw::ZwClose(fh);
            Ok(())
        })();
        // SAFETY: matches `KeStackAttachProcess`.
        unsafe { crate::process::exports::KeUnstackDetachProcess(apc.as_mut_ptr()) };

        RACE_DONE.store(true, Ordering::Release);
        // SAFETY: waiting for `worker` to finish before dropping `proc_ref` and `vol`.
        unsafe {
            wait::wait(Some(worker.cast()), None);
            object::dereference(worker.cast());
        }
        drop(proc_ref);
        let _ = memory::flush::purge_section(vol.sop(), None, false);
        drop(vol);
        race_res
    }

    /// 9. Cut #5: kernel-mode `mm::user::copy` touching a user stack guard page
    ///    transparently grows the stack and advances `TEB.StackLimit`.
    pub(super) fn check_kernel_guard_page_stack_growth() -> Result<(), &'static str> {
        with_attached_proc(b"h-guard.exe", |_proc| -> Result<(), &'static str> {
            let cur = (-1isize) as *mut c_void;
            // Reserve 8 pages for a fake user stack (pages 0..8).
            let mut stack_base: *mut c_void = core::ptr::null_mut();
            let mut stack_sz = 8 * memory::PAGE_SIZE;
            // SAFETY: kernel-mode `ZwAllocateVirtualMemory`.
            let st_res = unsafe {
                zw::ZwAllocateVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut stack_base,
                    0,
                    &raw mut stack_sz,
                    MEM_RESERVE,
                    PAGE_READWRITE,
                )
            };
            if st_res != STATUS_SUCCESS || stack_base.is_null() {
                return Err("reserve fake stack failed");
            }
            let lo = stack_base.addr() as u64;
            let hi = lo + 8 * memory::PAGE_SIZE as u64;
            let guard_va = lo + 5 * memory::PAGE_SIZE as u64;
            let limit_va = lo + 6 * memory::PAGE_SIZE as u64;

            // Commit top 2 pages RW and page 5 as RW | PAGE_GUARD.
            let mut c_base = core::ptr::with_exposed_provenance_mut::<c_void>(limit_va as usize);
            let mut c_sz = 2 * memory::PAGE_SIZE;
            // SAFETY: kernel-mode commit.
            if unsafe {
                zw::ZwAllocateVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut c_base,
                    0,
                    &raw mut c_sz,
                    MEM_COMMIT,
                    PAGE_READWRITE,
                )
            } != STATUS_SUCCESS
            {
                return Err("commit stack top failed");
            }
            let mut g_base = core::ptr::with_exposed_provenance_mut::<c_void>(guard_va as usize);
            let mut g_sz = memory::PAGE_SIZE;
            // SAFETY: kernel-mode guard commit.
            if unsafe {
                zw::ZwAllocateVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut g_base,
                    0,
                    &raw mut g_sz,
                    MEM_COMMIT,
                    PAGE_READWRITE | PAGE_GUARD,
                )
            } != STATUS_SUCCESS
            {
                return Err("commit stack guard page failed");
            }

            // Allocate a user TEB page and populate StackBase, StackLimit, DeallocationStack.
            let teb_ptr = alloc_user_buf(memory::PAGE_SIZE)?;
            let teb_va = teb_ptr.addr() as u64;
            // SAFETY: `teb_ptr` is a committed RW page.
            unsafe {
                teb_ptr.add(0x08).cast::<u64>().write(hi); // StackBase
                teb_ptr.add(0x10).cast::<u64>().write(limit_va); // StackLimit
                teb_ptr.add(0x1478 / 2).cast::<u8>().write(0); // ensure page is resident
            }
            // Wait: TEB.DeallocationStack is at offset 0x1478 (> 4096 bytes), so allocate 2 pages for TEB!
            let teb2 = alloc_user_buf(2 * memory::PAGE_SIZE)?;
            let teb2_va = teb2.addr() as u64;
            // SAFETY: `teb2` is 2 committed RW pages; touch both pages so they are resident.
            unsafe {
                teb2.add(0x08).cast::<u64>().write(hi);
                teb2.add(0x10).cast::<u64>().write(limit_va);
                teb2.add(0x1478).cast::<u64>().write(lo);
            }
            let _ = teb_va;

            let me = thread::CurrentThread::current();
            let old_teb = me
                .atomic_u64(nk_ntabi::thread::field::TEB)
                .load(Ordering::Acquire);
            // SAFETY: `me` is the current thread; save and restore TEB around test.
            unsafe { thread::set_teb(&me, teb2_va) };
            let payload: u64 = 0x55AA_1234_5678_9ABC;
            // Touch the guard page from KERNEL mode via `mm::user::write_pod_user`!
            let copy_ok = memory::user::UserPtr::<u64>::from_u64(guard_va)
                .ok_or(())
                .and_then(|p| memory::user::write_pod_user(p, &payload).map_err(|_| ()));
            // SAFETY: restoring previous TEB.
            unsafe { thread::set_teb(&me, old_teb) };

            if copy_ok.is_err() {
                return Err(
                    "kernel mm::user::copy onto user stack guard page faulted instead of growing stack",
                );
            }
            // SAFETY: reading updated TEB.StackLimit.
            let new_limit = unsafe { teb2.add(0x10).cast::<u64>().read() };
            if new_limit != guard_va {
                return Err(
                    "TEB.StackLimit was not lowered on kernel-mode guard-page stack growth",
                );
            }
            // Verify a new PAGE_GUARD was placed one page below `guard_va`.
            let mut mbi = MaybeUninit::<nk_ntabi::mm::MEMORY_BASIC_INFORMATION>::zeroed();
            let next_guard = guard_va - memory::PAGE_SIZE as u64;
            // SAFETY: kernel-mode `ZwQueryVirtualMemory`.
            let st_q = unsafe {
                zw::ZwQueryVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    core::ptr::with_exposed_provenance_mut(next_guard as usize),
                    nk_ntabi::mm::MEMORY_BASIC_INFORMATION_CLASS,
                    mbi.as_mut_ptr().cast(),
                    size_of::<nk_ntabi::mm::MEMORY_BASIC_INFORMATION>(),
                    core::ptr::null_mut(),
                )
            };
            // SAFETY: initialized by `ZwQueryVirtualMemory`.
            let mbi = unsafe { mbi.assume_init() };
            if st_q != STATUS_SUCCESS || (mbi.Protect & PAGE_GUARD) == 0 {
                return Err("next stack page below grown guard page did not receive PAGE_GUARD");
            }
            Ok(())
        })?
    }

    /// 10. Cut #4 + Cut #7 + Cut #8: exact-slot handle inheritance, multi-thread
    ///     `NtTerminateProcess(NULL)` + immediate handle-table close, and
    ///     persisted `NtSetInformationProcess` / `NtSetInformationThread`.
    pub(super) fn check_multithread_terminate_and_handles() -> Result<(), &'static str> {
        // 10a. Cut #7: exact-slot handle inheritance!
        let parent_ref = process::create_minimal(b"h-par.exe", process::system_ref(), false)
            .map_err(|_| "failed to create parent process")?;
        let parent = parent_ref.as_ptr();
        let mut h_non0 = 0u64;
        let mut h_inh1 = 0u64;
        let mut h_non2 = 0u64;
        let mut h_inh3 = 0u64;
        let mut apc = MaybeUninit::<KAPC_STATE>::zeroed();
        // SAFETY: attaching to `parent`.
        unsafe { crate::process::exports::KeStackAttachProcess(parent.cast(), apc.as_mut_ptr()) };
        let open_ev = |inherit: bool| -> Result<u64, &'static str> {
            let body = object::create(&object::EVENT_TYPE, size_of::<nk_ntabi::ke::KEVENT>())
                .ok_or("OOM event")?;
            // SAFETY: freshly created event object.
            unsafe {
                wait::init_event_raw(body.cast(), crate::kcore::EventKind::Notification, false);
                let h = handle::open_in_reason(
                    parent,
                    body,
                    0x001F_0003,
                    Attributes::inheritable(inherit),
                    false,
                    0,
                )
                .map_err(|_| "open_in failed")?;
                object::dereference(body);
                Ok(h)
            }
        };
        let setup_parent = (|| -> Result<(), &'static str> {
            h_non0 = open_ev(false)?;
            h_inh1 = open_ev(true)?;
            h_non2 = open_ev(false)?;
            h_inh3 = open_ev(true)?;
            Ok(())
        })();
        // SAFETY: detaching from `parent`.
        unsafe { crate::process::exports::KeUnstackDetachProcess(apc.as_mut_ptr()) };
        setup_parent?;

        let child_ref = process::create_minimal(b"h-chd.exe", &parent_ref, true)
            .map_err(|_| "failed to create inheriting child process")?;
        let child = child_ref.as_ptr();
        // SAFETY: attaching to `child` to verify exact slot values!
        unsafe { crate::process::exports::KeStackAttachProcess(child, apc.as_mut_ptr()) };
        let child_ok = (|| -> Result<(), &'static str> {
            if handle::reference(h_non0, Some(&object::EVENT_TYPE)).is_ok()
                || handle::reference(h_non2, Some(&object::EVENT_TYPE)).is_ok()
            {
                return Err("non-inheritable handles leaked into child process");
            }
            if handle::reference(h_inh1, Some(&object::EVENT_TYPE)).is_err()
                || handle::reference(h_inh3, Some(&object::EVENT_TYPE)).is_err()
            {
                return Err("inherited handles did not preserve exact parent slot indices");
            }
            Ok(())
        })();
        // SAFETY: detaching from `child`.
        unsafe { crate::process::exports::KeUnstackDetachProcess(apc.as_mut_ptr()) };
        child_ok?;

        // 10b. Cut #4: multi-thread `NtTerminateProcess(NULL)` wakes & exits
        //      a sibling thread sleeping in a non-alertable wait, and process
        //      termination immediately closes the handle table while `ObRef` is held!
        static SIBLING_READY: AtomicBool = AtomicBool::new(false);
        SIBLING_READY.store(false, Ordering::Release);

        fn sleeping_sibling(_: usize) {
            SIBLING_READY.store(true, Ordering::Release);
            // Non-alertable infinite wait via `NtWaitForAlertByThreadId`.
            // SAFETY: null timeout = infinite wait.
            let _ = unsafe {
                crate::syscall::nt::NtWaitForAlertByThreadId(
                    core::ptr::null_mut(),
                    core::ptr::null(),
                )
            };
            // If woken for termination, record exit and exit cleanly.
            let st = thread::CurrentThread::current().exit_status();
            ps_user::notify_thread_exit(st);
            // SAFETY: test thread holds no guards or callback frames.
            unsafe { thread::exit() };
        }

        let sib = thread::create_unstarted(
            sleeping_sibling,
            0,
            thread::NORMAL_PRIORITY,
            thread::ANYWHERE,
        )?;
        // SAFETY: `sib` is unstarted and `child` is live.
        unsafe { crate::process::process::assign_thread(&sib, &*child) };
        thread::Thread::begin(&sib);
        while !SIBLING_READY.load(Ordering::Acquire) {
            thread::yield_now();
        }
        // Let sibling enter `wait_objects`.
        // SAFETY: brief 10 ms sleep.
        unsafe { wait::wait(None, Some(-100_000)) };

        // Call `NtTerminateProcess(NULL, 0x1234)` while attached to `child`.
        // SAFETY: attaching to `child`.
        unsafe { crate::process::exports::KeStackAttachProcess(child.cast(), apc.as_mut_ptr()) };
        let st_null = crate::syscall::nt::NtTerminateProcess(nk_ntabi::ob::Handle::NULL, 0x1234);
        // SAFETY: detaching from `child`.
        unsafe { crate::process::exports::KeUnstackDetachProcess(apc.as_mut_ptr()) };

        // Sibling MUST already be terminated with exit status 0x1234!
        let zero_timeout: i64 = 0;
        // SAFETY: `sib` is kept alive by our reference.
        let sib_done =
            unsafe { wait::wait(Some(sib.as_ptr().cast()), Some(zero_timeout)) as i32 == 0 };
        let sib_status = sib.exit_status();
        drop(sib);
        if st_null != STATUS_SUCCESS || !sib_done || sib_status != 0x1234 {
            return Err("NtTerminateProcess(NULL) did not terminate sleeping sibling thread");
        }

        // Handle table MUST still be open after `NtTerminateProcess(NULL)` (2 inherited handles),
        // then IMMEDIATELY drop to 0 handles on `mark_process_terminated` while `child_ref` is held!
        // Also verify that when a live child process with a running user thread is terminated
        // from another process, the process-exit notify callback runs in the child's own thread
        // context (`PsGetCurrentProcess() == child`), not the terminator's.
        static EXIT_WATCH_PID: AtomicUsize = AtomicUsize::new(0);
        static EXIT_CALLER_PROC: AtomicUsize = AtomicUsize::new(0);
        static EXIT_THREAD_READY: AtomicBool = AtomicBool::new(false);
        /// # Safety
        /// Called by `ps::notify::dispatch_process` on process create/exit.
        unsafe extern "C" fn exit_ctx_notify(
            _parent_id: *mut c_void,
            pid: *mut c_void,
            create: u8,
        ) {
            if create == 0 && pid.addr() == EXIT_WATCH_PID.load(Ordering::Acquire) {
                EXIT_CALLER_PROC.store(process::active_address_space_id(), Ordering::Release);
            }
        }
        fn exit_ctx_child_thread(_: usize) {
            EXIT_THREAD_READY.store(true, Ordering::Release);
            // SAFETY: sleep until `request_terminate` wakes this thread, then run
            // the standard user-thread exit teardown before `thread::exit()`.
            unsafe {
                let _ = wait::wait_as(
                    None,
                    Some(-50_000_000),
                    crate::syscall::capture::PreviousMode::User,
                    true,
                );
                let st = thread::CurrentThread::current().exit_status();
                ps_user::notify_thread_exit(st);
                thread::exit();
            }
        }
        let child2_th = thread::create_unstarted(
            exit_ctx_child_thread,
            0,
            thread::NORMAL_PRIORITY,
            thread::ANYWHERE,
        )?;
        // SAFETY: `child`, `child2`, and `child2_th` are live objects owned by this test.
        let (before_term_handles, after_term_handles, exit_ctx_ok) = unsafe {
            let Ok(child2_ref) =
                process::create_minimal(b"exitctx.exe", process::system_ref(), false)
            else {
                child2_th.discard();
                return Err("exit-ctx child create_minimal failed");
            };
            let child2 = child2_ref.as_ptr();
            let before_h = handle::process_handle_count(&child_ref);
            ps_user::mark_process_terminated(&child_ref, 0x5678);
            let after_h = handle::process_handle_count(&child_ref);

            let c2_pid = child2_ref.pid() as usize;
            child2_ref.set_user_state(ps_user::UserProcessState::minimal_for_test());
            if let Some(st) = child2_ref.user_state() {
                st.active_threads.fetch_add(1, Ordering::AcqRel);
            }
            crate::process::process::assign_thread(&child2_th, &child2_ref);
            EXIT_WATCH_PID.store(c2_pid, Ordering::Release);
            EXIT_CALLER_PROC.store(0, Ordering::Release);
            EXIT_THREAD_READY.store(false, Ordering::Release);
            let reg_st = crate::process::exports::PsSetCreateProcessNotifyRoutine(
                exit_ctx_notify as *const () as *mut c_void,
                0,
            );
            thread::Thread::begin(&child2_th);
            while !EXIT_THREAD_READY.load(Ordering::Acquire) {
                thread::yield_now();
            }
            let _ = wait::wait(None, Some(-100_000));
            ps_user::mark_process_terminated(&child2_ref, 0x9999);
            let _ = crate::process::exports::PsSetCreateProcessNotifyRoutine(
                exit_ctx_notify as *const () as *mut c_void,
                1,
            );
            EXIT_WATCH_PID.store(0, Ordering::Release);
            drop(child2_th);
            let seen_proc = EXIT_CALLER_PROC.load(Ordering::Acquire);
            let ok = if reg_st != STATUS_SUCCESS {
                Err("PsSetCreateProcessNotifyRoutine registration failed")
            } else if seen_proc != child2.addr() {
                Err(
                    "process-exit notify callback did not run in the last exiting thread's process context",
                )
            } else {
                Ok(())
            };
            drop(child2_ref);
            (before_h, after_h, ok)
        };
        drop(child_ref);
        drop(parent_ref);
        if before_term_handles != 2 || after_term_handles != 0 {
            return Err("process termination did not close handle table immediately");
        }
        exit_ctx_ok?;

        // 10c. Cut #8: persisted `NtSetInformationThread` / `NtQueryInformationThread`
        //      (`ThreadHideFromDebugger`, `ThreadIdealProcessor`, `ThreadNameInformation`).
        let cur_th = (-2isize) as *mut c_void;
        // SAFETY: testing mismatched length rejection on kernel-mode call.
        let bad_len = unsafe {
            crate::syscall::nt::NtSetInformationThread(
                nk_ntabi::ob::Handle::from_raw(cur_th),
                THREAD_HIDE_FROM_DEBUGGER_CLASS,
                (&raw const before_term_handles).cast(),
                4,
            )
        };
        if bad_len != STATUS_INFO_LENGTH_MISMATCH {
            return Err("ThreadHideFromDebugger with non-zero length did not fail");
        }
        // SAFETY: length 0.
        let st_hide = unsafe {
            crate::syscall::nt::NtSetInformationThread(
                nk_ntabi::ob::Handle::from_raw(cur_th),
                THREAD_HIDE_FROM_DEBUGGER_CLASS,
                core::ptr::null(),
                0,
            )
        };
        let mut hide_out = 0u8;
        // SAFETY: valid kernel buffer.
        let st_qhide = unsafe {
            crate::syscall::nt::NtQueryInformationThread(
                nk_ntabi::ob::Handle::from_raw(cur_th),
                THREAD_HIDE_FROM_DEBUGGER_CLASS,
                (&raw mut hide_out).cast(),
                1,
                core::ptr::null_mut(),
            )
        };
        if st_hide != STATUS_SUCCESS || st_qhide != STATUS_SUCCESS || hide_out != 1 {
            return Err("ThreadHideFromDebugger did not persist");
        }

        let ideal: u32 = 0;
        // SAFETY: valid kernel u32.
        let st_ideal = unsafe {
            crate::syscall::nt::NtSetInformationThread(
                nk_ntabi::ob::Handle::from_raw(cur_th),
                THREAD_IDEAL_PROCESSOR_CLASS,
                (&raw const ideal).cast(),
                4,
            )
        };
        let mut ideal_out = 99u32;
        // SAFETY: valid kernel buffer.
        let st_qideal = unsafe {
            crate::syscall::nt::NtQueryInformationThread(
                nk_ntabi::ob::Handle::from_raw(cur_th),
                THREAD_IDEAL_PROCESSOR_CLASS,
                (&raw mut ideal_out).cast(),
                4,
                core::ptr::null_mut(),
            )
        };
        if st_ideal != STATUS_SUCCESS || st_qideal != STATUS_SUCCESS || ideal_out != 0 {
            return Err("ThreadIdealProcessor did not persist");
        }

        // Class 22 (0x16) = ThreadIoPriority (4-byte u32),
        // class 24 (0x18) = ThreadPagePriority (4-byte u32),
        // class 25 (0x19) = ThreadActualBasePriority (4-byte KPRIORITY),
        // class 30 (0x1E) = ThreadGroupInformation (16-byte GROUP_AFFINITY),
        // class 33 (0x21) = ThreadIdealProcessorEx (4-byte PROCESSOR_NUMBER).
        const THREAD_IO_PRIORITY_CLASS: u32 = 22;
        const THREAD_PAGE_PRIORITY_CLASS: u32 = 24;
        const THREAD_ACTUAL_BASE_PRIORITY_CLASS: u32 = 25;
        const THREAD_GROUP_INFORMATION_CLASS: u32 = 30;
        const THREAD_IDEAL_PROCESSOR_EX_CLASS: u32 = 33;
        let mut orig_io = 99u32;
        let mut io_rl = 0u32;
        // SAFETY: valid 4-byte kernel buffer for ThreadIoPriority.
        let st_qio = unsafe {
            crate::syscall::nt::NtQueryInformationThread(
                nk_ntabi::ob::Handle::from_raw(cur_th),
                THREAD_IO_PRIORITY_CLASS,
                (&raw mut orig_io).cast(),
                4,
                &raw mut io_rl,
            )
        };
        let new_io: u32 = 1;
        // SAFETY: valid 4-byte kernel buffer for ThreadIoPriority set.
        let st_sio = unsafe {
            crate::syscall::nt::NtSetInformationThread(
                nk_ntabi::ob::Handle::from_raw(cur_th),
                THREAD_IO_PRIORITY_CLASS,
                (&raw const new_io).cast(),
                4,
            )
        };
        let mut got_io = 99u32;
        // SAFETY: valid 4-byte kernel buffer verifying updated I/O priority.
        let st_qio2 = unsafe {
            crate::syscall::nt::NtQueryInformationThread(
                nk_ntabi::ob::Handle::from_raw(cur_th),
                THREAD_IO_PRIORITY_CLASS,
                (&raw mut got_io).cast(),
                4,
                core::ptr::null_mut(),
            )
        };
        // SAFETY: restore original I/O priority.
        let st_rio = unsafe {
            crate::syscall::nt::NtSetInformationThread(
                nk_ntabi::ob::Handle::from_raw(cur_th),
                THREAD_IO_PRIORITY_CLASS,
                (&raw const orig_io).cast(),
                4,
            )
        };
        if st_qio != STATUS_SUCCESS
            || io_rl != 4
            || st_sio != STATUS_SUCCESS
            || st_qio2 != STATUS_SUCCESS
            || got_io != new_io
            || st_rio != STATUS_SUCCESS
        {
            return Err("ThreadIoPriority (22) query/set roundtrip failed");
        }
        let mut orig_pg = 99u32;
        let mut pg_rl = 0u32;
        // SAFETY: valid 4-byte kernel buffer for ThreadPagePriority.
        let st_qpg = unsafe {
            crate::syscall::nt::NtQueryInformationThread(
                nk_ntabi::ob::Handle::from_raw(cur_th),
                THREAD_PAGE_PRIORITY_CLASS,
                (&raw mut orig_pg).cast(),
                4,
                &raw mut pg_rl,
            )
        };
        let new_pg: u32 = 3;
        // SAFETY: valid 4-byte kernel buffer for ThreadPagePriority set.
        let st_spg = unsafe {
            crate::syscall::nt::NtSetInformationThread(
                nk_ntabi::ob::Handle::from_raw(cur_th),
                THREAD_PAGE_PRIORITY_CLASS,
                (&raw const new_pg).cast(),
                4,
            )
        };
        let mut got_pg = 99u32;
        // SAFETY: valid 4-byte kernel buffer verifying updated page priority.
        let st_qpg2 = unsafe {
            crate::syscall::nt::NtQueryInformationThread(
                nk_ntabi::ob::Handle::from_raw(cur_th),
                THREAD_PAGE_PRIORITY_CLASS,
                (&raw mut got_pg).cast(),
                4,
                core::ptr::null_mut(),
            )
        };
        // SAFETY: restore original page priority.
        let st_rpg = unsafe {
            crate::syscall::nt::NtSetInformationThread(
                nk_ntabi::ob::Handle::from_raw(cur_th),
                THREAD_PAGE_PRIORITY_CLASS,
                (&raw const orig_pg).cast(),
                4,
            )
        };
        if st_qpg != STATUS_SUCCESS
            || pg_rl != 4
            || st_spg != STATUS_SUCCESS
            || st_qpg2 != STATUS_SUCCESS
            || got_pg != new_pg
            || st_rpg != STATUS_SUCCESS
        {
            return Err("ThreadPagePriority (24) query/set roundtrip failed");
        }
        let mut orig_base = 0i32;
        let mut base_rl = 0u32;
        // SAFETY: valid 4-byte kernel buffer for ThreadActualBasePriority.
        let st_qbase = unsafe {
            crate::syscall::nt::NtQueryInformationThread(
                nk_ntabi::ob::Handle::from_raw(cur_th),
                THREAD_ACTUAL_BASE_PRIORITY_CLASS,
                (&raw mut orig_base).cast(),
                4,
                &raw mut base_rl,
            )
        };
        if st_qbase != STATUS_SUCCESS || base_rl != 4 || orig_base <= 0 {
            return Err("ThreadActualBasePriority (25) query failed");
        }
        let new_base = if orig_base == 9 { 8i32 } else { 9i32 };
        // SAFETY: valid 4-byte kernel buffer for ThreadActualBasePriority set.
        let st_sbase = unsafe {
            crate::syscall::nt::NtSetInformationThread(
                nk_ntabi::ob::Handle::from_raw(cur_th),
                THREAD_ACTUAL_BASE_PRIORITY_CLASS,
                (&raw const new_base).cast(),
                4,
            )
        };
        let mut got_base = 0i32;
        // SAFETY: valid 4-byte kernel buffer verifying updated base priority.
        let st_qbase2 = unsafe {
            crate::syscall::nt::NtQueryInformationThread(
                nk_ntabi::ob::Handle::from_raw(cur_th),
                THREAD_ACTUAL_BASE_PRIORITY_CLASS,
                (&raw mut got_base).cast(),
                4,
                core::ptr::null_mut(),
            )
        };
        // SAFETY: restore original base priority.
        let st_rbase = unsafe {
            crate::syscall::nt::NtSetInformationThread(
                nk_ntabi::ob::Handle::from_raw(cur_th),
                THREAD_ACTUAL_BASE_PRIORITY_CLASS,
                (&raw const orig_base).cast(),
                4,
            )
        };
        if st_sbase != STATUS_SUCCESS
            || st_qbase2 != STATUS_SUCCESS
            || got_base != new_base
            || st_rbase != STATUS_SUCCESS
        {
            return Err("ThreadActualBasePriority (25) set/query roundtrip failed");
        }
        let mut ga = nk_ntabi::interrupt::GROUP_AFFINITY {
            Mask: 0,
            Group: 0,
            Reserved: [0; 3],
        };
        let mut ga_rl = 0u32;
        // SAFETY: valid 16-byte GROUP_AFFINITY kernel buffer for class 30.
        let st_qga = unsafe {
            crate::syscall::nt::NtQueryInformationThread(
                nk_ntabi::ob::Handle::from_raw(cur_th),
                THREAD_GROUP_INFORMATION_CLASS,
                (&raw mut ga).cast(),
                size_of::<nk_ntabi::interrupt::GROUP_AFFINITY>() as u32,
                &raw mut ga_rl,
            )
        };
        // SAFETY: valid 16-byte GROUP_AFFINITY kernel buffer for class 30 set.
        let st_sga = unsafe {
            crate::syscall::nt::NtSetInformationThread(
                nk_ntabi::ob::Handle::from_raw(cur_th),
                THREAD_GROUP_INFORMATION_CLASS,
                (&raw const ga).cast(),
                size_of::<nk_ntabi::interrupt::GROUP_AFFINITY>() as u32,
            )
        };
        if st_qga != STATUS_SUCCESS
            || ga_rl != size_of::<nk_ntabi::interrupt::GROUP_AFFINITY>() as u32
            || ga.Mask == 0
            || st_sga != STATUS_SUCCESS
        {
            return Err("ThreadGroupInformation (30) query/set failed");
        }
        let mut proc_num = [0u8; 4];
        let mut pn_rl = 0u32;
        // SAFETY: valid 4-byte PROCESSOR_NUMBER kernel buffer for class 33.
        let st_qpn = unsafe {
            crate::syscall::nt::NtQueryInformationThread(
                nk_ntabi::ob::Handle::from_raw(cur_th),
                THREAD_IDEAL_PROCESSOR_EX_CLASS,
                proc_num.as_mut_ptr().cast(),
                4,
                &raw mut pn_rl,
            )
        };
        if st_qpn != STATUS_SUCCESS || pn_rl != 4 || proc_num[3] != 0 {
            return Err("ThreadIdealProcessorEx (33) query failed");
        }

        let tname_w: Vec<u16> = "NkHardeningThread".encode_utf16().collect();
        let tname_us = UNICODE_STRING {
            Length: (tname_w.len() * 2) as u16,
            MaximumLength: (tname_w.len() * 2) as u16,
            Buffer: tname_w.as_ptr().cast_mut(),
        };
        // SAFETY: valid kernel `UNICODE_STRING`.
        let st_tname = unsafe {
            crate::syscall::nt::NtSetInformationThread(
                nk_ntabi::ob::Handle::from_raw(cur_th),
                THREAD_NAME_INFORMATION_CLASS,
                (&raw const tname_us).cast(),
                size_of::<UNICODE_STRING>() as u32,
            )
        };
        let mut name_buf = [0u8; 128];
        let mut ret_len = 0u32;
        // SAFETY: valid kernel output buffer.
        let st_qtname = unsafe {
            crate::syscall::nt::NtQueryInformationThread(
                nk_ntabi::ob::Handle::from_raw(cur_th),
                THREAD_NAME_INFORMATION_CLASS,
                name_buf.as_mut_ptr().cast(),
                name_buf.len() as u32,
                &raw mut ret_len,
            )
        };
        // Clear thread name on current system thread so test leaves zero pool delta!
        let empty_us = UNICODE_STRING {
            Length: 0,
            MaximumLength: 0,
            Buffer: core::ptr::null_mut(),
        };
        // SAFETY: clearing thread name back to empty Vec (0 heap bytes).
        let _ = unsafe {
            crate::syscall::nt::NtSetInformationThread(
                nk_ntabi::ob::Handle::from_raw(cur_th),
                THREAD_NAME_INFORMATION_CLASS,
                (&raw const empty_us).cast(),
                size_of::<UNICODE_STRING>() as u32,
            )
        };
        if st_tname != STATUS_SUCCESS || st_qtname != STATUS_SUCCESS {
            return Err("ThreadNameInformation set/query failed");
        }
        // SAFETY: `name_buf` holds `UNICODE_STRING` followed by UTF-16 bytes.
        let got_us = unsafe { name_buf.as_ptr().cast::<UNICODE_STRING>().read_unaligned() };
        if usize::from(got_us.Length) != tname_w.len() * 2 {
            return Err("ThreadNameInformation returned wrong length");
        }
        Ok(())
    }

    /// 11. ALPC hardening: overflowing section size, cross-port section view,
    ///     forged sender MessageId, section handle rights, handle-transfer
    ///     access cap & null-attribute release, and disconnect wakeup.
    pub(super) fn check_alpc_hardening() -> Result<(), &'static str> {
        use nk_ntabi::alpc::*;

        // 1. Create two unrelated anonymous connection ports A and B.
        let mut port_a = nk_ntabi::ob::Handle::NULL;
        let mut port_b = nk_ntabi::ob::Handle::NULL;
        // SAFETY: valid kernel pointers.
        let st_a = unsafe {
            crate::syscall::nt::NtAlpcCreatePort(
                &raw mut port_a,
                core::ptr::null(),
                core::ptr::null(),
            )
        };
        // SAFETY: valid kernel pointers.
        let st_b = unsafe {
            crate::syscall::nt::NtAlpcCreatePort(
                &raw mut port_b,
                core::ptr::null(),
                core::ptr::null(),
            )
        };
        if st_a != STATUS_SUCCESS || st_b != STATUS_SUCCESS {
            if !port_a.is_null() {
                let _ = zw::ZwClose(port_a);
            }
            if !port_b.is_null() {
                let _ = zw::ZwClose(port_b);
            }
            return Err("NtAlpcCreatePort failed");
        }

        let res = (|| -> Result<(), &'static str> {
            // 2. Overflowing & zero section sizes must fail cleanly (no panic).
            let mut sec_h: *mut c_void = core::ptr::null_mut();
            let mut actual: usize = 0;
            // SAFETY: valid kernel pointers.
            let st_max = unsafe {
                crate::syscall::nt::NtAlpcCreatePortSection(
                    port_a,
                    0,
                    nk_ntabi::ob::Handle::NULL,
                    usize::MAX,
                    &raw mut sec_h,
                    &raw mut actual,
                )
            };
            if st_max != STATUS_INVALID_PARAMETER {
                return Err("NtAlpcCreatePortSection accepted usize::MAX");
            }
            // SAFETY: valid kernel pointers.
            let st_zero = unsafe {
                crate::syscall::nt::NtAlpcCreatePortSection(
                    port_a,
                    0,
                    nk_ntabi::ob::Handle::NULL,
                    0,
                    &raw mut sec_h,
                    &raw mut actual,
                )
            };
            if st_zero != STATUS_INVALID_PARAMETER {
                return Err("NtAlpcCreatePortSection accepted size 0");
            }

            // 3. Cross-port section view must be rejected (`port_b` cannot map `port_a`'s section).
            // SAFETY: valid kernel pointers.
            let st_sec = unsafe {
                crate::syscall::nt::NtAlpcCreatePortSection(
                    port_a,
                    0,
                    nk_ntabi::ob::Handle::NULL,
                    4096,
                    &raw mut sec_h,
                    &raw mut actual,
                )
            };
            if st_sec != STATUS_SUCCESS || sec_h.is_null() {
                return Err("NtAlpcCreatePortSection(4096) failed");
            }
            let mut dv = ALPC_DATA_VIEW_ATTR {
                Flags: 0,
                _pad: 0,
                SectionHandle: nk_ntabi::ob::Handle::from_raw(sec_h),
                ViewBase: nk_ntabi::UserVa::NULL,
                ViewSize: 4096,
            };
            // SAFETY: valid kernel pointer.
            let st_cross =
                unsafe { crate::syscall::nt::NtAlpcCreateSectionView(port_b, 0, &raw mut dv) };
            // SAFETY: valid ALPC port section handle.
            let _ = unsafe { crate::syscall::nt::NtAlpcDeletePortSection(port_a, 0, sec_h) };
            if st_cross != STATUS_INVALID_HANDLE {
                return Err("NtAlpcCreateSectionView allowed cross-port section");
            }

            // 4. Forged `MessageId` / `ClientId` must be rejected by all sender queries
            //    with `STATUS_INVALID_MESSAGE`.
            let mut forged: PORT_MESSAGE =
                <PORT_MESSAGE as crate::syscall::pod::FromBytes>::read_from(
                    &[0u8; size_of::<PORT_MESSAGE>()],
                )
                .ok_or("zero PORT_MESSAGE")?;
            forged.MessageId = 0xDEAD_BEEF;
            forged.ClientId.UniqueProcess = nk_ntabi::ob::Handle::from_usize(4);
            forged.ClientId.UniqueThread = nk_ntabi::ob::Handle::from_usize(8);
            // SAFETY: valid kernel pointer.
            if unsafe {
                crate::syscall::nt::NtAlpcImpersonateClientOfPort(port_a, &raw const forged, 0)
            } != nk_ntabi::status::STATUS_INVALID_MESSAGE
            {
                return Err(
                    "NtAlpcImpersonateClientOfPort did not reject forged MessageId with STATUS_INVALID_MESSAGE",
                );
            }
            let mut out_proc = nk_ntabi::ob::Handle::NULL;
            // SAFETY: valid kernel pointers.
            if unsafe {
                crate::syscall::nt::NtAlpcOpenSenderProcess(
                    &raw mut out_proc,
                    port_a,
                    &raw const forged,
                    0,
                    0x0400,
                    core::ptr::null(),
                )
            } != nk_ntabi::status::STATUS_INVALID_MESSAGE
            {
                if !out_proc.is_null() {
                    let _ = zw::ZwClose(out_proc);
                }
                return Err(
                    "NtAlpcOpenSenderProcess did not return STATUS_INVALID_MESSAGE for forged MessageId",
                );
            }
            let mut out_thr = nk_ntabi::ob::Handle::NULL;
            // SAFETY: valid kernel pointers.
            if unsafe {
                crate::syscall::nt::NtAlpcOpenSenderThread(
                    &raw mut out_thr,
                    port_a,
                    &raw const forged,
                    0,
                    0x0040,
                    core::ptr::null(),
                )
            } != nk_ntabi::status::STATUS_INVALID_MESSAGE
            {
                if !out_thr.is_null() {
                    let _ = zw::ZwClose(out_thr);
                }
                return Err(
                    "NtAlpcOpenSenderThread did not return STATUS_INVALID_MESSAGE for forged MessageId",
                );
            }
            let mut sid_buf = [0u8; 16];
            // SAFETY: valid kernel pointers.
            if unsafe {
                crate::syscall::nt::NtAlpcQueryInformationMessage(
                    port_a,
                    &raw const forged,
                    ALPC_MESSAGE_SID_INFORMATION,
                    sid_buf.as_mut_ptr().cast(),
                    sid_buf.len() as u32,
                    core::ptr::null_mut(),
                )
            } != nk_ntabi::status::STATUS_INVALID_MESSAGE
            {
                return Err(
                    "NtAlpcQueryInformationMessage did not return STATUS_INVALID_MESSAGE for forged MessageId",
                );
            }

            // 4b. Delete-unknown-ID status codes, flag masks, and `NtAlpcDeleteSectionView`
            //     per-port ownership (Entry 10 & Entry 11).
            // SAFETY: valid kernel handles and stack buffers.
            unsafe {
                if crate::syscall::nt::NtAlpcDeletePortSection(
                    port_a,
                    0,
                    0x9999_9999usize as *mut core::ffi::c_void,
                ) != STATUS_INVALID_HANDLE
                {
                    return Err(
                        "NtAlpcDeletePortSection unknown id did not return STATUS_INVALID_HANDLE",
                    );
                }
                if crate::syscall::nt::NtAlpcDeletePortSection(
                    port_a,
                    1,
                    core::ptr::without_provenance_mut(1),
                ) != STATUS_INVALID_PARAMETER
                {
                    return Err("NtAlpcDeletePortSection accepted invalid flags");
                }
                if crate::syscall::nt::NtAlpcDeleteSecurityContext(
                    port_a,
                    0,
                    0x9999_9999usize as *mut core::ffi::c_void,
                ) != STATUS_INVALID_HANDLE
                {
                    return Err(
                        "NtAlpcDeleteSecurityContext unknown id did not return STATUS_INVALID_HANDLE",
                    );
                }
                if crate::syscall::nt::NtAlpcRevokeSecurityContext(
                    port_a,
                    0,
                    0x9999_9999usize as *mut core::ffi::c_void,
                ) != STATUS_INVALID_HANDLE
                {
                    return Err(
                        "NtAlpcRevokeSecurityContext unknown id did not return STATUS_INVALID_HANDLE",
                    );
                }
                // Never-allocated reserve id -> STATUS_INVALID_PARAMETER;
                // previously allocated then deleted -> STATUS_INVALID_HANDLE.
                if crate::syscall::nt::NtAlpcDeleteResourceReserve(
                    port_a,
                    0,
                    0x7FFF_FFFFusize as *mut core::ffi::c_void,
                ) != STATUS_INVALID_PARAMETER
                {
                    return Err(
                        "NtAlpcDeleteResourceReserve never-valid id did not return STATUS_INVALID_PARAMETER",
                    );
                }
                let mut res_id: *mut core::ffi::c_void = core::ptr::null_mut();
                if crate::syscall::nt::NtAlpcCreateResourceReserve(port_a, 1, 256, &raw mut res_id)
                    != STATUS_INVALID_PARAMETER
                {
                    return Err("NtAlpcCreateResourceReserve accepted invalid flags");
                }
                if crate::syscall::nt::NtAlpcCreateResourceReserve(port_a, 0, 256, &raw mut res_id)
                    != STATUS_SUCCESS
                {
                    return Err("NtAlpcCreateResourceReserve failed");
                }
                if crate::syscall::nt::NtAlpcDeleteResourceReserve(port_a, 0, res_id)
                    != STATUS_SUCCESS
                {
                    return Err("NtAlpcDeleteResourceReserve failed on live id");
                }
                if crate::syscall::nt::NtAlpcDeleteResourceReserve(port_a, 0, res_id)
                    != STATUS_INVALID_HANDLE
                {
                    return Err(
                        "second NtAlpcDeleteResourceReserve did not return STATUS_INVALID_HANDLE",
                    );
                }
                // Null or unknown view base -> STATUS_INVALID_ADDRESS.
                if crate::syscall::nt::NtAlpcDeleteSectionView(port_a, 0, core::ptr::null_mut())
                    != STATUS_INVALID_ADDRESS
                {
                    return Err(
                        "NtAlpcDeleteSectionView(NULL) did not return STATUS_INVALID_ADDRESS",
                    );
                }
                if crate::syscall::nt::NtAlpcDeleteSectionView(
                    port_a,
                    0,
                    0x10000usize as *mut core::ffi::c_void,
                ) != STATUS_INVALID_ADDRESS
                {
                    return Err(
                        "NtAlpcDeleteSectionView(unknown) did not return STATUS_INVALID_ADDRESS",
                    );
                }
                // `MaxMessageLength` validation (< 0x28 or > 0xFFFF -> STATUS_INVALID_PARAMETER)
                // and `PORT_MESSAGE.TotalLength != DataLength + 40` -> STATUS_INVALID_PARAMETER.
                let mut bad_pa: ALPC_PORT_ATTRIBUTES =
                    <ALPC_PORT_ATTRIBUTES as crate::syscall::pod::FromBytes>::read_from(
                        &[0u8; size_of::<ALPC_PORT_ATTRIBUTES>()],
                    )
                    .ok_or("zero ALPC_PORT_ATTRIBUTES")?;
                let mut tmp_h = nk_ntabi::ob::Handle::NULL;
                for bad_len in [0usize, 0x27, 0x10000] {
                    bad_pa.MaxMessageLength = bad_len;
                    let st_bad = crate::syscall::nt::NtAlpcCreatePort(
                        &raw mut tmp_h,
                        core::ptr::null(),
                        &raw const bad_pa,
                    );
                    if st_bad != STATUS_INVALID_PARAMETER {
                        return Err("NtAlpcCreatePort accepted out-of-range MaxMessageLength");
                    }
                }
                let mut bad_msg = forged;
                bad_msg.MessageId = 0;
                bad_msg.DataLength = 4;
                bad_msg.TotalLength = (size_of::<PORT_MESSAGE>() + 12) as u16; // != 44
                let st_bad_len = crate::syscall::nt::NtAlpcSendWaitReceivePort(
                    port_a,
                    nk_ntabi::alpc::ALPC_MSGFLG_RELEASE_MESSAGE,
                    &raw mut bad_msg,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null(),
                );
                if st_bad_len != STATUS_INVALID_PARAMETER {
                    return Err(
                        "NtAlpcSendWaitReceivePort accepted TotalLength != DataLength + 40",
                    );
                }
            }

            // 5. `NtAlpcDisconnectPort` marks the port disconnected without
            //    failing receives immediately (a second call fails with
            //    `STATUS_PORT_DISCONNECTED`, invalid flags fail with
            //    `STATUS_INVALID_PARAMETER`, and a receive waits until timeout).
            if crate::syscall::nt::NtAlpcDisconnectPort(port_b, 0x2) != STATUS_INVALID_PARAMETER {
                return Err("NtAlpcDisconnectPort accepted invalid flag bit");
            }
            if crate::syscall::nt::NtAlpcDisconnectPort(port_b, 0) != STATUS_SUCCESS {
                return Err("NtAlpcDisconnectPort failed");
            }
            if crate::syscall::nt::NtAlpcDisconnectPort(port_b, 0) != STATUS_PORT_DISCONNECTED {
                return Err("second NtAlpcDisconnectPort did not return STATUS_PORT_DISCONNECTED");
            }
            let mut rmsg: PORT_MESSAGE =
                <PORT_MESSAGE as crate::syscall::pod::FromBytes>::read_from(
                    &[0u8; size_of::<PORT_MESSAGE>()],
                )
                .ok_or("zero PORT_MESSAGE")?;
            let mut rlen = size_of::<PORT_MESSAGE>();
            let short_to: i64 = -10_000; // 1 ms
            // SAFETY: valid kernel pointers.
            let st_disc = unsafe {
                crate::syscall::nt::NtAlpcSendWaitReceivePort(
                    port_b,
                    0,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    &raw mut rmsg,
                    &raw mut rlen,
                    core::ptr::null_mut(),
                    &raw const short_to,
                )
            };
            if st_disc != STATUS_TIMEOUT {
                return Err("receive on disconnected ALPC port did not wait/timeout");
            }

            // 5b. Async connection: pre-accept send returns
            //     `STATUS_LPC_REQUESTS_NOT_ALLOWED`; after refusal both send
            //     and receive return `STATUS_PORT_CONNECTION_REFUSED`.
            {
                let name_buf: alloc::vec::Vec<u16> = "\\NkAlpcAsyncRef"
                    .encode_utf16()
                    .chain(core::iter::once(0))
                    .collect();
                let name_bytes = ((name_buf.len() - 1) * 2) as u16;
                let port_name = nk_ntabi::io::UNICODE_STRING {
                    Length: name_bytes,
                    MaximumLength: (name_buf.len() * 2) as u16,
                    Buffer: name_buf.as_ptr().cast_mut(),
                };
                let oa = OBJECT_ATTRIBUTES {
                    Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                    RootDirectory: core::ptr::null_mut(),
                    ObjectName: &raw const port_name,
                    Attributes: nk_ntabi::ob::OBJ_CASE_INSENSITIVE
                        | nk_ntabi::ob::OBJ_KERNEL_HANDLE,
                    SecurityDescriptor: core::ptr::null_mut(),
                    SecurityQualityOfService: core::ptr::null_mut(),
                };
                let mut conn_r = nk_ntabi::ob::Handle::NULL;
                // SAFETY: valid stack pointers.
                if unsafe {
                    crate::syscall::nt::NtAlpcCreatePort(
                        &raw mut conn_r,
                        &raw const oa,
                        core::ptr::null(),
                    )
                } != STATUS_SUCCESS
                {
                    return Err("async refusal: NtAlpcCreatePort failed");
                }
                let mut cli_r = nk_ntabi::ob::Handle::NULL;
                // SAFETY: valid stack pointers.
                let st_conn = unsafe {
                    crate::syscall::nt::NtAlpcConnectPort(
                        &raw mut cli_r,
                        &raw const port_name,
                        core::ptr::null(),
                        core::ptr::null(),
                        0,
                        core::ptr::null(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null(),
                    )
                };
                if st_conn != STATUS_SUCCESS {
                    let _ = crate::syscall::nt::NtClose(conn_r);
                    return Err("async refusal: NtAlpcConnectPort failed");
                }
                let mut sm = rmsg;
                sm.TotalLength = size_of::<PORT_MESSAGE>() as u16;
                // SAFETY: valid stack pointer.
                let st_pre = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        cli_r,
                        0,
                        &raw mut sm,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null(),
                    )
                };
                if st_pre != nk_ntabi::status::STATUS_LPC_REQUESTS_NOT_ALLOWED {
                    let _ = crate::syscall::nt::NtClose(cli_r);
                    let _ = crate::syscall::nt::NtClose(conn_r);
                    return Err("pre-accept send did not return STATUS_LPC_REQUESTS_NOT_ALLOWED");
                }
                let mut req = rmsg;
                let mut req_len = size_of::<PORT_MESSAGE>();
                // SAFETY: valid stack pointers.
                let st_rc = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        conn_r,
                        0,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        &raw mut req,
                        &raw mut req_len,
                        core::ptr::null_mut(),
                        &raw const short_to,
                    )
                };
                if st_rc != STATUS_SUCCESS {
                    let _ = crate::syscall::nt::NtClose(cli_r);
                    let _ = crate::syscall::nt::NtClose(conn_r);
                    return Err("async refusal: server did not receive connect request");
                }
                let mut dummy_srv = nk_ntabi::ob::Handle::NULL;
                // SAFETY: valid stack pointers.
                let st_ref = unsafe {
                    crate::syscall::nt::NtAlpcAcceptConnectPort(
                        &raw mut dummy_srv,
                        conn_r,
                        0,
                        core::ptr::null(),
                        core::ptr::null(),
                        core::ptr::null_mut(),
                        &raw mut req,
                        core::ptr::null_mut(),
                        0,
                    )
                };
                if st_ref != STATUS_SUCCESS {
                    let _ = crate::syscall::nt::NtClose(cli_r);
                    let _ = crate::syscall::nt::NtClose(conn_r);
                    return Err("async refusal: NtAlpcAcceptConnectPort(0) failed");
                }
                let mut after_r = rmsg;
                let mut after_len = size_of::<PORT_MESSAGE>();
                // SAFETY: valid stack pointers.
                let st_after_recv = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        cli_r,
                        0,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        &raw mut after_r,
                        &raw mut after_len,
                        core::ptr::null_mut(),
                        &raw const short_to,
                    )
                };
                // SAFETY: valid stack pointer.
                let st_after_send = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        cli_r,
                        0,
                        &raw mut sm,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null(),
                    )
                };
                let _ = crate::syscall::nt::NtClose(cli_r);
                let _ = crate::syscall::nt::NtClose(conn_r);
                if st_after_recv != nk_ntabi::status::STATUS_PORT_CONNECTION_REFUSED
                    || st_after_send != nk_ntabi::status::STATUS_PORT_CONNECTION_REFUSED
                {
                    return Err(
                        "refused async connect did not return STATUS_PORT_CONNECTION_REFUSED",
                    );
                }
            }

            // 6. UserMode section handle access check: wrapping a section handle
            //    without `SECTION_MAP_READ` must fail with `STATUS_ACCESS_DENIED`.
            with_attached_proc(b"alpc-hard", |_proc| {
                let ubuf = alloc_user_buf(4096)?;
                let uport_ptr = ubuf.cast::<nk_ntabi::ob::Handle>();
                let st_up = as_user_mode(|| {
                    // SAFETY: `uport_ptr` is mapped user memory.
                    unsafe {
                        crate::syscall::nt::NtAlpcCreatePort(
                            uport_ptr,
                            core::ptr::null(),
                            core::ptr::null(),
                        )
                    }
                });
                if st_up != STATUS_SUCCESS {
                    return Err("UserMode NtAlpcCreatePort failed");
                }
                // SAFETY: `uport_ptr` was written by `NtAlpcCreatePort`.
                let uport = unsafe { *uport_ptr };
                // UserMode must reject `ALPC_PORFLG_SYSTEM_PROCESS` (bit 20) and
                // `NtAlpcDeleteSectionView` must refuse non-ALPC user bases (`ubuf`).
                // SAFETY: `ubuf + 128` holds an `ALPC_PORT_ATTRIBUTES` inside mapped user page.
                let st_sysflg = unsafe {
                    let upa = ubuf.add(128).cast::<ALPC_PORT_ATTRIBUTES>();
                    core::ptr::write_bytes(upa, 0, 1);
                    (*upa).Flags = nk_ntabi::alpc::ALPC_PORFLG_SYSTEM_PROCESS;
                    (*upa).MaxMessageLength = 256;
                    let up_tmp = ubuf.add(256).cast::<nk_ntabi::ob::Handle>();
                    as_user_mode(|| {
                        crate::syscall::nt::NtAlpcCreatePort(up_tmp, core::ptr::null(), upa)
                    })
                };
                if st_sysflg != STATUS_INVALID_PARAMETER {
                    let _ = as_user_mode(|| crate::syscall::nt::NtClose(uport));
                    return Err("UserMode NtAlpcCreatePort accepted ALPC_PORFLG_SYSTEM_PROCESS");
                }
                // SAFETY: `ubuf` is mapped user memory; `uport` is a valid user port handle.
                let st_non_alpc_view = as_user_mode(|| unsafe {
                    crate::syscall::nt::NtAlpcDeleteSectionView(uport, 0, ubuf.cast())
                });
                if st_non_alpc_view != STATUS_INVALID_ADDRESS {
                    let _ = as_user_mode(|| crate::syscall::nt::NtClose(uport));
                    return Err("NtAlpcDeleteSectionView accepted non-ALPC user mapping base");
                }

                let sec_obj =
                    crate::memory::view::create_pagefile_section(4096, PAGE_READWRITE, true)
                        .map_err(|_| "create_pagefile_section failed")?;
                // Open user handle with only `SECTION_QUERY` (0x0001), no `SECTION_MAP_READ`.
                // SAFETY: `sec_obj` is live.
                let ro_h = unsafe {
                    handle::open_with(
                        sec_obj.as_ptr().cast(),
                        0x0001,
                        crate::lib::object::handles::Attributes::default(),
                        false,
                    )
                }
                .map_err(|_| "open limited section handle failed")?;

                // SAFETY: user memory within `ubuf`.
                let sec_out = unsafe { ubuf.add(64).cast::<*mut c_void>() };
                let st_deny = as_user_mode(|| {
                    // SAFETY: `sec_out` is mapped user memory.
                    unsafe {
                        crate::syscall::nt::NtAlpcCreatePortSection(
                            uport,
                            0,
                            nk_ntabi::ob::Handle::from_u64(ro_h),
                            4096,
                            sec_out,
                            core::ptr::null_mut(),
                        )
                    }
                });
                let _ = handle::close_for(ro_h, &crate::syscall::capture::Requestor::user());
                if st_deny != STATUS_ACCESS_DENIED {
                    let _ = handle::close_for(
                        uport.as_u64(),
                        &crate::syscall::capture::Requestor::user(),
                    );
                    return Err(
                        "NtAlpcCreatePortSection accepted section without SECTION_MAP_READ",
                    );
                }

                // 7. `ref_port` requires `PORT_CONNECT`: a handle to the
                //    same ALPC port with `granted = 0` must be denied in UserMode.
                let (uport_ob, _) = handle::reference_for(
                    uport.as_u64(),
                    Some(&object::ALPC_PORT_TYPE),
                    0,
                    &crate::syscall::capture::Requestor::user(),
                )
                .map_err(|_| "ref uport failed")?;
                let no_access_port = uport_ob
                    .open_handle_with_reason(
                        0,
                        crate::lib::object::handles::Attributes::default(),
                        false,
                        1,
                    )
                    .map_err(|_| "open zero-access port handle failed")?;
                let st_no_port = as_user_mode(|| {
                    crate::syscall::nt::NtAlpcDisconnectPort(
                        nk_ntabi::ob::Handle::from_u64(no_access_port),
                        0,
                    )
                });
                let _ =
                    handle::close_for(no_access_port, &crate::syscall::capture::Requestor::user());
                if st_no_port != STATUS_ACCESS_DENIED {
                    let _ = handle::close_for(
                        uport.as_u64(),
                        &crate::syscall::capture::Requestor::user(),
                    );
                    return Err("NtAlpcDisconnectPort accepted port handle without PORT_CONNECT");
                }

                // 8. `NtAlpcSetInformation(ALPC_ASSOCIATE_COMPLETION_PORT_INFORMATION)`
                //    requires `IO_COMPLETION_MODIFY_STATE`.
                let mut iocp_k = nk_ntabi::ob::Handle::NULL;
                // SAFETY: kernel-mode IOCP creation.
                let st_iocp = unsafe {
                    crate::syscall::nt::NtCreateIoCompletion(
                        &raw mut iocp_k,
                        0x001F_0003,
                        core::ptr::null(),
                        1,
                    )
                };
                if st_iocp != STATUS_SUCCESS {
                    let _ = handle::close_for(
                        uport.as_u64(),
                        &crate::syscall::capture::Requestor::user(),
                    );
                    return Err("NtCreateIoCompletion failed in ALPC hardening test");
                }
                let iocp_ob = handle::reference(iocp_k.as_u64(), Some(&object::IO_COMPLETION_TYPE));
                let _ = handle::close(iocp_k.as_u64());
                let iocp_ob = iocp_ob.map_err(|_| "ref iocp failed")?;
                // Open user handle with only `IO_COMPLETION_QUERY_STATE` (0x1), no `MODIFY_STATE` (0x2).
                let ro_iocp = iocp_ob
                    .open_handle_with_reason(
                        crate::io::completion::IO_COMPLETION_QUERY_STATE,
                        crate::lib::object::handles::Attributes::default(),
                        false,
                        1,
                    )
                    .map_err(|_| "open query-only iocp handle failed")?;
                // SAFETY: mapped user memory within `ubuf`.
                let assoc_ptr =
                    unsafe { ubuf.add(128).cast::<ALPC_PORT_ASSOCIATE_COMPLETION_PORT>() };
                // SAFETY: mapped user memory.
                unsafe {
                    assoc_ptr.write(ALPC_PORT_ASSOCIATE_COMPLETION_PORT {
                        CompletionKey: core::ptr::without_provenance_mut(0x55),
                        CompletionPort: ro_iocp as *mut c_void,
                    });
                }
                let st_iocp_deny = as_user_mode(|| {
                    // SAFETY: `assoc_ptr` is mapped user memory.
                    unsafe {
                        crate::syscall::nt::NtAlpcSetInformation(
                            uport,
                            ALPC_ASSOCIATE_COMPLETION_PORT_INFORMATION,
                            assoc_ptr.cast(),
                            size_of::<ALPC_PORT_ASSOCIATE_COMPLETION_PORT>() as u32,
                        )
                    }
                });
                let _ = handle::close_for(ro_iocp, &crate::syscall::capture::Requestor::user());
                let _ =
                    handle::close_for(uport.as_u64(), &crate::syscall::capture::Requestor::user());
                if st_iocp_deny != STATUS_ACCESS_DENIED {
                    return Err(
                        "NtAlpcSetInformation accepted IOCP without IO_COMPLETION_MODIFY_STATE",
                    );
                }
                Ok(())
            })??;

            // 9. ALPC impersonation-level escalation guard, `ALPC_TOKEN_ATTR`,
            //    `ModifiedId` query, foreign-port `STATUS_ACCESS_DENIED`, and
            //    `NtAlpcOpenSenderProcess` `OBJECT_ATTRIBUTES` enforcement.
            {
                let pname: Vec<u16> = "\\NkAlpcImpCapTest".encode_utf16().collect();
                let pus = UNICODE_STRING {
                    Length: (pname.len() * 2) as u16,
                    MaximumLength: (pname.len() * 2) as u16,
                    Buffer: pname.as_ptr().cast_mut(),
                };
                let poa = OBJECT_ATTRIBUTES {
                    Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                    RootDirectory: core::ptr::null_mut(),
                    ObjectName: &raw const pus,
                    Attributes: 0,
                    SecurityDescriptor: core::ptr::null_mut(),
                    SecurityQualityOfService: core::ptr::null_mut(),
                };
                let mut srv_pa: ALPC_PORT_ATTRIBUTES =
                    <ALPC_PORT_ATTRIBUTES as crate::syscall::pod::FromBytes>::read_from(
                        &[0u8; size_of::<ALPC_PORT_ATTRIBUTES>()],
                    )
                    .ok_or("zero ALPC_PORT_ATTRIBUTES")?;
                srv_pa.Flags = nk_ntabi::alpc::ALPC_PORFLG_ALLOW_IMPERSONATION;
                srv_pa.MaxMessageLength = 256;
                let mut srv_port = nk_ntabi::ob::Handle::NULL;
                // SAFETY: kernel-mode pointers.
                let st_sp = unsafe {
                    crate::syscall::nt::NtAlpcCreatePort(
                        &raw mut srv_port,
                        &raw const poa,
                        &raw const srv_pa,
                    )
                };
                if st_sp != STATUS_SUCCESS {
                    return Err("NtAlpcCreatePort(\\NkAlpcImpCapTest) failed");
                }
                // Impersonate at `SecurityIdentification` (1) before async connect.
                let cur_thr = crate::kcore::thread::CurrentThread::current().ptr();
                // SAFETY: `cur_thr` and System primary token are live.
                let st_imp_set = unsafe {
                    let sys_tok = crate::process::exports::PsReferencePrimaryToken(
                        crate::process::process::system().cast(),
                    );
                    let st = crate::security::exports::PsImpersonateClient(
                        cur_thr, sys_tok, 0, 0, 1, // SecurityIdentification
                    );
                    object::dereference(sys_tok.cast());
                    st
                };
                if st_imp_set != STATUS_SUCCESS {
                    let _ = zw::ZwClose(srv_port);
                    return Err("PsImpersonateClient(Identification) failed");
                }
                // Request `SecurityImpersonation` (2) in `ALPC_PORT_ATTRIBUTES.SecurityQos`.
                let mut pa: ALPC_PORT_ATTRIBUTES =
                    <ALPC_PORT_ATTRIBUTES as crate::syscall::pod::FromBytes>::read_from(
                        &[0u8; size_of::<ALPC_PORT_ATTRIBUTES>()],
                    )
                    .ok_or("zero ALPC_PORT_ATTRIBUTES")?;
                pa.SecurityQos.Length =
                    size_of::<nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE>() as u32;
                pa.SecurityQos.ImpersonationLevel = crate::lib::alpc::SECURITY_IMPERSONATION;
                pa.MaxMessageLength = 256;
                let mut cli_port = nk_ntabi::ob::Handle::NULL;
                // SAFETY: kernel-mode async connect (flags = 0 -> no SYNC_REQUEST).
                let st_conn = unsafe {
                    crate::syscall::nt::NtAlpcConnectPort(
                        &raw mut cli_port,
                        &raw const pus,
                        core::ptr::null(),
                        &raw const pa,
                        0,
                        core::ptr::null(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null(),
                    )
                };
                crate::security::exports::PsRevertToSelf();
                let mut imp_ok = false;
                let mut tok_attr_ok = false;
                let mut mod_id_ok = false;
                let mut foreign_denied = false;
                let mut oa_check_ok = false;
                if st_conn == STATUS_SUCCESS {
                    #[repr(C)]
                    struct RecvTokAttrBuf {
                        hdr: nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES,
                        tok: nk_ntabi::alpc::ALPC_TOKEN_ATTR,
                    }
                    let mut r_tok_buf = RecvTokAttrBuf {
                        hdr: nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES {
                            AllocatedAttributes: nk_ntabi::alpc::ALPC_MESSAGE_TOKEN_ATTRIBUTE,
                            ValidAttributes: 0,
                        },
                        tok: nk_ntabi::alpc::ALPC_TOKEN_ATTR {
                            TokenId: 0,
                            AuthenticationId: 0,
                            ModifiedId: 0,
                        },
                    };
                    let mut req_msg: PORT_MESSAGE =
                        <PORT_MESSAGE as crate::syscall::pod::FromBytes>::read_from(
                            &[0u8; size_of::<PORT_MESSAGE>()],
                        )
                        .ok_or("zero PORT_MESSAGE")?;
                    let mut rlen = size_of::<PORT_MESSAGE>();
                    let zero_to = 0i64;
                    // SAFETY: kernel-mode receive + token attribute + impersonate.
                    let st_rcv = unsafe {
                        crate::syscall::nt::NtAlpcSendWaitReceivePort(
                            srv_port,
                            0,
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                            &raw mut req_msg,
                            &raw mut rlen,
                            &raw mut r_tok_buf.hdr,
                            &raw const zero_to,
                        )
                    };
                    if st_rcv == STATUS_SUCCESS {
                        // Without `ALPC_MESSAGE_SECURITY_ATTRIBUTE`, Windows 10
                        // leaves `ALPC_MESSAGE_TOKEN_ATTRIBUTE` unset.
                        let no_tok_without_sec = (r_tok_buf.hdr.ValidAttributes
                            & nk_ntabi::alpc::ALPC_MESSAGE_TOKEN_ATTRIBUTE)
                            == 0;
                        let mut q_mod_id = 0u64;
                        let mut q_ret = 0u32;
                        // SAFETY: kernel stack pointers.
                        let st_qmod = unsafe {
                            crate::syscall::nt::NtAlpcQueryInformationMessage(
                                srv_port,
                                &raw const req_msg,
                                nk_ntabi::alpc::ALPC_MESSAGE_TOKEN_MODIFIED_ID_INFORMATION,
                                (&raw mut q_mod_id).cast(),
                                8,
                                &raw mut q_ret,
                            )
                        };
                        mod_id_ok = st_qmod == STATUS_SUCCESS && q_ret == 8 && q_mod_id != 0;
                        // Foreign port (`port_a`) querying `srv_port`'s message -> STATUS_ACCESS_DENIED.
                        // SAFETY: kernel stack pointers.
                        let st_foreign = unsafe {
                            crate::syscall::nt::NtAlpcQueryInformationMessage(
                                port_a,
                                &raw const req_msg,
                                nk_ntabi::alpc::ALPC_MESSAGE_TOKEN_MODIFIED_ID_INFORMATION,
                                (&raw mut q_mod_id).cast(),
                                8,
                                &raw mut q_ret,
                            )
                        };
                        foreign_denied = st_foreign == STATUS_ACCESS_DENIED;
                        // `NtAlpcOpenSenderProcess` rejects named `OBJECT_ATTRIBUTES`
                        // with `STATUS_INVALID_PARAMETER`.
                        let mut bad_p = nk_ntabi::ob::Handle::NULL;
                        // SAFETY: kernel stack pointers.
                        let st_bad_oa = unsafe {
                            crate::syscall::nt::NtAlpcOpenSenderProcess(
                                &raw mut bad_p,
                                srv_port,
                                &raw const req_msg,
                                0,
                                0x0400,
                                &raw const poa,
                            )
                        };
                        if !bad_p.is_null() {
                            let _ = zw::ZwClose(bad_p);
                        }
                        oa_check_ok = st_bad_oa == STATUS_INVALID_PARAMETER;
                        // SAFETY: kernel-mode impersonate.
                        let st_imp = unsafe {
                            crate::syscall::nt::NtAlpcImpersonateClientOfPort(
                                srv_port,
                                &raw const req_msg,
                                0,
                            )
                        };
                        if st_imp == STATUS_SUCCESS {
                            if let Some(worn) = crate::security::impersonate::reference(
                                &crate::kcore::thread::CurrentThread::current(),
                            ) {
                                imp_ok = worn.level <= 1;
                            }
                            crate::security::exports::PsRevertToSelf();
                        }
                        // Accept the connection and send a message carrying
                        // `ALPC_MESSAGE_SECURITY_ATTRIBUTE` (`NtAlpcCreateSecurityContext`):
                        // Windows 10 populates `ALPC_TOKEN_ATTR` with live IDs.
                        let mut comm_port = nk_ntabi::ob::Handle::NULL;
                        // SAFETY: kernel stack pointers.
                        let st_acc = unsafe {
                            crate::syscall::nt::NtAlpcAcceptConnectPort(
                                &raw mut comm_port,
                                srv_port,
                                0,
                                core::ptr::null(),
                                core::ptr::null(),
                                core::ptr::null_mut(),
                                &raw const req_msg,
                                core::ptr::null_mut(),
                                1,
                            )
                        };
                        if st_acc == STATUS_SUCCESS {
                            let qos = nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE {
                                Length: size_of::<nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE>()
                                    as u32,
                                ImpersonationLevel: crate::lib::alpc::SECURITY_IMPERSONATION,
                                ContextTrackingMode: 0,
                                EffectiveOnly: 0,
                            };
                            #[repr(C)]
                            struct SendSecAttrBuf {
                                hdr: nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES,
                                sec: nk_ntabi::alpc::ALPC_SECURITY_ATTR,
                            }
                            let mut s_sec_buf = SendSecAttrBuf {
                                hdr: nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES {
                                    AllocatedAttributes:
                                        nk_ntabi::alpc::ALPC_MESSAGE_SECURITY_ATTRIBUTE,
                                    ValidAttributes:
                                        nk_ntabi::alpc::ALPC_MESSAGE_SECURITY_ATTRIBUTE,
                                },
                                sec: nk_ntabi::alpc::ALPC_SECURITY_ATTR {
                                    Flags: 0,
                                    _pad: 0,
                                    QoS: nk_ntabi::user::UserVa::from_usize(
                                        (&raw const qos).addr(),
                                    ),
                                    ContextHandle: 0,
                                },
                            };
                            // SAFETY: kernel stack pointers.
                            let st_sc = unsafe {
                                crate::syscall::nt::NtAlpcCreateSecurityContext(
                                    cli_port,
                                    0,
                                    &raw mut s_sec_buf.sec,
                                )
                            };
                            let mut smsg: PORT_MESSAGE =
                                <PORT_MESSAGE as crate::syscall::pod::FromBytes>::read_from(
                                    &[0u8; size_of::<PORT_MESSAGE>()],
                                )
                                .ok_or("zero PORT_MESSAGE")?;
                            smsg.TotalLength = size_of::<PORT_MESSAGE>() as u16;
                            // SAFETY: kernel stack pointers.
                            let st_snd = unsafe {
                                crate::syscall::nt::NtAlpcSendWaitReceivePort(
                                    cli_port,
                                    nk_ntabi::alpc::ALPC_MSGFLG_RELEASE_MESSAGE,
                                    &raw mut smsg,
                                    &raw mut s_sec_buf.hdr,
                                    core::ptr::null_mut(),
                                    core::ptr::null_mut(),
                                    core::ptr::null_mut(),
                                    core::ptr::null(),
                                )
                            };
                            r_tok_buf.hdr.ValidAttributes = 0;
                            r_tok_buf.tok = nk_ntabi::alpc::ALPC_TOKEN_ATTR {
                                TokenId: 0,
                                AuthenticationId: 0,
                                ModifiedId: 0,
                            };
                            rlen = size_of::<PORT_MESSAGE>();
                            // SAFETY: kernel stack pointers.
                            let st_rcv2 = unsafe {
                                crate::syscall::nt::NtAlpcSendWaitReceivePort(
                                    srv_port,
                                    0,
                                    core::ptr::null_mut(),
                                    core::ptr::null_mut(),
                                    &raw mut req_msg,
                                    &raw mut rlen,
                                    &raw mut r_tok_buf.hdr,
                                    &raw const zero_to,
                                )
                            };
                            let mut q_mod2 = 0u64;
                            // SAFETY: kernel stack pointers.
                            let st_qm2 = unsafe {
                                crate::syscall::nt::NtAlpcQueryInformationMessage(
                                    srv_port,
                                    &raw const req_msg,
                                    nk_ntabi::alpc::ALPC_MESSAGE_TOKEN_MODIFIED_ID_INFORMATION,
                                    (&raw mut q_mod2).cast(),
                                    8,
                                    &raw mut q_ret,
                                )
                            };
                            tok_attr_ok = no_tok_without_sec
                                && st_sc == STATUS_SUCCESS
                                && st_snd == STATUS_SUCCESS
                                && st_rcv2 == STATUS_SUCCESS
                                && st_qm2 == STATUS_SUCCESS
                                && (r_tok_buf.hdr.ValidAttributes
                                    & nk_ntabi::alpc::ALPC_MESSAGE_TOKEN_ATTRIBUTE)
                                    != 0
                                && r_tok_buf.tok.TokenId != 0
                                && r_tok_buf.tok.ModifiedId == q_mod2.cast_signed();
                            let _ = zw::ZwClose(comm_port);
                        }
                    }
                    let _ = zw::ZwClose(cli_port);
                }
                let _ = zw::ZwClose(srv_port);
                if !tok_attr_ok {
                    return Err("ALPC receive did not populate ALPC_TOKEN_ATTR");
                }
                if !mod_id_ok {
                    return Err("NtAlpcQueryInformationMessage(ModifiedId) did not match token");
                }
                if !foreign_denied {
                    return Err(
                        "NtAlpcQueryInformationMessage on foreign port did not return STATUS_ACCESS_DENIED",
                    );
                }
                if !oa_check_ok {
                    return Err("NtAlpcOpenSenderProcess did not validate OBJECT_ATTRIBUTES");
                }
                if !imp_ok {
                    return Err(
                        "NtAlpcImpersonateClientOfPort escalated SecurityIdentification sender",
                    );
                }
            }

            // 9b. Without `ALPC_PORFLG_ALLOW_IMPERSONATION`, a plain message
            //     fails `NtAlpcImpersonateClientOfPort` with `STATUS_ACCESS_DENIED`,
            //     while a message carrying `ALPC_MESSAGE_SECURITY_ATTRIBUTE` succeeds.
            {
                let pname2: Vec<u16> = "\\NkAlpcNoImpTest".encode_utf16().collect();
                let pus2 = UNICODE_STRING {
                    Length: (pname2.len() * 2) as u16,
                    MaximumLength: (pname2.len() * 2) as u16,
                    Buffer: pname2.as_ptr().cast_mut(),
                };
                let poa2 = OBJECT_ATTRIBUTES {
                    Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                    RootDirectory: core::ptr::null_mut(),
                    ObjectName: &raw const pus2,
                    Attributes: 0,
                    SecurityDescriptor: core::ptr::null_mut(),
                    SecurityQualityOfService: core::ptr::null_mut(),
                };
                let mut sp2 = nk_ntabi::ob::Handle::NULL;
                let mut cp2 = nk_ntabi::ob::Handle::NULL;
                let mut comm2 = nk_ntabi::ob::Handle::NULL;
                // SAFETY: kernel stack pointers.
                let st_c = unsafe {
                    crate::syscall::nt::NtAlpcCreatePort(
                        &raw mut sp2,
                        &raw const poa2,
                        core::ptr::null(),
                    )
                };
                // SAFETY: kernel stack pointers.
                let st_cn = unsafe {
                    crate::syscall::nt::NtAlpcConnectPort(
                        &raw mut cp2,
                        &raw const pus2,
                        core::ptr::null(),
                        core::ptr::null(),
                        0,
                        core::ptr::null(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null(),
                    )
                };
                let mut rmsg: PORT_MESSAGE =
                    <PORT_MESSAGE as crate::syscall::pod::FromBytes>::read_from(
                        &[0u8; size_of::<PORT_MESSAGE>()],
                    )
                    .ok_or("zero PORT_MESSAGE")?;
                let mut rlen = size_of::<PORT_MESSAGE>();
                let zero_to = 0i64;
                // SAFETY: kernel stack pointers.
                let st_r1 = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        sp2,
                        0,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        &raw mut rmsg,
                        &raw mut rlen,
                        core::ptr::null_mut(),
                        &raw const zero_to,
                    )
                };
                // SAFETY: kernel stack pointers.
                let st_imp_denied = unsafe {
                    crate::syscall::nt::NtAlpcImpersonateClientOfPort(sp2, &raw const rmsg, 0)
                };
                // SAFETY: kernel stack pointers.
                let st_acc = unsafe {
                    crate::syscall::nt::NtAlpcAcceptConnectPort(
                        &raw mut comm2,
                        sp2,
                        0,
                        core::ptr::null(),
                        core::ptr::null(),
                        core::ptr::null_mut(),
                        &raw const rmsg,
                        core::ptr::null_mut(),
                        1,
                    )
                };
                let qos = nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE {
                    Length: size_of::<nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE>() as u32,
                    ImpersonationLevel: crate::lib::alpc::SECURITY_IMPERSONATION,
                    ContextTrackingMode: 0,
                    EffectiveOnly: 0,
                };
                #[repr(C)]
                struct SendSecBuf {
                    hdr: nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES,
                    sec: nk_ntabi::alpc::ALPC_SECURITY_ATTR,
                }
                let mut sb = SendSecBuf {
                    hdr: nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES {
                        AllocatedAttributes: nk_ntabi::alpc::ALPC_MESSAGE_SECURITY_ATTRIBUTE,
                        ValidAttributes: nk_ntabi::alpc::ALPC_MESSAGE_SECURITY_ATTRIBUTE,
                    },
                    sec: nk_ntabi::alpc::ALPC_SECURITY_ATTR {
                        Flags: 0,
                        _pad: 0,
                        QoS: nk_ntabi::user::UserVa::from_usize((&raw const qos).addr()),
                        ContextHandle: 0,
                    },
                };
                // SAFETY: kernel stack pointers.
                let st_sc = unsafe {
                    crate::syscall::nt::NtAlpcCreateSecurityContext(cp2, 0, &raw mut sb.sec)
                };
                let mut smsg: PORT_MESSAGE =
                    <PORT_MESSAGE as crate::syscall::pod::FromBytes>::read_from(
                        &[0u8; size_of::<PORT_MESSAGE>()],
                    )
                    .ok_or("zero PORT_MESSAGE")?;
                smsg.TotalLength = size_of::<PORT_MESSAGE>() as u16;
                // SAFETY: kernel stack pointers.
                let st_s2 = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        cp2,
                        nk_ntabi::alpc::ALPC_MSGFLG_RELEASE_MESSAGE,
                        &raw mut smsg,
                        &raw mut sb.hdr,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null(),
                    )
                };
                rlen = size_of::<PORT_MESSAGE>();
                // SAFETY: kernel stack pointers.
                let st_r2 = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        sp2,
                        0,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        &raw mut rmsg,
                        &raw mut rlen,
                        core::ptr::null_mut(),
                        &raw const zero_to,
                    )
                };
                // SAFETY: kernel stack pointers.
                let st_imp_ok = unsafe {
                    crate::syscall::nt::NtAlpcImpersonateClientOfPort(comm2, &raw const rmsg, 0)
                };
                if st_imp_ok == STATUS_SUCCESS {
                    crate::security::exports::PsRevertToSelf();
                }
                if !comm2.is_null() {
                    let _ = zw::ZwClose(comm2);
                }
                if !cp2.is_null() {
                    let _ = zw::ZwClose(cp2);
                }
                if !sp2.is_null() {
                    let _ = zw::ZwClose(sp2);
                }
                if st_c != STATUS_SUCCESS
                    || st_cn != STATUS_SUCCESS
                    || st_r1 != STATUS_SUCCESS
                    || st_imp_denied != STATUS_ACCESS_DENIED
                    || st_acc != STATUS_SUCCESS
                    || st_sc != STATUS_SUCCESS
                    || st_s2 != STATUS_SUCCESS
                    || st_r2 != STATUS_SUCCESS
                    || st_imp_ok != STATUS_SUCCESS
                {
                    return Err("ALPC_PORFLG_ALLOW_IMPERSONATION / SecCtx override check failed");
                }
            }

            // 10. `NtAlpcQueryInformation` (0, 11, 12), `NtAlpcSetInformation`
            //     (0, 1, 5, 6, 7, 8, 10, 11), and full completion-list ring/bitmap
            //     delivery + IOCP `-1` wakeup + rundown + unregister.
            {
                let mut bi = nk_ntabi::alpc::ALPC_BASIC_INFORMATION {
                    Flags: 0,
                    SequenceNo: 0,
                    PortContext: nk_ntabi::UserVa::NULL,
                };
                let mut rl = 0u32;
                // SAFETY: kernel stack pointers.
                let st_q0 = unsafe {
                    crate::syscall::nt::NtAlpcQueryInformation(
                        port_a,
                        nk_ntabi::alpc::ALPC_BASIC_INFORMATION_CLASS,
                        (&raw mut bi).cast(),
                        size_of::<nk_ntabi::alpc::ALPC_BASIC_INFORMATION>() as u32,
                        &raw mut rl,
                    )
                };
                if st_q0 != STATUS_SUCCESS
                    || (bi.Flags & nk_ntabi::alpc::ALPC_PORFLG_ALLOW_LPC_REQUESTS) == 0
                {
                    return Err("NtAlpcQueryInformation(0) did not set 0x20000 on Connection");
                }
                let mut dummy_q = 0usize;
                // SAFETY: kernel stack pointers.
                let st_q11 = unsafe {
                    crate::syscall::nt::NtAlpcQueryInformation(
                        port_a,
                        nk_ntabi::alpc::ALPC_WAIT_FOR_PORT_REFERENCES,
                        (&raw mut dummy_q).cast(),
                        size_of::<usize>() as u32,
                        &raw mut rl,
                    )
                };
                if st_q11 != STATUS_INVALID_PARAMETER {
                    return Err(
                        "NtAlpcQueryInformation(11) did not return STATUS_INVALID_PARAMETER",
                    );
                }
                let mut ssi = nk_ntabi::alpc::ALPC_SERVER_SESSION_INFO {
                    SessionId: u32::MAX,
                    ProcessId: 0,
                };
                // SAFETY: kernel stack pointers.
                let st_q12 = unsafe {
                    crate::syscall::nt::NtAlpcQueryInformation(
                        port_a,
                        nk_ntabi::alpc::ALPC_SERVER_SESSION_INFORMATION,
                        (&raw mut ssi).cast(),
                        size_of::<nk_ntabi::alpc::ALPC_SERVER_SESSION_INFO>() as u32,
                        &raw mut rl,
                    )
                };
                if st_q12 != STATUS_SUCCESS
                    || rl != 8
                    || ssi.ProcessId != crate::process::process::current_pid() as u32
                {
                    return Err("NtAlpcQueryInformation(12) did not return server session/pid");
                }

                // SetInformation class validation on plain port (`port_a`, no IOCP/CL).
                let zero16 = [0u8; 16];
                let mut pa_set: ALPC_PORT_ATTRIBUTES =
                    <ALPC_PORT_ATTRIBUTES as crate::syscall::pod::FromBytes>::read_from(
                        &[0u8; size_of::<ALPC_PORT_ATTRIBUTES>()],
                    )
                    .ok_or("zero ALPC_PORT_ATTRIBUTES")?;
                pa_set.MaxMessageLength = 512;
                let conc_one = 1u32;
                // SAFETY: kernel stack pointers.
                let (
                    st_s0,
                    st_s11,
                    st_s1_bad,
                    st_s1_ok,
                    st_s5_ok,
                    st_s7_plain,
                    st_s8_no_cl,
                    st_s10_no_cl,
                ) = unsafe {
                    (
                        crate::syscall::nt::NtAlpcSetInformation(
                            port_a,
                            nk_ntabi::alpc::ALPC_BASIC_INFORMATION_CLASS,
                            zero16.as_ptr().cast(),
                            16,
                        ),
                        crate::syscall::nt::NtAlpcSetInformation(
                            port_a,
                            nk_ntabi::alpc::ALPC_WAIT_FOR_PORT_REFERENCES,
                            core::ptr::null(),
                            0,
                        ),
                        crate::syscall::nt::NtAlpcSetInformation(
                            port_a,
                            nk_ntabi::alpc::ALPC_PORT_INFORMATION_CLASS_ATTR,
                            (&raw const pa_set).cast(),
                            64,
                        ),
                        crate::syscall::nt::NtAlpcSetInformation(
                            port_a,
                            nk_ntabi::alpc::ALPC_PORT_INFORMATION_CLASS_ATTR,
                            (&raw const pa_set).cast(),
                            size_of::<ALPC_PORT_ATTRIBUTES>() as u32,
                        ),
                        crate::syscall::nt::NtAlpcSetInformation(
                            port_a,
                            nk_ntabi::alpc::ALPC_MESSAGE_ZONE_INFORMATION,
                            zero16.as_ptr().cast(),
                            16,
                        ),
                        crate::syscall::nt::NtAlpcSetInformation(
                            port_a,
                            nk_ntabi::alpc::ALPC_UNREGISTER_COMPLETION_LIST_INFORMATION,
                            core::ptr::null(),
                            0,
                        ),
                        crate::syscall::nt::NtAlpcSetInformation(
                            port_a,
                            nk_ntabi::alpc::ALPC_ADJUST_COMPLETION_LIST_CONCURRENCY_COUNT,
                            (&raw const conc_one).cast(),
                            4,
                        ),
                        crate::syscall::nt::NtAlpcSetInformation(
                            port_a,
                            nk_ntabi::alpc::ALPC_COMPLETION_LIST_RUNDOWN_INFORMATION,
                            core::ptr::null(),
                            0,
                        ),
                    )
                };
                if st_s0 != STATUS_INVALID_PARAMETER
                    || st_s11 != STATUS_INVALID_PARAMETER
                    || st_s1_bad != STATUS_INFO_LENGTH_MISMATCH
                    || st_s1_ok != STATUS_SUCCESS
                    || st_s5_ok != STATUS_SUCCESS
                    || st_s7_plain != STATUS_SUCCESS
                    || st_s8_no_cl != STATUS_INVALID_PARAMETER
                    || st_s10_no_cl != STATUS_INVALID_PARAMETER
                {
                    return Err("NtAlpcSetInformation plain-port class validation failed");
                }

                // End-to-end ALPC completion list test inside an attached user
                // process so the 64 KiB user VA allocation tears down cleanly.
                with_attached_proc(b"h-alpc-cl.exe", |_proc| -> Result<(), &'static str> {
                    let cl_size = 0x10000usize;
                    let cl_buf = alloc_user_buf(cl_size)?;
                    let cl_name: Vec<u16> = "\\NkAlpcClTest".encode_utf16().collect();
                    let cl_us = UNICODE_STRING {
                        Length: (cl_name.len() * 2) as u16,
                        MaximumLength: (cl_name.len() * 2) as u16,
                        Buffer: cl_name.as_ptr().cast_mut(),
                    };
                    let cl_oa = OBJECT_ATTRIBUTES {
                        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                        RootDirectory: core::ptr::null_mut(),
                        ObjectName: &raw const cl_us,
                        Attributes: 0,
                        SecurityDescriptor: core::ptr::null_mut(),
                        SecurityQualityOfService: core::ptr::null_mut(),
                    };
                    let mut cl_srv = nk_ntabi::ob::Handle::NULL;
                    let mut cl_iocp = nk_ntabi::ob::Handle::NULL;
                    let mut cl_cli = nk_ntabi::ob::Handle::NULL;
                    let mut cl_comm = nk_ntabi::ob::Handle::NULL;
                    let cl_res = (|| -> Result<(), &'static str> {
                        let cl_info = nk_ntabi::alpc::ALPC_PORT_COMPLETION_LIST_INFORMATION {
                            Buffer: nk_ntabi::UserVa::from_usize(cl_buf.addr()),
                            Size: cl_size as u32,
                            ConcurrencyCount: 2,
                            AttributeFlags: nk_ntabi::alpc::ALPC_MESSAGE_CONTEXT_ATTRIBUTE,
                            _pad: 0,
                        };
                        // SAFETY: kernel stack pointers.
                        let st_p = unsafe {
                            crate::syscall::nt::NtAlpcCreatePort(
                                &raw mut cl_srv,
                                &raw const cl_oa,
                                core::ptr::null(),
                            )
                        };
                        // SAFETY: kernel stack pointers.
                        let st_i = unsafe {
                            crate::syscall::nt::NtCreateIoCompletion(
                                &raw mut cl_iocp,
                                0x001F_0003,
                                core::ptr::null(),
                                1,
                            )
                        };
                        if st_p != STATUS_SUCCESS || st_i != STATUS_SUCCESS {
                            return Err("CL test port/IOCP create failed");
                        }
                        // Class 6 without IOCP must fail with STATUS_INVALID_PARAMETER.
                        // SAFETY: kernel stack pointers.
                        let st_no_iocp = unsafe {
                            crate::syscall::nt::NtAlpcSetInformation(
                                cl_srv,
                                nk_ntabi::alpc::ALPC_REGISTER_COMPLETION_LIST_INFORMATION,
                                (&raw const cl_info).cast(),
                                size_of::<nk_ntabi::alpc::ALPC_PORT_COMPLETION_LIST_INFORMATION>()
                                    as u32,
                            )
                        };
                        if st_no_iocp != STATUS_INVALID_PARAMETER {
                            return Err("NtAlpcSetInformation(6) succeeded without IOCP");
                        }
                        let assoc = nk_ntabi::alpc::ALPC_PORT_ASSOCIATE_COMPLETION_PORT {
                            CompletionKey: core::ptr::without_provenance_mut(0x4242),
                            CompletionPort: cl_iocp.as_raw(),
                        };
                        // SAFETY: kernel stack pointers.
                        let st_a = unsafe {
                            crate::syscall::nt::NtAlpcSetInformation(
                                cl_srv,
                                nk_ntabi::alpc::ALPC_ASSOCIATE_COMPLETION_PORT_INFORMATION,
                                (&raw const assoc).cast(),
                                size_of::<nk_ntabi::alpc::ALPC_PORT_ASSOCIATE_COMPLETION_PORT>()
                                    as u32,
                            )
                        };
                        // SAFETY: kernel stack pointers.
                        let st_r6 = unsafe {
                            crate::syscall::nt::NtAlpcSetInformation(
                                cl_srv,
                                nk_ntabi::alpc::ALPC_REGISTER_COMPLETION_LIST_INFORMATION,
                                (&raw const cl_info).cast(),
                                size_of::<nk_ntabi::alpc::ALPC_PORT_COMPLETION_LIST_INFORMATION>()
                                    as u32,
                            )
                        };
                        if st_a != STATUS_SUCCESS || st_r6 != STATUS_SUCCESS {
                            return Err("CL associate/register failed");
                        }
                        // Second class 6 -> STATUS_PORT_ALREADY_SET.
                        // SAFETY: kernel stack pointers.
                        let st_r6_dup = unsafe {
                            crate::syscall::nt::NtAlpcSetInformation(
                                cl_srv,
                                nk_ntabi::alpc::ALPC_REGISTER_COMPLETION_LIST_INFORMATION,
                                (&raw const cl_info).cast(),
                                size_of::<nk_ntabi::alpc::ALPC_PORT_COMPLETION_LIST_INFORMATION>()
                                    as u32,
                            )
                        };
                        if st_r6_dup != STATUS_PORT_ALREADY_SET {
                            return Err("duplicate CL registration did not fail");
                        }
                        // Class 8: 0 -> STATUS_INVALID_PARAMETER, 4 -> STATUS_SUCCESS.
                        let c0 = 0u32;
                        let c4 = 4u32;
                        // SAFETY: kernel stack pointers.
                        let st_c0 = unsafe {
                            crate::syscall::nt::NtAlpcSetInformation(
                                cl_srv,
                                nk_ntabi::alpc::ALPC_ADJUST_COMPLETION_LIST_CONCURRENCY_COUNT,
                                (&raw const c0).cast(),
                                4,
                            )
                        };
                        // SAFETY: kernel stack pointers.
                        let st_c4 = unsafe {
                            crate::syscall::nt::NtAlpcSetInformation(
                                cl_srv,
                                nk_ntabi::alpc::ALPC_ADJUST_COMPLETION_LIST_CONCURRENCY_COUNT,
                                (&raw const c4).cast(),
                                4,
                            )
                        };
                        if st_c0 != STATUS_INVALID_PARAMETER || st_c4 != STATUS_SUCCESS {
                            return Err("CL adjust concurrency count failed");
                        }
                        let read_cl = |off: usize, dst: &mut [u8]| -> Result<(), &'static str> {
                            let r = memory::user::UserRange::new(
                                cl_buf.wrapping_add(off).addr(),
                                dst.len(),
                            )
                            .ok_or("UserRange(CL read) failed")?;
                            memory::user::copy_from_user(dst, r)
                                .map_err(|_| "copy_from_user(CL) failed")
                        };
                        let write_cl = |off: usize, src: &[u8]| -> Result<(), &'static str> {
                            let r = memory::user::UserRange::new(
                                cl_buf.wrapping_add(off).addr(),
                                src.len(),
                            )
                            .ok_or("UserRange(CL write) failed")?;
                            memory::user::copy_to_user(r, src)
                                .map_err(|_| "copy_to_user(CL) failed")
                        };
                        // Verify initialized header magic, empty state, and list sentinel.
                        let mut hdr_bytes =
                            [0u8; size_of::<nk_ntabi::alpc::ALPC_COMPLETION_LIST_HEADER>()];
                        read_cl(0, &mut hdr_bytes)?;
                        let hdr_init = <nk_ntabi::alpc::ALPC_COMPLETION_LIST_HEADER as crate::syscall::pod::FromBytes>::read_from(&hdr_bytes)
                        .ok_or("decode CL header")?;
                        if hdr_init.StartMagic != nk_ntabi::alpc::ALPC_COMPLETION_LIST_START_MAGIC
                            || hdr_init.EndMagic != nk_ntabi::alpc::ALPC_COMPLETION_LIST_END_MAGIC
                            || hdr_init.State != nk_ntabi::alpc::ALPC_COMPLETION_LIST_EMPTY_STATE
                            || hdr_init.DataOffset != 0x4000
                            || hdr_init.DataSize != 0xC000
                            || hdr_init.AttributeSize != 40
                        {
                            return Err("CL header initialization mismatch");
                        }
                        // Async connect should deliver directly into CL + post IOCP `-1`.
                        // SAFETY: kernel stack pointers.
                        let st_cn = unsafe {
                            crate::syscall::nt::NtAlpcConnectPort(
                                &raw mut cl_cli,
                                &raw const cl_us,
                                core::ptr::null(),
                                core::ptr::null(),
                                0,
                                core::ptr::null(),
                                core::ptr::null_mut(),
                                core::ptr::null_mut(),
                                core::ptr::null_mut(),
                                core::ptr::null_mut(),
                                core::ptr::null(),
                            )
                        };
                        if st_cn != STATUS_SUCCESS {
                            return Err("CL async connect failed");
                        }
                        // Check `Query(12)` on `ClientComm` too.
                        let mut cli_ssi = nk_ntabi::alpc::ALPC_SERVER_SESSION_INFO {
                            SessionId: u32::MAX,
                            ProcessId: 0,
                        };
                        // SAFETY: kernel stack pointers.
                        let st_cq12 = unsafe {
                            crate::syscall::nt::NtAlpcQueryInformation(
                                cl_cli,
                                nk_ntabi::alpc::ALPC_SERVER_SESSION_INFORMATION,
                                (&raw mut cli_ssi).cast(),
                                8,
                                &raw mut rl,
                            )
                        };
                        if st_cq12 != STATUS_SUCCESS
                            || cli_ssi.ProcessId != crate::process::process::current_pid() as u32
                        {
                            return Err("Query(12) on ClientComm failed");
                        }
                        let mut iocp_key: *mut c_void = core::ptr::null_mut();
                        let mut iocp_apc: *mut c_void = core::ptr::null_mut();
                        let mut iosb = IO_STATUS_BLOCK {
                            Status: 0,
                            Information: 0,
                        };
                        let zto = 0i64;
                        // SAFETY: kernel stack pointers.
                        let st_rm = unsafe {
                            crate::syscall::nt::NtRemoveIoCompletion(
                                cl_iocp,
                                &raw mut iocp_key,
                                &raw mut iocp_apc,
                                &raw mut iosb,
                                &raw const zto,
                            )
                        };
                        if st_rm != STATUS_SUCCESS
                            || iocp_key.addr() != 0x4242
                            || iocp_apc.addr() != nk_ntabi::alpc::ALPC_COMPLETION_LIST_PACKET
                        {
                            return Err("CL connect did not post IOCP -1 packet");
                        }
                        read_cl(0, &mut hdr_bytes)?;
                        let h1 = <nk_ntabi::alpc::ALPC_COMPLETION_LIST_HEADER as crate::syscall::pod::FromBytes>::read_from(&hdr_bytes)
                        .ok_or("decode CL header 1")?;
                        let mut b0_bytes = [0u8; 4];
                        read_cl(0x3000, &mut b0_bytes)?;
                        let bmp1 = u32::from_le_bytes(b0_bytes);
                        let mut cm_bytes = [0u8; size_of::<PORT_MESSAGE>()];
                        read_cl(0x4000, &mut cm_bytes)?;
                        let conn_msg =
                            <PORT_MESSAGE as crate::syscall::pod::FromBytes>::read_from(&cm_bytes)
                                .ok_or("decode CL PORT_MESSAGE")?;
                        let mut ah_bytes =
                            [0u8; size_of::<nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES>()];
                        read_cl(0x4028, &mut ah_bytes)?;
                        let conn_attr_hdr = <nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES as crate::syscall::pod::FromBytes>::read_from(&ah_bytes)
                        .ok_or("decode CL attr header")?;
                        let (st1, post1) = (h1.State, h1.PostCount);
                        if st1 != 0
                            || post1 != 1
                            || bmp1 != 0x3
                            || (conn_msg.Type & !nk_ntabi::alpc::LPC_KERNELMODE_MESSAGE)
                                != (nk_ntabi::alpc::LPC_CONNECTION_REQUEST
                                    | nk_ntabi::alpc::LPC_CONTINUATION_REQUIRED)
                            || (conn_attr_hdr.ValidAttributes
                                & nk_ntabi::alpc::ALPC_MESSAGE_CONTEXT_ATTRIBUTE)
                                == 0
                        {
                            return Err("CL connect entry layout mismatch");
                        }
                        // Accept connection, then simulate `ntdll` pop+free (clear state & bitmap).
                        // SAFETY: kernel stack pointers.
                        let st_acc = unsafe {
                            crate::syscall::nt::NtAlpcAcceptConnectPort(
                                &raw mut cl_comm,
                                cl_srv,
                                0,
                                core::ptr::null(),
                                core::ptr::null(),
                                core::ptr::without_provenance_mut(0x9999),
                                &raw const conn_msg,
                                core::ptr::null_mut(),
                                1,
                            )
                        };
                        if st_acc != STATUS_SUCCESS {
                            return Err("CL NtAlpcAcceptConnectPort failed");
                        }
                        write_cl(
                            64,
                            &nk_ntabi::alpc::ALPC_COMPLETION_LIST_EMPTY_STATE.to_le_bytes(),
                        )?;
                        write_cl(0x3000, &0u32.to_le_bytes())?;
                        // Send a 4-byte datagram and verify CL delivery + `PortContext == 0x9999` at `0x4030`.
                        #[repr(C)]
                        struct Dg4 {
                            hdr: PORT_MESSAGE,
                            val: u32,
                        }
                        let mut dg = Dg4 {
                            hdr: <PORT_MESSAGE as crate::syscall::pod::FromBytes>::read_from(
                                &[0u8; size_of::<PORT_MESSAGE>()],
                            )
                            .ok_or("zero PORT_MESSAGE")?,
                            val: 0x1122_3344,
                        };
                        dg.hdr.DataLength = 4;
                        dg.hdr.TotalLength = (size_of::<PORT_MESSAGE>() + 4) as u16;
                        // SAFETY: kernel stack pointers.
                        let st_dg = unsafe {
                            crate::syscall::nt::NtAlpcSendWaitReceivePort(
                                cl_cli,
                                nk_ntabi::alpc::ALPC_MSGFLG_RELEASE_MESSAGE,
                                &raw mut dg.hdr,
                                core::ptr::null_mut(),
                                core::ptr::null_mut(),
                                core::ptr::null_mut(),
                                core::ptr::null_mut(),
                                core::ptr::null(),
                            )
                        };
                        // SAFETY: kernel stack pointers.
                        let st_rm2 = unsafe {
                            crate::syscall::nt::NtRemoveIoCompletion(
                                cl_iocp,
                                &raw mut iocp_key,
                                &raw mut iocp_apc,
                                &raw mut iosb,
                                &raw const zto,
                            )
                        };
                        let mut dg_val_bytes = [0u8; 4];
                        read_cl(0x4000 + 40, &mut dg_val_bytes)?;
                        let dg_val = u32::from_le_bytes(dg_val_bytes);
                        let mut ca_bytes = [0u8; size_of::<nk_ntabi::alpc::ALPC_CONTEXT_ATTR>()];
                        read_cl(0x4030 + 8, &mut ca_bytes)?;
                        let ctx_attr = <nk_ntabi::alpc::ALPC_CONTEXT_ATTR as crate::syscall::pod::FromBytes>::read_from(&ca_bytes)
                        .ok_or("decode CL ALPC_CONTEXT_ATTR")?;
                        if st_dg != STATUS_SUCCESS
                            || st_rm2 != STATUS_SUCCESS
                            || iocp_apc.addr() != nk_ntabi::alpc::ALPC_COMPLETION_LIST_PACKET
                            || dg_val != 0x1122_3344
                            || ctx_attr.PortContext.addr() != 0x9999
                        {
                            return Err("CL datagram delivery / PortContext mismatch");
                        }
                        // Class 10 (rundown): subsequent datagram falls back to normal IOCP (`apc == 0`).
                        // SAFETY: kernel stack pointers.
                        let st_rd = unsafe {
                            crate::syscall::nt::NtAlpcSetInformation(
                                cl_srv,
                                nk_ntabi::alpc::ALPC_COMPLETION_LIST_RUNDOWN_INFORMATION,
                                core::ptr::null(),
                                0,
                            )
                        };
                        // SAFETY: kernel stack pointers.
                        let st_dg2 = unsafe {
                            crate::syscall::nt::NtAlpcSendWaitReceivePort(
                                cl_cli,
                                nk_ntabi::alpc::ALPC_MSGFLG_RELEASE_MESSAGE,
                                &raw mut dg.hdr,
                                core::ptr::null_mut(),
                                core::ptr::null_mut(),
                                core::ptr::null_mut(),
                                core::ptr::null_mut(),
                                core::ptr::null(),
                            )
                        };
                        // SAFETY: kernel stack pointers.
                        let st_rm3 = unsafe {
                            crate::syscall::nt::NtRemoveIoCompletion(
                                cl_iocp,
                                &raw mut iocp_key,
                                &raw mut iocp_apc,
                                &raw mut iosb,
                                &raw const zto,
                            )
                        };
                        let mut rdg = Dg4 {
                            hdr: <PORT_MESSAGE as crate::syscall::pod::FromBytes>::read_from(
                                &[0u8; size_of::<PORT_MESSAGE>()],
                            )
                            .ok_or("zero PORT_MESSAGE")?,
                            val: 0,
                        };
                        let mut rdg_len = size_of::<Dg4>();
                        // SAFETY: kernel stack pointers.
                        let st_rcv_fb = unsafe {
                            crate::syscall::nt::NtAlpcSendWaitReceivePort(
                                cl_srv,
                                0,
                                core::ptr::null_mut(),
                                core::ptr::null_mut(),
                                &raw mut rdg.hdr,
                                &raw mut rdg_len,
                                core::ptr::null_mut(),
                                &raw const zto,
                            )
                        };
                        // Class 7 (unregister) releases pinned frames.
                        // SAFETY: kernel stack pointers.
                        let st_u7 = unsafe {
                            crate::syscall::nt::NtAlpcSetInformation(
                                cl_srv,
                                nk_ntabi::alpc::ALPC_UNREGISTER_COMPLETION_LIST_INFORMATION,
                                core::ptr::null(),
                                0,
                            )
                        };
                        if st_rd != STATUS_SUCCESS
                            || st_dg2 != STATUS_SUCCESS
                            || st_rm3 != STATUS_SUCCESS
                            || iocp_apc.addr() != 0
                            || st_rcv_fb != STATUS_SUCCESS
                            || rdg.val != 0x1122_3344
                            || st_u7 != STATUS_SUCCESS
                        {
                            return Err("CL rundown fallback / unregister failed");
                        }
                        Ok(())
                    })();
                    if !cl_comm.is_null() {
                        let _ = zw::ZwClose(cl_comm);
                    }
                    if !cl_cli.is_null() {
                        let _ = zw::ZwClose(cl_cli);
                    }
                    if !cl_srv.is_null() {
                        let _ = zw::ZwClose(cl_srv);
                    }
                    if !cl_iocp.is_null() {
                        let _ = zw::ZwClose(cl_iocp);
                    }
                    let mut free_base = cl_buf.cast::<c_void>();
                    let mut free_sz = 0usize;
                    // SAFETY: freeing our own user allocation after unregister/close.
                    let _ = unsafe {
                        zw::ZwFreeVirtualMemory(
                            nk_ntabi::ob::Handle::CURRENT_PROCESS,
                            &raw mut free_base,
                            &raw mut free_sz,
                            0x8000, // MEM_RELEASE
                        )
                    };
                    cl_res
                })??;
            }

            // 11. Legacy LPC parity: `NtRequestPort`, `NtImpersonateClientOfPort`,
            //     `NtReplyWaitReplyPort`, `NtQueryInformationPort`,
            //     `NtQueryPortInformationProcess`, `NtCompleteConnectPort`,
            //     unanswered `NtConnectPort` -> `STATUS_PORT_CONNECTION_REFUSED`,
            //     and bidirectional `PORT_VIEW` / `REMOTE_PORT_VIEW` exchange.
            {
                with_attached_proc(b"h-lpc-par.exe", |proc_ptr| -> Result<(), &'static str> {
                    // `NtQueryPortInformationProcess`: 0 before exception port, 1 after.
                    let st_qp0 = crate::syscall::nt::NtQueryPortInformationProcess();
                    if st_qp0 != STATUS_SUCCESS {
                        return Err("NtQueryPortInformationProcess not 0 before exception port");
                    }

                    // Create a legacy LPC port.
                    let lname: Vec<u16> = "\\NkLpcParityTest".encode_utf16().collect();
                    let lus = UNICODE_STRING {
                        Length: (lname.len() * 2) as u16,
                        MaximumLength: (lname.len() * 2) as u16,
                        Buffer: lname.as_ptr().cast_mut(),
                    };
                    let loa = OBJECT_ATTRIBUTES {
                        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                        RootDirectory: core::ptr::null_mut(),
                        ObjectName: &raw const lus,
                        Attributes: 0,
                        SecurityDescriptor: core::ptr::null_mut(),
                        SecurityQualityOfService: core::ptr::null_mut(),
                    };
                    let mut lpc_srv = nk_ntabi::ob::Handle::NULL;
                    // SAFETY: kernel stack pointers.
                    let st_cp = unsafe {
                        crate::syscall::nt::NtCreatePort(
                            &raw mut lpc_srv,
                            &raw const loa,
                            256,
                            328,
                            0,
                        )
                    };
                    if st_cp != STATUS_SUCCESS {
                        return Err("NtCreatePort(\\NkLpcParityTest) failed");
                    }

                    // `NtQueryInformationPort`: returns 0 bytes + STATUS_SUCCESS on valid port.
                    let mut qrl = 99u32;
                    let mut qbuf = [0u8; 16];
                    // SAFETY: kernel stack pointers.
                    let st_qip = unsafe {
                        crate::syscall::nt::NtQueryInformationPort(
                            lpc_srv,
                            0,
                            qbuf.as_mut_ptr().cast(),
                            16,
                            &raw mut qrl,
                        )
                    };
                    if st_qip != STATUS_SUCCESS || qrl != 0 {
                        let _ = zw::ZwClose(lpc_srv);
                        return Err("NtQueryInformationPort failed");
                    }

                    // `NtCompleteConnectPort`: valid port succeeds, bad handle fails.
                    let st_cc_ok = crate::syscall::nt::NtCompleteConnectPort(lpc_srv);
                    let st_cc_bad = crate::syscall::nt::NtCompleteConnectPort(
                        nk_ntabi::ob::Handle::from_usize(0xDEAD),
                    );
                    if st_cc_ok != STATUS_SUCCESS
                        || st_cc_bad != nk_ntabi::status::STATUS_INVALID_PORT_HANDLE
                    {
                        let _ = zw::ZwClose(lpc_srv);
                        return Err("NtCompleteConnectPort validation failed");
                    }

                    // Bidirectional `PORT_VIEW` / `REMOTE_PORT_VIEW` handshake via
                    // `NtConnectPort` + `NtAcceptConnectPort` using a helper thread.
                    let mut cli_sec = nk_ntabi::ob::Handle::NULL;
                    let mut srv_sec = nk_ntabi::ob::Handle::NULL;
                    let max_sz = 4096i64;
                    // SAFETY: kernel stack pointers.
                    let st_cs = unsafe {
                        zw::ZwCreateSection(
                            &raw mut cli_sec,
                            0x000F_001F,
                            core::ptr::null(),
                            &raw const max_sz,
                            PAGE_READWRITE,
                            0x0800_0000, // SEC_COMMIT
                            nk_ntabi::ob::Handle::NULL,
                        )
                    };
                    // SAFETY: kernel stack pointers.
                    let st_ss = unsafe {
                        zw::ZwCreateSection(
                            &raw mut srv_sec,
                            0x000F_001F,
                            core::ptr::null(),
                            &raw const max_sz,
                            PAGE_READWRITE,
                            0x0800_0000, // SEC_COMMIT
                            nk_ntabi::ob::Handle::NULL,
                        )
                    };
                    if st_cs != STATUS_SUCCESS || st_ss != STATUS_SUCCESS {
                        if !cli_sec.is_null() {
                            let _ = zw::ZwClose(cli_sec);
                        }
                        if !srv_sec.is_null() {
                            let _ = zw::ZwClose(srv_sec);
                        }
                        let _ = zw::ZwClose(lpc_srv);
                        return Err("ZwCreateSection for LPC views failed");
                    }

                    // Connect using async `NtAlpcConnectPort`? No — test real `NtConnectPort`
                    // with `PORT_VIEW` / `REMOTE_PORT_VIEW` from a sibling kernel thread
                    // attached to this same user process, or even simpler: spawn a kernel
                    // thread that runs `NtListenPort` + `NtAcceptConnectPort`!
                    // Even simpler: use `NtAlpcConnectPort`? Wait — `NtConnectPort` is
                    // synchronous, so run the server accept on a worker thread attached
                    // to the current process (`KeStackAttachProcess`)!
                    let cur_proc_ptr = proc_ptr;
                    let srv_h_raw = lpc_srv.as_raw().addr();
                    let srv_sec_raw = srv_sec.as_raw().addr();
                    static LPC_SRV_DONE: core::sync::atomic::AtomicBool =
                        core::sync::atomic::AtomicBool::new(false);
                    static LPC_SRV_OK: core::sync::atomic::AtomicBool =
                        core::sync::atomic::AtomicBool::new(false);
                    static LPC_SRV_COMM_H: core::sync::atomic::AtomicUsize =
                        core::sync::atomic::AtomicUsize::new(0);
                    static LPC_SRV_CTX: core::sync::atomic::AtomicUsize =
                        core::sync::atomic::AtomicUsize::new(0);
                    struct LpcAcceptCtx {
                        proc_ptr: usize,
                        srv_h: usize,
                        srv_sec_h: usize,
                    }
                    let accept_ctx = alloc::boxed::Box::new(LpcAcceptCtx {
                        proc_ptr: cur_proc_ptr.addr(),
                        srv_h: srv_h_raw,
                        srv_sec_h: srv_sec_raw,
                    });
                    LPC_SRV_DONE.store(false, Ordering::Release);
                    LPC_SRV_OK.store(false, Ordering::Release);
                    LPC_SRV_COMM_H.store(0, Ordering::Release);
                    LPC_SRV_CTX.store(
                        alloc::boxed::Box::into_raw(accept_ctx).addr(),
                        Ordering::Release,
                    );

                    /// # Safety
                    /// Invoked by `PsCreateSystemThread` while `LPC_SRV_CTX` holds a live `LpcAcceptCtx`.
                    unsafe extern "C" fn lpc_accept_worker(_arg: *mut c_void) {
                        let ptr = LPC_SRV_CTX.swap(0, Ordering::AcqRel);
                        // SAFETY: single ownership transferred from spawning thread.
                        let ctx = unsafe {
                            alloc::boxed::Box::from_raw(core::ptr::with_exposed_provenance_mut::<
                                LpcAcceptCtx,
                            >(ptr))
                        };
                        let mut apc = MaybeUninit::<KAPC_STATE>::zeroed();
                        // SAFETY: `ctx.proc_ptr` stays alive until `LPC_SRV_DONE`.
                        unsafe {
                            crate::process::exports::KeStackAttachProcess(
                                core::ptr::with_exposed_provenance_mut(ctx.proc_ptr),
                                apc.as_mut_ptr(),
                            );
                        }
                        let mut ok = false;
                        let mut req: PORT_MESSAGE =
                            <PORT_MESSAGE as crate::syscall::pod::FromBytes>::read_from(
                                &[0u8; size_of::<PORT_MESSAGE>()],
                            )
                            .unwrap_or(PORT_MESSAGE {
                                DataLength: 0,
                                TotalLength: 0,
                                Type: 0,
                                DataInfoOffset: 0,
                                ClientId: nk_ntabi::user::CLIENT_ID {
                                    UniqueProcess: nk_ntabi::ob::Handle::NULL,
                                    UniqueThread: nk_ntabi::ob::Handle::NULL,
                                },
                                MessageId: 0,
                                _pad: 0,
                                ClientViewSizeOrCallbackId: 0,
                            });
                        // SAFETY: kernel stack pointers.
                        let st_l = unsafe {
                            crate::syscall::nt::NtListenPort(
                                nk_ntabi::ob::Handle::from_usize(ctx.srv_h),
                                &raw mut req,
                            )
                        };
                        if st_l == STATUS_SUCCESS {
                            let mut sv = nk_ntabi::alpc::PORT_VIEW {
                                Length: size_of::<nk_ntabi::alpc::PORT_VIEW>() as u32,
                                _pad: 0,
                                SectionHandle: nk_ntabi::ob::Handle::from_usize(ctx.srv_sec_h),
                                SectionOffset: 0,
                                _pad2: 0,
                                ViewSize: 4096,
                                ViewBase: nk_ntabi::UserVa::NULL,
                                ViewRemoteBase: nk_ntabi::UserVa::NULL,
                            };
                            let mut cv = nk_ntabi::alpc::REMOTE_PORT_VIEW {
                                Length: size_of::<nk_ntabi::alpc::REMOTE_PORT_VIEW>() as u32,
                                _pad: 0,
                                ViewSize: 0,
                                ViewBase: nk_ntabi::UserVa::NULL,
                            };
                            let mut comm_h = nk_ntabi::ob::Handle::NULL;
                            // SAFETY: kernel stack pointers.
                            let st_a = unsafe {
                                crate::syscall::nt::NtAcceptConnectPort(
                                    &raw mut comm_h,
                                    core::ptr::without_provenance_mut(0x5555),
                                    &raw const req,
                                    1,
                                    &raw mut sv,
                                    &raw mut cv,
                                )
                            };
                            if st_a == STATUS_SUCCESS
                                && !sv.ViewBase.is_null()
                                && !cv.ViewBase.is_null()
                            {
                                // Write 0xCAFE_BABE into server's view so client can read it.
                                if let Some(r) = memory::user::UserRange::new(sv.ViewBase.addr(), 4)
                                {
                                    memory::user::copy_to_user(r, &0xCAFE_BABEu32.to_le_bytes())
                                        .ok();
                                }
                                // Unmap server's temporary local mappings after writing/checking.
                                // SAFETY: kernel-mode unmap of our own mapped views.
                                let _ = unsafe {
                                    crate::syscall::nt::NtUnmapViewOfSection(
                                        nk_ntabi::ob::Handle::CURRENT_PROCESS,
                                        core::ptr::with_exposed_provenance_mut(sv.ViewBase.addr()),
                                    )
                                };
                                // SAFETY: kernel-mode unmap of our own mapped views.
                                let _ = unsafe {
                                    crate::syscall::nt::NtUnmapViewOfSection(
                                        nk_ntabi::ob::Handle::CURRENT_PROCESS,
                                        core::ptr::with_exposed_provenance_mut(cv.ViewBase.addr()),
                                    )
                                };
                                let _ = crate::syscall::nt::NtCompleteConnectPort(comm_h);
                                LPC_SRV_COMM_H.store(comm_h.as_raw().addr(), Ordering::Release);
                                ok = true;
                            }
                        }
                        // SAFETY: matching attach above.
                        unsafe {
                            crate::process::exports::KeUnstackDetachProcess(apc.as_mut_ptr())
                        };
                        LPC_SRV_OK.store(ok, Ordering::Release);
                        LPC_SRV_DONE.store(true, Ordering::Release);
                    }

                    let mut th_raw: *mut c_void = core::ptr::null_mut();
                    // SAFETY: valid kernel thread entry point.
                    let st_th = unsafe {
                        crate::process::exports::PsCreateSystemThread(
                            &raw mut th_raw,
                            0x001F_FFFF,
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                            Some(lpc_accept_worker),
                            core::ptr::null_mut(),
                        )
                    };
                    let th_h = nk_ntabi::ob::Handle::from_raw(th_raw);
                    if st_th != STATUS_SUCCESS {
                        let ptr = LPC_SRV_CTX.swap(0, Ordering::AcqRel);
                        if ptr != 0 {
                            // SAFETY: reclaim ctx on thread creation failure.
                            drop(unsafe {
                                alloc::boxed::Box::from_raw(
                                    core::ptr::with_exposed_provenance_mut::<LpcAcceptCtx>(ptr),
                                )
                            });
                        }
                        let _ = zw::ZwClose(cli_sec);
                        let _ = zw::ZwClose(srv_sec);
                        let _ = zw::ZwClose(lpc_srv);
                        return Err("PsCreateSystemThread for LPC accept failed");
                    }

                    let qos = nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE {
                        Length: size_of::<nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE>() as u32,
                        ImpersonationLevel: crate::lib::alpc::SECURITY_IMPERSONATION,
                        ContextTrackingMode: 1,
                        EffectiveOnly: 0,
                    };
                    let mut cli_v = nk_ntabi::alpc::PORT_VIEW {
                        Length: size_of::<nk_ntabi::alpc::PORT_VIEW>() as u32,
                        _pad: 0,
                        SectionHandle: cli_sec,
                        SectionOffset: 0,
                        _pad2: 0,
                        ViewSize: 4096,
                        ViewBase: nk_ntabi::UserVa::NULL,
                        ViewRemoteBase: nk_ntabi::UserVa::NULL,
                    };
                    let mut srv_rv = nk_ntabi::alpc::REMOTE_PORT_VIEW {
                        Length: size_of::<nk_ntabi::alpc::REMOTE_PORT_VIEW>() as u32,
                        _pad: 0,
                        ViewSize: 0,
                        ViewBase: nk_ntabi::UserVa::NULL,
                    };
                    let mut lpc_cli = nk_ntabi::ob::Handle::NULL;
                    let mut max_ml = 0u32;
                    // SAFETY: kernel stack pointers.
                    let st_conn = unsafe {
                        crate::syscall::nt::NtConnectPort(
                            &raw mut lpc_cli,
                            &raw const lus,
                            &raw const qos,
                            &raw mut cli_v,
                            &raw mut srv_rv,
                            &raw mut max_ml,
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                        )
                    };
                    while !LPC_SRV_DONE.load(Ordering::Acquire) {
                        thread::yield_now();
                    }
                    // Wait for system thread handle so it finishes exiting cleanly before leak snapshot.
                    // SAFETY: valid thread handle.
                    let _ = unsafe {
                        crate::syscall::nt::NtWaitForSingleObject(th_h, 0, core::ptr::null())
                    };
                    let _ = zw::ZwClose(th_h);

                    let mut cli_read_srv = 0u32;
                    if !srv_rv.ViewBase.is_null() {
                        let mut b = [0u8; 4];
                        if let Some(r) = memory::user::UserRange::new(srv_rv.ViewBase.addr(), 4)
                            && memory::user::copy_from_user(&mut b, r).is_ok()
                        {
                            cli_read_srv = u32::from_le_bytes(b);
                        }
                        // SAFETY: kernel-mode unmap of our own mapped view.
                        let _ = unsafe {
                            crate::syscall::nt::NtUnmapViewOfSection(
                                nk_ntabi::ob::Handle::CURRENT_PROCESS,
                                core::ptr::with_exposed_provenance_mut(srv_rv.ViewBase.addr()),
                            )
                        };
                    }
                    if !cli_v.ViewBase.is_null() {
                        // SAFETY: kernel-mode unmap of our own mapped view.
                        let _ = unsafe {
                            crate::syscall::nt::NtUnmapViewOfSection(
                                nk_ntabi::ob::Handle::CURRENT_PROCESS,
                                core::ptr::with_exposed_provenance_mut(cli_v.ViewBase.addr()),
                            )
                        };
                    }

                    let lpc_comm =
                        nk_ntabi::ob::Handle::from_usize(LPC_SRV_COMM_H.load(Ordering::Acquire));

                    // Test `NtRequestPort`, `NtImpersonateClientOfPort`, `NtReplyWaitReplyPort`.
                    let mut rp_ok = false;
                    let mut imp_lpc_ok = false;
                    let mut rwr_bad_ok = false;
                    if st_conn == STATUS_SUCCESS && !lpc_comm.is_null() {
                        #[repr(C)]
                        struct Dg4 {
                            hdr: PORT_MESSAGE,
                            val: u32,
                        }
                        let mut req_dg = Dg4 {
                            hdr: <PORT_MESSAGE as crate::syscall::pod::FromBytes>::read_from(
                                &[0u8; size_of::<PORT_MESSAGE>()],
                            )
                            .ok_or("zero PORT_MESSAGE")?,
                            val: 0xABCD_0001,
                        };
                        req_dg.hdr.DataLength = 4;
                        req_dg.hdr.TotalLength = (size_of::<PORT_MESSAGE>() + 4) as u16;
                        // SAFETY: kernel stack pointers.
                        let st_rp = unsafe {
                            crate::syscall::nt::NtRequestPort(lpc_cli, &raw const req_dg.hdr)
                        };
                        let mut rcv_dg = Dg4 {
                            hdr: <PORT_MESSAGE as crate::syscall::pod::FromBytes>::read_from(
                                &[0u8; size_of::<PORT_MESSAGE>()],
                            )
                            .ok_or("zero PORT_MESSAGE")?,
                            val: 0,
                        };
                        let mut rctx: *mut c_void = core::ptr::null_mut();
                        let zto = 0i64;
                        // SAFETY: kernel stack pointers.
                        let st_rcv = unsafe {
                            crate::syscall::nt::NtReplyWaitReceivePortEx(
                                lpc_srv,
                                &raw mut rctx,
                                core::ptr::null(),
                                &raw mut rcv_dg.hdr,
                                &raw const zto,
                            )
                        };
                        rp_ok = st_rp == STATUS_SUCCESS
                            && st_rcv == STATUS_SUCCESS
                            && (rcv_dg.hdr.Type & 0xFF) == nk_ntabi::alpc::LPC_DATAGRAM
                            && rcv_dg.val == 0xABCD_0001
                            && rctx.addr() == 0x5555;
                        // `NtImpersonateClientOfPort` rejects LPC_DATAGRAM (expects_reply == false)
                        // with STATUS_REPLY_MESSAGE_MISMATCH (measured on Windows 10 19045.2006).
                        // SAFETY: kernel stack pointers.
                        let st_imp = unsafe {
                            crate::syscall::nt::NtImpersonateClientOfPort(
                                lpc_srv,
                                &raw const rcv_dg.hdr,
                            )
                        };
                        imp_lpc_ok = st_imp == nk_ntabi::status::STATUS_REPLY_MESSAGE_MISMATCH;
                        // `NtReplyWaitReplyPort` with bad MessageId -> STATUS_INVALID_MESSAGE
                        // (measured on Windows 10 19045.2006).
                        let mut bad_rwr: PORT_MESSAGE =
                            <PORT_MESSAGE as crate::syscall::pod::FromBytes>::read_from(
                                &[0u8; size_of::<PORT_MESSAGE>()],
                            )
                            .ok_or("zero PORT_MESSAGE")?;
                        bad_rwr.TotalLength = size_of::<PORT_MESSAGE>() as u16;
                        bad_rwr.MessageId = 0xDEAD_BEEF;
                        // SAFETY: kernel stack pointers.
                        let st_rwr_bad = unsafe {
                            crate::syscall::nt::NtReplyWaitReplyPort(lpc_comm, &raw mut bad_rwr)
                        };
                        rwr_bad_ok = st_rwr_bad == nk_ntabi::status::STATUS_INVALID_MESSAGE;
                    }

                    if !lpc_comm.is_null() {
                        let _ = zw::ZwClose(lpc_comm);
                    }
                    if !lpc_cli.is_null() {
                        let _ = zw::ZwClose(lpc_cli);
                    }
                    let _ = zw::ZwClose(cli_sec);
                    let _ = zw::ZwClose(srv_sec);
                    let _ = zw::ZwClose(lpc_srv);

                    if st_conn != STATUS_SUCCESS
                        || !LPC_SRV_OK.load(Ordering::Acquire)
                        || cli_v.ViewRemoteBase.is_null()
                        || cli_read_srv != 0xCAFE_BABE
                    {
                        return Err("Legacy LPC bidirectional PORT_VIEW / REMOTE_PORT_VIEW failed");
                    }
                    if !rp_ok || !imp_lpc_ok || !rwr_bad_ok {
                        return Err(
                            "Legacy LPC NtRequestPort / Impersonate / ReplyWaitReply failed",
                        );
                    }
                    Ok(())
                })??;
            }
            Ok(())
        })();

        let _ = zw::ZwClose(port_a);
        let _ = zw::ZwClose(port_b);
        res
    }

    /// 12. Registry hive hardening: `SeRestorePrivilege` on `NtLoadKey2`/`NtUnloadKey2`,
    ///     `SeBackupPrivilege` + `FILE_WRITE_DATA` on `NtSaveKey`, exact mount-root
    ///     check on `NtUnloadKey2`, and live `NtAdjustPrivilegesToken` toggling.
    pub(super) fn check_registry_hardening() -> Result<(), &'static str> {
        use crate::lib::security::token::{
            SE_BACKUP_PRIVILEGE, SE_PRIVILEGE_ENABLED, SE_RESTORE_PRIVILEGE,
        };
        use nk_ntabi::se::{LUID, LUID_AND_ATTRIBUTES};

        with_attached_proc(b"reg-hard", |_proc| {
            let ubuf = alloc_user_buf(4096)?;
            // Write `\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control` into user memory.
            let reg_w: Vec<u16> = "\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control"
                .encode_utf16()
                .collect();
            let file_w: Vec<u16> = "\\SystemRoot\\System32\\Config\\NONEXISTENT"
                .encode_utf16()
                .collect();
            // SAFETY: `ubuf` is 4096 bytes of mapped user memory.
            let (oa_reg, oa_file, us_file) = unsafe {
                let reg_dst = ubuf.add(256).cast::<u16>();
                reg_dst.copy_from_nonoverlapping(reg_w.as_ptr(), reg_w.len());
                let file_dst = ubuf.add(512).cast::<u16>();
                file_dst.copy_from_nonoverlapping(file_w.as_ptr(), file_w.len());

                let us_reg = ubuf.add(128).cast::<UNICODE_STRING>();
                us_reg.write(UNICODE_STRING {
                    Length: (reg_w.len() * 2) as u16,
                    MaximumLength: (reg_w.len() * 2) as u16,
                    Buffer: reg_dst,
                });
                let us_file = ubuf.add(160).cast::<UNICODE_STRING>();
                us_file.write(UNICODE_STRING {
                    Length: (file_w.len() * 2) as u16,
                    MaximumLength: (file_w.len() * 2) as u16,
                    Buffer: file_dst,
                });

                let oa_reg = ubuf.cast::<OBJECT_ATTRIBUTES>();
                oa_reg.write(OBJECT_ATTRIBUTES {
                    Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                    RootDirectory: core::ptr::null_mut(),
                    ObjectName: us_reg,
                    Attributes: 0x40,
                    SecurityDescriptor: core::ptr::null_mut(),
                    SecurityQualityOfService: core::ptr::null_mut(),
                });
                let oa_file = ubuf.add(64).cast::<OBJECT_ATTRIBUTES>();
                oa_file.write(OBJECT_ATTRIBUTES {
                    Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                    RootDirectory: core::ptr::null_mut(),
                    ObjectName: us_file,
                    Attributes: 0x40,
                    SecurityDescriptor: core::ptr::null_mut(),
                    SecurityQualityOfService: core::ptr::null_mut(),
                });
                (oa_reg, oa_file, us_file)
            };

            // 1. Without `SeRestorePrivilege` enabled, UserMode `NtLoadKey2` and
            //    `NtUnloadKey2` must return `STATUS_PRIVILEGE_NOT_HELD`.
            let st_load = as_user_mode(|| {
                // SAFETY: `oa_reg` and `oa_file` are mapped user memory.
                unsafe { crate::syscall::nt::NtLoadKey2(oa_reg, oa_file, 0) }
            });
            if st_load != STATUS_PRIVILEGE_NOT_HELD {
                return Err("NtLoadKey2 succeeded without SeRestorePrivilege");
            }
            let st_unload = as_user_mode(|| {
                // SAFETY: `oa_reg` is mapped user memory.
                unsafe { crate::syscall::nt::NtUnloadKey2(oa_reg, 0) }
            });
            if st_unload != STATUS_PRIVILEGE_NOT_HELD {
                return Err("NtUnloadKey2 succeeded without SeRestorePrivilege");
            }
            // Temporarily disable `SeCreatePagefilePrivilege` (15) and
            // `SeLockMemoryPrivilege` (4) on the process token, verify UserMode
            // `NtCreatePagingFile` and `NtLockVirtualMemory(MAP_SYSTEM)` fail
            // with `STATUS_PRIVILEGE_NOT_HELD`, then restore both privileges.
            {
                #[repr(C)]
                struct MmPrivs {
                    count: u32,
                    p0: LUID_AND_ATTRIBUTES,
                    p1: LUID_AND_ATTRIBUTES,
                }
                let mk = |attrs: u32| MmPrivs {
                    count: 2,
                    p0: LUID_AND_ATTRIBUTES {
                        Luid: LUID {
                            LowPart: 15, // SeCreatePagefilePrivilege
                            HighPart: 0,
                        },
                        Attributes: attrs,
                    },
                    p1: LUID_AND_ATTRIBUTES {
                        Luid: LUID {
                            LowPart: 4, // SeLockMemoryPrivilege
                            HighPart: 0,
                        },
                        Attributes: attrs,
                    },
                };
                let dis = mk(0);
                let en = mk(SE_PRIVILEGE_ENABLED);
                // SAFETY: valid kernel buffer passed in `KernelMode`.
                let adj_dis = unsafe {
                    crate::syscall::nt::NtAdjustPrivilegesToken(
                        nk_ntabi::ob::Handle::CURRENT_PROCESS_TOKEN,
                        0,
                        (&raw const dis).cast(),
                        0,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                    )
                };
                if adj_dis != STATUS_SUCCESS {
                    return Err("NtAdjustPrivilegesToken(disable mm privs) failed");
                }
                let min_pf = ubuf.wrapping_add(720).cast::<i64>();
                let max_pf = ubuf.wrapping_add(728).cast::<i64>();
                let lk_base = ubuf.wrapping_add(736).cast::<*mut c_void>();
                let lk_size = ubuf.wrapping_add(744).cast::<usize>();
                // SAFETY: mapped writable user memory.
                unsafe {
                    min_pf.write(2 * 4096);
                    max_pf.write(4 * 4096);
                    lk_base.write(ubuf.cast());
                    lk_size.write(4096);
                }
                let st_pf = as_user_mode(|| {
                    // SAFETY: `us_file`, `min_pf`, `max_pf` are mapped user memory.
                    unsafe { crate::syscall::nt::NtCreatePagingFile(us_file, min_pf, max_pf, 0) }
                });
                let st_sys_lock = as_user_mode(|| {
                    // SAFETY: `lk_base` and `lk_size` are mapped user memory.
                    unsafe {
                        crate::syscall::nt::NtLockVirtualMemory(
                            nk_ntabi::ob::Handle::CURRENT_PROCESS,
                            lk_base,
                            lk_size,
                            2, // MAP_SYSTEM
                        )
                    }
                });
                // SAFETY: restore both privileges unconditionally.
                let _ = unsafe {
                    crate::syscall::nt::NtAdjustPrivilegesToken(
                        nk_ntabi::ob::Handle::CURRENT_PROCESS_TOKEN,
                        0,
                        (&raw const en).cast(),
                        0,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                    )
                };
                if st_pf != STATUS_PRIVILEGE_NOT_HELD {
                    return Err("NtCreatePagingFile succeeded without SeCreatePagefilePrivilege");
                }
                if st_sys_lock != STATUS_PRIVILEGE_NOT_HELD {
                    return Err(
                        "NtLockVirtualMemory(MAP_SYSTEM) succeeded without SeLockMemoryPrivilege",
                    );
                }
            }
            // UserMode KTM handle with `TRANSACTION_QUERY_INFORMATION` (0x1)
            // only must allow `NtQueryInformationTransaction` and reject
            // `NtCommitTransaction` and `NtRollbackTransaction` with
            // `STATUS_ACCESS_DENIED`.
            {
                let tx_h_out = ubuf.wrapping_add(752).cast::<nk_ntabi::ob::Handle>();
                let tx_info = ubuf.wrapping_add(760);
                let tx_ret = ubuf.wrapping_add(792).cast::<u32>();
                let st_tx_create = as_user_mode(|| {
                    // SAFETY: mapped writable user memory for output handle.
                    unsafe {
                        crate::syscall::nt::NtCreateTransaction(
                            tx_h_out,
                            0x0001, // TRANSACTION_QUERY_INFORMATION only
                            core::ptr::null(),
                            core::ptr::null(),
                            nk_ntabi::ob::Handle::NULL,
                            0,
                            0,
                            0,
                            core::ptr::null(),
                            core::ptr::null(),
                        )
                    }
                });
                if st_tx_create != STATUS_SUCCESS {
                    return Err("UserMode NtCreateTransaction(QUERY_ONLY) failed");
                }
                // SAFETY: written by `NtCreateTransaction`.
                let tx_h = unsafe { *tx_h_out };
                let st_q = as_user_mode(|| {
                    // SAFETY: mapped user buffers.
                    unsafe {
                        crate::syscall::nt::NtQueryInformationTransaction(
                            tx_h,
                            0,
                            tx_info.cast(),
                            24,
                            tx_ret,
                        )
                    }
                });
                let st_commit = as_user_mode(|| crate::syscall::nt::NtCommitTransaction(tx_h, 0));
                let st_rb = as_user_mode(|| crate::syscall::nt::NtRollbackTransaction(tx_h, 0));
                let _ =
                    handle::close_for(tx_h.as_u64(), &crate::syscall::capture::Requestor::user());
                if st_q != STATUS_SUCCESS {
                    return Err(
                        "UserMode NtQueryInformationTransaction on QUERY_ONLY handle failed",
                    );
                }
                if st_commit != STATUS_ACCESS_DENIED || st_rb != STATUS_ACCESS_DENIED {
                    return Err("UserMode KTM commit/rollback bypassed handle access rights");
                }
                // Unprivileged UserMode `NtFreezeTransactions` / `NtThawTransactions`
                // must require `SeBackupPrivilege` (disabled by default in Token::system).
                let st_freeze = as_user_mode(|| {
                    // SAFETY: null optional timeouts.
                    unsafe {
                        crate::syscall::nt::NtFreezeTransactions(
                            core::ptr::null(),
                            core::ptr::null(),
                        )
                    }
                });
                #[allow(clippy::redundant_closure)]
                let st_thaw = as_user_mode(|| crate::syscall::nt::NtThawTransactions());
                if st_freeze != STATUS_PRIVILEGE_NOT_HELD || st_thaw != STATUS_PRIVILEGE_NOT_HELD {
                    return Err("UserMode NtFreeze/ThawTransactions bypassed SeBackupPrivilege");
                }
            }

            // 2. Open key with KEY_READ and a read-only file handle (FILE_READ_DATA).
            let key_out = ubuf.wrapping_add(800).cast::<nk_ntabi::ob::Handle>();
            let st_open_k = as_user_mode(|| {
                // SAFETY: valid user pointers.
                unsafe { crate::syscall::nt::NtOpenKey(key_out, 0x0002_0019, oa_reg) }
            });
            if st_open_k != STATUS_SUCCESS {
                return Err("NtOpenKey(Control) failed");
            }
            // SAFETY: `key_out` was written by `NtOpenKey`.
            let key_h = unsafe { *key_out }.as_raw();

            // Create a dummy FILE_OBJECT handle with FILE_READ_DATA only (no FILE_WRITE_DATA).
            let mut file_h: u64 = 0;
            if let Ok((fh, _)) = crate::io::file::open_for(
                &crate::io::file::OpenRequest {
                    desired_access: 0x0001, // FILE_READ_DATA only
                    ..crate::io::file::OpenRequest::new("\\Device\\Null")
                },
                &crate::syscall::capture::Requestor::user(),
            ) {
                file_h = fh;
            }

            // 3. Without `SeBackupPrivilege` enabled, UserMode `NtSaveKey` fails
            //    with `STATUS_PRIVILEGE_NOT_HELD`.
            let st_save_nopriv = as_user_mode(|| {
                crate::syscall::nt::NtSaveKey(
                    nk_ntabi::ob::Handle::from_raw(key_h),
                    nk_ntabi::ob::Handle::from_raw(file_h as *mut c_void),
                )
            });
            if st_save_nopriv != STATUS_PRIVILEGE_NOT_HELD {
                let _ =
                    handle::close_for(key_h as u64, &crate::syscall::capture::Requestor::user());
                if file_h != 0 {
                    let _ = handle::close_for(file_h, &crate::syscall::capture::Requestor::user());
                }
                return Err("NtSaveKey did not require SeBackupPrivilege");
            }

            // 4. Enable `SeBackupPrivilege` & `SeRestorePrivilege` via
            //    `NtAdjustPrivilegesToken`, verify both checks, then restore.
            #[repr(C)]
            struct TwoPrivs {
                count: u32,
                p0: LUID_AND_ATTRIBUTES,
                p1: LUID_AND_ATTRIBUTES,
            }
            let enable_req = TwoPrivs {
                count: 2,
                p0: LUID_AND_ATTRIBUTES {
                    Luid: LUID {
                        LowPart: SE_BACKUP_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    Attributes: SE_PRIVILEGE_ENABLED,
                },
                p1: LUID_AND_ATTRIBUTES {
                    Luid: LUID {
                        LowPart: SE_RESTORE_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    Attributes: SE_PRIVILEGE_ENABLED,
                },
            };
            let disable_req = TwoPrivs {
                count: 2,
                p0: LUID_AND_ATTRIBUTES {
                    Luid: LUID {
                        LowPart: SE_BACKUP_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    Attributes: 0,
                },
                p1: LUID_AND_ATTRIBUTES {
                    Luid: LUID {
                        LowPart: SE_RESTORE_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    Attributes: 0,
                },
            };
            // SAFETY: valid kernel buffer passed in `KernelMode` to adjust token.
            let st_adj = unsafe {
                crate::syscall::nt::NtAdjustPrivilegesToken(
                    nk_ntabi::ob::Handle::CURRENT_PROCESS_TOKEN,
                    0,
                    (&raw const enable_req).cast(),
                    0,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                )
            };
            if st_adj != STATUS_SUCCESS {
                let _ =
                    handle::close_for(key_h as u64, &crate::syscall::capture::Requestor::user());
                if file_h != 0 {
                    let _ = handle::close_for(file_h, &crate::syscall::capture::Requestor::user());
                }
                return Err("NtAdjustPrivilegesToken enable failed");
            }

            let inner_res = (|| -> Result<(), &'static str> {
                // With `SeBackupPrivilege` enabled, a read-only file handle must
                // still be rejected with `STATUS_ACCESS_DENIED`.
                if file_h != 0 {
                    let st_save_ro = as_user_mode(|| {
                        crate::syscall::nt::NtSaveKey(
                            nk_ntabi::ob::Handle::from_raw(key_h),
                            nk_ntabi::ob::Handle::from_raw(file_h as *mut c_void),
                        )
                    });
                    if st_save_ro != STATUS_ACCESS_DENIED {
                        return Err("NtSaveKey accepted read-only file handle");
                    }
                }

                // With `SeRestorePrivilege` enabled, `NtUnloadKey2` on a live
                // unmounted key must return `STATUS_INVALID_PARAMETER` and keep
                // the key intact!
                let st_unload_nonmount = as_user_mode(|| {
                    // SAFETY: `oa_reg` is mapped user memory.
                    unsafe { crate::syscall::nt::NtUnloadKey2(oa_reg, 0) }
                });
                if st_unload_nonmount != STATUS_INVALID_PARAMETER {
                    return Err("NtUnloadKey2 did not reject unmounted key");
                }
                // Verify `Control` key is still alive and openable.
                let verify_out = ubuf.wrapping_add(832).cast::<nk_ntabi::ob::Handle>();
                let st_verify = as_user_mode(|| {
                    // SAFETY: valid user pointers.
                    unsafe { crate::syscall::nt::NtOpenKey(verify_out, 0x0002_0019, oa_reg) }
                });
                if st_verify != STATUS_SUCCESS {
                    return Err("NtUnloadKey2 deleted unmounted Control key");
                }
                // SAFETY: `verify_out` was written by `NtOpenKey`.
                let verify_h = unsafe { *verify_out };
                let _ = handle::close_for(
                    verify_h.as_u64(),
                    &crate::syscall::capture::Requestor::user(),
                );
                Ok(())
            })();

            // Restore SYSTEM token privileges to their default disabled state.
            // SAFETY: valid kernel buffer.
            let _ = unsafe {
                crate::syscall::nt::NtAdjustPrivilegesToken(
                    nk_ntabi::ob::Handle::CURRENT_PROCESS_TOKEN,
                    0,
                    (&raw const disable_req).cast(),
                    0,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                )
            };
            let _ = handle::close_for(key_h as u64, &crate::syscall::capture::Requestor::user());
            if file_h != 0 {
                let _ = handle::close_for(file_h, &crate::syscall::capture::Requestor::user());
            }
            inner_res
        })?
    }

    /// 13. Process creation, job object, and session token hardening:
    ///     - `Nt*JobObject` enforce per-operation handle access masks.
    ///     - Job assignment uses atomic CAS, rejects double assignment &
    ///       terminating processes, and terminates safely with pinned `ObRef`s.
    ///     - `create_minimal` isolates child primary tokens from parent's
    ///       token, and `NtSetInformationToken(TokenSessionId)` enforces
    ///       `TOKEN_ADJUST_SESSIONID`.
    ///     - `NtCreateUserProcess` enforces `PROCESS_CREATE_PROCESS`,
    ///       `TOKEN_ASSIGN_PRIMARY`, and `JOB_OBJECT_ASSIGN_PROCESS`.
    pub(super) fn check_process_job_session_hardening() -> Result<(), &'static str> {
        with_attached_proc(b"pjs-hard", |parent_proc| {
            let ubuf = alloc_user_buf(4096)?;

            // 1. Create a query-only job handle (`JOB_OBJECT_QUERY = 0x0004`)
            //    and verify assign / set / terminate fail with `STATUS_ACCESS_DENIED`.
            let job_q_out = ubuf.cast::<nk_ntabi::ob::Handle>();
            let st_jq = as_user_mode(|| {
                // SAFETY: `job_q_out` is mapped user memory.
                unsafe {
                    crate::syscall::nt::NtCreateJobObject(job_q_out, 0x0004, core::ptr::null())
                }
            });
            if st_jq != STATUS_SUCCESS {
                return Err("NtCreateJobObject(QUERY) failed");
            }
            // SAFETY: `job_q_out` was written by `NtCreateJobObject`.
            let job_q_h = unsafe { *job_q_out };

            let acct_buf = ubuf.wrapping_add(64);
            let st_q = as_user_mode(|| {
                // SAFETY: `acct_buf` is mapped user memory.
                unsafe {
                    crate::syscall::nt::NtQueryInformationJobObject(
                        job_q_h,
                        1,
                        acct_buf.cast(),
                        48,
                        core::ptr::null_mut(),
                    )
                }
            });
            if st_q != STATUS_SUCCESS {
                let _ = handle::close_for(
                    job_q_h.as_u64(),
                    &crate::syscall::capture::Requestor::user(),
                );
                return Err("NtQueryInformationJobObject failed on QUERY handle");
            }
            let st_assign_deny = as_user_mode(|| {
                crate::syscall::nt::NtAssignProcessToJobObject(
                    job_q_h,
                    nk_ntabi::ob::Handle::CURRENT_PROCESS,
                )
            });
            let st_set_deny = as_user_mode(|| {
                // SAFETY: `acct_buf` is mapped user memory.
                unsafe {
                    crate::syscall::nt::NtSetInformationJobObject(job_q_h, 4, acct_buf.cast(), 4)
                }
            });
            let st_term_deny =
                as_user_mode(|| crate::syscall::nt::NtTerminateJobObject(job_q_h, 0));
            if st_assign_deny != STATUS_ACCESS_DENIED
                || st_set_deny != STATUS_ACCESS_DENIED
                || st_term_deny != STATUS_ACCESS_DENIED
            {
                let _ = handle::close_for(
                    job_q_h.as_u64(),
                    &crate::syscall::capture::Requestor::user(),
                );
                return Err("query-only job handle allowed mutating operation");
            }

            // 1b. `NtIsProcessInJob` requires `JOB_OBJECT_QUERY` on a
            //     non-null job handle and `PROCESS_QUERY[_LIMITED]_INFORMATION`
            //     on a non-pseudo process handle.
            let sync_job_out = ubuf.wrapping_add(8).cast::<nk_ntabi::ob::Handle>();
            let st_sj = as_user_mode(|| {
                // SAFETY: `sync_job_out` is mapped user memory.
                unsafe {
                    crate::syscall::nt::NtCreateJobObject(
                        sync_job_out,
                        0x0010_0000,
                        core::ptr::null(),
                    )
                }
            });
            if st_sj != STATUS_SUCCESS {
                let _ = handle::close_for(
                    job_q_h.as_u64(),
                    &crate::syscall::capture::Requestor::user(),
                );
                return Err("NtCreateJobObject(SYNCHRONIZE) failed");
            }
            // SAFETY: `sync_job_out` was written by `NtCreateJobObject`.
            let sync_job_h = unsafe { *sync_job_out };
            // SAFETY: `parent_proc` is a live `Process` object.
            let sync_proc_h = match unsafe {
                crate::object::handle::open_with(
                    parent_proc.cast(),
                    0x0010_0000, // SYNCHRONIZE only
                    crate::lib::object::handles::Attributes::default(),
                    false,
                )
            } {
                Ok(h) => nk_ntabi::ob::Handle::from_u64(h),
                Err(_) => {
                    let _ = handle::close_for(
                        sync_job_h.as_u64(),
                        &crate::syscall::capture::Requestor::user(),
                    );
                    let _ = handle::close_for(
                        job_q_h.as_u64(),
                        &crate::syscall::capture::Requestor::user(),
                    );
                    return Err("open SYNCHRONIZE process handle failed");
                }
            };
            let st_in_job_bad_proc = as_user_mode(|| {
                crate::syscall::nt::NtIsProcessInJob(sync_proc_h, nk_ntabi::ob::Handle::NULL)
            });
            let st_in_job_bad_job = as_user_mode(|| {
                crate::syscall::nt::NtIsProcessInJob(
                    nk_ntabi::ob::Handle::CURRENT_PROCESS,
                    sync_job_h,
                )
            });
            let _ = handle::close_for(
                sync_proc_h.as_u64(),
                &crate::syscall::capture::Requestor::user(),
            );
            let _ = handle::close_for(
                sync_job_h.as_u64(),
                &crate::syscall::capture::Requestor::user(),
            );
            if st_in_job_bad_proc != STATUS_ACCESS_DENIED
                || st_in_job_bad_job != STATUS_ACCESS_DENIED
            {
                let _ = handle::close_for(
                    job_q_h.as_u64(),
                    &crate::syscall::capture::Requestor::user(),
                );
                return Err("NtIsProcessInJob allowed SYNCHRONIZE-only process or job handle");
            }

            // 2. Full-access job + atomic CAS double-assign & terminating-process check.
            let job_a_out = ubuf.wrapping_add(16).cast::<nk_ntabi::ob::Handle>();
            let job_b_out = ubuf.wrapping_add(24).cast::<nk_ntabi::ob::Handle>();
            let st_ja = as_user_mode(|| {
                // SAFETY: mapped user memory.
                unsafe {
                    crate::syscall::nt::NtCreateJobObject(job_a_out, 0x001F_001F, core::ptr::null())
                }
            });
            let st_jb = as_user_mode(|| {
                // SAFETY: mapped user memory.
                unsafe {
                    crate::syscall::nt::NtCreateJobObject(job_b_out, 0x001F_001F, core::ptr::null())
                }
            });
            if st_ja != STATUS_SUCCESS || st_jb != STATUS_SUCCESS {
                let _ = handle::close_for(
                    job_q_h.as_u64(),
                    &crate::syscall::capture::Requestor::user(),
                );
                return Err("NtCreateJobObject(ALL) failed");
            }
            // SAFETY: written above.
            let job_a_h = unsafe { *job_a_out };
            // SAFETY: written above.
            let job_b_h = unsafe { *job_b_out };

            // Create child process (`create_minimal` clones parent's primary token).
            // SAFETY: `parent_proc` is live (`SafeBody`).
            let child_ref = process::create_minimal(b"pjs-chd", unsafe { &*parent_proc }, false)
                .map_err(|_| "create_minimal child failed")?;
            let child_body = child_ref.as_ptr().cast::<u8>();

            // Open a query-only handle to `child` and verify `NtAssignProcessToJobObject`
            // rejects it (needs `PROCESS_SET_QUOTA | PROCESS_TERMINATE`).
            // SAFETY: `child_ref` is live.
            let ch_q_h = unsafe {
                handle::open_with(
                    child_body,
                    0x0400, // PROCESS_QUERY_INFORMATION only
                    crate::lib::object::handles::Attributes::default(),
                    false,
                )
            }
            .map_err(|_| "open query child handle failed")?;
            let st_ch_deny = as_user_mode(|| {
                crate::syscall::nt::NtAssignProcessToJobObject(
                    job_a_h,
                    nk_ntabi::ob::Handle::from_u64(ch_q_h),
                )
            });

            // Open a full handle to `child` and assign to Job A (succeeds), then
            // Job B (fails with `STATUS_ACCESS_DENIED`).
            // SAFETY: `child_ref` is live.
            let ch_all_h = unsafe {
                handle::open_with(
                    child_body,
                    0x001F_FFFF,
                    crate::lib::object::handles::Attributes::default(),
                    false,
                )
            }
            .map_err(|_| "open all child handle failed")?;
            let st_ass_a = as_user_mode(|| {
                crate::syscall::nt::NtAssignProcessToJobObject(
                    job_a_h,
                    nk_ntabi::ob::Handle::from_u64(ch_all_h),
                )
            });
            let st_ass_b = as_user_mode(|| {
                crate::syscall::nt::NtAssignProcessToJobObject(
                    job_b_h,
                    nk_ntabi::ob::Handle::from_u64(ch_all_h),
                )
            });

            // Terminate Job A via `NtTerminateJobObject` (pins member `ObRef`s under lock),
            // then verify assigning the now-terminated child to Job B fails with
            // `STATUS_PROCESS_IS_TERMINATING`.
            let st_term_a =
                as_user_mode(|| crate::syscall::nt::NtTerminateJobObject(job_a_h, STATUS_SUCCESS));
            let st_ass_dead = as_user_mode(|| {
                crate::syscall::nt::NtAssignProcessToJobObject(
                    job_b_h,
                    nk_ntabi::ob::Handle::from_u64(ch_all_h),
                )
            });

            // 3. Session token isolation: changing child's token session ID to 7
            //    must NOT mutate parent's token session ID (remains 0).
            // SAFETY: `child_body` and `parent_proc` are live.
            let (child_tok, parent_tok) = unsafe {
                (
                    crate::process::exports::PsReferencePrimaryToken(child_body.cast())
                        .cast::<u8>(),
                    crate::process::exports::PsReferencePrimaryToken(parent_proc.cast())
                        .cast::<u8>(),
                )
            };
            // SAFETY: `child_tok` is live.
            let tok_ro_h = unsafe {
                handle::open_with(
                    child_tok,
                    0x0008, // TOKEN_QUERY only (no TOKEN_ADJUST_SESSIONID)
                    crate::lib::object::handles::Attributes::default(),
                    false,
                )
            }
            .map_err(|_| "open ro token handle failed")?;
            // SAFETY: `child_tok` is live.
            let tok_rw_h = unsafe {
                handle::open_with(
                    child_tok,
                    0x0108, // TOKEN_QUERY | TOKEN_ADJUST_SESSIONID
                    crate::lib::object::handles::Attributes::default(),
                    false,
                )
            }
            .map_err(|_| "open rw token handle failed")?;
            let sid_buf = ubuf.wrapping_add(128).cast::<u32>();
            // SAFETY: mapped user memory.
            unsafe { sid_buf.write(7u32) };
            let st_tok_deny = as_user_mode(|| {
                // SAFETY: `sid_buf` is mapped user memory.
                unsafe {
                    crate::syscall::nt::NtSetInformationToken(
                        nk_ntabi::ob::Handle::from_u64(tok_ro_h),
                        12, // TokenSessionId
                        sid_buf.cast(),
                        4,
                    )
                }
            });
            let st_tok_ok = as_user_mode(|| {
                // SAFETY: `sid_buf` is mapped user memory.
                unsafe {
                    crate::syscall::nt::NtSetInformationToken(
                        nk_ntabi::ob::Handle::from_u64(tok_rw_h),
                        12, // TokenSessionId
                        sid_buf.cast(),
                        4,
                    )
                }
            });
            // SAFETY: both tokens are live.
            let (child_sid, parent_sid) = unsafe {
                (
                    (&*child_tok.cast::<crate::security::token::TokenBody>()).session_id(),
                    (&*parent_tok.cast::<crate::security::token::TokenBody>()).session_id(),
                )
            };
            // SAFETY: drop temporary primary-token references.
            unsafe {
                object::dereference(child_tok);
                object::dereference(parent_tok);
            }

            // 4. `NtCreateUserProcess` must reject restricted parent / job / token
            //    handles in `PS_ATTRIBUTE_LIST` before creating any process.
            #[repr(C)]
            struct AttrEntry {
                attribute: usize,
                size: usize,
                value: usize,
                return_length: *mut usize,
            }
            #[repr(C)]
            struct TwoAttrList {
                total_length: usize,
                a0: AttrEntry,
                a1: AttrEntry,
            }
            let img_w: Vec<u16> = "\\SystemRoot\\System32\\nkt.exe".encode_utf16().collect();
            let img_dst = ubuf.wrapping_add(512).cast::<u16>();
            // SAFETY: `ubuf` is 4096 bytes of mapped user memory.
            unsafe { img_dst.copy_from_nonoverlapping(img_w.as_ptr(), img_w.len()) };

            let out_ph = ubuf.wrapping_add(256).cast::<nk_ntabi::ob::Handle>();
            let out_th = ubuf.wrapping_add(264).cast::<nk_ntabi::ob::Handle>();
            let list_ptr = ubuf.wrapping_add(1024).cast::<TwoAttrList>();
            let job_arr_ptr = ubuf.wrapping_add(1200).cast::<usize>();
            // SAFETY: mapped user memory.
            unsafe { job_arr_ptr.write(job_q_h.as_usize()) };

            let run_cup_with = |attr_num: usize, val: usize, sz: usize| -> NTSTATUS {
                // SAFETY: mapped user memory.
                unsafe {
                    list_ptr.write(TwoAttrList {
                        total_length: size_of::<TwoAttrList>(),
                        a0: AttrEntry {
                            attribute: 5, // PS_ATTR_IMAGE_NAME
                            size: img_w.len() * 2,
                            value: img_dst.addr(),
                            return_length: core::ptr::null_mut(),
                        },
                        a1: AttrEntry {
                            attribute: attr_num,
                            size: sz,
                            value: val,
                            return_length: core::ptr::null_mut(),
                        },
                    });
                }
                as_user_mode(|| {
                    // SAFETY: user pointers point into mapped `ubuf`.
                    unsafe {
                        crate::syscall::nt::NtCreateUserProcess(
                            out_ph,
                            out_th,
                            0x001F_FFFF,
                            0x001F_FFFF,
                            core::ptr::null(),
                            core::ptr::null(),
                            0,
                            0,
                            core::ptr::null(),
                            core::ptr::null_mut(),
                            list_ptr.cast(),
                        )
                    }
                })
            };
            let st_cup_par = run_cup_with(0, ch_q_h as usize, size_of::<usize>());
            let st_cup_tok = run_cup_with(2, tok_ro_h as usize, size_of::<usize>());
            let st_cup_job = run_cup_with(19, job_arr_ptr.addr(), size_of::<usize>());

            // Clean up all user handles before checking assertions so zero resources leak.
            let _ = handle::close_for(tok_ro_h, &crate::syscall::capture::Requestor::user());
            let _ = handle::close_for(tok_rw_h, &crate::syscall::capture::Requestor::user());
            let _ = handle::close_for(ch_q_h, &crate::syscall::capture::Requestor::user());
            let _ = handle::close_for(ch_all_h, &crate::syscall::capture::Requestor::user());
            let _ = handle::close_for(
                job_q_h.as_u64(),
                &crate::syscall::capture::Requestor::user(),
            );
            let _ = handle::close_for(
                job_a_h.as_u64(),
                &crate::syscall::capture::Requestor::user(),
            );
            let _ = handle::close_for(
                job_b_h.as_u64(),
                &crate::syscall::capture::Requestor::user(),
            );
            drop(child_ref);

            if st_ch_deny != STATUS_ACCESS_DENIED {
                return Err("NtAssignProcessToJobObject accepted query-only process handle");
            }
            if st_ass_a != STATUS_SUCCESS || st_ass_b != STATUS_ACCESS_DENIED {
                return Err("job assignment failed or allowed double assignment");
            }
            if st_term_a != STATUS_SUCCESS || st_ass_dead != STATUS_PROCESS_IS_TERMINATING {
                return Err("job termination or post-termination assign check failed");
            }
            if st_tok_deny != STATUS_ACCESS_DENIED || st_tok_ok != STATUS_SUCCESS {
                return Err("NtSetInformationToken(TokenSessionId) access check failed");
            }
            if child_sid != 7 || parent_sid != 0 {
                return Err("child TokenSessionId mutated parent primary token");
            }
            if st_cup_par != STATUS_ACCESS_DENIED
                || st_cup_tok != STATUS_ACCESS_DENIED
                || st_cup_job != STATUS_ACCESS_DENIED
            {
                return Err("NtCreateUserProcess accepted restricted parent/token/job handle");
            }
            Ok(())
        })?
    }

    /// 14. Ring 3 security boundary regressions: `NtDuplicateObject` escalation,
    ///     `\Device\PhysicalMemory` SD, `NtPowerInformation`/`NtSetSystemInformation`/
    ///     `NtQuerySystemInformation{,Ex}`/`NtLoadDriver` user-mode isolation,
    ///     `NtWaitForSingleObject` non-waitable handle, live `NtAdjustPrivilegesToken`
    ///     visibility in `NtPrivilegeCheck`, `PsImpersonateClient` zero ref leak,
    ///     `NtAllocateLocallyUniqueId` unified LUID space, and `PsGetCurrentSilo` in
    ///     a regular job.
    pub(super) fn check_ring3_security_boundary() -> Result<(), &'static str> {
        use nk_ntabi::se::{LUID, LUID_AND_ATTRIBUTES, PRIVILEGE_SET};
        with_attached_proc(b"h-secb.exe", |proc| -> Result<(), &'static str> {
            let ubuf = alloc_user_buf(memory::PAGE_SIZE)?;

            // 1. `NtDuplicateObject` must deny access escalation in UserMode when
            //    the caller's effective token is denied by the object's SD
            //    (a named event gets the default SYSTEM-only SD, not Everyone),
            //    while an unnamed (null-SD) event allows expansion per Windows 10.
            let ev_slot = ubuf.cast::<nk_ntabi::ob::Handle>();
            let name_wide: alloc::vec::Vec<u16> = "\\BaseNamedObjects\\nk_hardening_dup_ev"
                .encode_utf16()
                .collect();
            let name_dst = ubuf.wrapping_add(0x400).cast::<u16>();
            for (i, &u) in name_wide.iter().enumerate() {
                // SAFETY: `ubuf + 0x400` is writable mapped user memory.
                unsafe { name_dst.add(i).write(u) };
            }
            let us_slot = ubuf
                .wrapping_add(0x380)
                .cast::<nk_ntabi::io::UNICODE_STRING>();
            // SAFETY: `ubuf + 0x380` is writable mapped user memory.
            unsafe {
                us_slot.write(nk_ntabi::io::UNICODE_STRING {
                    Length: (name_wide.len() * 2) as u16,
                    MaximumLength: (name_wide.len() * 2) as u16,
                    Buffer: name_dst,
                });
            }
            let oa_slot = ubuf
                .wrapping_add(0x300)
                .cast::<nk_ntabi::ob::OBJECT_ATTRIBUTES>();
            // SAFETY: `ubuf + 0x300` is writable mapped user memory.
            unsafe {
                oa_slot.write(nk_ntabi::ob::OBJECT_ATTRIBUTES {
                    Length: size_of::<nk_ntabi::ob::OBJECT_ATTRIBUTES>() as u32,
                    RootDirectory: core::ptr::null_mut(),
                    ObjectName: us_slot,
                    Attributes: 0x40, // OBJ_CASE_INSENSITIVE
                    SecurityDescriptor: core::ptr::null_mut(),
                    SecurityQualityOfService: core::ptr::null_mut(),
                });
            }
            let st = as_user_mode(|| {
                // SAFETY: `ev_slot` and `oa_slot` are mapped user memory.
                unsafe { crate::syscall::nt::NtCreateEvent(ev_slot, 0x0010_0000, oa_slot, 0, 0) }
            });
            if st != STATUS_SUCCESS {
                return Err("NtCreateEvent (named) failed");
            }
            // SAFETY: readable user memory.
            let ev_h = unsafe { ev_slot.read() };
            let anon_tok =
                crate::security::token::create(crate::lib::security::token::Token::anonymous())
                    .ok_or("failed to create anonymous token for duplicate escalation test")?;
            let cur_thr = crate::kcore::thread::CurrentThread::current();
            crate::security::impersonate::set(
                &cur_thr,
                Some(crate::security::impersonate::Worn {
                    token: anon_tok.clone(),
                    level: crate::lib::security::token::SECURITY_IMPERSONATION,
                    effective_only: false,
                    copy_on_open: false,
                }),
            );
            let dup_slot = ubuf.wrapping_add(8).cast::<nk_ntabi::ob::Handle>();
            let st_esc = as_user_mode(|| {
                // SAFETY: valid user pointer.
                unsafe {
                    crate::syscall::nt::NtDuplicateObject(
                        nk_ntabi::ob::Handle::CURRENT_PROCESS,
                        ev_h,
                        nk_ntabi::ob::Handle::CURRENT_PROCESS,
                        dup_slot,
                        0x001F_0003, // EVENT_ALL_ACCESS > SYNCHRONIZE
                        0,
                        0,
                    )
                }
            });
            crate::security::impersonate::set(&cur_thr, None);
            drop(anon_tok);
            let _ = as_user_mode(|| crate::syscall::nt::NtClose(ev_h));
            if st_esc != STATUS_ACCESS_DENIED {
                return Err("NtDuplicateObject allowed UserMode access escalation");
            }

            // 2. `NtWaitForSingleObject` on a handle to an object that cannot be
            //    waited on (a directory) is refused instead of bugchecking. A
            //    directory's handle never carries `SYNCHRONIZE`, which its type
            //    does not have, so the refusal is `STATUS_ACCESS_DENIED`, as on
            //    Windows.
            let dir_slot = ubuf.wrapping_add(16).cast::<nk_ntabi::ob::Handle>();
            let st = as_user_mode(|| {
                // SAFETY: `dir_slot` is writable user memory.
                unsafe {
                    crate::syscall::nt::NtCreateDirectoryObject(
                        dir_slot,
                        0x001F_000F,
                        core::ptr::null(),
                    )
                }
            });
            if st != STATUS_SUCCESS {
                return Err("NtCreateDirectoryObject failed");
            }
            // SAFETY: readable user memory.
            let dir_h = unsafe { dir_slot.read() };
            let st_wait = as_user_mode(|| {
                // SAFETY: null timeout.
                unsafe { crate::syscall::nt::NtWaitForSingleObject(dir_h, 0, core::ptr::null()) }
            });
            // User-mode NtSetInformationObject: bad flags buffer -> ACCESS_VIOLATION;
            // session classes 5 & 6 without SeTcbPrivilege -> PRIVILEGE_NOT_HELD.
            let st_set_bad = as_user_mode(|| {
                // SAFETY: intentionally unmapped user pointer to test fault probing.
                unsafe {
                    crate::syscall::nt::NtSetInformationObject(
                        dir_h,
                        4,
                        core::ptr::without_provenance_mut(0x1000),
                        2,
                    )
                }
            });
            let Some(anon_tok_sess) =
                crate::security::token::create(crate::lib::security::token::Token::anonymous())
            else {
                let _ = as_user_mode(|| crate::syscall::nt::NtClose(dir_h));
                return Err("create_anonymous for NtSetInformationObject failed");
            };
            crate::security::impersonate::set(
                &cur_thr,
                Some(crate::security::impersonate::Worn {
                    token: anon_tok_sess.clone(),
                    level: crate::lib::security::token::SECURITY_IMPERSONATION,
                    effective_only: false,
                    copy_on_open: false,
                }),
            );
            let st_sess5 = as_user_mode(|| {
                // SAFETY: zero-length session info call from unprivileged UserMode.
                unsafe {
                    crate::syscall::nt::NtSetInformationObject(dir_h, 5, core::ptr::null_mut(), 0)
                }
            });
            let st_sess6 = as_user_mode(|| {
                // SAFETY: zero-length session object info call from unprivileged UserMode.
                unsafe {
                    crate::syscall::nt::NtSetInformationObject(dir_h, 6, core::ptr::null_mut(), 0)
                }
            });
            crate::security::impersonate::set(&cur_thr, None);
            drop(anon_tok_sess);
            // User-mode NtWaitForMultipleObjects: unreadable handles / timeout ->
            // STATUS_ACCESS_VIOLATION; alertable wait with pending alert -> STATUS_ALERTED;
            // alertable wait with pending user APC -> STATUS_USER_APC.
            let st_wm_bad_h = as_user_mode(|| {
                // SAFETY: intentionally unmapped handles array pointer.
                unsafe {
                    crate::syscall::nt::NtWaitForMultipleObjects(
                        1,
                        core::ptr::without_provenance(0x1000),
                        1, // WaitAny
                        0,
                        core::ptr::null(),
                    )
                }
            });
            let ev_wm_slot = ubuf.wrapping_add(24).cast::<nk_ntabi::ob::Handle>();
            let st_ev_wm = as_user_mode(|| {
                // SAFETY: `ev_wm_slot` is writable user memory.
                unsafe {
                    crate::syscall::nt::NtCreateEvent(
                        ev_wm_slot,
                        0x001F_0003,
                        core::ptr::null(),
                        0,
                        0,
                    )
                }
            });
            let (st_wm_bad_t, st_wm_alert, st_wm_apc) = if st_ev_wm == STATUS_SUCCESS {
                // SAFETY: readable user memory.
                let ev_wm_h = unsafe { ev_wm_slot.read() };
                let timeout_slot = ubuf.wrapping_add(40).cast::<i64>();
                // SAFETY: writable mapped user memory inside `ubuf`.
                unsafe { timeout_slot.write(-500_000) }; // 50 ms bounded wait
                let bad_t = as_user_mode(|| {
                    // SAFETY: `ev_wm_slot` is readable user memory; timeout is unmapped.
                    unsafe {
                        crate::syscall::nt::NtWaitForMultipleObjects(
                            1,
                            ev_wm_slot.cast(),
                            1,
                            0,
                            core::ptr::without_provenance(0x1000),
                        )
                    }
                });
                // Alert current thread in UserMode, then wait alertably.
                // SAFETY: current thread is live.
                unsafe {
                    crate::kcore::wait::alert(
                        cur_thr.ptr(),
                        crate::syscall::capture::PreviousMode::User,
                    )
                };
                let alert_st = as_user_mode(|| {
                    // SAFETY: `ev_wm_slot` and `timeout_slot` are readable user memory.
                    unsafe {
                        crate::syscall::nt::NtWaitForMultipleObjects(
                            1,
                            ev_wm_slot.cast(),
                            1,
                            1, // Alertable
                            timeout_slot,
                        )
                    }
                });
                // Queue a user APC into the thread's active (attached) APC
                // environment, then wait alertably -> STATUS_USER_APC.
                /// # Safety
                /// No-op kernel APC callback used by this selftest.
                unsafe extern "C" fn noop_k(
                    _: *mut nk_ntabi::ke::KAPC,
                    _: *mut nk_ntabi::DriverFn<nk_ntabi::ke::PKNORMAL_ROUTINE>,
                    _: *mut *mut core::ffi::c_void,
                    _: *mut *mut core::ffi::c_void,
                    _: *mut *mut core::ffi::c_void,
                ) {
                }
                /// # Safety
                /// No-op user APC normal routine used by this selftest.
                unsafe extern "C" fn noop_u(
                    _: *mut core::ffi::c_void,
                    _: *mut core::ffi::c_void,
                    _: *mut core::ffi::c_void,
                ) {
                }
                // SAFETY: zeroed `KAPC` initialized before insertion and popped before drop.
                let mut kapc: nk_ntabi::ke::KAPC = unsafe { core::mem::zeroed() };
                // SAFETY: `kapc` lives on this stack and is popped before returning.
                unsafe {
                    crate::kcore::apc::initialize_apc(
                        &raw mut kapc,
                        cur_thr.ptr(),
                        2, // CurrentApcEnvironment
                        Some(noop_k),
                        None,
                        Some(noop_u),
                        crate::syscall::capture::PreviousMode::User,
                        core::ptr::null_mut(),
                    );
                }
                // SAFETY: `kapc` was initialized above.
                let queued = unsafe {
                    crate::kcore::apc::insert_queue_apc(
                        &raw mut kapc,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        0,
                    )
                };
                let apc_st = if queued {
                    let s = as_user_mode(|| {
                        // SAFETY: `ev_wm_slot` and `timeout_slot` are readable user memory.
                        unsafe {
                            crate::syscall::nt::NtWaitForMultipleObjects(
                                1,
                                ev_wm_slot.cast(),
                                1,
                                1, // Alertable
                                timeout_slot,
                            )
                        }
                    });
                    // Drain the pending user APC so `kapc` is unlinked before leaving scope.
                    let _ = crate::kcore::apc::pop_user_apc();
                    s
                } else {
                    STATUS_UNSUCCESSFUL
                };
                let _ = as_user_mode(|| crate::syscall::nt::NtClose(ev_wm_h));
                (bad_t, alert_st, apc_st)
            } else {
                (st_ev_wm, st_ev_wm, st_ev_wm)
            };
            let _ = as_user_mode(|| crate::syscall::nt::NtClose(dir_h));
            if st_wait != STATUS_ACCESS_DENIED {
                return Err(
                    "NtWaitForSingleObject on directory did not return STATUS_ACCESS_DENIED",
                );
            }
            if st_set_bad != STATUS_ACCESS_VIOLATION
                || st_sess5 != nk_ntabi::status::STATUS_PRIVILEGE_NOT_HELD
                || st_sess6 != nk_ntabi::status::STATUS_PRIVILEGE_NOT_HELD
            {
                return Err("user-mode NtSetInformationObject checks failed");
            }
            if st_wm_bad_h != STATUS_ACCESS_VIOLATION
                || st_wm_bad_t != STATUS_ACCESS_VIOLATION
                || st_wm_alert != nk_ntabi::status::STATUS_ALERTED
                || st_wm_apc != nk_ntabi::status::STATUS_USER_APC
            {
                return Err("user-mode NtWaitForMultipleObjects fault/alert/APC checks failed");
            }

            // 3. `NtPowerInformation`: level 41 & DRIPS denied in UserMode;
            //    unknown level returns `STATUS_NOT_IMPLEMENTED`; bad output fails safely.
            let st_po41 = as_user_mode(|| {
                // SAFETY: mapped user buffer.
                unsafe {
                    crate::syscall::nt::NtPowerInformation(
                        41,
                        core::ptr::null_mut(),
                        0,
                        ubuf.cast(),
                        0x40,
                    )
                }
            });
            let st_po_unk = as_user_mode(|| {
                // SAFETY: null buffers.
                unsafe {
                    crate::syscall::nt::NtPowerInformation(
                        9999,
                        core::ptr::null_mut(),
                        0,
                        core::ptr::null_mut(),
                        0,
                    )
                }
            });
            let st_po_bad = as_user_mode(|| {
                // SAFETY: intentionally invalid user output pointer.
                unsafe {
                    crate::syscall::nt::NtPowerInformation(
                        5, // SYSTEM_POWER_CAPABILITIES
                        core::ptr::null_mut(),
                        0,
                        core::ptr::with_exposed_provenance_mut(0x1000),
                        76,
                    )
                }
            });
            if st_po41 != STATUS_ACCESS_DENIED
                || st_po_unk != STATUS_NOT_IMPLEMENTED
                || st_po_bad != STATUS_ACCESS_VIOLATION
            {
                return Err("NtPowerInformation UserMode hardening check failed");
            }

            // 4. `NtSetSystemInformation`: kernel-pointer classes denied; unknown class returns error;
            //    class 82 (`SystemThreadPriorityClientIdInformation`) rejects out-of-range priorities.
            let call_ssi = |class: u32, ptr: *mut c_void, len: u32| {
                as_user_mode(|| {
                    // SAFETY: caller supplies a mapped user buffer or null pointer.
                    unsafe { crate::syscall::nt::NtSetSystemInformation(class, ptr, len) }
                })
            };
            let st_ssi_26 = call_ssi(26, ubuf.cast(), 64);
            let st_ssi_unk = call_ssi(9999, core::ptr::null_mut(), 0);
            if st_ssi_26 != STATUS_ACCESS_DENIED || st_ssi_unk != STATUS_INVALID_INFO_CLASS {
                return Err("NtSetSystemInformation UserMode hardening check failed");
            }
            for bad_prio in [-1i32, 0, 32] {
                let info_ptr = ubuf
                    .wrapping_add(0x400)
                    .cast::<nk_ntabi::sysinfo::SYSTEM_THREAD_CID_PRIORITY_INFORMATION>();
                // SAFETY: `ubuf` is mapped writable user memory.
                unsafe {
                    info_ptr.write(nk_ntabi::sysinfo::SYSTEM_THREAD_CID_PRIORITY_INFORMATION {
                        ClientId: nk_ntabi::user::CLIENT_ID {
                            UniqueProcess: nk_ntabi::ob::Handle::from_usize(
                                crate::process::process::current_pid(),
                            ),
                            UniqueThread: nk_ntabi::ob::Handle::from_usize(
                                crate::process::process::current_tid(),
                            ),
                        },
                        Priority: bad_prio,
                        _pad: 0,
                    });
                }
                let st_bad = call_ssi(
                    82,
                    info_ptr.cast(),
                    size_of::<nk_ntabi::sysinfo::SYSTEM_THREAD_CID_PRIORITY_INFORMATION>() as u32,
                );
                if st_bad != STATUS_INVALID_PARAMETER {
                    return Err("NtSetSystemInformation(82) accepted out-of-range priority");
                }
            }

            // 5. `NtQuerySystemInformation` with huge length & `NtQuerySystemInformationEx` unknown class.
            let st_qsi_huge = as_user_mode(|| {
                // SAFETY: `length = u32::MAX` must be rejected before allocation.
                unsafe {
                    crate::syscall::nt::NtQuerySystemInformation(
                        0,
                        ubuf.cast(),
                        u32::MAX,
                        core::ptr::null_mut(),
                    )
                }
            });
            let st_qsie_unk = as_user_mode(|| {
                // SAFETY: non-null 4-byte user input so we reach the unknown-class arm.
                unsafe {
                    crate::syscall::nt::NtQuerySystemInformationEx(
                        9999,
                        ubuf.cast(),
                        4,
                        core::ptr::null_mut(),
                        0,
                        core::ptr::null_mut(),
                    )
                }
            });
            if st_qsi_huge == STATUS_SUCCESS || st_qsie_unk != STATUS_INVALID_INFO_CLASS {
                return Err("NtQuerySystemInformation{,Ex} UserMode hardening check failed");
            }

            // 6. `NtLoadDriver` without `SeLoadDriverPrivilege` enabled -> `STATUS_PRIVILEGE_NOT_HELD`.
            let st_ld = as_user_mode(|| {
                // SAFETY: privilege check runs before dereferencing pointer.
                unsafe { crate::syscall::nt::NtLoadDriver(core::ptr::null()) }
            });
            if st_ld != STATUS_PRIVILEGE_NOT_HELD {
                return Err("NtLoadDriver in UserMode did not enforce SeLoadDriverPrivilege");
            }

            // 7. `\Device\PhysicalMemory` denied to non-SYSTEM (anonymous impersonation),
            //    and `PsImpersonateClient` does not leak token pointer references.
            let anon = crate::security::token::anonymous();
            // SAFETY: `anon` is the live eternal anonymous token.
            let refs_before = unsafe { object::pointer_count(anon.cast()).load(Ordering::Acquire) };
            // SAFETY: current thread and `anon` are live.
            let st_imp = unsafe {
                crate::security::exports::PsImpersonateClient(
                    thread::CurrentThread::current().ptr().cast(),
                    anon.cast(),
                    0,
                    0,
                    2, // SecurityImpersonation
                )
            };
            if st_imp != STATUS_SUCCESS {
                return Err("PsImpersonateClient failed");
            }
            let pm_path: Vec<u16> = "\\Device\\PhysicalMemory".encode_utf16().collect();
            let pm_dst = ubuf.wrapping_add(0x200).cast::<u16>();
            let pm_us = ubuf.wrapping_add(0x300).cast::<UNICODE_STRING>();
            let pm_oa = ubuf.wrapping_add(0x320).cast::<OBJECT_ATTRIBUTES>();
            let pm_h = ubuf.wrapping_add(0x360).cast::<nk_ntabi::ob::Handle>();
            // SAFETY: mapped user memory.
            unsafe {
                pm_dst.copy_from_nonoverlapping(pm_path.as_ptr(), pm_path.len());
                pm_us.write(UNICODE_STRING {
                    Length: (pm_path.len() * 2) as u16,
                    MaximumLength: (pm_path.len() * 2) as u16,
                    Buffer: pm_dst,
                });
                pm_oa.write(OBJECT_ATTRIBUTES {
                    Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                    RootDirectory: core::ptr::null_mut(),
                    ObjectName: pm_us,
                    Attributes: 0x40,
                    SecurityDescriptor: core::ptr::null_mut(),
                    SecurityQualityOfService: core::ptr::null_mut(),
                });
            }
            let st_pm = as_user_mode(|| {
                // SAFETY: mapped user pointers.
                unsafe {
                    crate::syscall::nt::NtOpenSection(
                        pm_h, 0x0004, /* SECTION_MAP_READ */
                        pm_oa,
                    )
                }
            });
            crate::security::exports::PsRevertToSelf();
            // SAFETY: `anon` is live.
            let refs_after = unsafe { object::pointer_count(anon.cast()).load(Ordering::Acquire) };
            if st_pm != STATUS_ACCESS_DENIED {
                return Err("\\Device\\PhysicalMemory was not denied to non-SYSTEM caller");
            }
            if refs_after != refs_before {
                return Err("PsImpersonateClient + PsRevertToSelf leaked a token reference");
            }

            // 8. `NtAdjustPrivilegesToken` live propagation into `NtPrivilegeCheck`.
            let tok_slot = ubuf.wrapping_add(0x400).cast::<nk_ntabi::ob::Handle>();
            let dup_tok_slot = ubuf.wrapping_add(0x408).cast::<nk_ntabi::ob::Handle>();
            let st_opt = as_user_mode(|| {
                // SAFETY: mapped user pointer.
                unsafe {
                    crate::syscall::nt::NtOpenProcessTokenEx(
                        nk_ntabi::ob::Handle::CURRENT_PROCESS,
                        0x0002 | 0x0008 | 0x0020, // DUPLICATE | QUERY | ADJUST_PRIVILEGES
                        0,
                        tok_slot,
                    )
                }
            });
            if st_opt != STATUS_SUCCESS {
                return Err("NtOpenProcessTokenEx failed");
            }
            // SAFETY: readable user slot.
            let tok_h = unsafe { tok_slot.read() };
            let st_dt = as_user_mode(|| {
                // SAFETY: mapped user pointer.
                unsafe {
                    crate::syscall::nt::NtDuplicateToken(
                        tok_h,
                        0x0008 | 0x0020,
                        core::ptr::null(),
                        0,
                        2, // TokenImpersonation
                        dup_tok_slot,
                    )
                }
            });
            let _ = as_user_mode(|| crate::syscall::nt::NtClose(tok_h));
            if st_dt != STATUS_SUCCESS {
                return Err("NtDuplicateToken failed");
            }
            // SAFETY: readable user slot.
            let dup_tok_h = unsafe { dup_tok_slot.read() };
            let ps_ptr = ubuf.wrapping_add(0x420).cast::<PRIVILEGE_SET>();
            let res_ptr = ubuf.wrapping_add(0x460);
            // SAFETY: mapped user memory.
            unsafe {
                ps_ptr.write(PRIVILEGE_SET {
                    PrivilegeCount: 1,
                    Control: 1, // PRIVILEGE_SET_ALL_NECESSARY
                    Privilege: [LUID_AND_ATTRIBUTES {
                        Luid: LUID {
                            LowPart: crate::lib::security::token::SE_CHANGE_NOTIFY_PRIVILEGE as u32,
                            HighPart: 0,
                        },
                        Attributes: 0,
                    }],
                });
            }
            let st_pc1 = as_user_mode(|| {
                // SAFETY: mapped user pointers.
                unsafe { crate::syscall::nt::NtPrivilegeCheck(dup_tok_h, ps_ptr.cast(), res_ptr) }
            });
            // SAFETY: mapped user memory.
            let held_before = unsafe { res_ptr.read() };

            // `NtAdjustPrivilegesToken` with a non-null `PreviousState`
            // buffer that is too small must return `STATUS_BUFFER_TOO_SMALL`,
            // report `ReturnLength > 0`, and NOT modify the token's privileges.
            let prev_buf_ptr = ubuf.wrapping_add(0x460);
            let ret_len_ptr = ubuf.wrapping_add(0x470).cast::<u32>();
            // SAFETY: mapped user memory.
            unsafe { ret_len_ptr.write(0) };
            let st_small = as_user_mode(|| {
                // SAFETY: mapped user pointers; buffer_length=0 is too small.
                unsafe {
                    crate::syscall::nt::NtAdjustPrivilegesToken(
                        dup_tok_h,
                        1, // disable_all_privileges
                        core::ptr::null(),
                        0,
                        prev_buf_ptr.cast(),
                        ret_len_ptr,
                    )
                }
            });
            // SAFETY: mapped user memory.
            let small_needed = unsafe { ret_len_ptr.read() };
            let st_pc_after_small = as_user_mode(|| {
                // SAFETY: mapped user pointers.
                unsafe { crate::syscall::nt::NtPrivilegeCheck(dup_tok_h, ps_ptr.cast(), res_ptr) }
            });
            // SAFETY: mapped user memory.
            let held_after_small = unsafe { res_ptr.read() };
            if st_small != STATUS_BUFFER_TOO_SMALL
                || small_needed == 0
                || st_pc_after_small != STATUS_SUCCESS
                || held_after_small != 1
            {
                let _ = as_user_mode(|| crate::syscall::nt::NtClose(dup_tok_h));
                return Err("NtAdjustPrivilegesToken mutated token on STATUS_BUFFER_TOO_SMALL");
            }

            let st_adj = as_user_mode(|| {
                // SAFETY: disable all privileges on the duplicate token.
                unsafe {
                    crate::syscall::nt::NtAdjustPrivilegesToken(
                        dup_tok_h,
                        1, // disable_all_privileges
                        core::ptr::null(),
                        0,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                    )
                }
            });
            let st_pc2 = as_user_mode(|| {
                // SAFETY: mapped user pointers.
                unsafe { crate::syscall::nt::NtPrivilegeCheck(dup_tok_h, ps_ptr.cast(), res_ptr) }
            });
            // SAFETY: mapped user memory.
            let held_after = unsafe { res_ptr.read() };
            let _ = as_user_mode(|| crate::syscall::nt::NtClose(dup_tok_h));
            if st_pc1 != STATUS_SUCCESS
                || held_before != 1
                || st_adj != STATUS_SUCCESS
                || st_pc2 != STATUS_SUCCESS
                || held_after != 0
            {
                return Err("NtAdjustPrivilegesToken did not take effect in NtPrivilegeCheck");
            }

            // 9. `NtAllocateLocallyUniqueId` shares `se::token::allocate_luid`.
            let luid_ptr = ubuf.wrapping_add(0x480).cast::<u64>();
            let k_luid = crate::security::token::allocate_luid();
            let st_luid = as_user_mode(|| {
                // SAFETY: mapped user slot.
                unsafe { crate::syscall::nt::NtAllocateLocallyUniqueId(luid_ptr) }
            });
            // SAFETY: mapped user slot.
            let u_luid = unsafe { luid_ptr.read() };
            if st_luid != STATUS_SUCCESS || u_luid <= k_luid {
                return Err("NtAllocateLocallyUniqueId did not use shared LUID counter");
            }

            // 10. `PsGetCurrentSilo` returns host silo (null) when attached process is in a regular job.
            let job_slot = ubuf.wrapping_add(0x4A0).cast::<nk_ntabi::ob::Handle>();
            let st_job = as_user_mode(|| {
                // SAFETY: mapped user slot.
                unsafe {
                    crate::syscall::nt::NtCreateJobObject(job_slot, 0x001F_001F, core::ptr::null())
                }
            });
            if st_job != STATUS_SUCCESS {
                return Err("NtCreateJobObject failed");
            }
            // SAFETY: mapped user slot.
            let job_h = unsafe { job_slot.read() };
            let st_assign = as_user_mode(|| {
                crate::syscall::nt::NtAssignProcessToJobObject(
                    job_h,
                    nk_ntabi::ob::Handle::CURRENT_PROCESS,
                )
            });
            let silo = crate::process::exports::PsGetCurrentSilo();
            let _ = as_user_mode(|| crate::syscall::nt::NtClose(job_h));
            let _ = proc;
            if st_assign != STATUS_SUCCESS || !silo.is_null() {
                return Err("PsGetCurrentSilo failed or returned non-null in a regular job");
            }

            // 11. `NtDuplicateObject` SD access check on UserMode access expansion:
            //     permissive SD allows upgrading SYNCHRONIZE -> EVENT_ALL_ACCESS,
            //     while restrictive SD denies it with `STATUS_ACCESS_DENIED`.
            let test_dup_sd = |sddl: &str, expect_ok: bool| -> Result<(), &'static str> {
                let sd_bytes =
                    crate::lib::security::sddl::parse(sddl).map_err(|_| "sddl parse failed")?;
                let sd_ptr = ubuf.wrapping_add(0x500);
                let oa_ptr = ubuf.wrapping_add(0x600).cast::<OBJECT_ATTRIBUTES>();
                let ev_out = ubuf.wrapping_add(0x640).cast::<nk_ntabi::ob::Handle>();
                let dup_out = ubuf.wrapping_add(0x648).cast::<nk_ntabi::ob::Handle>();
                // SAFETY: `ubuf` is mapped writable user memory (4 KiB).
                unsafe {
                    core::ptr::copy_nonoverlapping(sd_bytes.as_ptr(), sd_ptr, sd_bytes.len());
                    oa_ptr.write(OBJECT_ATTRIBUTES {
                        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                        RootDirectory: core::ptr::null_mut(),
                        ObjectName: core::ptr::null_mut(),
                        Attributes: 0,
                        SecurityDescriptor: sd_ptr.cast(),
                        SecurityQualityOfService: core::ptr::null_mut(),
                    });
                }
                let st_c = as_user_mode(|| {
                    // SAFETY: mapped user pointers.
                    unsafe { crate::syscall::nt::NtCreateEvent(ev_out, 0x0010_0000, oa_ptr, 0, 0) }
                });
                if st_c != STATUS_SUCCESS {
                    return Err("NtCreateEvent with explicit SD failed");
                }
                // SAFETY: mapped user memory.
                let h = unsafe { ev_out.read() };
                let st_d = as_user_mode(|| {
                    // SAFETY: mapped user pointers.
                    unsafe {
                        crate::syscall::nt::NtDuplicateObject(
                            nk_ntabi::ob::Handle::CURRENT_PROCESS,
                            h,
                            nk_ntabi::ob::Handle::CURRENT_PROCESS,
                            dup_out,
                            0x001F_0003, // EVENT_ALL_ACCESS > SYNCHRONIZE
                            0,
                            0,
                        )
                    }
                });
                let _ = as_user_mode(|| crate::syscall::nt::NtClose(h));
                if st_d == STATUS_SUCCESS {
                    // SAFETY: mapped user memory.
                    let dh = unsafe { dup_out.read() };
                    let _ = as_user_mode(|| crate::syscall::nt::NtClose(dh));
                }
                if expect_ok && st_d != STATUS_SUCCESS {
                    return Err("NtDuplicateObject denied UserMode upgrade allowed by object SD");
                }
                if !expect_ok && st_d != STATUS_ACCESS_DENIED {
                    return Err("NtDuplicateObject allowed UserMode upgrade denied by object SD");
                }
                Ok(())
            };
            test_dup_sd("O:SYG:SYD:P(A;;0x001F0003;;;WD)", true)?;
            test_dup_sd("O:SYG:SYD:P(A;;0x00100000;;;WD)", false)?;

            // 12. `OBJ_OPENIF` on existing named Job, IoCompletion, and Timer
            //     objects must check caller access against the object's SD.
            {
                let sd_bytes = crate::lib::security::sddl::parse("O:SYG:SYD:P(A;;0x00100000;;;WD)")
                    .map_err(|_| "sddl parse failed")?;
                let sd_ptr = ubuf.wrapping_add(0x500);
                let oa_ptr = ubuf.wrapping_add(0x600).cast::<OBJECT_ATTRIBUTES>();
                let us_ptr = ubuf
                    .wrapping_add(0x630)
                    .cast::<nk_ntabi::io::UNICODE_STRING>();
                let name_ptr = ubuf.wrapping_add(0x660).cast::<u16>();
                let out1 = ubuf.wrapping_add(0x640).cast::<nk_ntabi::ob::Handle>();
                let out2 = ubuf.wrapping_add(0x648).cast::<nk_ntabi::ob::Handle>();
                let check_openif = |path: &str, kind: u8| -> Result<(), &'static str> {
                    let utf16: alloc::vec::Vec<u16> = path.encode_utf16().collect();
                    let byte_len = (utf16.len() * 2) as u16;
                    // SAFETY: `ubuf` is mapped writable user memory; closures run in UserMode
                    // against the prepared user structs inside `ubuf`.
                    let (st_create, h1, st_openif, h2) = unsafe {
                        core::ptr::copy_nonoverlapping(sd_bytes.as_ptr(), sd_ptr, sd_bytes.len());
                        core::ptr::copy_nonoverlapping(utf16.as_ptr(), name_ptr, utf16.len());
                        us_ptr.write(nk_ntabi::io::UNICODE_STRING {
                            Length: byte_len,
                            MaximumLength: byte_len,
                            Buffer: name_ptr,
                        });
                        oa_ptr.write(OBJECT_ATTRIBUTES {
                            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                            RootDirectory: core::ptr::null_mut(),
                            ObjectName: us_ptr,
                            Attributes: nk_ntabi::ob::OBJ_CASE_INSENSITIVE,
                            SecurityDescriptor: sd_ptr.cast(),
                            SecurityQualityOfService: core::ptr::null_mut(),
                        });
                        out1.write(nk_ntabi::ob::Handle::NULL);
                        out2.write(nk_ntabi::ob::Handle::NULL);
                        let st_c = as_user_mode(|| match kind {
                            0 => crate::syscall::nt::NtCreateJobObject(out1, 0, oa_ptr),
                            1 => crate::syscall::nt::NtCreateIoCompletion(
                                out1,
                                0x001F_0003,
                                oa_ptr,
                                0,
                            ),
                            _ => crate::syscall::nt::NtCreateTimer(out1, 0x001F_0003, oa_ptr, 0),
                        });
                        let h1 = out1.read();
                        (*oa_ptr).Attributes |= nk_ntabi::ob::OBJ_OPENIF;
                        (*oa_ptr).SecurityDescriptor = core::ptr::null_mut();
                        let st_o = as_user_mode(|| match kind {
                            0 => crate::syscall::nt::NtCreateJobObject(out2, 0, oa_ptr),
                            1 => crate::syscall::nt::NtCreateIoCompletion(
                                out2,
                                0x001F_0003,
                                oa_ptr,
                                0,
                            ),
                            _ => crate::syscall::nt::NtCreateTimer(out2, 0x001F_0003, oa_ptr, 0),
                        });
                        let h2 = out2.read();
                        (st_c, h1, st_o, h2)
                    };
                    if h2 != nk_ntabi::ob::Handle::NULL {
                        let _ = as_user_mode(|| crate::syscall::nt::NtClose(h2));
                    }
                    if h1 != nk_ntabi::ob::Handle::NULL {
                        let _ = as_user_mode(|| crate::syscall::nt::NtClose(h1));
                    }
                    if st_create != STATUS_SUCCESS {
                        return Err("OBJ_OPENIF test initial named create failed");
                    }
                    if st_openif != STATUS_ACCESS_DENIED {
                        return Err(
                            "OBJ_OPENIF granted access to existing object despite restrictive SD",
                        );
                    }
                    Ok(())
                };
                check_openif("\\BaseNamedObjects\\nk_openif_job", 0)?;
                check_openif("\\BaseNamedObjects\\nk_openif_iocp", 1)?;
                check_openif("\\BaseNamedObjects\\nk_openif_tmr", 2)?;
            }

            // 12b. `NtTraceControl(QueryLogger)` with an unprobed output pointer
            //      near `usize::MAX` must return `STATUS_ACCESS_VIOLATION`
            //      rather than overflowing `out_base_addr + WMI_LOGGER_INFO_SIZE`.
            {
                let in_ptr = ubuf.wrapping_add(0x400);
                let out_ptr = ubuf.wrapping_add(0x500);
                let ret_ptr = ubuf.wrapping_add(0x600).cast::<u32>();
                let name: [u16; 8] = (*b"nk_etw_o").map(u16::from);
                let total: u32 = 0xB0 + 18;
                // SAFETY: `ubuf` is mapped writable user memory (4 KiB); `in_ptr`..`in_ptr+0xC2`
                // and `out_ptr`..`out_ptr+0xC2` are disjoint within `ubuf`.
                let (st_start, st_ovf) = unsafe {
                    core::ptr::write_bytes(in_ptr, 0, total as usize);
                    core::ptr::write_bytes(out_ptr, 0, total as usize);
                    in_ptr.cast::<u32>().write_unaligned(total);
                    in_ptr.add(0x40).cast::<u32>().write_unaligned(0x0000_0100); // REAL_TIME
                    // LoggerName UNICODE_STRING at +0x90 pointing to inline UTF-16 at +0xB0.
                    in_ptr.add(0x90).cast::<u16>().write_unaligned(16);
                    in_ptr.add(0x92).cast::<u16>().write_unaligned(18);
                    in_ptr
                        .add(0x98)
                        .cast::<u64>()
                        .write_unaligned(in_ptr.add(0xB0).addr() as u64);
                    core::ptr::copy_nonoverlapping(
                        name.as_ptr(),
                        in_ptr.add(0xB0).cast::<u16>(),
                        name.len(),
                    );
                    let st_s = as_user_mode(|| {
                        crate::syscall::nt::NtTraceControl(
                            1,
                            in_ptr.cast(),
                            total,
                            out_ptr.cast(),
                            total,
                            ret_ptr,
                        )
                    });
                    let st_q = as_user_mode(|| {
                        crate::syscall::nt::NtTraceControl(
                            3,
                            in_ptr.cast(),
                            total,
                            core::ptr::without_provenance_mut(usize::MAX - 0x7F),
                            total,
                            ret_ptr,
                        )
                    });
                    let _ = as_user_mode(|| {
                        crate::syscall::nt::NtTraceControl(
                            2,
                            in_ptr.cast(),
                            total,
                            out_ptr.cast(),
                            total,
                            ret_ptr,
                        )
                    });
                    (st_s, st_q)
                };
                if st_start != STATUS_SUCCESS {
                    return Err("NtTraceControl(StartLogger) for overflow test failed");
                }
                if st_ovf != STATUS_ACCESS_VIOLATION {
                    return Err(
                        "NtTraceControl(QueryLogger) near usize::MAX did not return STATUS_ACCESS_VIOLATION",
                    );
                }
            }

            // 13. unprivileged RT priority & break-on-termination
            //     denied, sticky mitigation & DEP flags enforced, cross-process `ProcessCookie`
            //     denied, and `SystemBootEntropyInformation` denied from `UserMode`.
            {
                // Attach a minimal `UserProcessState` to `proc` so `mitigation_policies`,
                // `execute_flags`, and `cookie` are backed by real per-process state.
                // SAFETY: `proc` is our freshly created minimal process with no user state yet.
                unsafe { &*proc }.set_user_state(crate::testhooks::minimal_user_process_state());
                let cur_thr = crate::kcore::thread::CurrentThread::current().ptr();
                let unpriv_tok =
                    crate::security::token::create(crate::lib::security::token::Token::anonymous())
                        .ok_or("failed to create anonymous token for hardening test")?;
                // Prepare a SYSTEM-only directory + symlink to `\Device\Null` so we
                // can verify an unprivileged UserMode `NtCreateTransactionManager`
                // cannot open a privileged log path as KernelMode.
                let tm_dir_sd =
                    crate::lib::security::sddl::parse("O:SYG:SYD:P(A;;0x000F000F;;;SY)")
                        .map_err(|_| "sddl parse for TM log ACL test failed")?;
                let tm_dir_name: alloc::vec::Vec<u16> =
                    "\\BaseNamedObjects\\nk_tm_priv".encode_utf16().collect();
                let tm_link_name: alloc::vec::Vec<u16> = "\\BaseNamedObjects\\nk_tm_priv\\log"
                    .encode_utf16()
                    .collect();
                let tm_target_name: alloc::vec::Vec<u16> =
                    "\\Device\\Null".encode_utf16().collect();
                // SAFETY: `cur_thr` is current thread, `unpriv_tok` is live, and `ubuf`
                // is mapped writable user memory.
                let (st_tm_setup, st_tm_unpriv) = unsafe {
                    let mut dir_us = nk_ntabi::io::UNICODE_STRING {
                        Length: (tm_dir_name.len() * 2) as u16,
                        MaximumLength: (tm_dir_name.len() * 2) as u16,
                        Buffer: tm_dir_name.as_ptr().cast_mut(),
                    };
                    let mut dir_oa = OBJECT_ATTRIBUTES {
                        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                        RootDirectory: core::ptr::null_mut(),
                        ObjectName: &raw mut dir_us,
                        Attributes: nk_ntabi::ob::OBJ_CASE_INSENSITIVE,
                        SecurityDescriptor: tm_dir_sd.as_ptr().cast_mut().cast(),
                        SecurityQualityOfService: core::ptr::null_mut(),
                    };
                    let mut dir_h = nk_ntabi::ob::Handle::NULL;
                    let s_dir = crate::syscall::nt::NtCreateDirectoryObject(
                        &raw mut dir_h,
                        0x000F_000F,
                        &raw mut dir_oa,
                    );
                    let mut link_us = nk_ntabi::io::UNICODE_STRING {
                        Length: (tm_link_name.len() * 2) as u16,
                        MaximumLength: (tm_link_name.len() * 2) as u16,
                        Buffer: tm_link_name.as_ptr().cast_mut(),
                    };
                    let mut tgt_us = nk_ntabi::io::UNICODE_STRING {
                        Length: (tm_target_name.len() * 2) as u16,
                        MaximumLength: (tm_target_name.len() * 2) as u16,
                        Buffer: tm_target_name.as_ptr().cast_mut(),
                    };
                    let mut link_oa = OBJECT_ATTRIBUTES {
                        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                        RootDirectory: core::ptr::null_mut(),
                        ObjectName: &raw mut link_us,
                        Attributes: nk_ntabi::ob::OBJ_CASE_INSENSITIVE,
                        SecurityDescriptor: core::ptr::null_mut(),
                        SecurityQualityOfService: core::ptr::null_mut(),
                    };
                    let mut link_h = nk_ntabi::ob::Handle::NULL;
                    let s_link = if s_dir == STATUS_SUCCESS {
                        crate::syscall::nt::NtCreateSymbolicLinkObject(
                            &raw mut link_h,
                            0x000F_0001,
                            &raw mut link_oa,
                            &raw mut tgt_us,
                        )
                    } else {
                        s_dir
                    };
                    // Verify duplicate KTM RM and TX GUIDs are rejected with
                    // `STATUS_OBJECT_NAME_COLLISION` rather than overwriting registry entries.
                    let mut vtm_h = nk_ntabi::ob::Handle::NULL;
                    let mut rm1_h = nk_ntabi::ob::Handle::NULL;
                    let mut rm2_h = nk_ntabi::ob::Handle::NULL;
                    let mut tx1_h = nk_ntabi::ob::Handle::NULL;
                    let mut tx2_h = nk_ntabi::ob::Handle::NULL;
                    let dup_rm_guid = nk_ntabi::etw::GUID {
                        Data1: 0x1122_3344,
                        Data2: 0x5566,
                        Data3: 0x7788,
                        Data4: [1, 2, 3, 4, 5, 6, 7, 8],
                    };
                    let dup_tx_guid = nk_ntabi::etw::GUID {
                        Data1: 0x8877_6655,
                        Data2: 0x4433,
                        Data3: 0x2211,
                        Data4: [8, 7, 6, 5, 4, 3, 2, 1],
                    };
                    let mut st_rm_dup = STATUS_SUCCESS;
                    let mut st_tx_dup = STATUS_SUCCESS;
                    if crate::syscall::zw::ZwCreateTransactionManager(
                        &raw mut vtm_h,
                        0x001F_003F,
                        core::ptr::null(),
                        core::ptr::null(),
                        1, // TRANSACTION_MANAGER_VOLATILE
                        0,
                    ) == STATUS_SUCCESS
                        && crate::syscall::zw::ZwRecoverTransactionManager(vtm_h) == STATUS_SUCCESS
                    {
                        if crate::syscall::zw::ZwCreateResourceManager(
                            &raw mut rm1_h,
                            0x001F_003F,
                            vtm_h,
                            &raw const dup_rm_guid,
                            core::ptr::null(),
                            1,
                            core::ptr::null(),
                        ) == STATUS_SUCCESS
                        {
                            st_rm_dup = crate::syscall::zw::ZwCreateResourceManager(
                                &raw mut rm2_h,
                                0x001F_003F,
                                vtm_h,
                                &raw const dup_rm_guid,
                                core::ptr::null(),
                                1,
                                core::ptr::null(),
                            );
                        }
                        if crate::syscall::zw::ZwCreateTransaction(
                            &raw mut tx1_h,
                            0x001F_003F,
                            core::ptr::null(),
                            &raw const dup_tx_guid,
                            vtm_h,
                            0,
                            0,
                            0,
                            core::ptr::null(),
                            core::ptr::null(),
                        ) == STATUS_SUCCESS
                        {
                            st_tx_dup = crate::syscall::zw::ZwCreateTransaction(
                                &raw mut tx2_h,
                                0x001F_003F,
                                core::ptr::null(),
                                &raw const dup_tx_guid,
                                vtm_h,
                                0,
                                0,
                                0,
                                core::ptr::null(),
                                core::ptr::null(),
                            );
                        }
                    }
                    for h in [tx2_h, tx1_h, rm2_h, rm1_h, vtm_h] {
                        if !h.is_null() {
                            let _ = crate::syscall::zw::ZwClose(h);
                        }
                    }
                    if st_rm_dup != STATUS_OBJECT_NAME_COLLISION
                        || st_tx_dup != STATUS_OBJECT_NAME_COLLISION
                    {
                        if !link_h.is_null() {
                            let _ = crate::syscall::nt::NtClose(link_h);
                        }
                        if !dir_h.is_null() {
                            let _ = crate::syscall::nt::NtClose(dir_h);
                        }
                        return Err(
                            "KTM registry allowed duplicate RM/TX GUID instead of STATUS_OBJECT_NAME_COLLISION",
                        );
                    }
                    crate::security::impersonate::set(
                        &*cur_thr,
                        Some(crate::security::impersonate::Worn {
                            token: unpriv_tok.clone(),
                            level: crate::lib::security::token::SECURITY_IMPERSONATION,
                            effective_only: false,
                            copy_on_open: false,
                        }),
                    );
                    let log_us_u = ubuf
                        .wrapping_add(0x400)
                        .cast::<nk_ntabi::io::UNICODE_STRING>();
                    let log_buf_u = ubuf.wrapping_add(0x420).cast::<u16>();
                    let tm_h_u = ubuf.wrapping_add(0x4E0).cast::<nk_ntabi::ob::Handle>();
                    core::ptr::copy_nonoverlapping(
                        tm_link_name.as_ptr(),
                        log_buf_u,
                        tm_link_name.len(),
                    );
                    log_us_u.write(nk_ntabi::io::UNICODE_STRING {
                        Length: (tm_link_name.len() * 2) as u16,
                        MaximumLength: (tm_link_name.len() * 2) as u16,
                        Buffer: log_buf_u,
                    });
                    tm_h_u.write(nk_ntabi::ob::Handle::NULL);
                    let s_tm = as_user_mode(|| {
                        crate::syscall::nt::NtCreateTransactionManager(
                            tm_h_u,
                            0x000F_003F,
                            core::ptr::null(),
                            log_us_u,
                            0,
                            0,
                        )
                    });
                    let th = tm_h_u.read();
                    if !th.is_null() {
                        let _ = as_user_mode(|| crate::syscall::nt::NtClose(th));
                    }
                    if !link_h.is_null() {
                        let _ = crate::syscall::nt::NtClose(link_h);
                    }
                    if !dir_h.is_null() {
                        let _ = crate::syscall::nt::NtClose(dir_h);
                    }
                    (
                        if s_dir == STATUS_SUCCESS {
                            s_link
                        } else {
                            s_dir
                        },
                        s_tm,
                    )
                };
                let prio_ptr = ubuf.wrapping_add(0x700).cast::<i32>();
                let cls_ptr = ubuf.wrapping_add(0x708).cast::<[u8; 2]>();
                let brk_ptr = ubuf.wrapping_add(0x710).cast::<u32>();
                let po_log_ptr = ubuf.wrapping_add(0x718).cast::<[u32; 2]>();
                // SAFETY: mapped writable user buffer.
                let st_po_log = unsafe {
                    prio_ptr.write(20); // Realtime thread priority
                    cls_ptr.write([0, 4]); // Realtime process priority class
                    brk_ptr.write(1);
                    po_log_ptr.write([0xDEAD_BEEF, 1]);
                    as_user_mode(|| {
                        crate::syscall::nt::NtPowerInformation(
                            24, // SystemPowerLoggingEntry
                            po_log_ptr.cast(),
                            8,
                            core::ptr::null_mut(),
                            0,
                        )
                    })
                };
                if st_po_log != STATUS_ACCESS_DENIED {
                    return Err(
                        "unprivileged UserMode NtPowerInformation(SystemPowerLoggingEntry) was not denied",
                    );
                }
                let st_rt_thr = as_user_mode(|| {
                    // SAFETY: `prio_ptr` is mapped user memory.
                    unsafe {
                        crate::syscall::nt::NtSetInformationThread(
                            nk_ntabi::ob::Handle::CURRENT_THREAD,
                            crate::lib::process::info::THREAD_PRIORITY,
                            prio_ptr.cast(),
                            4,
                        )
                    }
                });
                let st_rt_proc = as_user_mode(|| {
                    // SAFETY: `cls_ptr` is mapped user memory.
                    unsafe {
                        crate::syscall::nt::NtSetInformationProcess(
                            nk_ntabi::ob::Handle::CURRENT_PROCESS,
                            18, // ProcessPriorityClass
                            cls_ptr.cast(),
                            2,
                        )
                    }
                });
                let st_brk = as_user_mode(|| {
                    // SAFETY: `brk_ptr` is mapped user memory.
                    unsafe {
                        crate::syscall::nt::NtSetInformationProcess(
                            nk_ntabi::ob::Handle::CURRENT_PROCESS,
                            29, // ProcessBreakOnTermination
                            brk_ptr.cast(),
                            4,
                        )
                    }
                });
                // SAFETY: revert impersonation.
                crate::security::impersonate::set(unsafe { &*cur_thr }, None);
                drop(unpriv_tok);
                if st_tm_setup != STATUS_SUCCESS {
                    return Err("failed to create SYSTEM-only directory/link for TM log test");
                }
                if st_tm_unpriv != STATUS_ACCESS_DENIED {
                    return Err(
                        "unprivileged NtCreateTransactionManager opened restricted log path",
                    );
                }
                if st_rt_thr != STATUS_PRIVILEGE_NOT_HELD {
                    return Err("unprivileged realtime ThreadPriority was not denied");
                }
                if st_rt_proc != STATUS_PRIVILEGE_NOT_HELD {
                    return Err("unprivileged realtime ProcessPriorityClass was not denied");
                }
                if st_brk != STATUS_PRIVILEGE_NOT_HELD {
                    return Err("unprivileged ProcessBreakOnTermination was not denied");
                }

                // Sticky mitigation policy: setting bit 1 succeeds, clearing it fails.
                let mit_ptr = ubuf.wrapping_add(0x720).cast::<[u32; 2]>();
                // SAFETY: mapped writable user buffer.
                unsafe { mit_ptr.write([1, 1]) };
                let st_mit_set = as_user_mode(|| {
                    // SAFETY: `mit_ptr` is mapped user memory.
                    unsafe {
                        crate::syscall::nt::NtSetInformationProcess(
                            nk_ntabi::ob::Handle::CURRENT_PROCESS,
                            52, // ProcessMitigationPolicy
                            mit_ptr.cast(),
                            8,
                        )
                    }
                });
                // SAFETY: mapped writable user buffer.
                unsafe { mit_ptr.write([1, 0]) };
                let st_mit_clr = as_user_mode(|| {
                    // SAFETY: `mit_ptr` is mapped user memory.
                    unsafe {
                        crate::syscall::nt::NtSetInformationProcess(
                            nk_ntabi::ob::Handle::CURRENT_PROCESS,
                            52, // ProcessMitigationPolicy
                            mit_ptr.cast(),
                            8,
                        )
                    }
                });
                if st_mit_set != STATUS_SUCCESS || st_mit_clr != STATUS_ACCESS_DENIED {
                    return Err("ProcessMitigationPolicy was not monotonic/sticky");
                }

                // `ProcessCookie` on current process succeeds, on another process fails.
                let cookie_ptr = ubuf.wrapping_add(0x730).cast::<u32>();
                let st_self_cookie = as_user_mode(|| {
                    // SAFETY: `cookie_ptr` is mapped writable user memory.
                    unsafe {
                        crate::syscall::nt::NtQueryInformationProcess(
                            nk_ntabi::ob::Handle::CURRENT_PROCESS,
                            36, // ProcessCookie
                            cookie_ptr.cast(),
                            4,
                            core::ptr::null_mut(),
                        )
                    }
                });
                // SAFETY: `process::system()` is live forever.
                let other_h = unsafe {
                    crate::object::handle::open_with(
                        process::system().cast(),
                        0x001F_FFFF,
                        crate::lib::object::handles::Attributes::default(),
                        false,
                    )
                }
                .map_err(|_| "open handle to System process failed")?;
                let st_other_cookie = as_user_mode(|| {
                    // SAFETY: `cookie_ptr` is mapped writable user memory.
                    unsafe {
                        crate::syscall::nt::NtQueryInformationProcess(
                            nk_ntabi::ob::Handle::from_raw(other_h as *mut c_void),
                            36, // ProcessCookie
                            cookie_ptr.cast(),
                            4,
                            core::ptr::null_mut(),
                        )
                    }
                });
                let _ = as_user_mode(|| {
                    crate::syscall::nt::NtClose(nk_ntabi::ob::Handle::from_raw(
                        other_h as *mut c_void,
                    ))
                });
                if st_self_cookie != STATUS_SUCCESS || st_other_cookie != STATUS_INVALID_PARAMETER {
                    return Err("ProcessCookie was not restricted to current process");
                }

                // `SystemBootEntropyInformation` denied from `UserMode`.
                let ent_ptr = ubuf.wrapping_add(0x800);
                let st_ent = as_user_mode(|| {
                    // SAFETY: `ent_ptr` is mapped writable user memory.
                    unsafe {
                        crate::syscall::nt::NtQuerySystemInformation(
                            nk_ntabi::sysinfo::SYSTEM_BOOT_ENTROPY_INFORMATION_CLASS,
                            ent_ptr.cast(),
                            nk_ntabi::sysinfo::SYSTEM_BOOT_ENTROPY_INFORMATION_SIZE as u32,
                            core::ptr::null_mut(),
                        )
                    }
                });
                if st_ent != STATUS_ACCESS_DENIED {
                    return Err("SystemBootEntropyInformation was not denied from UserMode");
                }

                // deterministic OOM injection (`testhooks::watch(1)`)
                // across fallible syscall groups must return an NTSTATUS error
                // without panicking or leaking.
                {
                    // (a) OB: `NtQueryObject(ObjectNameInformation)` under OOM.
                    let qobj_ev_slot = ubuf.wrapping_add(0x900).cast::<nk_ntabi::ob::Handle>();
                    let st_qe = as_user_mode(|| {
                        // SAFETY: mapped user pointer.
                        unsafe {
                            crate::syscall::nt::NtCreateEvent(
                                qobj_ev_slot,
                                0x001F_0003,
                                core::ptr::null(),
                                0,
                                0,
                            )
                        }
                    });
                    if st_qe != STATUS_SUCCESS {
                        return Err("OOM test: NtCreateEvent failed");
                    }
                    // SAFETY: mapped user pointer.
                    let qobj_ev = unsafe { qobj_ev_slot.read() };
                    let out_buf = ubuf.wrapping_add(0x920);
                    crate::testhooks::watch(1);
                    let st_qobj_oom = as_user_mode(|| {
                        // SAFETY: mapped writable user buffer.
                        unsafe {
                            crate::syscall::nt::NtQueryObject(
                                qobj_ev,
                                1, // ObjectNameInformation
                                out_buf.cast(),
                                256,
                                core::ptr::null_mut(),
                            )
                        }
                    });
                    let _ = crate::testhooks::unwatch();
                    let _ = as_user_mode(|| crate::syscall::nt::NtClose(qobj_ev));
                    if st_qobj_oom != STATUS_INSUFFICIENT_RESOURCES {
                        return Err(
                            "NtQueryObject(Name) under OOM did not return STATUS_INSUFFICIENT_RESOURCES",
                        );
                    }

                    // (b) PS: `NtQueryInformationProcess(ProcessImageFileName)` under OOM.
                    crate::testhooks::watch(1);
                    let st_pimg_oom = as_user_mode(|| {
                        // SAFETY: mapped writable user buffer.
                        unsafe {
                            crate::syscall::nt::NtQueryInformationProcess(
                                nk_ntabi::ob::Handle::CURRENT_PROCESS,
                                27, // ProcessImageFileName
                                out_buf.cast(),
                                256,
                                core::ptr::null_mut(),
                            )
                        }
                    });
                    let _ = crate::testhooks::unwatch();
                    if st_pimg_oom != STATUS_INSUFFICIENT_RESOURCES {
                        return Err(
                            "NtQueryInformationProcess(ImageFileName) under OOM did not return STATUS_INSUFFICIENT_RESOURCES",
                        );
                    }

                    // (c) RTL: `NtAddAtomEx` under OOM.
                    let atom_name = ubuf.wrapping_add(0xA40).cast::<u16>();
                    let atom_out = ubuf.wrapping_add(0xA60).cast::<u16>();
                    // SAFETY: mapped writable user memory.
                    unsafe {
                        atom_name.write(u16::from(b'A'));
                        atom_name.add(1).write(u16::from(b'B'));
                        atom_name.add(2).write(0);
                    }
                    crate::testhooks::watch(1);
                    let st_atom_oom = as_user_mode(|| {
                        // SAFETY: mapped user pointers.
                        unsafe { crate::syscall::nt::NtAddAtomEx(atom_name.cast(), 4, atom_out, 0) }
                    });
                    let _ = crate::testhooks::unwatch();
                    if st_atom_oom != STATUS_INSUFFICIENT_RESOURCES {
                        return Err(
                            "NtAddAtomEx under OOM did not return STATUS_INSUFFICIENT_RESOURCES",
                        );
                    }

                    // (d) OB wait: `NtWaitForMultipleObjects` under OOM.
                    let wait_arr = ubuf.wrapping_add(0xA70).cast::<nk_ntabi::ob::Handle>();
                    // SAFETY: mapped writable user memory.
                    unsafe { wait_arr.write(nk_ntabi::ob::Handle::CURRENT_PROCESS) };
                    crate::testhooks::watch(1);
                    let st_wait_oom = as_user_mode(|| {
                        // SAFETY: mapped user pointers.
                        unsafe {
                            crate::syscall::nt::NtWaitForMultipleObjects(
                                1,
                                wait_arr.cast(),
                                1,
                                0,
                                core::ptr::null(),
                            )
                        }
                    });
                    let _ = crate::testhooks::unwatch();
                    if st_wait_oom != STATUS_INSUFFICIENT_RESOURCES {
                        return Err(
                            "NtWaitForMultipleObjects under OOM did not return STATUS_INSUFFICIENT_RESOURCES",
                        );
                    }

                    // (e) CM: `NtQueryMultipleValueKey` must size without allocating
                    //     when the output buffer is too small, and allocate fallibly
                    //     when packing data.
                    {
                        let key_path: alloc::vec::Vec<u16> =
                            "\\Registry\\Machine\\Software\\NkQmvkOom"
                                .encode_utf16()
                                .collect();
                        let val_name: [u16; 1] = [u16::from(b'V')];
                        let k_us = ubuf
                            .wrapping_add(0x400)
                            .cast::<nk_ntabi::io::UNICODE_STRING>();
                        let k_buf = ubuf.wrapping_add(0x420).cast::<u16>();
                        let k_oa = ubuf.wrapping_add(0x4A0).cast::<OBJECT_ATTRIBUTES>();
                        let k_h = ubuf.wrapping_add(0x4E0).cast::<nk_ntabi::ob::Handle>();
                        let v_us = ubuf
                            .wrapping_add(0x500)
                            .cast::<nk_ntabi::io::UNICODE_STRING>();
                        let v_buf = ubuf.wrapping_add(0x520).cast::<u16>();
                        let v_data = ubuf.wrapping_add(0x540);
                        let entries_ptr = ubuf
                            .wrapping_add(0x700)
                            .cast::<nk_ntabi::cm::KEY_VALUE_ENTRY>();
                        let out_data = ubuf.wrapping_add(0x800);
                        let len_ptr = ubuf.wrapping_add(0x4E8).cast::<u32>();
                        let req_ptr = ubuf.wrapping_add(0x4EC).cast::<u32>();
                        // SAFETY: `ubuf` is mapped writable user memory (4 KiB); every
                        // sub-range above is disjoint and fits well inside `[0x400..0xB00)`.
                        let qmvk_res: Result<(), &'static str> = unsafe {
                            core::ptr::copy_nonoverlapping(
                                key_path.as_ptr(),
                                k_buf,
                                key_path.len(),
                            );
                            k_us.write(nk_ntabi::io::UNICODE_STRING {
                                Length: (key_path.len() * 2) as u16,
                                MaximumLength: (key_path.len() * 2) as u16,
                                Buffer: k_buf,
                            });
                            k_oa.write(OBJECT_ATTRIBUTES {
                                Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                                RootDirectory: core::ptr::null_mut(),
                                ObjectName: k_us,
                                Attributes: nk_ntabi::ob::OBJ_CASE_INSENSITIVE,
                                SecurityDescriptor: core::ptr::null_mut(),
                                SecurityQualityOfService: core::ptr::null_mut(),
                            });
                            let st_ck = as_user_mode(|| {
                                crate::syscall::nt::NtCreateKey(
                                    k_h,
                                    0x000F_003F,
                                    k_oa,
                                    0,
                                    core::ptr::null(),
                                    0,
                                    core::ptr::null_mut(),
                                )
                            });
                            if st_ck != STATUS_SUCCESS {
                                return Err("NtCreateKey for QMVK OOM test failed");
                            }
                            let kh = k_h.read();
                            v_buf.write(val_name[0]);
                            v_us.write(nk_ntabi::io::UNICODE_STRING {
                                Length: 2,
                                MaximumLength: 2,
                                Buffer: v_buf,
                            });
                            core::ptr::write_bytes(v_data, 0x5A, 256);
                            let st_sv = as_user_mode(|| {
                                crate::syscall::nt::NtSetValueKey(
                                    kh,
                                    v_us,
                                    0,
                                    3,
                                    v_data.cast(),
                                    256,
                                )
                            });
                            let mut err = (st_sv != STATUS_SUCCESS)
                                .then_some("NtSetValueKey for QMVK OOM test failed");
                            for i in 0..2usize {
                                entries_ptr.add(i).write(nk_ntabi::cm::KEY_VALUE_ENTRY {
                                    ValueName: nk_ntabi::UserVa::from_usize(v_us.addr()),
                                    DataLength: 0,
                                    DataOffset: 0,
                                    Type: 0,
                                    _pad: 0,
                                });
                            }
                            if err.is_none() {
                                for &(cap, ok_status) in &[
                                    (0u32, nk_ntabi::status::STATUS_BUFFER_OVERFLOW),
                                    (512u32, STATUS_SUCCESS),
                                ] {
                                    for k in 1..=10u32 {
                                        len_ptr.write(cap);
                                        req_ptr.write(0);
                                        crate::testhooks::watch(k);
                                        let st = as_user_mode(|| {
                                            crate::syscall::nt::NtQueryMultipleValueKey(
                                                kh,
                                                entries_ptr.cast(),
                                                2,
                                                out_data.cast(),
                                                len_ptr,
                                                req_ptr,
                                            )
                                        });
                                        let _ = crate::testhooks::unwatch();
                                        if st != ok_status && st != STATUS_INSUFFICIENT_RESOURCES {
                                            err = Some(
                                                "NtQueryMultipleValueKey OOM returned unexpected status",
                                            );
                                            break;
                                        }
                                    }
                                    if err.is_some() {
                                        break;
                                    }
                                }
                            }
                            let _ = as_user_mode(|| crate::syscall::nt::NtDeleteKey(kh));
                            let _ = as_user_mode(|| crate::syscall::nt::NtClose(kh));
                            match err {
                                Some(e) => Err(e),
                                None => Ok(()),
                            }
                        };
                        qmvk_res?;
                    }
                }
            }

            // 12. `NtGetEnvironmentVariableEx` / `NtQueryEnvironmentVariableInfoEx`
            //     must return `STATUS_PRIVILEGE_NOT_HELD` when `PreviousMode == UserMode`,
            //     even for a SYSTEM token (matching Windows kernel-mode-only contract).
            {
                let mut total = 0u64;
                let mut left = 0u64;
                let mut one = 0u64;
                let mut val_len = 0u32;
                let name_u16 = [u16::from(b'X'), 0];
                let guid = [0u8; 16];
                let st_qenv = as_user_mode(|| {
                    // SAFETY: kernel pointers would fault if probed as user; must fail with
                    // `STATUS_PRIVILEGE_NOT_HELD` before touching pointers.
                    unsafe {
                        crate::hal::exports::NtQueryEnvironmentVariableInfoEx(
                            1,
                            &raw mut total,
                            &raw mut left,
                            &raw mut one,
                        )
                    }
                });
                let st_genv = as_user_mode(|| {
                    // SAFETY: same as above.
                    unsafe {
                        crate::hal::exports::NtGetEnvironmentVariableEx(
                            name_u16.as_ptr(),
                            &raw const guid,
                            core::ptr::null_mut(),
                            &raw mut val_len,
                            core::ptr::null_mut(),
                        )
                    }
                });
                if st_qenv != STATUS_PRIVILEGE_NOT_HELD || st_genv != STATUS_PRIVILEGE_NOT_HELD {
                    return Err(
                        "Nt{Get,Query}EnvironmentVariable*Ex did not return STATUS_PRIVILEGE_NOT_HELD in UserMode",
                    );
                }
            }

            // 13. ALPC abandoned sync requests must not leak `DELIVERED_SENDERS`
            //     records when the client times out and the server's reply fails.
            {
                use nk_ntabi::alpc::{
                    ALPC_MSGFLG_RELEASE_MESSAGE, ALPC_MSGFLG_SYNC_REQUEST, ALPC_PORT_ATTRIBUTES,
                    PORT_MESSAGE,
                };
                let before_senders = crate::alpc::delivered_sender_count();
                let mut name_buf = [0u16; 32];
                let port_name = "\\NkHardenAlpcAbandon";
                for (i, ch) in port_name.encode_utf16().enumerate() {
                    name_buf[i] = ch;
                }
                let mut name_us = UNICODE_STRING {
                    Length: (port_name.len() * 2) as u16,
                    MaximumLength: (port_name.len() * 2 + 2) as u16,
                    Buffer: name_buf.as_mut_ptr(),
                };
                let oa_srv = OBJECT_ATTRIBUTES {
                    Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                    RootDirectory: core::ptr::null_mut(),
                    ObjectName: &raw mut name_us,
                    Attributes: 0x40 | 0x200, // OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE
                    SecurityDescriptor: core::ptr::null_mut(),
                    SecurityQualityOfService: core::ptr::null_mut(),
                };
                let mut pattr: ALPC_PORT_ATTRIBUTES =
                    <ALPC_PORT_ATTRIBUTES as crate::syscall::pod::FromBytes>::read_from(
                        &[0u8; size_of::<ALPC_PORT_ATTRIBUTES>()],
                    )
                    .ok_or("zero ALPC_PORT_ATTRIBUTES")?;
                pattr.MaxMessageLength = 256;
                let mut srv_port = nk_ntabi::ob::Handle::NULL;
                // SAFETY: kernel pointers.
                if unsafe {
                    crate::syscall::nt::NtAlpcCreatePort(
                        &raw mut srv_port,
                        &raw const oa_srv,
                        &raw const pattr,
                    )
                } != STATUS_SUCCESS
                {
                    return Err("ALPC abandon test: NtAlpcCreatePort failed");
                }
                // Spawn acceptor thread to accept one client connection.
                static ACCEPT_DONE: core::sync::atomic::AtomicUsize =
                    core::sync::atomic::AtomicUsize::new(0);
                ACCEPT_DONE.store(0, Ordering::Release);
                fn accept_worker(srv_addr: usize) {
                    let srv = nk_ntabi::ob::Handle::from_usize(srv_addr);
                    let Some(mut conn_msg) =
                        <PORT_MESSAGE as crate::syscall::pod::FromBytes>::read_from(
                            &[0u8; size_of::<PORT_MESSAGE>()],
                        )
                    else {
                        return;
                    };
                    let mut rlen = size_of::<PORT_MESSAGE>();
                    // SAFETY: kernel pointers.
                    let st = unsafe {
                        crate::syscall::nt::NtAlpcSendWaitReceivePort(
                            srv,
                            0,
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                            &raw mut conn_msg,
                            &raw mut rlen,
                            core::ptr::null_mut(),
                            core::ptr::null(),
                        )
                    };
                    if st == STATUS_SUCCESS {
                        let oa_comm = OBJECT_ATTRIBUTES {
                            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                            RootDirectory: core::ptr::null_mut(),
                            ObjectName: core::ptr::null_mut(),
                            Attributes: 0x200, // OBJ_KERNEL_HANDLE
                            SecurityDescriptor: core::ptr::null_mut(),
                            SecurityQualityOfService: core::ptr::null_mut(),
                        };
                        let mut comm = nk_ntabi::ob::Handle::NULL;
                        // SAFETY: kernel pointers.
                        let _ = unsafe {
                            crate::syscall::nt::NtAlpcAcceptConnectPort(
                                &raw mut comm,
                                srv,
                                0,
                                &raw const oa_comm,
                                core::ptr::null(),
                                core::ptr::null_mut(),
                                &raw mut conn_msg,
                                core::ptr::null_mut(),
                                1,
                            )
                        };
                        ACCEPT_DONE.store(comm.as_usize(), Ordering::Release);
                    }
                }
                // Before accepting, verify mismatched `RequiredServerSid` and
                // `ServerSecurityRequirements` are rejected with `STATUS_SERVER_SID_MISMATCH`.
                {
                    let bad_sid = crate::lib::security::token::Token::anonymous().user.sid;
                    // `NtAlpcConnectPortEx` evaluates `ServerSecurityRequirements`
                    // as a DACL access check against the server port's creator token
                    // (`PORT_CONNECT`): allowing only Anonymous denies our SYSTEM port.
                    let bad_sd = crate::lib::security::sddl::parse("O:SYG:SYD:(A;;0x1;;;AN)")
                        .map_err(|_| "sddl parse D:(A;;0x1;;;AN) failed")?;
                    let mut conn_oa = OBJECT_ATTRIBUTES {
                        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                        RootDirectory: core::ptr::null_mut(),
                        ObjectName: (&raw const name_us).cast_mut(),
                        Attributes: 0x40,
                        SecurityDescriptor: core::ptr::null_mut(),
                        SecurityQualityOfService: core::ptr::null_mut(),
                    };
                    let mut dummy_h = nk_ntabi::ob::Handle::NULL;
                    let mut dummy_h2 = nk_ntabi::ob::Handle::NULL;
                    let mut dummy_h3 = nk_ntabi::ob::Handle::NULL;
                    let qos = nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE {
                        Length: size_of::<nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE>() as u32,
                        ImpersonationLevel: 2,
                        ContextTrackingMode: 0,
                        EffectiveOnly: 0,
                    };
                    let anon_tok = crate::security::token::create(
                        crate::lib::security::token::Token::anonymous(),
                    )
                    .ok_or("failed to create anonymous token for ALPC spoof test")?;
                    let spoof_name: Vec<u16> = "\\NkAlpcImpSpoofTest".encode_utf16().collect();
                    let spoof_us = nk_ntabi::io::UNICODE_STRING {
                        Length: (spoof_name.len() * 2) as u16,
                        MaximumLength: (spoof_name.len() * 2) as u16,
                        Buffer: spoof_name.as_ptr().cast_mut(),
                    };
                    let mut spoof_oa = OBJECT_ATTRIBUTES {
                        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                        RootDirectory: core::ptr::null_mut(),
                        ObjectName: (&raw const spoof_us).cast_mut(),
                        Attributes: 0x40,
                        SecurityDescriptor: core::ptr::null_mut(),
                        SecurityQualityOfService: core::ptr::null_mut(),
                    };
                    let mut spoof_srv = nk_ntabi::ob::Handle::NULL;
                    let mut spoof_cli1 = nk_ntabi::ob::Handle::NULL;
                    let mut spoof_cli2 = nk_ntabi::ob::Handle::NULL;
                    let cur_thr = crate::kcore::thread::CurrentThread::current().ptr();
                    // SAFETY: local kernel buffers for connect calls with mismatched server SID.
                    let (st_bad_alpc, st_bad_ex, st_bad_lpc, st_spoof_sid, st_spoof_sd) = unsafe {
                        let s1 = crate::syscall::nt::NtAlpcConnectPort(
                            &raw mut dummy_h,
                            &raw const name_us,
                            core::ptr::null(),
                            &raw const pattr,
                            0, // async
                            bad_sid.as_ptr().cast(),
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                            core::ptr::null(),
                        );
                        let s2 = crate::syscall::nt::NtAlpcConnectPortEx(
                            &raw mut dummy_h2,
                            &raw mut conn_oa,
                            core::ptr::null(),
                            &raw const pattr,
                            0, // async
                            bad_sd.as_ptr().cast(),
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                            core::ptr::null(),
                        );
                        let s3 = crate::syscall::nt::NtSecureConnectPort(
                            &raw mut dummy_h3,
                            &raw const name_us,
                            &raw const qos,
                            core::ptr::null_mut(),
                            bad_sid.as_ptr().cast_mut().cast(),
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                        );
                        // Creating a port while impersonating at `SecurityIdentification`
                        // must NOT adopt the impersonation token as the server port's
                        // identity for `RequiredServerSid` or `ServerSecurityRequirements`.
                        let _ = crate::security::exports::PsImpersonateClient(
                            cur_thr,
                            anon_tok.as_ptr(),
                            0,
                            0,
                            1, // SecurityIdentification
                        );
                        let _ = crate::syscall::nt::NtAlpcCreatePort(
                            &raw mut spoof_srv,
                            &raw const spoof_oa,
                            &raw const pattr,
                        );
                        crate::security::exports::PsRevertToSelf();
                        let s4 = crate::syscall::nt::NtAlpcConnectPort(
                            &raw mut spoof_cli1,
                            &raw const spoof_us,
                            core::ptr::null(),
                            &raw const pattr,
                            0,
                            bad_sid.as_ptr().cast(),
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                            core::ptr::null(),
                        );
                        let s5 = crate::syscall::nt::NtAlpcConnectPortEx(
                            &raw mut spoof_cli2,
                            &raw mut spoof_oa,
                            core::ptr::null(),
                            &raw const pattr,
                            0,
                            bad_sd.as_ptr().cast(),
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                            core::ptr::null(),
                        );
                        (s1, s2, s3, s4, s5)
                    };
                    for h in [
                        dummy_h, dummy_h2, dummy_h3, spoof_cli1, spoof_cli2, spoof_srv,
                    ] {
                        if !h.is_null() {
                            let _ = crate::syscall::nt::NtClose(h);
                        }
                    }
                    if st_bad_alpc != nk_ntabi::status::STATUS_SERVER_SID_MISMATCH
                        || st_bad_ex != nk_ntabi::status::STATUS_SERVER_SID_MISMATCH
                        || st_bad_lpc != nk_ntabi::status::STATUS_SERVER_SID_MISMATCH
                    {
                        let _ = crate::syscall::nt::NtClose(srv_port);
                        return Err(
                            "ALPC/LPC connect ignored mismatched RequiredServerSid/ServerSecurityRequirements",
                        );
                    }
                    if st_spoof_sid != nk_ntabi::status::STATUS_SERVER_SID_MISMATCH
                        || st_spoof_sd != nk_ntabi::status::STATUS_SERVER_SID_MISMATCH
                    {
                        let _ = crate::syscall::nt::NtClose(srv_port);
                        return Err(
                            "ALPC server port adopted SecurityIdentification impersonation token as server identity",
                        );
                    }
                }
                let before_t = crate::kcore::thread::count();
                let _ = crate::kcore::thread::create(
                    accept_worker,
                    srv_port.as_usize(),
                    crate::kcore::thread::NORMAL_PRIORITY,
                    crate::kcore::thread::ANYWHERE,
                )
                .map_err(|_| "ALPC abandon test: thread create failed")?;
                let mut cli_port = nk_ntabi::ob::Handle::NULL;
                // SAFETY: kernel pointers.
                let st_conn = unsafe {
                    crate::syscall::nt::NtAlpcConnectPort(
                        &raw mut cli_port,
                        &raw const name_us,
                        core::ptr::null(),
                        &raw const pattr,
                        ALPC_MSGFLG_SYNC_REQUEST,
                        core::ptr::null(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null(),
                    )
                };
                crate::kcore::thread::settle(before_t);
                let comm_port =
                    nk_ntabi::ob::Handle::from_usize(ACCEPT_DONE.load(Ordering::Acquire));
                if st_conn != STATUS_SUCCESS || comm_port.is_null() {
                    if !cli_port.is_null() {
                        let _ = crate::syscall::nt::NtClose(cli_port);
                    }
                    if !comm_port.is_null() {
                        let _ = crate::syscall::nt::NtClose(comm_port);
                    }
                    let _ = crate::syscall::nt::NtClose(srv_port);
                    return Err("ALPC abandon test: connect failed");
                }
                // Client sends a sync request with a 1ms timeout and abandons it.
                let mut req: PORT_MESSAGE =
                    <PORT_MESSAGE as crate::syscall::pod::FromBytes>::read_from(
                        &[0u8; size_of::<PORT_MESSAGE>()],
                    )
                    .ok_or("zero PORT_MESSAGE")?;
                // Client sends a sync request with a 1ms timeout while unreceived
                // (also carrying non-zero stale `MessageId` as `CsrClientCallServer`
                // does on stack buffers — `ALPC_MSGFLG_SYNC_REQUEST` ignores it):
                // Windows turns the queued message in place into `LPC_CANCELED` (0x000c).
                let mut reply_buf = req;
                req.TotalLength = size_of::<PORT_MESSAGE>() as u16;
                req.MessageId = 0x7FFF_9EAB;
                let mut reply_len = size_of::<PORT_MESSAGE>();
                let short_to: i64 = -10_000; // 1 ms
                // SAFETY: kernel pointers.
                let st_req = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        cli_port,
                        ALPC_MSGFLG_SYNC_REQUEST,
                        &raw mut req,
                        core::ptr::null_mut(),
                        &raw mut reply_buf,
                        &raw mut reply_len,
                        core::ptr::null_mut(),
                        &raw const short_to,
                    )
                };
                let mut srv_msg: PORT_MESSAGE =
                    <PORT_MESSAGE as crate::syscall::pod::FromBytes>::read_from(
                        &[0u8; size_of::<PORT_MESSAGE>()],
                    )
                    .ok_or("zero PORT_MESSAGE")?;
                let mut srv_len = size_of::<PORT_MESSAGE>();
                // SAFETY: kernel pointers.
                let st_recv = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        srv_port,
                        0,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        &raw mut srv_msg,
                        &raw mut srv_len,
                        core::ptr::null_mut(),
                        &raw const short_to,
                    )
                };
                let unrecv_canceled_ok = st_req == STATUS_TIMEOUT
                    && st_recv == STATUS_SUCCESS
                    && srv_msg.Type == nk_ntabi::alpc::LPC_CANCELED
                    && srv_msg.DataLength == 0
                    && srv_msg.MessageId != 0
                    && srv_msg.ClientViewSizeOrCallbackId != 0;

                // Async send with `ALPC_MESSAGE_CONTEXT_ATTRIBUTE`: header stays
                // untouched while `ALPC_CONTEXT_ATTR` receives kernel-assigned
                // `MessageId` + `CallbackId` and preserves `MessageContext`.
                #[repr(C)]
                struct SendCtxAttrBuf {
                    hdr: nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES,
                    ctx: nk_ntabi::alpc::ALPC_CONTEXT_ATTR,
                }
                let mut ctx_buf = SendCtxAttrBuf {
                    hdr: nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES {
                        AllocatedAttributes: nk_ntabi::alpc::ALPC_MESSAGE_CONTEXT_ATTRIBUTE,
                        ValidAttributes: nk_ntabi::alpc::ALPC_MESSAGE_CONTEXT_ATTRIBUTE,
                    },
                    ctx: nk_ntabi::alpc::ALPC_CONTEXT_ATTR {
                        PortContext: nk_ntabi::user::UserVa::NULL,
                        MessageContext: nk_ntabi::user::UserVa::from_usize(0xCAFE_1234),
                        Sequence: 0,
                        MessageId: 0,
                        CallbackId: 0,
                        _pad: 0,
                    },
                };
                let mut async_req = req;
                async_req.MessageId = 0;
                async_req.ClientViewSizeOrCallbackId = 0x7777;
                // SAFETY: kernel stack buffers.
                let st_async_send = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        cli_port,
                        0,
                        &raw mut async_req,
                        &raw mut ctx_buf.hdr,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null(),
                    )
                };
                let async_ctx_ok = st_async_send == STATUS_SUCCESS
                    && async_req.MessageId == 0
                    && async_req.ClientViewSizeOrCallbackId == 0x7777
                    && ctx_buf.ctx.MessageId != 0
                    && ctx_buf.ctx.CallbackId != 0
                    && ctx_buf.ctx.CallbackId != 0x7777
                    && ctx_buf.ctx.MessageContext.addr() == 0xCAFE_1234;
                // Server retrieves the async request so it is held; test cancel
                // semantics (`STATUS_MESSAGE_RETRIEVED`, `STATUS_PENDING`,
                // `STATUS_REQUEST_CANCELED`, `STATUS_INVALID_MESSAGE`).
                srv_len = size_of::<PORT_MESSAGE>();
                // SAFETY: kernel stack pointers.
                let st_recv_a = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        srv_port,
                        0,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        &raw mut srv_msg,
                        &raw mut srv_len,
                        core::ptr::null_mut(),
                        &raw const short_to,
                    )
                };
                let mut cancel_ctx = ctx_buf.ctx;
                // SAFETY: kernel stack pointer.
                let st_canc_bad_flags = unsafe {
                    crate::syscall::nt::NtAlpcCancelMessage(srv_port, 0x10, &raw mut cancel_ctx)
                };
                let mut zero_ctx = cancel_ctx;
                zero_ctx.MessageId = 0;
                // SAFETY: kernel stack pointer.
                let st_canc_zero = unsafe {
                    crate::syscall::nt::NtAlpcCancelMessage(srv_port, 0, &raw mut zero_ctx)
                };
                // Client cancels held request -> `STATUS_MESSAGE_RETRIEVED`.
                // SAFETY: kernel stack pointer.
                let st_canc_cli = unsafe {
                    crate::syscall::nt::NtAlpcCancelMessage(cli_port, 0, &raw mut cancel_ctx)
                };
                // Server cancels held request -> `STATUS_PENDING` + client gets `LPC_CANCELED`.
                // SAFETY: kernel stack pointer.
                let st_canc_srv1 = unsafe {
                    crate::syscall::nt::NtAlpcCancelMessage(srv_port, 0, &raw mut cancel_ctx)
                };
                // Second server cancel -> `STATUS_REQUEST_CANCELED`.
                // SAFETY: kernel stack pointer.
                let st_canc_srv2 = unsafe {
                    crate::syscall::nt::NtAlpcCancelMessage(srv_port, 0, &raw mut cancel_ctx)
                };
                // Server's 1st reply consumes tombstone -> `STATUS_REQUEST_CANCELED`;
                // 2nd reply -> `STATUS_INVALID_MESSAGE`.
                // SAFETY: kernel stack pointer.
                let st_rep_after_canc1 = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        srv_port,
                        ALPC_MSGFLG_RELEASE_MESSAGE,
                        &raw mut srv_msg,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null(),
                    )
                };
                // SAFETY: kernel stack pointer.
                let st_rep_after_canc2 = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        srv_port,
                        ALPC_MSGFLG_RELEASE_MESSAGE,
                        &raw mut srv_msg,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null(),
                    )
                };
                let mut cli_canc_msg = req;
                let mut cli_canc_len = size_of::<PORT_MESSAGE>();
                // SAFETY: kernel stack pointers.
                let st_cli_got_canc = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        cli_port,
                        0,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        &raw mut cli_canc_msg,
                        &raw mut cli_canc_len,
                        core::ptr::null_mut(),
                        &raw const short_to,
                    )
                };
                let cancel_ok = st_recv_a == STATUS_SUCCESS
                    && st_canc_bad_flags == STATUS_INVALID_PARAMETER
                    && st_canc_zero == nk_ntabi::status::STATUS_MESSAGE_NOT_FOUND
                    && st_canc_cli == nk_ntabi::status::STATUS_MESSAGE_RETRIEVED
                    && st_canc_srv1 == STATUS_PENDING
                    && st_canc_srv2 == nk_ntabi::status::STATUS_REQUEST_CANCELED
                    && st_rep_after_canc1 == nk_ntabi::status::STATUS_REQUEST_CANCELED
                    && st_rep_after_canc2 == nk_ntabi::status::STATUS_INVALID_MESSAGE
                    && st_cli_got_canc == STATUS_SUCCESS
                    && cli_canc_msg.Type == nk_ntabi::alpc::LPC_CANCELED
                    && cli_canc_msg.MessageId == ctx_buf.ctx.MessageId;

                // Continuation without `RELEASE_MESSAGE` transfers ownership to
                // client; server's later release fails with `STATUS_ACCESS_DENIED`.
                let mut cont_req = req;
                cont_req.MessageId = 0;
                // SAFETY: kernel stack pointers.
                let _ = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        cli_port,
                        0,
                        &raw mut cont_req,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null(),
                    )
                };
                srv_len = size_of::<PORT_MESSAGE>();
                // SAFETY: kernel stack pointers.
                let _ = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        srv_port,
                        0,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        &raw mut srv_msg,
                        &raw mut srv_len,
                        core::ptr::null_mut(),
                        &raw const short_to,
                    )
                };
                // Continue without `ALPC_MSGFLG_RELEASE_MESSAGE`.
                // SAFETY: kernel stack pointer.
                let st_cont = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        srv_port,
                        0,
                        &raw mut srv_msg,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null(),
                    )
                };
                // Server no longer owns the message -> `STATUS_ACCESS_DENIED`.
                // SAFETY: kernel stack pointer.
                let st_cont_denied = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        srv_port,
                        ALPC_MSGFLG_RELEASE_MESSAGE,
                        &raw mut srv_msg,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null(),
                    )
                };
                // Client receives continuation and releases it back to server.
                let mut cli_cont = req;
                let mut cli_cont_len = size_of::<PORT_MESSAGE>();
                // SAFETY: kernel stack pointers.
                let st_cli_cont = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        cli_port,
                        0,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        &raw mut cli_cont,
                        &raw mut cli_cont_len,
                        core::ptr::null_mut(),
                        &raw const short_to,
                    )
                };
                // SAFETY: kernel stack pointer.
                let st_cli_rel = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        cli_port,
                        ALPC_MSGFLG_RELEASE_MESSAGE,
                        &raw mut cli_cont,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null(),
                    )
                };
                srv_len = size_of::<PORT_MESSAGE>();
                // SAFETY: kernel stack pointers.
                let st_srv_fin = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        srv_port,
                        0,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        &raw mut srv_msg,
                        &raw mut srv_len,
                        core::ptr::null_mut(),
                        &raw const short_to,
                    )
                };
                let cont_ok = st_cont == STATUS_SUCCESS
                    && st_cont_denied == STATUS_ACCESS_DENIED
                    && st_cli_cont == STATUS_SUCCESS
                    && (cli_cont.Type & 0x20FF)
                        == (nk_ntabi::alpc::LPC_REQUEST
                            | nk_ntabi::alpc::LPC_CONTINUATION_REQUIRED)
                    && st_cli_rel == STATUS_SUCCESS
                    && st_srv_fin == STATUS_SUCCESS
                    && srv_msg.Type == nk_ntabi::alpc::LPC_REPLY;

                // Verify `MaxMessageLength` (256 total bytes) is not double-counted:
                // a 240-byte payload has TotalLength = 280 > 256 and must be rejected.
                #[repr(C)]
                struct OversizedMsg {
                    hdr: PORT_MESSAGE,
                    payload: [u8; 240],
                }
                let mut big_msg = OversizedMsg {
                    hdr: <PORT_MESSAGE as crate::syscall::pod::FromBytes>::read_from(
                        &[0u8; size_of::<PORT_MESSAGE>()],
                    )
                    .ok_or("zero PORT_MESSAGE")?,
                    payload: [0x5Au8; 240],
                };
                big_msg.hdr.DataLength = 240;
                big_msg.hdr.TotalLength = (size_of::<PORT_MESSAGE>() + 240) as u16;
                // SAFETY: kernel stack buffer matching `TotalLength`.
                let st_big = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        cli_port,
                        0,
                        &raw mut big_msg.hdr,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null(),
                    )
                };
                // Held async request whose client port closes: server's 1st reply
                // returns `STATUS_REQUEST_CANCELED`, 2nd returns
                // `STATUS_INVALID_MESSAGE`, and server receives `LPC_PORT_CLOSED`
                // with 8-byte creation time payload.
                let mut held_req = req;
                held_req.MessageId = 0;
                // SAFETY: kernel stack pointers.
                let st_req2 = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        cli_port,
                        0,
                        &raw mut held_req,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null(),
                    )
                };
                srv_len = size_of::<PORT_MESSAGE>();
                // SAFETY: kernel stack pointers.
                let st_recv2 = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        srv_port,
                        0,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        &raw mut srv_msg,
                        &raw mut srv_len,
                        core::ptr::null_mut(),
                        &raw const short_to,
                    )
                };
                let _ = crate::syscall::nt::NtClose(cli_port);
                // SAFETY: kernel stack pointer.
                let st_reply2 = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        srv_port,
                        ALPC_MSGFLG_RELEASE_MESSAGE,
                        &raw mut srv_msg,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null(),
                    )
                };
                // SAFETY: kernel stack pointer.
                let st_reply2_again = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        srv_port,
                        ALPC_MSGFLG_RELEASE_MESSAGE,
                        &raw mut srv_msg,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        core::ptr::null(),
                    )
                };
                #[repr(C)]
                struct PortClosedMsg {
                    hdr: PORT_MESSAGE,
                    create_time: i64,
                }
                let mut closed_msg = PortClosedMsg {
                    hdr: req,
                    create_time: 0,
                };
                let mut closed_len = size_of::<PortClosedMsg>();
                // SAFETY: kernel stack pointers.
                let st_closed_notice = unsafe {
                    crate::syscall::nt::NtAlpcSendWaitReceivePort(
                        srv_port,
                        0,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        &raw mut closed_msg.hdr,
                        &raw mut closed_len,
                        core::ptr::null_mut(),
                        &raw const short_to,
                    )
                };
                let _ = crate::syscall::nt::NtClose(comm_port);
                let _ = crate::syscall::nt::NtClose(srv_port);
                let after_senders = crate::alpc::delivered_sender_count();
                if !unrecv_canceled_ok {
                    return Err(
                        "unreceived sync timeout did not convert queued msg to LPC_CANCELED",
                    );
                }
                if !async_ctx_ok {
                    return Err(
                        "async send did not leave header untouched and fill ALPC_CONTEXT_ATTR",
                    );
                }
                if !cancel_ok {
                    return Err(
                        "NtAlpcCancelMessage did not match Windows 10 status/delivery semantics",
                    );
                }
                if !cont_ok {
                    return Err("ALPC continuation did not transfer ownership cleanly");
                }
                if st_req2 != STATUS_SUCCESS
                    || st_recv2 != STATUS_SUCCESS
                    || st_reply2 != nk_ntabi::status::STATUS_REQUEST_CANCELED
                    || st_reply2_again != nk_ntabi::status::STATUS_INVALID_MESSAGE
                {
                    kprintln!(
                        "selftest: ALPC reply after client close: {st_req2:#x} {st_recv2:#x} {st_reply2:#x} {st_reply2_again:#x}"
                    );
                    return Err(
                        "ALPC reply after client close did not return REQUEST_CANCELED then INVALID_MESSAGE",
                    );
                }
                if st_closed_notice != STATUS_SUCCESS
                    || closed_msg.hdr.Type != nk_ntabi::alpc::LPC_PORT_CLOSED
                    || closed_msg.hdr.DataLength != 8
                    || !closed_msg.hdr.ClientId.UniqueProcess.is_null()
                    || !closed_msg.hdr.ClientId.UniqueThread.is_null()
                {
                    return Err(
                        "LPC_PORT_CLOSED notice did not carry 8-byte creation time and zero ClientId",
                    );
                }
                if st_big != nk_ntabi::status::STATUS_PORT_MESSAGE_TOO_LONG {
                    return Err(
                        "ALPC accepted TotalLength > MaxMessageLength (double-counted header)",
                    );
                }
                if after_senders > before_senders {
                    return Err("ALPC abandoned/canceled requests leaked DELIVERED_SENDERS record");
                }
                // Verify `NtAlpcConnectPort` with `BufferLength == NULL` bounds the
                // connect reply to `connection_message.TotalLength` rather than the
                // server's default `MaxMessageLength` (65536).
                {
                    let mut cap_name: Vec<u16> = "\\NkAlpcConnCapTest".encode_utf16().collect();
                    let mut cap_us = nk_ntabi::io::UNICODE_STRING {
                        Length: (cap_name.len() * 2) as u16,
                        MaximumLength: (cap_name.len() * 2) as u16,
                        Buffer: cap_name.as_mut_ptr(),
                    };
                    let cap_oa = OBJECT_ATTRIBUTES {
                        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                        RootDirectory: core::ptr::null_mut(),
                        ObjectName: &raw mut cap_us,
                        Attributes: 0x40 | 0x200,
                        SecurityDescriptor: core::ptr::null_mut(),
                        SecurityQualityOfService: core::ptr::null_mut(),
                    };
                    let mut cap_srv = nk_ntabi::ob::Handle::NULL;
                    // SAFETY: kernel pointers; null `PortAttributes` gives default 65536 max.
                    if unsafe {
                        crate::syscall::nt::NtAlpcCreatePort(
                            &raw mut cap_srv,
                            &raw const cap_oa,
                            core::ptr::null(),
                        )
                    } != STATUS_SUCCESS
                    {
                        return Err("ALPC connect cap test: NtAlpcCreatePort failed");
                    }
                    static CAP_COMM: core::sync::atomic::AtomicUsize =
                        core::sync::atomic::AtomicUsize::new(0);
                    CAP_COMM.store(0, Ordering::Release);
                    fn cap_accept_worker(srv_addr: usize) {
                        #[repr(C)]
                        struct ReplyMsg {
                            hdr: PORT_MESSAGE,
                            data: [u8; 32],
                        }
                        let srv = nk_ntabi::ob::Handle::from_usize(srv_addr);
                        let Some(hdr) = <PORT_MESSAGE as crate::syscall::pod::FromBytes>::read_from(
                            &[0u8; size_of::<PORT_MESSAGE>()],
                        ) else {
                            return;
                        };
                        let mut msg = ReplyMsg {
                            hdr,
                            data: [0x77; 32],
                        };
                        let mut rlen = size_of::<ReplyMsg>();
                        // SAFETY: kernel pointers.
                        let st = unsafe {
                            crate::syscall::nt::NtAlpcSendWaitReceivePort(
                                srv,
                                0,
                                core::ptr::null_mut(),
                                core::ptr::null_mut(),
                                &raw mut msg.hdr,
                                &raw mut rlen,
                                core::ptr::null_mut(),
                                core::ptr::null(),
                            )
                        };
                        if st == STATUS_SUCCESS {
                            msg.hdr.DataLength = 32;
                            msg.hdr.TotalLength = (size_of::<PORT_MESSAGE>() + 32) as u16;
                            msg.data = [0x77; 32];
                            let oa_comm = OBJECT_ATTRIBUTES {
                                Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                                RootDirectory: core::ptr::null_mut(),
                                ObjectName: core::ptr::null_mut(),
                                Attributes: 0x200,
                                SecurityDescriptor: core::ptr::null_mut(),
                                SecurityQualityOfService: core::ptr::null_mut(),
                            };
                            let mut comm = nk_ntabi::ob::Handle::NULL;
                            // SAFETY: kernel pointers.
                            let _ = unsafe {
                                crate::syscall::nt::NtAlpcAcceptConnectPort(
                                    &raw mut comm,
                                    srv,
                                    0,
                                    &raw const oa_comm,
                                    core::ptr::null(),
                                    core::ptr::null_mut(),
                                    &raw mut msg.hdr,
                                    core::ptr::null_mut(),
                                    1,
                                )
                            };
                            CAP_COMM.store(comm.as_usize(), Ordering::Release);
                        }
                    }
                    let before_cap_t = crate::kcore::thread::count();
                    let _ = crate::kcore::thread::create(
                        cap_accept_worker,
                        cap_srv.as_usize(),
                        crate::kcore::thread::NORMAL_PRIORITY,
                        crate::kcore::thread::ANYWHERE,
                    )
                    .map_err(|_| "ALPC connect cap test: thread create failed")?;
                    #[repr(C)]
                    struct GuardedSmallConn {
                        hdr: PORT_MESSAGE,
                        data: [u8; 8],
                        sentinel: [u8; 32],
                    }
                    let mut small_conn = GuardedSmallConn {
                        hdr: <PORT_MESSAGE as crate::syscall::pod::FromBytes>::read_from(
                            &[0u8; size_of::<PORT_MESSAGE>()],
                        )
                        .ok_or("zero PORT_MESSAGE")?,
                        data: [0x11; 8],
                        sentinel: [0xCC; 32],
                    };
                    small_conn.hdr.DataLength = 8;
                    small_conn.hdr.TotalLength = (size_of::<PORT_MESSAGE>() + 8) as u16;
                    let mut cap_cli = nk_ntabi::ob::Handle::NULL;
                    // SAFETY: kernel pointers; null `BufferLength` must fall back to `TotalLength`.
                    let st_cap = unsafe {
                        crate::syscall::nt::NtAlpcConnectPort(
                            &raw mut cap_cli,
                            &raw const cap_us,
                            core::ptr::null(),
                            core::ptr::null(),
                            ALPC_MSGFLG_SYNC_REQUEST,
                            core::ptr::null(),
                            &raw mut small_conn.hdr,
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                            core::ptr::null_mut(),
                            core::ptr::null(),
                        )
                    };
                    crate::kcore::thread::settle(before_cap_t);
                    let cap_comm =
                        nk_ntabi::ob::Handle::from_usize(CAP_COMM.load(Ordering::Acquire));
                    if !cap_cli.is_null() {
                        let _ = crate::syscall::nt::NtClose(cap_cli);
                    }
                    if !cap_comm.is_null() {
                        let _ = crate::syscall::nt::NtClose(cap_comm);
                    }
                    let _ = crate::syscall::nt::NtClose(cap_srv);
                    if st_cap != nk_ntabi::status::STATUS_BUFFER_TOO_SMALL
                        || small_conn.sentinel != [0xCC; 32]
                    {
                        return Err(
                            "NtAlpcConnectPort(BufferLength=NULL) overran connection_message.TotalLength",
                        );
                    }
                }
                // Verify UserMode ALPC handle transfer always reports the real
                // kernel object type even when the sender writes a forged
                // `ALPC_HANDLE_ATTR.ObjectType`.
                with_attached_proc(b"h-alpch.exe", |_proc| -> Result<(), &'static str> {
                    let ubuf = alloc_user_buf(4096)?;
                    #[repr(C)]
                    struct AlpcHandleTypeScratch {
                        srv_h: nk_ntabi::ob::Handle,
                        cli_h: nk_ntabi::ob::Handle,
                        comm_h: nk_ntabi::ob::Handle,
                        ev_h: nk_ntabi::ob::Handle,
                        pattr: ALPC_PORT_ATTRIBUTES,
                        name_us: nk_ntabi::io::UNICODE_STRING,
                        oa: OBJECT_ATTRIBUTES,
                        smsg: PORT_MESSAGE,
                        rmsg: PORT_MESSAGE,
                        rlen: usize,
                        s_hdr: nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES,
                        s_ha: nk_ntabi::alpc::ALPC_HANDLE_ATTR,
                        r_hdr: nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES,
                        r_ha: nk_ntabi::alpc::ALPC_HANDLE_ATTR,
                        hi: nk_ntabi::alpc::ALPC_MESSAGE_HANDLE_INFO,
                        hi_ret: u32,
                        to: i64,
                        name: [u16; 32],
                    }
                    let sc = ubuf.cast::<AlpcHandleTypeScratch>();
                    let pname: Vec<u16> = "\\NkAlpcObjTypeTest".encode_utf16().collect();
                    // SAFETY: `ubuf` is mapped writable user memory in the attached process.
                    let step_res: Result<u32, &'static str> = unsafe {
                        core::ptr::write_bytes(sc, 0, 1);
                        core::ptr::copy_nonoverlapping(
                            pname.as_ptr(),
                            (&raw mut (*sc).name).cast::<u16>(),
                            pname.len(),
                        );
                        (*sc).name_us = nk_ntabi::io::UNICODE_STRING {
                            Length: (pname.len() * 2) as u16,
                            MaximumLength: (pname.len() * 2) as u16,
                            Buffer: (&raw mut (*sc).name).cast::<u16>(),
                        };
                        (*sc).oa = OBJECT_ATTRIBUTES {
                            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                            RootDirectory: core::ptr::null_mut(),
                            ObjectName: &raw mut (*sc).name_us,
                            Attributes: 0x40,
                            SecurityDescriptor: core::ptr::null_mut(),
                            SecurityQualityOfService: core::ptr::null_mut(),
                        };
                        (*sc).pattr.Flags = 0x8_0000; // ALPC_PORFLG_ALLOW_DUP_OBJECT
                        (*sc).pattr.MaxMessageLength = 256;
                        (*sc).pattr.DupObjectTypes = u32::MAX;
                        (*sc).to = -50_000;
                        let out_res = (|| -> Result<u32, &'static str> {
                            let (srv_h_p, oa_p, pattr_p) = (
                                &raw mut (*sc).srv_h,
                                &raw const (*sc).oa,
                                &raw const (*sc).pattr,
                            );
                            if as_user_mode(|| {
                                crate::syscall::nt::NtAlpcCreatePort(srv_h_p, oa_p, pattr_p)
                            }) != STATUS_SUCCESS
                            {
                                return Err("ALPC handle-type test: NtAlpcCreatePort failed");
                            }
                            let (cli_h_p, name_us_p, to_p) = (
                                &raw mut (*sc).cli_h,
                                &raw const (*sc).name_us,
                                &raw const (*sc).to,
                            );
                            if as_user_mode(|| {
                                crate::syscall::nt::NtAlpcConnectPort(
                                    cli_h_p,
                                    name_us_p,
                                    core::ptr::null(),
                                    pattr_p,
                                    0, // async
                                    core::ptr::null(),
                                    core::ptr::null_mut(),
                                    core::ptr::null_mut(),
                                    core::ptr::null_mut(),
                                    core::ptr::null_mut(),
                                    to_p,
                                )
                            }) != STATUS_SUCCESS
                            {
                                return Err("ALPC handle-type test: NtAlpcConnectPort failed");
                            }
                            (*sc).rlen = size_of::<PORT_MESSAGE>();
                            let (srv_h, rmsg_p, rlen_p) =
                                ((*sc).srv_h, &raw mut (*sc).rmsg, &raw mut (*sc).rlen);
                            if as_user_mode(|| {
                                crate::syscall::nt::NtAlpcSendWaitReceivePort(
                                    srv_h,
                                    0,
                                    core::ptr::null_mut(),
                                    core::ptr::null_mut(),
                                    rmsg_p,
                                    rlen_p,
                                    core::ptr::null_mut(),
                                    to_p,
                                )
                            }) != STATUS_SUCCESS
                            {
                                return Err("ALPC handle-type test: recv connect req failed");
                            }
                            let comm_h_p = &raw mut (*sc).comm_h;
                            if as_user_mode(|| {
                                crate::syscall::nt::NtAlpcAcceptConnectPort(
                                    comm_h_p,
                                    srv_h,
                                    0,
                                    core::ptr::null(),
                                    pattr_p,
                                    core::ptr::null_mut(),
                                    rmsg_p,
                                    core::ptr::null_mut(),
                                    1,
                                )
                            }) != STATUS_SUCCESS
                            {
                                return Err("ALPC handle-type test: AcceptConnectPort failed");
                            }
                            let ev_h_p = &raw mut (*sc).ev_h;
                            if as_user_mode(|| {
                                crate::syscall::nt::NtCreateEvent(
                                    ev_h_p,
                                    0x001F_0003,
                                    core::ptr::null(),
                                    0,
                                    0,
                                )
                            }) != STATUS_SUCCESS
                            {
                                return Err("ALPC handle-type test: NtCreateEvent failed");
                            }
                            (*sc).smsg.Type = 0xFFFF; // forged LPC_KERNELMODE_MESSAGE + bogus kind
                            (*sc).smsg.TotalLength = size_of::<PORT_MESSAGE>() as u16;
                            (*sc).s_hdr = nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES {
                                AllocatedAttributes: nk_ntabi::alpc::ALPC_MESSAGE_HANDLE_ATTRIBUTE,
                                ValidAttributes: nk_ntabi::alpc::ALPC_MESSAGE_HANDLE_ATTRIBUTE,
                            };
                            (*sc).s_ha = nk_ntabi::alpc::ALPC_HANDLE_ATTR {
                                Flags: nk_ntabi::alpc::ALPC_HANDLEFLG_DUPLICATE_SAME_ACCESS,
                                _pad: 0,
                                Handle: (*sc).ev_h,
                                ObjectType: 0x0040, // forged Mutant code for Event
                                DesiredAccess: 0,
                            };
                            (*sc).r_hdr = nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES {
                                AllocatedAttributes: nk_ntabi::alpc::ALPC_MESSAGE_HANDLE_ATTRIBUTE,
                                ValidAttributes: 0,
                            };
                            (*sc).rlen = size_of::<PORT_MESSAGE>();
                            let (cli_h, smsg_p, s_hdr_p, r_hdr_p) = (
                                (*sc).cli_h,
                                &raw mut (*sc).smsg,
                                &raw mut (*sc).s_hdr,
                                &raw mut (*sc).r_hdr,
                            );
                            if as_user_mode(|| {
                                crate::syscall::nt::NtAlpcSendWaitReceivePort(
                                    cli_h,
                                    0,
                                    smsg_p,
                                    s_hdr_p,
                                    core::ptr::null_mut(),
                                    core::ptr::null_mut(),
                                    core::ptr::null_mut(),
                                    core::ptr::null(),
                                )
                            }) != STATUS_SUCCESS
                            {
                                return Err("ALPC handle-type test: send failed");
                            }
                            if as_user_mode(|| {
                                crate::syscall::nt::NtAlpcSendWaitReceivePort(
                                    srv_h,
                                    0,
                                    core::ptr::null_mut(),
                                    core::ptr::null_mut(),
                                    rmsg_p,
                                    rlen_p,
                                    r_hdr_p,
                                    to_p,
                                )
                            }) != STATUS_SUCCESS
                            {
                                return Err("ALPC handle-type test: recv failed");
                            }
                            // User-mode sender's `Type` must be sanitized to 0x6F01
                            // (`LPC_REQUEST | LPC_CONTINUATION_REQUIRED | 0x4F00`, no 0x8000).
                            if (*sc).rmsg.Type != 0x6F01 {
                                return Err(
                                    "ALPC user-mode message Type was not sanitized to 0x6F01",
                                );
                            }
                            let (hi_p, hi_ret_p) =
                                ((&raw mut (*sc).hi).cast(), &raw mut (*sc).hi_ret);
                            if as_user_mode(|| {
                                crate::syscall::nt::NtAlpcQueryInformationMessage(
                                    srv_h,
                                    rmsg_p,
                                    nk_ntabi::alpc::ALPC_MESSAGE_HANDLE_INFORMATION,
                                    hi_p,
                                    size_of::<nk_ntabi::alpc::ALPC_MESSAGE_HANDLE_INFO>() as u32,
                                    hi_ret_p,
                                )
                            }) != STATUS_SUCCESS
                            {
                                return Err("ALPC handle-type test: QueryInfoMessage failed");
                            }
                            let got = (*sc).hi.ObjectType;
                            let dup_h = (*sc).hi.Handle;
                            if dup_h != 0 {
                                let _ = as_user_mode(|| {
                                    crate::syscall::nt::NtClose(nk_ntabi::ob::Handle::from_u64(
                                        u64::from(dup_h),
                                    ))
                                });
                            }
                            Ok(got)
                        })();
                        let handles = [(*sc).ev_h, (*sc).cli_h, (*sc).comm_h, (*sc).srv_h];
                        as_user_mode(|| {
                            for h in handles {
                                if !h.is_null() {
                                    let _ = crate::syscall::nt::NtClose(h);
                                }
                            }
                        });
                        out_res
                    };
                    if step_res? != 0x0010 {
                        return Err("ALPC handle transfer reported sender-forged ObjectType");
                    }
                    Ok(())
                })??;
            }
            Ok(())
        })??;

        // 14. Cross-process `thaw_transactions`: a process holding no freeze must
        //     receive `STATUS_NOT_LOCKED` and must NOT release another process's hold.
        crate::transaction::freeze_transactions(None, false);
        let cross_thaw =
            with_attached_proc(b"h-thaw.exe", |_other_proc| -> Result<(), &'static str> {
                let st = crate::transaction::thaw_transactions();
                if st != STATUS_NOT_LOCKED {
                    return Err("thaw_transactions released another process's freeze hold");
                }
                Ok(())
            });
        let owner_thaw = crate::transaction::thaw_transactions();
        cross_thaw??;
        if owner_thaw != STATUS_SUCCESS {
            return Err("owner process could not thaw its own freeze hold");
        }
        Ok(())
    }

    /// A user-mode caller makes a private namespace only by a boundary it
    /// is entitled to, as Windows 10 was measured to rule: it holds every
    /// SID in the boundary, and the boundary's integrity label, a SID of
    /// the label authority judged by its last sub-authority, is no higher
    /// than the caller's own.
    pub(super) fn check_private_namespace_boundary() -> Result<(), &'static str> {
        use nk_ntabi::ob::Handle;
        with_attached_proc(b"h-pns.exe", |_| -> Result<(), &'static str> {
            let ubuf = alloc_user_buf(memory::PAGE_SIZE)?;
            let slot = ubuf.cast::<Handle>();
            let descriptor = ubuf.wrapping_add(64);
            // The name `Nk?`, its last letter set for each boundary, and
            // one more item: a type, a size, a SID of up to 16 bytes.
            let mut bytes = [0u8; 56];
            for (at, word) in [1u32, 2, 56, 0, 1, 14].into_iter().enumerate() {
                bytes[at * 4..at * 4 + 4].copy_from_slice(&word.to_le_bytes());
            }
            bytes[24..28].copy_from_slice(&[b'N', 0, b'k', 0]);
            bytes[36] = 24;
            let mut create = |letter: u8, kind: u8, sid: &[u8]| -> NTSTATUS {
                bytes[28] = letter;
                bytes[32] = kind;
                bytes[40..56].fill(0);
                bytes[40..40 + sid.len()].copy_from_slice(sid);
                // SAFETY: `descriptor` is 56 writable bytes of the page
                // allocated above in the attached process.
                unsafe { descriptor.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
                let status = as_user_mode(|| {
                    // SAFETY: the handle slot and the descriptor are user
                    // memory of the attached process.
                    unsafe {
                        crate::syscall::nt::NtCreatePrivateNamespace(
                            slot,
                            0x000F_000F,
                            core::ptr::null(),
                            descriptor.cast(),
                        )
                    }
                });
                if status == STATUS_SUCCESS {
                    // SAFETY: the service wrote the handle to the slot.
                    let made = unsafe { slot.read() };
                    let _ = as_user_mode(|| crate::syscall::nt::NtClose(made));
                }
                status
            };

            // The caller: SYSTEM's token at the medium integrity level.
            let mut medium = crate::lib::security::token::Token::system();
            medium.set_integrity_level(crate::lib::security::token::SECURITY_MANDATORY_MEDIUM_RID);
            let token = crate::security::token::create(medium)
                .ok_or("failed to create a medium-integrity token")?;
            let thread = crate::kcore::thread::CurrentThread::current();
            crate::security::impersonate::set(
                &thread,
                Some(crate::security::impersonate::Worn {
                    token: token.clone(),
                    level: crate::lib::security::token::SECURITY_IMPERSONATION,
                    effective_only: false,
                    copy_on_open: false,
                }),
            );
            const LABEL: u8 = 3;
            const SID: u8 = 2;
            let label = |numbers: &[u32]| {
                let mut sid = [0u8; 16];
                sid[..2].copy_from_slice(&[1, numbers.len() as u8]);
                sid[7] = 16;
                for (at, number) in numbers.iter().enumerate() {
                    sid[8 + at * 4..12 + at * 4].copy_from_slice(&number.to_le_bytes());
                }
                sid
            };
            let got = [
                // Its own level and a lower one.
                create(b'a', LABEL, &label(&[0x2000])[..12]),
                create(b'b', LABEL, &label(&[0x1000])[..12]),
                // One above its own, and the high level.
                create(b'c', LABEL, &label(&[0x2001])[..12]),
                create(b'd', LABEL, &label(&[0x3000])[..12]),
                // The last sub-authority is the level.
                create(b'e', LABEL, &label(&[0x1000, 20000])),
                create(b'f', LABEL, &label(&[20000, 0x1000])),
                // S-1-5-20000 as a label is of another authority, and
                // is not judged.
                create(b'g', LABEL, &[1, 1, 0, 0, 0, 0, 0, 5, 0x20, 0x4E, 0, 0]),
                // A SID it holds (S-1-5-18, its user), one it does not
                // (S-1-5-21-1-2), and its own label, which is no SID
                // of its.
                create(b'h', SID, &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]),
                create(
                    b'i',
                    SID,
                    &[1, 2, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0],
                ),
                create(b'j', SID, &label(&[0x2000])[..12]),
            ];
            crate::security::impersonate::set(&thread, None);
            drop(token);
            let want = [
                STATUS_SUCCESS,
                STATUS_SUCCESS,
                STATUS_ACCESS_DENIED,
                STATUS_ACCESS_DENIED,
                STATUS_ACCESS_DENIED,
                STATUS_SUCCESS,
                STATUS_SUCCESS,
                STATUS_SUCCESS,
                STATUS_ACCESS_DENIED,
                STATUS_ACCESS_DENIED,
            ];
            if got[..2] != want[..2] {
                return Err("a boundary labelled at or below the caller's level was refused");
            }
            if got[2..4] != want[2..4] {
                return Err("a boundary labelled above the caller's level was taken");
            }
            if got[4..7] != want[4..7] {
                return Err("a label is not judged by the last number of an S-1-16 SID alone");
            }
            if got[7..] != want[7..] {
                return Err("a boundary's SIDs are not the ones the caller holds");
            }
            Ok(())
        })?
    }

    /// User-mode OB parity checks:
    /// - `NtDeletePrivateNamespace` requires `DELETE` in `UserMode`
    /// - Boundary descriptor `flags` bit 1 (`STATUS_ACCESS_VIOLATION`) and bit 0
    ///   (`BOUNDARY_DESCRIPTOR_ADD_APPCONTAINER_SID`) folding `token.package_sid`
    /// - `OBJ_EXCLUSIVE` on private namespaces, directories, and events: owner
    ///   re-open without `OBJ_EXCLUSIVE` is denied, owner re-open with
    ///   `OBJ_EXCLUSIVE` succeeds, foreign process re-open with `OBJ_EXCLUSIVE`
    ///   is denied
    /// - Open-by-name with `desired_access == 0` -> `STATUS_ACCESS_DENIED`
    /// - Access bits `0x00E0_0000` on create and open -> `STATUS_ACCESS_DENIED`
    /// - `NtQueryDirectoryObject` probes buffer BEFORE looking up handle
    /// - `NtSetInformationSymbolicLink` enforces `SeTcbPrivilege` in `UserMode`
    pub(super) fn check_ob_symlinks_and_attributes() -> Result<(), &'static str> {
        use nk_ntabi::ob::{
            Handle, OBJ_CASE_INSENSITIVE, OBJ_EXCLUSIVE, OBJ_INHERIT, OBJECT_ATTRIBUTES,
        };
        const DELETE: u32 = 0x0001_0000;
        const DIR_QUERY: u32 = 0x0001;
        const DIR_ALL: u32 = 0x000F_000F;
        const EVENT_ALL: u32 = 0x001F_0003;
        const SYMLINK_ALL: u32 = 0x000F_0001;

        let build_boundary = |name: &str, flags: u32, sids: &[&[u8]]| -> Vec<u8> {
            let mut items = Vec::new();
            let mut push_item = |kind: u32, data: &[u8], size: usize| {
                items.extend_from_slice(&kind.to_le_bytes());
                items.extend_from_slice(&((8 + size) as u32).to_le_bytes());
                items.extend_from_slice(data);
                items.resize(items.len().next_multiple_of(8), 0);
            };
            let text: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            push_item(1, &text, text.len());
            for sid in sids {
                push_item(2, sid, sid.len().next_multiple_of(8));
            }
            let mut out = Vec::new();
            for w in [
                1u32,
                1 + sids.len() as u32,
                (16 + items.len()) as u32,
                flags,
            ] {
                out.extend_from_slice(&w.to_le_bytes());
            }
            out.extend_from_slice(&items);
            out
        };

        // Helper: create a user-mode OBJECT_ATTRIBUTES + UNICODE_STRING in `ubuf`.
        let write_user_oa = |ubuf: *mut u8, name: &str, attrs: u32| -> *const OBJECT_ATTRIBUTES {
            let oa_ptr = ubuf.wrapping_add(128).cast::<OBJECT_ATTRIBUTES>();
            let us_ptr = ubuf.wrapping_add(256).cast::<UNICODE_STRING>();
            let str_ptr = ubuf.wrapping_add(320).cast::<u16>();
            let wide: Vec<u16> = name.encode_utf16().collect();
            // SAFETY: `ubuf` is a writable page in the attached process.
            unsafe {
                str_ptr.copy_from_nonoverlapping(wide.as_ptr(), wide.len());
                us_ptr.write(UNICODE_STRING {
                    Length: (wide.len() * 2) as u16,
                    MaximumLength: (wide.len() * 2) as u16,
                    Buffer: str_ptr,
                });
                oa_ptr.write(OBJECT_ATTRIBUTES {
                    Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                    RootDirectory: core::ptr::null_mut(),
                    ObjectName: if name.is_empty() {
                        core::ptr::null()
                    } else {
                        us_ptr
                    },
                    Attributes: attrs,
                    SecurityDescriptor: core::ptr::null_mut(),
                    SecurityQualityOfService: core::ptr::null_mut(),
                });
            }
            oa_ptr
        };

        // 1. User-mode NtDeletePrivateNamespace DELETE check, AppContainer
        //    flags bit 0, flags bit 1, OBJ_EXCLUSIVE directory/event/private-ns,
        //    zero-access open, 0x00E0_0000, NtQueryDirectoryObject probe order,
        //    and NtSetInformationSymbolicLink SeTcbPrivilege.
        let excl_dir_name = "\\BaseNamedObjects\\NkU7ExclDir";
        let excl_ev_name = "\\BaseNamedObjects\\NkU7ExclEv";
        let excl_pns_bytes = build_boundary(
            "NkU7ExclPns",
            0,
            &[[1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0].as_slice()],
        );

        let mut hold_dir = Handle::NULL;
        let mut hold_ev = Handle::NULL;
        let mut hold_pns = Handle::NULL;

        // Keep process A alive across a cross-process check in process B.
        let proc_a = process::create_minimal(b"h-p7a.exe", process::system_ref(), false)
            .map_err(|_| "phase7: create proc A failed")?;
        let proc_a_res: Result<(), &'static str> = with_attached_ref(&proc_a, |_| {
            let ubuf = alloc_user_buf(memory::PAGE_SIZE)?;
            let slot = ubuf.cast::<Handle>();
            let bbuf = ubuf.wrapping_add(1024);

            // 1a. NtDeletePrivateNamespace requires DELETE in UserMode.
            let del_b = build_boundary(
                "NkU7Del",
                0,
                &[[1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0].as_slice()],
            );
            // SAFETY: `bbuf` has room for `del_b`.
            unsafe { bbuf.copy_from_nonoverlapping(del_b.as_ptr(), del_b.len()) };
            let st_mk = as_user_mode(|| {
                // SAFETY: user-mode pointers in `proc_a`.
                unsafe {
                    crate::syscall::nt::NtCreatePrivateNamespace(
                        slot,
                        DIR_QUERY, // deliberately lacks DELETE
                        core::ptr::null(),
                        bbuf.cast(),
                    )
                }
            });
            if st_mk != STATUS_SUCCESS {
                return Err("phase7: create private namespace (DIR_QUERY) failed");
            }
            // SAFETY: written by syscall above.
            let h_nodel = unsafe { slot.read() };
            let st_del_denied =
                as_user_mode(|| crate::syscall::nt::NtDeletePrivateNamespace(h_nodel));
            if st_del_denied != STATUS_ACCESS_DENIED {
                let _ = as_user_mode(|| crate::syscall::nt::NtClose(h_nodel));
                return Err("phase7: NtDeletePrivateNamespace succeeded without DELETE");
            }
            let st_open_del = as_user_mode(|| {
                // SAFETY: user-mode pointers in `proc_a`.
                unsafe {
                    crate::syscall::nt::NtOpenPrivateNamespace(
                        slot,
                        DELETE,
                        core::ptr::null(),
                        bbuf.cast(),
                    )
                }
            });
            if st_open_del != STATUS_SUCCESS {
                let _ = as_user_mode(|| crate::syscall::nt::NtClose(h_nodel));
                return Err("phase7: open private namespace with DELETE failed");
            }
            // SAFETY: written by syscall above.
            let h_del = unsafe { slot.read() };
            let st_del_ok = as_user_mode(|| crate::syscall::nt::NtDeletePrivateNamespace(h_del));
            let _ = as_user_mode(|| crate::syscall::nt::NtClose(h_del));
            let _ = as_user_mode(|| crate::syscall::nt::NtClose(h_nodel));
            if st_del_ok != STATUS_SUCCESS {
                return Err("phase7: NtDeletePrivateNamespace failed with DELETE");
            }

            // 1b. Boundary flags bit 1 means nothing and is not refused.
            let flag2_b = build_boundary(
                "NkU7F2",
                2,
                &[[1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0].as_slice()],
            );
            // SAFETY: `bbuf` has room for `flag2_b`.
            unsafe { bbuf.copy_from_nonoverlapping(flag2_b.as_ptr(), flag2_b.len()) };
            let st_f2 = as_user_mode(|| {
                // SAFETY: user-mode pointers in `proc_a`.
                unsafe {
                    crate::syscall::nt::NtCreatePrivateNamespace(
                        slot,
                        DIR_ALL,
                        core::ptr::null(),
                        bbuf.cast(),
                    )
                }
            });
            if st_f2 != STATUS_SUCCESS {
                return Err("phase7: boundary flags bit 1 was refused");
            }
            // SAFETY: written by syscall above.
            let h_f2 = unsafe { slot.read() };
            let _ = as_user_mode(|| crate::syscall::nt::NtClose(h_f2));

            // 1c. Boundary flags bit 0 (BOUNDARY_DESCRIPTOR_ADD_APPCONTAINER_SID).
            let everyone: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
            let pkg_sid_bytes: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0, 77, 0, 0, 0];
            let mut ac_tok = crate::lib::security::token::Token::system();
            ac_tok.is_appcontainer = true;
            ac_tok.package_sid = crate::lib::security::Sid::from_slice(&pkg_sid_bytes);
            let ac_tok_ref = crate::security::token::create(ac_tok)
                .ok_or("phase7: create AppContainer token failed")?;
            let thread = crate::kcore::thread::CurrentThread::current();
            crate::security::impersonate::set(
                &thread,
                Some(crate::security::impersonate::Worn {
                    token: ac_tok_ref.clone(),
                    level: crate::lib::security::token::SECURITY_IMPERSONATION,
                    effective_only: false,
                    copy_on_open: false,
                }),
            );
            let ac_sd =
                crate::lib::security::sddl::parse("D:(A;;0x000F000F;;;SY)(A;;0x000F000F;;;AC)")
                    .map_err(|_| "phase7: parse AppContainer SD failed")?;
            let sd_ubuf = ubuf.wrapping_add(2048);
            // SAFETY: `sd_ubuf` has room for `ac_sd` in the user page.
            unsafe { sd_ubuf.copy_from_nonoverlapping(ac_sd.as_ptr(), ac_sd.len()) };
            let ac_oa_ptr = ubuf.wrapping_add(192).cast::<OBJECT_ATTRIBUTES>();
            // SAFETY: `ac_oa_ptr` is writable in the user page.
            unsafe {
                ac_oa_ptr.write(OBJECT_ATTRIBUTES {
                    Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                    RootDirectory: core::ptr::null_mut(),
                    ObjectName: core::ptr::null(),
                    Attributes: 0,
                    SecurityDescriptor: sd_ubuf.cast(),
                    SecurityQualityOfService: core::ptr::null_mut(),
                });
            }
            let ac_flag1 = build_boundary("NkU7Ac", 1, &[&everyone]);
            // SAFETY: `bbuf` has room for `ac_flag1`.
            unsafe { bbuf.copy_from_nonoverlapping(ac_flag1.as_ptr(), ac_flag1.len()) };
            let st_ac_mk = as_user_mode(|| {
                // SAFETY: user-mode pointers in `proc_a`.
                unsafe {
                    crate::syscall::nt::NtCreatePrivateNamespace(
                        slot,
                        DIR_ALL,
                        ac_oa_ptr,
                        bbuf.cast(),
                    )
                }
            });
            if st_ac_mk != STATUS_SUCCESS {
                crate::security::impersonate::set(&thread, None);
                return Err("phase7: AppContainer create with flags=1 failed");
            }
            // SAFETY: written by syscall above.
            let h_ac = unsafe { slot.read() };
            // Same AppContainer token with flags=1 opens it.
            let st_ac_open1 = as_user_mode(|| {
                // SAFETY: user-mode pointers in `proc_a`.
                unsafe {
                    crate::syscall::nt::NtOpenPrivateNamespace(
                        slot,
                        DIR_QUERY,
                        core::ptr::null(),
                        bbuf.cast(),
                    )
                }
            });
            if st_ac_open1 == STATUS_SUCCESS {
                // SAFETY: written by syscall above.
                let h2 = unsafe { slot.read() };
                let _ = as_user_mode(|| crate::syscall::nt::NtClose(h2));
            }
            // Drop impersonation (now non-AppContainer SYSTEM token).
            crate::security::impersonate::set(&thread, None);
            drop(ac_tok_ref);
            // Non-AppContainer with flags=1 (no package_sid) does NOT find it.
            let st_non_ac_miss = as_user_mode(|| {
                // SAFETY: user-mode pointers in `proc_a`.
                unsafe {
                    crate::syscall::nt::NtOpenPrivateNamespace(
                        slot,
                        DIR_QUERY,
                        core::ptr::null(),
                        bbuf.cast(),
                    )
                }
            });
            // Non-AppContainer with explicit package_sid in descriptor (flags=0) DOES find it!
            let ac_explicit = build_boundary("NkU7Ac", 0, &[&everyone, &pkg_sid_bytes]);
            // SAFETY: `bbuf` has room for `ac_explicit`.
            unsafe { bbuf.copy_from_nonoverlapping(ac_explicit.as_ptr(), ac_explicit.len()) };
            let st_explicit_hit = as_user_mode(|| {
                // SAFETY: user-mode pointers in `proc_a`.
                unsafe {
                    crate::syscall::nt::NtOpenPrivateNamespace(
                        slot,
                        DIR_QUERY,
                        core::ptr::null(),
                        bbuf.cast(),
                    )
                }
            });
            if st_explicit_hit == STATUS_SUCCESS {
                // SAFETY: written by syscall above.
                let h2 = unsafe { slot.read() };
                let _ = as_user_mode(|| crate::syscall::nt::NtClose(h2));
            }
            let _ = as_user_mode(|| crate::syscall::nt::NtClose(h_ac));
            if st_ac_open1 != STATUS_SUCCESS {
                return Err("phase7: AppContainer open with flags=1 failed");
            }
            if st_non_ac_miss != STATUS_OBJECT_PATH_NOT_FOUND {
                return Err(
                    "phase7: non-AppContainer with flags=1 unexpectedly matched AppContainer namespace",
                );
            }
            if st_explicit_hit != STATUS_SUCCESS {
                return Err(
                    "phase7: explicit package_sid descriptor did not match flags=1 AppContainer namespace",
                );
            }

            // 1d. User-mode create/open with 0x00E0_0000 -> STATUS_ACCESS_DENIED.
            let st_resv_ev = as_user_mode(|| {
                // SAFETY: user-mode pointer in `proc_a`.
                unsafe {
                    crate::syscall::nt::NtCreateEvent(slot, 0x00E0_0000, core::ptr::null(), 0, 0)
                }
            });
            if st_resv_ev != STATUS_ACCESS_DENIED {
                return Err("phase7: user NtCreateEvent(0x00E0_0000) did not return ACCESS_DENIED");
            }
            let st_resv_dir = as_user_mode(|| {
                // SAFETY: user-mode pointer in `proc_a`.
                unsafe {
                    crate::syscall::nt::NtCreateDirectoryObject(
                        slot,
                        0x00E0_0000,
                        core::ptr::null(),
                    )
                }
            });
            if st_resv_dir != STATUS_ACCESS_DENIED {
                return Err(
                    "phase7: user NtCreateDirectoryObject(0x00E0_0000) did not return ACCESS_DENIED",
                );
            }

            // 1e. User-mode open-by-name with desired_access == 0 -> STATUS_ACCESS_DENIED.
            let oa_bno = write_user_oa(ubuf, "\\BaseNamedObjects", OBJ_CASE_INSENSITIVE);
            let st_zero_dir = as_user_mode(|| {
                // SAFETY: user-mode pointers in `proc_a`.
                unsafe { crate::syscall::nt::NtOpenDirectoryObject(slot, 0, oa_bno) }
            });
            if st_zero_dir != STATUS_ACCESS_DENIED {
                return Err("phase7: user NtOpenDirectoryObject(0) did not return ACCESS_DENIED");
            }
            let st_resv_open = as_user_mode(|| {
                // SAFETY: user-mode pointers in `proc_a`.
                unsafe { crate::syscall::nt::NtOpenDirectoryObject(slot, 0x00E0_0000, oa_bno) }
            });
            if st_resv_open != STATUS_ACCESS_DENIED {
                return Err(
                    "phase7: user NtOpenDirectoryObject(0x00E0_0000) did not return ACCESS_DENIED",
                );
            }

            // 1f. NtQueryDirectoryObject probes buffer BEFORE looking up handle.
            let ctx_ptr = ubuf.wrapping_add(512).cast::<u32>();
            let ret_ptr = ubuf.wrapping_add(516).cast::<u32>();
            // SAFETY: writable user page.
            unsafe {
                ctx_ptr.write(0);
                ret_ptr.write(0);
            }
            let st_probe_first = as_user_mode(|| {
                // SAFETY: deliberately unmapped user buffer + bogus handle.
                unsafe {
                    crate::syscall::nt::NtQueryDirectoryObject(
                        Handle::from_u64(0x7_7774),
                        core::ptr::without_provenance_mut(0x1000),
                        64,
                        1,
                        1,
                        ctx_ptr,
                        ret_ptr,
                    )
                }
            });
            if st_probe_first != STATUS_ACCESS_VIOLATION {
                return Err("phase7: NtQueryDirectoryObject did not probe buffer before handle");
            }

            // 1g. NtSetInformationSymbolicLink enforces SYMBOLIC_LINK_SET (0x2)
            //     and SeTcbPrivilege in UserMode, and supports classes
            //     1 (SymbolicLinkGlobalInformation) and 2
            //     (SymbolicLinkAccessMask).
            let oa_sym = write_user_oa(ubuf, "", 0);
            let target_us = ubuf.wrapping_add(640).cast::<UNICODE_STRING>();
            let target_str = ubuf.wrapping_add(664).cast::<u16>();
            let tw: Vec<u16> = "\\Device\\Null".encode_utf16().collect();
            let val_ptr = ubuf.wrapping_add(768).cast::<u32>();
            // SAFETY: writable user page.
            unsafe {
                target_str.copy_from_nonoverlapping(tw.as_ptr(), tw.len());
                target_us.write(UNICODE_STRING {
                    Length: (tw.len() * 2) as u16,
                    MaximumLength: (tw.len() * 2) as u16,
                    Buffer: target_str,
                });
                val_ptr.write(1);
            }
            // Handle with SYMLINK_ALL (0xF0001, no SYMBOLIC_LINK_SET 0x2) -> ACCESS_DENIED.
            let st_sym_ro = as_user_mode(|| {
                // SAFETY: user-mode pointers in `proc_a`.
                unsafe {
                    crate::syscall::nt::NtCreateSymbolicLinkObject(
                        slot,
                        SYMLINK_ALL,
                        oa_sym,
                        target_us,
                    )
                }
            });
            if st_sym_ro != STATUS_SUCCESS {
                return Err("phase7: user create unnamed symlink (no set) failed");
            }
            // SAFETY: written by syscall above.
            let h_sym_ro = unsafe { slot.read() };
            let st_no_set = as_user_mode(|| {
                // SAFETY: user-mode pointer in `proc_a`.
                unsafe {
                    crate::syscall::nt::NtSetInformationSymbolicLink(h_sym_ro, 2, val_ptr.cast(), 4)
                }
            });
            let _ = as_user_mode(|| crate::syscall::nt::NtClose(h_sym_ro));
            if st_no_set != STATUS_ACCESS_DENIED {
                return Err(
                    "phase7: NtSetInformationSymbolicLink did not enforce SYMBOLIC_LINK_SET",
                );
            }

            // Handle with SYMBOLIC_LINK_ALL_ACCESS_EX (0xF_FFFF, includes 0x2).
            let st_sym = as_user_mode(|| {
                // SAFETY: user-mode pointers in `proc_a`.
                unsafe {
                    crate::syscall::nt::NtCreateSymbolicLinkObject(
                        slot,
                        0x000F_FFFF,
                        oa_sym,
                        target_us,
                    )
                }
            });
            if st_sym != STATUS_SUCCESS {
                return Err("phase7: user create unnamed symlink failed");
            }
            // SAFETY: written by syscall above.
            let h_sym = unsafe { slot.read() };
            // Impersonate a token without SeTcbPrivilege.
            let mut no_tcb = crate::lib::security::token::Token::system();
            no_tcb.privileges.clear();
            let no_tcb_ref = crate::security::token::create(no_tcb)
                .ok_or("phase7: create unprivileged token failed")?;
            crate::security::impersonate::set(
                &thread,
                Some(crate::security::impersonate::Worn {
                    token: no_tcb_ref.clone(),
                    level: crate::lib::security::token::SECURITY_IMPERSONATION,
                    effective_only: false,
                    copy_on_open: false,
                }),
            );
            let st_no_tcb = as_user_mode(|| {
                // SAFETY: user-mode pointer in `proc_a`.
                unsafe {
                    crate::syscall::nt::NtSetInformationSymbolicLink(h_sym, 2, val_ptr.cast(), 4)
                }
            });
            crate::security::impersonate::set(&thread, None);
            drop(no_tcb_ref);
            // With SYSTEM token (holds SeTcbPrivilege), both succeed.
            let st_with_tcb = as_user_mode(|| {
                // SAFETY: user-mode pointer in `proc_a`.
                unsafe {
                    crate::syscall::nt::NtSetInformationSymbolicLink(h_sym, 2, val_ptr.cast(), 4)
                }
            });
            let st_cls1 = as_user_mode(|| {
                // SAFETY: user-mode pointer in `proc_a`.
                unsafe {
                    crate::syscall::nt::NtSetInformationSymbolicLink(h_sym, 1, val_ptr.cast(), 4)
                }
            });
            let _ = as_user_mode(|| crate::syscall::nt::NtClose(h_sym));
            if st_no_tcb != STATUS_PRIVILEGE_NOT_HELD
                || st_with_tcb != STATUS_SUCCESS
                || st_cls1 != STATUS_SUCCESS
            {
                return Err(
                    "phase7: NtSetInformationSymbolicLink did not enforce SeTcbPrivilege/classes",
                );
            }

            // 1g2. ObInsertObject rejecting UserMode reserved access bits
            //      (0x00E0_0000) must not leak the object's name into the
            //      namespace (no STATUS_OBJECT_NAME_COLLISION on re-create).
            let oa_ins_leak = write_user_oa(
                ubuf,
                "\\BaseNamedObjects\\NkInsertRsvdLeak",
                OBJ_CASE_INSENSITIVE,
            );
            let mut raw_ev: *mut core::ffi::c_void = core::ptr::null_mut();
            // SAFETY: `oa_ins_leak` lives on mapped user page `ubuf` in `proc_a`.
            let st_mk = unsafe {
                crate::object::exports::ObCreateObject(
                    1, /* UserMode */
                    crate::object::object::ExEventObjectType.value(),
                    oa_ins_leak.cast(),
                    1, /* UserMode */
                    core::ptr::null_mut(),
                    core::mem::size_of::<nk_ntabi::ke::KEVENT>() as u32,
                    0,
                    0,
                    &raw mut raw_ev,
                )
            };
            if st_mk != STATUS_SUCCESS || raw_ev.is_null() {
                return Err("phase7: ObCreateObject(UserMode) for reserved-bit leak test failed");
            }
            // SAFETY: freshly created Event object body.
            unsafe {
                crate::kcore::exports::KeInitializeEvent(raw_ev.cast(), 0, 0);
            }
            let mut h_leak = Handle::NULL;
            // SAFETY: `raw_ev` came from `ObCreateObject`; `ObInsertObject` consumes its ref.
            let st_ins = unsafe {
                crate::object::exports::ObInsertObject(
                    raw_ev,
                    core::ptr::null_mut(),
                    0x0020_0000, /* reserved access bit */
                    0,
                    core::ptr::null_mut(),
                    &raw mut h_leak,
                )
            };
            if st_ins != STATUS_ACCESS_DENIED {
                return Err("phase7: ObInsertObject(UserMode, 0x00200000) did not deny");
            }
            let st_after = as_user_mode(|| {
                // SAFETY: user-mode pointers in `proc_a`; must NOT collide with a leaked name.
                unsafe { crate::syscall::nt::NtCreateEvent(slot, EVENT_ALL, oa_ins_leak, 0, 0) }
            });
            if st_after == STATUS_SUCCESS {
                // SAFETY: written by syscall above.
                let h_ok = unsafe { slot.read() };
                let _ = as_user_mode(|| crate::syscall::nt::NtClose(h_ok));
            } else {
                return Err("phase7: ObInsertObject reserved-bit refusal leaked namespace name");
            }

            // 1h. OBJ_EXCLUSIVE on directory, event, and private namespace:
            //     owner re-open WITHOUT OBJ_EXCLUSIVE -> STATUS_ACCESS_DENIED,
            //     owner re-open WITH OBJ_EXCLUSIVE -> STATUS_SUCCESS!
            let oa_excl_dir =
                write_user_oa(ubuf, excl_dir_name, OBJ_CASE_INSENSITIVE | OBJ_EXCLUSIVE);
            let st_ed = as_user_mode(|| {
                // SAFETY: user-mode pointers in `proc_a`.
                unsafe { crate::syscall::nt::NtCreateDirectoryObject(slot, DIR_ALL, oa_excl_dir) }
            });
            if st_ed != STATUS_SUCCESS {
                return Err("phase7: user create OBJ_EXCLUSIVE directory failed");
            }
            // SAFETY: written by syscall above.
            hold_dir = unsafe { slot.read() };

            // Owner re-open without OBJ_EXCLUSIVE -> ACCESS_DENIED.
            let oa_no_excl_dir = write_user_oa(ubuf, excl_dir_name, OBJ_CASE_INSENSITIVE);
            let st_ed_no = as_user_mode(|| {
                // SAFETY: user-mode pointers in `proc_a`.
                unsafe {
                    crate::syscall::nt::NtOpenDirectoryObject(slot, DIR_QUERY, oa_no_excl_dir)
                }
            });
            if st_ed_no != STATUS_ACCESS_DENIED {
                return Err(
                    "phase7: owner re-opened OBJ_EXCLUSIVE directory without OBJ_EXCLUSIVE",
                );
            }
            // Owner re-open with OBJ_EXCLUSIVE -> SUCCESS.
            let oa_re_excl_dir =
                write_user_oa(ubuf, excl_dir_name, OBJ_CASE_INSENSITIVE | OBJ_EXCLUSIVE);
            let st_ed_yes = as_user_mode(|| {
                // SAFETY: user-mode pointers in `proc_a`.
                unsafe {
                    crate::syscall::nt::NtOpenDirectoryObject(slot, DIR_QUERY, oa_re_excl_dir)
                }
            });
            if st_ed_yes != STATUS_SUCCESS {
                return Err(
                    "phase7: owner could not re-open OBJ_EXCLUSIVE directory with OBJ_EXCLUSIVE",
                );
            }
            // SAFETY: written by syscall above; read outside `as_user_mode` while SMAP is disarmed.
            let h_re_dir = unsafe { slot.read() };
            let _ = as_user_mode(|| crate::syscall::nt::NtClose(h_re_dir));
            let oa_excl_ev =
                write_user_oa(ubuf, excl_ev_name, OBJ_CASE_INSENSITIVE | OBJ_EXCLUSIVE);
            let st_ee = as_user_mode(|| {
                // SAFETY: user-mode pointers in `proc_a`.
                unsafe { crate::syscall::nt::NtCreateEvent(slot, EVENT_ALL, oa_excl_ev, 0, 0) }
            });
            if st_ee != STATUS_SUCCESS {
                return Err("phase7: user create OBJ_EXCLUSIVE event failed");
            }
            // SAFETY: written by syscall above.
            hold_ev = unsafe { slot.read() };
            let oa_no_excl_ev = write_user_oa(ubuf, excl_ev_name, OBJ_CASE_INSENSITIVE);
            let st_ee_no = as_user_mode(|| {
                // SAFETY: user-mode pointers in `proc_a`.
                unsafe { crate::syscall::nt::NtOpenEvent(slot, EVENT_ALL, oa_no_excl_ev) }
            });
            if st_ee_no != STATUS_ACCESS_DENIED {
                return Err("phase7: owner re-opened OBJ_EXCLUSIVE event without OBJ_EXCLUSIVE");
            }
            let oa_re_excl_ev =
                write_user_oa(ubuf, excl_ev_name, OBJ_CASE_INSENSITIVE | OBJ_EXCLUSIVE);
            let st_ee_yes = as_user_mode(|| {
                // SAFETY: user-mode pointers in `proc_a`.
                unsafe { crate::syscall::nt::NtOpenEvent(slot, EVENT_ALL, oa_re_excl_ev) }
            });
            if st_ee_yes != STATUS_SUCCESS {
                return Err(
                    "phase7: owner could not re-open OBJ_EXCLUSIVE event with OBJ_EXCLUSIVE",
                );
            }
            // SAFETY: written by syscall above.
            let h_re_ev = unsafe { slot.read() };
            let _ = as_user_mode(|| crate::syscall::nt::NtClose(h_re_ev));

            // NtDuplicateObject on an OBJ_EXCLUSIVE handle (Windows 10 19045.2006):
            // - same-process without OBJ_EXCLUSIVE -> STATUS_ACCESS_DENIED
            // - same-process with DUPLICATE_SAME_ATTRIBUTES (even + OBJ_EXCLUSIVE) -> STATUS_ACCESS_DENIED
            // - same-process with explicit OBJ_EXCLUSIVE -> STATUS_SUCCESS
            let cur_proc = Handle::from_u64(u64::MAX);
            for (attr, opts, expect, msg) in [
                (
                    0,
                    2, /* SAME_ACCESS */
                    STATUS_ACCESS_DENIED,
                    "phase7: dup exclusive without OBJ_EXCLUSIVE succeeded",
                ),
                (
                    0,
                    4, /* SAME_ATTRS */
                    STATUS_ACCESS_DENIED,
                    "phase7: dup exclusive with SAME_ATTRS succeeded",
                ),
                (
                    OBJ_EXCLUSIVE,
                    4, /* SAME_ATTRS */
                    STATUS_ACCESS_DENIED,
                    "phase7: dup exclusive with SAME_ATTRS+OBJ_EXCLUSIVE succeeded",
                ),
                (
                    OBJ_EXCLUSIVE,
                    2, /* SAME_ACCESS */
                    STATUS_SUCCESS,
                    "phase7: owner dup exclusive with OBJ_EXCLUSIVE failed",
                ),
            ] {
                let st_dup = as_user_mode(|| {
                    // SAFETY: `slot` is a writable user slot in `proc_a`.
                    unsafe {
                        crate::syscall::nt::NtDuplicateObject(
                            cur_proc, hold_ev, cur_proc, slot, EVENT_ALL, attr, opts,
                        )
                    }
                });
                if st_dup != expect {
                    return Err(msg);
                }
                if st_dup == STATUS_SUCCESS {
                    // SAFETY: handle written by successful duplicate above.
                    let dup_h = unsafe { slot.read() };
                    let _ = as_user_mode(|| crate::syscall::nt::NtClose(dup_h));
                }
            }

            // OBJ_EXCLUSIVE private namespace.
            // SAFETY: `bbuf` has room for `excl_pns_bytes`.
            unsafe {
                bbuf.copy_from_nonoverlapping(excl_pns_bytes.as_ptr(), excl_pns_bytes.len());
            }
            let oa_excl_pns = write_user_oa(ubuf, "", OBJ_EXCLUSIVE);
            let st_ep = as_user_mode(|| {
                // SAFETY: user-mode pointers in `proc_a`.
                unsafe {
                    crate::syscall::nt::NtCreatePrivateNamespace(
                        slot,
                        DIR_ALL,
                        oa_excl_pns,
                        bbuf.cast(),
                    )
                }
            });
            if st_ep != STATUS_SUCCESS {
                return Err("phase7: user create OBJ_EXCLUSIVE private namespace failed");
            }
            // SAFETY: written by syscall above.
            hold_pns = unsafe { slot.read() };
            // Owner re-open without OBJ_EXCLUSIVE -> ACCESS_DENIED.
            let st_ep_no = as_user_mode(|| {
                // SAFETY: user-mode pointers in `proc_a`.
                unsafe {
                    crate::syscall::nt::NtOpenPrivateNamespace(
                        slot,
                        DIR_QUERY,
                        core::ptr::null(),
                        bbuf.cast(),
                    )
                }
            });
            if st_ep_no != STATUS_ACCESS_DENIED {
                return Err(
                    "phase7: owner re-opened OBJ_EXCLUSIVE private namespace without OBJ_EXCLUSIVE",
                );
            }
            // Owner re-open with OBJ_EXCLUSIVE -> SUCCESS.
            let oa_re_excl_pns = write_user_oa(ubuf, "", OBJ_EXCLUSIVE);
            let st_ep_yes = as_user_mode(|| {
                // SAFETY: user-mode pointers in `proc_a`.
                unsafe {
                    crate::syscall::nt::NtOpenPrivateNamespace(
                        slot,
                        DIR_QUERY,
                        oa_re_excl_pns,
                        bbuf.cast(),
                    )
                }
            });
            if st_ep_yes != STATUS_SUCCESS {
                return Err(
                    "phase7: owner could not re-open OBJ_EXCLUSIVE private namespace with OBJ_EXCLUSIVE",
                );
            }
            // SAFETY: written by syscall above; read outside `as_user_mode` while SMAP is disarmed.
            let h_re_pns = unsafe { slot.read() };
            let _ = as_user_mode(|| crate::syscall::nt::NtClose(h_re_pns));

            // Also verify OBJ_INHERIT | OBJ_EXCLUSIVE is rejected in UserMode.
            let oa_both = write_user_oa(ubuf, "", OBJ_INHERIT | OBJ_EXCLUSIVE);
            let st_both = as_user_mode(|| {
                // SAFETY: user-mode pointers in `proc_a`.
                unsafe { crate::syscall::nt::NtCreateEvent(slot, EVENT_ALL, oa_both, 0, 0) }
            });
            if st_both != STATUS_INVALID_PARAMETER {
                return Err("phase7: user OBJ_INHERIT|OBJ_EXCLUSIVE not rejected");
            }
            Ok(())
        })?;

        // 2. Cross-process check: Process B cannot open Process A's OBJ_EXCLUSIVE
        //    directory, event, or private namespace even WITH OBJ_EXCLUSIVE!
        let proc_b_res = if proc_a_res.is_ok() {
            with_attached_proc(b"h-p7b.exe", |_| -> Result<(), &'static str> {
                let ubuf = alloc_user_buf(memory::PAGE_SIZE)?;
                let slot = ubuf.cast::<Handle>();
                let bbuf = ubuf.wrapping_add(1024);

                let oa_dir =
                    write_user_oa(ubuf, excl_dir_name, OBJ_CASE_INSENSITIVE | OBJ_EXCLUSIVE);
                let st_b_dir = as_user_mode(|| {
                    // SAFETY: user-mode pointers in `proc_b`.
                    unsafe { crate::syscall::nt::NtOpenDirectoryObject(slot, DIR_QUERY, oa_dir) }
                });
                if st_b_dir != STATUS_ACCESS_DENIED {
                    return Err("phase7: foreign process opened OBJ_EXCLUSIVE directory");
                }
                let oa_ev = write_user_oa(ubuf, excl_ev_name, OBJ_CASE_INSENSITIVE | OBJ_EXCLUSIVE);
                let st_b_ev = as_user_mode(|| {
                    // SAFETY: user-mode pointers in `proc_b`.
                    unsafe { crate::syscall::nt::NtOpenEvent(slot, EVENT_ALL, oa_ev) }
                });
                if st_b_ev != STATUS_ACCESS_DENIED {
                    return Err("phase7: foreign process opened OBJ_EXCLUSIVE event");
                }
                // SAFETY: `bbuf` has room for `excl_pns_bytes`.
                unsafe {
                    bbuf.copy_from_nonoverlapping(excl_pns_bytes.as_ptr(), excl_pns_bytes.len());
                }
                let oa_pns = write_user_oa(ubuf, "", OBJ_EXCLUSIVE);
                let st_b_pns = as_user_mode(|| {
                    // SAFETY: user-mode pointers in `proc_b`.
                    unsafe {
                        crate::syscall::nt::NtOpenPrivateNamespace(
                            slot,
                            DIR_QUERY,
                            oa_pns,
                            bbuf.cast(),
                        )
                    }
                });
                if st_b_pns != STATUS_ACCESS_DENIED {
                    return Err("phase7: foreign process opened OBJ_EXCLUSIVE private namespace");
                }
                Ok(())
            })?
        } else {
            Ok(())
        };

        // Clean up Process A handles before dropping Process A.
        process::with_attached_process(&proc_a, |_| {
            for h in [hold_dir, hold_ev, hold_pns] {
                if !h.is_null() {
                    let _ = as_user_mode(|| crate::syscall::nt::NtClose(h));
                }
            }
        });
        drop(proc_a);
        proc_a_res?;
        proc_b_res
    }

    /// Regression checks for system-space demand-fault idempotency, >64-page
    /// system-view rollback frame accounting, and partial `MEM_DECOMMIT` in a
    /// lazily committed private VAD.
    pub(super) fn check_system_view_and_decommit() -> Result<(), &'static str> {
        use nk_ntabi::mm::SEC_RESERVE;

        // 1. Concurrent/repeat `fault_system_view` on an already-mapped page
        //    must return `Some(Ok(()))` without `AlreadyMapped` or share leaks.
        let mut sec_h = nk_ntabi::ob::Handle::NULL;
        let max_sz: i64 = (2 * memory::PAGE_SIZE) as i64;
        // SAFETY: kernel pointers for `ZwCreateSection`.
        let st = unsafe {
            zw::ZwCreateSection(
                &raw mut sec_h,
                SECTION_ALL_ACCESS,
                core::ptr::null(),
                &raw const max_sz,
                PAGE_READWRITE,
                SEC_RESERVE,
                nk_ntabi::ob::Handle::NULL,
            )
        };
        if st != STATUS_SUCCESS {
            return Err("ZwCreateSection(SEC_RESERVE) failed");
        }
        let sec_obj = handle::reference(sec_h.as_u64(), Some(&object::SECTION_TYPE))
            .map_err(|_| "reference SEC_RESERVE section failed")?
            .downcast::<memory::section::Section>()
            .map_err(|_| "SEC_RESERVE section wrong type")?;
        let mut view_base: *mut c_void = core::ptr::null_mut();
        let mut view_sz: usize = 0;
        // SAFETY: `sec_obj` pins the section object; kernel out-pointers.
        let st = unsafe {
            memory::exports::MmMapViewInSystemSpace(
                sec_obj.as_ptr().cast(),
                &raw mut view_base,
                &raw mut view_sz,
            )
        };
        if st != STATUS_SUCCESS {
            let _ = crate::syscall::nt::NtClose(sec_h);
            return Err("MmMapViewInSystemSpace(SEC_RESERVE) failed");
        }
        // Commit page 0 via `section_share_frame` then release our temporary share,
        // leaving page 0 committed in the section's backing table.
        // SAFETY: `sec_obj` pins the section object.
        let committed_pa = unsafe { memory::view::section_share_frame(sec_obj.as_ptr(), 0) }
            .map_err(|_| "section_share_frame(0) failed")?;
        // SAFETY: `sec_obj` pins the section object.
        unsafe { memory::view::section_unshare_frame(sec_obj.as_ptr(), 0, committed_pa) };

        let va0 = view_base.addr() as u64;
        let f1 = memory::session::fault_system_view(va0, false);
        let f2 = memory::session::fault_system_view(va0, false);
        // Regression: `MmProbeAndLockPages` + `MmUnlockPages` on a
        // committed `PROTOTYPE` system-space view page must balance
        // `ControlArea.locked_pages` and PFN refcount without underflowing.
        let mdl_ok = {
            // SAFETY: valid mapped kernel address for one 4 KiB page.
            let mdl = unsafe {
                crate::io::exports::IoAllocateMdl(
                    view_base,
                    memory::PAGE_SIZE as u32,
                    0,
                    0,
                    core::ptr::null_mut(),
                )
            };
            if mdl.is_null() {
                false
            } else {
                // SAFETY: `mdl` describes the live mapped page at `view_base`.
                let ok = unsafe {
                    crate::io::mdl::probe_and_lock(
                        mdl,
                        crate::syscall::capture::PreviousMode::Kernel,
                        0,
                    )
                    .is_ok()
                };
                if ok {
                    // SAFETY: `mdl` was just locked above.
                    unsafe { crate::io::exports::MmUnlockPages(mdl) };
                }
                // SAFETY: `mdl` is unlocked and owned by us.
                unsafe { crate::io::exports::IoFreeMdl(mdl) };
                ok
            }
        };
        let unmap_st = memory::exports::MmUnmapViewInSystemSpace(view_base);
        drop(sec_obj);
        let _ = crate::syscall::nt::NtClose(sec_h);
        if !matches!(f1, Some(Ok(()))) || !matches!(f2, Some(Ok(()))) {
            return Err("repeat fault_system_view on already-mapped page failed");
        }
        if !mdl_ok {
            return Err("probe_and_lock / MmUnlockPages on system-space PROTOTYPE page failed");
        }
        if unmap_st != STATUS_SUCCESS {
            return Err("MmUnmapViewInSystemSpace failed");
        }

        // Regression: `close_all_handles` marks a process's `HandleTable`
        // permanently closed so post-termination handle inserts fail with
        // `STATUS_PROCESS_IS_TERMINATING` (preventing self-ref leaks).
        {
            let dead = crate::process::process::create_minimal(
                b"ob1.exe",
                crate::process::process::system_ref(),
                false,
            )
            .map_err(|_| "create_minimal failed")?;
            handle::close_all_handles(&dead);
            // SAFETY: `dead` is live; inserting into its closed table must fail.
            let post_close = unsafe {
                handle::open_in_reason(
                    dead.as_ptr(),
                    dead.as_ptr().cast(),
                    0x001F_FFFF,
                    crate::lib::object::handles::Attributes::default(),
                    false,
                    0,
                )
            };
            drop(dead);
            if post_close
                != Err(nk_ntabi::nt_err!(
                    nk_ntabi::status::STATUS_PROCESS_IS_TERMINATING
                ))
            {
                return Err("HandleTable accepted insert after close_all_handles");
            }
        }

        // 2. Rollback of a >64-page system view (130 pages) must unshare every
        //    mapped page (pages 64..129 must not leak their share counts).
        const ROLLBACK_PAGES: usize = 130;
        let frames_before = memory::pfn::free_plus_standby();
        let mut big_h = nk_ntabi::ob::Handle::NULL;
        let big_sz: i64 = (ROLLBACK_PAGES * memory::PAGE_SIZE) as i64;
        // SAFETY: kernel pointers for `ZwCreateSection`.
        let st = unsafe {
            zw::ZwCreateSection(
                &raw mut big_h,
                SECTION_ALL_ACCESS,
                core::ptr::null(),
                &raw const big_sz,
                PAGE_READWRITE,
                SEC_COMMIT,
                nk_ntabi::ob::Handle::NULL,
            )
        };
        if st != STATUS_SUCCESS {
            return Err("ZwCreateSection(130 pages) failed");
        }
        let big_obj = handle::reference(big_h.as_u64(), Some(&object::SECTION_TYPE))
            .map_err(|_| "reference 130-page section failed")?
            .downcast::<memory::section::Section>()
            .map_err(|_| "130-page section wrong type")?;
        let mut mapping = memory::map::KernelMapping::reserve(ROLLBACK_PAGES)
            .ok_or("KernelMapping::reserve(130) failed")?;
        for i in 0..ROLLBACK_PAGES {
            // SAFETY: `big_obj` pins the section object.
            let pa = unsafe { memory::view::section_share_frame(big_obj.as_ptr(), i as u64) }
                .map_err(|_| "section_share_frame(rollback) failed")?;
            mapping
                .map_page(i, pa, Prot::RW)
                .map_err(|_| "mapping.map_page(rollback) failed")?;
        }
        let base = mapping.into_raw();
        // SAFETY: we exclusively own the unpublished `base` VA reservation and pin `big_obj`.
        unsafe {
            memory::session::unmap_and_unshare_system_range(
                base,
                ROLLBACK_PAGES,
                ROLLBACK_PAGES,
                0,
                big_obj.as_ptr(),
            );
        }
        drop(big_obj);
        let _ = crate::syscall::nt::NtClose(big_h);
        let frames_after = memory::pfn::free_plus_standby();
        if frames_after + 8 < frames_before {
            return Err("rollback of >64-page system view leaked physical frames");
        }

        // 3. Partial `MEM_DECOMMIT` inside a lazily committed private VAD writes
        //    decommit markers and uncharges commit accurately.
        with_attached_proc(b"h-decom.exe", |_proc| -> Result<(), &'static str> {
            let mut base: *mut c_void = core::ptr::null_mut();
            let mut sz: usize = 8 * memory::PAGE_SIZE;
            // SAFETY: kernel-mode ZwAllocateVirtualMemory in attached process.
            let st = unsafe {
                zw::ZwAllocateVirtualMemory(
                    nk_ntabi::ob::Handle::CURRENT_PROCESS,
                    &raw mut base,
                    0,
                    &raw mut sz,
                    MEM_RESERVE | MEM_COMMIT,
                    PAGE_READWRITE,
                )
            };
            if st != STATUS_SUCCESS {
                return Err("ZwAllocateVirtualMemory(8 pages) failed");
            }
            // Decommit the middle 4 pages (without touching them first so PT is allocated).
            let mut d_base = base.wrapping_byte_add(2 * memory::PAGE_SIZE);
            let mut d_sz: usize = 4 * memory::PAGE_SIZE;
            // SAFETY: kernel-mode ZwFreeVirtualMemory(MEM_DECOMMIT).
            let st_decom = unsafe {
                zw::ZwFreeVirtualMemory(
                    nk_ntabi::ob::Handle::CURRENT_PROCESS,
                    &raw mut d_base,
                    &raw mut d_sz,
                    MEM_DECOMMIT,
                )
            };
            if st_decom != STATUS_SUCCESS {
                return Err("partial ZwFreeVirtualMemory(MEM_DECOMMIT) failed");
            }
            // Querying a decommitted page must report MEM_RESERVE (not MEM_COMMIT).
            let mut mbi = MaybeUninit::<nk_ntabi::mm::MEMORY_BASIC_INFORMATION>::zeroed();
            let mut ret_len = 0usize;
            // SAFETY: kernel pointers for ZwQueryVirtualMemory.
            let st_q = unsafe {
                zw::ZwQueryVirtualMemory(
                    nk_ntabi::ob::Handle::CURRENT_PROCESS,
                    base.wrapping_byte_add(3 * memory::PAGE_SIZE),
                    0,
                    mbi.as_mut_ptr().cast(),
                    size_of::<nk_ntabi::mm::MEMORY_BASIC_INFORMATION>(),
                    &raw mut ret_len,
                )
            };
            if st_q != STATUS_SUCCESS {
                return Err("ZwQueryVirtualMemory after partial MEM_DECOMMIT failed");
            }
            // SAFETY: `ZwQueryVirtualMemory` succeeded and initialized `mbi`.
            let state = unsafe { mbi.assume_init().State };
            if state != MEM_RESERVE {
                return Err("decommitted middle page did not report MEM_RESERVE");
            }
            Ok(())
        })??;

        // 4. Process thread-creation rundown must refuse new threads once
        //    drained and leave rundown active without leaking a guard.
        with_attached_proc(b"h-tgate.exe", |proc| -> Result<(), &'static str> {
            // SAFETY: `proc` is our freshly created minimal process with no user state yet.
            let proc_ref = unsafe { &*proc };
            proc_ref.set_user_state(crate::testhooks::minimal_user_process_state());
            let state = proc_ref.user_state().ok_or("minimal user state missing")?;
            let _ = state.drain_thread_creation();
            let res = crate::process::user::create_thread(proc_ref, 0, 0, 0, 0, false, true, None);
            if res.err()
                != Some(nk_ntabi::nt_err!(
                    nk_ntabi::status::STATUS_PROCESS_IS_TERMINATING
                ))
            {
                return Err("create_thread did not return STATUS_PROCESS_IS_TERMINATING");
            }
            let still_running_down = state.thread_rundown.is_running_down_seqcst();
            if !still_running_down {
                return Err("thread_rundown did not remain active after refused create_thread");
            }
            Ok(())
        })??;

        // 5. Kernel-mode close of a protected user-table handle (e.g. a syscall
        //    rollback raced by Ring 3 setting `ProtectFromClose`) must return
        //    `STATUS_HANDLE_NOT_CLOSABLE` rather than bugchecking `0x93`.
        with_attached_proc(b"h-pclose.exe", |_proc| -> Result<(), &'static str> {
            let mut h = nk_ntabi::ob::Handle::NULL;
            // SAFETY: local kernel-stack buffers while attached to the test user process.
            let (st_open, st_protect, st_kclose) = unsafe {
                let st_o = crate::syscall::nt::NtCreateEvent(
                    &raw mut h,
                    0x001F_0003,
                    core::ptr::null(),
                    0,
                    0,
                );
                let mut flags = [0u8, 1u8]; // Inherit = 0, ProtectFromClose = 1
                let st_p = crate::syscall::nt::NtSetInformationObject(
                    h,
                    4, // ObjectHandleFlagInformation
                    flags.as_ptr().cast(),
                    2,
                );
                let st_kc = crate::object::handle::close(h.as_u64());
                flags[1] = 0;
                let _ = crate::syscall::nt::NtSetInformationObject(h, 4, flags.as_ptr().cast(), 2);
                let _ = crate::object::handle::close(h.as_u64());
                (st_o, st_p, st_kc)
            };
            if st_open != STATUS_SUCCESS || st_protect != STATUS_SUCCESS {
                return Err("failed to create/protect user-table handle for rollback test");
            }
            if st_kclose != nk_ntabi::status::STATUS_HANDLE_NOT_CLOSABLE {
                return Err(
                    "kernel close of protected user-table handle did not return STATUS_HANDLE_NOT_CLOSABLE",
                );
            }
            Ok(())
        })??;

        // 6. WorkerFactory state-machine invariants:
        //    (a) `STATUS_TIMEOUT` from `NtWaitForWorkViaWorkerFactory` must NOT
        //        decrement `total_worker_count` or allow spawning past `max_threads`;
        //    (b) terminating a worker before `NtWorkerFactoryWorkerReady` must
        //        clean up membership so subsequent work spawns a replacement.
        with_attached_proc(b"h-wfac.exe", |proc| -> Result<(), &'static str> {
            let mut stub_base: *mut c_void = core::ptr::null_mut();
            let mut stub_sz: usize = memory::PAGE_SIZE;
            // SAFETY: attached to our fresh minimal test process; all pointers
            // are kernel-stack locals and `proc` is kept alive by `with_attached_proc`.
            let err: Result<(), &'static str> = unsafe {
                let st_va = zw::ZwAllocateVirtualMemory(
                    nk_ntabi::ob::Handle::CURRENT_PROCESS,
                    &raw mut stub_base,
                    0,
                    &raw mut stub_sz,
                    MEM_RESERVE | MEM_COMMIT,
                    PAGE_EXECUTE_READWRITE,
                );
                if st_va != STATUS_SUCCESS {
                    return Err("ZwAllocateVirtualMemory for WorkerFactory spin stub failed");
                }
                #[cfg(target_arch = "x86_64")]
                let spin_code: [u8; 2] = [0xEB, 0xFE]; // jmp $
                #[cfg(target_arch = "aarch64")]
                let spin_code: [u8; 4] = [0x00, 0x00, 0x00, 0x14]; // b .
                core::ptr::copy_nonoverlapping(
                    spin_code.as_ptr(),
                    stub_base.cast::<u8>(),
                    spin_code.len(),
                );
                crate::arch::sync_icache(stub_base.addr(), spin_code.len());
                let mut ustate = crate::testhooks::minimal_user_process_state();
                ustate.sysdll.ldr_initialize_thunk = stub_base.addr() as u64;
                ustate.sysdll.rtl_user_thread_start = stub_base.addr() as u64;
                // Keep a synthetic active-thread count so terminating the lone
                // worker thread in subtest (b) does not auto-terminate `proc`.
                ustate
                    .active_threads
                    .store(1, core::sync::atomic::Ordering::Release);
                (&*proc).set_user_state(ustate);

                let mut iocp_h = nk_ntabi::ob::Handle::NULL;
                let st_ic =
                    zw::ZwCreateIoCompletion(&raw mut iocp_h, 0x001F_0003, core::ptr::null(), 1);
                let mut wf_h = nk_ntabi::ob::Handle::NULL;
                let st_wf = if st_ic == STATUS_SUCCESS {
                    zw::ZwCreateWorkerFactory(
                        &raw mut wf_h,
                        0x001F_003F,
                        core::ptr::null(),
                        iocp_h,
                        nk_ntabi::ob::Handle::CURRENT_PROCESS,
                        stub_base,
                        core::ptr::null_mut(),
                        1, // max_thread_count = 1
                        0,
                        0,
                    )
                } else {
                    st_ic
                };

                let res = (|| -> Result<(), &'static str> {
                    if st_ic != STATUS_SUCCESS || st_wf != STATUS_SUCCESS {
                        return Err("ZwCreateIoCompletion/ZwCreateWorkerFactory failed");
                    }
                    // Short 1 ms idle timeout so timeout tests complete quickly.
                    let short_to: i64 = -10_000;
                    let st_to = zw::ZwSetInformationWorkerFactory(
                        wf_h,
                        0, // WF_TIMEOUT
                        (&raw const short_to).cast(),
                        8,
                    );
                    if st_to != STATUS_SUCCESS {
                        return Err("ZwSetInformationWorkerFactory(timeout) failed");
                    }
                    let query_total = |h: nk_ntabi::ob::Handle| -> Result<u32, &'static str> {
                        let mut buf = [0u8; 120];
                        let mut rlen = 0u32;
                        let st = zw::ZwQueryInformationWorkerFactory(
                            h,
                            7, // WorkerFactoryBasicInformation
                            buf.as_mut_ptr().cast(),
                            buf.len() as u32,
                            &raw mut rlen,
                        );
                        if st != STATUS_SUCCESS {
                            return Err("ZwQueryInformationWorkerFactory failed");
                        }
                        // `total_worker_count` is at byte offset 52 of
                        // `WORKER_FACTORY_BASIC_INFORMATION`.
                        Ok(u32::from_le_bytes([buf[52], buf[53], buf[54], buf[55]]))
                    };

                    // Subtest (a): spawn 1 worker (cap = 1), consume the release
                    // token, then let `NtWaitForWorkViaWorkerFactory` time out.
                    // `total_worker_count` must remain 1 (never decremented by timeout).
                    if zw::ZwReleaseWorkerFactoryWorker(wf_h) != STATUS_SUCCESS {
                        return Err("ZwReleaseWorkerFactoryWorker failed");
                    }
                    if query_total(wf_h)? != 1 {
                        return Err("WorkerFactory did not spawn initial worker");
                    }
                    let mut pkt = [crate::io::completion::FileIoCompletionInformation::ZERO; 1];
                    let mut ret_cnt = 0u32;
                    let st_w1 = zw::ZwWaitForWorkViaWorkerFactory(
                        wf_h,
                        pkt.as_mut_ptr().cast(),
                        1,
                        &raw mut ret_cnt,
                        core::ptr::null(),
                    );
                    if st_w1 != STATUS_SUCCESS {
                        return Err("ZwWaitForWorkViaWorkerFactory did not consume release");
                    }
                    let st_w2 = zw::ZwWaitForWorkViaWorkerFactory(
                        wf_h,
                        pkt.as_mut_ptr().cast(),
                        1,
                        &raw mut ret_cnt,
                        core::ptr::null(),
                    );
                    if st_w2 != STATUS_TIMEOUT {
                        return Err("ZwWaitForWorkViaWorkerFactory did not time out on idle");
                    }
                    if query_total(wf_h)? != 1 {
                        return Err(
                            "WorkerFactory timeout decremented total_worker_count while worker lived",
                        );
                    }

                    // Subtest (b): kill the spawned worker before it ever calls
                    // `NtWorkerFactoryWorkerReady`. Membership cleanup on thread
                    // exit must drop `total_worker_count` to 0 and clear the
                    // starting state so posting an IOCP packet spawns a replacement.
                    if !crate::process::user::terminate_other_threads(&*proc, 0) {
                        return Err("terminate_other_threads did not reap initial worker");
                    }
                    if query_total(wf_h)? != 0 {
                        return Err("WorkerFactory leaked worker count after thread exit");
                    }
                    let st_post = zw::ZwSetIoCompletion(
                        iocp_h,
                        core::ptr::without_provenance_mut(0x1234),
                        core::ptr::null_mut(),
                        STATUS_SUCCESS,
                        0,
                    );
                    if st_post != STATUS_SUCCESS {
                        return Err("ZwSetIoCompletion failed");
                    }
                    if query_total(wf_h)? != 1 {
                        return Err(
                            "WorkerFactory stuck in starting state after worker died before ready",
                        );
                    }

                    // Subtest (c): caller-supplied thread SD must be applied
                    // BEFORE PspCidTable publication and create-notify dispatch.
                    static SD_NOTIFY_TARGET_PID: AtomicUsize = AtomicUsize::new(0);
                    static SD_NOTIFY_OBSERVED: AtomicUsize = AtomicUsize::new(0);
                    extern "C" fn sd_check_thread_notify(pid: usize, tid: usize, create: u8) {
                        if create == 0 || pid != SD_NOTIFY_TARGET_PID.load(Ordering::Acquire) {
                            return;
                        }
                        let mut th: *mut crate::kcore::thread::Thread = core::ptr::null_mut();
                        // SAFETY: `tid` was just published into PspCidTable.
                        let ok = unsafe {
                            if crate::process::exports::PsLookupThreadByThreadId(
                                core::ptr::without_provenance_mut(tid),
                                &raw mut th,
                            ) != STATUS_SUCCESS
                                || th.is_null()
                            {
                                false
                            } else {
                                // An empty DACL denies THREAD_TERMINATE (0x1) even for SYSTEM,
                                // whereas the default SD grants SYSTEM THREAD_ALL_ACCESS.
                                let denied = crate::object::check_access(
                                    th.cast(),
                                    0x1,
                                    crate::syscall::capture::PreviousMode::User,
                                    true,
                                ) == Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
                                crate::object::object::dereference(th.cast());
                                denied
                            }
                        };
                        SD_NOTIFY_OBSERVED.store(if ok { 1 } else { 2 }, Ordering::Release);
                    }

                    let empty_dacl_sd = crate::lib::security::sddl::parse("O:SYG:SYD:P")
                        .map_err(|_| "SDDL parse failed for empty DACL")?;
                    SD_NOTIFY_TARGET_PID.store(
                        crate::process::exports::PsGetProcessId(proc).addr(),
                        Ordering::Release,
                    );
                    SD_NOTIFY_OBSERVED.store(0, Ordering::Release);
                    let cb_ptr = sd_check_thread_notify as *const () as *mut c_void;
                    if crate::process::exports::PsSetCreateThreadNotifyRoutine(cb_ptr)
                        != STATUS_SUCCESS
                    {
                        return Err("PsSetCreateThreadNotifyRoutine failed");
                    }
                    let oa = nk_ntabi::ob::OBJECT_ATTRIBUTES {
                        Length: size_of::<nk_ntabi::ob::OBJECT_ATTRIBUTES>() as u32,
                        RootDirectory: core::ptr::null_mut(),
                        ObjectName: core::ptr::null_mut(),
                        Attributes: 0,
                        SecurityDescriptor: empty_dacl_sd.as_ptr().cast_mut().cast(),
                        SecurityQualityOfService: core::ptr::null_mut(),
                    };
                    let mut th_h = nk_ntabi::ob::Handle::NULL;
                    let st_th = zw::ZwCreateThreadEx(
                        &raw mut th_h,
                        0x001F_FFFF,
                        &raw const oa,
                        nk_ntabi::ob::Handle::CURRENT_PROCESS,
                        core::ptr::without_provenance_mut(0x10000),
                        core::ptr::null_mut(),
                        1, // CREATE_SUSPENDED
                        0,
                        0,
                        0,
                        core::ptr::null_mut(),
                    );
                    let _ = crate::process::exports::PsRemoveCreateThreadNotifyRoutine(cb_ptr);
                    if !th_h.is_null() {
                        let _ = zw::ZwTerminateThread(th_h, STATUS_SUCCESS);
                        let _ = zw::ZwClose(th_h);
                    }
                    if st_th != STATUS_SUCCESS {
                        return Err("ZwCreateThreadEx with custom SD failed");
                    }
                    if SD_NOTIFY_OBSERVED.load(Ordering::Acquire) != 1 {
                        return Err(
                            "thread was published to CID/notify before caller SD was applied",
                        );
                    }
                    Ok(())
                })();

                let _ = zw::ZwShutdownWorkerFactory(wf_h, core::ptr::null_mut());
                let _ = crate::process::user::terminate_other_threads(&*proc, 0);
                if let Some(s) = (&*proc).user_state() {
                    s.active_threads
                        .store(0, core::sync::atomic::Ordering::Release);
                }
                if !wf_h.is_null() {
                    let _ = zw::ZwClose(wf_h);
                }
                if !iocp_h.is_null() {
                    let _ = zw::ZwClose(iocp_h);
                }
                res
            };
            err
        })??;

        // Verify ProcessImageFileName (27) and ThreadNameInformation (38)
        // never leak uninitialized stack bytes through UNICODE_STRING padding.
        {
            #[inline(never)]
            fn poison_stack() {
                let mut stack_junk = [0x55u8; 4096];
                core::hint::black_box(&mut stack_junk);
            }
            let mut proc_buf = [0xAAu8; 512];
            let mut thread_buf = [0xAAu8; 512];
            let mut ret_len = 0u32;
            // SAFETY: valid local output buffers passed to KernelMode Zw* queries.
            let (st_p, st_t) = unsafe {
                poison_stack();
                let st_p = zw::ZwQueryInformationProcess(
                    nk_ntabi::ob::Handle::CURRENT_PROCESS,
                    27,
                    proc_buf.as_mut_ptr().cast(),
                    proc_buf.len() as u32,
                    &raw mut ret_len,
                );
                poison_stack();
                let st_t = zw::ZwQueryInformationThread(
                    nk_ntabi::ob::Handle::CURRENT_THREAD,
                    38,
                    thread_buf.as_mut_ptr().cast(),
                    thread_buf.len() as u32,
                    &raw mut ret_len,
                );
                (st_p, st_t)
            };
            if st_p != STATUS_SUCCESS {
                return Err("ZwQueryInformationProcess(ProcessImageFileName) failed");
            }
            if proc_buf[4..8] != [0, 0, 0, 0] {
                return Err("ProcessImageFileName leaked non-zero UNICODE_STRING padding bytes");
            }
            if st_t != STATUS_SUCCESS {
                return Err("ZwQueryInformationThread(ThreadNameInformation) failed");
            }
            if thread_buf[4..8] != [0, 0, 0, 0] {
                return Err("ThreadNameInformation leaked non-zero UNICODE_STRING padding bytes");
            }
        }
        Ok(())
    }
}
