//! Table-driven hostile Ring 3 system-call storm (`nkt.exe --syscall-storm`).
//!
//! Reads the complete NT service table generated from `kernel/svc/services.tsv`
//! and invokes every service (plus out-of-range and shadow-SSDT numbers) from
//! Ring 3 with adversarial arguments while a second Ring 3 thread concurrently
//! flips bytes in a shared input buffer mid-call (TOCTOU / double-fetch hammer).
//! Any kernel bugcheck, panic, or hang fails the scenario.

use core::arch::global_asm;
use core::ffi::c_void;
use core::fmt::Write as _;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::{
    CURRENT_PROCESS, CURRENT_THREAD, EVENT_ALL_ACCESS, Handle, Log, MEM_COMMIT, MEM_RELEASE,
    MEM_RESERVE, NOTIFICATION_EVENT, NtAllocateVirtualMemory, NtClose, NtCreateEvent,
    NtCreateThreadEx, NtFreeVirtualMemory, NtStatus, NtTerminateThread, NtWaitForSingleObject,
    PAGE_READWRITE, STATUS_SUCCESS, THREAD_ALL_ACCESS, display_ascii, wide_buf,
    write_transcript_file,
};

include!(concat!(env!("OUT_DIR"), "/svc_storm_table.rs"));

/// Canonical kernel-half virtual address (must be rejected in `UserMode`).
const KERNEL_VA: usize = 0xFFFF_F800_0000_1000;
/// `MmUserProbeAddress` on 64-bit Windows (`0x0000_7FFF_FFFF_0000`).
const USER_PROBE_ADDR: usize = 0x0000_7FFF_FFFF_0000;
/// Unmapped low user address (guard null page + 4 KiB).
const UNMAPPED_LOW: usize = 0x0000_0000_0000_1000;
/// Sign-extended 64-bit kernel-handle tag (`KERNEL_HANDLE` `0xFFFF_FFFF_8000_0000 | 4`).
const KERNEL_HANDLE_TAG: usize = 0xFFFF_FFFF_8000_0004;
/// Bogus user handle value.
const BOGUS_HANDLE: usize = 0x0000_0000_DEAD_BEE0;
const STATUS_INVALID_HANDLE: NtStatus = 0xC000_0008u32 as NtStatus;
const STATUS_INVALID_SYSTEM_SERVICE: NtStatus = 0xC000_001Cu32 as NtStatus;
const STATUS_UNSUCCESSFUL: NtStatus = 0xC000_0001u32 as NtStatus;

global_asm!(
    ".global nkt_raw_syscall",
    "nkt_raw_syscall:",
    // Windows x64 ABI: rcx = nr (u32), rdx = args (*const [usize; 18])
    "push rbp",
    "mov rbp, rsp",
    "push rsi",
    "push rdi",
    "and rsp, -16",
    "sub rsp, 0xA0",
    // Copy stack args[4..18] (14 qwords) into [rsp + 0x28 .. rsp + 0x98].
    "mov eax, ecx",
    "mov rsi, rdx",
    "lea rdi, [rsp + 0x28]",
    "add rsi, 32",
    "cld",
    "mov ecx, 14",
    "rep movsq",
    // Load register args: r10 = args[0], rdx = args[1], r8 = args[2], r9 = args[3].
    // Note `rsi` was incremented by 14*8 = 112 from `args + 32`, so `args` is `rsi - 144`.
    "sub rsi, 144",
    "mov r10, [rsi + 0]",
    "mov rdx, [rsi + 8]",
    "mov r8,  [rsi + 16]",
    "mov r9,  [rsi + 24]",
    "syscall",
    "lea rsp, [rbp - 16]",
    "pop rdi",
    "pop rsi",
    "pop rbp",
    "ret",
);

unsafe extern "C" {
    fn nkt_raw_syscall(nr: u32, args: *const [usize; 18]) -> NtStatus;
}

/// Issue a raw Ring 3 `syscall` with service number `nr` and up to 18 arguments.
#[inline]
fn raw_syscall(nr: u32, args: &[usize; 18]) -> NtStatus {
    // SAFETY: `nkt_raw_syscall` copies 14 stack slots from `args` and executes `syscall`.
    unsafe { nkt_raw_syscall(nr, ptr::from_ref(args)) }
}

/// Stop flag for the concurrent Ring 3 mutator thread.
static STORM_STOP: AtomicBool = AtomicBool::new(false);
/// Counter proving the mutator thread actually raced during the storm.
static MUTATOR_FLIPS: AtomicU32 = AtomicU32::new(0);

/// Concurrent Ring 3 thread that continuously rewrites the shared 8 KiB racing
/// buffer between valid-looking NT headers (`OBJECT_ATTRIBUTES`, `UNICODE_STRING`,
/// `PORT_MESSAGE`, `ALPC_MESSAGE_ATTRIBUTES`, `TOKEN_GROUPS`, `PS_ATTRIBUTE_LIST`)
/// and adversarial lengths / kernel-half pointers to hammer double-fetch paths.
///
/// # Safety
/// `param` points to an 8 KiB writable RW buffer that remains mapped until
/// this thread exits.
unsafe extern "system" fn mutator_thread(param: *mut c_void) -> u32 {
    let base = param.cast::<u64>();
    let mut step = 0u64;
    while !STORM_STOP.load(Ordering::Acquire) {
        let phase = step & 3;
        // Write shifting adversarial patterns across the first 512 bytes (64 qwords).
        for i in 0..64usize {
            let val = match phase {
                // Valid-looking header sizes (48 for OA, 40 for PORT_MESSAGE, etc.)
                // interleaved with a valid self-pointer inside `RACE_BUF`.
                0 => match i {
                    0 => 48u64 | (0x0028u64 << 16), // Length=48 / TotalLength=40
                    1 => 0u64,                      // RootDirectory=0
                    2 => param as u64 + 64,         // ObjectName -> UNICODE_STRING at +64
                    3 => 0x0000_0240u64,            // OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE
                    8 => (16u64) | (32u64 << 16),   // UNICODE_STRING Length=16, Max=32
                    9 => param as u64 + 128,        // UNICODE_STRING.Buffer -> +128
                    _ => 0x005C_005C_005C_005Cu64,  // L"\\\\"
                },
                // Flip to kernel-half pointers and u16::MAX/u32::MAX lengths mid-call!
                1 => match i {
                    0 => 0xFFFF_FFFF_FFFF_FFFFu64,
                    2 | 4 | 5 | 9 => KERNEL_VA as u64,
                    8 => 0xFFFE_FFFEu64,
                    _ => 0xFFFF_FFFF_FFFF_FFFFu64,
                },
                // Probe-boundary straddle pointers and huge counts (TOKEN_GROUPS / PS_ATTRIBUTE_LIST).
                2 => match i {
                    0 => 0x0000_0000_0001_0000u64,
                    1 | 2 | 9 => (USER_PROBE_ADDR - 4) as u64,
                    _ => 0x0000_0000_FFFF_FFFCu64,
                },
                // All-zero reset (tests null-pointer and zero-length edge cases).
                _ => 0u64,
            };
            // SAFETY: `base` covers 8 KiB = 1024 qwords; `i < 64`; volatile write
            // simulates a hostile concurrent user thread without UB in Ring 3.
            unsafe { ptr::write_volatile(base.add(i), val) };
        }
        step = step.wrapping_add(1);
        if (step & 0x3F) == 0 {
            MUTATOR_FLIPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    // SAFETY: terminate this worker thread cleanly.
    unsafe {
        let _ = NtTerminateThread(CURRENT_THREAD, STATUS_SUCCESS);
    }
    0
}

/// Services that could terminate/suspend this process/thread, unmap our own
/// address space, or close our handles if passed valid self handles/addresses.
/// We still storm them, but ONLY with kernel-half, probe-straddle, unmapped,
/// and bogus/kernel-handle arguments (never `0`, `-1`, `-2`, or valid handles).
fn is_self_destructive(name: &str) -> bool {
    matches!(
        name,
        "NtTerminateProcess"
            | "NtTerminateThread"
            | "NtTerminateJobObject"
            | "NtSuspendProcess"
            | "NtSuspendThread"
            | "NtClose"
            | "NtCallbackReturn"
            | "NtContinue"
            | "NtContinueEx"
            | "NtSetContextThread"
            | "NtFreeVirtualMemory"
            | "NtUnmapViewOfSection"
            | "NtUnmapViewOfSectionEx"
            | "NtProtectVirtualMemory"
            | "NtAllocateVirtualMemory"
            | "NtAllocateVirtualMemoryEx"
            | "NtMapViewOfSection"
            | "NtMapViewOfSectionEx"
            | "NtRaiseException"
            | "NtRaiseHardError"
            | "NtShutdownSystem"
            | "NtInitiatePowerAction"
            | "NtCreateThread"
            | "NtCreateThreadEx"
            | "NtCreateUserProcess"
            | "NtCreateProcess"
            | "NtCreateProcessEx"
    )
}

/// Services that can block waiting on an unsignaled object, port, timer, or
/// sleep interval if passed a valid handle with a null/non-zero timeout.
/// We storm them with invalid/kernel handles and kernel/unmapped/straddle
/// timeout pointers (never passing a valid handle with a waitable timeout).
fn may_block_indefinitely(name: &str) -> bool {
    matches!(
        name,
        "NtDelayExecution"
            | "NtWaitForSingleObject"
            | "NtWaitForMultipleObjects"
            | "NtWaitForMultipleObjects32"
            | "NtSignalAndWaitForSingleObject"
            | "NtWaitForAlertByThreadId"
            | "NtWaitForWorkViaWorkerFactory"
            | "NtRemoveIoCompletion"
            | "NtRemoveIoCompletionEx"
            | "NtReplyWaitReceivePort"
            | "NtReplyWaitReceivePortEx"
            | "NtAlpcSendWaitReceivePort"
            | "NtListenPort"
            | "NtRequestWaitReplyPort"
            | "NtConnectPort"
            | "NtSecureConnectPort"
            | "NtAlpcConnectPort"
            | "NtAlpcConnectPortEx"
            | "NtWaitForDebugEvent"
            | "NtWaitForKeyedEvent"
            | "NtReleaseKeyedEvent"
            | "NtWaitHighEventPair"
            | "NtWaitLowEventPair"
            | "NtSetHighWaitLowEventPair"
            | "NtSetLowWaitHighEventPair"
            | "NtReplyWaitReplyPort"
            | "NtNotifyChangeKey"
            | "NtNotifyChangeMultipleKeys"
            | "NtNotifyChangeDirectoryFile"
            | "NtNotifyChangeDirectoryFileEx"
    )
}

/// Run the table-driven hostile Ring 3 syscall storm and return `STATUS_SUCCESS`
/// if all services completed without bugcheck, hang, or Ring 3 crash.
pub(crate) fn run_syscall_storm() -> NtStatus {
    let mut log = Log::new();

    // Allocate an 8 KiB shared RW racing buffer.
    let mut race_base: *mut c_void = ptr::null_mut();
    let mut race_size: usize = 8192;
    // SAFETY: valid local pointers in Ring 3.
    let st = unsafe {
        NtAllocateVirtualMemory(
            CURRENT_PROCESS,
            &raw mut race_base,
            0,
            &raw mut race_size,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    if st != STATUS_SUCCESS || race_base.is_null() {
        writeln!(log, "NKT storm FAIL alloc race_buf st={st:#010x}").ok();
        display_ascii(log.as_bytes());
        return 0xC000_0001u32 as NtStatus;
    }
    let race_ptr = race_base as usize;

    // Create one valid Event handle to pass as a wrong-type handle to non-event services.
    let mut valid_event: Handle = ptr::null_mut();
    // SAFETY: valid local handle pointer in Ring 3.
    let st = unsafe {
        NtCreateEvent(
            &raw mut valid_event,
            EVENT_ALL_ACCESS,
            ptr::null(),
            NOTIFICATION_EVENT,
            1, // initially signaled so even an accidental wait returns immediately
        )
    };
    if st != STATUS_SUCCESS || valid_event.is_null() {
        writeln!(log, "NKT storm FAIL create event st={st:#010x}").ok();
        display_ascii(log.as_bytes());
        return 0xC000_0001u32 as NtStatus;
    }
    let event_h = valid_event as usize;

    // Start the concurrent Ring 3 buffer mutator thread.
    STORM_STOP.store(false, Ordering::Release);
    MUTATOR_FLIPS.store(0, Ordering::Release);
    let mut mutator_h: Handle = ptr::null_mut();
    // SAFETY: `mutator_thread` is a valid Ring 3 start routine; `race_base` stays
    // mapped until after we join `mutator_h`.
    let st = unsafe {
        NtCreateThreadEx(
            &raw mut mutator_h,
            THREAD_ALL_ACCESS,
            ptr::null(),
            CURRENT_PROCESS,
            (mutator_thread as *const ()).cast_mut().cast(),
            race_base,
            0,
            0,
            0,
            0,
            ptr::null_mut(),
        )
    };
    if st != STATUS_SUCCESS || mutator_h.is_null() {
        writeln!(log, "NKT storm FAIL spawn mutator st={st:#010x}").ok();
        display_ascii(log.as_bytes());
        return 0xC000_0001u32 as NtStatus;
    }

    // Hostile argument vectors:
    let vec_kernel = [KERNEL_VA; 18];
    let vec_straddle = [USER_PROBE_ADDR - 8; 18];
    let vec_unmapped_max = [
        UNMAPPED_LOW,
        usize::MAX,
        UNMAPPED_LOW,
        usize::MAX,
        UNMAPPED_LOW,
        usize::MAX,
        UNMAPPED_LOW,
        usize::MAX,
        UNMAPPED_LOW,
        usize::MAX,
        UNMAPPED_LOW,
        usize::MAX,
        UNMAPPED_LOW,
        usize::MAX,
        UNMAPPED_LOW,
        usize::MAX,
        UNMAPPED_LOW,
        usize::MAX,
    ];
    let vec_zero_u32max = [
        0,
        u32::MAX as usize,
        0,
        u32::MAX as usize,
        0,
        u32::MAX as usize,
        0,
        u32::MAX as usize,
        0,
        u32::MAX as usize,
        0,
        u32::MAX as usize,
        0,
        u32::MAX as usize,
        0,
        u32::MAX as usize,
        0,
        u32::MAX as usize,
    ];
    let vec_khandle_race = [
        KERNEL_HANDLE_TAG,
        race_ptr,
        0x1000,
        race_ptr,
        u32::MAX as usize,
        race_ptr,
        0,
        race_ptr,
        0x1000,
        race_ptr,
        0,
        race_ptr,
        0,
        race_ptr,
        0,
        race_ptr,
        0,
        race_ptr,
    ];
    let vec_bogus_unaligned = [
        BOGUS_HANDLE,
        race_ptr + 1,
        USER_PROBE_ADDR - 1,
        1,
        race_ptr + 3,
        1,
        USER_PROBE_ADDR,
        1,
        race_ptr + 5,
        1,
        race_ptr + 7,
        1,
        KERNEL_VA,
        1,
        0,
        1,
        0,
        1,
    ];
    let vec_wrong_type_race = [
        event_h,
        race_ptr,
        4096,
        race_ptr,
        usize::MAX,
        race_ptr,
        4096,
        race_ptr,
        0,
        race_ptr,
        4096,
        race_ptr,
        0,
        race_ptr,
        0,
        race_ptr,
        0,
        race_ptr,
    ];
    let vec_all_race = [
        race_ptr, race_ptr, 40, race_ptr, 4096, race_ptr, 40, race_ptr, 4096, race_ptr, 0,
        race_ptr, 0, race_ptr, 0, race_ptr, 0, race_ptr,
    ];

    let mut total_calls: u32 = 0;
    let mut svcs_tested: u32 = 0;
    let mut total_stack_args: u32 = 0;

    // Trampoline sanity check: verify raw `syscall` dispatch returns the exact
    // expected NTSTATUS on a bogus user handle and on a 64-bit kernel handle.
    let Some(close_nr) = STORM_SERVICES
        .iter()
        .find(|s| s.name == "NtClose")
        .map(|s| s.nr)
    else {
        writeln!(log, "NKT storm FAIL: NtClose missing from STORM_SERVICES").ok();
        display_ascii(log.as_bytes());
        return STATUS_UNSUCCESSFUL;
    };
    let mut probe_args = [0usize; 18];
    probe_args[0] = BOGUS_HANDLE;
    let st_bogus = raw_syscall(close_nr, &probe_args);
    probe_args[0] = KERNEL_HANDLE_TAG;
    let st_khandle = raw_syscall(close_nr, &probe_args);
    if st_bogus != STATUS_INVALID_HANDLE || st_khandle != STATUS_INVALID_HANDLE {
        writeln!(
            log,
            "NKT storm FAIL: NtClose sanity probe failed (bogus={:#x}, khandle={:#x})",
            st_bogus as u32, st_khandle as u32
        )
        .ok();
        display_ascii(log.as_bytes());
        STORM_STOP.store(true, Ordering::Release);
        return STATUS_UNSUCCESSFUL;
    }

    for svc in STORM_SERVICES {
        svcs_tested += 1;
        total_stack_args += u32::from(svc.stack_args);
        // Every service in the SSDT gets the non-self-referential hostile vectors
        // whose pointer slots are all kernel-half, probe-straddle, or unmapped.
        let _ = raw_syscall(svc.nr, &vec_kernel);
        let _ = raw_syscall(svc.nr, &vec_straddle);
        let _ = raw_syscall(svc.nr, &vec_unmapped_max);
        total_calls += 3;

        let destruct = is_self_destructive(svc.name);
        let blocks = may_block_indefinitely(svc.name);
        if !destruct {
            let _ = raw_syscall(svc.nr, &vec_zero_u32max);
            total_calls += 1;
        }
        if !blocks {
            // `race_ptr` in `args[1]` could be a positive future `LARGE_INTEGER`
            // timeout for wait/delay syscalls, so run racing-buffer vectors on
            // non-blocking services only.
            let _ = raw_syscall(svc.nr, &vec_khandle_race);
            let _ = raw_syscall(svc.nr, &vec_bogus_unaligned);
            total_calls += 2;
        }
        if !destruct && !blocks {
            let _ = raw_syscall(svc.nr, &vec_wrong_type_race);
            let _ = raw_syscall(svc.nr, &vec_all_race);
            total_calls += 2;
        }
    }

    // Out-of-range SSDT and unregistered shadow-SSDT boundary probes must all
    // fail with STATUS_INVALID_SYSTEM_SERVICE.
    let mut bad_extra_status: Option<(u32, NtStatus)> = None;
    for &extra_nr in &[
        471u32,
        472,
        0x0FFF,
        0x1000,
        0x1001,
        0x1523,
        0x1524,
        0xFFFF,
        u32::MAX,
    ] {
        let s1 = raw_syscall(extra_nr, &vec_kernel);
        let s2 = raw_syscall(extra_nr, &vec_straddle);
        if s1 != STATUS_INVALID_SYSTEM_SERVICE && bad_extra_status.is_none() {
            bad_extra_status = Some((extra_nr, s1));
        }
        if s2 != STATUS_INVALID_SYSTEM_SERVICE && bad_extra_status.is_none() {
            bad_extra_status = Some((extra_nr, s2));
        }
        total_calls += 2;
    }

    // Stop and join the mutator thread before freeing `race_base`.
    STORM_STOP.store(true, Ordering::Release);
    // SAFETY: `mutator_h` is a live thread handle.
    let join_st = unsafe { NtWaitForSingleObject(mutator_h, 0, ptr::null()) };
    if join_st != STATUS_SUCCESS {
        writeln!(
            log,
            "NKT storm FAIL: mutator join returned {:#x}",
            join_st as u32
        )
        .ok();
        display_ascii(log.as_bytes());
        return STATUS_UNSUCCESSFUL;
    }
    // SAFETY: closing our own handles and freeing `race_base` after verified mutator exit.
    unsafe {
        let _ = NtClose(mutator_h);
        let _ = NtClose(valid_event);
        let mut free_size: usize = 0;
        let _ = NtFreeVirtualMemory(
            CURRENT_PROCESS,
            &raw mut race_base,
            &raw mut free_size,
            MEM_RELEASE,
        );
    }

    if let Some((nr, st)) = bad_extra_status {
        writeln!(
            log,
            "NKT storm FAIL: invalid service {nr:#x} returned {:#x} instead of STATUS_INVALID_SYSTEM_SERVICE",
            st as u32
        ).ok();
        display_ascii(log.as_bytes());
        return STATUS_UNSUCCESSFUL;
    }
    if svcs_tested < 471 || svcs_tested as usize != STORM_SERVICES.len() {
        writeln!(
            log,
            "NKT storm FAIL: tested {svcs_tested} services (expected >= 471 and == {})",
            STORM_SERVICES.len()
        )
        .ok();
        display_ascii(log.as_bytes());
        return STATUS_UNSUCCESSFUL;
    }
    let flips = MUTATOR_FLIPS.load(Ordering::Relaxed);
    if flips == 0 {
        writeln!(log, "NKT storm FAIL: mutator thread performed 0 flips").ok();
        display_ascii(log.as_bytes());
        return STATUS_UNSUCCESSFUL;
    }
    writeln!(
        log,
        "NKT storm OK: {svcs_tested} services ({total_stack_args} stack args), {total_calls} hostile calls, mutator_flips={flips}"
    ).ok();
    display_ascii(log.as_bytes());
    let (wbuf, wlen) = wide_buf::<64>("\\Device\\BootDevice\\storm.txt");
    write_transcript_file(&wbuf[..wlen], log.as_bytes());
    STATUS_SUCCESS
}
