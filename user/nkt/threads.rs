//! Suspending threads and reading and changing their contexts, for `nkt.exe`:
//! a thread that spins in user mode, one that waits in the kernel, and one
//! that never ran.

use super::{
    CURRENT_PROCESS, CURRENT_THREAD, ExceptionPointers, Handle, Log, MEM_COMMIT, MEM_RELEASE,
    MEM_RESERVE, NtAllocateVirtualMemory, NtClose, NtCreateEvent, NtCreateThreadEx,
    NtFreeVirtualMemory, NtQueueApcThread, NtResumeThread, NtSetEvent, NtStatus, NtTerminateThread,
    NtWaitForSingleObject, PAGE_READWRITE, RtlAddVectoredExceptionHandler,
    RtlRemoveVectoredExceptionHandler, THREAD_ALL_ACCESS,
};
use core::ffi::c_void;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtSuspendThread(thread: Handle, previous: *mut u32) -> NtStatus;
    fn NtAlertResumeThread(thread: Handle, previous: *mut u32) -> NtStatus;
    fn NtResumeProcess(process: Handle) -> NtStatus;
    fn NtGetContextThread(thread: Handle, context: *mut Context) -> NtStatus;
    fn NtSetContextThread(thread: Handle, context: *const Context) -> NtStatus;
    fn NtDelayExecution(alertable: u8, interval: *const i64) -> NtStatus;
    fn NtDuplicateObject(
        source_process: Handle,
        source: Handle,
        target_process: Handle,
        target: *mut Handle,
        access: u32,
        attributes: u32,
        options: u32,
    ) -> NtStatus;
}

const CONTEXT_AMD64: u32 = 0x0010_0000;
const CONTROL: u32 = CONTEXT_AMD64 | 1;
const INTEGER: u32 = CONTEXT_AMD64 | 2;
const FLOATING_POINT: u32 = CONTEXT_AMD64 | 8;
const ALL: u32 = CONTEXT_AMD64 | 0x1F;

/// Indices of the integer registers in [`Context::integer`].
const RAX: usize = 0;
const RCX: usize = 1;
const RBX: usize = 3;
const RSP: usize = 4;
const R12: usize = 12;
const RIP: usize = 16;

/// `CONTEXT` for x86-64.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct Context {
    home: [u64; 6],
    flags: u32,
    mxcsr: u32,
    /// Cs, Ds, Es, Fs, Gs, Ss.
    segments: [u16; 6],
    eflags: u32,
    debug: [u64; 6],
    /// Rax to R15, then Rip.
    integer: [u64; 17],
    x87: [u8; 0xA0],
    xmm: [[u64; 2]; 16],
    rest: [u8; 0x4D0 - 0x2A0],
}

const _: () = assert!(size_of::<Context>() == 0x4D0);

impl Context {
    const fn new(flags: u32) -> Self {
        // Every byte a call leaves alone shows as 0xEE.
        const E: u64 = 0xEEEE_EEEE_EEEE_EEEE;
        Self {
            home: [E; 6],
            flags,
            mxcsr: E as u32,
            segments: [E as u16; 6],
            eflags: E as u32,
            debug: [E; 6],
            integer: [E; 17],
            x87: [0xEE; 0xA0],
            xmm: [[E; 2]; 16],
            rest: [0xEE; 0x4D0 - 0x2A0],
        }
    }
}

/// What the threads under test share with the thread that tests them. The
/// assembly below knows the layout.
#[repr(C)]
struct Shared {
    turns: AtomicU64,
    stop: AtomicU64,
    event: AtomicU64,
    r12: AtomicU64,
    xmm6: AtomicU64,
    xmm15: AtomicU64,
    rax: AtomicU64,
}

impl Shared {
    const fn new() -> Self {
        Self {
            turns: AtomicU64::new(0),
            stop: AtomicU64::new(0),
            event: AtomicU64::new(0),
            r12: AtomicU64::new(0),
            xmm6: AtomicU64::new(0),
            xmm15: AtomicU64::new(0),
            rax: AtomicU64::new(0),
        }
    }
}

core::arch::global_asm!(
    r#"
    .globl nkt_spin
    .globl nkt_block
    .globl nkt_leave
nkt_spin:
    mov r12, 0x1212
    mov rbx, 0xbbbb
    mov r15, 0x1515
    movq xmm6, r12
    movq xmm15, r15
2:  lock inc qword ptr [rcx]
    pause
    cmp qword ptr [rcx + 8], 0
    je 2b
    mov rax, rbx
nkt_leave:
    mov [rcx + 24], r12
    movq [rcx + 32], xmm6
    movq [rcx + 40], xmm15
    mov [rcx + 48], rax
    and rsp, -16
    sub rsp, 32
    mov rcx, -2
    xor edx, edx
    call {terminate}
    int3
nkt_block:
    sub rsp, 40
    mov r12, 0x1212
    mov rbx, rcx
    mov r15, 0x1515
    movq xmm6, r12
    movq xmm15, r15
    lock inc qword ptr [rcx]
    mov rcx, [rcx + 16]
    xor edx, edx
    xor r8d, r8d
    call {wait}
    mov rcx, rbx
    jmp nkt_leave
"#,
    terminate = sym terminate,
    wait = sym wait,
);

unsafe extern "C" {
    fn nkt_spin();
    fn nkt_block();
    fn nkt_leave();
}

/// `NtTerminateThread`, for the assembly below to call.
///
/// # Safety
/// `thread` is a thread the test may end.
unsafe extern "system" fn terminate(thread: Handle, status: NtStatus) -> NtStatus {
    // SAFETY: a thread of this test ending itself.
    unsafe { NtTerminateThread(thread, status) }
}

/// `NtWaitForSingleObject`, for the assembly below to call.
///
/// # Safety
/// `timeout` is null or points to a time.
unsafe extern "system" fn wait(event: Handle, alertable: u8, timeout: *const i64) -> NtStatus {
    // SAFETY: the event handle outlives the thread that waits.
    unsafe { NtWaitForSingleObject(event, alertable, timeout) }
}

fn sleep_ms(ms: i64) {
    let interval = -10_000 * ms;
    // SAFETY: the interval outlives the call.
    unsafe {
        NtDelayExecution(0, &raw const interval);
    }
}

/// Wait up to `ms` for `handle`.
fn wait_ms(handle: Handle, ms: i64) -> u32 {
    let timeout = -10_000 * ms;
    // SAFETY: the timeout outlives the call.
    unsafe { NtWaitForSingleObject(handle, 0, &raw const timeout) as u32 }
}

fn start(entry: unsafe extern "C" fn(), shared: &'static Shared, suspended: bool) -> Handle {
    let mut thread: Handle = core::ptr::null_mut();
    // SAFETY: the entries above end their thread themselves, and `shared` is
    // static.
    unsafe {
        NtCreateThreadEx(
            &raw mut thread,
            THREAD_ALL_ACCESS,
            core::ptr::null(),
            CURRENT_PROCESS,
            entry as *const () as *mut c_void,
            core::ptr::from_ref(shared).cast_mut().cast(),
            u32::from(suspended),
            0,
            0,
            0,
            core::ptr::null_mut(),
        );
    }
    if !suspended {
        while shared.turns.load(Ordering::Acquire) == 0 {
            sleep_ms(1);
        }
        // Past the first turn, and for a thread that waits, into its wait.
        sleep_ms(50);
    }
    thread
}

/// A count change as `status/previous`.
struct Count(u32, u32);

impl core::fmt::Display for Count {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:#x}/{}", self.0, self.1)
    }
}

fn count(thread: Handle, call: unsafe extern "system" fn(Handle, *mut u32) -> NtStatus) -> Count {
    let mut previous = 0xEEEE;
    // SAFETY: `previous` outlives the call.
    let status = unsafe { call(thread, &raw mut previous) };
    Count(status as u32, previous)
}

fn suspend(thread: Handle) -> Count {
    count(thread, NtSuspendThread)
}

fn resume(thread: Handle) -> Count {
    count(thread, NtResumeThread)
}

fn get(thread: Handle, flags: u32) -> (u32, Context) {
    let mut context = Context::new(flags);
    // SAFETY: the context outlives the call.
    let status = unsafe { NtGetContextThread(thread, &raw mut context) };
    (status as u32, context)
}

fn set(thread: Handle, context: &Context) -> u32 {
    // SAFETY: the context outlives the call; the threads here are this test's.
    unsafe { NtSetContextThread(thread, core::ptr::from_ref(context)) as u32 }
}

fn suspend_counts(log: &mut Log) {
    static SPIN: Shared = Shared::new();
    let thread = start(nkt_spin, &SPIN, true);
    let new = [suspend(thread), resume(thread), resume(thread)];
    while SPIN.turns.load(Ordering::Acquire) == 0 {
        sleep_ms(1);
    }
    let idle = resume(thread);
    let first = suspend(thread);
    // Reading the context waits until the thread has stopped.
    get(thread, CONTROL);
    let frozen_at = SPIN.turns.load(Ordering::Acquire);
    sleep_ms(50);
    let frozen = SPIN.turns.load(Ordering::Acquire) == frozen_at;
    let mut deep = 1;
    let limit = loop {
        let next = suspend(thread);
        if next.0 != 0 {
            break next;
        }
        deep += 1;
    };
    // SAFETY: a null count is allowed; this process has one suspended thread.
    let (null, whole) = unsafe {
        (
            NtResumeThread(thread, core::ptr::null_mut()) as u32,
            NtResumeProcess(CURRENT_PROCESS) as u32,
        )
    };
    let mut left = 0;
    while resume(thread).1 > 1 {
        left += 1;
    }
    let before = SPIN.turns.load(Ordering::Acquire);
    sleep_ms(50);
    let runs = SPIN.turns.load(Ordering::Acquire) != before;
    writeln!(
        log,
        "NKT thread.suspend: new={},{},{} idle={idle} first={first} frozen={} deep={deep} \
         limit={limit} null={null:#x} process={whole:#x} left={left} runs={}",
        new[0],
        new[1],
        new[2],
        u8::from(frozen),
        u8::from(runs)
    )
    .ok();
    // A suspended thread can still be ended.
    suspend(thread);
    // SAFETY: the thread is this test's.
    let ended = unsafe { NtTerminateThread(thread, 7) } as u32;
    let gone = wait_ms(thread, 5000);
    let (get_dead, _) = get(thread, ALL);
    let set_dead = set(thread, &Context::new(INTEGER));
    writeln!(
        log,
        "NKT thread.dead: end={ended:#x} wait={gone:#x} suspend={} resume={} get={get_dead:#x} set={set_dead:#x}",
        suspend(thread),
        resume(thread)
    )
    .ok();
    // SAFETY: closing this test's handle.
    unsafe {
        NtClose(thread);
    }
}

fn rights(log: &mut Log) {
    static SPIN: Shared = Shared::new();
    let thread = start(nkt_spin, &SPIN, true);
    // Raise the suspend count to 2 before probing `THREAD_RESUME` (`0x1000`),
    // which denies `NtSuspendThread` and allows `NtResumeThread`: starting at
    // 1 would let that probe drop the count to 0, letting the thread enter
    // `ntdll!LdrpInitializeThread` right before `NtTerminateThread` kills it
    // (which can orphan `LdrpLoaderLock` and deadlock every later thread).
    suspend(thread);
    let (_, context) = get(thread, INTEGER);
    write!(log, "NKT thread.rights:").ok();
    for access in [0x2, 0x8, 0x10, 0x800, 0x1000] {
        let mut limited: Handle = core::ptr::null_mut();
        // SAFETY: duplicating this test's own handle.
        unsafe {
            NtDuplicateObject(
                CURRENT_PROCESS,
                thread,
                CURRENT_PROCESS,
                &raw mut limited,
                access,
                0,
                0,
            );
        }
        let ok = [
            suspend(limited).0 == 0,
            resume(limited).0 == 0,
            get(limited, INTEGER).0 == 0,
            set(limited, &context) == 0,
        ];
        if ok[0] != ok[1] {
            // Leave the count at two.
            if ok[0] {
                resume(thread);
            } else {
                suspend(thread);
            }
        }
        write!(log, " {access:#x}=").ok();
        for allowed in ok {
            write!(log, "{}", u8::from(allowed)).ok();
        }
        // SAFETY: closing the duplicate.
        unsafe {
            NtClose(limited);
        }
    }
    writeln!(log).ok();
    // SAFETY: a thread that never ran, ended and closed.
    unsafe {
        NtTerminateThread(thread, 0);
        let _ = wait_ms(thread, 5000);
        NtClose(thread);
    }
}

fn spinning(log: &mut Log) {
    static SPIN: Shared = Shared::new();
    let thread = start(nkt_spin, &SPIN, false);
    // It need not be suspended.
    let (live, running) = get(thread, ALL);
    suspend(thread);
    let (status, mut c) = get(thread, ALL);
    writeln!(
        log,
        "NKT context.spin: live={live:#x} rbx={:#x} get={status:#x} flags={:#x} r12={:#x} \
         xmm6={:#x} xmm15={:#x} segments={:x?} mxcsr={:#x} in={}",
        running.integer[RBX],
        c.flags,
        c.integer[R12],
        c.xmm[6][0],
        c.xmm[15][0],
        c.segments,
        c.mxcsr,
        u8::from(c.integer[RIP].wrapping_sub(nkt_spin as *const () as u64) < 0x80)
    )
    .ok();
    c.integer[R12] = 0xC0DE;
    c.integer[RBX] = 0xBEEF;
    c.xmm[6][0] = 0x6666;
    c.xmm[15][0] = 0xFFFF;
    let changed = set(thread, &c);
    resume(thread);
    SPIN.stop.store(1, Ordering::Release);
    let ended = wait_ms(thread, 5000);
    writeln!(
        log,
        "NKT context.set: set={changed:#x} ended={ended:#x} r12={:#x} rbx={:#x} xmm6={:#x} xmm15={:#x}",
        SPIN.r12.load(Ordering::Acquire),
        SPIN.rax.load(Ordering::Acquire),
        SPIN.xmm6.load(Ordering::Acquire),
        SPIN.xmm15.load(Ordering::Acquire)
    )
    .ok();
    // SAFETY: closing this test's handle.
    unsafe {
        NtClose(thread);
    }
}

fn control(log: &mut Log) {
    static SPIN: Shared = Shared::new();
    let thread = start(nkt_spin, &SPIN, false);
    suspend(thread);
    let (_, good) = get(thread, CONTROL);
    write!(log, "NKT context.control: flags={:#x}", good.flags).ok();
    // What the thread asked for comes back made safe.
    for eflags in [0, 0x202, 0xFFFF_FFFF] {
        let mut c = good;
        c.eflags = eflags;
        let status = set(thread, &c);
        write!(
            log,
            " ef:{eflags:x}={status:#x}/{:x}",
            get(thread, CONTROL).1.eflags
        )
        .ok();
    }
    let mut c = good;
    c.segments = [0x10, 0, 0, 0, 0, 0x18];
    let status = set(thread, &c);
    let back = get(thread, CONTROL).1;
    write!(
        log,
        " seg={status:#x}/{:x}/{:x}",
        back.segments[0], back.segments[5]
    )
    .ok();
    let sp = good.integer[RSP];
    for (name, rsp) in [
        ("low", 0x7000),
        ("kernel", 0xFFFF_8000_0000_1000),
        ("above", sp + 0x10_0000),
        ("odd", sp - 9),
    ] {
        let mut c = good;
        c.integer[RSP] = rsp;
        let status = set(thread, &c);
        let kept = get(thread, CONTROL).1.integer[RSP] == sp;
        write!(log, " sp:{name}={status:#x}/{}", u8::from(kept)).ok();
        set(thread, &good);
    }
    writeln!(log).ok();
    write!(log, "NKT context.rsp:").ok();
    for rsp in [
        0,
        1 << 47,
        1 << 62,
        0xFFFF_7FFF_FFFF_FFFF,
        0xFFFF_8000_0000_1000,
    ] {
        let mut c = good;
        c.integer[RSP] = rsp;
        let status = set(thread, &c);
        let now = get(thread, CONTROL).1.integer[RSP];
        write!(log, " {rsp:x}={status:#x}/{now:x}").ok();
        set(thread, &good);
    }
    writeln!(log).ok();
    write!(log, "NKT context.rip:").ok();
    for rip in [
        0,
        0x7FFF_FFFE_FFFF,
        0x7FFF_FFFF_0000,
        0x7FFF_FFFF_FFFF,
        1 << 47,
        1 << 62,
        0xFFFF_7FFF_FFFF_FFFF,
        0xFFFF_8000_0000_1000,
    ] {
        let mut c = good;
        c.integer[RIP] = rip;
        let status = set(thread, &c);
        let now = get(thread, CONTROL).1.integer[RIP];
        write!(log, " {rip:x}={status:#x}/{now:x}").ok();
        set(thread, &good);
    }
    writeln!(log).ok();
    let mut c = good;
    c.integer[RIP] = nkt_leave as *const () as u64;
    let status = set(thread, &c);
    resume(thread);
    writeln!(
        log,
        "NKT context.jump: set={status:#x} ended={:#x} null={:#x} none={:#x}",
        wait_ms(thread, 5000),
        // SAFETY: a null context is refused.
        unsafe { NtGetContextThread(CURRENT_THREAD, core::ptr::null_mut()) } as u32,
        get(CURRENT_THREAD, 0).0
    )
    .ok();
    // SAFETY: closing this test's handle.
    unsafe {
        NtClose(thread);
    }
}

/// The code, the address and the first two parameters of what [`end_faulting`]
/// saw.
static FAULT: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

/// End the thread that faulted, and record its exception.
///
/// # Safety
/// Called by exception dispatch, with what it passes.
unsafe extern "system" fn end_faulting(info: *mut ExceptionPointers) -> i32 {
    // SAFETY: per the contract.
    let record = unsafe { &*(*info).exception_record };
    let seen = [
        u64::from(record.exception_code),
        record.exception_address.addr() as u64,
        record.exception_information[0] as u64,
        record.exception_information[1] as u64,
    ];
    for (slot, value) in FAULT.iter().zip(seen) {
        slot.store(value, Ordering::Release);
    }
    // SAFETY: the faulting thread, which is this one, ends.
    unsafe { NtTerminateThread(CURRENT_THREAD, 7) };
    0
}

/// Let a thread go on at an address that is not for user mode.
fn wild(log: &mut Log) {
    static SPIN: [Shared; 3] = [const { Shared::new() }; 3];
    // SAFETY: the handler is removed below, after the threads have ended.
    let handler = unsafe { RtlAddVectoredExceptionHandler(1, end_faulting) };
    write!(log, "NKT context.wild:").ok();
    for (shared, rip) in SPIN.iter().zip([0x1000, 1 << 47, 0xFFFF_8000_0000_1000]) {
        let thread = start(nkt_spin, shared, false);
        suspend(thread);
        let (_, mut c) = get(thread, CONTROL);
        c.integer[RIP] = rip;
        set(thread, &c);
        resume(thread);
        let ended = wait_ms(thread, 5000);
        let [code, at, access, address] = FAULT.each_ref().map(|f| f.swap(0, Ordering::AcqRel));
        write!(
            log,
            " {rip:x}={ended:#x}/{code:x}/{at:x}/{access:x}/{address:x}"
        )
        .ok();
        // SAFETY: closing this test's handle.
        unsafe { NtClose(thread) };
    }
    writeln!(log).ok();
    // SAFETY: added above.
    unsafe { RtlRemoveVectoredExceptionHandler(handler) };
}

fn blocked(log: &mut Log) {
    static BLOCK: Shared = Shared::new();
    let mut event: Handle = core::ptr::null_mut();
    // SAFETY: an auto-reset event this test owns.
    unsafe {
        NtCreateEvent(&raw mut event, 0x1F_0003, core::ptr::null(), 1, 0);
    }
    BLOCK
        .event
        .store(event.expose_provenance() as u64, Ordering::Release);
    let thread = start(nkt_block, &BLOCK, false);
    let (status, mut c) = get(thread, ALL);
    let stub = c.integer[RIP].wrapping_sub(NtWaitForSingleObject as *const () as u64);
    write!(
        log,
        "NKT context.wait: get={status:#x} stub={} r12={:#x} xmm6={:#x} xmm15={:#x}",
        u8::from(stub < 0x20),
        c.integer[R12],
        c.xmm[6][0],
        c.xmm[15][0]
    )
    .ok();
    // While it is suspended, its wait takes nothing.
    suspend(thread);
    sleep_ms(50);
    // SAFETY: the event is this test's.
    unsafe {
        NtSetEvent(event, core::ptr::null_mut());
    }
    sleep_ms(50);
    let taken = wait_ms(event, 0);
    c.flags = INTEGER;
    c.integer[R12] = 0xC0DE;
    c.integer[RAX] = 0x1234;
    let changed = set(thread, &c);
    let mut fp = c;
    fp.flags = FLOATING_POINT;
    fp.xmm[6][0] = 0x6666;
    let changed_fp = set(thread, &fp);
    resume(thread);
    // SAFETY: as above.
    unsafe {
        NtSetEvent(event, core::ptr::null_mut());
    }
    let ended = wait_ms(thread, 5000);
    writeln!(
        log,
        " taken={taken:#x} set={changed:#x}/{changed_fp:#x} ended={ended:#x} r12={:#x} xmm6={:#x} rax={:#x}",
        BLOCK.r12.load(Ordering::Acquire),
        BLOCK.xmm6.load(Ordering::Acquire),
        BLOCK.rax.load(Ordering::Acquire)
    )
    .ok();
    // SAFETY: closing this test's handles.
    unsafe {
        NtClose(thread);
        NtClose(event);
    }
}

fn never_ran(log: &mut Log) {
    static NEW: Shared = Shared::new();
    static OTHER: Shared = Shared::new();
    let thread = start(nkt_spin, &NEW, true);
    let (status, mut c) = get(thread, ALL);
    let entry = nkt_spin as *const () as u64;
    write!(
        log,
        "NKT context.new: get={status:#x} rcx={} rdx={} sp={:x} ef={:x}",
        u8::from(c.integer[RCX] == entry),
        u8::from(c.integer[2] == core::ptr::from_ref(&NEW).addr() as u64),
        c.integer[RSP] & 0xF,
        c.eflags
    )
    .ok();
    // Its start address and argument are there to be changed.
    c.flags = INTEGER;
    c.integer[RCX] = nkt_leave_other as *const () as u64;
    c.integer[2] = core::ptr::from_ref(&OTHER).expose_provenance() as u64;
    let changed = set(thread, &c);
    let seen = get(thread, INTEGER).1.integer[RCX] == c.integer[RCX];
    resume(thread);
    writeln!(
        log,
        " set={changed:#x} seen={} ended={:#x} old={} other={}",
        u8::from(seen),
        wait_ms(thread, 5000),
        NEW.turns.load(Ordering::Acquire),
        OTHER.turns.load(Ordering::Acquire)
    )
    .ok();
    // SAFETY: closing this test's handle.
    unsafe {
        NtClose(thread);
    }
}

/// Where a new thread starts once the test changed its context.
///
/// # Safety
/// `shared` is a static `Shared`.
unsafe extern "system" fn nkt_leave_other(shared: *mut c_void) -> u32 {
    // SAFETY: the argument set into the thread's context is a static `Shared`.
    unsafe { &*shared.cast::<Shared>() }
        .turns
        .store(9, Ordering::Release);
    0
}

static WOKEN: AtomicU32 = AtomicU32::new(0);
static SLEEPER_READY: AtomicU32 = AtomicU32::new(0);

/// Sleep alertably, and record how the sleep ended.
///
/// # Safety
/// None: it is a thread's start routine.
unsafe extern "system" fn sleeper(_: *mut c_void) -> u32 {
    SLEEPER_READY.store(1, Ordering::Release);
    let long = -600_000_000i64;
    // SAFETY: the interval outlives the call.
    let status = unsafe { NtDelayExecution(1, &raw const long) };
    WOKEN.store(status as u32, Ordering::Release);
    0
}

/// What the threads of [`crossing`] share.
static STOP: AtomicU32 = AtomicU32::new(0);
static ASKED: AtomicU32 = AtomicU32::new(0);
static ANSWERED: AtomicU32 = AtomicU32::new(0);
static BUSY: AtomicU64 = AtomicU64::new(0);
static BUSY_READY: AtomicU32 = AtomicU32::new(0);
static ASKER_READY: AtomicU32 = AtomicU32::new(0);

/// A user APC with nothing to do.
///
/// # Safety
/// None: it touches nothing.
unsafe extern "system" fn nothing(_: *mut c_void, _: *mut c_void, _: *mut c_void) {}

/// Keep the kernel at work on this thread's user registers: user APCs change
/// the frame of a system call, and page faults hold that of a trap.
///
/// # Safety
/// None: it is a thread's start routine.
unsafe extern "system" fn busy_with_apcs(_: *mut c_void) -> u32 {
    BUSY_READY.store(1, Ordering::Release);
    let now = 0i64;
    while STOP.load(Ordering::Acquire) == 0 {
        // SAFETY: an APC for this thread itself, and an interval that
        // outlives the call.
        unsafe {
            NtQueueApcThread(
                CURRENT_THREAD,
                nothing,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            );
            NtDelayExecution(1, &raw const now);
        }
        let mut base: *mut c_void = core::ptr::null_mut();
        let mut size = 64 * 0x1000;
        // SAFETY: memory of this thread's own, touched within its bounds and
        // freed.
        unsafe {
            if NtAllocateVirtualMemory(
                CURRENT_PROCESS,
                &raw mut base,
                0,
                &raw mut size,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            ) == 0
            {
                for page in 0..64 {
                    base.cast::<u8>().add(page * 0x1000).write_volatile(1);
                }
                size = 0;
                NtFreeVirtualMemory(CURRENT_PROCESS, &raw mut base, &raw mut size, MEM_RELEASE);
            }
        }
    }
    0
}

/// Ask for the context of the [`BUSY`] thread each time [`ASKED`] goes up.
///
/// # Safety
/// None: it is a thread's start routine.
unsafe extern "system" fn asker(_: *mut c_void) -> u32 {
    ASKER_READY.store(1, Ordering::Release);
    let busy = core::ptr::with_exposed_provenance_mut(BUSY.load(Ordering::Acquire) as usize);
    let mut done = 0;
    while STOP.load(Ordering::Acquire) == 0 {
        if ASKED.load(Ordering::Acquire) != done {
            get(busy, ALL);
            done += 1;
            ANSWERED.store(done, Ordering::Release);
        }
        core::hint::spin_loop();
    }
    0
}

/// Suspend a thread while another asks for its context, and resume it only
/// once that is answered: a suspended thread still answers.
fn crossing(log: &mut Log) {
    const ROUNDS: u32 = 20_000;
    let make = |entry: unsafe extern "system" fn(*mut c_void) -> u32| {
        let mut thread: Handle = core::ptr::null_mut();
        // SAFETY: a thread of this test, joined and closed below.
        unsafe {
            NtCreateThreadEx(
                &raw mut thread,
                THREAD_ALL_ACCESS,
                core::ptr::null(),
                CURRENT_PROCESS,
                entry as *const () as *mut c_void,
                core::ptr::null_mut(),
                0,
                0,
                0,
                0,
                core::ptr::null_mut(),
            );
        }
        thread
    };
    BUSY_READY.store(0, Ordering::Release);
    ASKER_READY.store(0, Ordering::Release);
    let busy = make(busy_with_apcs);
    BUSY.store(busy.expose_provenance() as u64, Ordering::Release);
    let asks = make(asker);
    // Wait until both threads have exited `ntdll!LdrpInitializeThread` so
    // round 1's `suspend(busy)` cannot freeze `busy` while holding
    // `LdrpLoaderLock` and block `asks` before it reaches `asker`.
    while BUSY_READY.load(Ordering::Acquire) == 0 || ASKER_READY.load(Ordering::Acquire) == 0 {
        sleep_ms(1);
    }
    let mut stuck = 0;
    for round in 1..=ROUNDS {
        ASKED.store(round, Ordering::Release);
        // So that the suspension comes before, during and after the request.
        for _ in 0..round % 256 {
            core::hint::spin_loop();
        }
        suspend(busy);
        let mut waits = 0;
        while ANSWERED.load(Ordering::Acquire) != round {
            waits += 1;
            if waits > 100_000 {
                sleep_ms(1);
            }
            if waits > 102_000 {
                stuck = 1;
                break;
            }
        }
        resume(busy);
        if stuck != 0 {
            break;
        }
    }
    STOP.store(1, Ordering::Release);
    writeln!(
        log,
        "NKT context.crossing: stuck={stuck} ended={:#x}/{:#x}",
        wait_ms(asks, 5000),
        wait_ms(busy, 5000)
    )
    .ok();
    // SAFETY: closing this test's handles.
    unsafe {
        NtClose(asks);
        NtClose(busy);
    }
}

fn alert_resume(log: &mut Log) {
    SLEEPER_READY.store(0, Ordering::Release);
    let mut thread: Handle = core::ptr::null_mut();
    // SAFETY: a thread of this test, joined and closed below.
    unsafe {
        NtCreateThreadEx(
            &raw mut thread,
            THREAD_ALL_ACCESS,
            core::ptr::null(),
            CURRENT_PROCESS,
            sleeper as *const () as *mut c_void,
            core::ptr::null_mut(),
            0,
            0,
            0,
            0,
            core::ptr::null_mut(),
        );
    }
    while SLEEPER_READY.load(Ordering::Acquire) == 0 {
        sleep_ms(1);
    }
    sleep_ms(50);
    suspend(thread);
    let alerted = count(thread, NtAlertResumeThread);
    let ended = wait_ms(thread, 5000);
    writeln!(
        log,
        "NKT thread.alert: resume={alerted} ended={ended:#x} woken={:#x}",
        WOKEN.load(Ordering::Acquire)
    )
    .ok();
    // SAFETY: closing this test's handle, ending the thread if it still sleeps.
    unsafe {
        if ended != 0 {
            NtTerminateThread(thread, 0);
        }
        NtClose(thread);
    }
}

pub(super) fn run_context_tests(log: &mut Log) {
    suspend_counts(log);
    rights(log);
    spinning(log);
    control(log);
    wild(log);
    blocked(log);
    never_ran(log);
    alert_resume(log);
    crossing(log);
}
