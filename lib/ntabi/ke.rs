//! Kernel-core types drivers see: IRQL and spin locks.

use crate::DriverFn;
use core::ffi::c_void;
use core::sync::atomic::{AtomicI32, AtomicPtr, AtomicU8, AtomicU16, AtomicU32, AtomicUsize};

/// `KIRQL`: an interrupt request level, one byte.
pub type KIRQL = u8;

/// `KSPIN_LOCK`: one atomic pointer-sized word owned by the driver, zero when
/// the lock is free.
pub type KSPIN_LOCK = AtomicUsize;

/// `KSPIN_LOCK_QUEUE`: a waiter's place in a queued spin lock.
#[repr(C)]
pub struct KSPIN_LOCK_QUEUE {
    pub Next: *mut c_void,
    pub Lock: *mut KSPIN_LOCK,
}

/// `KLOCK_QUEUE_HANDLE`: what a driver keeps, usually on its stack, while
/// it holds a queued spin lock.
#[repr(C)]
pub struct KLOCK_QUEUE_HANDLE {
    pub LockQueue: KSPIN_LOCK_QUEUE,
    pub OldIrql: KIRQL,
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<KSPIN_LOCK>() == 8);
    assert!(size_of::<KSPIN_LOCK_QUEUE>() == 0x10);
    assert!(offset_of!(KSPIN_LOCK_QUEUE, Lock) == 0x08);
    assert!(size_of::<KLOCK_QUEUE_HANDLE>() == 0x18);
    assert!(offset_of!(KLOCK_QUEUE_HANDLE, OldIrql) == 0x10);
};

/// `SINGLE_LIST_ENTRY`.
#[repr(C)]
pub struct SINGLE_LIST_ENTRY {
    pub Next: *mut SINGLE_LIST_ENTRY,
}

/// `KIPI_BROADCAST_WORKER`: what `KeIpiGenericCall` runs on every
/// processor.
pub type KIPI_BROADCAST_WORKER = unsafe extern "C" fn(usize) -> usize;

/// `KDEFERRED_ROUTINE`: what a DPC runs.
pub type KDEFERRED_ROUTINE = unsafe extern "C" fn(*mut KDPC, *mut c_void, *mut c_void, *mut c_void);

/// The `Type` of a `KDPC`: `DpcObject`.
pub const DPC_OBJECT: u8 = 0x13;
/// The `Importance` `KeInitializeDpc` gives: `MediumImportance`.
pub const MEDIUM_IMPORTANCE: u8 = 1;

/// `KDPC`: a deferred procedure call. The driver allocates it; the kernel
/// queues it through `DpcListEntry`, and `DpcData` is non-null exactly
/// while it is queued.
#[repr(C)]
pub struct KDPC {
    pub Type: u8,
    pub Importance: u8,
    /// Target processor number; updated atomically by `KeSetTargetProcessorDpc*`.
    pub Number: AtomicU16,
    pub DpcListEntry: SINGLE_LIST_ENTRY,
    pub ProcessorHistory: usize,
    pub DeferredRoutine: DriverFn<KDEFERRED_ROUTINE>,
    pub DeferredContext: *mut c_void,
    pub SystemArgument1: *mut c_void,
    pub SystemArgument2: *mut c_void,
    /// Non-null while queued (atomic claim word for `KeInsertQueueDpc`/`KeRemoveQueueDpc`).
    pub DpcData: AtomicPtr<c_void>,
}

/// `KENTROPY_TIMING_STATE`: what each processor gathers of the times
/// its device interrupts arrive, for the entropy routine a driver
/// registers (`SystemEntropyInterruptTimingInformation`). The driver
/// sees it through the pointer its initialisation routine is given and
/// the halves of `Buffer` its routine is given.
#[repr(C)]
pub struct KENTROPY_TIMING_STATE {
    /// Interrupts recorded (atomic counter read by the entropy DPC).
    pub EntropyCount: AtomicU32,
    /// Two halves of 32 words each that the interrupts' cycle counts are
    /// folded into, and one spare word.
    pub Buffer: [u32; 65],
    /// Queued when a half is full.
    pub Dpc: KDPC,
    /// The half last handed to the routine.
    pub LastDeliveredBuffer: u32,
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<KENTROPY_TIMING_STATE>() == 336);
    assert!(offset_of!(KENTROPY_TIMING_STATE, Buffer) == 4);
    assert!(offset_of!(KENTROPY_TIMING_STATE, Dpc) == 264);
    assert!(offset_of!(KENTROPY_TIMING_STATE, LastDeliveredBuffer) == 328);
};

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<KDPC>() == 0x40);
    assert!(offset_of!(KDPC, DpcListEntry) == 0x08);
    assert!(offset_of!(KDPC, DeferredRoutine) == 0x18);
    assert!(offset_of!(KDPC, SystemArgument1) == 0x28);
    assert!(offset_of!(KDPC, DpcData) == 0x38);
};

/// [`KAPC_STATE`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-kestackattachprocess):
/// a thread's APC state, and the room a driver gives
/// `KeStackAttachProcess` to save one in. The driver owns it.
#[repr(C)]
pub struct KAPC_STATE {
    pub ApcListHead: [LIST_ENTRY; 2],
    /// The process the saved state belongs to. `KeStackAttachProcess`
    /// leaves [`KAPC_STATE_NOT_ATTACHED`] here when the thread was in
    /// the process already and nothing was saved.
    pub Process: *mut core::ffi::c_void,
    /// Atomic per-thread APC delivery flags (cross-CPU APC fences).
    pub InProgressFlags: AtomicU8,
    /// Atomic pending kernel-APC flag (cross-CPU APC fences).
    pub KernelApcPending: AtomicU8,
    /// Atomic pending user-APC flag (cross-CPU APC fences).
    pub UserApcPendingAll: AtomicU8,
}

/// What `KAPC_STATE.Process` holds after an attach that did nothing.
pub const KAPC_STATE_NOT_ATTACHED: usize = 1;
/// `KAPC_STATE.InProgressFlags.KernelApcInProgress`: a normal kernel
/// APC is being delivered.
pub const KERNEL_APC_IN_PROGRESS: u8 = 1;
/// `KAPC_STATE.InProgressFlags.SpecialApcInProgress`: a special kernel
/// APC's kernel routine is running.
pub const SPECIAL_APC_IN_PROGRESS: u8 = 2;

/// `PKKERNEL_ROUTINE`: what an APC runs first, at `APC_LEVEL`. It may
/// change the normal routine and its arguments, or clear the routine.
pub type PKKERNEL_ROUTINE = unsafe extern "C" fn(
    *mut KAPC,
    *mut DriverFn<PKNORMAL_ROUTINE>,
    *mut *mut c_void,
    *mut *mut c_void,
    *mut *mut c_void,
);
/// `PKNORMAL_ROUTINE`: what a normal APC runs after its kernel routine.
pub type PKNORMAL_ROUTINE = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void);
/// `PKRUNDOWN_ROUTINE`: what is run for an APC still queued when its
/// thread ends.
pub type PKRUNDOWN_ROUTINE = unsafe extern "C" fn(*mut KAPC);

/// The `Type` of a `KAPC`: `ApcObject`.
pub const APC_OBJECT: u8 = 0x12;

/// `KAPC_ENVIRONMENT`: which of a thread's APC states an APC is queued
/// to.
pub mod apc_environment {
    /// The thread's own process's state, wherever the thread is attached.
    pub const ORIGINAL: u8 = 0;
    /// The state of the process the thread is attached to.
    pub const ATTACHED: u8 = 1;
    /// Whichever is current when `KeInitializeApc` runs.
    pub const CURRENT: u8 = 2;
    /// Whichever is current when the APC is inserted.
    pub const INSERT: u8 = 3;
}

/// `KAPC`: an asynchronous procedure call, which the caller allocates
/// and the kernel links into the target thread's `KAPC_STATE` through
/// `ApcListEntry` while `Inserted` is set. Initialised with
/// `KeInitializeApc`, which no header declares but ntoskrnl exports.
#[repr(C)]
pub struct KAPC {
    pub Type: u8,
    pub SpareByte0: u8,
    pub Size: u8,
    pub SpareByte1: u8,
    pub SpareLong0: u32,
    pub Thread: *mut c_void,
    pub ApcListEntry: LIST_ENTRY,
    pub KernelRoutine: DriverFn<PKKERNEL_ROUTINE>,
    pub RundownRoutine: DriverFn<PKRUNDOWN_ROUTINE>,
    /// Null: a special kernel APC.
    pub NormalRoutine: DriverFn<PKNORMAL_ROUTINE>,
    pub NormalContext: *mut c_void,
    pub SystemArgument1: *mut c_void,
    pub SystemArgument2: *mut c_void,
    pub ApcStateIndex: u8,
    /// A `KPROCESSOR_MODE`.
    pub ApcMode: i8,
    /// Plain under the target thread's `Thread.apc` spin lock (`Rank::Apc`).
    pub Inserted: u8,
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<KAPC>() == 0x58);
    assert!(offset_of!(KAPC, Size) == 0x02);
    assert!(offset_of!(KAPC, Thread) == 0x08);
    assert!(offset_of!(KAPC, ApcListEntry) == 0x10);
    assert!(offset_of!(KAPC, KernelRoutine) == 0x20);
    assert!(offset_of!(KAPC, RundownRoutine) == 0x28);
    assert!(offset_of!(KAPC, NormalRoutine) == 0x30);
    assert!(offset_of!(KAPC, NormalContext) == 0x38);
    assert!(offset_of!(KAPC, SystemArgument1) == 0x40);
    assert!(offset_of!(KAPC, SystemArgument2) == 0x48);
    assert!(offset_of!(KAPC, ApcStateIndex) == 0x50);
    assert!(offset_of!(KAPC, ApcMode) == 0x51);
    assert!(offset_of!(KAPC, Inserted) == 0x52);
};

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<KAPC_STATE>() == 0x30);
    assert!(offset_of!(KAPC_STATE, Process) == 0x20);
    assert!(offset_of!(KAPC_STATE, InProgressFlags) == 0x28);
    assert!(offset_of!(KAPC_STATE, KernelApcPending) == 0x29);
    assert!(offset_of!(KAPC_STATE, UserApcPendingAll) == 0x2A);
};

/// `LIST_ENTRY`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LIST_ENTRY {
    pub Flink: *mut LIST_ENTRY,
    pub Blink: *mut LIST_ENTRY,
}

/// `DISPATCHER_HEADER`: the start of every object a thread can wait on.
/// The first four bytes mean different things for different objects; the
/// names here are the timer's.
#[repr(C)]
pub struct DISPATCHER_HEADER {
    /// The object's type; bit 7 is the atomic per-object spin lock (`OBJECT_LOCK`).
    pub Type: AtomicU8,
    pub TimerControlFlags: u8,
    pub Hand: u8,
    /// Bit 6: the timer is in a timer table (atomic claim flags).
    pub TimerMiscFlags: AtomicU8,
    /// Atomic so lockless readers (`KeReadState*`) and foreign binaries may
    /// read it; every write holds `ObjectLock`.
    pub SignalState: AtomicI32,
    /// Plain under `ObjectLock`.
    pub WaitListHead: LIST_ENTRY,
}

/// Bit 7 of `DISPATCHER_HEADER.Type`: the object's lock.
pub const OBJECT_LOCK: u8 = 0x80;
/// `DISPATCHER_HEADER.Type` of a timer made by `KeInitializeTimer`:
/// `TimerNotificationObject`.
pub const TIMER_NOTIFICATION_OBJECT: u8 = 8;
/// `TimerMiscFlags`: `Inserted`.
pub const TIMER_INSERTED: u8 = 1 << 6;

/// `DISPATCHER_HEADER.Type` of a `KQUEUE` (`QueueObject`).
pub const QUEUE_OBJECT: u8 = 4;

/// [`KQUEUE`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keinitializequeue):
/// kernel thread-pool queue dispatcher object (`sizeof == 0x40`).
#[repr(C)]
pub struct KQUEUE {
    pub Header: DISPATCHER_HEADER,
    pub EntryListHead: LIST_ENTRY,
    pub CurrentCount: u32,
    pub MaximumCount: u32,
    pub ThreadListHead: LIST_ENTRY,
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<KQUEUE>() == 64);
    assert!(offset_of!(KQUEUE, Header) == 0);
    assert!(offset_of!(KQUEUE, EntryListHead) == 24);
    assert!(offset_of!(KQUEUE, CurrentCount) == 40);
    assert!(offset_of!(KQUEUE, MaximumCount) == 44);
    assert!(offset_of!(KQUEUE, ThreadListHead) == 48);
};

/// `KTIMER`.
#[repr(C)]
pub struct KTIMER {
    pub Header: DISPATCHER_HEADER,
    /// When it is due, in interrupt time.
    pub DueTime: u64,
    pub TimerListEntry: LIST_ENTRY,
    pub Dpc: *mut KDPC,
    /// The processor whose table it is in.
    pub Processor: u16,
    pub TimerType: u16,
    /// Milliseconds between firings; 0 for a one-shot timer.
    pub Period: u32,
}

/// Maximum processor groups on Windows 10 19045 x64 (`MAXIMUM_GROUPS`).
pub const MAXIMUM_GROUPS: usize = 20;

/// [`KAFFINITY_EX`](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/):
/// multi-group processor affinity bitmap (`_KAFFINITY_EX`, 20 × 64-bit masks on
/// Windows 10 x64).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct KAFFINITY_EX {
    pub Count: u16,
    pub Size: u16,
    pub Reserved: u32,
    pub Bitmap: [usize; MAXIMUM_GROUPS],
}

const _: () = {
    assert!(core::mem::size_of::<KAFFINITY_EX>() == 0xA8);
    assert!(core::mem::offset_of!(KAFFINITY_EX, Count) == 0);
    assert!(core::mem::offset_of!(KAFFINITY_EX, Size) == 2);
    assert!(core::mem::offset_of!(KAFFINITY_EX, Bitmap) == 8);
};

/// [`PROCESSOR_NUMBER`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/miniport/ns-miniport-_processor_number):
/// a processor by its group and its number in the group.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PROCESSOR_NUMBER {
    pub Group: u16,
    pub Number: u8,
    pub Reserved: u8,
}

const _: () = {
    assert!(core::mem::size_of::<PROCESSOR_NUMBER>() == 4);
    assert!(core::mem::offset_of!(PROCESSOR_NUMBER, Number) == 2);
    assert!(core::mem::offset_of!(PROCESSOR_NUMBER, Reserved) == 3);
};

/// [`KDPC_WATCHDOG_INFORMATION`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_kdpc_watchdog_information)
/// (`wdm.h`): DPC watchdog limits and remaining ticks reported by
/// `KeQueryDpcWatchdogInformation`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KDPC_WATCHDOG_INFORMATION {
    pub DpcTimeLimit: u32,
    pub DpcTimeCount: u32,
    pub DpcWatchdogLimit: u32,
    pub DpcWatchdogCount: u32,
    pub Reserved: u32,
}

const _: () = {
    assert!(core::mem::size_of::<KDPC_WATCHDOG_INFORMATION>() == 0x14);
    assert!(core::mem::offset_of!(KDPC_WATCHDOG_INFORMATION, DpcTimeLimit) == 0x00);
    assert!(core::mem::offset_of!(KDPC_WATCHDOG_INFORMATION, DpcTimeCount) == 0x04);
    assert!(core::mem::offset_of!(KDPC_WATCHDOG_INFORMATION, DpcWatchdogLimit) == 0x08);
    assert!(core::mem::offset_of!(KDPC_WATCHDOG_INFORMATION, DpcWatchdogCount) == 0x0C);
    assert!(core::mem::offset_of!(KDPC_WATCHDOG_INFORMATION, Reserved) == 0x10);
};

/// `DISPATCHER_HEADER.Type`... of a `KDPC` made by
/// `KeInitializeThreadedDpc`: `ThreadedDpcObject`.
pub const THREADED_DPC_OBJECT: u8 = 0x1A;
/// `KDPC_IMPORTANCE`: `HighImportance`.
pub const HIGH_IMPORTANCE: u8 = 2;

/// [`KE_PROCESSOR_CHANGE_NOTIFY_CONTEXT`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_ke_processor_change_notify_context):
/// what a processor-change callback is told.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct KE_PROCESSOR_CHANGE_NOTIFY_CONTEXT {
    /// A `KE_PROCESSOR_CHANGE_NOTIFY_STATE`.
    pub State: u32,
    pub NtNumber: u32,
    pub Status: crate::status::NTSTATUS,
    pub ProcNumber: PROCESSOR_NUMBER,
}

/// `KE_PROCESSOR_CHANGE_NOTIFY_STATE`.
pub const KE_PROCESSOR_ADD_START_NOTIFY: u32 = 0;
pub const KE_PROCESSOR_ADD_COMPLETE_NOTIFY: u32 = 1;
pub const KE_PROCESSOR_ADD_FAILURE_NOTIFY: u32 = 2;
/// `KeRegisterProcessorChangeCallback`'s flag: call the routine now for
/// the processors there are.
pub const KE_PROCESSOR_CHANGE_ADD_EXISTING: u32 = 1;

/// `PROCESSOR_CALLBACK_FUNCTION`: the context it was registered with,
/// the change, and a status it may set to refuse a processor.
pub type PROCESSOR_CALLBACK_FUNCTION = unsafe extern "C" fn(
    *mut c_void,
    *mut KE_PROCESSOR_CHANGE_NOTIFY_CONTEXT,
    *mut crate::status::NTSTATUS,
);

const _: () = {
    assert!(core::mem::size_of::<KE_PROCESSOR_CHANGE_NOTIFY_CONTEXT>() == 0x10);
    assert!(core::mem::offset_of!(KE_PROCESSOR_CHANGE_NOTIFY_CONTEXT, NtNumber) == 0x04);
    assert!(core::mem::offset_of!(KE_PROCESSOR_CHANGE_NOTIFY_CONTEXT, Status) == 0x08);
    assert!(core::mem::offset_of!(KE_PROCESSOR_CHANGE_NOTIFY_CONTEXT, ProcNumber) == 0x0C);
};

/// `KTIMER2` (`wdm.h`): the storage a driver sets aside for a timer of
/// the `KeInitializeTimer2` family. The fields are Windows' and no
/// driver reads them; how NK uses the bytes is `ke::timer2`'s.
#[repr(C)]
pub struct KTIMER2 {
    pub Header: DISPATCHER_HEADER,
    /// A union with a `LIST_ENTRY`.
    pub RbNodes: [[usize; 3]; 2],
    pub DueTime: [i64; 2],
    pub Period: i64,
    pub Callback: *mut c_void,
    pub CallbackContext: *mut c_void,
    pub DisableCallback: *mut c_void,
    pub DisableContext: *mut c_void,
    pub AbsoluteSystemTime: u8,
    pub TypeFlags: u8,
    pub CollectionIndex: [u8; 2],
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<KTIMER2>() == 0x88);
    assert!(offset_of!(KTIMER2, RbNodes) == 0x18);
    assert!(offset_of!(KTIMER2, DueTime) == 0x48);
    assert!(offset_of!(KTIMER2, Period) == 0x58);
    assert!(offset_of!(KTIMER2, Callback) == 0x60);
    assert!(offset_of!(KTIMER2, CallbackContext) == 0x68);
    assert!(offset_of!(KTIMER2, DisableCallback) == 0x70);
    assert!(offset_of!(KTIMER2, DisableContext) == 0x78);
    assert!(offset_of!(KTIMER2, AbsoluteSystemTime) == 0x80);
    assert!(offset_of!(KTIMER2, TypeFlags) == 0x81);
    assert!(offset_of!(KTIMER2, CollectionIndex) == 0x82);
    assert!(size_of::<LIST_ENTRY>() == 0x10);
    assert!(size_of::<DISPATCHER_HEADER>() == 0x18);
    assert!(offset_of!(DISPATCHER_HEADER, SignalState) == 0x04);
    assert!(offset_of!(DISPATCHER_HEADER, WaitListHead) == 0x08);
    assert!(size_of::<KTIMER>() == 0x40);
    assert!(offset_of!(KTIMER, DueTime) == 0x18);
    assert!(offset_of!(KTIMER, TimerListEntry) == 0x20);
    assert!(offset_of!(KTIMER, Dpc) == 0x30);
    assert!(offset_of!(KTIMER, Period) == 0x3C);
};

/// `DISPATCHER_HEADER.Type` values NK knows (`KOBJECTS`).
pub const EVENT_NOTIFICATION_OBJECT: u8 = 0;
pub const EVENT_SYNCHRONIZATION_OBJECT: u8 = 1;
pub const SEMAPHORE_OBJECT: u8 = 5;
pub const TIMER_SYNCHRONIZATION_OBJECT: u8 = 9;
/// `TimerMiscFlags`: `Expired`.
pub const TIMER_EXPIRED: u8 = 1 << 7;

/// `KEVENT`.
#[repr(C)]
pub struct KEVENT {
    pub Header: DISPATCHER_HEADER,
}

/// `KSEMAPHORE`.
#[repr(C)]
pub struct KSEMAPHORE {
    pub Header: DISPATCHER_HEADER,
    pub Limit: i32,
}

/// `KWAIT_BLOCK`: one thread's wait on one object, linked into the
/// object's wait list. Four of them are built into every thread, where
/// the two spare fields are used for other things; NK writes the rest
/// field by field.
#[repr(C)]
pub struct KWAIT_BLOCK {
    pub WaitListEntry: LIST_ENTRY,
    pub WaitType: u8,
    pub BlockState: u8,
    pub WaitKey: u16,
    pub SpareLong: i32,
    pub Thread: *mut c_void,
    pub Object: *mut c_void,
    pub SparePtr: *mut c_void,
}

/// `KWAIT_BLOCK.BlockState`: linked into its object's wait list.
pub const WAIT_BLOCK_ACTIVE: u8 = 4;
/// `KWAIT_BLOCK.BlockState`: not linked.
pub const WAIT_BLOCK_INACTIVE: u8 = 5;

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<KEVENT>() == 0x18);
    assert!(size_of::<KSEMAPHORE>() == 0x20);
    assert!(offset_of!(KSEMAPHORE, Limit) == 0x18);
    assert!(size_of::<KWAIT_BLOCK>() == 0x30);
    assert!(offset_of!(KWAIT_BLOCK, BlockState) == 0x11);
    assert!(offset_of!(KWAIT_BLOCK, Thread) == 0x18);
    assert!(offset_of!(KWAIT_BLOCK, Object) == 0x20);
};

/// `DISPATCHER_HEADER.Type` of a mutex: `MutantObject`.
pub const MUTANT_OBJECT: u8 = 2;

/// `KMUTANT` (`KMUTEX`). Its signal state is 1 when free, 0 when held
/// once, and one lower for each further time its owner has taken it.
#[repr(C)]
pub struct KMUTANT {
    pub Header: DISPATCHER_HEADER,
    /// Links the mutex into its owner's list of mutexes held.
    pub MutantListEntry: LIST_ENTRY,
    pub OwnerThread: *mut c_void,
    pub MutantFlags: u8,
    /// 1 for a mutex from `KeInitializeMutex`: kernel APCs stay off
    /// while it is held.
    pub ApcDisable: u8,
}

/// `FAST_MUTEX`. A driver initialises it in line: `Count` 1, no owner,
/// and a synchronization event. `Count` is 1 when free, 0 when held, and
/// one lower for each thread waiting.
#[repr(C)]
pub struct FAST_MUTEX {
    /// Atomic ABI lock word (`1` = free, `0` = held, `< 0` = waiters).
    pub Count: AtomicI32,
    /// Plain, written only by the current lock holder.
    pub Owner: *mut c_void,
    /// Atomic contention counter.
    pub Contention: AtomicU32,
    pub Event: KEVENT,
    /// Plain, written only by the current lock holder.
    pub OldIrql: u32,
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<KMUTANT>() == 0x38);
    assert!(offset_of!(KMUTANT, OwnerThread) == 0x28);
    assert!(offset_of!(KMUTANT, ApcDisable) == 0x31);
    assert!(size_of::<FAST_MUTEX>() == 0x38);
    assert!(offset_of!(FAST_MUTEX, Event) == 0x18);
    assert!(offset_of!(FAST_MUTEX, OldIrql) == 0x30);
};

/// `KUSER_SHARED_DATA`: a page at a fixed kernel address that code built
/// with the WDK reads the time from directly, aliased read-only into every
/// user process at [`USER_SHARED_DATA`].
pub const SHARED_DATA: u64 = 0xFFFF_F780_0000_0000;
/// User-mode read-only alias of `KUSER_SHARED_DATA`.
pub const USER_SHARED_DATA: u64 = 0x0000_0000_7FFE_0000;
/// `TickCountMultiplier`, 32 bits.
pub const SHARED_TICK_MULTIPLIER: usize = 0x004;
/// `InterruptTime`: 100 ns units since boot.
pub const SHARED_INTERRUPT_TIME: usize = 0x008;
/// `SystemTime`: 100 ns units since 1601, UTC.
pub const SHARED_SYSTEM_TIME: usize = 0x014;
/// `TimeZoneBias`: 100 ns units.
pub const SHARED_TIME_ZONE_BIAS: usize = 0x020;
/// `ImageNumberLow` / `ImageNumberHigh`, 16 bits each (`0x8664` on x64).
pub const SHARED_IMAGE_NUMBER_LOW: usize = 0x02C;
pub const SHARED_IMAGE_NUMBER_HIGH: usize = 0x02E;
/// `NtSystemRoot`: 260 UTF-16 code units (`C:\Windows\0`).
pub const SHARED_NT_SYSTEM_ROOT: usize = 0x030;
/// `LargePageMinimum`, 32 bits (`2 MiB`).
pub const SHARED_LARGE_PAGE_MINIMUM: usize = 0x244;
/// `NtBuildNumber`, 32 bits (`19045`).
pub const SHARED_NT_BUILD_NUMBER: usize = 0x260;
/// `NtProductType`, 32 bits (`1` = `NtProductWinNt`).
pub const SHARED_NT_PRODUCT_TYPE: usize = 0x264;
/// `ProductTypeIsValid`, 8 bits (`1`).
pub const SHARED_PRODUCT_TYPE_IS_VALID: usize = 0x268;
/// `NativeProcessorArchitecture`, 16 bits (`9` = AMD64, `12` = ARM64).
pub const SHARED_NATIVE_PROCESSOR_ARCHITECTURE: usize = 0x26A;
/// `NtMajorVersion` (`10`) and `NtMinorVersion` (`0`).
pub const SHARED_NT_MAJOR_VERSION: usize = 0x26C;
pub const SHARED_NT_MINOR_VERSION: usize = 0x270;
/// `SuiteMask`, 32 bits (`VER_SUITE_TERMINAL | VER_SUITE_SINGLEUSERTS = 0x110`).
pub const SHARED_SUITE_MASK: usize = 0x2D0;
/// `ProcessorFeatures`: `[u8; 64]`, indexed by `PF_*`.
pub const SHARED_PROCESSOR_FEATURES: usize = 0x274;
/// `MitigationPolicies`, 8 bits.
pub const SHARED_MITIGATION_POLICIES: usize = 0x2D5;
/// `CyclesPerYield`, 16 bits: estimated CPU cycles per `pause`/`yield`
/// (`ntdll!RtlSleepConditionVariableSRW` divides spin count by this when
/// `UnparkedProcessorCount > 1`, so it must be non-zero).
pub const SHARED_CYCLES_PER_YIELD: usize = 0x2D6;
/// `NumberOfPhysicalPages`, 32 bits.
pub const SHARED_NUMBER_OF_PHYSICAL_PAGES: usize = 0x2E8;
/// `SharedDataFlags`, 32 bits (bitfield union: `DbgErrorPortPresent` bit 0,
/// `DbgElevationEnabled` bit 1, `DbgVirtEnabled` bit 2,
/// `DbgInstallerDetectEnabled` bit 3, `DbgMultiSessionSku` bit 8, etc.).
pub const SHARED_DATA_FLAGS: usize = 0x2F0;
/// `SharedDataFlags` bit 1 (`DbgElevationEnabled`).
pub const SHARED_DATA_FLAG_ELEVATION_ENABLED: u32 = 1 << 1;
/// `SharedDataFlags` bit 2 (`DbgVirtEnabled`).
pub const SHARED_DATA_FLAG_VIRT_ENABLED: u32 = 1 << 2;
/// `SharedDataFlags` bit 3 (`DbgInstallerDetectEnabled`).
pub const SHARED_DATA_FLAG_INSTALLER_DETECT_ENABLED: u32 = 1 << 3;
/// `SharedDataFlags` bit 8 (`DbgMultiSessionSku`): read by user-mode
/// `ntdll!RtlIsMultiSessionSku` to distinguish multi-session Windows Desktop
/// (`\Sessions\<n>\Windows\DispBrokerPort`, etc.) from single-session OneCore
/// SKUs (`\Sessions\<n>\BaseNamedObjects\DispBrokerPort`).
pub const SHARED_DATA_FLAG_MULTI_SESSION_SKU: u32 = 1 << 8;
/// `TestRetInstruction`, 64 bits (`0xC3` on x64).
pub const SHARED_TEST_RET_INSTRUCTION: usize = 0x2F8;
/// `QpcFrequency`, 64 bits.
pub const SHARED_QPC_FREQUENCY: usize = 0x300;
/// `SystemCall`, 32 bits (`0` = `syscall` instruction).
pub const SHARED_SYSTEM_CALL: usize = 0x308;
/// `TickCount`: clock ticks since boot.
pub const SHARED_TICK_COUNT: usize = 0x320;
/// `Cookie`, 32 bits: process-shared pointer-encoding cookie.
pub const SHARED_COOKIE: usize = 0x330;
/// `UnparkedProcessorCount`, 16 bits.
pub const SHARED_UNPARKED_PROCESSOR_COUNT: usize = 0x36A;
/// `ImageFileExecutionOptions`, 32 bits (updated by `NtSetSystemInformation` class 94).
pub const SHARED_IMAGE_FILE_EXECUTION_OPTIONS: usize = 0x3A0;
/// `ActiveProcessorCount`, 32 bits.
pub const SHARED_ACTIVE_PROCESSOR_COUNT: usize = 0x3C0;
/// `ActiveGroupCount`, 8 bits (`1`).
pub const SHARED_ACTIVE_GROUP_COUNT: usize = 0x3C4;
/// `QpcData`, 16 bits (`QpcBypassEnabled` in low byte).
pub const SHARED_QPC_DATA: usize = 0x3C6;
/// `XState`: `XSTATE_CONFIGURATION` (824 bytes).
pub const SHARED_XSTATE: usize = 0x3D8;
/// `XState.EnabledFeatures`: the processor state components the kernel
/// saves and lets code use, a mask of `XSTATE_*` bits.
pub const SHARED_XSTATE_ENABLED: usize = 0x3D8;
/// `XState.EnabledUserVisibleSupervisorFeatures`: the supervisor
/// components user code sees.
pub const SHARED_XSTATE_SUPERVISOR: usize = 0x708;
/// `XSTATE_MASK_LEGACY`: the x87 and SSE state, which every x64
/// processor has and every thread's context holds.
pub const XSTATE_MASK_LEGACY: u64 = 0x3;
/// `XSTATE_MASK_AVX`: 256-bit YMM upper halves (component 2).
pub const XSTATE_MASK_AVX: u64 = 0x4;

/// Windows `PF_*` indices into `KUSER_SHARED_DATA.ProcessorFeatures`.
pub mod pf {
    pub const COMPARE_EXCHANGE_DOUBLE: usize = 2;
    pub const MMX_INSTRUCTIONS_AVAILABLE: usize = 3;
    pub const XMMI_INSTRUCTIONS_AVAILABLE: usize = 6;
    pub const RDTSC_INSTRUCTION_AVAILABLE: usize = 8;
    pub const PAE_ENABLED: usize = 9;
    pub const XMMI64_INSTRUCTIONS_AVAILABLE: usize = 10;
    pub const NX_ENABLED: usize = 12;
    pub const SSE3_INSTRUCTIONS_AVAILABLE: usize = 13;
    pub const COMPARE_EXCHANGE128: usize = 14;
    pub const XSAVE_ENABLED: usize = 17;
    pub const FASTFAIL_AVAILABLE: usize = 23;
    pub const RDTSCP_INSTRUCTION_AVAILABLE: usize = 32;
    pub const AVX_INSTRUCTIONS_AVAILABLE: usize = 39;
    pub const AVX2_INSTRUCTIONS_AVAILABLE: usize = 40;
}

/// `KBUGCHECK_CALLBACK_REASON`: why a bugcheck callback is called. Only
/// the values NK acts on are named.
pub const KB_CALLBACK_RESERVED1: u32 = 1;
pub const KB_CALLBACK_TRIAGE_DUMP_DATA: u32 = 7;

/// `KBUGCHECK_BUFFER_DUMP_STATE`: a callback record's `State`.
pub const BUFFER_EMPTY: u8 = 0;
pub const BUFFER_INSERTED: u8 = 1;
pub const BUFFER_FINISHED: u8 = 3;
pub const BUFFER_INCOMPLETE: u8 = 4;

/// `KBUGCHECK_CALLBACK_ROUTINE`: buffer, length.
pub type KBUGCHECK_CALLBACK_ROUTINE = unsafe extern "C" fn(*mut c_void, u32);

/// [`KBUGCHECK_CALLBACK_RECORD`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_kbugcheck_callback_record):
/// legacy bugcheck callback record registered with
/// `KeRegisterBugCheckCallback`.
#[repr(C)]
pub struct KBUGCHECK_CALLBACK_RECORD {
    pub Entry: LIST_ENTRY,
    pub CallbackRoutine: DriverFn<KBUGCHECK_CALLBACK_ROUTINE>,
    pub Buffer: *mut c_void,
    pub Length: u32,
    pub Component: *mut u8,
    pub Checksum: usize,
    pub State: u8,
}

/// `KBUGCHECK_REASON_CALLBACK_ROUTINE`: reason, record, data, length.
pub type KBUGCHECK_REASON_CALLBACK_ROUTINE =
    unsafe extern "C" fn(u32, *mut KBUGCHECK_REASON_CALLBACK_RECORD, *mut c_void, u32);

/// [`KBUGCHECK_REASON_CALLBACK_RECORD`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keregisterbugcheckreasoncallback):
/// the driver's memory, which `KeInitializeCallbackRecord` (in-line
/// code) marks empty and the kernel links into its list.
#[repr(C)]
pub struct KBUGCHECK_REASON_CALLBACK_RECORD {
    pub Entry: LIST_ENTRY,
    pub CallbackRoutine: DriverFn<KBUGCHECK_REASON_CALLBACK_ROUTINE>,
    pub Component: *mut u8,
    pub Checksum: usize,
    pub Reason: u32,
    pub State: u8,
}

/// `KBUGCHECK_TRIAGE_DUMP_DATA`: what a `KbCallbackTriageDumpData`
/// callback is shown, and where it leaves its array of memory ranges.
#[repr(C)]
pub struct KBUGCHECK_TRIAGE_DUMP_DATA {
    pub DataArray: *mut c_void,
    pub Flags: u32,
    pub MaxVirtMemSize: u32,
    pub BugCheckCode: u32,
    pub BugCheckParameter1: usize,
    pub BugCheckParameter2: usize,
    pub BugCheckParameter3: usize,
    pub BugCheckParameter4: usize,
}

/// [`CONFIGURATION_COMPONENT`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_configuration_component)
/// (`ntkrnlmp.x64.pdb`: `sizeof = 40`, `Class @ 0`, `Type @ 4`, `Key @ 16`).
#[repr(C)]
pub struct CONFIGURATION_COMPONENT {
    pub Class: u32,
    pub Type: u32,
    pub Flags: u32,
    pub Version: u16,
    pub Revision: u16,
    pub Key: u32,
    pub AffinityMask: u32,
    pub ConfigurationDataLength: u32,
    pub IdentifierLength: u32,
    pub Identifier: *mut u8,
}

/// [`CONFIGURATION_COMPONENT_DATA`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_configuration_component_data)
/// (`ntkrnlmp.x64.pdb`: `sizeof = 72`, `Parent @ 0`, `Child @ 8`, `Sibling @ 16`,
/// `ComponentEntry @ 24`, `ConfigurationData @ 64`).
#[repr(C)]
pub struct CONFIGURATION_COMPONENT_DATA {
    pub Parent: *mut CONFIGURATION_COMPONENT_DATA,
    pub Child: *mut CONFIGURATION_COMPONENT_DATA,
    pub Sibling: *mut CONFIGURATION_COMPONENT_DATA,
    pub ComponentEntry: CONFIGURATION_COMPONENT,
    pub ConfigurationData: *mut c_void,
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<CONFIGURATION_COMPONENT>() == 40);
    assert!(offset_of!(CONFIGURATION_COMPONENT, Class) == 0);
    assert!(offset_of!(CONFIGURATION_COMPONENT, Type) == 4);
    assert!(offset_of!(CONFIGURATION_COMPONENT, Key) == 16);
    assert!(offset_of!(CONFIGURATION_COMPONENT, Identifier) == 32);
    assert!(size_of::<CONFIGURATION_COMPONENT_DATA>() == 72);
    assert!(offset_of!(CONFIGURATION_COMPONENT_DATA, Parent) == 0);
    assert!(offset_of!(CONFIGURATION_COMPONENT_DATA, Child) == 8);
    assert!(offset_of!(CONFIGURATION_COMPONENT_DATA, Sibling) == 16);
    assert!(offset_of!(CONFIGURATION_COMPONENT_DATA, ComponentEntry) == 24);
    assert!(offset_of!(CONFIGURATION_COMPONENT_DATA, ConfigurationData) == 64);
    assert!(size_of::<KBUGCHECK_CALLBACK_RECORD>() == 0x40);
    assert!(offset_of!(KBUGCHECK_CALLBACK_RECORD, CallbackRoutine) == 0x10);
    assert!(offset_of!(KBUGCHECK_CALLBACK_RECORD, Buffer) == 0x18);
    assert!(offset_of!(KBUGCHECK_CALLBACK_RECORD, Length) == 0x20);
    assert!(offset_of!(KBUGCHECK_CALLBACK_RECORD, Component) == 0x28);
    assert!(offset_of!(KBUGCHECK_CALLBACK_RECORD, Checksum) == 0x30);
    assert!(offset_of!(KBUGCHECK_CALLBACK_RECORD, State) == 0x38);
    assert!(size_of::<KBUGCHECK_REASON_CALLBACK_RECORD>() == 0x30);
    assert!(offset_of!(KBUGCHECK_REASON_CALLBACK_RECORD, CallbackRoutine) == 0x10);
    assert!(offset_of!(KBUGCHECK_REASON_CALLBACK_RECORD, Component) == 0x18);
    assert!(offset_of!(KBUGCHECK_REASON_CALLBACK_RECORD, Checksum) == 0x20);
    assert!(offset_of!(KBUGCHECK_REASON_CALLBACK_RECORD, Reason) == 0x28);
    assert!(offset_of!(KBUGCHECK_REASON_CALLBACK_RECORD, State) == 0x2C);
    assert!(size_of::<KBUGCHECK_TRIAGE_DUMP_DATA>() == 0x38);
    assert!(offset_of!(KBUGCHECK_TRIAGE_DUMP_DATA, MaxVirtMemSize) == 0x0C);
    assert!(offset_of!(KBUGCHECK_TRIAGE_DUMP_DATA, BugCheckCode) == 0x10);
    assert!(offset_of!(KBUGCHECK_TRIAGE_DUMP_DATA, BugCheckParameter1) == 0x18);
};
