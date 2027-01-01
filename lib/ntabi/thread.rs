//! The thread object (`KTHREAD` inside `ETHREAD`).
//!
//! Drivers built with the public headers treat a thread as opaque: they
//! get its address from the processor control region and pass it back.
//! Microsoft's own drivers are built with private headers and read some
//! fields directly, so NK keeps what it maintains at Windows' offsets.
//! The x86-64 offsets are checked against Windows 10 19041/19045 public PDB
//! symbols (`lib/ntabi/pdb.rs`). On arm64, where no Microsoft binary
//! is available to read them, NK uses the same numbers.
//!
//! Only the fields NK maintains are named.

use crate::field::Prefix;

/// Size of `ETHREAD`, which begins with the `KTHREAD`.
pub const ETHREAD_SIZE: usize = 0x898;
/// Size of `KTHREAD`.
pub const KTHREAD_SIZE: usize = 0x430;

/// Marker type for the opaque Windows `ETHREAD` / `KTHREAD` prefix at offset 0
/// of NK's `Thread` object.
pub enum ETHREAD {}

impl Prefix for ETHREAD {
    const SIZE: usize = ETHREAD_SIZE;
}

/// `KTHREAD.Header.Type` of a thread: `ThreadObject`.
pub const THREAD_OBJECT: u8 = 6;
/// The built-in wait block used for the thread's timer.
pub const TIMER_WAIT_BLOCK: usize = 3;

/// `MiscFlags.SystemAffinityActive`: the thread's affinity is one set
/// with `KeSetSystemGroupAffinityThread`, not its own
/// ([`USER_AFFINITY`]).
pub const MISC_FLAG_SYSTEM_AFFINITY_ACTIVE: u32 = 1 << 3;
/// `MiscFlags.Alertable`: the thread is in a wait an alert may end.
pub const MISC_FLAG_ALERTABLE: u32 = 1 << 4;
/// `MiscFlags.SystemThread`: a thread of the kernel's, not a user
/// process's (`IoIsSystemThread`).
pub const MISC_FLAG_SYSTEM_THREAD: u32 = 1 << 10;
/// `MiscFlags.ApcQueueable`: APCs may be queued to the thread; cleared
/// as it ends.
pub const MISC_FLAG_APC_QUEUEABLE: u32 = 1 << 14;

/// `CrossThreadFlags.ThreadIoPriority`: bits 9 to 11.
pub const THREAD_IO_PRIORITY_SHIFT: u32 = 9;
/// `CrossThreadFlags.ThreadPagePriority`: bits 12 to 14.
pub const THREAD_PAGE_PRIORITY_SHIFT: u32 = 12;
/// `CrossThreadFlags.ActiveImpersonationInfo`.
pub const ACTIVE_IMPERSONATION_INFO: u32 = 1 << 3;
/// `CrossThreadFlags.HardErrorsAreDisabled`: the thread asked for no
/// hard-error message (`IoSetThreadHardErrorMode`).
pub const HARD_ERRORS_ARE_DISABLED: u32 = 1 << 4;
/// `CrossThreadFlags.CopyTokenOnOpen`: opening the token the thread
/// impersonates hands out a copy of it.
pub const COPY_TOKEN_ON_OPEN: u32 = 1 << 8;

/// Typed offset tokens for the `ETHREAD` / `KTHREAD` prefix fields NK
/// maintains. Every token's offset and byte size is checked against Windows 10
/// 19041/19045 public PDB symbols (`lib/ntabi/pdb.rs`).
pub mod field {
    use super::ETHREAD;
    use crate::field::Field;
    use crate::ke::{DISPATCHER_HEADER, KAPC, KAPC_STATE, KEVENT, KTIMER, KWAIT_BLOCK, LIST_ENTRY};
    use crate::user::CLIENT_ID;
    use core::ffi::c_void;
    use core::sync::atomic::{
        AtomicI16, AtomicPtr, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize,
    };

    /// `KTHREAD.Header`: dispatcher header at offset 0.
    pub const HEADER: Field<ETHREAD, DISPATCHER_HEADER> = Field::at(0x0);
    /// `KTHREAD.InitialStack`: the top of the kernel stack.
    pub const INITIAL_STACK: Field<ETHREAD, u64> = Field::at(0x28);
    /// `KTHREAD.StackLimit`: the lowest address of the kernel stack.
    pub const STACK_LIMIT: Field<ETHREAD, u64> = Field::at(0x30);
    /// `KTHREAD.StackBase`: the top of the kernel stack.
    pub const STACK_BASE: Field<ETHREAD, u64> = Field::at(0x38);
    /// `KTHREAD.KernelStack`: the saved stack pointer of a thread that is not
    /// running.
    pub const KERNEL_STACK: Field<ETHREAD, u64> = Field::at(0x58);
    /// `KTHREAD.StateSaveArea`: pointer to the thread's 64-byte-aligned XSAVE/FXSAVE area.
    pub const STATE_SAVE_AREA: Field<ETHREAD, *mut u8> = Field::at(0x60);
    /// `KTHREAD.SchedulingGroup`: the CPU-rate group the thread runs in.
    pub const SCHEDULING_GROUP: Field<ETHREAD, *mut c_void> = Field::at(0x68);
    /// `KTHREAD.Running`: one byte, non-zero while a processor is on this thread's stack.
    pub const RUNNING: Field<ETHREAD, AtomicU8> = Field::at(0x71);
    /// `KTHREAD.Alerted`: two bytes, one per processor mode (kernel, then user).
    pub const ALERTED: Field<ETHREAD, [AtomicU8; 2]> = Field::at(0x72);
    /// `KTHREAD.MiscFlags`: 32 bits of thread flags.
    pub const MISC_FLAGS: Field<ETHREAD, AtomicU32> = Field::at(0x74);
    /// `KTHREAD.SystemCallNumber`: active NT system call index.
    pub const SYSTEM_CALL_NUMBER: Field<ETHREAD, u32> = Field::at(0x80);
    /// `KTHREAD.FirstArgument`: first argument of the active system call.
    pub const FIRST_ARGUMENT: Field<ETHREAD, u64> = Field::at(0x88);
    /// `KTHREAD.TrapFrame`: pointer to the thread's active `KTRAP_FRAME` on its kernel stack.
    pub const TRAP_FRAME: Field<ETHREAD, u64> = Field::at(0x90);
    /// `KTHREAD.ApcState`: the thread's `KAPC_STATE` for the process it is in.
    pub const APC_STATE: Field<ETHREAD, KAPC_STATE> = Field::at(0x98);
    /// `KTHREAD.ApcState.Process`: the process whose address space the thread is in.
    pub const APC_STATE_PROCESS: Field<ETHREAD, AtomicPtr<c_void>> = Field::at(0xB8);
    /// `KTHREAD.Priority`: the current priority, one signed byte.
    pub const PRIORITY: Field<ETHREAD, AtomicU8> = Field::at(0xC3);
    /// `KTHREAD.UserIdealProcessor`: the user ideal processor.
    pub const USER_IDEAL_PROCESSOR: Field<ETHREAD, AtomicU32> = Field::at(0xC4);
    /// `KTHREAD.WaitStatus`: what the thread's last wait returned.
    pub const WAIT_STATUS: Field<ETHREAD, u64> = Field::at(0xC8);
    /// `KTHREAD.WaitListEntry`: links the thread into a ready queue.
    pub const WAIT_LIST_ENTRY: Field<ETHREAD, LIST_ENTRY> = Field::at(0xD8);
    /// `KTHREAD.Teb`: user-mode address of the thread's `TEB` (null for system threads).
    pub const TEB: Field<ETHREAD, AtomicU64> = Field::at(0xF0);
    /// `KTHREAD.Timer`: the thread's own `KTIMER`, for waits with a time limit.
    pub const TIMER: Field<ETHREAD, KTIMER> = Field::at(0x100);
    /// `KTHREAD.WaitBlock`: four built-in `KWAIT_BLOCK`s.
    pub const WAIT_BLOCK: Field<ETHREAD, [KWAIT_BLOCK; 4]> = Field::at(0x140);
    /// `KTHREAD.State`: one byte, a `KTHREAD_STATE`.
    pub const STATE: Field<ETHREAD, AtomicU8> = Field::at(0x184);
    /// `KTHREAD.WaitIrql`: the IRQL the thread's current or last wait was entered at.
    pub const WAIT_IRQL: Field<ETHREAD, u8> = Field::at(0x186);
    /// `KTHREAD.WaitMode`: the processor mode of the thread's alertable wait, one signed byte.
    pub const WAIT_MODE: Field<ETHREAD, i8> = Field::at(0x187);
    /// `KTHREAD.Win32Thread`: pointer to `win32k` per-thread state (`W32THREAD`).
    pub const WIN32_THREAD: Field<ETHREAD, AtomicPtr<c_void>> = Field::at(0x1C8);
    /// `KTHREAD.KernelApcDisable`: 16 bits, negative while in a critical region or holding a mutex.
    pub const KERNEL_APC_DISABLE: Field<ETHREAD, AtomicI16> = Field::at(0x1E4);
    /// `KTHREAD.SpecialApcDisable`: 16 bits, negative while in a guarded region.
    pub const SPECIAL_APC_DISABLE: Field<ETHREAD, AtomicI16> = Field::at(0x1E6);
    /// `KTHREAD.NextProcessor`: the processor whose ready queue the thread uses.
    pub const NEXT_PROCESSOR: Field<ETHREAD, AtomicU32> = Field::at(0x218);
    /// `KTHREAD.Process`: the process the thread belongs to.
    pub const PROCESS: Field<ETHREAD, AtomicPtr<c_void>> = Field::at(0x220);
    /// `KTHREAD.UserAffinity.Mask`: the thread's own affinity mask (first 8 bytes of `GROUP_AFFINITY`).
    pub const USER_AFFINITY: Field<ETHREAD, AtomicU64> = Field::at(0x228);
    /// `KTHREAD.UserAffinity.Group`: the thread's own processor group (bytes `8..10` of `GROUP_AFFINITY`).
    pub const USER_AFFINITY_GROUP: Field<ETHREAD, AtomicU16> = Field::at(0x230);
    /// `KTHREAD.PreviousMode`: one signed byte (`0` = `KernelMode`, `1` = `UserMode`).
    pub const PREVIOUS_MODE: Field<ETHREAD, i8> = Field::at(0x232);
    /// `KTHREAD.BasePriority`: one signed byte.
    pub const BASE_PRIORITY: Field<ETHREAD, AtomicU8> = Field::at(0x233);
    /// `KTHREAD.PriorityDecrement`: remaining dynamic priority boost above `BasePriority`.
    pub const PRIORITY_DECREMENT: Field<ETHREAD, AtomicU8> = Field::at(0x234);
    /// `KTHREAD.Affinity.Mask`: the processors the thread may run on (first 8 bytes of `GROUP_AFFINITY`).
    pub const AFFINITY: Field<ETHREAD, AtomicU64> = Field::at(0x240);
    /// `KTHREAD.Affinity.Group`: the processor group the thread may run in (bytes `8..10` of `GROUP_AFFINITY`).
    pub const AFFINITY_GROUP: Field<ETHREAD, AtomicU16> = Field::at(0x248);
    /// `KTHREAD.ApcStateIndex`: one byte (`0` in own process, `1` while attached).
    pub const APC_STATE_INDEX: Field<ETHREAD, AtomicU8> = Field::at(0x24A);
    /// `KTHREAD.IdealProcessor`: the processor the thread is placed on by preference.
    pub const IDEAL_PROCESSOR: Field<ETHREAD, AtomicU32> = Field::at(0x24C);
    /// `KTHREAD.SavedApcState`: own process's `KAPC_STATE` while attached to another.
    pub const SAVED_APC_STATE: Field<ETHREAD, KAPC_STATE> = Field::at(0x258);
    /// `KTHREAD.Saturation`: one signed byte (`1`, `0`, or `-1`).
    pub const SATURATION: Field<ETHREAD, i8> = Field::at(0x285);
    /// `KTHREAD.QueueListEntry`: the thread's place among those of the `KQUEUE` it serves.
    pub const QUEUE_LIST_ENTRY: Field<ETHREAD, LIST_ENTRY> = Field::at(0x208);
    /// `KTHREAD.SchedulerApc`: the APC in which the thread waits while suspended. Its
    /// last bytes, past `Inserted`, are other fields.
    pub const SCHEDULER_APC: Field<ETHREAD, KAPC> = Field::at(0x288);
    /// `KTHREAD.SuspendEvent`: what the suspended thread waits for.
    pub const SUSPEND_EVENT: Field<ETHREAD, KEVENT> = Field::at(0x2E0);
    /// `KTHREAD.CallbackNestingLevel`: current `KeUserModeCallback` nesting depth.
    pub const CALLBACK_NESTING_LEVEL: Field<ETHREAD, u8> = Field::at(0x2DB);
    /// `KTHREAD.MutantListHead`: the mutexes the thread holds.
    pub const MUTANT_LIST_HEAD: Field<ETHREAD, LIST_ENTRY> = Field::at(0x308);
    /// `ETHREAD.CreateTime`: when the thread was created, a `FILETIME`.
    pub const CREATE_TIME: Field<ETHREAD, i64> = Field::at(0x430);
    /// `ETHREAD.StartAddress`: initial thread start address.
    pub const START_ADDRESS: Field<ETHREAD, u64> = Field::at(0x450);
    /// `ETHREAD.Cid`: `CLIENT_ID` (`UniqueProcess`, `UniqueThread`).
    pub const CID: Field<ETHREAD, CLIENT_ID> = Field::at(0x478);
    /// `ETHREAD.ClientSecurity`: impersonation token + level (`PS_CLIENT_SECURITY_CONTEXT`).
    pub const CLIENT_SECURITY: Field<ETHREAD, AtomicUsize> = Field::at(0x4A8);
    /// `ETHREAD.TopLevelIrp`: top-level IRP or `FSRTL_*_TOP_LEVEL_IRP` sentinel.
    pub const TOP_LEVEL_IRP: Field<ETHREAD, AtomicUsize> = Field::at(0x4C0);
    /// `ETHREAD.DeviceToVerify`: device pointer requested for verification.
    pub const DEVICE_TO_VERIFY: Field<ETHREAD, AtomicPtr<c_void>> = Field::at(0x4C8);
    /// `ETHREAD.CrossThreadFlags`: 32 bits of cross-thread flags.
    pub const CROSS_THREAD_FLAGS: Field<ETHREAD, AtomicU32> = Field::at(0x510);
    /// `ETHREAD.CacheManagerActive`: non-zero while flushing a section for Cc.
    pub const CACHE_MANAGER_ACTIVE: Field<ETHREAD, u8> = Field::at(0x51C);
    /// `ETHREAD.DisablePageFaultClustering`: non-zero while page-fault clustering is disabled.
    pub const DISABLE_PAGE_FAULT_CLUSTERING: Field<ETHREAD, u8> = Field::at(0x51D);
    /// `ETHREAD.IoBoostCount`: current I/O priority boost nesting count.
    pub const IO_BOOST_COUNT: Field<ETHREAD, AtomicU32> = Field::at(0x550);
    /// `ETHREAD.IoQoSBoostCount`: current I/O quality-of-service boost nesting count.
    pub const IO_QOS_BOOST_COUNT: Field<ETHREAD, AtomicU32> = Field::at(0x554);
    /// `ETHREAD.ActivityId`: pointer to the active ETW/I/O activity GUID, or null.
    pub const ACTIVITY_ID: Field<ETHREAD, AtomicPtr<c_void>> = Field::at(0x5A0);
    /// `ETHREAD.Silo`: attached silo pointer or `silo::THREAD_NOT_ATTACHED`.
    pub const SILO: Field<ETHREAD, AtomicUsize> = Field::at(0x608);
}

/// `ETHREAD.TopLevelIrp` byte offset.
pub const TOP_LEVEL_IRP: usize = field::TOP_LEVEL_IRP.offset();
/// `ETHREAD.DeviceToVerify` byte offset.
pub const DEVICE_TO_VERIFY: usize = field::DEVICE_TO_VERIFY.offset();
/// `ETHREAD.CacheManagerActive` byte offset.
pub const CACHE_MANAGER_ACTIVE: usize = field::CACHE_MANAGER_ACTIVE.offset();
/// `ETHREAD.DisablePageFaultClustering` byte offset.
pub const DISABLE_PAGE_FAULT_CLUSTERING: usize = field::DISABLE_PAGE_FAULT_CLUSTERING.offset();
/// `ETHREAD.IoBoostCount` byte offset.
pub const IO_BOOST_COUNT: usize = field::IO_BOOST_COUNT.offset();
/// `ETHREAD.IoQoSBoostCount` byte offset.
pub const IO_QOS_BOOST_COUNT: usize = field::IO_QOS_BOOST_COUNT.offset();
/// `ETHREAD.ActivityId` byte offset.
pub const ACTIVITY_ID: usize = field::ACTIVITY_ID.offset();
/// `KTHREAD.InitialStack` byte offset.
pub const INITIAL_STACK: usize = field::INITIAL_STACK.offset();
/// `KTHREAD.StackLimit` byte offset.
pub const STACK_LIMIT: usize = field::STACK_LIMIT.offset();
/// `KTHREAD.StackBase` byte offset.
pub const STACK_BASE: usize = field::STACK_BASE.offset();
/// `KTHREAD.KernelStack` byte offset.
pub const KERNEL_STACK: usize = field::KERNEL_STACK.offset();
/// `KTHREAD.StateSaveArea` byte offset.
pub const STATE_SAVE_AREA: usize = field::STATE_SAVE_AREA.offset();
/// `KTHREAD.SystemCallNumber` byte offset.
pub const SYSTEM_CALL_NUMBER: usize = field::SYSTEM_CALL_NUMBER.offset();
/// `KTHREAD.FirstArgument` byte offset.
pub const FIRST_ARGUMENT: usize = field::FIRST_ARGUMENT.offset();
/// `KTHREAD.TrapFrame` byte offset.
pub const TRAP_FRAME: usize = field::TRAP_FRAME.offset();
/// `KTHREAD.QueueListEntry`.
pub const QUEUE_LIST_ENTRY: usize = field::QUEUE_LIST_ENTRY.offset();
/// `ETHREAD.CreateTime`.
pub const CREATE_TIME: usize = field::CREATE_TIME.offset();
/// `KTHREAD.SchedulerApc`.
pub const SCHEDULER_APC: usize = field::SCHEDULER_APC.offset();
/// `KTHREAD.SuspendEvent`.
pub const SUSPEND_EVENT: usize = field::SUSPEND_EVENT.offset();
/// `KTHREAD.Teb` byte offset.
pub const TEB: usize = field::TEB.offset();
/// `KTHREAD.Running` byte offset.
pub const RUNNING: usize = field::RUNNING.offset();
/// `KTHREAD.Alerted` byte offset.
pub const ALERTED: usize = field::ALERTED.offset();
/// `KTHREAD.MiscFlags` byte offset.
pub const MISC_FLAGS: usize = field::MISC_FLAGS.offset();
/// `KTHREAD.ApcState` byte offset.
pub const APC_STATE: usize = field::APC_STATE.offset();
/// `KTHREAD.SavedApcState` byte offset.
pub const SAVED_APC_STATE: usize = field::SAVED_APC_STATE.offset();
/// `KTHREAD.ApcStateIndex` byte offset.
pub const APC_STATE_INDEX: usize = field::APC_STATE_INDEX.offset();
/// `KTHREAD.WaitIrql` byte offset.
pub const WAIT_IRQL: usize = field::WAIT_IRQL.offset();
/// `KTHREAD.SpecialApcDisable` byte offset.
pub const SPECIAL_APC_DISABLE: usize = field::SPECIAL_APC_DISABLE.offset();
/// `KTHREAD.WaitMode` byte offset.
pub const WAIT_MODE: usize = field::WAIT_MODE.offset();
/// `KTHREAD.Priority` byte offset.
pub const PRIORITY: usize = field::PRIORITY.offset();
/// `KTHREAD.SchedulingGroup` byte offset.
pub const SCHEDULING_GROUP: usize = field::SCHEDULING_GROUP.offset();
/// `KTHREAD.Win32Thread` byte offset.
pub const WIN32_THREAD: usize = field::WIN32_THREAD.offset();
/// `KTHREAD.CallbackNestingLevel` byte offset.
pub const CALLBACK_NESTING_LEVEL: usize = field::CALLBACK_NESTING_LEVEL.offset();
/// `KTHREAD.WaitListEntry` byte offset.
pub const WAIT_LIST_ENTRY: usize = field::WAIT_LIST_ENTRY.offset();
/// `KTHREAD.State` byte offset.
pub const STATE: usize = field::STATE.offset();
/// `KTHREAD.NextProcessor` byte offset.
pub const NEXT_PROCESSOR: usize = field::NEXT_PROCESSOR.offset();
/// `KTHREAD.PreviousMode` byte offset.
pub const PREVIOUS_MODE: usize = field::PREVIOUS_MODE.offset();
/// `KTHREAD.BasePriority` byte offset.
pub const BASE_PRIORITY: usize = field::BASE_PRIORITY.offset();
/// `KTHREAD.PriorityDecrement` byte offset.
pub const PRIORITY_DECREMENT: usize = field::PRIORITY_DECREMENT.offset();
/// `KTHREAD.Saturation` byte offset.
pub const SATURATION: usize = field::SATURATION.offset();
/// `ETHREAD.ClientSecurity` byte offset.
pub const CLIENT_SECURITY: usize = field::CLIENT_SECURITY.offset();
/// `ETHREAD.CrossThreadFlags` byte offset.
pub const CROSS_THREAD_FLAGS: usize = field::CROSS_THREAD_FLAGS.offset();
/// `KTHREAD.Timer` byte offset.
pub const TIMER: usize = field::TIMER.offset();
/// `KTHREAD.WaitBlock` byte offset.
pub const WAIT_BLOCK: usize = field::WAIT_BLOCK.offset();
/// `KTHREAD.WaitStatus` byte offset.
pub const WAIT_STATUS: usize = field::WAIT_STATUS.offset();
/// `KTHREAD.KernelApcDisable` byte offset.
pub const KERNEL_APC_DISABLE: usize = field::KERNEL_APC_DISABLE.offset();
/// `KTHREAD.MutantListHead` byte offset.
pub const MUTANT_LIST_HEAD: usize = field::MUTANT_LIST_HEAD.offset();
/// `KTHREAD.Affinity` byte offset.
pub const AFFINITY: usize = field::AFFINITY.offset();
/// `KTHREAD.IdealProcessor` byte offset.
pub const IDEAL_PROCESSOR: usize = field::IDEAL_PROCESSOR.offset();
/// `KTHREAD.UserAffinity` byte offset.
pub const USER_AFFINITY: usize = field::USER_AFFINITY.offset();
/// `KTHREAD.UserIdealProcessor` byte offset.
pub const USER_IDEAL_PROCESSOR: usize = field::USER_IDEAL_PROCESSOR.offset();
/// `ETHREAD.StartAddress` byte offset.
pub const START_ADDRESS: usize = field::START_ADDRESS.offset();
/// `KTHREAD.ApcState.Process` byte offset.
pub const APC_STATE_PROCESS: usize = field::APC_STATE_PROCESS.offset();
/// `KTHREAD.Process` byte offset.
pub const PROCESS: usize = field::PROCESS.offset();
/// `ETHREAD.Silo` byte offset.
pub const SILO: usize = field::SILO.offset();
/// `ETHREAD.Cid` byte offset.
pub const CID: usize = field::CID.offset();

/// `KTHREAD_STATE`.
pub mod state {
    pub const INITIALIZED: u8 = 0;
    pub const READY: u8 = 1;
    pub const RUNNING: u8 = 2;
    pub const TERMINATED: u8 = 4;
    pub const WAITING: u8 = 5;
}
