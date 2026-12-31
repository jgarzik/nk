//! Tests of kernel APCs. No Microsoft binary on a boot path queues one
//! yet, so these are NK's own: the order of delivery, what holds it
//! back, and the wait it interrupts.

use crate::executive::pushlock::{PassiveRank, PushLock};
use crate::kcore::{apc, thread};
use crate::lib::bootinfo::BootInfo;
use crate::test::{Group, Report};
use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};
use nk_ntabi::ke::{KAPC, PKNORMAL_ROUTINE};

pub(super) static GROUP: Group = Group {
    names: &[
        "ke.apc.order",
        "ke.apc.critical",
        "ke.apc.irql",
        "ke.apc.wait",
        "ke.apc.thread",
        "ke.apc.remove",
        "ke.apc.disabled",
    ],
    run,
    manual: false,
};

pub(super) static GROUPS: &[&Group] = &[&GROUP];

static RANK_APC_LOCK: PushLock<u32> = PushLock::ranked(PassiveRank::AddressSpace, 0);
static RANK_APC_RAN: AtomicU32 = AtomicU32::new(0);

/// # Safety
/// Invoked by NK's APC dispatcher with valid KAPC and argument pointers.
unsafe extern "C" fn rank_apc_kernel(
    _apc: *mut KAPC,
    _normal_routine: *mut crate::kcore::seh::DriverFn<PKNORMAL_ROUTINE>,
    _normal_context: *mut *mut c_void,
    _arg1: *mut *mut c_void,
    _arg2: *mut *mut c_void,
) {
}

/// # Safety
/// Invoked by NK's APC dispatcher at `PASSIVE_LEVEL` after `rank_apc_kernel`.
unsafe extern "C" fn rank_apc_normal(
    _context: *mut c_void,
    _arg1: *mut c_void,
    _arg2: *mut c_void,
) {
    // Re-acquiring the exact ranked `PushLock` that was just dropped proves
    // `leave_rank()` ran BEFORE `KeLeaveCriticalRegion()` delivered this APC.
    let mut g = RANK_APC_LOCK.lock();
    *g += 1;
    RANK_APC_RAN.store(*g, Ordering::Release);
}

/// Special kernel APC kernel routine: records whether `AddressSpace`-rank
/// `PushLock` was still held when the special kernel APC ran.
///
/// # Safety
/// Invoked by NK's APC dispatcher with valid KAPC and argument pointers.
unsafe extern "C" fn rank_special_apc_kernel(
    _apc: *mut KAPC,
    _normal_routine: *mut crate::kcore::seh::DriverFn<PKNORMAL_ROUTINE>,
    _normal_context: *mut *mut c_void,
    _arg1: *mut *mut c_void,
    _arg2: *mut *mut c_void,
) {
    let max_rank = thread::passive_ranks_max_rank();
    RANK_APC_RAN.store(1 + u32::from(max_rank), Ordering::Release);
}

/// Regression test: dropping a ranked `PushLock` while a normal kernel APC is
/// pending must remove its rank before leaving the region, and holding an
/// `AddressSpace`-or-higher `PushLock` must defer special kernel APCs (such as
/// `IopCompleteRequest`) until drop so a special APC cannot preempt and copy to
/// user memory while `AddressSpace`/`HandleTable` is held.
fn pushlock_apc_rank_test() -> Result<(), &'static str> {
    let me = thread::CurrentThread::current().ptr();
    RANK_APC_RAN.store(0, Ordering::Release);
    *RANK_APC_LOCK.lock() = 0;
    let mut apc_obj = core::mem::MaybeUninit::<KAPC>::zeroed();
    // SAFETY: `apc_obj` stays live on the stack until the APC executes inside
    // `drop(guard)` below; `me` is the live current thread.
    unsafe {
        crate::kcore::exports::KeInitializeApc(
            apc_obj.as_mut_ptr(),
            me,
            0,
            Some(rank_apc_kernel),
            None,
            Some(rank_apc_normal),
            0,
            core::ptr::null_mut(),
        );
    }
    {
        let _guard = RANK_APC_LOCK.lock();
        // SAFETY: `apc_obj` was initialized above and stays live through `_guard` drop.
        let queued = unsafe {
            crate::kcore::exports::KeInsertQueueApc(
                apc_obj.as_mut_ptr(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                0,
            )
        };
        if queued == 0 {
            return Err("KeInsertQueueApc failed in pushlock_apc_rank_test");
        }
        // Normal APC must stay held back while inside `PushLock`'s region.
        if RANK_APC_RAN.load(Ordering::Acquire) != 0 {
            return Err("normal APC ran before PushLock was released");
        }
    }
    if RANK_APC_RAN.load(Ordering::Acquire) != 1 {
        return Err("normal APC did not run and re-acquire PushLock on drop");
    }
    // Special kernel APC (`NormalRoutine == None`, like `IopCompleteRequest`)
    // must be held back while holding an `AddressSpace`-or-higher `PushLock`,
    // then delivered on drop with `passive_ranks_max_rank() < AddressSpace`.
    RANK_APC_RAN.store(0, Ordering::Release);
    let mut special_apc = core::mem::MaybeUninit::<KAPC>::zeroed();
    // SAFETY: `special_apc` stays live on the stack until delivered on `_guard` drop.
    unsafe {
        crate::kcore::exports::KeInitializeApc(
            special_apc.as_mut_ptr(),
            me,
            0,
            Some(rank_special_apc_kernel),
            None,
            None,
            0,
            core::ptr::null_mut(),
        );
    }
    {
        let _guard = RANK_APC_LOCK.lock();
        // SAFETY: `special_apc` was initialized above and stays live through `_guard` drop.
        let queued = unsafe {
            crate::kcore::exports::KeInsertQueueApc(
                special_apc.as_mut_ptr(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                0,
            )
        };
        if queued == 0 {
            return Err("KeInsertQueueApc(special) failed in pushlock_apc_rank_test");
        }
        if RANK_APC_RAN.load(Ordering::Acquire) != 0 {
            return Err("special kernel APC preempted AddressSpace-rank PushLock");
        }
    }
    let observed = RANK_APC_RAN.load(Ordering::Acquire);
    if observed == 0 {
        return Err("special kernel APC did not run after AddressSpace-rank PushLock drop");
    }
    if observed > PassiveRank::AddressSpace as u32 {
        return Err("special kernel APC saw AddressSpace-or-higher passive rank still held");
    }
    Ok(())
}

fn run(r: &mut Report, _: &BootInfo) {
    r.check("ke.apc.order", apc::order_test);
    r.check("ke.apc.critical", || {
        apc::critical_test()?;
        pushlock_apc_rank_test()
    });
    r.check("ke.apc.irql", apc::irql_test);
    match apc::wait_test() {
        Ok(n) => r.ok_with("ke.apc.wait", format_args!("APCs run in a wait: {n}")),
        Err(why) => r.fail("ke.apc.wait", format_args!("{why}")),
    }
    r.check("ke.apc.thread", apc::thread_test);
    r.check("ke.apc.remove", apc::remove_test);
    r.check("ke.apc.disabled", apc::disabled_test);
}
