//! Registrations with the power manager: for the value of a power
//! setting, and for the coalescing of I/O.
//!
//! Which settings have a value, and the bookkeeping of who is told, are
//! `crate::lib::power::setting`'s. The calls are made as Windows makes them:
//! from a worker thread, at `PASSIVE_LEVEL`, with nothing held.

use super::POWER;
pub(super) use crate::kcore::seh::{self, Guard};
pub(super) use crate::kcore::{self};
pub(super) use crate::object::object::Opaque;
use core::ffi::c_void;
pub(super) use nk_ntabi::ex::WORK_QUEUE_ITEM;
pub(super) use nk_ntabi::ke::{KEVENT, LIST_ENTRY};

/// The one work item that makes the calls owed: queued when a call
/// comes to be owed and no worker is making them (`Power::telling`).
pub(super) static WORKER: Opaque<WORK_QUEUE_ITEM> = Opaque::new(WORK_QUEUE_ITEM {
    List: LIST_ENTRY {
        Flink: core::ptr::null_mut(),
        Blink: core::ptr::null_mut(),
    },
    WorkerRoutine: crate::kcore::seh::DriverFn::some(tell),
    Parameter: core::ptr::null_mut(),
});

/// The worker's routine: make every call that is owed, oldest
/// registration first, each with the setting's GUID, its value and the
/// value's length, and the registration's context.
///
/// # Safety
/// Called as a work routine.
unsafe extern "C" fn tell(_: *mut c_void) {
    let thread = kcore::pcr::current_thread().addr();
    loop {
        let call = {
            let mut power = POWER.lock();
            let call = power.settings.next_call(thread);
            if call.is_none() {
                power.telling = false;
            }
            call
        };
        let Some(call) = call else {
            return;
        };
        if call.callback == 0 {
            crate::debug::bugcheck(format_args!(
                "a power setting callback was registered with no routine"
            ));
        }
        let (setting, value) = (call.setting, call.value);
        // SAFETY: the routine a driver registered, which stays
        // registered until this call has returned: unregistering waits
        // for it. The GUID and the value are this frame's copies. An
        // exception it lets out stops the system at the worker's base.
        unsafe {
            seh::call(
                call.callback,
                [
                    (&raw const setting).addr(),
                    (&raw const value).addr(),
                    value.len(),
                    call.context,
                ],
                &Guard::Nothing,
            );
        }
        let waiter = POWER.lock().settings.returned(call.handle);
        if let Some(waiter) = waiter {
            // SAFETY: the event in the frame of the thread that waits
            // to unregister, which stays until it is set.
            unsafe { kcore::wait::set_event_raw(waiter as *mut KEVENT, 0) };
        }
    }
}

/// A coalescing callback a driver registered.
pub(super) struct Coalescing {
    pub(super) handle: usize,
    #[cfg_attr(not(feature = "selftest"), allow(dead_code))]
    pub(super) callback: usize,
    #[cfg_attr(not(feature = "selftest"), allow(dead_code))]
    pub(super) client_owns_disk: bool,
    #[cfg_attr(not(feature = "selftest"), allow(dead_code))]
    pub(super) context: usize,
}

#[cfg(feature = "selftest")]
/// For the self-tests: how many registrations there are for power
/// settings, and the coalescing registration `handle` names: its
/// routine, whether its client owns the disk, and its context.
pub(crate) fn test_state(handle: *mut c_void) -> (usize, Option<(usize, bool, usize)>) {
    let power = POWER.lock();
    (
        power.settings.len(),
        power
            .coalescing
            .iter()
            .find(|registration| registration.handle == handle.addr())
            .map(|r| (r.callback, r.client_owns_disk, r.context)),
    )
}
