//! Keyed events (`KEYED_EVENT_TYPE`): where two threads meet at a key.
//!
//! `crate::lib::object::keyed` says who meets whom. Every thread that stands in
//! line brings an event of its own, which the one it is met by signals, so a
//! handle closed in the meantime takes nobody's wait away.

use super::handle::PendingHandle;
use super::object::{self, ObRef};
use super::{handle, named};
use crate::kcore::spinlock::Rank;
use crate::kcore::{Event, EventKind, SpinLock};
use crate::lib::object::keyed::{Came, Key, Line, Side};
use crate::memory::pool::PoolArc;
use crate::syscall::capture::{CapturedObjectAttributes, Requestor};
use alloc::boxed::Box;
use core::pin::Pin;
use nk_ntabi::ob::Handle;
use nk_ntabi::status::*;

const TAG_KEYED_EVENT: u32 = u32::from_le_bytes(*b"KeyE");

/// Body of a `KEYED_EVENT_TYPE` object.
pub(crate) struct KeyedEvent {
    line: SpinLock<Line<PoolArc<Pin<Box<Event>>>>>,
}

// SAFETY: a `KEYED_EVENT_TYPE` body is a `KeyedEvent` before it is published.
unsafe impl object::TypedBody for KeyedEvent {
    const TYPE: &'static object::ObjectType = &object::KEYED_EVENT_TYPE;
}

// SAFETY: a `KeyedEvent` is NK's own, and all of it is behind its lock.
unsafe impl object::SafeBody for KeyedEvent {}

crate::define_right!(KeyedEvent =>
    struct KeyedEventWait = 0x0001;
    struct KeyedEventWake = 0x0002;
);

/// The keyed event of whoever gives no handle: a critical section whose
/// process has no memory for an event of its own.
static OUT_OF_MEMORY: crate::lib::kcore::BootOnce<ObRef<KeyedEvent>> =
    crate::lib::kcore::BootOnce::new();
const OUT_OF_MEMORY_NAME: &str = "\\KernelObjects\\CritSecOutOfMemoryEvent";
const OUT_OF_MEMORY_SDDL: &str = "O:BAG:SYD:(A;;0x20003;;;WD)(A;;0xF0003;;;BA)(A;;0xF0003;;;SY)";

impl KeyedEvent {
    fn make(name: Option<&[u16]>) -> Option<ObRef<Self>> {
        let body = object::InitValue(Self {
            line: SpinLock::new(Rank::TableLeaf, Line::new()),
        });
        match name {
            Some(name) => object::create_named_in_place(name, body),
            None => object::create_in_place(body),
        }
    }

    /// Meet a thread of the other side at `key`, or wait for one to come.
    fn meet(
        &self,
        rq: &Requestor<'_>,
        side: Side,
        key: Key,
        alertable: bool,
        timeout: Option<i64>,
    ) -> NtResult {
        let mine = PoolArc::try_new(
            TAG_KEYED_EVENT,
            Event::try_boxed(EventKind::Synchronization, false)?,
        )?;
        let came = self.line.lock().come(side, key, PoolArc::clone(&mine));
        match came {
            Err(_) => Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES)),
            Ok(Came::Met(other)) => {
                other.as_ref().set();
                Ok(NtSuccess::SUCCESS)
            }
            Ok(Came::Stands(ticket)) => {
                let ended = mine.as_ref().wait_as(timeout, rq.mode(), alertable);
                // A thread that met this one as its time ran out has gone on
                // believing so.
                if ended != 0 && !self.line.lock().leave(ticket) {
                    return Ok(NtSuccess::SUCCESS);
                }
                NtSuccess::from_status(ended.cast_signed())
            }
        }
    }
}

/// Register `KEYED_EVENT_TYPE` with the object manager.
pub(crate) fn register_object_type() {
    // SAFETY: called once in early boot, before any object of the type.
    unsafe { object::Kind::<KeyedEvent>::new().register(object::TypeProcedures::default()) };
}

/// Make the keyed event that goes without a handle, once there is a
/// namespace.
pub(super) fn init() -> Result<(), NtError> {
    let name = super::wide(OUT_OF_MEMORY_NAME);
    let event = KeyedEvent::make(Some(super::leaf(&name)))
        .ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
    let access = crate::lib::security::sddl::parse(OUT_OF_MEMORY_SDDL)
        .map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_SECURITY_DESCR))?;
    if !super::security::set_typed(&event, &access) {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    }
    match super::insert_kernel_named_typed(None, &name, event.clone(), true, false)? {
        super::Inserted::Created(named) => named.commit(),
        super::Inserted::Existing(_) => {
            return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_COLLISION));
        }
    }
    OUT_OF_MEMORY.init(event);
    Ok(())
}

/// `NtCreateKeyedEvent`.
pub(crate) fn create(
    rq: &Requestor<'_>,
    desired_access: u32,
    oa: Option<CapturedObjectAttributes>,
    flags: u32,
    publish: impl FnOnce(PendingHandle) -> Result<(), NtError>,
) -> NtResult {
    if flags != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4));
    }
    let existed = named::create(rq, desired_access, oa, KeyedEvent::make, publish)?;
    Ok(if existed {
        NtSuccess::OBJECT_NAME_EXISTS
    } else {
        NtSuccess::SUCCESS
    })
}

/// `NtOpenKeyedEvent`.
pub(crate) fn open(
    rq: &Requestor<'_>,
    desired_access: u32,
    oa: CapturedObjectAttributes,
) -> Result<PendingHandle, NtError> {
    named::open::<KeyedEvent>(rq, desired_access, oa)
}

/// `NtWaitForKeyedEvent` or `NtReleaseKeyedEvent`, as `side` says: meet a
/// thread of the other side at `key`. `timeout` is read once the key is
/// found good.
pub(super) fn meet(
    rq: &Requestor<'_>,
    event: Handle,
    side: Side,
    key: usize,
    alertable: bool,
    timeout: impl FnOnce() -> Result<Option<i64>, NtError>,
) -> NtResult {
    // The lowest bit is of no use to a caller, who gives an address.
    if key & 1 != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_1));
    }
    let timeout = timeout()?;
    let held = if event.is_null() {
        OUT_OF_MEMORY
            .try_get()
            .cloned()
            .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE))?
    } else {
        match side {
            Side::Waits => handle::lookup::<KeyedEvent, KeyedEventWait>(event, rq)?.into_inner(),
            Side::Releases => handle::lookup::<KeyedEvent, KeyedEventWake>(event, rq)?.into_inner(),
        }
    };
    let key = Key {
        place: crate::process::process::current_pid(),
        value: key,
    };
    held.meet(rq, side, key, alertable, timeout)
}
