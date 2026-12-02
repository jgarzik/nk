//! `ExUuidCreate`: time-based UUIDs.
//! <https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-exuuidcreate>
//!
//! The layout and the choice of each UUID's time are `nk_ex::uuid`'s.
//! The kernel keeps what one boot's UUIDs share, under a lock
//! (`doc/LOCKING.md`): the time of the last one, the clock sequence and
//! the node.
//!
//! NK has no network card, so the node is not a card's address: it is
//! random, marked as such, and every call returns
//! `RPC_NT_UUID_LOCAL_ONLY`, the success status Windows gives without a
//! card.
//!
//! The clock sequence and node are made at the first call from what the
//! kernel has that differs between boots: the wall clock, the cycle
//! counter and the time since boot. That is little entropy, and none of
//! it secret; a locally unique UUID promises neither.

#![allow(non_snake_case)]

use crate::arch;
use crate::ke::{Rank, SpinLock, time};
use nk_ex::uuid::{self, RPC_NT_UUID_LOCAL_ONLY, Sequencer};
use nk_ntabi::ex::GUID;
use nk_ntabi::status::NTSTATUS;

/// What this boot's UUIDs share.
struct Identity {
    sequencer: Sequencer,
    node: [u8; 6],
}

static IDENTITY: SpinLock<Option<Identity>> = SpinLock::new(Rank::Uuid, None);

/// [`ExUuidCreate`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-exuuidcreate):
/// a new version-1 UUID, later in time than every one before it.
/// Always `RPC_NT_UUID_LOCAL_ONLY`: see the top of the file. Windows'
/// `STATUS_RETRY`, for a caller faster than its clock, is never
/// returned.
///
/// # Safety
/// `uuid` points to writable storage for a `GUID`.
pub unsafe extern "C" fn ExUuidCreate(uuid: *mut GUID) -> NTSTATUS {
    let now = uuid::timestamp(time::system_time());
    let (timestamp, sequence, node) = {
        let mut identity = IDENTITY.lock();
        let identity = identity.get_or_insert_with(|| {
            let (sequence, node) =
                uuid::identity([time::system_time(), arch::counter(), time::interrupt_time()]);
            Identity {
                sequencer: Sequencer::new(sequence),
                node,
            }
        });
        let (timestamp, sequence) = identity.sequencer.next(now);
        (timestamp, sequence, identity.node)
    };
    // SAFETY: per the contract; a `GUID` is these 16 bytes.
    unsafe {
        uuid.cast::<[u8; 16]>()
            .write_unaligned(uuid::version1(timestamp, sequence, node));
    }
    RPC_NT_UUID_LOCAL_ONLY as NTSTATUS
}

/// `NtAllocateUuids`: allocate a monotonic batch of UUID timestamps, range,
/// clock sequence, and 6-byte node seed (imported by `rpcrt4.dll`).
///
/// # Safety
/// Output pointers must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAllocateUuids(
    time_out: *mut i64,
    range_out: *mut u32,
    sequence_out: *mut u32,
    seed_out: *mut u8,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    let now = uuid::timestamp(time::system_time());
    let (timestamp, sequence, node) = {
        let mut identity = IDENTITY.lock();
        let identity = identity.get_or_insert_with(|| {
            let (sequence, node) =
                uuid::identity([time::system_time(), arch::counter(), time::interrupt_time()]);
            Identity {
                sequencer: Sequencer::new(sequence),
                node,
            }
        });
        let (timestamp, sequence) = identity.sequencer.next(now);
        (timestamp, sequence, identity.node)
    };
    if !time_out.is_null() {
        // SAFETY: per the contract; fault-protected for `UserMode`.
        if let Err(st) = unsafe { crate::svc::capture::write(time_out, timestamp as i64, mode) } {
            return st;
        }
    }
    if !range_out.is_null() {
        // SAFETY: per the contract.
        if let Err(st) = unsafe { crate::svc::capture::write(range_out, 1u32, mode) } {
            return st;
        }
    }
    if !sequence_out.is_null() {
        let res = {
            // SAFETY: per the contract.
            unsafe { crate::svc::capture::write(sequence_out, u32::from(sequence), mode) }
        };
        if let Err(st) = res {
            return st;
        }
    }
    if !seed_out.is_null() {
        // SAFETY: per the contract; `seed_out` is 6 bytes.
        if let Err(st) = unsafe { crate::svc::capture::copy_to_caller(seed_out, &node, mode) } {
            return st;
        }
    }
    nk_ntabi::status::STATUS_SUCCESS
}

/// `NtSetUuidSeed`: set the 6-byte node identifier used for subsequent
/// version-1 UUID allocations (`ExUuidCreate` / `NtAllocateUuids`).
/// Restricted to kernel mode, `LocalSystem`, and `NetworkService`
/// (`RpcEptMapper`).
///
/// # Safety
/// `seed` must satisfy `PreviousMode` and point to 6 readable bytes.
pub unsafe extern "C" fn NtSetUuidSeed(seed: *const u8) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    if crate::svc::capture::is_user(mode) {
        let mut ctx = nk_ntabi::se::SECURITY_SUBJECT_CONTEXT {
            ClientToken: core::ptr::null_mut(),
            ImpersonationLevel: 0,
            PrimaryToken: core::ptr::null_mut(),
            ProcessAuditId: core::ptr::null_mut(),
        };
        // SAFETY: valid local `SECURITY_SUBJECT_CONTEXT`.
        unsafe { crate::se::token::SeCaptureSubjectContext(&raw mut ctx) };
        let tok = if !ctx.ClientToken.is_null() {
            ctx.ClientToken
        } else {
            ctx.PrimaryToken
        };
        let auth_id = if !tok.is_null() && {
            // SAFETY: `SeCaptureSubjectContext` returned a live OB object pointer.
            let ty = unsafe { crate::ob::object::type_of(tok.cast()) };
            core::ptr::eq(ty, &raw const crate::ob::object::TOKEN_TYPE)
        } {
            // SAFETY: captured reference to a live `TOKEN_TYPE` body.
            unsafe { crate::se::token::authentication_id(tok.cast()) }
        } else {
            0
        };
        // SAFETY: balances `SeCaptureSubjectContext`.
        unsafe { crate::se::token::SeReleaseSubjectContext(&raw mut ctx) };
        const NETWORK_SERVICE_LUID: u64 = 0x3E4;
        if auth_id != nk_se::token::SYSTEM_LUID && auth_id != NETWORK_SERVICE_LUID {
            return nk_ntabi::status::STATUS_ACCESS_DENIED;
        }
    }
    if seed.is_null() {
        return nk_ntabi::status::STATUS_ACCESS_VIOLATION;
    }
    let mut node = [0u8; 6];
    // SAFETY: per the contract; fault-protected for `UserMode`.
    if let Err(st) = unsafe { crate::svc::capture::copy_from_caller(&mut node, seed, mode) } {
        return st;
    }
    let mut identity = IDENTITY.lock();
    let entry = identity.get_or_insert_with(|| {
        let (sequence, default_node) =
            uuid::identity([time::system_time(), arch::counter(), time::interrupt_time()]);
        Identity {
            sequencer: Sequencer::new(sequence),
            node: default_node,
        }
    });
    entry.node = node;
    nk_ntabi::status::STATUS_SUCCESS
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
mod embedded_tests {
    use super::*;

    use super::super::stress;
    use core::sync::atomic::{AtomicU64, Ordering};

    /// A UUID, and the parts the tests compare.
    fn create() -> (NTSTATUS, GUID) {
        let mut uuid = GUID {
            Data1: 0,
            Data2: 0,
            Data3: 0,
            Data4: [0; 8],
        };
        // SAFETY: storage for one `GUID`.
        let status = unsafe { ExUuidCreate(&raw mut uuid) };
        (status, uuid)
    }

    /// The 60-bit time of a version-1 UUID.
    fn time_of(uuid: &GUID) -> u64 {
        u64::from(uuid.Data3 & 0x0FFF) << 48 | u64::from(uuid.Data2) << 32 | u64::from(uuid.Data1)
    }

    /// Two UUIDs made one after the other: version 1, the RFC's variant, a
    /// node marked local with the status that says so, the same clock
    /// sequence and node, and the second later than the first.
    pub fn fields_test() -> Result<(), &'static str> {
        let (first_status, first) = create();
        let (second_status, second) = create();
        let local = RPC_NT_UUID_LOCAL_ONLY as NTSTATUS;
        if first_status != local || second_status != local {
            return Err("a UUID made without a network card did not say it is only locally unique");
        }
        for uuid in [&first, &second] {
            if uuid.Data3 >> 12 != 1 || uuid.Data4[0] >> 6 != 0b10 {
                return Err("a UUID is not version 1 of the RFC's variant");
            }
            if uuid.Data4[2] & 0x81 != 0x81 {
                return Err("a random node is not marked as no card's address");
            }
        }
        if first.Data4 != second.Data4 {
            return Err("two UUIDs of one boot differ in clock sequence or node");
        }
        if time_of(&second) <= time_of(&first) {
            return Err("the second of two UUIDs is not later than the first");
        }
        // Within a few seconds of the wall clock, as a UUID time.
        let now = uuid::timestamp(time::system_time());
        if time_of(&second).abs_diff(now) > 50_000_000 {
            return Err("a UUID's time is not the wall clock's");
        }
        Ok(())
    }

    const THREADS: usize = 4;
    const EACH: usize = 400;
    static TIMES: [AtomicU64; THREADS * EACH] = [const { AtomicU64::new(0) }; THREADS * EACH];

    fn maker(index: usize) {
        for slot in &TIMES[index * EACH..(index + 1) * EACH] {
            slot.store(time_of(&create().1), Ordering::Release);
        }
    }

    /// Threads making UUIDs at once never get the same time twice. Returns
    /// the UUIDs made.
    pub fn unique_test() -> Result<u32, &'static str> {
        stress::run(THREADS, maker)?;
        let mut times = [0u64; THREADS * EACH];
        for (time, slot) in times.iter_mut().zip(&TIMES) {
            *time = slot.load(Ordering::Acquire);
        }
        times.sort_unstable();
        if times.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err("two UUIDs were given the same time");
        }
        Ok(times.len() as u32)
    }
}
#[cfg(feature = "selftest")]
pub use embedded_tests::*;
