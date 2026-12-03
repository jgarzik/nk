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
pub fn allocate_uuids(
    time_out: crate::svc::capture::CallerOut<i64>,
    range_out: crate::svc::capture::CallerOut<u32>,
    sequence_out: crate::svc::capture::CallerOut<u32>,
    seed_out: crate::svc::capture::CallerOutBuf,
) -> NTSTATUS {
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
    if let Err(st) = time_out.write_opt(timestamp as i64) {
        return st;
    }
    if let Err(st) = range_out.write_opt(1u32) {
        return st;
    }
    if let Err(st) = sequence_out.write_opt(u32::from(sequence)) {
        return st;
    }
    if !seed_out.is_null()
        && let Err(st) = seed_out.copy_from_slice(&node)
    {
        return st;
    }
    nk_ntabi::status::STATUS_SUCCESS
}

/// `NtSetUuidSeed`: set the 6-byte node identifier used for subsequent
/// version-1 UUID allocations (`ExUuidCreate` / `NtAllocateUuids`).
/// Restricted to kernel mode, `LocalSystem`, and `NetworkService`
/// (`RpcEptMapper`).
pub fn set_uuid_seed(seed: crate::svc::capture::CallerInBuf) -> NTSTATUS {
    if crate::svc::capture::is_user(seed.mode()) {
        let auth_id = crate::ke::thread::CurrentThread::get()
            .and_then(|t| t.effective_token())
            .map_or(0, |(tok, _)| tok.authentication_id());
        const NETWORK_SERVICE_LUID: u64 = 0x3E4;
        if auth_id != nk_se::token::SYSTEM_LUID && auth_id != NETWORK_SERVICE_LUID {
            return nk_ntabi::status::STATUS_ACCESS_DENIED;
        }
    }
    if seed.is_null() {
        return nk_ntabi::status::STATUS_ACCESS_VIOLATION;
    }
    let mut node = [0u8; 6];
    if let Err(st) = seed.copy_to_slice(&mut node) {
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

#[allow(unused_imports)]
pub use crate::svc::nt::{NtAllocateUuids, NtSetUuidSeed};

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
