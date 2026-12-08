//! Global client-ID table (`PspCidTable`): maps every live process ID and
//! thread ID to its `EPROCESS` or `ETHREAD` object.
//!
//! Entries do not hold object references (otherwise a process or thread could
//! never drop to zero references). Instead, every `EPROCESS`/`ETHREAD`
//! unregisters its ID in its `DeleteProcedure` under [`CID_TABLE`]'s exclusive
//! lock before its pool block is freed, and lookups take a reference via
//! [`object::try_reference`] while holding [`CID_TABLE`]'s shared lock.

#![allow(non_snake_case)]

use crate::kcore::spinlock::{Rank, SpinLock};
use crate::object::object::{self, ObRef};
use alloc::collections::BTreeMap;
use core::ffi::c_void;
use nk_ntabi::status::*;

/// Inline hash slots (zero pool allocations under normal concurrency).
const INLINE_SLOTS: usize = 1024;

#[derive(Clone, Copy)]
struct CidSlot {
    /// `0` = empty, otherwise a live PID/TID.
    id: u64,
    body: usize,
    is_process: bool,
}

impl CidSlot {
    const EMPTY: Self = Self {
        id: 0,
        body: 0,
        is_process: false,
    };
}

struct CidTable {
    slots: [CidSlot; INLINE_SLOTS],
    count: usize,
    overflow: BTreeMap<u64, (usize, bool)>,
}

impl CidTable {
    const fn new() -> Self {
        Self {
            slots: [CidSlot::EMPTY; INLINE_SLOTS],
            count: 0,
            overflow: BTreeMap::new(),
        }
    }

    fn hash(id: u64) -> usize {
        ((id >> 2) as usize) & (INLINE_SLOTS - 1)
    }

    fn insert(&mut self, id: u64, body: usize, is_process: bool) {
        if id == 0 {
            return;
        }
        if self.count * 4 < INLINE_SLOTS * 3 {
            let start = Self::hash(id);
            for step in 0..INLINE_SLOTS {
                let idx = (start + step) & (INLINE_SLOTS - 1);
                let s = self.slots[idx].id;
                if s == id {
                    self.slots[idx] = CidSlot {
                        id,
                        body,
                        is_process,
                    };
                    return;
                }
                if s == 0 {
                    self.slots[idx] = CidSlot {
                        id,
                        body,
                        is_process,
                    };
                    self.count += 1;
                    return;
                }
            }
        }
        self.overflow.insert(id, (body, is_process));
    }

    fn get(&self, id: u64) -> Option<(usize, bool)> {
        if id == 0 {
            return None;
        }
        let start = Self::hash(id);
        for step in 0..INLINE_SLOTS {
            let idx = (start + step) & (INLINE_SLOTS - 1);
            let slot = self.slots[idx];
            if slot.id == id {
                return Some((slot.body, slot.is_process));
            }
            if slot.id == 0 {
                break;
            }
        }
        self.overflow.get(&id).copied()
    }

    /// Delete `id` using in-place backward-shift compaction (Knuth Algorithm R):
    /// zero tombstones and zero heap allocation on process/thread teardown.
    fn remove(&mut self, id: u64) {
        if id == 0 {
            return;
        }
        let start = Self::hash(id);
        for step in 0..INLINE_SLOTS {
            let idx = (start + step) & (INLINE_SLOTS - 1);
            let s = self.slots[idx].id;
            if s == id {
                let mut hole = idx;
                let mut cur = (hole + 1) & (INLINE_SLOTS - 1);
                loop {
                    let slot = self.slots[cur];
                    if slot.id == 0 {
                        break;
                    }
                    let home = Self::hash(slot.id);
                    let dist_cur = cur.wrapping_sub(home) & (INLINE_SLOTS - 1);
                    let dist_hole = hole.wrapping_sub(home) & (INLINE_SLOTS - 1);
                    if dist_hole < dist_cur {
                        self.slots[hole] = slot;
                        hole = cur;
                    }
                    cur = (cur + 1) & (INLINE_SLOTS - 1);
                }
                self.slots[hole] = CidSlot::EMPTY;
                self.count = self.count.saturating_sub(1);
                // Promote one overflow entry inline if space opened up (no alloc).
                if self.count * 4 < INLINE_SLOTS * 3
                    && let Some((&ov_id, &(ov_body, ov_proc))) = self.overflow.iter().next()
                {
                    self.overflow.remove(&ov_id);
                    self.insert(ov_id, ov_body, ov_proc);
                }
                return;
            }
            if s == 0 {
                break;
            }
        }
        self.overflow.remove(&id);
    }
}

#[cfg(feature = "selftest")]
/// Verify that heavy PID/TID churn compacts inline slots in place without
/// tombstones or heap allocation.
pub(crate) fn verify_tombstone_rehash() -> Result<(), &'static str> {
    let mut tbl = crate::rt::try_box(CidTable::new()).map_err(|_| "cid table alloc failed")?;
    tbl.insert(4, 0x1000, true);
    for i in 1..=2000u64 {
        let id = (i + 1) * 4;
        let val = crate::rt::usize_from_u64(id) << 4;
        tbl.insert(id, val, false);
        if tbl.get(id) != Some((val, false)) {
            return Err("cid lookup failed right after insert");
        }
        tbl.remove(id);
    }
    if tbl.count != 1 {
        return Err("cid table count mismatch after churn");
    }
    if tbl.get(4) != Some((0x1000, true)) {
        return Err("cid table lost live entry across churn");
    }
    Ok(())
}

static CID_TABLE: SpinLock<CidTable> = SpinLock::new(Rank::TableLeaf, CidTable::new());

/// Register a newly allocated `EPROCESS` under `pid`.
pub(crate) fn insert_process(pid: u64, process: &super::process::Process) {
    CID_TABLE.lock().insert(pid, process.addr(), true);
}

/// Register a newly allocated `ETHREAD` under `tid`.
pub(crate) fn insert_thread(tid: u64, thread: *mut crate::kcore::thread::Thread) {
    CID_TABLE.lock().insert(tid, thread.addr(), false);
}

/// Remove a process or thread ID when its object is being deleted.
pub(crate) fn remove(id: u64) {
    CID_TABLE.lock().remove(id);
}

/// Visit every live non-System `EPROCESS` in ascending PID order using a fixed
/// stack-buffered chunk so OOM working-set trimming (`mm::trim`) performs zero
/// heap allocation. Stops early when `f` returns `false`.
pub(crate) fn for_each_user_process(mut f: impl FnMut(&ObRef<super::process::Process>) -> bool) {
    const CHUNK: usize = 16;
    let sys = super::process::system();
    let mut cursor: u64 = 0;
    loop {
        let mut refs: [Option<ObRef<super::process::Process>>; CHUNK] =
            core::array::from_fn(|_| None);
        let mut nrefs = 0usize;
        let mut max_pid = cursor;
        {
            let table = CID_TABLE.lock();
            // Collect up to `CHUNK` smallest live user-process PIDs > `cursor`
            // before taking any `ObRef` so no `ObRef` is ever dropped under lock.
            let mut chosen = [(u64::MAX, 0usize); CHUNK];
            let mut len = 0usize;
            let mut consider = |pid: u64, body: usize| {
                if pid <= cursor || body == sys.addr() {
                    return;
                }
                if len == CHUNK && pid >= chosen[CHUNK - 1].0 {
                    return;
                }
                let pos = chosen[..len].partition_point(|&(p, _)| p < pid);
                if pos < len && chosen[pos].0 == pid {
                    return;
                }
                if len < CHUNK {
                    len += 1;
                }
                chosen.copy_within(pos..len - 1, pos + 1);
                chosen[pos] = (pid, body);
            };
            for slot in &table.slots {
                if slot.id != 0 && slot.is_process {
                    consider(slot.id, slot.body);
                }
            }
            for (&pid, &(body, is_proc)) in &table.overflow {
                if is_proc {
                    consider(pid, body);
                }
            }
            for &(pid, body) in &chosen[..len] {
                max_pid = pid;
                let ptr = core::ptr::with_exposed_provenance_mut::<super::process::Process>(body);
                // SAFETY: `CID_TABLE` is held so `ptr` cannot be freed concurrently.
                if unsafe { object::try_reference(ptr.cast()) } {
                    // SAFETY: `try_reference` took a new reference.
                    refs[nrefs] = Some(unsafe { ObRef::adopt_typed(ptr) });
                    nrefs += 1;
                }
            }
        }
        if max_pid == cursor {
            break;
        }
        cursor = max_pid;
        for held in refs[..nrefs].iter().flatten() {
            if !f(held) {
                return;
            }
        }
    }
}

/// Snapshot an [`ObRef<Thread>`] for every live `ETHREAD` belonging to `pid` in
/// `PspCidTable`. Used by `NtTerminateProcess` to terminate sibling threads.
pub(crate) fn snapshot_process_threads(
    pid: u64,
) -> alloc::vec::Vec<ObRef<crate::kcore::thread::Thread>> {
    let table = CID_TABLE.lock();
    let mut out = alloc::vec::Vec::new();
    let mut maybe_push = |body: usize| {
        let ptr = core::ptr::with_exposed_provenance_mut::<crate::kcore::thread::Thread>(body);
        // SAFETY: `CID_TABLE` is held so `ptr` cannot be freed concurrently;
        // `CID[0]` holds the thread's immutable owning PID.
        let th_pid =
            unsafe { crate::kcore::thread::object_field::<u64>(ptr, nk_ntabi::thread::CID).read() };
        // SAFETY: `CID_TABLE` is held.
        if th_pid == pid && unsafe { object::try_reference(ptr.cast()) } {
            // SAFETY: `try_reference` took a new reference.
            out.push(unsafe { ObRef::adopt_typed(ptr) });
        }
    };
    for slot in &table.slots {
        if slot.id != 0 && !slot.is_process {
            maybe_push(slot.body);
        }
    }
    for &(body, is_proc) in table.overflow.values() {
        if !is_proc {
            maybe_push(body);
        }
    }
    out
}

/// Look up a live `EPROCESS` by `pid` and return a referenced handle to it.
pub(crate) fn lookup_process(pid: u64) -> Result<ObRef<super::process::Process>, NTSTATUS> {
    let table = CID_TABLE.lock();
    let Some((body, true)) = table.get(pid) else {
        return Err(STATUS_INVALID_CID);
    };
    let ptr = core::ptr::with_exposed_provenance_mut::<super::process::Process>(body);
    // SAFETY: `ptr` remains allocated while `CID_TABLE` is held because
    // `process::deleted` acquires `CID_TABLE` before pool free.
    if !unsafe { object::try_reference(ptr.cast()) } {
        return Err(STATUS_INVALID_CID);
    }
    // SAFETY: `try_reference` just incremented `PointerCount`.
    Ok(unsafe { ObRef::adopt_typed(ptr) })
}

/// Look up a live `ETHREAD` by `tid` and return a referenced handle to it.
pub(crate) fn lookup_thread(tid: u64) -> Result<ObRef<crate::kcore::thread::Thread>, NTSTATUS> {
    let table = CID_TABLE.lock();
    let Some((body, false)) = table.get(tid) else {
        return Err(STATUS_INVALID_CID);
    };
    let ptr = core::ptr::with_exposed_provenance_mut::<crate::kcore::thread::Thread>(body);
    // SAFETY: `ptr` remains allocated while `CID_TABLE` is held shared because
    // `thread::deleted` acquires `CID_TABLE` exclusively before pool free.
    if !unsafe { object::try_reference(ptr.cast()) } {
        return Err(STATUS_INVALID_CID);
    }
    // SAFETY: `try_reference` just incremented `PointerCount`.
    Ok(unsafe { ObRef::adopt_typed(ptr) })
}

/// Look up a live `ETHREAD` by its object body address and return a referenced
/// handle to it (`None` if `body` is not a live thread in `PspCidTable`, e.g.
/// a synthetic `ERESOURCE` owner tag).
pub(crate) fn try_reference_thread_by_body(
    body: usize,
) -> Option<ObRef<crate::kcore::thread::Thread>> {
    if body == 0 || body & 3 != 0 {
        return None;
    }
    let table = CID_TABLE.lock();
    let stored_body = table
        .slots
        .iter()
        .find(|s| s.id != 0 && !s.is_process && s.body == body)
        .map(|s| s.body)
        .or_else(|| {
            table
                .overflow
                .values()
                .find(|&&(b, is_proc)| !is_proc && b == body)
                .map(|&(b, _)| b)
        })?;
    let ptr = core::ptr::with_exposed_provenance_mut::<crate::kcore::thread::Thread>(stored_body);
    // SAFETY: `ptr` remains allocated while `CID_TABLE` is held because
    // `thread::deleted` acquires `CID_TABLE` before pool free.
    if !unsafe { object::try_reference(ptr.cast()) } {
        return None;
    }
    // SAFETY: `try_reference` just incremented `PointerCount`.
    Some(unsafe { ObRef::adopt_typed(ptr) })
}

/// Snapshot referenced handles to all live processes and threads currently
/// registered in `PspCidTable`.
pub(crate) fn snapshot_all() -> (
    alloc::vec::Vec<ObRef<super::process::Process>>,
    alloc::vec::Vec<ObRef<crate::kcore::thread::Thread>>,
) {
    let mut procs = alloc::vec::Vec::new();
    let mut threads = alloc::vec::Vec::new();
    let table = CID_TABLE.lock();
    let mut collect = |body: usize, is_process: bool| {
        if body == 0 {
            return;
        }
        let ptr = core::ptr::with_exposed_provenance_mut::<u8>(body);
        // SAFETY: `ptr` remains allocated while `CID_TABLE` is held because
        // process/thread `DeleteProcedure` acquires `CID_TABLE` before pool free.
        if unsafe { object::try_reference(ptr) } {
            if is_process {
                // SAFETY: `try_reference` just incremented `PointerCount`.
                procs.push(unsafe { ObRef::adopt_typed(ptr.cast()) });
            } else {
                // SAFETY: `try_reference` just incremented `PointerCount`.
                threads.push(unsafe { ObRef::adopt_typed(ptr.cast()) });
            }
        }
    };
    for s in &table.slots {
        if s.id != 0 {
            collect(s.body, s.is_process);
        }
    }
    for &(body, is_process) in table.overflow.values() {
        collect(body, is_process);
    }
    (procs, threads)
}

/// [`PsLookupProcessByProcessId`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-pslookupprocessbyprocessid):
/// return a referenced `PEPROCESS` for `process_id`, or `STATUS_INVALID_CID`.
///
/// # Safety
/// `process` points to writable storage for a `*mut Process`.
pub(crate) unsafe extern "C" fn PsLookupProcessByProcessId(
    process_id: *mut c_void,
    process: *mut *mut super::process::Process,
) -> NTSTATUS {
    match lookup_process(process_id.addr() as u64) {
        Ok(ob) => {
            // SAFETY: per the contract.
            unsafe { process.write_unaligned(ob.into_typed_raw()) };
            STATUS_SUCCESS
        }
        Err(st) => {
            // SAFETY: per the contract; Windows leaves null on failure.
            unsafe { process.write_unaligned(core::ptr::null_mut()) };
            st
        }
    }
}

/// [`PsLookupThreadByThreadId`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-pslookupthreadbythreadid):
/// return a referenced `PETHREAD` for `thread_id`, or `STATUS_INVALID_CID`.
///
/// # Safety
/// `thread` points to writable storage for a `*mut Thread`.
pub(crate) unsafe extern "C" fn PsLookupThreadByThreadId(
    thread_id: *mut c_void,
    thread: *mut *mut crate::kcore::thread::Thread,
) -> NTSTATUS {
    match lookup_thread(thread_id.addr() as u64) {
        Ok(ob) => {
            // SAFETY: per the contract.
            unsafe { thread.write_unaligned(ob.into_typed_raw()) };
            STATUS_SUCCESS
        }
        Err(st) => {
            // SAFETY: per the contract.
            unsafe { thread.write_unaligned(core::ptr::null_mut()) };
            st
        }
    }
}
