//! Global client-ID table (`PspCidTable`): maps every live process ID and
//! thread ID to its `EPROCESS` or `ETHREAD` object.
//!
//! Entries hold lock-witnessed [`object::Weak`] references rather than strong
//! object references (otherwise a process or thread could never drop to zero
//! references). Every `EPROCESS`/`ETHREAD` unregisters its ID in its
//! `DeleteProcedure` under [`CID_TABLE`]'s lock before its pool block is freed,
//! and lookups upgrade via [`object::Weak::upgrade`] while holding [`CID_TABLE`].

#![allow(non_snake_case)]

pub(super) use crate::kcore::spinlock::{Rank, SpinLock};
pub(super) use crate::kcore::thread::Thread;
pub(super) use crate::object::object::{self, ObRef, Weak};
use alloc::collections::BTreeMap;
use nk_ntabi::status::*;

pub(super) use super::process::Process;

/// Inline hash slots (zero pool allocations under normal concurrency).
const INLINE_SLOTS: usize = 1024;

#[derive(Clone, Copy)]
struct CidSlot<V: Copy> {
    /// `0` = empty, otherwise a live PID/TID.
    id: u64,
    value: Option<V>,
}

impl<V: Copy> CidSlot<V> {
    const EMPTY: Self = Self { id: 0, value: None };
}

struct CidMap<V: Copy> {
    slots: [CidSlot<V>; INLINE_SLOTS],
    count: usize,
    overflow: BTreeMap<u64, V>,
}

impl<V: Copy> CidMap<V> {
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

    fn insert(&mut self, id: u64, value: V) {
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
                        value: Some(value),
                    };
                    return;
                }
                if s == 0 {
                    self.slots[idx] = CidSlot {
                        id,
                        value: Some(value),
                    };
                    self.count += 1;
                    return;
                }
            }
        }
        self.overflow.insert(id, value);
    }

    fn get(&self, id: u64) -> Option<V> {
        if id == 0 {
            return None;
        }
        let start = Self::hash(id);
        for step in 0..INLINE_SLOTS {
            let idx = (start + step) & (INLINE_SLOTS - 1);
            let slot = self.slots[idx];
            if slot.id == id {
                return slot.value;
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
                    && let Some((&ov_id, &ov_val)) = self.overflow.iter().next()
                {
                    self.overflow.remove(&ov_id);
                    self.insert(ov_id, ov_val);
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

#[derive(Clone, Copy)]
enum CidEntry {
    Process(Weak<Process, CidTable>),
    Thread {
        owner_pid: u64,
        weak: Weak<Thread, CidTable>,
    },
}

struct CidTable(CidMap<CidEntry>);

// SAFETY: `process::deleted` calls `cid::remove(pid)` (acquiring `CID_TABLE`)
// before the `EPROCESS` pool block is freed.
unsafe impl object::WeakGuarded<CidTable> for Process {}

// SAFETY: `thread::deleted` calls `cid::remove(tid)` (acquiring `CID_TABLE`)
// before the `ETHREAD` pool block is freed.
unsafe impl object::WeakGuarded<CidTable> for Thread {}

#[cfg(feature = "selftest")]
/// Verify that heavy PID/TID churn compacts inline slots in place without
/// tombstones or heap allocation.
pub(crate) fn verify_tombstone_rehash() -> Result<(), &'static str> {
    let mut tbl =
        crate::rt::try_box(CidMap::<(usize, bool)>::new()).map_err(|_| "cid table alloc failed")?;
    tbl.insert(4, (0x1000, true));
    for i in 1..=2000u64 {
        let id = (i + 1) * 4;
        let val = crate::rt::usize_from_u64(id) << 4;
        tbl.insert(id, (val, false));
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

static CID_TABLE: SpinLock<CidTable> = SpinLock::new(Rank::TableLeaf, CidTable(CidMap::new()));

/// Register a newly allocated `EPROCESS` under `pid`.
pub(crate) fn insert_process(pid: u64, process: &ObRef<Process>) {
    let mut guard = CID_TABLE.lock();
    let (table, witness) = guard.split_mut();
    let weak = Weak::new(process, witness);
    table.0.insert(pid, CidEntry::Process(weak));
}

/// Register a newly allocated `ETHREAD` under `tid`.
pub(crate) fn insert_thread(tid: u64, owner_pid: u64, thread: &ObRef<Thread>) {
    let mut guard = CID_TABLE.lock();
    let (table, witness) = guard.split_mut();
    let weak = Weak::new(thread, witness);
    table.0.insert(tid, CidEntry::Thread { owner_pid, weak });
}

/// Remove a process or thread ID when its object is being deleted.
pub(crate) fn remove(id: u64) {
    CID_TABLE.lock().0.remove(id);
}

/// Visit every live non-System `EPROCESS` in ascending PID order using a fixed
/// stack-buffered chunk so OOM working-set trimming (`mm::trim`) performs zero
/// heap allocation. Stops early when `f` returns `false`.
pub(crate) fn for_each_user_process(mut f: impl FnMut(&ObRef<Process>) -> bool) {
    const CHUNK: usize = 16;
    let sys_addr = super::process::system().addr();
    let mut cursor: u64 = 0;
    loop {
        let mut refs: [Option<ObRef<Process>>; CHUNK] = core::array::from_fn(|_| None);
        let mut nrefs = 0usize;
        let mut max_pid = cursor;
        {
            let guard = CID_TABLE.lock();
            let witness = guard.witness();
            // Collect up to `CHUNK` smallest live user-process PIDs > `cursor`
            // before taking any `ObRef` so no `ObRef` is ever dropped under lock.
            let mut chosen: [Option<(u64, Weak<Process, CidTable>)>; CHUNK] = [None; CHUNK];
            let mut len = 0usize;
            let mut consider = |pid: u64, weak: Weak<Process, CidTable>| {
                if pid <= cursor || weak.matches_addr(sys_addr) {
                    return;
                }
                if len == CHUNK
                    && let Some((last_pid, _)) = chosen[CHUNK - 1]
                    && pid >= last_pid
                {
                    return;
                }
                let pos = chosen[..len].partition_point(|e| e.is_some_and(|(p, _)| p < pid));
                if pos < len && chosen[pos].is_some_and(|(p, _)| p == pid) {
                    return;
                }
                if len < CHUNK {
                    len += 1;
                }
                chosen.copy_within(pos..len - 1, pos + 1);
                chosen[pos] = Some((pid, weak));
            };
            for slot in &guard.0.slots {
                if slot.id != 0
                    && let Some(CidEntry::Process(weak)) = slot.value
                {
                    consider(slot.id, weak);
                }
            }
            for (&pid, &entry) in &guard.0.overflow {
                if let CidEntry::Process(weak) = entry {
                    consider(pid, weak);
                }
            }
            for &(pid, weak) in chosen[..len].iter().flatten() {
                max_pid = pid;
                // SAFETY: `weak` resides in `CID_TABLE` and `witness` proves `CID_TABLE` is held.
                if let Some(ob) = unsafe { weak.upgrade(witness) } {
                    refs[nrefs] = Some(ob);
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
pub(crate) fn snapshot_process_threads(pid: u64) -> alloc::vec::Vec<ObRef<Thread>> {
    let mut out = alloc::vec::Vec::new();
    let guard = CID_TABLE.lock();
    let witness = guard.witness();
    let mut maybe_push = |entry: CidEntry| {
        if let CidEntry::Thread { owner_pid, weak } = entry
            && owner_pid == pid
            // SAFETY: `weak` resides in `CID_TABLE` and `witness` proves `CID_TABLE` is held.
            && let Some(ob) = unsafe { weak.upgrade(witness) }
        {
            out.push(ob);
        }
    };
    for slot in &guard.0.slots {
        if slot.id != 0
            && let Some(entry) = slot.value
        {
            maybe_push(entry);
        }
    }
    for &entry in guard.0.overflow.values() {
        maybe_push(entry);
    }
    out
}

/// Look up a live `EPROCESS` by `pid` and return a referenced handle to it.
pub(crate) fn lookup_process(pid: u64) -> Result<ObRef<Process>, NtError> {
    let guard = CID_TABLE.lock();
    let Some(CidEntry::Process(weak)) = guard.0.get(pid) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_CID));
    };
    // SAFETY: `weak` resides in `CID_TABLE` and `guard.witness()` proves `CID_TABLE` is held.
    unsafe { weak.upgrade(guard.witness()) }.ok_or(nk_ntabi::nt_err!(STATUS_INVALID_CID))
}

/// Look up a live `ETHREAD` by `tid` and return a referenced handle to it.
pub(crate) fn lookup_thread(tid: u64) -> Result<ObRef<Thread>, NtError> {
    let guard = CID_TABLE.lock();
    let Some(CidEntry::Thread { weak, .. }) = guard.0.get(tid) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_CID));
    };
    // SAFETY: `weak` resides in `CID_TABLE` and `guard.witness()` proves `CID_TABLE` is held.
    unsafe { weak.upgrade(guard.witness()) }.ok_or(nk_ntabi::nt_err!(STATUS_INVALID_CID))
}

/// Look up a live `ETHREAD` by its object body address and return a referenced
/// handle to it (`None` if `body` is not a live thread in `PspCidTable`, e.g.
/// a synthetic `ERESOURCE` owner tag).
pub(crate) fn try_reference_thread_by_body(body: usize) -> Option<ObRef<Thread>> {
    if body == 0 || body & 3 != 0 {
        return None;
    }
    let guard = CID_TABLE.lock();
    let weak = guard
        .0
        .slots
        .iter()
        .find_map(|s| {
            if s.id != 0
                && let Some(CidEntry::Thread { weak, .. }) = s.value
                && weak.matches_addr(body)
            {
                Some(weak)
            } else {
                None
            }
        })
        .or_else(|| {
            guard.0.overflow.values().find_map(|&e| match e {
                CidEntry::Thread { weak, .. } if weak.matches_addr(body) => Some(weak),
                _ => None,
            })
        })?;
    // SAFETY: `weak` resides in `CID_TABLE` and `guard.witness()` proves `CID_TABLE` is held.
    unsafe { weak.upgrade(guard.witness()) }
}

/// Snapshot referenced handles to all live processes and threads currently
/// registered in `PspCidTable`.
pub(crate) fn snapshot_all() -> (
    alloc::vec::Vec<ObRef<Process>>,
    alloc::vec::Vec<ObRef<Thread>>,
) {
    let mut procs = alloc::vec::Vec::new();
    let mut threads = alloc::vec::Vec::new();
    let guard = CID_TABLE.lock();
    let witness = guard.witness();
    let mut collect = |entry: CidEntry| match entry {
        CidEntry::Process(weak) => {
            // SAFETY: `weak` resides in `CID_TABLE` and `witness` proves `CID_TABLE` is held.
            if let Some(ob) = unsafe { weak.upgrade(witness) } {
                procs.push(ob);
            }
        }
        CidEntry::Thread { weak, .. } => {
            // SAFETY: `weak` resides in `CID_TABLE` and `witness` proves `CID_TABLE` is held.
            if let Some(ob) = unsafe { weak.upgrade(witness) } {
                threads.push(ob);
            }
        }
    };
    for s in &guard.0.slots {
        if s.id != 0
            && let Some(entry) = s.value
        {
            collect(entry);
        }
    }
    for &entry in guard.0.overflow.values() {
        collect(entry);
    }
    (procs, threads)
}

/// Walk live non-terminated threads in `PspCidTable` during a fatal
/// peers-settled hang stop without allocating or mutating refcounts.
///
/// Uses `try_force_lock()` so if a halted CPU was mid-mutation inside
/// `CID_TABLE` when the NMI arrived, the dump skips cleanly rather than
/// reading torn map state.
///
/// # Safety
/// Every other online CPU must be halted (`debug::peers_settled_here()`).
pub(crate) unsafe fn for_each_live_thread_settled(
    mut f: impl FnMut(u64, &[u8], u64, &Thread) -> bool,
) -> bool {
    // SAFETY: caller guarantees every peer CPU is halted.
    let Some(guard) = (unsafe { CID_TABLE.try_force_lock() }) else {
        return false;
    };
    let mut visit = |tid: u64, entry: CidEntry| -> bool {
        let CidEntry::Thread { owner_pid, weak } = entry else {
            return true;
        };
        // SAFETY: peers are halted and `CID_TABLE` is held via `try_force_lock`.
        let Some(thread) = (unsafe { weak.borrow_settled() }) else {
            return true;
        };
        if thread.state() == nk_ntabi::thread::state::TERMINATED {
            return true;
        }
        let img = match guard.0.get(owner_pid) {
            Some(CidEntry::Process(pweak)) => {
                // SAFETY: peers are halted and `CID_TABLE` is held.
                unsafe { pweak.borrow_settled() }.map(Process::image_file_name)
            }
            _ => None,
        };
        let name_bytes = img.as_ref().map_or(&b"?"[..], |buf| {
            let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            &buf[..len]
        });
        f(owner_pid, name_bytes, tid, thread)
    };
    for s in &guard.0.slots {
        if s.id != 0
            && let Some(entry) = s.value
            && !visit(s.id, entry)
        {
            return true;
        }
    }
    for (&id, &entry) in &guard.0.overflow {
        if !visit(id, entry) {
            return true;
        }
    }
    true
}
