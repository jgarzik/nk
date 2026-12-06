//! Mapped-page writer (`MiMappedPageWriter`): background kernel thread that
//! flushes dirty unmapped data-file frames from `Location::Modified` to their
//! backing files in contiguous 16-page paging-write clusters, moving each
//! cleaned frame onto `Location::Standby` for immediate reclaim.

use super::PAGE_SIZE;
use super::pfn::{self, PfnLock};
use super::section::{self, FlushHold, SubsectionHold};
use crate::ob::object::Opaque;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU64, Ordering};
use nk_ke::PeekU64;
use nk_mm::pfn::{Location, flag};
use nk_mm::pte::Proto;
use nk_mm::section::SUBSECTION_PAGES;
use nk_ntabi::io::{IO_STATUS_BLOCK, MDL, MDL_PAGES_LOCKED};
use nk_ntabi::ke::KEVENT;
use nk_ntabi::status::*;

const WRITE_CLUSTER: usize = 16;
/// Priority 17 (`LOW_REALTIME_PRIORITY + 1`), matching Windows `MiMappedPageWriter`.
const WRITER_PRIORITY: u8 = 17;

/// Stack-backed MDL with trailing PFN slots for one write cluster (zero pool traffic).
#[repr(C)]
struct WriterMdl {
    mdl: MDL,
    pages: [u64; WRITE_CLUSTER],
}

struct Events {
    wake: Opaque<KEVENT>,
    progress: Opaque<KEVENT>,
}

static EVENTS: Events = Events {
    wake: Opaque::zeroed(),
    progress: Opaque::zeroed(),
};
static STARTED: nk_ke::BootOnce<()> = nk_ke::BootOnce::new();
static READY: nk_ke::BootOnce<()> = nk_ke::BootOnce::new();
// ATOMIC(stat): cumulative modified-page writer cluster counter
static CLUSTERS_WRITTEN: AtomicU64 = AtomicU64::new(0);
// ATOMIC(stat): cumulative modified-page writer page counter
static PAGES_WRITTEN: AtomicU64 = AtomicU64::new(0);
static IN_FLIGHT_CLUSTERS: PeekU64<PfnLock> = PeekU64::new(0);

/// Start the mapped-page writer system thread. Called once during boot after `cc::init`.
pub fn init() -> Result<(), &'static str> {
    if STARTED.try_init(()).is_err() {
        return Ok(());
    }
    // SAFETY: static events initialized once before `READY` is published and
    // before the writer thread starts.
    unsafe {
        crate::ke::wait::KeInitializeEvent(EVENTS.wake.as_ptr(), 1, 0); // SynchronizationEvent
        crate::ke::wait::KeInitializeEvent(EVENTS.progress.as_ptr(), 1, 0);
    }
    READY.init(());
    crate::ke::thread::create(
        writer_thread,
        0,
        WRITER_PRIORITY,
        crate::ke::thread::ANYWHERE,
    )
    .map(|_| ())
}

/// Wake the mapped-page writer to flush pending `Location::Modified` pages.
pub fn kick() {
    if READY.is_initialized() {
        // SAFETY: initialized before `READY` was published.
        unsafe { crate::ke::wait::KeSetEvent(EVENTS.wake.as_ptr(), 0, 0) };
    }
}

/// Wait up to `timeout_100ns` (negative relative 100ns units) for the writer to
/// complete at least one cluster writeback.
pub fn wait_progress(timeout_100ns: i64) {
    if !READY.is_initialized() {
        return;
    }
    // SAFETY: initialized before `READY` was published.
    unsafe {
        crate::ke::wait::wait(Some(EVENTS.progress.as_ptr().cast()), Some(timeout_100ns));
    }
}

/// Statistics for tests/diagnostics: `(clusters_written, pages_written)`.
#[allow(dead_code)]
pub fn stats() -> (u64, u64) {
    (
        CLUSTERS_WRITTEN.load(Ordering::Acquire),
        PAGES_WRITTEN.load(Ordering::Acquire),
    )
}

/// Flush every currently `Location::Modified` frame synchronously (called at shutdown).
pub fn flush_all() {
    if !STARTED.is_initialized() {
        return;
    }
    for _ in 0..256 {
        let done = {
            let mut g = pfn::lock();
            pfn::frames(&mut g).db.count(Location::Modified) == 0 && IN_FLIGHT_CLUSTERS.get(&g) == 0
        };
        if done {
            break;
        }
        kick();
        wait_progress(-500_000); // 50 ms
    }
}

/// Outcome of attempting to flush one cluster from `Location::Modified`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClusterOutcome {
    /// No writable modified pages were available.
    Empty,
    /// Cluster was flushed to disk and frames moved to `Standby`.
    Wrote,
    /// Backing I/O failed; frames were re-marked `MODIFIED` and require backoff.
    Failed,
}

/// Attempt to gather and write one contiguous cluster of up to `WRITE_CLUSTER`
/// modified pages starting from the oldest frame on `Location::Modified`.
fn write_one_cluster(storage: &mut MaybeUninit<WriterMdl>) -> ClusterOutcome {
    let mdl = storage.as_mut_ptr().cast::<MDL>();
    let gathered = {
        let mut g = pfn::lock();
        let max_scan = pfn::frames(&mut g).db.count(Location::Modified);
        if max_scan == 0 {
            return ClusterOutcome::Empty;
        }
        let mut chosen = None;
        for _ in 0..max_scan {
            let Some((head_pfn, pte, original)) = pfn::frames(&mut g).db.first_modified() else {
                break;
            };
            let (ss_ptr, first_idx) = section::locate_proto(original, pte);
            // SAFETY: `first_modified` returned a resident prototype frame belonging to `ss_ptr`.
            let ss = unsafe { &*ss_ptr };
            let ca_ptr = ss.ca;
            // SAFETY: `ss` belongs to live `ca_ptr`.
            let ca = unsafe { &*ca_ptr };
            if ca.file_ref().is_none() || ca.no_write(&g) {
                pfn::frames(&mut g).db.rotate_modified(head_pfn);
                continue;
            }
            // Hold both `ControlArea` and `Subsection` alive across the I/O.
            let ca_hold = FlushHold::acquire_locked(ca, &mut g);
            let ss_hold = SubsectionHold::from_locked(ss, &mut g);

            let hi = (first_idx + WRITE_CLUSTER).min(SUBSECTION_PAGES);
            let mut frames = [0u64; WRITE_CLUSTER];
            let mut nframes = 0usize;
            for proto in ss.protos.iter().take(hi).skip(first_idx) {
                let decoded = Proto::decode(proto.read(&g));
                let (Proto::Transition(frame) | Proto::Valid(frame)) = decoded else {
                    break;
                };
                let db = &mut pfn::frames(&mut g).db;
                let e = *db.get(frame);
                if !e.has(flag::MODIFIED)
                    || e.has(flag::WRITE_IN_PROGRESS)
                    || e.has(flag::READ_IN_PROGRESS)
                {
                    break;
                }
                if db.begin_write(frame, true).is_err() {
                    break;
                }
                frames[nframes] = frame;
                nframes += 1;
            }

            if nframes == 0 {
                ss_hold.release_locked(&mut g);
                ca_hold.release_locked(&mut g);
                pfn::frames(&mut g).db.rotate_modified(head_pfn);
                continue;
            }
            IN_FLIGHT_CLUSTERS.update(&mut g, |n| n + 1);
            let offset = (ss.first_page + first_idx as u64) * PAGE_SIZE as u64;
            let no_write = ca.no_write(&g);
            chosen = Some((ca_hold, ss_hold, offset, no_write, frames, nframes));
            break;
        }
        chosen
    };

    let Some((ca_hold, ss_hold, offset, no_write, frames_buf, nframes)) = gathered else {
        section::reap();
        return ClusterOutcome::Empty;
    };
    crate::ke::seh::drop_on_unwind(
        (Some(ca_hold), Some(ss_hold)),
        |(ca_hold_slot, ss_hold_slot)| {
            let file = ca_hold_slot
                .as_ref()
                .expect("gathered cluster holds FlushHold")
                .as_ref()
                .file_ref()
                .expect("gathered cluster has a FILE_OBJECT")
                .as_ptr();
            let frames = &frames_buf[..nframes];

            let end_offset = (offset + (frames.len() * PAGE_SIZE) as u64) as i64;
            // SAFETY: `file` is pinned by `ca_hold_slot` for this write.
            let write_status =
                match unsafe { crate::fsrtl::acquire::acquire_for_mod_write(file, end_offset) } {
                    Err(st) => st,
                    Ok(resource) => {
                        let mut event = MaybeUninit::<KEVENT>::zeroed();
                        let mut iosb = IO_STATUS_BLOCK {
                            Status: STATUS_PENDING,
                            Information: 0,
                        };
                        // SAFETY: `mdl` belongs exclusively to this writer thread and holds up to
                        // `WRITE_CLUSTER` PFNs; each frame in `frames` is pinned by `db.begin_write`.
                        let st = unsafe {
                            core::ptr::write_bytes(
                                mdl.cast::<u8>(),
                                0,
                                size_of::<MDL>() + WRITE_CLUSTER * 8,
                            );
                            (*mdl).Size = (size_of::<MDL>() + frames.len() * 8) as i16;
                            (*mdl).MdlFlags = MDL_PAGES_LOCKED;
                            (*mdl).StartVa = core::ptr::null_mut();
                            (*mdl).ByteCount = (frames.len() * PAGE_SIZE) as u32;
                            let pages = mdl.add(1).cast::<u64>();
                            for (k, &frame) in frames.iter().enumerate() {
                                pages.add(k).write(frame);
                            }
                            crate::ke::wait::KeInitializeEvent(event.as_mut_ptr(), 0, 0);
                            let sent = crate::io::paging::synchronous_page_write(
                                file,
                                mdl,
                                offset as i64,
                                event.as_mut_ptr(),
                                &raw mut iosb,
                                0,
                            );
                            if sent == STATUS_PENDING {
                                crate::ke::wait::wait(Some(event.as_mut_ptr().cast()), None);
                            }
                            super::fault::unmap_system(mdl);
                            iosb.Status
                        };
                        // SAFETY: `file` and `resource` match the preceding `acquire_for_mod_write`.
                        unsafe { crate::fsrtl::acquire::release_for_mod_write(file, resource) };
                        st
                    }
                };

            if !nt_error(write_status) {
                CLUSTERS_WRITTEN.fetch_add(1, Ordering::Relaxed);
                PAGES_WRITTEN.fetch_add(frames.len() as u64, Ordering::Relaxed);
            }

            let waiters = {
                let mut g = pfn::lock();
                for &frame in frames {
                    let db = &mut pfn::frames(&mut g).db;
                    db.finish_write(frame, nt_error(write_status));
                    if let Err(err) = db.dereference(frame, no_write, false) {
                        crate::kd::bugcheck(format_args!(
                            "mm: mapped-page writer finished: {}",
                            err.0
                        ));
                    }
                }
                if let Some(ss_hold) = ss_hold_slot.take() {
                    ss_hold.release_locked(&mut g);
                }
                if let Some(ca_hold) = ca_hold_slot.take() {
                    ca_hold.release_locked(&mut g);
                }
                IN_FLIGHT_CLUSTERS.update(&mut g, |n| n - 1);
                super::flush::take_flush_waiters(&mut g)
            };
            waiters.wake();
            section::reap();
            // SAFETY: initialized in `init()`.
            unsafe { crate::ke::wait::KeSetEvent(EVENTS.progress.as_ptr(), 0, 0) };
            if nt_error(write_status) {
                ClusterOutcome::Failed
            } else {
                ClusterOutcome::Wrote
            }
        },
    )
}

fn writer_thread(_arg: usize) {
    let mut storage = MaybeUninit::<WriterMdl>::zeroed();
    let mut consecutive_failures = 0u32;
    loop {
        let mut wrote_any = false;
        let mut failed = false;
        // Drain up to 16 clusters per wakeup so modified pages rapidly become Standby.
        for _ in 0..16 {
            match write_one_cluster(&mut storage) {
                ClusterOutcome::Wrote => {
                    consecutive_failures = 0;
                    wrote_any = true;
                }
                ClusterOutcome::Empty => {
                    consecutive_failures = 0;
                    break;
                }
                ClusterOutcome::Failed => {
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    failed = true;
                    break;
                }
            }
        }
        if !failed && wrote_any && pfn::modified_count() > 0 {
            continue;
        }
        // On persistent write errors, back off exponentially (100 ms -> 2 s)
        // instead of hot-spinning at priority 17 (`M-09`).
        let timeout_100ns = if failed {
            let shift = consecutive_failures.saturating_sub(1).min(4);
            -((1_000_000i64 << shift).min(20_000_000))
        } else {
            -2_500_000 // periodic 250 ms sweep
        };
        // SAFETY: initialized in `init()`.
        unsafe {
            crate::ke::wait::wait(Some(EVENTS.wake.as_ptr().cast()), Some(timeout_100ns));
        }
    }
}
