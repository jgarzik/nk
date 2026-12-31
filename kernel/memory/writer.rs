//! Mapped-page writer (`MiMappedPageWriter`): background kernel thread that
//! flushes dirty unmapped data-file frames from `Location::Modified` to their
//! backing files in contiguous 16-page paging-write clusters, moving each
//! cleaned frame onto `Location::Standby` for immediate reclaim.

use super::fault::PagingMdl;
use super::pfn::{self, PfnLock};
use super::section::{self, FlushHold, SubsectionHold};
use super::{PAGE_SIZE, Pfn};
use crate::lib::kcore::PeekU64;
use crate::lib::memory::pfn::{Location, flag};
use crate::lib::memory::pte::Proto;
use crate::lib::memory::section::SUBSECTION_PAGES;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU64, Ordering};
use nk_ntabi::io::IO_STATUS_BLOCK;
use nk_ntabi::ke::KEVENT;
use nk_ntabi::status::*;

const WRITE_CLUSTER: usize = 16;
/// Priority 17 (`LOW_REALTIME_PRIORITY + 1`), matching Windows `MiMappedPageWriter`.
const WRITER_PRIORITY: u8 = 17;

struct Events {
    wake: crate::kcore::StaticEvent,
    progress: crate::kcore::StaticEvent,
}

static EVENTS: Events = Events {
    wake: crate::kcore::StaticEvent::new(),
    progress: crate::kcore::StaticEvent::new(),
};
static STARTED: crate::lib::kcore::BootOnce<()> = crate::lib::kcore::BootOnce::new();
// ATOMIC(stat): cumulative modified-page writer cluster counter
static CLUSTERS_WRITTEN: AtomicU64 = AtomicU64::new(0);
// ATOMIC(stat): cumulative modified-page writer page counter
static PAGES_WRITTEN: AtomicU64 = AtomicU64::new(0);
static IN_FLIGHT_CLUSTERS: PeekU64<PfnLock> = PeekU64::new(0);

/// Start the mapped-page writer system thread. Called once during boot after `cc::init`.
pub(crate) fn init() -> Result<(), &'static str> {
    if STARTED.try_init(()).is_err() {
        return Ok(());
    }
    let _ = EVENTS
        .wake
        .init(crate::kcore::EventKind::Synchronization, false);
    let _ = EVENTS
        .progress
        .init(crate::kcore::EventKind::Synchronization, false);
    crate::kcore::thread::create(
        writer_thread,
        0,
        WRITER_PRIORITY,
        crate::kcore::thread::ANYWHERE,
    )
    .map(|_| ())
}

/// Wake the mapped-page writer to flush pending `Location::Modified` pages.
pub(crate) fn kick() {
    if let Some(ev) = EVENTS.wake.try_get() {
        ev.set();
    }
}

/// Wait up to `timeout_100ns` (negative relative 100ns units) for the writer to
/// complete at least one cluster writeback.
pub(crate) fn wait_progress(timeout_100ns: i64) {
    if let Some(ev) = EVENTS.progress.try_get() {
        ev.wait(Some(timeout_100ns));
    }
}

/// Statistics for tests/diagnostics: `(clusters_written, pages_written)`.
#[allow(dead_code)]
pub(crate) fn stats() -> (u64, u64) {
    (
        CLUSTERS_WRITTEN.load(Ordering::Acquire),
        PAGES_WRITTEN.load(Ordering::Acquire),
    )
}

/// Flush every currently `Location::Modified` frame synchronously (called at shutdown).
pub(crate) fn flush_all() {
    if !STARTED.is_initialized() {
        return;
    }
    for _ in 0..256 {
        let done = {
            let mut g = pfn::lock();
            pfn::frames(&mut g).db.count(Location::Modified).is_zero()
                && IN_FLIGHT_CLUSTERS.get(&g) == 0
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

/// RAII guard keeping `IN_FLIGHT_CLUSTERS` elevated until the cluster's
/// `FILE_OBJECT` reference has dropped and `section::reap()` has finished,
/// so [`flush_all`] never returns while the writer thread still holds a
/// `FILE_OBJECT` reference on its stack.
struct InFlightCluster;

impl Drop for InFlightCluster {
    fn drop(&mut self) {
        section::reap();
        {
            let mut g = pfn::lock();
            IN_FLIGHT_CLUSTERS.update(&mut g, |n| n - 1);
        }
        EVENTS.progress.get().set();
    }
}

/// Attempt to gather and write one contiguous cluster of up to `WRITE_CLUSTER`
/// modified pages starting from the oldest frame on `Location::Modified`.
fn write_one_cluster(mdl: &mut PagingMdl<WRITE_CLUSTER>) -> ClusterOutcome {
    let gathered = {
        let mut g = pfn::lock();
        let max_scan = pfn::frames(&mut g).db.count(Location::Modified).raw();
        if max_scan == 0 {
            return ClusterOutcome::Empty;
        }
        let mut chosen = None;
        for _ in 0..max_scan {
            let Some((head_pfn, backing)) = pfn::frames(&mut g).db.first_modified() else {
                break;
            };
            let (ss_ptr, first_idx) = section::locate_proto(backing);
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
            let mut frames = [Pfn::ZERO; WRITE_CLUSTER];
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
            chosen = Some((
                ca_hold,
                ss_hold,
                InFlightCluster,
                offset,
                no_write,
                frames,
                nframes,
            ));
            break;
        }
        chosen
    };

    let Some((ca_hold, ss_hold, in_flight, offset, no_write, frames_buf, nframes)) = gathered
    else {
        section::reap();
        return ClusterOutcome::Empty;
    };
    let file_ref = ca_hold
        .as_ref()
        .file_ref()
        .expect("gathered cluster has a FILE_OBJECT")
        .clone();
    // Tuple fields drop in declaration order: holds -> `file_ref` -> `in_flight`
    // (`section::reap()` + `IN_FLIGHT_CLUSTERS -= 1` + progress wake).
    crate::kcore::seh::drop_on_unwind(
        (
            core::cell::Cell::new(Some(ca_hold)),
            core::cell::Cell::new(Some(ss_hold)),
            file_ref,
            in_flight,
        ),
        |(ca_hold_slot, ss_hold_slot, file_ref, _in_flight)| {
            let frames = &frames_buf[..nframes];

            let end_offset = (offset + (frames.len() * PAGE_SIZE) as u64) as i64;
            let write_status =
                match crate::fsrtl::acquire::ModWriteAcquired::acquire(file_ref, end_offset) {
                    Err(st) => st,
                    Ok(acq) => crate::kcore::seh::drop_on_unwind(acq, |_| {
                        let mut event = MaybeUninit::<KEVENT>::zeroed();
                        let mut iosb = IO_STATUS_BLOCK {
                            Status: STATUS_PENDING,
                            Information: 0,
                        };
                        mdl.prepare_write(0, frames);
                        // SAFETY: `event` lives on this stack until the synchronous write completes.
                        unsafe {
                            crate::kcore::wait::init_event_raw(
                                event.as_mut_ptr(),
                                crate::kcore::EventKind::Notification,
                                false,
                            );
                        }
                        // SAFETY: `mdl` belongs exclusively to this writer thread and describes
                        // frames pinned by `db.begin_write`; `event` and `iosb` live until wait.
                        let sent = unsafe {
                            crate::io::paging::synchronous_page_write(
                                file_ref.as_ptr(),
                                mdl.as_mdl_ptr(),
                                offset as i64,
                                event.as_mut_ptr(),
                                &raw mut iosb,
                                0,
                            )
                        };
                        if sent == STATUS_PENDING {
                            // SAFETY: `event` was initialized above and will be signalled on IRP completion.
                            unsafe {
                                crate::kcore::wait::wait(Some(event.as_mut_ptr().cast()), None)
                            };
                        }
                        let st = iosb.Status;
                        mdl.unmap_system();
                        st
                    }),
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
                        crate::debug::bugcheck(format_args!(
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
                super::flush::take_flush_waiters(&mut g)
            };
            waiters.wake();
            if nt_error(write_status) {
                ClusterOutcome::Failed
            } else {
                ClusterOutcome::Wrote
            }
        },
    )
}

fn writer_thread(_arg: usize) {
    let mut mdl = PagingMdl::<WRITE_CLUSTER>::new_zeroed();
    let mut consecutive_failures = 0u32;
    loop {
        let mut wrote_any = false;
        let mut failed = false;
        // Drain up to 16 clusters per wakeup so modified pages rapidly become Standby.
        for _ in 0..16 {
            match write_one_cluster(&mut mdl) {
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
        EVENTS.wake.get().wait(Some(timeout_100ns));
    }
}
