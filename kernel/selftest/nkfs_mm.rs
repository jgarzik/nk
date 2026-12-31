//! The memory manager's data sections, system-cache views and paging
//! I/O, driven as the cache manager drives them, over nkfs.

use super::nkfs::{self, Record, Volume};
use crate::lib::bootinfo::BootInfo;
use crate::memory::cache::{self, CacheSlot, Resident};
use crate::memory::{PAGE_SIZE, flush, pfn, section};
use crate::test::{Group, Report};
use alloc::vec::Vec;
use nk_ntabi::io::{IRP_MJ_READ, IRP_MJ_WRITE, IRP_PRIORITY_HINT_NORMAL};
use nk_ntabi::status::*;

pub(super) static GROUPS: &[&Group] = &[&SECTION];

static SECTION: Group = Group {
    names: &[
        "mm.section",
        "mm.section-view",
        "mm.section-read",
        "mm.section-overwrite",
        "mm.section-inpage-error",
        "mm.section-fault",
        "mm.section-flush",
        "mm.section-truncate",
        "mm.section-purge",
        "mm.section-mdl-evict-purge",
    ],
    run: section_tests,
    manual: false,
};

const VIEW: usize = cache::VIEW_BYTES;
/// What a paging read's flags are: `IRP_NOCACHE | IRP_PAGING_IO |
/// IRP_SYNCHRONOUS_PAGING_IO` and a normal priority.
const PAGING_READ: u32 = 0x43 | IRP_PRIORITY_HINT_NORMAL;

fn section_tests(r: &mut Report, _: &BootInfo) {
    let mut verdicts: Vec<(&str, Result<(), &'static str>)> = Vec::new();
    let outcome = run(&mut verdicts);
    for (name, verdict) in &verdicts {
        match verdict {
            Ok(()) => r.ok(name),
            Err(why) => r.fail(name, format_args!("{why}")),
        }
    }
    for name in SECTION
        .names
        .iter()
        .filter(|n| !verdicts.iter().any(|(v, _)| v == *n))
    {
        r.fail(
            name,
            format_args!("not reached: {}", outcome.err().unwrap_or("?")),
        );
    }
}

/// RAII lease of the two reserved system-cache slots used by the MM selftest,
/// returned to `SLOTS` on drop so `CacheSlot` remains strictly non-`Copy`.
struct SlotLease(Option<[CacheSlot; 2]>);

impl SlotLease {
    fn acquire() -> Result<Self, &'static str> {
        let mut g = SLOTS.lock();
        if let Some(pair) = g.take() {
            return Ok(Self(Some(pair)));
        }
        drop(g);
        let mut reserved = cache::reserve_cache_slots(2).map_err(|_| "no system-cache slots")?;
        let s1 = reserved.pop().ok_or("no system-cache slots")?;
        let s0 = reserved.pop().ok_or("no system-cache slots")?;
        Ok(Self(Some([s0, s1])))
    }

    fn pair_mut(&mut self) -> (&mut CacheSlot, &mut CacheSlot) {
        let [a, b] = self.0.as_mut().expect("SlotLease holds slots");
        (a, b)
    }
}

impl Drop for SlotLease {
    fn drop(&mut self) {
        if let Some(pair) = self.0.take() {
            *SLOTS.lock() = Some(pair);
        }
    }
}

static SLOTS: crate::kcore::SpinLock<Option<[CacheSlot; 2]>> =
    crate::kcore::SpinLock::new(crate::kcore::Rank::TableLeaf, None);

fn data_section(sop: section::Sop) -> *mut core::ffi::c_void {
    // SAFETY: nkfs's file's block, live while the volume is.
    unsafe { (*sop.as_ptr()).DataSectionObject }
}

/// Whether the `len` bytes of the view at `va` hold the file's bytes at
/// `offset` as nkfs made them.
fn holds_pattern(va: usize, offset: usize, len: usize) -> bool {
    // SAFETY: the caller made the range valid in a view it holds.
    (0..len)
        .all(|i| unsafe { ((va + i) as *const u8).read_volatile() } == nkfs::pattern(offset + i))
}

fn one_read(log: &[Record], offset: u64, pages: u32) -> Result<(), &'static str> {
    match log {
        [read]
            if read.major == IRP_MJ_READ
                && read.flags == PAGING_READ
                && read.offset == offset
                && read.length == pages * PAGE_SIZE as u32 =>
        {
            Ok(())
        }
        [read] if read.flags != PAGING_READ => {
            Err("a paging read's flags are not 0x43 with a normal priority")
        }
        [_] => Err("a paging read's offset or length is wrong"),
        _ => Err("not exactly one paging read"),
    }
}

fn run(verdicts: &mut Vec<(&'static str, Result<(), &'static str>)>) -> Result<(), &'static str> {
    let mut lease = SlotLease::acquire()?;
    let (slot, slot2) = lease.pair_mut();
    let lists_before = pfn::counts()[1..].to_vec();
    let volume = Volume::new()?;
    let sop = volume.sop();

    // A cache manager's section: rounded to 1 MiB, named by the file.
    let s = section::create_cache_manager_section(volume.file_ref(), 3 << 20)
        .map_err(|_| "no section")?;
    let again = section::create_cache_manager_section(volume.file_ref(), 1 << 20)
        .map_err(|_| "no second section")?;
    let ca = data_section(sop);
    verdicts.push((
        "mm.section",
        if ca.is_null() {
            Err("DataSectionObject is null with a section")
        } else if s.size() != 3 << 20 || again.size() != 1 << 20 {
            Err("a section's size is not what it was made with")
        } else {
            Ok(())
        },
    ));
    if section::extend_section(&again, 4 << 20) != Ok(4 << 20) || s.size() != 3 << 20 {
        return Err("extending a section did not grow it alone");
    }
    if !section::disable_modified_write(sop) {
        return Err("a file with a data section could not have modified writing disabled");
    }
    drop(again);
    if data_section(sop) != ca {
        return Err("dropping one of two sections changed the data section");
    }

    // A view maps without reading.
    cache::map_cache_view(&s, slot, 0, VIEW as u32).map_err(|_| "the view did not map")?;
    let v = slot.va();
    verdicts.push((
        "mm.section-view",
        if !nkfs::take_log().is_empty() {
            Err("mapping a view read the file")
        } else if cache::hard_fault_bytes(v, VIEW) != VIEW {
            Err("a fresh view's pages are not all in the file only")
        } else {
            Ok(())
        },
    ));

    // Asking for a byte reads its page and fifteen after it, in one
    // paging read of Windows' shape; then what is in memory needs no
    // read, and the last page of the view is read alone.
    let read = (|| {
        if cache::make_resident(v + 0x1234, 1, Resident::FaultIn) != Ok(true) {
            return Err("a page did not become resident");
        }
        one_read(&nkfs::take_log(), 0x1000, 16)?;
        if !holds_pattern(v + 0x1000, 0x1000, PAGE_SIZE) {
            return Err("the view does not hold the file's bytes");
        }
        // The rest of the cluster is in memory, though not in the view.
        if cache::make_resident(v + 0x2000, 15 * PAGE_SIZE, Resident::NoIo) != Ok(true) {
            return Err("pages read with a fault are not found in memory");
        }
        if !holds_pattern(v + 0x2000, 0x2000, 15 * PAGE_SIZE) {
            return Err("pages read with a fault do not hold the file's bytes");
        }
        if cache::make_resident(v + 0x20000, 1, Resident::NoIo) != Ok(false) {
            return Err("a page in the file only was found in memory");
        }
        // Read-ahead: into memory, not into the view.
        let ahead =
            cache::prefetch_for_cc(&s, 0x20000, 0x2000, 0).map_err(|_| "read-ahead failed")?;
        if cache::wait_prefetch(ahead) != STATUS_SUCCESS {
            return Err("read-ahead's status is not success");
        }
        one_read(&nkfs::take_log(), 0x20000, 16)?;
        if cache::make_resident(v + 0x20000, 0x10000, Resident::NoIo) != Ok(true)
            || !holds_pattern(v + 0x20000, 0x20000, 0x10000)
        {
            return Err("pages read ahead are not found in memory");
        }
        if cache::hard_fault_bytes(v, VIEW) != VIEW - 32 * PAGE_SIZE {
            return Err("the pages read are still counted as in the file only");
        }
        if cache::make_resident(v + VIEW - 1, 1, Resident::FaultIn) != Ok(true) {
            return Err("the last page did not become resident");
        }
        one_read(&nkfs::take_log(), (VIEW - PAGE_SIZE) as u64, 1)?;
        if !holds_pattern(v + VIEW - PAGE_SIZE, VIEW - PAGE_SIZE, PAGE_SIZE) {
            return Err("the last page does not hold the file's bytes");
        }
        Ok(())
    })();
    verdicts.push(("mm.section-read", read));

    // A page the cache manager overwrites is not read: in the file only,
    // it starts zeroed.
    let overwrite = (|| {
        let src = [0xC3u8; 0x20];
        // Guard-page and non-canonical addresses below kernel space must be
        // rejected with `STATUS_ACCESS_VIOLATION`, not passed to kernel copy.
        for bad in [
            crate::memory::user::USER_PROBE_ADDRESS as usize,
            0x0000_8000_0000_0000usize,
        ] {
            // SAFETY: negative test with non-user/non-kernel source address.
            if unsafe {
                cache::copy_to_cached_page(
                    v + 0x30000,
                    core::ptr::null::<u8>().wrapping_add(bad),
                    0,
                    8,
                )
            } != Err(nk_ntabi::status::STATUS_ACCESS_VIOLATION)
            {
                return Err("copy_to_cached_page accepted guard or non-canonical address");
            }
        }
        // SAFETY: a kernel buffer of that length.
        unsafe { cache::copy_to_cached_page(v + 0x30000, src.as_ptr(), 0x10, 0x20) }
            .map_err(|_| "copying to a cached page failed")?;
        if !nkfs::take_log().is_empty() {
            return Err("a page copied to was read");
        }
        // SAFETY: the page was just made valid in the view.
        let page = unsafe { core::slice::from_raw_parts((v + 0x30000) as *const u8, PAGE_SIZE) };
        if page[..0x10].iter().any(|&b| b != 0)
            || page[0x10..0x30] != src
            || page[0x30..].iter().any(|&b| b != 0)
        {
            return Err("a page copied to is not zero around what was copied");
        }
        cache::set_range_modified(v + 0x30000, PAGE_SIZE);
        if cache::make_resident(v + 0x31000, PAGE_SIZE, Resident::WillOverwrite) != Ok(true)
            || !nkfs::take_log().is_empty()
        {
            return Err("a page to be overwritten was read");
        }
        Ok(())
    })();
    verdicts.push(("mm.section-overwrite", overwrite));
    let hw_dirty = {
        use crate::lib::memory::pt::{Arch, Prot};
        let a = crate::arch::pt_arch();
        !a.dirty(a.leaf(crate::memory::Pa::ZERO, 0, Prot::RW))
    };
    let [_, standby, _, no_write] = pfn::counts();
    cache::unmap_cache_view(&s, slot, false);
    let [_, standby_after, _, no_write_after] = pfn::counts();
    // Mapped: pages 1 to 16, 32 to 47, 49 and 63 clean, 48 dirty, of a
    // section only the cache manager writes. Without hardware dirty
    // tracking every writable mapping counts as dirty (arm64).
    let (want_standby, want_no_write) = if hw_dirty { (34, 1) } else { (0, 35) };
    if no_write_after != no_write + want_no_write || standby_after != standby + want_standby {
        return Err(
            "unmapping the view did not put its pages on standby and the dirty one on modified-no-write",
        );
    }

    // A read that fails is the fault's error, and leaves the page in the
    // file only.
    nkfs::fail_read_at(Some(VIEW as u64));
    cache::map_cache_view(&s, slot2, VIEW as u64, VIEW as u32)
        .map_err(|_| "the second view did not map")?;
    let v2 = slot2.va();
    let failed = cache::make_resident(v2, 1, Resident::FaultIn);
    nkfs::fail_read_at(None);
    let reads = nkfs::take_log().len();
    // No IRP for the read: the fault fails, and waits for nothing.
    crate::io::paging::fail_next_allocation();
    let no_irp = cache::make_resident(v2, 1, Resident::FaultIn);
    verdicts.push((
        "mm.section-inpage-error",
        if failed != Err(STATUS_DEVICE_DATA_ERROR) {
            Err("a failed read is not the fault's status")
        } else if reads != 1 {
            Err("a failed read was not one paging read")
        } else if no_irp != Err(STATUS_INSUFFICIENT_RESOURCES) || !nkfs::take_log().is_empty() {
            Err("a read with no IRP is not the fault's failure for want of resources")
        } else if cache::hard_fault_bytes(v2, VIEW) != VIEW {
            Err("a page whose read failed is not in the file only")
        } else {
            Ok(())
        },
    ));

    // Touching a page of a view brings it in; a read that fails is the
    // touch's fault; a locked page stays and refuses a purge.
    let touched = (|| {
        let mut bytes = [0u8; 8];
        let at = v2 + 0x5000;
        // SAFETY: `at` is a mapped cache view page; touching it faults it in
        // via `mm::fault::page_fault`.
        unsafe { core::ptr::copy_nonoverlapping(at as *const u8, bytes.as_mut_ptr(), 8) };
        if bytes != core::array::from_fn::<u8, 8, _>(|i| nkfs::pattern(VIEW + 0x5000 + i)) {
            return Err("a touched page does not hold the file's bytes");
        }
        one_read(&nkfs::take_log(), (VIEW + 0x5000) as u64, 16)?;
        nkfs::fail_read_at(Some((VIEW + 0x30000) as u64));
        let failed = super::except::raises(
            crate::arch::seh_test::nk_seh_read,
            v2 + 0x30000,
            crate::kcore::seh::STATUS_IN_PAGE_ERROR,
        );
        nkfs::fail_read_at(None);
        if failed.is_err() || nkfs::take_log().len() != 1 {
            return Err("a touch whose read failed did not fault");
        }
        // SAFETY: an MDL over two resident pages of the view, locked
        // and unlocked here.
        unsafe {
            let mdl = crate::io::exports::IoAllocateMdl(
                at as *mut _,
                0x2000,
                0,
                0,
                core::ptr::null_mut(),
            );
            if mdl.is_null() {
                return Err("no MDL");
            }
            let locked = crate::io::mdl::probe_and_lock(
                mdl,
                crate::syscall::capture::PreviousMode::Kernel,
                0,
            );
            let held = flush::page_of_file(sop, (VIEW + 0x5000) as u64);
            let purge = flush::purge_section(sop, None, false);
            if locked.is_ok() {
                crate::io::exports::MmUnlockPages(mdl);
            }
            crate::io::exports::IoFreeMdl(mdl);
            let after = flush::page_of_file(sop, (VIEW + 0x5000) as u64);
            if locked.is_err() {
                return Err("pages of a view could not be locked");
            }
            if !matches!(held, flush::FilePage::Resident { references: 2, .. }) || purge {
                return Err("a locked page of a file is not held, or let a purge through");
            }
            if !matches!(after, flush::FilePage::Resident { references: 1, .. }) {
                return Err("unlocking did not let go of the page");
            }
        }
        Ok(())
    })();
    verdicts.push(("mm.section-fault", touched));

    // A flush writes exactly the modified pages, each run with the
    // paging flags and the cache manager's mark on the thread.
    cache::map_cache_view(&s, slot, 0, VIEW as u32).map_err(|_| "the view did not map again")?;
    let flushed = (|| {
        if cache::make_resident(v + 0x2000, 1, Resident::NoIo) != Ok(true) {
            return Err("a page on standby is not found again");
        }
        // SAFETY: the page was just made valid in the view.
        unsafe { ((v + 0x2008) as *mut u64).write_volatile(0x1122_3344_5566_7788) };
        let result = flush::flush_section(sop, Some((0, VIEW as u32)), None);
        let log = nkfs::take_log();
        let is_paging_write = |r: &Record| {
            r.major == IRP_MJ_WRITE && r.flags == PAGING_READ && r.cache_manager_active
        };
        let want_pages = if hw_dirty { 2 } else { 35 };
        if result.Status != STATUS_SUCCESS || result.Information != want_pages * PAGE_SIZE {
            return Err("a flush did not write the expected modified pages");
        }
        if hw_dirty {
            let write = |r: &Record, offset| {
                is_paging_write(r) && r.offset == offset && r.length == PAGE_SIZE as u32
            };
            if log.len() != 2 || !write(&log[0], 0x2000) || !write(&log[1], 0x30000) {
                return Err(
                    "a flush's writes are not the modified pages, with paging flags and the cache manager's mark",
                );
            }
        } else if log.is_empty() || !log.iter().all(is_paging_write) {
            return Err("a flush's writes do not carry paging flags and the cache manager's mark");
        }
        let data = nkfs::data();
        if data[0x2008..0x2010] != 0x1122_3344_5566_7788u64.to_le_bytes()
            || data[0x30010..0x30030] != [0xC3; 0x20]
            || data[0x30000] != 0
        {
            return Err("the file does not hold what was flushed");
        }
        match flush::page_of_file(sop, 0x2000) {
            flush::FilePage::Resident {
                modified: false,
                references: 1,
                ..
            } => {}
            _ => return Err("a flushed page is not clean and mapped"),
        }
        if flush::available_pages() == 0 {
            return Err("no page is available");
        }
        let again = flush::flush_section(sop, None, None);
        let again_log = nkfs::take_log();
        if hw_dirty {
            if again.Information != 0 || !again_log.is_empty() {
                return Err("a second flush wrote clean pages");
            }
        } else if again.Status != STATUS_SUCCESS
            || again_log
                .iter()
                .any(|r| r.offset <= 0x30000 && r.offset + u64::from(r.length) > 0x30000)
        {
            return Err("a second flush rewrote an unmapped clean page");
        }
        Ok(())
    })();
    verdicts.push(("mm.section-flush", flushed));
    cache::unmap_cache_view(&s, slot, false);
    let size = 0x1000i64;
    // SAFETY: the file's section object pointers and a size on this stack.
    let truncatable =
        unsafe { crate::memory::exports::MmCanFileBeTruncated(sop.as_ptr(), &raw const size) } != 0;
    verdicts.push((
        "mm.section-truncate",
        if !truncatable || !flush::can_file_be_truncated(sop, None) {
            Err("a file only the cache maps cannot be truncated")
        } else if !flush::only_system_cache_views(sop) {
            Err("the system cache's views are not all the file has")
        } else {
            Ok(())
        },
    ));

    // A purge that requires no views is refused while one is mapped,
    // and once it is unmapped discards every page, the dirty one too.
    let refused = flush::purge_section(sop, None, true);
    cache::unmap_cache_view(&s, slot2, false);
    let purged = flush::purge_section(sop, None, true);
    // A page locked (as by a cache MDL) across view eviction must move its
    // prototype PTE to Transition when the last mapping leaves, so a purge
    // after unlock does not dereference the cleared view_va.
    let mdl_evict_purge = (|| -> Result<(), &'static str> {
        cache::map_cache_view(&s, slot, 0, VIEW as u32)
            .map_err(|_| "could not remap view for mdl-evict-purge")?;
        let frame = cache::lock_page(slot.va() as u64).map_err(|_| "could not lock page")?;
        cache::unmap_cache_view(&s, slot, false);
        if flush::purge_section(sop, Some((0, PAGE_SIZE as u32)), false) {
            // SAFETY: `frame` was locked by `cache::lock_page` above.
            let _ = unsafe { cache::unlock_page(frame) };
            return Err("purge succeeded while page was still locked");
        }
        // SAFETY: `frame` was locked by `cache::lock_page` above.
        if !unsafe { cache::unlock_page(frame) } {
            return Err("unlock_page did not recognize section frame");
        }
        if !flush::purge_section(sop, Some((0, PAGE_SIZE as u32)), false) {
            return Err("purge failed after unlocking evicted page");
        }
        // Discard any remaining pages the clustered fault brought in so
        // the control area can be reaped when `s` drops below.
        if !flush::purge_section(sop, None, true) {
            return Err("full purge after mdl-evict-purge failed");
        }
        Ok(())
    })();
    drop(s);
    let leftover = !data_section(sop).is_null();
    drop(volume);
    let lists_after = pfn::counts()[1..].to_vec();
    verdicts.push((
        "mm.section-purge",
        if refused {
            Err("a purge requiring no views was allowed with a view mapped")
        } else if !purged {
            Err("a purge with no view mapped was refused")
        } else if leftover {
            Err("the data section outlived its sections, views and pages")
        } else if lists_after != lists_before {
            Err("pages of the file are still on the standby or modified lists")
        } else {
            Ok(())
        },
    ));
    verdicts.push(("mm.section-mdl-evict-purge", mdl_evict_purge));
    Ok(())
}
