//! The boot self-tests, in the order they run.
//!
//! The driver tests exercise real driver binaries. Each driver is a boot
//! module the loader read from the EFI system partition. A module that is
//! not there (its fixture was not downloaded, or does not exist for this
//! architecture) makes its tests SKIP.

#![allow(deprecated)]

mod absent;
mod ahcibus;
mod alpc;
mod apc;
mod base;
mod bench_r0;
mod bitmap;
mod callback;
mod cancel;
mod ci;
mod clock;
mod cm;
mod cmnotify;
mod counted;
mod crypto;
mod csq;
mod diskio;
mod display;
mod dma;
mod dos_devices;
mod dpc;
mod driver_api;
mod echo;
mod em;
mod etw;
mod ex;
pub(crate) mod except;
mod exlock;
mod expand;
mod fat;
mod fbcon;
mod fsd;
mod hal;
mod hardening;
mod hives;
mod interrupt;
mod iommu;
mod iosupport;
mod keutil;
mod library;
mod loader;
mod mmio;
mod mslib;
pub(crate) mod mup;
mod mutex;
mod neg;
pub(crate) use neg::early_panic;
mod net_ndis;
mod net_tcpip;
mod nkfs;
mod nkfs_cc;
mod nkfs_mm;
mod nkfs_mount;
mod ntfs;
mod null;
mod nvme;
mod ob;
mod open;
mod oracle;
mod pci;
mod pend;
mod phase5;
mod pnp;
mod pnp_rebalance;
mod po;
mod pofx;
mod ps2_kbd;
mod ramdisk;
mod range;
mod rawfs;
mod request;
mod requestor;
mod resource;
mod review;
mod rtl;
mod rtl_more;
mod se;
mod seh;
mod serial;
mod service;
mod setoken;
mod sioctl;
mod smp;
mod stack;
mod startio;
mod storage;
mod stordirect;
mod testdisk;
mod thread;
mod timer;
mod timer2;
mod usb_kbd;
mod user;
mod volumes;
mod wait;
mod waits;
mod whea;
mod without;
mod work;

use crate::io::file::{self, OpenRequest};
use crate::memory;
use crate::test::Group;
use nk_ntabi::status::NTSTATUS;

/// Open `name` the way the oracle's plain `open` step does, for a
/// handle.
fn open(name: &str) -> Result<u64, NTSTATUS> {
    file::open(&OpenRequest::new(name))
        .map(|(handle, _)| handle)
        .map_err(nk_ntabi::status::NtError::as_raw)
}

/// Open `name` as [`open`] does, on behalf of user mode: the handle is
/// one that requests made as user mode may go by.
/// Run a selftest closure with a `KernelMode` [`Requestor`].
pub(super) fn with_kernel_rq<R>(f: impl FnOnce(&crate::syscall::capture::Requestor<'_>) -> R) -> R {
    // SAFETY: selftest harness running in kernel mode.
    let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
    f(&rq)
}

fn open_as_user(name: &str) -> Result<u64, NTSTATUS> {
    let request = OpenRequest::new(name);
    file::open_for(&request, &crate::syscall::capture::Requestor::user())
        .map(|(handle, _)| handle)
        .map_err(nk_ntabi::status::NtError::as_raw)
}

/// Where the tests that make requests as user mode keep the two
/// buffers of a request: far above any memory firmware has.
const USER_INPUT: u64 = 0x4E4B_0000_0000;
const USER_OUTPUT: u64 = 0x4E4C_0000_0000;

/// A buffer in the user range, as a user-mode program has its buffers
/// in its address space: whole pages, mapped while this lives.
struct UserMemory {
    va: u64,
    len: usize,
}

impl UserMemory {
    /// Map pages at `va` and put `bytes` at their start. No bytes, no
    /// pages: an empty buffer is no buffer.
    fn new(va: u64, bytes: &[u8]) -> Result<Self, &'static str> {
        let memory = Self {
            va,
            len: bytes.len(),
        };
        if !bytes.is_empty() {
            memory::user::map_pages(va, memory.pages()).map_err(|_| "cannot map user pages")?;
            // SAFETY: the pages just mapped, which hold the bytes.
            unsafe { (va as *mut u8).copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
        }
        Ok(memory)
    }

    fn pages(&self) -> usize {
        self.len.div_ceil(memory::PAGE_SIZE)
    }

    /// The buffer, as a request names it.
    fn buffer(&self) -> file::Buffer {
        if self.len == 0 {
            file::Buffer::NONE
        } else {
            // SAFETY: `self.va` is a mapped user buffer of `self.len` bytes.
            unsafe {
                file::Buffer::from_raw(
                    core::ptr::with_exposed_provenance_mut(self.va as usize),
                    self.len,
                )
            }
        }
    }

    /// What the buffer holds now.
    fn contents(&self) -> alloc::vec::Vec<u8> {
        let mut bytes = alloc::vec![0; self.len];
        if self.len != 0 {
            // SAFETY: the pages mapped by `new`.
            unsafe { (self.va as *const u8).copy_to_nonoverlapping(bytes.as_mut_ptr(), self.len) };
        }
        bytes
    }
}

impl Drop for UserMemory {
    fn drop(&mut self) {
        if self.len != 0 {
            memory::user::unmap_pages(self.va, self.pages());
        }
    }
}

/// Every test group, file by file. `test=` on the command line selects
/// among them. A file lists its own groups.
pub(crate) static GROUPS: &[&[&Group]] = &[
    base::GROUPS,
    pci::GROUPS,
    mmio::GROUPS,
    interrupt::GROUPS,
    dma::GROUPS,
    clock::GROUPS,
    smp::GROUPS,
    dpc::GROUPS,
    timer::GROUPS,
    timer2::GROUPS,
    keutil::GROUPS,
    thread::GROUPS,
    seh::GROUPS,
    except::GROUPS,
    expand::GROUPS,
    wait::GROUPS,
    apc::GROUPS,
    ob::GROUPS,
    rtl::GROUPS,
    bitmap::GROUPS,
    rtl_more::GROUPS,
    counted::GROUPS,
    range::GROUPS,
    resource::GROUPS,
    se::GROUPS,
    setoken::GROUPS,
    alpc::GROUPS,
    cm::GROUPS,
    cmnotify::GROUPS,
    hal::GROUPS,
    absent::GROUPS,
    po::GROUPS,
    pofx::GROUPS,
    em::GROUPS,
    without::GROUPS,
    whea::GROUPS,
    csq::GROUPS,
    review::GROUPS,
    mutex::GROUPS,
    work::GROUPS,
    ex::GROUPS,
    exlock::GROUPS,
    callback::GROUPS,
    pend::GROUPS,
    open::GROUPS,
    requestor::GROUPS,
    stack::GROUPS,
    pnp::GROUPS,
    pnp_rebalance::GROUPS,
    request::GROUPS,
    iosupport::GROUPS,
    startio::GROUPS,
    diskio::GROUPS,
    rawfs::GROUPS,
    nkfs_mount::GROUPS,
    fat::GROUPS,
    ntfs::GROUPS,
    ramdisk::GROUPS,
    mup::GROUPS,
    nkfs_mm::GROUPS,
    nkfs_cc::GROUPS,
    service::GROUPS,
    driver_api::GROUPS,
    etw::GROUPS,
    loader::GROUPS,
    library::GROUPS,
    fsd::GROUPS,
    null::GROUPS,
    mslib::GROUPS,
    sioctl::GROUPS,
    cancel::GROUPS,
    oracle::GROUPS,
    neg::GROUPS,
    storage::GROUPS,
    nvme::GROUPS,
    echo::GROUPS,
    serial::GROUPS,
    ps2_kbd::GROUPS,
    usb_kbd::GROUPS,
    display::GROUPS,
    fbcon::GROUPS,
    phase5::GROUPS,
    volumes::GROUPS,
    stordirect::GROUPS,
    crypto::GROUPS,
    net_ndis::GROUPS,
    net_tcpip::GROUPS,
    user::GROUPS,
    hardening::GROUPS,
    bench_r0::GROUPS,
    ci::GROUPS,
    iommu::GROUPS,
];

/// Everything the kernel owns that a test or a driver can leak. Compared
/// around every test group, and before loading a driver and after
/// unloading it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Resources {
    pool_blocks: usize,
    pool_bytes: usize,
    /// The IRQL: a test that returns with it raised left a lock held or
    /// forgot to lower it.
    irql: u8,
    /// Frames that are free or held in a store the kernel keeps for good
    /// (pool arenas, page tables). Those stores grow on first use; that
    /// is not a leak, and anything else that takes frames is.
    spare_frames: u64,
    /// Entries in the object namespace: device names, symbolic links,
    /// driver objects. The directories made at boot are counted too,
    /// and never change.
    names: usize,
    /// Threads that exist: a test waits for the ones it made to end.
    threads: u32,
    /// Kernel handles open.
    handles: usize,
    /// Trace providers registered: a driver unregisters what it
    /// registered.
    providers: usize,
}

pub(crate) fn resources() -> Resources {
    loop {
        let (gen_before, in_flight_before) = crate::kcore::thread::uncounted_state();
        if in_flight_before != 0 {
            if crate::kcore::irql::current() == crate::kcore::irql::PASSIVE_LEVEL {
                crate::kcore::thread::yield_now();
            } else {
                core::hint::spin_loop();
            }
            continue;
        }
        let pool = memory::pool::usage();
        // The handle table keeps its own storage once it has grown.
        let (table_blocks, table_bytes) = crate::object::handle::storage();
        // The registry keeps what is written to it.
        let (registry_blocks, registry_bytes) = crate::registry::storage();
        // Hardware error sources keep their table and what they removed.
        let (whea_blocks, whea_bytes) = crate::hwerror::storage();
        // The HAL keeps the list of firmware tables it once made.
        let (hal_blocks, hal_bytes) = crate::hal::acpi::storage();
        // Permanent session records and view-table arrays live for the boot.
        let (session_blocks, session_bytes) = crate::process::session::storage();
        // Executive worker threads come and go as work waits for them.
        let (worker_blocks, worker_bytes, worker_frames) =
            crate::kcore::thread::uncounted_storage();
        // The cached MUI registry info table lives for the boot once built.
        let (locale_blocks, locale_bytes) = crate::testhooks::locale_storage();
        let snapshot = Resources {
            pool_blocks: pool.blocks
                - table_blocks
                - registry_blocks
                - whea_blocks
                - hal_blocks
                - session_blocks
                - worker_blocks
                - locale_blocks,
            pool_bytes: pool.bytes
                - table_bytes
                - registry_bytes
                - whea_bytes
                - hal_bytes
                - session_bytes
                - worker_bytes
                - locale_bytes,
            irql: crate::kcore::irql::current(),
            spare_frames: memory::free_frame_count()
                + memory::pool::frames()
                + memory::map::table_frames()
                + worker_frames,
            names: crate::object::count(),
            threads: crate::kcore::thread::count(),
            handles: crate::object::handle::count(),
            providers: crate::tracing::registered(),
        };
        let (gen_after, in_flight_after) = crate::kcore::thread::uncounted_state();
        if in_flight_after == 0 && gen_after == gen_before {
            return snapshot;
        }
    }
}
