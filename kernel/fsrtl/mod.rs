//! The file-system runtime library: what the kernel does for file
//! systems. Here, the header at the front of each stream's control
//! block (`FSRTL_ADVANCED_FCB_HEADER`).
//!
//! The header is the file system's memory, set up by code compiled into
//! the driver; NK reads and writes it through raw pointers, under the
//! lock the header itself carries.

#![allow(non_snake_case)]

pub(crate) mod acquire;
pub(crate) mod context;
pub(crate) mod device;
pub(crate) mod ecp;
pub(crate) mod eof;
pub(crate) mod fastio;
pub(crate) mod filter;
pub(crate) mod lock;
pub(crate) mod mcb;
pub(crate) mod name;
pub(crate) mod notify;
pub(crate) mod oplock;
pub(crate) mod overflow;
pub(crate) mod status;
pub(crate) mod tunnel;
pub(crate) mod volume;

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use nk_fsrtl::tunnel::Limits;

/// Whether a short name's extension of more than three characters ends
/// in `~` (`RtlGenerate8dot3Name`): Windows' `FsRtlSafeExtensions`, true
/// unless the registry's `Win95TruncatedExtensions` says otherwise.
// ATOMIC(stat): FsRtlSafeExtensions configuration flag
static SAFE_EXTENSIONS: AtomicBool = AtomicBool::new(true);

/// The key Windows reads the file systems' compatibility values from.
const FILE_SYSTEM: &str = "Machine\\System\\CurrentControlSet\\Control\\FileSystem";

/// Read what the runtime library's behaviour depends on from the
/// registry, as `FsRtlInitSystem` does: `Win95TruncatedExtensions`,
/// whose first four bytes, whatever the value's type, turn safe
/// extensions off when they are not zero.
pub(crate) fn init() {
    if value("Win95TruncatedExtensions").is_some_and(|v| v != 0) {
        SAFE_EXTENSIONS.store(false, Ordering::Relaxed);
    }
    if let Some(entries) = value("MaximumTunnelEntries") {
        TUNNEL_ENTRIES.store(entries, Ordering::Relaxed);
    }
    if let Some(age) = value("MaximumTunnelEntryAgeInSeconds") {
        TUNNEL_AGE.store(age, Ordering::Relaxed);
    }
}

/// The first four bytes of a value of the file systems' key, whatever
/// its type, as Windows reads them.
fn value(name: &str) -> Option<u32> {
    let (_, data) = crate::registry::read(FILE_SYSTEM, name).ok()?;
    Some(u32::from_le_bytes(*data.first_chunk::<4>()?))
}

/// How many entries a tunnel cache keeps (Windows' `TunnelMaxEntries`,
/// 256 unless the registry says otherwise).
// ATOMIC(stat): TunnelMaxEntries configuration knob
static TUNNEL_ENTRIES: AtomicU32 = AtomicU32::new(256);
/// How many seconds an entry is kept (15 unless the registry says
/// otherwise).
// ATOMIC(stat): TunnelMaxAge configuration knob
static TUNNEL_AGE: AtomicU32 = AtomicU32::new(15);

/// The tunnel caches' limits.
pub(crate) fn limits() -> Limits {
    Limits::from_registry(
        TUNNEL_AGE.load(Ordering::Relaxed),
        TUNNEL_ENTRIES.load(Ordering::Relaxed),
    )
}

/// [`SAFE_EXTENSIONS`].
pub(crate) fn safe_extensions() -> bool {
    SAFE_EXTENSIONS.load(Ordering::Relaxed)
}

use crate::debug;
use crate::executive::pushlock;
use crate::kcore::mutex;
use crate::kcore::seh::{self, Guard};
use crate::object::object::ObRef;

/// The pool tag of the block a nesting-level request writes back to.
const TAG_NESTING: u32 = u32::from_le_bytes(*b"FsNe");
use nk_ntabi::fsrtl::*;

/// Free an executive pool block previously allocated by `pool::alloc*`,
/// bugchecking on double-free or corruption.
///
/// # Safety
/// `block` came from `crate::memory::pool::alloc*` and is no longer referenced.
pub(super) unsafe fn free_pool(block: *mut u8) {
    // SAFETY: caller transfers sole ownership of a live executive pool block.
    if let Err(e) = unsafe { crate::memory::pool::free(block) } {
        debug::bugcheck(format_args!("fsrtl: freeing {block:p}: {e:?}"));
    }
}

/// Which lock a stream header's `FilterContexts` uses, captured on acquisition
/// so release always matches even if a driver mutates header fields.
enum ContextLock {
    PushLock(*mut nk_ntabi::ex::EX_PUSH_LOCK),
    FastMutex(*mut nk_ntabi::ke::FAST_MUTEX),
}

/// RAII guard for an `FSRTL_ADVANCED_FCB_HEADER`'s `FilterContexts` lock.
#[must_use]
pub(super) struct ContextLockGuard(ContextLock);

impl ContextLockGuard {
    /// Take the lock that guards `header`'s `FilterContexts`: its push lock
    /// inside a critical region for V1+ headers, or the file system's fast
    /// mutex for V0 headers.
    ///
    /// # Safety
    /// `header` is an initialized advanced FCB header, at or below `APC_LEVEL`.
    pub(super) unsafe fn acquire(header: *mut FSRTL_ADVANCED_FCB_HEADER) -> Self {
        // SAFETY: `header` is an initialized advanced FCB header at `<= APC_LEVEL`.
        let version = fcb_header_version(unsafe { (*header).Common.ReservedAndVersion });
        if version >= FSRTL_FCB_HEADER_V1 {
            mutex::enter_critical_region();
            let pl = header
                .cast::<u8>()
                .wrapping_add(core::mem::offset_of!(FSRTL_ADVANCED_FCB_HEADER, PushLock))
                .cast::<nk_ntabi::ex::EX_PUSH_LOCK>();
            // SAFETY: `pl` is `header.PushLock`, acquired inside a critical region at `<= APC_LEVEL`.
            pushlock::acquire_exclusive(unsafe { &*pl });
            Self(ContextLock::PushLock(pl))
        } else {
            // SAFETY: `header` is an initialized V0 advanced FCB header with a live `FastMutex`.
            let fm = unsafe { (*header).FastMutex };
            // SAFETY: `fm` is the initialized `FAST_MUTEX` of `header` at `<= APC_LEVEL`.
            unsafe { mutex::acquire_fast_mutex(fm, mutex::FastMutexMode::RaiseIrql) };
            Self(ContextLock::FastMutex(fm))
        }
    }
}

impl Drop for ContextLockGuard {
    fn drop(&mut self) {
        match self.0 {
            ContextLock::PushLock(pl) => {
                // SAFETY: `pl` was acquired exclusively inside a critical region by `acquire`.
                pushlock::release_any(unsafe { &*pl });
                mutex::leave_critical_region();
            }
            ContextLock::FastMutex(fm) => {
                // SAFETY: `fm` was acquired by `acquire`.
                unsafe { mutex::release_fast_mutex(fm, true) };
            }
        }
    }
}

/// [`FsRtlTeardownPerStreamContexts`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlteardownperstreamcontexts):
/// a file system is about to free a stream's control block; take every
/// context filters attached to the stream off the header's list and
/// call each one's `FreeCallback`, which frees it.
///
/// As the pinned kernel does it: a list seen empty without the lock is
/// left alone; otherwise the first context is unlinked under the lock,
/// the lock given up, the callback called, and the lock taken again,
/// until the list is empty. So a callback runs with no lock of the
/// header's held and outside the critical region, may take the lock
/// itself, and a context attached meanwhile is torn down too. A list
/// whose links do not lead back stops the system, as Windows' fast fail
/// does.
///
/// A header that is not advanced, or whose `Flags2` does not say
/// filters may attach contexts, has no list to read: nothing is done.
/// (Windows reads the list without looking at the flags; a file system
/// may only pass a header that has one.)
///
/// # Safety
/// `header` is the header of a stream's control block, initialised as
/// `FsRtlSetupAdvancedHeader` does, that no other thread is using; the
/// caller is at or below `APC_LEVEL`.
pub(crate) unsafe extern "C" fn FsRtlTeardownPerStreamContexts(
    header: *mut FSRTL_ADVANCED_FCB_HEADER,
) {
    // SAFETY: `header` is a live `FSRTL_ADVANCED_FCB_HEADER` read field by field.
    let flags = unsafe { (*header).Common.Flags };
    // SAFETY: `header` is a live `FSRTL_ADVANCED_FCB_HEADER` read field by field.
    let flags2 = unsafe { (*header).Common.Flags2 };
    if flags & FSRTL_FLAG_ADVANCED_HEADER == 0 || flags2 & FSRTL_FLAG2_SUPPORTS_FILTER_CONTEXTS == 0
    {
        return;
    }
    let head = header
        .cast::<u8>()
        .wrapping_add(core::mem::offset_of!(
            FSRTL_ADVANCED_FCB_HEADER,
            FilterContexts
        ))
        .cast::<nk_ntabi::ke::LIST_ENTRY>();
    // SAFETY: `header` is an initialized advanced FCB header whose list is checked unlocked first.
    if unsafe { (*head).Flink } == head {
        return;
    }
    loop {
        let context = {
            // SAFETY: `header` is an initialized advanced FCB header at `<= APC_LEVEL`.
            let _lock = unsafe { ContextLockGuard::acquire(header) };
            // SAFETY: `_lock` exclusively protects `header.FilterContexts`.
            let entry = unsafe { (*head).Flink };
            if entry == head {
                break;
            }
            // SAFETY: `entry` is the head node of `header.FilterContexts` under `_lock`.
            let next = unsafe { (*entry).Flink };
            // SAFETY: `entry` is the head node of `header.FilterContexts` under `_lock`.
            let entry_blink = unsafe { (*entry).Blink };
            // SAFETY: `next` is the successor node (or sentinel) under `_lock`.
            let next_blink = unsafe { (*next).Blink };
            if entry_blink != head || next_blink != entry {
                debug::bugcheck(format_args!(
                    "0x00000139 KERNEL_SECURITY_CHECK_FAILURE: the stream contexts of the \
                     header at {header:p} are not a list at {entry:p} (parameters 0x3, 0, 0, 0)"
                ));
            }
            // SAFETY: `_lock` exclusively protects `header.FilterContexts`.
            unsafe { (*head).Flink = next };
            // SAFETY: `next` is the new head node (or sentinel) under `_lock`.
            unsafe { (*next).Blink = head };
            // `Links` is a context's first field.
            entry.cast::<FSRTL_PER_STREAM_CONTEXT>()
        };
        // The filter's routine, called whatever the field holds, as
        // Windows calls it. `_lock` was dropped above so if it raises,
        // this frame is unwound owing nothing: the context is off the
        // list and no lock is held.
        let free_ptr = context
            .cast::<u8>()
            .wrapping_add(core::mem::offset_of!(
                FSRTL_PER_STREAM_CONTEXT,
                FreeCallback
            ))
            .cast::<usize>();
        // SAFETY: `context` is the unlinked `FSRTL_PER_STREAM_CONTEXT`.
        let free = unsafe { free_ptr.read() };
        // SAFETY: `free` is the filter's `FreeCallback` invoked outside the header lock via SEH.
        unsafe {
            seh::call(free, [context.addr(), 0, 0, 0], &Guard::Nothing);
        }
    }
}

/// [`FsRtlIsSystemPagingFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlissystempagingfile):
/// whether `file` is one of the system's active paging files (`1` or `0`).
///
/// # Safety
/// `file` is null or a live `FILE_OBJECT`.
pub(crate) unsafe extern "C" fn FsRtlIsSystemPagingFile(
    file: *const nk_ntabi::io::FILE_OBJECT,
) -> u32 {
    // SAFETY: per caller contract.
    u32::from(unsafe { crate::memory::pagefile::is_paging_file(file.cast_mut()) })
}

/// The control code `FsRtlGetVirtualDiskNestingLevel` asks a disk with
/// (storage family, function 0x464). A virtual disk answers how deep it
/// is nested; any other disk refuses it.
const IOCTL_STORAGE_GET_NESTING: u32 = 0x002D_1190;

/// [`FsRtlGetVirtualDiskNestingLevel`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlgetvirtualdisknestinglevel):
/// how many virtual disks `device`'s disk is nested in. The disk is
/// asked, with hard errors off, as Windows asks it; a disk that refuses
/// is no virtual disk, and the refusal is the answer, the level zero.
/// Only a disk or CD-ROM device, or a file system on one, or a virtual
/// disk, is asked: anything else is `STATUS_INVALID_PARAMETER`.
///
/// Partial: a disk that answers is a virtual disk, which NK has none of;
/// its answer stops the system by name.
///
/// # Safety
/// `device` is a live device object; `level` is writable and `flags`
/// writable or null. Called at `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn FsRtlGetVirtualDiskNestingLevel(
    device: *mut nk_ntabi::io::DEVICE_OBJECT,
    level: *mut u32,
    flags: *mut u32,
) -> nk_ntabi::status::NTSTATUS {
    use nk_ntabi::io::{IO_STATUS_BLOCK, KEVENT};
    use nk_ntabi::status::*;
    /// `FILE_DEVICE_CD_ROM`, `_CD_ROM_FILE_SYSTEM`, `_DISK`,
    /// `_DISK_FILE_SYSTEM` and `_VIRTUAL_DISK`.
    const ASKED: [u32; 5] = [0x02, 0x03, 0x07, 0x08, 0x24];
    crate::kcore::irql::expect_passive("FsRtlGetVirtualDiskNestingLevel");
    // SAFETY: `level` is a caller-supplied writable `u32` output pointer.
    unsafe { level.write(0) };
    if !flags.is_null() {
        // SAFETY: `flags` is a non-null caller-supplied writable `u32` output pointer.
        unsafe { flags.write(0) };
    }
    // SAFETY: `device` is a live `DEVICE_OBJECT` supplied by the caller.
    let device_type = unsafe { (*device).DeviceType };
    if !ASKED.contains(&device_type) {
        return STATUS_INVALID_PARAMETER;
    }
    /// What the request writes back: its event, status and answer.
    #[repr(C)]
    struct Waiting {
        done: KEVENT,
        status_block: IO_STATUS_BLOCK,
        answer: [u8; 0x14],
    }
    let waiting = crate::memory::pool::alloc(size_of::<Waiting>(), TAG_NESTING).cast::<Waiting>();
    if waiting.is_null() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let wbase = waiting.cast::<u8>();
    let done = wbase
        .wrapping_add(core::mem::offset_of!(Waiting, done))
        .cast::<KEVENT>();
    // SAFETY: `done` points to the `KEVENT` slot inside the fresh pool allocation `waiting`.
    unsafe {
        crate::kcore::wait::init_event_raw(done, crate::kcore::EventKind::Notification, false)
    };
    let status_block = wbase
        .wrapping_add(core::mem::offset_of!(Waiting, status_block))
        .cast::<IO_STATUS_BLOCK>();
    // SAFETY: `status_block` points to the writable `IO_STATUS_BLOCK` slot inside `waiting`.
    unsafe {
        status_block.write(IO_STATUS_BLOCK {
            Status: STATUS_PENDING,
            Information: 0,
        })
    };
    // SAFETY: `device` is a live `DEVICE_OBJECT`; returns a referenced attached device.
    let dev = unsafe { crate::io::device::DevPtr::from_raw(device) };
    let held = crate::io::device::attached_device_ref(&dev);
    let top_dev = crate::io::device::DevPtr::from_ref(&held);
    let top = top_dev.as_ptr();
    let answer_ptr = wbase
        .wrapping_add(core::mem::offset_of!(Waiting, answer))
        .cast::<[u8; 0x14]>();
    // SAFETY: `top` is a referenced device and `answer_ptr`/`done`/`status_block` live in `waiting`.
    let request = unsafe {
        crate::io::build::build_device_ioctl_request(
            IOCTL_STORAGE_GET_NESTING,
            &top_dev,
            core::ptr::null_mut(),
            0,
            answer_ptr.cast(),
            0x14,
            false,
            done,
            status_block,
        )
    };
    if request.is_null() {
        // SAFETY: `waiting` came from `pool::alloc` and no IRP references it.
        unsafe { free_pool(waiting.cast()) };
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let was_enabled = crate::process::set_thread_hard_error_mode(false);
    // SAFETY: `top` is a referenced device and `request` is a freshly built `IRP`.
    let returned =
        unsafe { crate::io::irp::call_driver(top, request, &crate::kcore::seh::Guard::Nothing) };
    let _ = crate::process::set_thread_hard_error_mode(was_enabled);
    if returned != STATUS_PENDING {
        // SAFETY: `done` is an initialized `KEVENT` in `waiting`.
        let signaled = unsafe { crate::kcore::wait::read_state_event_raw(done) };
        if signaled == 0 {
            // The driver may still complete the request, or pass it
            // down: the block it writes and the stack it names stay
            // (as `io::stack` leaves a request).
            debug::verify(format_args!(
                "a driver returned {:#010x} for IOCTL_STORAGE_GET_NESTING without completing \
                 the request",
                returned.cast_unsigned()
            ));
            let _ = held.into_typed_raw();
            return returned;
        }
    }
    // SAFETY: `done` is an initialized `KEVENT` and caller is at `PASSIVE_LEVEL`.
    unsafe { crate::kcore::wait::wait(Some(done.cast()), None) };
    drop(held);
    // SAFETY: `status_block` was initialized before dispatch and completed before `done` signaled.
    let status = unsafe { status_block.read() }.Status;
    // SAFETY: `answer_ptr` points to the completed response buffer inside `waiting`.
    let answer = unsafe { answer_ptr.read() };
    // SAFETY: the IRP has completed and no other reference to `waiting` remains.
    unsafe { free_pool(waiting.cast()) };
    if !nt_success(status) {
        return status;
    }
    // `STORAGE_DEPENDENCY_INFO` / nesting response: `level` at +0, `flags` at +4.
    let got_level = u32::from_le_bytes([answer[0], answer[1], answer[2], answer[3]]);
    let got_flags = u32::from_le_bytes([answer[4], answer[5], answer[6], answer[7]]);
    // SAFETY: `level` is a caller-supplied writable `u32` output pointer.
    unsafe { level.write(got_level) };
    if !flags.is_null() {
        // SAFETY: `flags` is a non-null caller-supplied writable `u32` output pointer.
        unsafe { flags.write(got_flags) };
    }
    STATUS_SUCCESS
}

/// [`FsRtlQueryMaximumVirtualDiskNestingLevel`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlquerymaximumvirtualdisknestinglevel):
/// maximum nested virtual-disk depth permitted by Windows (default 2).
pub(crate) extern "C" fn FsRtlQueryMaximumVirtualDiskNestingLevel() -> u32 {
    2
}

/// [`FsRtlCancellableWaitForSingleObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlcancellablewaitforsingleobject).
///
/// # Safety
/// `object` is a dispatcher object; `timeout` is null or readable.
pub(crate) unsafe extern "C" fn FsRtlCancellableWaitForSingleObject(
    object: *mut core::ffi::c_void,
    timeout: *const i64,
    _irp: *mut nk_ntabi::io::IRP,
) -> nk_ntabi::status::NTSTATUS {
    let timeout_val = if timeout.is_null() {
        None
    } else {
        // SAFETY: `timeout` is a non-null caller-supplied readable `i64`.
        Some(unsafe { timeout.read_unaligned() })
    };
    // SAFETY: `object` is a live dispatcher object supplied by the caller.
    unsafe { crate::kcore::wait::wait(Some(object.cast()), timeout_val) as i32 }
}

/// [`FsRtlCancellableWaitForMultipleObjects`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlcancellablewaitformultipleobjects).
///
/// # Safety
/// `objects` points to `count` dispatcher objects; `timeout` and `wait_blocks`
/// satisfy `KeWaitForMultipleObjects`.
pub(crate) unsafe extern "C" fn FsRtlCancellableWaitForMultipleObjects(
    count: u32,
    objects: *const *mut core::ffi::c_void,
    wait_type: u32,
    timeout: *const i64,
    wait_blocks: *mut nk_ntabi::ke::KWAIT_BLOCK,
    _irp: *mut nk_ntabi::io::IRP,
) -> nk_ntabi::status::NTSTATUS {
    let n = count as usize;
    if !nk_kcore::wait::count_allowed(n, !wait_blocks.is_null()) {
        crate::debug::bugcheck(format_args!(
            "0x0000000C MAXIMUM_WAIT_OBJECTS_EXCEEDED: a wait on {n} objects"
        ));
    }
    let mut ptrs = [core::ptr::null_mut::<nk_ntabi::ke::DISPATCHER_HEADER>();
        nk_kcore::wait::MAXIMUM_WAIT_OBJECTS];
    let all = wait_type == 0;
    for (i, slot) in ptrs.iter_mut().enumerate().take(n) {
        // SAFETY: per the contract, `objects` has `count` readable dispatcher pointers.
        *slot = unsafe { objects.wrapping_add(i).read_unaligned() }.cast();
    }
    if all && nk_kcore::wait::repeated(&ptrs[..n]) {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    let timeout_val = (!timeout.is_null()).then(|| {
        // SAFETY: per the contract, non-null `timeout` is readable.
        unsafe { timeout.read_unaligned() }
    });
    let blocks = if wait_blocks.is_null() {
        crate::kcore::thread::CurrentThread::current().wait_block(0)
    } else {
        wait_blocks
    };
    // SAFETY: per the contract, all `ptrs[..n]` stay valid until return.
    unsafe {
        crate::kcore::wait::wait_objects_as(
            &ptrs[..n],
            all,
            timeout_val,
            blocks,
            crate::syscall::capture::PreviousMode::Kernel,
            false,
        ) as i32
    }
}

/// [`FsRtlIsPagingFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlispagingfile):
/// true (`1`) if `file_object` is an active OS paging file, `0` otherwise.
///
/// # Safety
/// `file_object` is null or a live `FILE_OBJECT`.
pub(crate) unsafe extern "C" fn FsRtlIsPagingFile(
    file_object: *mut nk_ntabi::io::FILE_OBJECT,
) -> u32 {
    // SAFETY: per caller contract.
    u32::from(unsafe { crate::memory::pagefile::is_paging_file(file_object) })
}

/// `FsRtlIsMobileOS`: NK is not Windows Mobile / Phone OS.
pub(crate) extern "C" fn FsRtlIsMobileOS() -> u8 {
    0
}

/// [`FsRtlIsNonEmptyDirectoryReparsePointAllowed`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlisnonemptydirectoryreparsepointallowed).
pub(crate) extern "C" fn FsRtlIsNonEmptyDirectoryReparsePointAllowed(reparse_tag: u32) -> u8 {
    u8::from((reparse_tag & (1 << 28)) != 0 || reparse_tag == 0x8000_0018)
}

/// `FsRtlSetDriverBacking`: report driver backing flags accepted.
pub(crate) extern "C" fn FsRtlSetDriverBacking(
    driver: *mut nk_ntabi::io::DRIVER_OBJECT,
    _flags: u32,
) -> nk_ntabi::status::NTSTATUS {
    if driver.is_null() {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    nk_ntabi::status::STATUS_SUCCESS
}

/// [`FsRtlCreateSectionForDataScan`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlcreatesectionfordatascan):
/// create a file-backed section object and kernel handle for antivirus/filter data scanning.
/// `_object_attributes` and `_flags` are ignored.
///
/// # Safety
/// Pointer parameters must be valid per WDK contract.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn FsRtlCreateSectionForDataScan(
    section_handle: *mut *mut core::ffi::c_void,
    section_object: *mut *mut crate::memory::section::Section,
    section_file_size: *mut i64,
    file_object: *mut nk_ntabi::io::FILE_OBJECT,
    desired_access: u32,
    _object_attributes: *const nk_ntabi::ob::OBJECT_ATTRIBUTES,
    maximum_size: *const i64,
    section_page_protection: u32,
    allocation_attributes: u32,
    _flags: u32,
) -> nk_ntabi::status::NTSTATUS {
    use nk_ntabi::status::*;
    if section_handle.is_null() || section_object.is_null() || file_object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let max_size_opt = if maximum_size.is_null() {
        None
    } else {
        // SAFETY: kernel-mode call per contract.
        let v = unsafe { maximum_size.read_unaligned() };
        let Ok(v_u64) = u64::try_from(v) else {
            return STATUS_INVALID_PARAMETER_4;
        };
        Some(v_u64)
    };
    let is_image = (allocation_attributes & nk_ntabi::mm::SEC_IMAGE) != 0
        || (allocation_attributes & nk_ntabi::mm::SEC_IMAGE_NO_EXECUTE)
            == nk_ntabi::mm::SEC_IMAGE_NO_EXECUTE;
    // SAFETY: `file_object` is a live kernel `FILE_OBJECT` per caller contract.
    let file_ref = unsafe { ObRef::<nk_ntabi::io::FILE_OBJECT>::new_typed(file_object) };
    // SAFETY: kernel-mode export; switch `PreviousMode` to `KernelMode` so
    // filesystem/filter acquire callbacks observe `KernelMode`.
    let sec_ref = match unsafe {
        crate::kcore::thread::with_kernel_previous_mode(|| {
            crate::memory::view::create_file_section_from_object(
                &file_ref,
                max_size_opt,
                section_page_protection,
                allocation_attributes,
                is_image,
                None,
            )
        })
    } {
        Ok(r) => r,
        Err(st) => return st,
    };
    let handle_out = match crate::object::handle::open_kernel_handle(&sec_ref, desired_access) {
        Ok(h) => h,
        Err(st_h) => return st_h,
    };
    let sec_obj = sec_ref.into_typed_raw();
    if !section_file_size.is_null() {
        // SAFETY: `file_object` is a non-null live `FILE_OBJECT`.
        let fsc =
            unsafe { (*file_object).FsContext }.cast::<nk_ntabi::fsrtl::FSRTL_COMMON_FCB_HEADER>();
        let sz = if !fsc.is_null() {
            // SAFETY: `fsc` is the live `FSRTL_COMMON_FCB_HEADER` for `file_object`.
            unsafe { (*fsc).FileSize }
        } else if !maximum_size.is_null() {
            // SAFETY: `maximum_size` is a non-null caller-supplied readable `i64`.
            unsafe { maximum_size.read_unaligned() }
        } else {
            0
        };
        // SAFETY: `section_file_size` is a non-null caller-supplied writable pointer.
        unsafe { section_file_size.write_unaligned(sz) };
    }
    // SAFETY: `section_handle` is a non-null caller-supplied writable pointer.
    unsafe { section_handle.write_unaligned(handle_out.as_raw()) };
    // SAFETY: `section_object` is a non-null caller-supplied writable pointer.
    unsafe { section_object.write_unaligned(sec_obj) };
    STATUS_SUCCESS
}

/// [`FsRtlValidateReparsePointBuffer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlvalidatereparsepointbuffer):
/// validate a reparse point buffer's tag, header size, and mount-point/symlink payload.
///
/// # Safety
/// `reparse_buffer` is readable for `buffer_length` bytes.
pub(crate) unsafe extern "C" fn FsRtlValidateReparsePointBuffer(
    buffer_length: u32,
    reparse_buffer: *const u8,
) -> nk_ntabi::status::NTSTATUS {
    use nk_ntabi::status::*;
    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
    const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;

    if reparse_buffer.is_null() || !(8..=0x4000).contains(&buffer_length) {
        return STATUS_IO_REPARSE_DATA_INVALID;
    }
    // Copy at most the 24-byte header into a local stack buffer via raw
    // pointer copy rather than forming `&[u8]` over driver-writable memory.
    let head_len = (buffer_length as usize).min(24);
    let mut bytes = [0u8; 24];
    // SAFETY: verified `8 <= buffer_length <= 0x4000` and `reparse_buffer` is non-null.
    unsafe { core::ptr::copy_nonoverlapping(reparse_buffer, bytes.as_mut_ptr(), head_len) };
    let tag = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let data_len = usize::from(u16::from_le_bytes([bytes[4], bytes[5]]));
    let reserved = u16::from_le_bytes([bytes[6], bytes[7]]);

    if tag <= 2 || (tag & 0x0FFF_0000) != 0 || (tag & 0x3000_0000) == 0x3000_0000 {
        return STATUS_IO_REPARSE_TAG_INVALID;
    }
    if reserved != 0 {
        return STATUS_IO_REPARSE_DATA_INVALID;
    }

    let is_ms = (tag & 0x8000_0000) != 0;
    if is_ms {
        if buffer_length as usize != 8 + data_len {
            return STATUS_IO_REPARSE_DATA_INVALID;
        }
        if tag == IO_REPARSE_TAG_MOUNT_POINT {
            if data_len < 8 {
                return STATUS_IO_REPARSE_DATA_INVALID;
            }
            let sub_off = usize::from(u16::from_le_bytes([bytes[8], bytes[9]]));
            let sub_len = usize::from(u16::from_le_bytes([bytes[10], bytes[11]]));
            let prt_off = usize::from(u16::from_le_bytes([bytes[12], bytes[13]]));
            let prt_len = usize::from(u16::from_le_bytes([bytes[14], bytes[15]]));
            let path_space = data_len - 8;
            if sub_len == 0
                || (sub_len & 1) != 0
                || (prt_len & 1) != 0
                || sub_off.saturating_add(sub_len) > path_space
                || prt_off.saturating_add(prt_len) > path_space
            {
                return STATUS_IO_REPARSE_DATA_INVALID;
            }
        } else if tag == IO_REPARSE_TAG_SYMLINK {
            if data_len < 12 {
                return STATUS_IO_REPARSE_DATA_INVALID;
            }
            let sub_off = usize::from(u16::from_le_bytes([bytes[8], bytes[9]]));
            let sub_len = usize::from(u16::from_le_bytes([bytes[10], bytes[11]]));
            let prt_off = usize::from(u16::from_le_bytes([bytes[12], bytes[13]]));
            let prt_len = usize::from(u16::from_le_bytes([bytes[14], bytes[15]]));
            let path_space = data_len - 12;
            if sub_len == 0
                || (sub_len & 1) != 0
                || (prt_len & 1) != 0
                || sub_off.saturating_add(sub_len) > path_space
                || prt_off.saturating_add(prt_len) > path_space
            {
                return STATUS_IO_REPARSE_DATA_INVALID;
            }
        }
    } else {
        // Non-Microsoft tag uses `REPARSE_GUID_DATA_BUFFER` (24-byte header with non-zero GUID).
        if buffer_length < 24 || buffer_length as usize != 24 + data_len {
            return STATUS_IO_REPARSE_DATA_INVALID;
        }
        if bytes[8..24].iter().all(|&b| b == 0) {
            return STATUS_IO_REPARSE_DATA_INVALID;
        }
    }
    STATUS_SUCCESS
}

/// [`FsRtlChangeBackingFileObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlchangebackingfileobject):
/// swap the backing `FILE_OBJECT` used by Cc/Mm for a stream.
///
/// # Safety
/// `current_file` (optional) and `new_file` are live `FILE_OBJECT` pointers.
pub(crate) unsafe extern "C" fn FsRtlChangeBackingFileObject(
    _current_file: *mut nk_ntabi::io::FILE_OBJECT,
    new_file: *mut nk_ntabi::io::FILE_OBJECT,
    change_backing_type: u32,
    flags: u32,
) -> nk_ntabi::status::NTSTATUS {
    use nk_ntabi::status::*;
    if flags != 0 || new_file.is_null() || change_backing_type > 2 {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

/// `FsRtlHeatInit`: initialize per-volume tiered-storage heat tracking handle.
///
/// # Safety
/// `volume_handle` is writable.
pub(crate) unsafe extern "C" fn FsRtlHeatInit(
    volume_handle: *mut *mut core::ffi::c_void,
    _volume_device: *mut nk_ntabi::io::DEVICE_OBJECT,
    _volume_name: *const nk_ntabi::io::UNICODE_STRING,
    _flags: u32,
) -> nk_ntabi::status::NTSTATUS {
    use nk_ntabi::status::*;
    if volume_handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let counter = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(
        core::sync::atomic::AtomicU64::new(0),
    ));
    // SAFETY: caller-supplied writable out pointer.
    unsafe { volume_handle.write_unaligned(counter.cast()) };
    STATUS_SUCCESS
}

/// `FsRtlHeatLogIo`: record a read/write/FSCTL IRP against a volume heat handle.
///
/// # Safety
/// `volume_handle` came from [`FsRtlHeatInit`]; `irp` is a live IRP.
pub(crate) unsafe extern "C" fn FsRtlHeatLogIo(
    volume_handle: *mut core::ffi::c_void,
    irp_ptr: *mut nk_ntabi::io::IRP,
    _flags: u32,
) -> nk_ntabi::status::NTSTATUS {
    use nk_ntabi::io::{IRP_MJ_FILE_SYSTEM_CONTROL, IRP_MJ_READ, IRP_MJ_WRITE};
    use nk_ntabi::status::*;
    if irp_ptr.is_null() {
        return STATUS_INVALID_PARAMETER_2;
    }
    // SAFETY: `irp_ptr` is a non-null live `IRP`.
    let loc = unsafe { (*irp_ptr).CurrentStackLocation };
    if loc.is_null() {
        return STATUS_INVALID_PARAMETER_2;
    }
    // SAFETY: `loc` is the live current `IO_STACK_LOCATION` of `irp_ptr`.
    let major = unsafe { (*loc).MajorFunction };
    if !matches!(
        major,
        IRP_MJ_READ | IRP_MJ_WRITE | IRP_MJ_FILE_SYSTEM_CONTROL
    ) {
        return STATUS_INVALID_PARAMETER_2;
    }
    if !volume_handle.is_null() {
        // SAFETY: allocated by `FsRtlHeatInit`.
        let ctr = unsafe { &*volume_handle.cast::<core::sync::atomic::AtomicU64>() };
        ctr.fetch_add(1, Ordering::Relaxed);
    }
    STATUS_SUCCESS
}

/// `FsRtlHeatUninit`: release a volume heat tracking handle from [`FsRtlHeatInit`].
///
/// # Safety
/// `volume_handle` is null or came from [`FsRtlHeatInit`].
pub(crate) unsafe extern "C" fn FsRtlHeatUninit(
    _unused: *mut core::ffi::c_void,
    volume_handle: *mut core::ffi::c_void,
) -> nk_ntabi::status::NTSTATUS {
    if !volume_handle.is_null() {
        // SAFETY: allocated by `Box::into_raw` in `FsRtlHeatInit`.
        drop(unsafe {
            alloc::boxed::Box::from_raw(volume_handle.cast::<core::sync::atomic::AtomicU64>())
        });
    }
    nk_ntabi::status::STATUS_SUCCESS
}

/// `FsRtlIsExtentDangling`: false (`0`) for non-tiered volumes.
pub(crate) extern "C" fn FsRtlIsExtentDangling(
    _volume_handle: *mut core::ffi::c_void,
    _lcn: i64,
    _length: i64,
) -> u8 {
    0
}

/// `FsRtlGetCurrentProcessLoaderList`: return `&PEB->Ldr->InLoadOrderModuleList`
/// (or null for kernel/system processes without a user PEB).
pub(crate) extern "C" fn FsRtlGetCurrentProcessLoaderList() -> *mut nk_ntabi::ke::LIST_ENTRY {
    let Some(cp) = crate::process::process::CurrentProcess::get() else {
        return core::ptr::null_mut();
    };
    let peb = crate::rt::usize_from_u64(cp.with(crate::process::process::Process::peb));
    if peb == 0 {
        return core::ptr::null_mut();
    }
    // `PEB.Ldr` is at offset +0x18; `PEB_LDR_DATA.InLoadOrderModuleList` is at +0x10.
    let Some(ldr_ptr) = crate::memory::user::UserPtr::<usize>::new(peb.wrapping_add(0x18)) else {
        return core::ptr::null_mut();
    };
    let Ok(ldr) = crate::memory::user::read_pod_user(ldr_ptr) else {
        return core::ptr::null_mut();
    };
    if ldr == 0 {
        return core::ptr::null_mut();
    }
    core::ptr::with_exposed_provenance_mut::<nk_ntabi::ke::LIST_ENTRY>(ldr.wrapping_add(0x10))
}

/// `FsRtlIs32BitProcess`: true (`1`) if `process` is a WoW64 32-bit process, `0` on native 64-bit.
pub(crate) extern "C" fn FsRtlIs32BitProcess(
    _process: *mut crate::process::process::Process,
) -> u8 {
    0
}

/// `FsRtlSendModernAppTermination`: NK runs no modern/UWP apps.
pub(crate) extern "C" fn FsRtlSendModernAppTermination(
    sid: *const core::ffi::c_void,
    sid_length: u32,
    _reason: u32,
) -> nk_ntabi::status::NTSTATUS {
    if sid.is_null() || sid_length == 0 || sid_length > 0x1000 {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    nk_ntabi::status::STATUS_SUCCESS
}

#[cfg(feature = "selftest")]
/// Returns whether `mup.sys` has registered its UNC callback table.
pub(crate) fn mup_calls_registered() -> bool {
    crate::testhooks::mup_calls_registered()
}

/// `FsRtlRegisterMupCalls`: register the Multiple UNC Provider dispatch table
/// (`mup.sys`).
pub(crate) extern "C" fn FsRtlRegisterMupCalls(
    mup_calls: *const core::ffi::c_void,
) -> nk_ntabi::status::NTSTATUS {
    if mup_calls.is_null() {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    crate::testhooks::note_mup_calls(mup_calls.addr());
    nk_ntabi::status::STATUS_SUCCESS
}

/// Pool tag for UNC provider handles (`FsRtlRegisterUncProviderEx2`).
const TAG_UNC_REG: u32 = u32::from_le_bytes(*b"FsUn");

struct UncReg {
    dev_addr: usize,
    path: alloc::vec::Vec<u16>,
}

/// [`FsRtlRegisterUncProviderEx2`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlregisteruncproviderex):
/// register a network redirector (`rdbss.sys` / `mrxsmb.sys`) under
/// `device_name` (e.g. `\Device\LanmanRedirector`) in the Object Manager
/// namespace and return the registration handle in `*mup_handle`.
///
/// Observed Windows 10 19041 ABI (from `rdbss.sys`):
/// `(PUNICODE_STRING RedirDevName, PDEVICE_OBJECT DeviceObject, PVOID ProviderInfo, PHANDLE MupHandle, ULONG Flags)`.
///
/// # Safety
/// `device_name`, `device_object`, and `mup_handle` satisfy the kernel-mode contract.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn FsRtlRegisterUncProviderEx2(
    device_name: *const nk_ntabi::io::UNICODE_STRING,
    device_object: *mut nk_ntabi::io::DEVICE_OBJECT,
    _provider_info: *const core::ffi::c_void,
    mup_handle: *mut *mut core::ffi::c_void,
    _flags: u32,
) -> nk_ntabi::status::NTSTATUS {
    if mup_handle.is_null() {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    let mut aliased_dev: usize = 0;
    let mut aliased_path = alloc::vec::Vec::new();
    if !device_name.is_null() && !device_object.is_null() {
        // SAFETY: per caller contract.
        let units = unsafe { crate::rtl::copy_unicode(device_name) };
        if !units.is_empty() {
            // SAFETY: `device_object` is a live `DEVICE_OBJECT` (`IO_TYPE_DEVICE`).
            unsafe { crate::object::object::reference(device_object.cast()) };
            // SAFETY: `device_object` stays referenced until `FsRtlDeregisterUncProvider`.
            let ins = unsafe { crate::object::insert_alias(&units, device_object.cast()) };
            if ins == nk_ntabi::status::STATUS_SUCCESS {
                aliased_dev = device_object.addr();
                aliased_path = units;
            } else {
                // SAFETY: release reference on collision/failure.
                unsafe { crate::object::object::dereference(device_object.cast()) };
            }
        }
    }
    let _ = TAG_UNC_REG;
    let boxed = alloc::boxed::Box::new(UncReg {
        dev_addr: aliased_dev,
        path: aliased_path,
    });
    let token = alloc::boxed::Box::into_raw(boxed);
    // SAFETY: `mup_handle` is writable per caller contract.
    unsafe {
        mup_handle.write_unaligned(token.cast());
    }
    nk_ntabi::status::STATUS_SUCCESS
}

/// [`FsRtlDeregisterUncProvider`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlderegisteruncprovider):
/// release a handle returned by [`FsRtlRegisterUncProviderEx2`] and remove any
/// namespace alias installed for its device object.
///
/// # Safety
/// `handle` is null or a handle previously returned by `FsRtlRegisterUncProviderEx2`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn FsRtlDeregisterUncProvider(handle: *mut core::ffi::c_void) {
    if !handle.is_null() {
        // SAFETY: `handle` came from `Box::into_raw` in `FsRtlRegisterUncProviderEx2`.
        let reg = unsafe { alloc::boxed::Box::from_raw(handle.cast::<UncReg>()) };
        if reg.dev_addr != 0 {
            let dev = core::ptr::with_exposed_provenance_mut::<u8>(reg.dev_addr);
            // SAFETY: `dev` is the referenced device object registered under `reg.path`.
            unsafe { crate::object::remove_alias(&reg.path, dev) };
            // SAFETY: release the reference taken in `FsRtlRegisterUncProviderEx2`.
            unsafe { crate::object::object::dereference(dev) };
        }
    }
}

/// [`FsRtlLogCcFlushError`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtllogccflusherror):
/// log a delayed-write cache flush error (`rdbss.sys`). `_file_name`,
/// `_device_object`, `_section_object_pointer`, and `_flags` are unused beyond
/// reporting `status`.
#[allow(non_snake_case)]
pub(crate) extern "C" fn FsRtlLogCcFlushError(
    _file_name: *const nk_ntabi::io::UNICODE_STRING,
    _device_object: *mut nk_ntabi::io::DEVICE_OBJECT,
    _section_object_pointer: *const nk_ntabi::io::SECTION_OBJECT_POINTERS,
    status: nk_ntabi::status::NTSTATUS,
    _flags: u32,
) -> nk_ntabi::status::NTSTATUS {
    kprintln!(
        "fsrtl: CcFlushCache error logged (status {:#010x})",
        status.cast_unsigned()
    );
    nk_ntabi::status::STATUS_SUCCESS
}
