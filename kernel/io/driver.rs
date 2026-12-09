//! Driver objects: load an image, call its entry point, unload it.
//! `io::service` decides which image and when; nothing else loads a
//! driver.

use super::{device, irp};
use crate::kcore::seh::{self, DriverCall, DriverFn, Guard, Unhandled};
use crate::kcore::{Rank, SpinLock, irql};
use crate::loader::{self, Image, LoadError};
use crate::memory::pool;
use crate::object;
use crate::object::object::ObRef;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use nk_ntabi::io::*;
use nk_ntabi::status::*;

/// Magic tag verifying an [`NkDriverExt`] prefix was initialized with an owned
/// [`Image`] via [`attach_image`].
const DRIVER_EXT_MAGIC: u64 = 0x4E4B_4452_5645_5854; // "NKDRVEXT"

/// Kernel-owned prefix stored ahead of every NK `DRIVER_OBJECT` via
/// `DRIVER_TYPE`'s `own_front`. Owns the driver's mapped PE [`Image`]
/// so the image stays mapped until the final OB reference on `DRIVER_OBJECT`
/// drops (e.g. after all pending-delete `DEVICE_OBJECT`s and open `FILE_OBJECT`s
/// finish `IRP_MJ_CLOSE`).
pub(crate) struct NkDriverExt {
    magic: u64,
    image: UnsafeCell<Option<Image>>,
}

// SAFETY: `image` is attached once before publishing the `DRIVER_OBJECT` and
// consumed exclusively in `driver::deleted` after the final OB reference drops.
unsafe impl Sync for NkDriverExt {}

/// Aligned byte size of [`NkDriverExt`] registered as `DRIVER_TYPE`'s `own_front`.
pub(crate) const DRIVER_EXT_FRONT: usize = size_of::<NkDriverExt>().next_multiple_of(16);

/// Attach `image` to `body`'s [`NkDriverExt`] prefix so `driver::deleted` owns
/// unloading it when the final OB reference drops.
///
/// # Safety
/// `body` is a freshly created `DRIVER_TYPE` object not yet published or shared.
unsafe fn attach_image(body: *mut DRIVER_OBJECT, image: Image) {
    // SAFETY: `DRIVER_TYPE` registered `own_front = DRIVER_EXT_FRONT` and `body` is freshly created.
    let ext_ptr = unsafe { object::object::own_record(body.cast()) }.cast::<NkDriverExt>();
    let ext_val = NkDriverExt {
        magic: DRIVER_EXT_MAGIC,
        image: UnsafeCell::new(Some(image)),
    };
    // SAFETY: caller has exclusive access to `body`'s uninitialized `NkDriverExt` prefix.
    unsafe { ext_ptr.write(ext_val) };
}

/// Borrow the [`Image`] attached to `body`, if any.
///
/// # Safety
/// `body` is a live `DRIVER_TYPE` object whose `NkDriverExt` is not concurrently
/// being torn down (`driver::deleted` has not started).
unsafe fn image_ref<'a>(body: *mut DRIVER_OBJECT) -> Option<&'a Image> {
    // SAFETY: `DRIVER_TYPE` registered `own_front = DRIVER_EXT_FRONT` and `body` is live.
    let ext_ptr = unsafe { object::object::own_record(body.cast()) }.cast::<NkDriverExt>();
    // SAFETY: `ext_ptr` points to `body`'s initialized `own_front` prefix.
    let magic = unsafe { (*ext_ptr).magic };
    if magic != DRIVER_EXT_MAGIC {
        return None;
    }
    // SAFETY: `magic == DRIVER_EXT_MAGIC` guarantees `ext_ptr` holds an initialized `NkDriverExt`.
    let img_ptr = unsafe { (*ext_ptr).image.get() };
    // SAFETY: caller guarantees `driver::deleted` has not started so `image` is immutably shared.
    unsafe { &*img_ptr }.as_ref()
}

/// Kernel-side record of a loaded driver. The strings back the registry path
/// lookup (`IoOpenDriverRegistryKey`) and service name lookup (`running`);
/// the mapped PE [`Image`] itself is owned by [`NkDriverExt`] on `DRIVER_OBJECT`.
struct Record {
    object: ObRef<DRIVER_OBJECT>,
    /// True for a driver backed by a loaded PE image (`false` for [`builtin`]
    /// or `IoCreateDriver`).
    has_image: bool,
    image_base: u64,
    image_shared: bool,
    _driver_name: Vec<u16>,
    _registry_path: Vec<u16>,
    /// True once `DriverEntry` has succeeded (so `IoOpenDriverRegistryKey` can
    /// find the service path during `DriverEntry` while `running` only reports
    /// fully initialised drivers).
    ready: bool,
    /// True once an unload has claimed this driver; prevents duplicate unloads.
    unloading: bool,
    /// Active `IoSetCompletionRoutineEx` registrations pinning this driver's
    /// image until their trampolines finish.
    active_completions: usize,
}

static DRIVERS: SpinLock<Vec<Record>> = SpinLock::new(Rank::TableLeaf, Vec::new());

#[derive(Debug)]
pub(crate) enum DriverError {
    Load(LoadError),
    NoMemory,
    /// The driver object could not be named `\Driver\<service>`.
    Name(NTSTATUS),
    /// The driver's own entry point refused to initialise.
    EntryFailed(NTSTATUS),
}

const TAG_DRIVER_NAME: u32 = u32::from_le_bytes(*b"IoDn");

/// Size of `DRIVER_OBJECT`, compile-time checked to fit in `i16`.
const DRIVER_OBJECT_SIZE: i16 = {
    const { assert!(size_of::<DRIVER_OBJECT>() <= i16::MAX as usize) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "size_of::<DRIVER_OBJECT>() is compile-time asserted to fit in i16"
    )]
    {
        size_of::<DRIVER_OBJECT>() as i16
    }
};

/// Extract a 32-bit `NTSTATUS` from the low 32 bits of an `seh::call_base` return register.
#[inline]
const fn status_from_reg(raw: usize) -> NTSTATUS {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "Windows ABI returns 32-bit NTSTATUS in the low 32 bits of the return register"
    )]
    let lo = raw as u32;
    lo.cast_signed()
}

fn wide(prefix: &str, name: &str) -> Vec<u16> {
    prefix
        .encode_utf16()
        .chain(name.encode_utf16())
        .chain([0])
        .collect()
}

fn counted(s: &mut [u16]) -> UNICODE_STRING {
    let bytes = (s.len() - 1) * 2;
    UNICODE_STRING {
        Length: u16::try_from(bytes).unwrap_or(u16::MAX),
        MaximumLength: u16::try_from(bytes + 2).unwrap_or(u16::MAX),
        Buffer: s.as_mut_ptr(),
    }
}

/// RAII owner for the pool-allocated UTF-16 buffer backing a driver's
/// `DriverName` and `ServiceKeyName` until ownership transfers to
/// `DRIVER_OBJECT` (which frees the buffer in [`deleted`]).
#[must_use]
struct DriverNameStrings {
    block: pool::PoolBlock,
    driver_us: UNICODE_STRING,
    service_us: UNICODE_STRING,
}

impl DriverNameStrings {
    /// Consume the RAII owner and return `(DriverName, ServiceKeyName)` after
    /// committing the buffer to `DRIVER_OBJECT`.
    fn into_strings(self) -> (UNICODE_STRING, UNICODE_STRING) {
        let _ = self.block.into_raw();
        (self.driver_us, self.service_us)
    }
}

/// Allocate a non-paged pool copy of `wide_name` owned by `DRIVER_OBJECT`
/// (freed in [`deleted`]) and return an RAII [`DriverNameStrings`] holding
/// `(DriverName, ServiceKeyName)` pointing into that buffer so both strings
/// remain valid as long as any reference to `DRIVER_OBJECT` exists, even after
/// unload removes the driver [`Record`].
fn alloc_driver_name_strings(
    wide_name: &[u16],
    service_offset: usize,
) -> Option<DriverNameStrings> {
    let total_bytes = wide_name.len().checked_mul(2)?;
    let full_bytes = (wide_name.len().saturating_sub(1)) * 2;
    let svc_off = service_offset.min(wide_name.len().saturating_sub(1));
    let svc_len = (wide_name.len().saturating_sub(1) - svc_off) * 2;
    let svc_max = (wide_name.len() - svc_off) * 2;
    let full_u16 = u16::try_from(full_bytes).ok()?;
    let total_u16 = u16::try_from(total_bytes).ok()?;
    let svc_len_u16 = u16::try_from(svc_len).ok()?;
    let svc_max_u16 = u16::try_from(svc_max).ok()?;
    let mut block = pool::PoolBlock::try_alloc(total_bytes, TAG_DRIVER_NAME).ok()?;
    let raw = block.as_mut_ptr().cast::<u16>();
    // SAFETY: `raw` has room for `wide_name.len()` `u16` code units.
    unsafe {
        core::ptr::copy_nonoverlapping(wide_name.as_ptr(), raw, wide_name.len());
    }
    let driver_us = UNICODE_STRING {
        Length: full_u16,
        MaximumLength: total_u16,
        Buffer: raw,
    };
    // SAFETY: `svc_off < wide_name.len()`, so `raw.add(svc_off)` is in-bounds.
    let svc_buf = unsafe { raw.add(svc_off) };
    let service_us = UNICODE_STRING {
        Length: svc_len_u16,
        MaximumLength: svc_max_u16,
        Buffer: svc_buf,
    };
    Some(DriverNameStrings {
        block,
        driver_us,
        service_us,
    })
}

/// The running driver of the service `name`, if it is running.
pub(crate) fn running(name: &str) -> Option<*mut DRIVER_OBJECT> {
    DRIVERS
        .lock()
        .iter()
        .find(|r| {
            r.ready && !r.unloading && {
                // `\Driver\<name>` or `\FileSystem\<name>` and its terminator.
                let service = object::leaf(&r._driver_name[..r._driver_name.len() - 1]);
                nk_rtl::names_equal(service, &name.encode_utf16().collect::<Vec<u16>>())
            }
        })
        .map(|r| r.object.as_ptr())
}

/// Load a demand-started driver service (e.g. `condrv.sys` via
/// `NtSetSystemInformation(132 /* SystemConsoleInformation */)`).
pub(crate) fn load_demand_service(
    service_name: &str,
    path: &str,
    rq: &crate::syscall::capture::Requestor<'_>,
) -> NTSTATUS {
    if running(service_name).is_some() {
        return STATUS_SUCCESS;
    }
    let leaf = path.rsplit('\\').next().unwrap_or(path);
    if leaf.is_empty() {
        return STATUS_INVALID_PARAMETER;
    }
    let bytes = if let Some(boot_data) = loader::boot_file(leaf) {
        alloc::borrow::Cow::Borrowed(boot_data)
    } else {
        match crate::io::file::read_file_bytes_as(path, rq) {
            Ok(data) => alloc::borrow::Cow::Owned(data),
            Err(st) => return st,
        }
    };
    match load(service_name, leaf, &bytes, false, false) {
        Ok(_) => STATUS_SUCCESS,
        Err(DriverError::EntryFailed(st)) => st,
        Err(DriverError::Name(st)) => st,
        Err(DriverError::NoMemory) => STATUS_INSUFFICIENT_RESOURCES,
        Err(DriverError::Load(e)) => {
            kprintln!("io: load_demand_service({service_name}, {path}) failed: {e:?}");
            STATUS_PROCEDURE_NOT_FOUND
        }
    }
}

/// Extended kernel service images loaded via `NtSetSystemInformation(38)`
/// (`win32k.sys`), kept alive with an unnamed `DRIVER_OBJECT` so `win32kbase`
/// can register `\Driver\Win32k` itself via `IoCreateDriver`.
struct ExtendedService {
    leaf: alloc::string::String,
    entry: u64,
    object: ObRef<DRIVER_OBJECT>,
    _reg_path: Vec<u16>,
}

static EXTENDED_SERVICES: SpinLock<Vec<ExtendedService>> =
    SpinLock::new(Rank::TableLeaf, Vec::new());

/// Atomically set `bits` in `(*driver).Flags`.
///
/// # Safety
/// `driver` is a live `DRIVER_OBJECT`.
#[inline]
pub(crate) unsafe fn set_driver_flags(driver: *mut DRIVER_OBJECT, bits: u32) {
    // SAFETY: per the contract; `DRIVER_OBJECT.Flags` is `AtomicU32`.
    unsafe {
        (*driver)
            .Flags
            .fetch_or(bits, core::sync::atomic::Ordering::AcqRel);
    }
}

/// Atomically clear `bits` in `(*driver).Flags`.
///
/// # Safety
/// `driver` is a live `DRIVER_OBJECT`.
#[inline]
pub(crate) unsafe fn clear_driver_flags(driver: *mut DRIVER_OBJECT, bits: u32) {
    // SAFETY: per the contract; `DRIVER_OBJECT.Flags` is `AtomicU32`.
    unsafe {
        (*driver)
            .Flags
            .fetch_and(!bits, core::sync::atomic::Ordering::AcqRel);
    }
}

/// Load a kernel subsystem driver for `NtSetSystemInformation(38 /* SystemExtendServiceTableInformation */)`,
/// or re-invoke its `DriverEntry` in the caller's session context if it is
/// already loaded (as Windows does when `smss.exe` initializes Session 1+ with
/// `\SystemRoot\System32\win32k.sys`).
pub(crate) fn load_or_reinit_extended_service(path: &str) -> NTSTATUS {
    let leaf = path.rsplit('\\').next().unwrap_or(path);
    if leaf.is_empty() {
        return STATUS_INVALID_PARAMETER;
    }
    let stem = leaf.rsplit_once('.').map(|(head, _)| head).unwrap_or(leaf);
    if stem.is_empty() {
        return STATUS_INVALID_PARAMETER;
    }

    // If already loaded (e.g. Session 1+ `smss.exe`), map the session-space
    // image with fresh per-session writable pages into the caller's session
    // PDPT before invoking its `DriverEntry` in the caller's session context.
    let existing = {
        let list = EXTENDED_SERVICES.lock();
        list.iter()
            .find(|e| e.leaf.eq_ignore_ascii_case(leaf))
            .map(|e| (e.object.clone(), e.entry))
    };
    if let Some((obj, entry_addr)) = existing {
        let already_mapped = match loader::load_session(leaf, &[]) {
            Ok((_, already)) => already,
            Err(e) => {
                kprintln!(
                    "io: SystemExtendServiceTableInformation({path}) session map failed: {e:?}"
                );
                return e.status();
            }
        };
        let mut reg_path = wide(
            "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\",
            stem,
        );
        let mut reg = counted(&mut reg_path);
        // SAFETY: `entry_addr` is the loaded PE's `DriverEntry`; `obj` and `reg`
        // live through the SEH-guarded call.
        let status = status_from_reg(unsafe {
            seh::call_base(
                crate::rt::usize_from_u64(entry_addr),
                [obj.as_ptr().addr(), (&raw mut reg).addr(), 0, 0],
                Unhandled::SystemThread,
            )
        });
        if !nt_success(status)
            && !already_mapped
            && let Some(sess) = crate::process::session::current_session_ref()
        {
            loader::unmap_session_image(leaf, sess.session_id, sess.pdpt);
        }
        return status;
    }

    let Some(bytes) = loader::read_system_image_bytes(path) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };

    let (image, _) = match loader::load_session(leaf, &bytes) {
        Ok(img) => img,
        Err(e) => {
            kprintln!("io: SystemExtendServiceTableInformation({path}) load failed: {e:?}");
            return e.status();
        }
    };

    // Allocate an UNNAMED `DRIVER_OBJECT` (NOT inserted under `\Driver\<stem>`),
    // matching Windows `MmLoadSystemImage` for class 38 so `win32kbase.sys` can
    // create `\Driver\Win32k` itself via `IoCreateDriver`.
    let size = size_of::<DRIVER_OBJECT>() + size_of::<DRIVER_EXTENSION>();
    let Some(body) = object::object::create(&object::object::DRIVER_TYPE, size) else {
        if image.shared {
            if let Some(sess) = crate::process::session::current_session_ref() {
                loader::unmap_session_image(leaf, sess.session_id, sess.pdpt);
            }
        } else {
            // SAFETY: `image` was just loaded and its entry point has not run.
            unsafe { loader::unload(image) };
        }
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: `body` is a freshly created `DRIVER_TYPE` object whose sole
    // reference transfers into `held`.
    let held = unsafe { ObRef::<DRIVER_OBJECT>::adopt_typed(body.cast()) };
    let object = held.as_ptr();
    let mut reg_path = wide(
        "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\",
        stem,
    );
    let mut reg = counted(&mut reg_path);
    let entry_addr = image.entry;
    let image_base = image.base;
    let image_size = image.size;
    let image_shared = image.shared;
    // SAFETY: `object` is a freshly created `DRIVER_OBJECT` not yet published.
    unsafe { attach_image(object, image) };
    let entry_usize = crate::rt::usize_from_u64(entry_addr);
    // SAFETY: `entry_addr` is the mapped PE image's entry point.
    let entry: DriverFn<DRIVER_INITIALIZE> = unsafe { seh::driver_fn_from_addr(entry_usize) };
    let extension = object.wrapping_add(1).cast::<DRIVER_EXTENSION>();
    // SAFETY: `extension` points to the fresh zeroed `DRIVER_EXTENSION` immediately after `object`.
    unsafe { (*extension).DriverObject = object };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).Type = IO_TYPE_DRIVER };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).Size = DRIVER_OBJECT_SIZE };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).DriverExtension = extension };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe {
        (*object).DriverStart =
            crate::syscall::capture::nested_va_ptr_mut(nk_ntabi::UserVa::from_u64(image_base));
    }
    let driver_size = u32::try_from(image_size).unwrap_or(u32::MAX);
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).DriverSize = driver_size };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).DriverInit = entry };
    let default_dispatch: [DriverFn<DRIVER_DISPATCH>; IRP_MJ_MAXIMUM_FUNCTION + 1] =
        [DriverFn::some(irp::invalid_device_request); IRP_MJ_MAXIMUM_FUNCTION + 1];
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).MajorFunction = default_dispatch };

    // SAFETY: SEH-guarded `DriverEntry(object, &reg)` call.
    let status = status_from_reg(unsafe {
        seh::call_base(
            entry_usize,
            [object.addr(), (&raw mut reg).addr(), 0, 0],
            Unhandled::SystemThread,
        )
    });
    if nt_success(status) {
        let duplicate = {
            let mut list = EXTENDED_SERVICES.lock();
            if !list.iter().any(|e| e.leaf.eq_ignore_ascii_case(leaf)) {
                list.push(ExtendedService {
                    leaf: alloc::string::String::from(leaf),
                    entry: entry_addr,
                    object: held,
                    _reg_path: reg_path,
                });
                None
            } else {
                Some(held)
            }
        };
        drop(duplicate);
    } else {
        // SAFETY: `object` is live; drain any queued reinit entries before releasing the creator reference.
        unsafe { drain_reinitialize(object) };
        // SAFETY: `object` is live while `held` is in scope.
        let leftover = !unsafe { (*object).DeviceObject }.is_null();
        if leftover {
            crate::debug::verify(format_args!(
                "{leaf}: DriverEntry failed ({:#010x}) and left device objects behind; the \
                 image stays mapped until they are deleted",
                status.cast_unsigned()
            ));
        }
        // Drop creator reference; `driver::deleted` unloads non-shared images
        // once all device references drop.
        drop(held);
        if image_shared
            && !leftover
            && let Some(sess) = crate::process::session::current_session_ref()
        {
            loader::unmap_session_image(leaf, sess.session_id, sess.pdpt);
        }
    }
    status
}

/// Pin the driver at `driver_addr` for an installed `IoSetCompletionRoutineEx`
/// so [`unload`] waits for the completion trampoline to finish before unmapping
/// its image.
pub(super) fn pin_completion(driver_addr: usize) -> bool {
    let mut drivers = DRIVERS.lock();
    if let Some(record) = drivers
        .iter_mut()
        .find(|r| r.object.as_ptr().addr() == driver_addr)
    {
        record.active_completions += 1;
        true
    } else {
        false
    }
}

/// Release a pin taken by [`pin_completion`] after the completion trampoline
/// has finished.
pub(super) fn unpin_completion(driver_addr: usize) {
    let mut drivers = DRIVERS.lock();
    if let Some(record) = drivers
        .iter_mut()
        .find(|r| r.object.as_ptr().addr() == driver_addr)
    {
        record.active_completions = record.active_completions.saturating_sub(1);
    }
}

/// Load the driver in `file`, the contents of the image called
/// `file_name`, and run its entry point. `name` is its service, whose
/// key exists; `boot`, that it starts with the boot drivers
/// (`ldr::load_boot`).
pub(super) fn load(
    name: &str,
    file_name: &str,
    file: &[u8],
    boot: bool,
    is_fs: bool,
) -> Result<*mut DRIVER_OBJECT, DriverError> {
    irql::expect_passive("loading a driver");
    let loaded = if boot {
        loader::load_boot(file_name, file)
    } else {
        loader::load(file_name, file)
    };
    let image = loaded.map_err(DriverError::Load)?;
    let prefix = if is_fs {
        "\\FileSystem\\"
    } else {
        "\\Driver\\"
    };
    let driver_name = wide(prefix, name);
    let Some(name_strings) = alloc_driver_name_strings(&driver_name, prefix.len()) else {
        // SAFETY: `image` was just loaded and its entry point has not run.
        unsafe { loader::unload(image) };
        return Err(DriverError::NoMemory);
    };
    // The driver object is an object called `\Driver\<service>` (or
    // `\FileSystem\<service>` for `SERVICE_FILE_SYSTEM_DRIVER`), with
    // its extension behind it.
    let size = size_of::<DRIVER_OBJECT>() + size_of::<DRIVER_EXTENSION>();
    let path = &driver_name[..driver_name.len() - 1];
    let Some(body) =
        object::object::create_named(&object::object::DRIVER_TYPE, size, object::leaf(path))
    else {
        // SAFETY: `image` was just loaded and its entry point has not run.
        unsafe { loader::unload(image) };
        return Err(DriverError::NoMemory);
    };
    // SAFETY: freshly created `DRIVER_TYPE` object; `held` owns the creator ref.
    let held = unsafe { ObRef::<DRIVER_OBJECT>::adopt_typed(body.cast()) };
    let object = held.as_ptr();
    // SAFETY: a named object made above; `release_driver_object` takes the
    // name away before dropping `held`.
    let named = unsafe { object::insert(path, body) };
    if !nt_success(named) {
        drop(held);
        // SAFETY: `image` was just loaded and its entry point has not run.
        unsafe { loader::unload(image) };
        return Err(DriverError::Name(named));
    }
    let mut registry_path = wide(
        "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\",
        name,
    );
    let mut registry = counted(&mut registry_path);
    let entry_addr = crate::rt::usize_from_u64(image.entry);
    let image_base = image.base;
    let image_size = image.size;
    let image_shared = image.shared;
    // Attach `Image` to `DRIVER_OBJECT`'s `NkDriverExt` prefix BEFORE calling
    // `DriverEntry` so the image stays mapped for as long as any reference to
    // `DRIVER_OBJECT` (including live/pending-delete `DEVICE_OBJECT`s) remains.
    // Publish the record with `ready: false` BEFORE calling `DriverEntry` so
    // `IoOpenDriverRegistryKey` can locate the service path during entry
    // without reporting the driver as running yet. `DriverName` and
    // `ServiceKeyName` are backed by `DRIVER_OBJECT`-owned pool memory freed
    // in `driver::deleted`.
    // SAFETY: `object` is a freshly created `DRIVER_OBJECT` not yet published.
    unsafe { attach_image(object, image) };
    let (driver_us, service_us) = name_strings.into_strings();
    let extension = object.wrapping_add(1).cast::<DRIVER_EXTENSION>();
    // SAFETY: `extension` points to the fresh zeroed `DRIVER_EXTENSION` immediately after `object`.
    unsafe { (*extension).DriverObject = object };
    // SAFETY: `extension` points to the fresh zeroed `DRIVER_EXTENSION` immediately after `object`.
    unsafe { (*extension).ServiceKeyName = service_us };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).Type = IO_TYPE_DRIVER };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).Size = DRIVER_OBJECT_SIZE };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).DriverStart = image_base as PVOID };
    let driver_size = u32::try_from(image_size).unwrap_or(u32::MAX);
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).DriverSize = driver_size };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).DriverExtension = extension };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).DriverName = driver_us };
    // SAFETY: `entry_addr` is the mapped PE image's entry point.
    let entry: DriverFn<DRIVER_INITIALIZE> = unsafe { seh::driver_fn_from_addr(entry_addr) };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).DriverInit = entry };
    // Every request type starts out rejected, as on Windows.
    let default_dispatch: [DriverFn<DRIVER_DISPATCH>; IRP_MJ_MAXIMUM_FUNCTION + 1] =
        [DriverFn::some(irp::invalid_device_request); IRP_MJ_MAXIMUM_FUNCTION + 1];
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).MajorFunction = default_dispatch };
    {
        let mut drivers = DRIVERS.lock();
        drivers.reserve_exact(1);
        drivers.push(Record {
            object: held,
            has_image: true,
            image_base,
            image_shared,
            _driver_name: driver_name,
            _registry_path: registry_path,
            ready: false,
            unloading: false,
            active_completions: 0,
        });
    }
    // SAFETY: `entry_addr` is the entry point of the mapped image; `object`
    // and `registry` live through the call.
    let status = status_from_reg(unsafe {
        // An exception the entry point lets out is unhandled in a
        // system thread, as on Windows, where one runs it. That holds
        // too when a driver started the service (`ZwLoadDriver`):
        // Windows would search that driver's frames for a handler, NK
        // stops the system.
        seh::call_base(
            entry_addr,
            [object.addr(), (&raw mut registry).addr(), 0, 0],
            Unhandled::SystemThread,
        )
    });
    if !nt_success(status) {
        let record = {
            let mut drivers = DRIVERS.lock();
            let index = drivers
                .iter()
                .position(|r| r.object.as_ptr() == object)
                .expect("driver record inserted before DriverEntry");
            let record = drivers.swap_remove(index);
            drivers.shrink_to_fit();
            record
        };
        // Cancel any reinitialization routines the failing driver
        // registered so they never run after failure or pin the driver object.
        // SAFETY: `record.object` holds the live creator reference.
        unsafe { drain_reinitialize(record.object.as_ptr()) };
        // SAFETY: `record.object` holds the live creator reference.
        let leftover = !unsafe { (*record.object.as_ptr()).DeviceObject }.is_null();
        if leftover {
            crate::debug::verify(format_args!(
                "{name}: DriverEntry failed ({:#010x}) and left device objects behind; \
                 device references keep the driver image mapped until deleted",
                status.cast_unsigned()
            ));
        }
        // Remove the namespace entry and drop the creator reference. If no
        // devices remain, `driver::deleted` runs immediately and unloads the
        // image; if devices remain, their OB references on `DRIVER_OBJECT` keep
        // the object and image alive cleanly until the last device is deleted.
        release_driver_object(record.object);
        return Err(DriverError::EntryFailed(status));
    }
    // SAFETY: `object` and its device list are live; devices made during entry
    // become usable now (walked under `device::DATABASE`).
    unsafe { super::device::mark_driver_devices_initialized(object) };
    // Discard `INIT` pages right after `DriverEntry` succeeds so no
    // writable+executable `INIT` pages survive.
    // SAFETY: `object` is live and `driver::deleted` has not started.
    if let Some(img) = unsafe { image_ref(object) } {
        loader::discard_init(img);
    }
    {
        let mut drivers = DRIVERS.lock();
        if let Some(record) = drivers.iter_mut().find(|r| r.object.as_ptr() == object) {
            record.ready = true;
        }
    }
    Ok(object)
}

/// Exclusive initialization handle passed to [`builtin`] / [`builtin_in`]
/// callbacks while a freshly created built-in `DRIVER_OBJECT` is not yet
/// published to any other thread.
///
/// # Invariants
/// `self.raw` points to a freshly allocated, uniquely owned `DRIVER_OBJECT`
/// valid for the duration of `'a`.
pub(crate) struct BuiltinDriverInit<'a> {
    raw: core::ptr::NonNull<DRIVER_OBJECT>,
    _scope: core::marker::PhantomData<&'a mut DRIVER_OBJECT>,
}

impl BuiltinDriverInit<'_> {
    /// Install a `MajorFunction[major]` IRP dispatch routine.
    pub(crate) fn set_dispatch(&mut self, major: u8, routine: DRIVER_DISPATCH) {
        assert!(
            usize::from(major) <= IRP_MJ_MAXIMUM_FUNCTION,
            "builtin driver major function out of range"
        );
        let slot = self
            .raw
            .as_ptr()
            .wrapping_byte_add(core::mem::offset_of!(DRIVER_OBJECT, MajorFunction))
            .cast::<DriverFn<DRIVER_DISPATCH>>()
            .wrapping_add(usize::from(major));
        // SAFETY: per `BuiltinDriverInit` invariants, `self.raw` is uniquely
        // owned during initialization and `major <= IRP_MJ_MAXIMUM_FUNCTION`.
        unsafe { slot.write(DriverFn::some(routine)) };
    }

    /// Raw pointer to the `DRIVER_OBJECT` under initialization (for test
    /// harnesses populating `DriverExtension` fields).
    #[allow(dead_code)]
    pub(crate) fn as_ptr(&self) -> *mut DRIVER_OBJECT {
        self.raw.as_ptr()
    }
}

/// Make the driver object `\Driver\<name>` of a driver that is part of
/// the kernel: the Plug and Play manager's own, the HAL's, a test's.
/// It has no image and no service key; `setup` gives it its dispatch
/// routines and its `AddDevice`, as an entry point would. Found by its
/// name like any running driver ([`running`]).
pub(crate) fn builtin(
    name: &str,
    setup: impl FnOnce(&mut BuiltinDriverInit<'_>),
) -> Result<*mut DRIVER_OBJECT, DriverError> {
    builtin_in("\\Driver\\", name, setup)
}

/// [`builtin`] for a driver object in the directory `prefix` names:
/// `\FileSystem\` for the kernel's own file system (`io::raw`).
pub(crate) fn builtin_in(
    prefix: &str,
    name: &str,
    setup: impl FnOnce(&mut BuiltinDriverInit<'_>),
) -> Result<*mut DRIVER_OBJECT, DriverError> {
    let driver_name = wide(prefix, name);
    let service_off = prefix.encode_utf16().count();
    let name_strings =
        alloc_driver_name_strings(&driver_name, service_off).ok_or(DriverError::NoMemory)?;
    let size = size_of::<DRIVER_OBJECT>() + size_of::<DRIVER_EXTENSION>();
    let path = &driver_name[..driver_name.len() - 1];
    let Some(body) =
        object::object::create_named(&object::object::DRIVER_TYPE, size, object::leaf(path))
    else {
        return Err(DriverError::NoMemory);
    };
    // SAFETY: freshly created `DRIVER_TYPE` object; `held` owns the creator ref.
    let held = unsafe { ObRef::<DRIVER_OBJECT>::adopt_typed(body.cast()) };
    let object = held.as_ptr();
    // SAFETY: a named object made above; `remove_builtin` takes the
    // name away before dropping `held`.
    let named = unsafe { object::insert(path, body) };
    if !nt_success(named) {
        drop(held);
        return Err(DriverError::Name(named));
    }
    let (driver_us, service_us) = name_strings.into_strings();
    let extension = object.wrapping_add(1).cast::<DRIVER_EXTENSION>();
    // SAFETY: `extension` points to the fresh zeroed `DRIVER_EXTENSION` immediately after `object`.
    unsafe { (*extension).DriverObject = object };
    // SAFETY: `extension` points to the fresh zeroed `DRIVER_EXTENSION` immediately after `object`.
    unsafe { (*extension).ServiceKeyName = service_us };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT` nothing else knows yet.
    unsafe { (*object).Type = IO_TYPE_DRIVER };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT` nothing else knows yet.
    unsafe { (*object).Size = DRIVER_OBJECT_SIZE };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT` nothing else knows yet.
    unsafe { (*object).DriverExtension = extension };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT` nothing else knows yet.
    unsafe { (*object).DriverName = driver_us };
    let default_dispatch: [DriverFn<DRIVER_DISPATCH>; IRP_MJ_MAXIMUM_FUNCTION + 1] =
        [DriverFn::some(irp::invalid_device_request); IRP_MJ_MAXIMUM_FUNCTION + 1];
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT` nothing else knows yet.
    unsafe { (*object).MajorFunction = default_dispatch };
    let mut init = BuiltinDriverInit {
        raw: core::ptr::NonNull::new(object).expect("newly created DRIVER_OBJECT is non-null"),
        _scope: core::marker::PhantomData,
    };
    setup(&mut init);
    let mut drivers = DRIVERS.lock();
    drivers.reserve_exact(1);
    drivers.push(Record {
        object: held,
        has_image: false,
        image_base: 0,
        image_shared: false,
        _driver_name: driver_name,
        _registry_path: Vec::new(),
        ready: true,
        unloading: false,
        active_completions: 0,
    });
    Ok(object)
}

/// Monotonic counter for anonymous `IoCreateDriver` names (`\Driver\00000001`).
// ATOMIC(stat): monotonic counter for anonymous IoCreateDriver names
static ANON_DRIVER_ID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);

/// [`IoCreateDriver`](https://learn.microsoft.com/en-us/windows-hardware/drivers/):
/// create a driver object (named `driver_name` or an anonymous `\Driver\<id>`)
/// and invoke `initialization_function(driver_object, null)`.
///
/// # Safety
/// `driver_name` is null or a readable `UNICODE_STRING`; `initialization_function`
/// is a valid `DRIVER_INITIALIZE` function pointer.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoCreateDriver(
    driver_name: *const UNICODE_STRING,
    initialization_function: Option<DRIVER_INITIALIZE>,
) -> NTSTATUS {
    let Some(init_fn) = initialization_function else {
        return STATUS_INVALID_PARAMETER;
    };
    let name_str = if !driver_name.is_null() {
        // SAFETY: per the contract.
        let units = unsafe { crate::rtl::copy_unicode(driver_name) };
        alloc::string::String::from_utf16_lossy(&units)
    } else {
        let id = ANON_DRIVER_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        alloc::format!("\\Driver\\{id:08X}")
    };
    let (wide_name, service_off) = {
        let (prefix, leaf) = if let Some(rest) = name_str.strip_prefix("\\Driver\\") {
            ("\\Driver\\", rest)
        } else if let Some(pos) = name_str.rfind('\\') {
            (&name_str[..=pos], &name_str[pos + 1..])
        } else {
            ("\\Driver\\", name_str.as_str())
        };
        (wide(prefix, leaf), prefix.encode_utf16().count())
    };
    // Drop `name_str` before the SEH-guarded init call so an unwinding
    // `initialization_function` cannot leak its heap buffer.
    drop(name_str);
    let Some(name_strings) = alloc_driver_name_strings(&wide_name, service_off) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let size = size_of::<DRIVER_OBJECT>() + size_of::<DRIVER_EXTENSION>();
    let path = &wide_name[..wide_name.len() - 1];
    let Some(body) =
        object::object::create_named(&object::object::DRIVER_TYPE, size, object::leaf(path))
    else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: freshly created `DRIVER_TYPE` object; `held` owns the creator ref.
    let held = unsafe { ObRef::<DRIVER_OBJECT>::adopt_typed(body.cast()) };
    let object = held.as_ptr();
    // SAFETY: newly created named `DRIVER_TYPE` object.
    let named = unsafe { object::insert(path, body) };
    if !nt_success(named) {
        drop(held);
        return named;
    }
    let (driver_us, service_us) = name_strings.into_strings();
    let extension = object.wrapping_add(1).cast::<DRIVER_EXTENSION>();
    // SAFETY: `extension` points to the fresh zeroed `DRIVER_EXTENSION` immediately after `object`.
    unsafe { (*extension).DriverObject = object };
    // SAFETY: `extension` points to the fresh zeroed `DRIVER_EXTENSION` immediately after `object`.
    unsafe { (*extension).ServiceKeyName = service_us };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).Type = IO_TYPE_DRIVER };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).Size = DRIVER_OBJECT_SIZE };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).DriverExtension = extension };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).DriverInit = DriverFn::some(init_fn) };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).DriverName = driver_us };
    let default_dispatch: [DriverFn<DRIVER_DISPATCH>; IRP_MJ_MAXIMUM_FUNCTION + 1] =
        [DriverFn::some(irp::invalid_device_request); IRP_MJ_MAXIMUM_FUNCTION + 1];
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).MajorFunction = default_dispatch };
    {
        let mut drivers = DRIVERS.lock();
        drivers.reserve_exact(1);
        drivers.push(Record {
            object: held,
            has_image: false,
            image_base: 0,
            image_shared: false,
            _driver_name: wide_name,
            _registry_path: Vec::new(),
            ready: false,
            unloading: false,
            active_completions: 0,
        });
    }
    struct CreateDriverCleanup {
        object: *mut DRIVER_OBJECT,
        committed: core::cell::Cell<bool>,
    }
    impl Drop for CreateDriverCleanup {
        fn drop(&mut self) {
            if self.committed.get() {
                return;
            }
            let removed = {
                let mut drivers = DRIVERS.lock();
                drivers
                    .iter()
                    .position(|r| r.object.as_ptr() == self.object)
                    .map(|pos| {
                        let rec = drivers.swap_remove(pos);
                        drivers.shrink_to_fit();
                        rec
                    })
            };
            let Some(rec) = removed else {
                return;
            };
            // SAFETY: `rec.object` holds the live creator reference; drain any queued reinit entries.
            unsafe { drain_reinitialize(rec.object.as_ptr()) };
            // SAFETY: `rec.object` holds the live creator reference.
            let leftover = !unsafe { (*rec.object.as_ptr()).DeviceObject }.is_null();
            if leftover {
                crate::debug::verify(format_args!(
                    "IoCreateDriver: init failed or unwound and left device objects behind"
                ));
            }
            release_driver_object(rec.object);
        }
    }
    let init = DriverFn::some(init_fn);
    seh::drop_on_unwind(
        CreateDriverCleanup {
            object,
            committed: core::cell::Cell::new(false),
        },
        |cleanup| {
            // SAFETY: SEH-guarded invocation of caller-provided
            // `InitializationFunction(object, null)`; `CreateDriverCleanup`
            // removes the `DRIVERS` record and object reference on failure or
            // SEH unwind.
            let status = unsafe { init.call((object, core::ptr::null_mut()), &Guard::Nothing) }
                .unwrap_or(STATUS_INVALID_PARAMETER);
            if nt_success(status) {
                let mut drivers = DRIVERS.lock();
                if let Some(rec) = drivers.iter_mut().find(|r| r.object.as_ptr() == object) {
                    rec.ready = true;
                }
                cleanup.committed.set(true);
            }
            status
        },
    )
}

/// `IoDeleteDriver` (undocumented WDM counterpart of [`IoCreateDriver`]):
/// unregister a driver object created without a PE image and drop its reference.
///
/// # Safety
/// `driver_object` is a live `DRIVER_OBJECT` whose devices have been deleted.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoDeleteDriver(driver_object: *mut DRIVER_OBJECT) {
    if driver_object.is_null() {
        return;
    }
    let removed = {
        let mut drivers = DRIVERS.lock();
        drivers
            .iter()
            .position(|r| r.object.as_ptr() == driver_object && !r.has_image)
            .map(|i| {
                let rec = drivers.swap_remove(i);
                drivers.shrink_to_fit();
                rec
            })
    };
    if let Some(rec) = removed {
        release_driver_object(rec.object);
    }
}

#[cfg(feature = "selftest")]
/// Take a driver made by [`builtin`] away again. Its devices are gone:
/// the caller deleted them.
pub(crate) fn remove_builtin(object: *mut DRIVER_OBJECT) {
    let record = {
        let mut drivers = DRIVERS.lock();
        let Some(index) = drivers
            .iter()
            .position(|r| r.object.as_ptr() == object && !r.has_image)
        else {
            return;
        };
        let record = drivers.swap_remove(index);
        drivers.shrink_to_fit();
        record
    };
    release_driver_object(record.object);
}

/// Remove a driver object from the namespace and drop this module's reference.
/// The image (if any) stays mapped in [`NkDriverExt`] until the final OB
/// reference drops and [`deleted`] runs at `PASSIVE_LEVEL`.
fn release_driver_object(object: ObRef<DRIVER_OBJECT>) {
    // SAFETY: `object` owns a live named `DRIVER_OBJECT` already removed from
    // `DRIVERS`.
    unsafe { object::remove(object.as_ptr().cast()) };
    drop(object);
}

/// Exclusive claim to unload one running image-backed driver.
///
/// Created by [`claim_unload`] after setting `Record::unloading` under
/// [`DRIVERS`] and reserving the module in the loader; resets `unloading` if
/// dropped before [`unload`] removes the record.
pub(super) struct UnloadClaim {
    object: ObRef<DRIVER_OBJECT>,
    routine: DriverFn<DRIVER_UNLOAD>,
    image_base: u64,
    image_shared: bool,
    ldr_claimed: bool,
    disarmed: bool,
}

impl Drop for UnloadClaim {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        let target = self.object.as_ptr();
        {
            let mut drivers = DRIVERS.lock();
            if let Some(record) = drivers.iter_mut().find(|r| r.object.as_ptr() == target) {
                record.unloading = false;
            }
        }
        if self.ldr_claimed {
            loader::cancel_unload_at(self.image_base, self.image_shared);
        }
        // `self.object` drops after `DRIVERS` and `LOADER` locks are released.
    }
}

/// Atomically claim the running driver of service `name` for unload: sets
/// `Record::unloading` under [`DRIVERS`] so concurrent `ZwUnloadDriver` calls
/// cannot both enter `DriverUnload`, and reserves the module in the loader so
/// no concurrent load can bind a new importer before the image unmaps.
pub(super) fn claim_unload(name: &str) -> Result<UnloadClaim, &'static str> {
    irql::expect_passive("unloading a driver");
    let needle: Vec<u16> = name.encode_utf16().collect();
    let mut claim = {
        let mut drivers = DRIVERS.lock();
        let Some(record) = drivers.iter_mut().find(|r| {
            r.ready && {
                let service = object::leaf(&r._driver_name[..r._driver_name.len() - 1]);
                nk_rtl::names_equal(service, &needle)
            }
        }) else {
            return Err("the service is not running");
        };
        if !record.has_image {
            return Err("not a loaded driver");
        }
        if record.unloading {
            return Err("driver is already unloading");
        }
        // SAFETY: `record.object` owns a live OB reference to the driver object.
        let routine = unsafe { (*record.object.as_ptr()).DriverUnload };
        if routine.is_none() {
            return Err("driver has no unload routine");
        }
        record.unloading = true;
        UnloadClaim {
            object: record.object.clone(),
            routine,
            image_base: record.image_base,
            image_shared: record.image_shared,
            ldr_claimed: false,
            disarmed: false,
        }
    };
    if !loader::begin_unload_at(claim.image_base, claim.image_shared) {
        // Dropping `claim` resets `record.unloading = false` under `DRIVERS`.
        return Err("driver still has active importers");
    }
    claim.ldr_claimed = true;
    Ok(claim)
}

/// Unload a driver claimed by [`claim_unload`]: call its unload routine, then
/// release the driver object so its image unmaps once the final OB reference
/// (including any pending-delete device with open `FILE_OBJECT`s) drops.
///
/// The routine runs with no lock held, and other drivers are loaded and
/// unloaded meanwhile: where the driver's record is in the table is
/// looked up afterwards, under the lock hold that removes it.
pub(super) fn unload(mut claim: UnloadClaim) -> Result<(), &'static str> {
    irql::expect_passive("unloading a driver");
    let object = claim.object.as_ptr();
    if let Some(addr) = claim.routine.addr() {
        // SAFETY: `claim.object` is exclusively claimed for unload and pinned by an
        // owned OB reference; `addr` is its `DriverUnload` entry point.
        let _ = unsafe { seh::call_base(addr, [object.addr(), 0, 0, 0], Unhandled::SystemThread) };
    }
    // SAFETY: `object` is pinned by `claim.object`; drain pending reinit registrations.
    unsafe { drain_reinitialize(object) };
    // SAFETY: `object` is pinned by `claim.object`.
    let leftover = !unsafe { (*object).DeviceObject }.is_null();
    // Wait for any active `IoSetCompletionRoutineEx` trampolines referencing
    // this driver to finish before releasing the driver object. Sleep briefly
    // rather than yield_now so a higher-priority unloader cannot starve a
    // lower-priority completion thread on a single-CPU system.
    while DRIVERS
        .lock()
        .iter()
        .any(|r| r.object.as_ptr() == object && r.active_completions > 0)
    {
        // SAFETY: relative delay wait at PASSIVE_LEVEL with no object.
        unsafe { crate::kcore::wait::wait(None, Some(-10_000)) };
    }
    let listed = |drivers: &[Record]| {
        drivers
            .iter()
            .position(|r| r.object.as_ptr() == object && r.has_image)
    };
    let record = {
        let mut drivers = DRIVERS.lock();
        let index = listed(&drivers).ok_or("not a loaded driver")?;
        let record = drivers.swap_remove(index);
        // An empty table holds no memory, so leak checks see none.
        drivers.shrink_to_fit();
        claim.disarmed = true;
        record
    };
    drop(claim);
    // Remove from `\Driver\` and release our reference. Any live or pending-
    // delete `DEVICE_OBJECT` (e.g. one with open `FILE_OBJECT`s) holds an OB
    // reference on `DRIVER_OBJECT` that keeps the PE image mapped until the
    // last device is destroyed and `driver::deleted` runs.
    release_driver_object(record.object);
    if leftover {
        crate::debug::verify(format_args!(
            "driver {object:p} unload routine left device objects behind; \
             device references keep the image mapped until deleted"
        ));
        return Err("unload routine left device objects behind");
    }
    Ok(())
}

#[cfg(feature = "selftest")]
/// Exercise the `ready: false` initialization window used during `DriverEntry`
/// for selftests: inserts a service-backed record with `ready: false`, runs
/// `probe` (which can call `IoOpenDriverRegistryKey`), and tears it down.
pub(crate) fn with_initializing_driver<R>(
    name: &str,
    probe: impl FnOnce(*mut DRIVER_OBJECT) -> R,
) -> Result<R, DriverError> {
    let driver_name = wide("\\Driver\\", name);
    let name_strings = alloc_driver_name_strings(&driver_name, 8).ok_or(DriverError::NoMemory)?;
    let size = size_of::<DRIVER_OBJECT>() + size_of::<DRIVER_EXTENSION>();
    let path = &driver_name[..driver_name.len() - 1];
    let Some(body) =
        object::object::create_named(&object::object::DRIVER_TYPE, size, object::leaf(path))
    else {
        return Err(DriverError::NoMemory);
    };
    // SAFETY: freshly created `DRIVER_TYPE` object; `held` owns the creator ref.
    let held = unsafe { ObRef::<DRIVER_OBJECT>::adopt_typed(body.cast()) };
    let object = held.as_ptr();
    // SAFETY: fresh named object.
    let named = unsafe { object::insert(path, body) };
    if !nt_success(named) {
        drop(held);
        return Err(DriverError::Name(named));
    }
    let (driver_us, service_us) = name_strings.into_strings();
    let registry_path = wide(
        "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\",
        name,
    );
    let extension = object.wrapping_add(1).cast::<DRIVER_EXTENSION>();
    // SAFETY: `extension` points to the fresh zeroed `DRIVER_EXTENSION` immediately after `object`.
    unsafe { (*extension).DriverObject = object };
    // SAFETY: `extension` points to the fresh zeroed `DRIVER_EXTENSION` immediately after `object`.
    unsafe { (*extension).ServiceKeyName = service_us };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).Type = IO_TYPE_DRIVER };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).Size = DRIVER_OBJECT_SIZE };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).DriverExtension = extension };
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).DriverName = driver_us };
    let default_dispatch: [DriverFn<DRIVER_DISPATCH>; IRP_MJ_MAXIMUM_FUNCTION + 1] =
        [DriverFn::some(irp::invalid_device_request); IRP_MJ_MAXIMUM_FUNCTION + 1];
    // SAFETY: `object` is a fresh zeroed `DRIVER_OBJECT`.
    unsafe { (*object).MajorFunction = default_dispatch };
    {
        let mut drivers = DRIVERS.lock();
        drivers.reserve_exact(1);
        drivers.push(Record {
            object: held,
            has_image: false,
            image_base: 0,
            image_shared: false,
            _driver_name: driver_name,
            _registry_path: registry_path,
            ready: false,
            unloading: false,
            active_completions: 0,
        });
    }
    let out = probe(object);
    let record = {
        let mut drivers = DRIVERS.lock();
        let index = drivers
            .iter()
            .position(|r| r.object.as_ptr() == object)
            .expect("temporary initializing driver record");
        let record = drivers.swap_remove(index);
        drivers.shrink_to_fit();
        record
    };
    release_driver_object(record.object);
    Ok(out)
}

/// Pool tag of driver-object extensions, as Windows spells it.
const TAG_EXTENSION: u32 = u32::from_le_bytes(*b"Driv");

/// `DRIVER_REGKEY_TYPE` values for [`IoOpenDriverRegistryKey`].
const DRIVER_REGKEY_PARAMETERS: u32 = 0;
const DRIVER_REGKEY_PERSISTENT_STATE: u32 = 1;
const DRIVER_REGKEY_SHARED_PERSISTENT_STATE: u32 = 2;

/// [`IoOpenDriverRegistryKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioopendriverregistrykey):
/// open (creating if absent) the driver-specific registry key (`Parameters` or
/// persistent state) beneath the service key of `driver_object`.
///
/// # Safety
/// `driver_object` is a live driver object; `driver_reg_key` is writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoOpenDriverRegistryKey(
    driver_object: *mut DRIVER_OBJECT,
    reg_key_type: u32,
    desired_access: u32,
    flags: u32,
    driver_reg_key: *mut nk_ntabi::ob::Handle,
) -> NTSTATUS {
    irql::expect_passive("IoOpenDriverRegistryKey");
    if driver_object.is_null() || driver_reg_key.is_null() || flags != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: checked non-null; per the contract.
    unsafe { driver_reg_key.write_unaligned(nk_ntabi::ob::Handle::NULL) };
    let suffix = match reg_key_type {
        DRIVER_REGKEY_PARAMETERS => "\\Parameters",
        DRIVER_REGKEY_PERSISTENT_STATE => "\\Parameters\\PersistentState",
        DRIVER_REGKEY_SHARED_PERSISTENT_STATE => "\\Parameters\\SharedPersistentState",
        _ => return STATUS_INVALID_PARAMETER,
    };
    let base_path = {
        let drivers = DRIVERS.lock();
        drivers
            .iter()
            .find(|r| r.object.as_ptr() == driver_object)
            .map(|r| r._registry_path.clone())
    };
    let Some(mut path) = base_path.filter(|p| p.len() > 1) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    // Drop trailing NUL before appending suffix.
    if path.last() == Some(&0) {
        path.pop();
    }
    path.extend(suffix.encode_utf16());
    // SAFETY: `IoOpenDriverRegistryKey` is a kernel-mode driver export.
    let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
    match crate::registry::open_or_create_key_for(true, &path, desired_access, &rq) {
        Ok(h) => {
            // SAFETY: `driver_reg_key` is writable per contract.
            unsafe { driver_reg_key.write(h) };
            STATUS_SUCCESS
        }
        Err(st) => st,
    }
}

/// [`IoQueryFullDriverPath`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioqueryfulldriverpath):
/// allocate a pool-backed counted Unicode string containing the full image
/// path (`\SystemRoot\System32\drivers\<file>`) of `driver_object`. The
/// caller frees `full_path_information->Buffer` with `ExFreePool`.
///
/// # Safety
/// `driver_object` is a live driver object; `full_path_information` is
/// writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoQueryFullDriverPath(
    driver_object: *mut DRIVER_OBJECT,
    full_path_information: *mut UNICODE_STRING,
) -> NTSTATUS {
    irql::expect_passive("IoQueryFullDriverPath");
    if driver_object.is_null() || full_path_information.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: checked non-null; per the contract.
    unsafe {
        full_path_information.write_unaligned(UNICODE_STRING {
            Length: 0,
            MaximumLength: 0,
            Buffer: core::ptr::null_mut(),
        });
    }
    let start_slot = driver_object
        .wrapping_byte_add(core::mem::offset_of!(DRIVER_OBJECT, DriverStart))
        .cast::<PVOID>();
    // SAFETY: caller guarantees `driver_object` is a live `DRIVER_OBJECT`.
    let start = unsafe { start_slot.read() } as u64;
    let Some(module) = (start != 0)
        .then(|| loader::module_containing(start))
        .flatten()
    else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    let Ok(file_name) = core::str::from_utf8(module.name()) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    const PREFIX: &str = "\\SystemRoot\\System32\\drivers\\";
    let units: Vec<u16> = PREFIX
        .encode_utf16()
        .chain(file_name.encode_utf16())
        .chain([0])
        .collect();
    let bytes = units.len() * 2;
    let Ok(max_len) = u16::try_from(bytes) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let Ok(mut block) = pool::PoolBlock::try_alloc(bytes, TAG_EXTENSION) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: `block` is a fresh pool allocation of `bytes` bytes and does not overlap `units`.
    unsafe {
        block
            .as_mut_ptr()
            .copy_from_nonoverlapping(units.as_ptr().cast(), bytes)
    };
    let out_us = UNICODE_STRING {
        Length: max_len - 2,
        MaximumLength: max_len,
        Buffer: block.into_raw().cast(),
    };
    // SAFETY: caller guarantees `full_path_information` is writable.
    unsafe { full_path_information.write_unaligned(out_us) };
    STATUS_SUCCESS
}

/// [`IoAllocateDriverObjectExtension`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioallocatedriverobjectextension):
/// give a driver object `size` zeroed bytes that the driver finds again
/// by `id`, and that go when the driver object does. A second
/// extension by the same `id` is refused
/// (`STATUS_OBJECT_NAME_COLLISION`).
///
/// # Safety
/// `driver` is a live driver object with its extension; `extension` is
/// writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoAllocateDriverObjectExtension(
    driver: *mut DRIVER_OBJECT,
    id: *mut c_void,
    size: u32,
    extension: *mut *mut c_void,
) -> NTSTATUS {
    // SAFETY: caller guarantees `extension` is writable.
    unsafe { extension.write(core::ptr::null_mut()) };
    if size > MAXIMUM_DRIVER_OBJECT_EXTENSION {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let total = size_of::<IO_CLIENT_EXTENSION>() + size as usize;
    let Ok(mut new_block) = pool::PoolBlock::try_alloc_zeroed(total, TAG_EXTENSION) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let new = new_block.as_mut_ptr().cast::<IO_CLIENT_EXTENSION>();
    // SAFETY: `new` is a fresh zeroed `IO_CLIENT_EXTENSION` pool allocation.
    unsafe { (*new).ClientIdentificationAddress = id };
    let taken = {
        let _database = device::database();
        // SAFETY: caller guarantees `driver` is a live `DRIVER_OBJECT` with its extension.
        let drv_ext = unsafe { (*driver).DriverExtension };
        let head = drv_ext
            .wrapping_byte_add(core::mem::offset_of!(
                DRIVER_EXTENSION,
                ClientDriverExtension
            ))
            .cast::<*mut IO_CLIENT_EXTENSION>();
        // SAFETY: `head` points to `ClientDriverExtension` guarded by `_database`.
        let first = unsafe { head.read() };
        let mut other = first;
        while !other.is_null() {
            // SAFETY: every node on `ClientDriverExtension` is live under `_database`.
            let other_id = unsafe { (*other).ClientIdentificationAddress };
            if other_id == id {
                break;
            }
            // SAFETY: every node on `ClientDriverExtension` is live under `_database`.
            other = unsafe { (*other).NextExtension };
        }
        if other.is_null() {
            // SAFETY: `new` is uniquely owned until published below.
            unsafe { (*new).NextExtension = first };
            // SAFETY: `head` is guarded by `_database`.
            unsafe { head.write(new) };
        }
        !other.is_null()
    };
    if taken {
        return STATUS_OBJECT_NAME_COLLISION;
    }
    let _ = new_block.into_raw();
    let payload = new.wrapping_add(1).cast();
    // SAFETY: caller guarantees `extension` is writable.
    unsafe { extension.write(payload) };
    STATUS_SUCCESS
}

/// [`IoGetDriverObjectExtension`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdriverobjectextension):
/// the extension the driver allocated by `id`, or null.
///
/// # Safety
/// `driver` is a live driver object with its extension.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoGetDriverObjectExtension(
    driver: *mut DRIVER_OBJECT,
    id: *mut c_void,
) -> *mut c_void {
    let _database = device::database();
    // SAFETY: caller guarantees `driver` is a live `DRIVER_OBJECT` with its extension.
    let drv_ext = unsafe { (*driver).DriverExtension };
    // SAFETY: `drv_ext` is live and `ClientDriverExtension` is guarded by `_database`.
    let mut found = unsafe { (*drv_ext).ClientDriverExtension };
    while !found.is_null() {
        // SAFETY: every node on `ClientDriverExtension` stays live until the driver object is deleted.
        let found_id = unsafe { (*found).ClientIdentificationAddress };
        if found_id == id {
            break;
        }
        // SAFETY: every node on `ClientDriverExtension` stays live under `_database`.
        found = unsafe { (*found).NextExtension };
    }
    if found.is_null() {
        core::ptr::null_mut()
    } else {
        found.wrapping_add(1).cast()
    }
}

/// The object manager's call when the last pointer to a driver object
/// has gone (guaranteed at `PASSIVE_LEVEL`): free the extensions the driver
/// allocated for it, its name buffer, its file-system filter callbacks, and
/// finally sweep callback tables and unload the PE [`Image`] owned by
/// [`NkDriverExt`].
///
/// # Safety
/// `body` is a driver object nothing refers to any more.
pub(crate) unsafe extern "C" fn deleted(body: *mut c_void) {
    let driver = body.cast::<DRIVER_OBJECT>();
    let empty_us = UNICODE_STRING {
        Length: 0,
        MaximumLength: 0,
        Buffer: core::ptr::null_mut(),
    };
    // SAFETY: caller guarantees exclusive deletion access to `driver`.
    unsafe { (*driver).Type = 0 };
    // SAFETY: `driver` is exclusively owned during deletion.
    let name_buf = unsafe { (*driver).DriverName.Buffer };
    // SAFETY: `driver` is exclusively owned during deletion.
    unsafe { (*driver).DriverName = empty_us };
    // SAFETY: `driver` is exclusively owned during deletion.
    let extension = unsafe { (*driver).DriverExtension };
    if !extension.is_null() {
        // SAFETY: `extension` belongs exclusively to `driver` during deletion.
        unsafe { (*extension).ServiceKeyName = empty_us };
        // SAFETY: `extension` belongs exclusively to `driver` during deletion.
        let mut next = unsafe { (*extension).ClientDriverExtension };
        // SAFETY: `extension` belongs exclusively to `driver` during deletion.
        unsafe { (*extension).ClientDriverExtension = core::ptr::null_mut() };
        while !next.is_null() {
            let this = next;
            // SAFETY: `this` is an `IO_CLIENT_EXTENSION` allocated by `IoAllocateDriverObjectExtension`.
            next = unsafe { (*this).NextExtension };
            // SAFETY: `this` is uniquely owned during driver deletion.
            drop(unsafe { pool::PoolBlock::adopt(this.cast()) });
        }
        // SAFETY: `extension` belongs exclusively to `driver` during deletion.
        let callbacks = unsafe { (*extension).FsFilterCallbacks };
        // SAFETY: `extension` belongs exclusively to `driver` during deletion.
        unsafe { (*extension).FsFilterCallbacks = core::ptr::null_mut() };
        // SAFETY: `callbacks` is null or was pool-allocated for this driver and is uniquely owned during deletion.
        drop(unsafe { pool::PoolBlock::adopt(callbacks.cast()) });
    }
    // SAFETY: `name_buf` is null or came from `alloc_driver_name_strings` and is uniquely owned during deletion.
    drop(unsafe { pool::PoolBlock::adopt(name_buf.cast()) });
    // SAFETY: `DRIVER_TYPE` registered `own_front = DRIVER_EXT_FRONT`.
    let ext_ptr = unsafe { object::object::own_record(body.cast()) }.cast::<NkDriverExt>();
    // SAFETY: `ext_ptr` points to `driver`'s initialized `own_front` prefix.
    let magic = unsafe { (*ext_ptr).magic };
    let image = if magic == DRIVER_EXT_MAGIC {
        // SAFETY: `ext_ptr` is exclusively owned during deletion.
        unsafe { (*ext_ptr).magic = 0 };
        // SAFETY: `ext_ptr` is exclusively owned during deletion.
        let img_ptr = unsafe { (*ext_ptr).image.get() };
        // SAFETY: exclusive access during deletion; take `Option<Image>` before dropping `ext_ptr`.
        let img = unsafe { (*img_ptr).take() };
        // SAFETY: `ext_ptr` was initialized by `attach_image` and is being torn down once.
        unsafe { core::ptr::drop_in_place(ext_ptr) };
        img
    } else {
        None
    };
    if let Some(image) = image {
        let mut pin_image = false;
        if !image.shared && image.size != 0 {
            let base = image.base;
            let end = base.saturating_add(image.size as u64);
            let reinit = check_reinitialize_range(base, end);
            let timers = crate::kcore::timer::check_range_unused(base, end);
            let notify = crate::process::notify::check_range_unused(base, end);
            let callbacks = crate::executive::callback::check_range_unused(base, end);
            if reinit != 0 || timers != 0 || notify != 0 || callbacks != 0 {
                crate::debug::verify(format_args!(
                    "driver image {base:#x}..{end:#x} unloading with lingering pointers \
                     (reinit={reinit}, timers={timers}, ps_notify={notify}, callbacks={callbacks}); \
                     pinning image to prevent UAF"
                ));
                pin_image = true;
            }
        }
        if !pin_image {
            // SAFETY: driver unload completed and zero lingering callbacks/timers remain.
            unsafe { loader::unload(image) };
        }
    }
}

impl DriverError {
    /// The status Windows' `ZwLoadDriver` gives for it.
    pub(crate) fn status(&self) -> NTSTATUS {
        match self {
            Self::Load(error) => error.status(),
            Self::NoMemory => STATUS_INSUFFICIENT_RESOURCES,
            Self::Name(status) | Self::EntryFailed(status) => *status,
        }
    }
}

/// `DRVO_REINIT_REGISTERED`: the driver has a routine waiting in the
/// reinitialisation queue.
const DRVO_REINIT_REGISTERED: u32 = 0x8;
/// `DRVO_BOOTREINIT_REGISTERED`: the driver has a routine waiting in
/// the boot-reinitialisation queue.
const DRVO_BOOTREINIT_REGISTERED: u32 = 0x20;

/// A routine a driver asked to have called later.
struct Reinitialize {
    driver: ObRef<DRIVER_OBJECT>,
    routine: usize,
    context: usize,
}

/// The two reinitialisation queues.
struct Queues {
    /// Called once, after every boot driver has initialised.
    boot: Vec<Reinitialize>,
    /// Whether `boot` has been run: a routine registered for it after
    /// that is never called, as on Windows.
    boot_run: bool,
    /// Called at the next of Windows' three points ([`reinitialize_drivers`]).
    later: Vec<Reinitialize>,
}

static REINITIALIZE: SpinLock<Queues> = SpinLock::new(
    Rank::TableLeaf,
    Queues {
        boot: Vec::new(),
        boot_run: false,
        later: Vec::new(),
    },
);

/// Queue `routine` of `driver` in the boot queue or the other, and mark
/// the driver as having one there.
///
/// # Safety
/// `driver` is a live driver object.
unsafe fn register_reinitialize(
    driver: *mut DRIVER_OBJECT,
    routine: usize,
    context: usize,
    boot: bool,
) {
    // SAFETY: `driver` is a live object; the queue's reference keeps it alive until its routine runs.
    let driver_ref = unsafe { ObRef::<DRIVER_OBJECT>::new_typed(driver) };
    let mut queues = REINITIALIZE.lock();
    if boot && queues.boot_run {
        drop(queues);
        return;
    }
    let queue = if boot {
        &mut queues.boot
    } else {
        &mut queues.later
    };
    // Without memory the routine is not called: Windows drops the
    // registration the same way.
    if queue.try_reserve(1).is_err() {
        drop(queues);
        return;
    }
    let flag = if boot {
        DRVO_BOOTREINIT_REGISTERED
    } else {
        DRVO_REINIT_REGISTERED
    };
    // SAFETY: `driver` is a live `DRIVER_OBJECT` referenced by `driver_ref`.
    unsafe { set_driver_flags(driver, flag) };
    queue.push(Reinitialize {
        driver: driver_ref,
        routine,
        context,
    });
}

/// [`IoRegisterBootDriverReinitialization`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioregisterbootdriverreinitialization):
/// have `routine` called, with `context`, after every boot driver's
/// entry point has run and the devices they serve have been started. A
/// routine may register again from within itself, to be called once
/// more. Registered after the queue has been run, it is not called.
///
/// # Safety
/// `driver` is a live driver object; `routine` is a
/// `DRIVER_REINITIALIZE` routine of that driver.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoRegisterBootDriverReinitialization(
    driver: *mut DRIVER_OBJECT,
    routine: usize,
    context: usize,
) {
    // SAFETY: per the contract.
    unsafe { register_reinitialize(driver, routine, context, true) }
}

/// [`IoRegisterDriverReinitialization`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioregisterdriverreinitialization):
/// have `routine` called, with `context`, at the next of the points
/// [`reinitialize_drivers`] names. A routine that registers again from
/// within itself is called again at the point after.
///
/// # Safety
/// `driver` is a live driver object; `routine` is a
/// `DRIVER_REINITIALIZE` routine of that driver.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoRegisterDriverReinitialization(
    driver: *mut DRIVER_OBJECT,
    routine: usize,
    context: usize,
) {
    // SAFETY: per the contract.
    unsafe { register_reinitialize(driver, routine, context, false) }
}

/// Call one queued routine: its driver object, its context and the
/// number of times a reinitialisation routine of that driver has now
/// been called. Gives up the queue's reference after.
///
/// # Safety
/// `entry` came out of a queue.
unsafe fn call_reinitialize(entry: Reinitialize, flag: u32) {
    let driver = entry.driver.as_ptr();
    // SAFETY: `entry.driver` keeps `driver` and its `DriverExtension` live.
    let extension = unsafe { (*driver).DriverExtension };
    // SAFETY: `extension` belongs to the live `DRIVER_OBJECT` and reinit callbacks run serially.
    unsafe { (*extension).Count += 1 };
    // SAFETY: `extension` belongs to the live `DRIVER_OBJECT`.
    let count = unsafe { (*extension).Count };
    // SAFETY: `driver` is kept alive by `entry.driver`.
    unsafe { clear_driver_flags(driver, flag) };
    // SAFETY: `entry.routine` is the driver's registered `DRIVER_REINITIALIZE` routine,
    // called at `PASSIVE_LEVEL` in a system thread where an exception is unhandled;
    // `call_base` isolates `entry`'s `Drop` from the guarded call frame (Rule 7).
    unsafe {
        seh::call_base(
            entry.routine,
            [driver.addr(), entry.context, count as usize, 0],
            Unhandled::SystemThread,
        );
    }
    drop(entry);
}

/// Remove and drop all pending reinitialization registrations belonging to
/// `driver` from both `boot` and `later` queues, balancing their OB references.
/// Performs no heap allocation.
///
/// # Safety
/// `driver` is a live `DRIVER_OBJECT` that the caller holds a reference to.
pub(crate) unsafe fn drain_reinitialize(driver: *mut DRIVER_OBJECT) -> usize {
    let mut removed = 0usize;
    loop {
        let popped = {
            let mut queues = REINITIALIZE.lock();
            let entry = queues
                .boot
                .iter()
                .position(|e| e.driver.as_ptr() == driver)
                .map(|i| queues.boot.remove(i))
                .or_else(|| {
                    queues
                        .later
                        .iter()
                        .position(|e| e.driver.as_ptr() == driver)
                        .map(|i| queues.later.remove(i))
                });
            if entry.is_none() {
                if queues.boot.is_empty() {
                    queues.boot.shrink_to_fit();
                }
                if queues.later.is_empty() {
                    queues.later.shrink_to_fit();
                }
                if removed != 0 {
                    // Clear reinit flags INSIDE `REINITIALIZE` so a concurrent
                    // `register_reinitialize` cannot have its flag wiped.
                    // SAFETY: `driver` is a live `DRIVER_OBJECT` referenced by the caller.
                    unsafe {
                        clear_driver_flags(
                            driver,
                            DRVO_BOOTREINIT_REGISTERED | DRVO_REINIT_REGISTERED,
                        );
                    }
                }
            }
            entry
        };
        let Some(entry) = popped else {
            break;
        };
        removed += 1;
        drop(entry);
    }
    removed
}

/// Count any queued reinitialization routines whose callback address lies in
/// `[base, end)` (unload sweep).
fn check_reinitialize_range(base: u64, end: u64) -> usize {
    let in_range = |e: &Reinitialize| {
        let a = e.routine as u64;
        a >= base && a < end
    };
    let queues = REINITIALIZE.lock();
    queues.boot.iter().filter(|e| in_range(e)).count()
        + queues.later.iter().filter(|e| in_range(e)).count()
}

/// Call the routines boot drivers registered for reinitialisation, in
/// the order registered, those registered meanwhile included, and close
/// the queue.
pub(crate) fn reinitialize_boot_drivers() {
    loop {
        let next = {
            let mut queues = REINITIALIZE.lock();
            if queues.boot.is_empty() {
                queues.boot_run = true;
                queues.boot.shrink_to_fit();
                return;
            }
            queues.boot.remove(0)
        };
        // SAFETY: out of the queue.
        unsafe { call_reinitialize(next, DRVO_BOOTREINIT_REGISTERED) };
    }
}

/// Call the routines drivers registered with
/// `IoRegisterDriverReinitialization`, in the order registered. Windows
/// does this at three points, and NK at the same: after a driver is
/// loaded for a device, after one is loaded by `ZwLoadDriver`, and when
/// the system has finished starting. A routine registered while the
/// queue is being called waits for the next point (NK's choice: the
/// documentation promises only "later").
pub(crate) fn reinitialize_drivers() {
    let due = core::mem::take(&mut REINITIALIZE.lock().later);
    for entry in due {
        // SAFETY: out of the queue.
        unsafe { call_reinitialize(entry, DRVO_REINIT_REGISTERED) };
    }
}
