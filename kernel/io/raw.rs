//! RAW: the file system the kernel mounts on a disk, volume, CD-ROM or
//! tape that no other file system claims, as Windows' kernel does
//! (`\FileSystem\RAW`). It has no files: it lets the device itself be
//! opened and passes reads, writes, control requests and flushes to
//! the device beneath, which is how a disk or a volume is read raw
//! (`\Device\Harddisk0\DR0`, `\Device\HarddiskVolume1`).
//!
//! RAW registers a control device on the disk, CD-ROM and tape queues
//! at boot (`\Device\RawDisk`, `\Device\RawCdRom`, `\Device\RawTape`),
//! before any other file system, so it stays last on each (`io::fs`).
//! It takes every volume it is asked to mount, as Windows' RAW does
//! (`RawMountVolume`); the I/O manager decides when it is asked. A
//! mount ([`mount`]) is a volume device of RAW's whose extension says
//! which block it serves and which device its requests go to (the top
//! of the real device's stack, held from then on).

#![allow(non_snake_case)]

use super::device::DevPtr;
use super::irp::{self, DrvIrp};
use super::{device, driver, share};
use crate::executive::pushlock::PushLock;
use crate::object::object;
use core::ffi::c_void;
use nk_kcore::{BootOnce, BootOncePtr};
use nk_ntabi::io::*;
use nk_ntabi::status::*;

/// RAW's driver object.
static DRIVER: BootOncePtr<DRIVER_OBJECT> = BootOncePtr::new();
/// RAW's control devices: disk, CD-ROM, tape. Matching against these slots
/// is gated by `!SHUTDOWN.is_initialized()` so addresses deleted during
/// `IRP_MJ_SHUTDOWN` can never match a later recycled `DEVICE_OBJECT`.
static CONTROL: [BootOncePtr<DEVICE_OBJECT>; 3] = [const { BootOncePtr::new() }; 3];
/// One-shot shutdown latch so RAW's control devices are unregistered and
/// deleted at most once.
static SHUTDOWN: BootOnce<()> = BootOnce::new();

/// What a RAW volume device keeps: the block it is mounted for, the device
/// its requests go to, share-access counts, open count, and volume lock state.
#[repr(C)]
struct Vcb {
    vpb: *mut VPB,
    target: *mut DEVICE_OBJECT,
    state: PushLock<VcbState>,
}

struct VcbState {
    share: SHARE_ACCESS,
    open_count: u32,
    locked_by: *mut FILE_OBJECT,
}

// SAFETY: `VcbState` is only accessed under `Vcb::state`.
unsafe impl Send for VcbState {}

/// `FILE_DIRECTORY_FILE` among a create's options; `FO_NO_INTERMEDIATE_BUFFERING`
/// among a file's flags, which RAW sets on every open as Windows' does.
const FILE_DIRECTORY_FILE: u32 = 0x1;
const FO_NO_INTERMEDIATE_BUFFERING: u32 = 0x8;

/// `FILE_DEVICE_CD_ROM_FILE_SYSTEM` and `FILE_DEVICE_TAPE_FILE_SYSTEM`.
const FILE_DEVICE_CD_ROM_FILE_SYSTEM: u32 = 0x03;
const FILE_DEVICE_TAPE_FILE_SYSTEM: u32 = 0x20;

/// Make RAW's driver object. Once, at boot.
pub(crate) fn init() -> Result<(), &'static str> {
    let made = driver::builtin_in("\\FileSystem\\", "RAW", |object| {
        let table = object
            .wrapping_byte_add(core::mem::offset_of!(DRIVER_OBJECT, MajorFunction))
            .cast::<crate::kcore::seh::DriverFn<DRIVER_DISPATCH>>();
        let set = |major: u8, routine: DRIVER_DISPATCH| {
            let slot = table.wrapping_add(usize::from(major));
            // SAFETY: `object` is the freshly allocated `DRIVER_OBJECT` being initialized and `major` is within `MajorFunction`.
            unsafe { slot.write(crate::kcore::seh::DriverFn::some(routine)) };
        };
        set(IRP_MJ_CREATE, create);
        set(IRP_MJ_CLEANUP, cleanup);
        set(IRP_MJ_CLOSE, close);
        for major in [
            IRP_MJ_READ,
            IRP_MJ_WRITE,
            IRP_MJ_DEVICE_CONTROL,
            IRP_MJ_FLUSH_BUFFERS,
        ] {
            set(major, pass_down);
        }
        set(IRP_MJ_QUERY_INFORMATION, query_information);
        set(IRP_MJ_SET_INFORMATION, set_information);
        set(IRP_MJ_QUERY_VOLUME_INFORMATION, query_volume_information);
        set(IRP_MJ_FILE_SYSTEM_CONTROL, file_system_control);
        set(IRP_MJ_PNP, pnp);
        set(IRP_MJ_SHUTDOWN, shutdown);
    })
    .map_err(|_| "RAW's driver object could not be made")?;
    DRIVER.init(made);
    for (slot, (name, device_type)) in CONTROL.iter().zip([
        ("\\Device\\RawDisk", FILE_DEVICE_DISK_FILE_SYSTEM),
        ("\\Device\\RawCdRom", FILE_DEVICE_CD_ROM_FILE_SYSTEM),
        ("\\Device\\RawTape", FILE_DEVICE_TAPE_FILE_SYSTEM),
    ]) {
        let wide: alloc::vec::Vec<u16> = name.encode_utf16().collect();
        // SAFETY: RAW's driver object is live.
        let Ok(control) = (unsafe { device::create_device(made, 0, &wide, device_type, 0, false) })
        else {
            return Err("a RAW control device could not be made");
        };
        slot.init(control);
        // SAFETY: `control` was just created above.
        let ctrl_dev = unsafe { DevPtr::from_raw(control) };
        super::fs::register_file_system(&ctrl_dev);
    }
    Ok(())
}

/// Whether `volume` is a device of RAW's.
pub(crate) fn owns(volume: &DevPtr<'_>) -> bool {
    volume.driver_object() == DRIVER.get_or_null()
}

/// `IRP_MJ_FILE_SYSTEM_CONTROL`. To a control device: `IRP_MN_MOUNT_VOLUME`,
/// which RAW always takes (its volume device in the block, the serial
/// number all ones and no label, as `RawInitializeVcb` leaves them).
/// Anything else is what NK's RAW does not answer yet.
///
/// # Safety
/// `device` is RAW's and `request` a request sent to it.
unsafe extern "C" fn file_system_control(
    device: *mut DEVICE_OBJECT,
    request: *mut IRP,
) -> NTSTATUS {
    // SAFETY: `device` is a live RAW `DEVICE_OBJECT` per the dispatch contract.
    let dev = unsafe { DevPtr::from_raw(device) };
    // SAFETY: `request` is a live `IRP` per the dispatch contract.
    let req = unsafe { DrvIrp::from_driver(request) };
    let location = req
        .current_location()
        .expect("RAW file_system_control IRP has a current stack location");
    let control = !SHUTDOWN.is_initialized() && CONTROL.iter().any(|c| c.get_or_null() == device);
    if control {
        if location.minor_function() != IRP_MN_MOUNT_VOLUME {
            return complete(&req, STATUS_INVALID_DEVICE_REQUEST, 0);
        }
        let vpb = crate::rt::usize_from_u64(location.param(0)) as *mut VPB;
        let target = crate::rt::usize_from_u64(location.param(1)) as *mut DEVICE_OBJECT;
        // SAFETY: per the mount contract, `target` and `vpb` are live at `PASSIVE_LEVEL`.
        let status = match unsafe { mount(target, vpb) } {
            Ok(volume) => {
                // SAFETY: `vpb` is live and exclusively initialized during mount.
                unsafe { (*vpb).DeviceObject = volume };
                // SAFETY: `vpb` is live and exclusively initialized during mount.
                unsafe { (*vpb).SerialNumber = u32::MAX };
                // SAFETY: `vpb` is live and exclusively initialized during mount.
                unsafe { (*vpb).VolumeLabelLength = 0 };
                STATUS_SUCCESS
            }
            Err(status) => status,
        };
        return complete(&req, status, 0);
    }
    if location.minor_function() == IRP_MN_VERIFY_VOLUME {
        return complete(&req, STATUS_WRONG_VOLUME, 0);
    }
    if location.minor_function() != IRP_MN_USER_FS_REQUEST {
        return complete(&req, STATUS_INVALID_DEVICE_REQUEST, 0);
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "IO_STACK_LOCATION FsControlCode occupies the low 32 bits of param(2)"
    )]
    let code = location.param(2) as u32;
    let file = location.file_object();
    let vcb = vcb(&dev);
    if vcb.is_null() {
        return complete(&req, STATUS_INVALID_DEVICE_REQUEST, 0);
    }
    let status = match code {
        FSCTL_LOCK_VOLUME => {
            // SAFETY: `vcb` is the live RAW volume extension.
            let mut state = unsafe { (*vcb).state.lock() };
            if state.locked_by.is_null() && state.open_count == 1 {
                state.locked_by = file;
                // SAFETY: `vcb` is live and `vpb` is immutable after mount.
                let vpb = unsafe { (*vcb).vpb };
                // Update `VPB_LOCKED` under `Vcb::state` (`Band 0 -> Band 1 Vpb`)
                // so concurrent lock/unlock cannot invert `VPB_LOCKED` vs `locked_by`.
                // SAFETY: `vpb` is null or live for this RAW volume.
                unsafe { super::mount::set_vpb_locked(vpb, true) };
                STATUS_SUCCESS
            } else {
                STATUS_ACCESS_DENIED
            }
        }
        FSCTL_UNLOCK_VOLUME => {
            // SAFETY: `vcb` is the live RAW volume extension.
            let mut state = unsafe { (*vcb).state.lock() };
            if state.locked_by == file {
                state.locked_by = core::ptr::null_mut();
                // SAFETY: `vcb` is live and `vpb` is immutable after mount.
                let vpb = unsafe { (*vcb).vpb };
                // SAFETY: `vpb` is null or live for this RAW volume.
                unsafe { super::mount::set_vpb_locked(vpb, false) };
                STATUS_SUCCESS
            } else {
                STATUS_ACCESS_DENIED
            }
        }
        FSCTL_DISMOUNT_VOLUME => {
            // SAFETY: `vcb` is the live RAW volume extension.
            let mut state = unsafe { (*vcb).state.lock() };
            if !state.locked_by.is_null() && state.locked_by != file {
                STATUS_ACCESS_DENIED
            } else {
                state.locked_by = core::ptr::null_mut();
                // SAFETY: `vcb` is live and `vpb` is immutable after mount.
                let vpb = unsafe { (*vcb).vpb };
                drop(state);
                if !vpb.is_null() {
                    // SAFETY: `vpb` is live and belongs to this RAW volume.
                    unsafe { super::mount::dismount_raw(vpb) }
                } else {
                    STATUS_SUCCESS
                }
            }
        }
        FSCTL_IS_VOLUME_MOUNTED | FSCTL_ALLOW_EXTENDED_DASD_IO => STATUS_SUCCESS,
        _ => STATUS_INVALID_DEVICE_REQUEST,
    };
    complete(&req, status, 0)
}

/// Mount RAW on `real`, whose block is `vpb`: a new volume device of
/// RAW's, not yet in the block.
///
/// # Safety
/// `real` is a live device with the block `vpb`. Called at
/// `PASSIVE_LEVEL`.
pub(crate) unsafe fn mount(
    real: *mut DEVICE_OBJECT,
    vpb: *mut VPB,
) -> Result<*mut DEVICE_OBJECT, NTSTATUS> {
    // SAFETY: per the contract; `real` is live.
    let real_dev = unsafe { DevPtr::from_raw(real) };
    let device_type = match real_dev.device_type() {
        0x02 => FILE_DEVICE_CD_ROM_FILE_SYSTEM,
        0x1F => FILE_DEVICE_TAPE_FILE_SYSTEM,
        _ => FILE_DEVICE_DISK_FILE_SYSTEM,
    };
    const VCB_SIZE: u32 = {
        const { assert!(size_of::<Vcb>() <= u32::MAX as usize) };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "size_of::<Vcb>() is compile-time asserted to fit in u32"
        )]
        {
            size_of::<Vcb>() as u32
        }
    };
    // SAFETY: RAW's driver object is live.
    let volume = unsafe {
        device::create_device(DRIVER.get_or_null(), VCB_SIZE, &[], device_type, 0, false)
    }?;
    // SAFETY: `volume` was just created above.
    let vol_dev = unsafe { DevPtr::from_raw(volume) };
    let target_ref = device::attached_device_ref(&real_dev);
    let target_dev = DevPtr::from_ref(&target_ref);
    vol_dev.set_stack_size(target_dev.stack_size() + 1);
    vol_dev.set_alignment_requirement(target_dev.alignment_requirement());
    vol_dev.set_sector_size(target_dev.sector_size());
    // Requests are built for RAW's device and passed on as they are:
    // they carry the buffer the way the device beneath asks for.
    let method = target_dev.flags() & (DO_DIRECT_IO | DO_BUFFERED_IO);
    vol_dev.or_flags(method);
    vol_dev.clear_flags(DO_DEVICE_INITIALIZING);
    // SAFETY: `volume`'s extension was sized for `Vcb`; transfer `target_ref`
    // ownership into `Vcb` for the mount's lifetime.
    unsafe {
        vol_dev.device_extension().cast::<Vcb>().write(Vcb {
            vpb,
            target: target_ref.into_typed_raw(),
            state: PushLock::ranked(
                crate::executive::pushlock::PassiveRank::RawVcb,
                VcbState {
                    share: SHARE_ACCESS {
                        OpenCount: 0,
                        Readers: 0,
                        Writers: 0,
                        Deleters: 0,
                        SharedRead: 0,
                        SharedWrite: 0,
                        SharedDelete: 0,
                    },
                    open_count: 0,
                    locked_by: core::ptr::null_mut(),
                },
            ),
        });
    }
    Ok(volume)
}

/// Give up a volume device [`mount`] made: one never published, or one
/// taken out of its block with nothing open on it.
///
/// # Safety
/// `volume` came from [`mount`] and nothing else reaches it.
pub(crate) unsafe fn discard(volume: *mut DEVICE_OBJECT) {
    // SAFETY: caller guarantees `volume` came from `mount` and is live.
    let dev = unsafe { DevPtr::from_raw(volume) };
    // SAFETY: `vcb(&dev)` is initialized by `mount` and holds `target`.
    let target = unsafe { (*vcb(&dev)).target };
    // SAFETY: adopts and releases the `target_ref` ownership transferred into `Vcb` by `mount`.
    drop(unsafe { object::ObRef::<DEVICE_OBJECT>::adopt_typed(target) });
    device::delete_device(&dev);
}

/// The extension of RAW's volume device `volume`.
fn vcb(volume: &DevPtr<'_>) -> *mut Vcb {
    volume.device_extension().cast()
}

/// Complete `request` with `status` and `information`.
fn complete(request: &DrvIrp<'_>, status: NTSTATUS, information: usize) -> NTSTATUS {
    request.set_status(status);
    request.set_information(information);
    // SAFETY: `request` is owned by RAW's dispatch routine to complete.
    unsafe { irp::complete(request.as_ptr(), 0) };
    status
}

/// `IRP_MJ_CREATE`: the volume itself may be opened, and nothing in it.
/// A file name, a related file, a disposition other than "open", or a
/// directory is `STATUS_INVALID_PARAMETER`, as Windows' RAW answers.
///
/// # Safety
/// `volume` is RAW's volume device and `request` a request sent to it.
unsafe extern "C" fn create(volume: *mut DEVICE_OBJECT, request: *mut IRP) -> NTSTATUS {
    // SAFETY: `volume` is RAW's live volume `DEVICE_OBJECT` per the dispatch contract.
    let vol = unsafe { DevPtr::from_raw(volume) };
    // SAFETY: `request` is a live `IRP` per the dispatch contract.
    let req = unsafe { DrvIrp::from_driver(request) };
    let location = req
        .current_location()
        .expect("RAW create IRP has a current stack location");
    let file = location.file_object();
    #[expect(
        clippy::cast_possible_truncation,
        reason = "IO_STACK_LOCATION Create.Options occupies the low 32 bits of param(1)"
    )]
    let options = location.param(1) as u32;
    // SAFETY: `file` is live for the create request.
    let name_len = unsafe { (*file).FileName.Length };
    // SAFETY: `file` is live for the create request.
    let related = unsafe { (*file).RelatedFileObject };
    let refused = name_len != 0
        || !related.is_null()
        || options >> 24 != FILE_OPEN
        || options & FILE_DIRECTORY_FILE != 0;
    if refused {
        return complete(&req, STATUS_INVALID_PARAMETER, 0);
    }
    let sec = crate::rt::usize_from_u64(location.param(0)) as *const IO_SECURITY_CONTEXT;
    let desired = if sec.is_null() {
        0
    } else {
        // SAFETY: `sec` is the create request's live security context.
        unsafe { (*sec).DesiredAccess }
    };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "IO_STACK_LOCATION Create.ShareAccess is a 16-bit USHORT in bits 16..32 of param(2)"
    )]
    let share_u16 = (location.param(2) >> 16) as u16;
    let share_mode = u32::from(share_u16);
    let vcb = vcb(&vol);
    if vcb.is_null() {
        // Opening a RAW control device (`\Device\RawDisk`, `\Device\RawCdRom`,
        // `\Device\RawTape`) has no VCB; `fltmgr.sys` opens them via
        // `IoGetDeviceObjectPointer` to attach to the RAW file system.
        return complete(&req, STATUS_SUCCESS, FILE_OPENED);
    }
    {
        // SAFETY: `vcb` is the live RAW volume extension.
        let mut state = unsafe { (*vcb).state.lock() };
        if !state.locked_by.is_null() {
            drop(state);
            return complete(&req, STATUS_ACCESS_DENIED, 0);
        }
        // SAFETY: `file` is live for the create request.
        let Some(mut file_view) = (unsafe { share::SharePtr::try_from_raw(file) }) else {
            drop(state);
            return complete(&req, STATUS_INVALID_PARAMETER, 0);
        };
        if state.open_count > 0 {
            let mut counts_view = share::SharePtr::from_mut(&mut state.share);
            let st = share::check_share_access(
                desired,
                share_mode,
                &mut file_view,
                &mut counts_view,
                true,
            );
            if !nt_success(st) {
                drop(state);
                return complete(&req, st, 0);
            }
        } else {
            let mut counts_view = share::SharePtr::from_mut(&mut state.share);
            share::set_share_access(desired, share_mode, &mut file_view, &mut counts_view);
        }
        state.open_count += 1;
    }
    // SAFETY: `vcb` is live and `vpb` is immutable after mount.
    let vpb_ptr = unsafe { (*vcb).vpb };
    // SAFETY: `file` is live and being initialized by this create request.
    unsafe { (*file).Vpb = vpb_ptr.cast() };
    // SAFETY: `file` is live and being initialized by this create request.
    unsafe { (*file).FsContext = vcb.cast::<c_void>() };
    // SAFETY: `file` is live for the create request.
    unsafe { super::file::set_file_flags(file, FO_NO_INTERMEDIATE_BUFFERING) };
    complete(&req, STATUS_SUCCESS, FILE_OPENED)
}

/// `IRP_MJ_CLEANUP`: release share-access counts and any volume lock held by
/// this file object.
///
/// # Safety
/// `volume` is RAW's volume device and `request` a request sent to it.
unsafe extern "C" fn cleanup(volume: *mut DEVICE_OBJECT, request: *mut IRP) -> NTSTATUS {
    // SAFETY: `volume` is RAW's live volume `DEVICE_OBJECT` per dispatch contract.
    let vol = unsafe { DevPtr::from_raw(volume) };
    // SAFETY: `request` is a live `IRP` per dispatch contract.
    let req = unsafe { DrvIrp::from_driver(request) };
    let file = req
        .current_location()
        .expect("RAW cleanup IRP has a current stack location")
        .file_object();
    let vcb = vcb(&vol);
    if vcb.is_null() {
        return complete(&req, STATUS_SUCCESS, 0);
    }
    {
        // SAFETY: `vcb` is the live RAW volume extension.
        let mut state = unsafe { (*vcb).state.lock() };
        if state.open_count > 0 {
            // SAFETY: `file` is live for the cleanup request.
            if let Some(file_view) = unsafe { share::SharePtr::try_from_raw(file) } {
                let mut counts_view = share::SharePtr::from_mut(&mut state.share);
                share::remove_share_access(&file_view, &mut counts_view);
            }
            state.open_count -= 1;
        }
        if state.locked_by == file {
            state.locked_by = core::ptr::null_mut();
            // SAFETY: `vcb` is live and `vpb` is immutable after mount.
            let vpb_ptr = unsafe { (*vcb).vpb };
            if !vpb_ptr.is_null() {
                // SAFETY: non-null `vpb_ptr` is live for this RAW volume.
                unsafe { super::mount::set_vpb_locked(vpb_ptr, false) };
            }
        }
    }
    complete(&req, STATUS_SUCCESS, 0)
}

/// `IRP_MJ_CLOSE`: RAW keeps nothing per close; the volume stays mounted.
///
/// # Safety
/// `volume` is RAW's volume device and `request` a request sent to it.
unsafe extern "C" fn close(_volume: *mut DEVICE_OBJECT, request: *mut IRP) -> NTSTATUS {
    // SAFETY: the request is RAW's to complete.
    let req = unsafe { DrvIrp::from_driver(request) };
    complete(&req, STATUS_SUCCESS, 0)
}

/// `IRP_MJ_QUERY_VOLUME_INFORMATION` on a RAW volume: answers
/// `FileFsVolumeInformation`, `FileFsDeviceInformation`,
/// `FileFsAttributeInformation`, `FileFsSizeInformation`, and
/// `FileFsFullSizeInformation`.
///
/// # Safety
/// `volume` is RAW's volume device and `request` a request sent to it.
unsafe extern "C" fn query_volume_information(
    volume: *mut DEVICE_OBJECT,
    request: *mut IRP,
) -> NTSTATUS {
    // SAFETY: `volume` is RAW's live volume `DEVICE_OBJECT` per dispatch contract.
    let vol = unsafe { DevPtr::from_raw(volume) };
    // SAFETY: `request` is a live `IRP` per dispatch contract.
    let req = unsafe { DrvIrp::from_driver(request) };
    let location = req
        .current_location()
        .expect("RAW query_volume_information IRP has a current stack location");
    let length = crate::rt::usize_from_u64(location.param(0));
    #[expect(
        clippy::cast_possible_truncation,
        reason = "IO_STACK_LOCATION information class occupies the low 32 bits of param(1)"
    )]
    let class = location.param(1) as u32;
    let out = req.system_buffer().cast::<u8>();
    if out.is_null() {
        return complete(&req, STATUS_INVALID_PARAMETER, 0);
    }
    let vcb = vcb(&vol);
    if vcb.is_null() {
        return complete(&req, STATUS_INVALID_DEVICE_REQUEST, 0);
    }
    match class {
        FILE_FS_VOLUME_INFORMATION => {
            // `FILE_FS_VOLUME_INFORMATION`: CreationTime(8), Serial(4), LabelLen(4), SupportsObjects(1), pad(1) = 18 B.
            const NEED: usize = 18;
            if length < NEED {
                return complete(&req, STATUS_BUFFER_OVERFLOW, 0);
            }
            // SAFETY: `out` is writable for `length >= NEED` bytes.
            unsafe { out.write_bytes(0, NEED) };
            // SAFETY: `vcb` is the live RAW volume extension.
            let vpb_ptr = unsafe { (*vcb).vpb };
            let serial = if vpb_ptr.is_null() {
                u32::MAX
            } else {
                // SAFETY: non-null `vpb_ptr` is live for this RAW volume.
                unsafe { (*vpb_ptr).SerialNumber }
            };
            let serial_slot = out.wrapping_add(8).cast::<u32>();
            // SAFETY: `8 + 4 <= NEED <= length`.
            unsafe { serial_slot.write_unaligned(serial) };
            complete(&req, STATUS_SUCCESS, NEED)
        }
        FILE_FS_DEVICE_INFORMATION => {
            // `FILE_FS_DEVICE_INFORMATION`: DeviceType(4), Characteristics(4) = 8 B.
            const NEED: usize = 8;
            if length < NEED {
                return complete(&req, STATUS_BUFFER_OVERFLOW, 0);
            }
            // SAFETY: `vcb` is the live RAW volume extension.
            let target_ptr = unsafe { (*vcb).target };
            // SAFETY: `vcb` holds a live reference to `target_ptr`.
            let target = unsafe { DevPtr::from_raw(target_ptr) };
            // SAFETY: `out` is writable for `length >= NEED` bytes.
            unsafe { out.cast::<u32>().write_unaligned(target.device_type()) };
            let char_slot = out.wrapping_add(4).cast::<u32>();
            // SAFETY: `4 + 4 <= NEED <= length`.
            unsafe { char_slot.write_unaligned(target.characteristics()) };
            complete(&req, STATUS_SUCCESS, NEED)
        }
        FILE_FS_ATTRIBUTE_INFORMATION => {
            // `FILE_FS_ATTRIBUTE_INFORMATION`: Attributes(4), MaxCompLen(4), NameLen(4), "RAW"(6) = 18 B.
            const NEED: usize = 18;
            if length < 12 {
                return complete(&req, STATUS_BUFFER_TOO_SMALL, 0);
            }
            // SAFETY: `out` is writable for `length >= length.min(NEED)` bytes.
            unsafe { out.write_bytes(0, length.min(NEED)) };
            let max_comp_slot = out.wrapping_add(4).cast::<u32>();
            // SAFETY: `4 + 4 <= 12 <= length`.
            unsafe { max_comp_slot.write_unaligned(255) };
            let name_len_slot = out.wrapping_add(8).cast::<u32>();
            // SAFETY: `8 + 4 <= 12 <= length`.
            unsafe { name_len_slot.write_unaligned(6) };
            let raw_name: [u16; 3] = [u16::from(b'R'), u16::from(b'A'), u16::from(b'W')];
            let avail = (length - 12).min(6);
            let name_dst = out.wrapping_add(12);
            // SAFETY: `12 + avail <= length` and `raw_name` does not overlap `out`.
            unsafe { name_dst.copy_from_nonoverlapping(raw_name.as_ptr().cast::<u8>(), avail) };
            if length < NEED {
                complete(&req, STATUS_BUFFER_OVERFLOW, 12 + avail)
            } else {
                complete(&req, STATUS_SUCCESS, NEED)
            }
        }
        FILE_FS_SIZE_INFORMATION | FILE_FS_FULL_SIZE_INFORMATION => {
            let need = if class == FILE_FS_SIZE_INFORMATION {
                24
            } else {
                32
            };
            if length < need {
                return complete(&req, STATUS_BUFFER_OVERFLOW, 0);
            }
            // SAFETY: `vcb` is the live RAW volume extension.
            let target_ptr = unsafe { (*vcb).target };
            // SAFETY: `vcb` holds a live reference to `target_ptr`.
            let target = unsafe { DevPtr::from_raw(target_ptr) };
            let bps = u32::from(target.sector_size()).max(512);
            // SAFETY: `out` is writable for `length >= need` bytes.
            unsafe { out.write_bytes(0, need) };
            if class == FILE_FS_SIZE_INFORMATION {
                let spc_slot = out.wrapping_add(16).cast::<u32>();
                // SAFETY: `16 + 4 <= 24 <= length`.
                unsafe { spc_slot.write_unaligned(1) };
                let bps_slot = out.wrapping_add(20).cast::<u32>();
                // SAFETY: `20 + 4 <= 24 <= length`.
                unsafe { bps_slot.write_unaligned(bps) };
            } else {
                let spc_slot = out.wrapping_add(24).cast::<u32>();
                // SAFETY: `24 + 4 <= 32 <= length`.
                unsafe { spc_slot.write_unaligned(1) };
                let bps_slot = out.wrapping_add(28).cast::<u32>();
                // SAFETY: `28 + 4 <= 32 <= length`.
                unsafe { bps_slot.write_unaligned(bps) };
            }
            complete(&req, STATUS_SUCCESS, need)
        }
        _ => complete(&req, STATUS_INVALID_INFO_CLASS, 0),
    }
}

/// `IRP_MJ_QUERY_INFORMATION` on a RAW volume: answers
/// `FilePositionInformation` (14) and `FileStandardInformation` (5).
///
/// # Safety
/// `volume` is RAW's volume device and `request` a request sent to it.
unsafe extern "C" fn query_information(_volume: *mut DEVICE_OBJECT, request: *mut IRP) -> NTSTATUS {
    const FILE_STANDARD_INFORMATION: u32 = 5;
    const FILE_POSITION_INFORMATION: u32 = 14;
    // SAFETY: per the IRP dispatch contract.
    let req = unsafe { DrvIrp::from_driver(request) };
    let location = req
        .current_location()
        .expect("RAW query_information IRP has a current stack location");
    let length = crate::rt::usize_from_u64(location.param(0));
    #[expect(
        clippy::cast_possible_truncation,
        reason = "IO_STACK_LOCATION information class occupies the low 32 bits of param(1)"
    )]
    let class = location.param(1) as u32;
    let out = req.system_buffer().cast::<u8>();
    if out.is_null() {
        return complete(&req, STATUS_INVALID_PARAMETER, 0);
    }
    match class {
        FILE_POSITION_INFORMATION => {
            if length < 8 {
                return complete(&req, STATUS_INFO_LENGTH_MISMATCH, 0);
            }
            let file = location.file_object();
            // SAFETY: `location.file_object()` is live for the query request.
            let pos = unsafe { (*file).CurrentByteOffset };
            // SAFETY: `out` is writable for `length >= 8` bytes.
            unsafe { out.cast::<i64>().write_unaligned(pos) };
            complete(&req, STATUS_SUCCESS, 8)
        }
        FILE_STANDARD_INFORMATION => {
            if length < 24 {
                return complete(&req, STATUS_INFO_LENGTH_MISMATCH, 0);
            }
            // SAFETY: `out` is writable for `length >= 24` bytes.
            unsafe { out.write_bytes(0, 24) };
            let links_slot = out.wrapping_add(16).cast::<u32>();
            // SAFETY: `16 + 4 <= 24 <= length`.
            unsafe { links_slot.write_unaligned(1) };
            complete(&req, STATUS_SUCCESS, 24)
        }
        _ => complete(&req, STATUS_INVALID_PARAMETER, 0),
    }
}

/// `IRP_MJ_SET_INFORMATION` on a RAW volume: supports
/// `FilePositionInformation` (14).
///
/// # Safety
/// `volume` is RAW's volume device and `request` a request sent to it.
unsafe extern "C" fn set_information(_volume: *mut DEVICE_OBJECT, request: *mut IRP) -> NTSTATUS {
    const FILE_POSITION_INFORMATION: u32 = 14;
    // SAFETY: per the IRP dispatch contract.
    let req = unsafe { DrvIrp::from_driver(request) };
    let location = req
        .current_location()
        .expect("RAW set_information IRP has a current stack location");
    let length = crate::rt::usize_from_u64(location.param(0));
    #[expect(
        clippy::cast_possible_truncation,
        reason = "IO_STACK_LOCATION information class occupies the low 32 bits of param(1)"
    )]
    let class = location.param(1) as u32;
    let input = req.system_buffer().cast::<u8>();
    if class == FILE_POSITION_INFORMATION && !input.is_null() && length >= 8 {
        // SAFETY: `input` is readable for `length >= 8` bytes.
        let pos = unsafe { input.cast::<i64>().read_unaligned() };
        let file = location.file_object();
        // SAFETY: `location.file_object()` is live for the set-information request.
        unsafe { (*file).CurrentByteOffset = pos };
        return complete(&req, STATUS_SUCCESS, 0);
    }
    complete(&req, STATUS_INVALID_PARAMETER, 0)
}

/// Reads, writes, control requests and flushes go to the device beneath
/// as they are.
///
/// # Safety
/// `volume` is RAW's volume device and `request` a request sent to it.
unsafe extern "C" fn pass_down(volume: *mut DEVICE_OBJECT, request: *mut IRP) -> NTSTATUS {
    // SAFETY: `volume` is RAW's live volume `DEVICE_OBJECT` per dispatch contract.
    let vol = unsafe { DevPtr::from_raw(volume) };
    // SAFETY: `request` is a live `IRP` per dispatch contract.
    let req = unsafe { DrvIrp::from_driver(request) };
    let vcb = vcb(&vol);
    if vcb.is_null() {
        return complete(&req, STATUS_INVALID_DEVICE_REQUEST, 0);
    }
    let current = req
        .current_location()
        .expect("RAW pass_down IRP has a current stack location");
    let next = req
        .next_location()
        .expect("RAW pass_down IRP has a next stack location");
    next.copy_from(&current);
    next.clear_completion();
    // SAFETY: `vcb` is the live RAW volume extension.
    let target = unsafe { (*vcb).target };
    // SAFETY: `vcb` holds a live reference to `target` and `next` is initialized above.
    unsafe { irp::call_driver(target, request, &crate::kcore::seh::Guard::Nothing) }
}

/// `IRP_MJ_SHUTDOWN`, sent to RAW's first control device the file
/// systems' shutdown reaches: as Windows' `RawShutdown`, all three leave
/// their queues and are deleted.
///
/// # Safety
/// `_device` is RAW's and `request` a request sent to it.
unsafe extern "C" fn shutdown(_device: *mut DEVICE_OBJECT, request: *mut IRP) -> NTSTATUS {
    if SHUTDOWN.try_init(()).is_ok() {
        for control in &CONTROL {
            if let Some(control) = control.try_get() {
                // SAFETY: `control` is RAW's own live control device.
                let ctrl_dev = unsafe { DevPtr::from_raw(control) };
                super::fs::unregister_file_system(&ctrl_dev);
                device::delete_device(&ctrl_dev);
            }
        }
    }
    // SAFETY: `request` is RAW's to complete.
    let req = unsafe { DrvIrp::from_driver(request) };
    complete(&req, STATUS_SUCCESS, 0)
}

/// `IRP_MJ_PNP`, as Windows' `RawDispatch` answers it: a query to
/// remove the device is refused (`STATUS_DEVICE_BUSY`), the volume being
/// mounted; anything else, the target-device relation among them, goes
/// to the device beneath.
///
/// # Safety
/// `volume` is RAW's volume device and `request` a request sent to it.
unsafe extern "C" fn pnp(volume: *mut DEVICE_OBJECT, request: *mut IRP) -> NTSTATUS {
    /// `IRP_MN_QUERY_REMOVE_DEVICE` and `STATUS_DEVICE_BUSY`.
    const IRP_MN_QUERY_REMOVE_DEVICE: u8 = 0x01;
    const STATUS_DEVICE_BUSY: NTSTATUS = 0x8000_0011_u32 as NTSTATUS;
    // SAFETY: a request sent to RAW's volume device.
    let req = unsafe { DrvIrp::from_driver(request) };
    if req
        .current_location()
        .is_some_and(|l| l.minor_function() == IRP_MN_QUERY_REMOVE_DEVICE)
    {
        return complete(&req, STATUS_DEVICE_BUSY, 0);
    }
    // SAFETY: per the contract.
    unsafe { pass_down(volume, request) }
}
