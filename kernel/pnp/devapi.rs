//! Built-in `\Device\DeviceApi` device (`ntoskrnl!PiDaInit`), opened by
//! Windows 10 `cfgmgr32.dll` (`\Device\DeviceApi\CMApi`) during `DllMain`.

use crate::ex::pushlock::PushLock;
use crate::io::{device, driver, irp};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};
use nk_ntabi::io::{
    DEVICE_OBJECT, DRIVER_DISPATCH, IRP, IRP_MJ_CLEANUP, IRP_MJ_CLOSE, IRP_MJ_CREATE,
    IRP_MJ_DEVICE_CONTROL, UNICODE_STRING,
};
use nk_ntabi::status::{
    NTSTATUS, STATUS_BUFFER_TOO_SMALL, STATUS_NOT_SUPPORTED, STATUS_SUCCESS, nt_success,
};

const FILE_DEVICE_UNKNOWN: u32 = 0x0000_0022;
const IOCTL_CM_REGISTER_NOTIFICATION: u32 = 0x0047_0800;
const IOCTL_CM_UNREGISTER_CLIENT: u32 = 0x0047_080C;

static DEVICE: AtomicPtr<DEVICE_OBJECT> = AtomicPtr::new(core::ptr::null_mut());
static NEXT_COOKIE: AtomicU64 = AtomicU64::new(1);
static NOTIFICATIONS: PushLock<Vec<u64>> = PushLock::new(Vec::new());

/// Complete create/cleanup/close IRPs on `\Device\DeviceApi` with success.
///
/// # Safety
/// Called by the I/O manager with a live `DEVICE_OBJECT` and `IRP`.
unsafe extern "C" fn complete_ok(_dev: *mut DEVICE_OBJECT, req: *mut IRP) -> NTSTATUS {
    // SAFETY: `req` is a live IRP being dispatched to `\Device\DeviceApi`.
    unsafe {
        (*req).IoStatus.Status = STATUS_SUCCESS;
        (*req).IoStatus.Information = 0;
        irp::IofCompleteRequest(req, 0);
    }
    STATUS_SUCCESS
}

/// Handle IOCTL IRPs on `\Device\DeviceApi`.
///
/// # Safety
/// Called by the I/O manager with a live `DEVICE_OBJECT` and `IRP`.
unsafe extern "C" fn ioctl(_dev: *mut DEVICE_OBJECT, req: *mut IRP) -> NTSTATUS {
    // SAFETY: `req` is a live IRP being dispatched to `\Device\DeviceApi`.
    let (code, in_len, out_len, sys_buf) = unsafe {
        let loc = (*req).CurrentStackLocation;
        let params = (*loc).Parameters;
        let out_len = params[0] as u32;
        let in_len = params[1] as u32;
        let code = params[2] as u32;
        let sys_buf = (*req).SystemBuffer;
        (code, in_len, out_len, sys_buf)
    };
    let (st, info) = match code {
        IOCTL_CM_REGISTER_NOTIFICATION => {
            if out_len < 8 || sys_buf.is_null() {
                (STATUS_BUFFER_TOO_SMALL, 0)
            } else {
                let cookie = NEXT_COOKIE.fetch_add(1, Ordering::Relaxed);
                NOTIFICATIONS.lock().push(cookie);
                // SAFETY: `sys_buf` is valid for at least `out_len >= 8` bytes.
                unsafe {
                    sys_buf.cast::<u64>().write_unaligned(cookie);
                }
                (STATUS_SUCCESS, 8)
            }
        }
        IOCTL_CM_UNREGISTER_CLIENT => {
            if in_len >= 8 && !sys_buf.is_null() {
                // SAFETY: `sys_buf` holds at least 8 bytes of input.
                let cookie = unsafe { sys_buf.cast::<u64>().read_unaligned() };
                let mut g = NOTIFICATIONS.lock();
                g.retain(|&c| c != cookie);
                if g.is_empty() {
                    g.shrink_to_fit();
                }
            }
            (STATUS_SUCCESS, 0)
        }
        _ => (STATUS_NOT_SUPPORTED, 0),
    };
    // SAFETY: `req` is a live IRP being dispatched to `\Device\DeviceApi`.
    unsafe {
        (*req).IoStatus.Status = st;
        (*req).IoStatus.Information = info;
        irp::IofCompleteRequest(req, 0);
    }
    st
}

/// Register `\Driver\DeviceApi` and create `\Device\DeviceApi`.
pub fn init() -> Result<(), &'static str> {
    let drv = driver::builtin_in("\\Driver\\", "DeviceApi", |obj| {
        // SAFETY: fresh driver object being initialized.
        unsafe {
            let table = &raw mut (*obj).MajorFunction;
            let set = |major: u8, f: DRIVER_DISPATCH| {
                (*table)[usize::from(major)] = Some(f);
            };
            set(IRP_MJ_CREATE, complete_ok);
            set(IRP_MJ_CLEANUP, complete_ok);
            set(IRP_MJ_CLOSE, complete_ok);
            set(IRP_MJ_DEVICE_CONTROL, ioctl);
        }
    })
    .map_err(|_| "DeviceApi driver object could not be made")?;

    let mut wide: alloc::vec::Vec<u16> = "\\Device\\DeviceApi".encode_utf16().collect();
    let name = UNICODE_STRING {
        Length: (wide.len() * 2) as u16,
        MaximumLength: (wide.len() * 2) as u16,
        Buffer: wide.as_mut_ptr(),
    };
    let mut dev = core::ptr::null_mut();
    // SAFETY: `drv` is a live driver object; `name` is valid for the call.
    let st = unsafe {
        device::IoCreateDevice(
            drv,
            0,
            &raw const name,
            FILE_DEVICE_UNKNOWN,
            0,
            0,
            &raw mut dev,
        )
    };
    if !nt_success(st) || dev.is_null() {
        return Err("\\Device\\DeviceApi could not be created");
    }
    // Clear `DO_DEVICE_INITIALIZING` so user-mode opens succeed immediately.
    // SAFETY: `dev` was just created by `IoCreateDevice`.
    unsafe {
        (*dev).Flags &= !0x0000_0080;
    }
    DEVICE.store(dev, Ordering::Release);
    Ok(())
}
