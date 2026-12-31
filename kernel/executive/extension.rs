//! Extension hosts: places in the kernel where a driver plugs in a
//! table of routines for the kernel to call (`ExRegisterExtension`).
//!
//! Windows' kernel creates sixteen hosts at boot (`ExRegisterHost`),
//! each named by an id and a version and expecting a number of
//! routines. NK has the ones its drivers register with, made as
//! Windows makes them: `pcw.sys`'s performance counters (id 1), which
//! the kernel's `Pcw*` routines call; `ksecdd.sys`'s authorization
//! routines (id 2), `cng.sys`'s cryptography (id 3), `tcpip.sys`'s
//! (id 4) and `iorate.sys`'s I/O rate control (id 6), which nothing on
//! NK calls yet. A registration with a host Windows has and NK does not
//! stops the system naming it; with a host Windows does not have
//! either, it fails as on Windows.
//!
//! A host may hand the driver an interface of its own: a table of kernel
//! routines for the driver to call. The I/O rate control host exposes the
//! twelve-slot callback table expected by `iorate.sys` (driver-observed
//! contract; see `doc/BUGS.md`). NK implements the slots `iorate.sys` calls;
//! every other slot is a trap that stops the machine naming the routine if
//! ever called.
//!
//! As on Windows, a host's table is reached under run-down protection
//! ([`table`]): protection that is run down until a table is registered,
//! and run down again, waiting for those inside, when it is taken back.

#![allow(non_snake_case)]

use super::rundown::{Rundown, RundownRef};
pub(super) use core::ffi::c_void;
pub(super) use core::sync::atomic::{AtomicPtr, Ordering};

/// One host.
pub(crate) struct Host {
    pub(super) id: u16,
    pub(super) version: u16,
    pub(super) functions: u16,
    /// The table registered, or null.
    // ATOMIC(protocol(Lock-Free Publication and Claims)): registered extension table pointer paired with rundown
    pub(super) table: AtomicPtr<c_void>,
    /// Whoever is using the table holds this.
    pub(super) rundown: Rundown,
    /// Told of a registration before (0) and after (1) it is made, and
    /// of an unregistration before (2) and after (3).
    pub(super) notify: Option<fn(u32)>,
    /// The host's own routines, given to the registering driver.
    pub(super) interface: Option<&'static IoRateInterface>,
}

/// A host-interface slot NK does not implement.
type Trap = extern "C" fn(usize, usize, usize, usize) -> !;

impl Host {
    const fn new(id: u16, version: u16, functions: u16, notify: Option<fn(u32)>) -> Self {
        Self::with_interface(id, version, functions, notify, None)
    }

    const fn with_interface(
        id: u16,
        version: u16,
        functions: u16,
        notify: Option<fn(u32)>,
        interface: Option<&'static IoRateInterface>,
    ) -> Self {
        Self {
            id,
            version,
            functions,
            table: AtomicPtr::new(core::ptr::null_mut()),
            // Run down: no table to use yet.
            rundown: Rundown::new_drained(),
            notify,
            interface,
        }
    }
}

/// Traps for the slots of a host interface NK does not implement, each
/// naming its routine.
macro_rules! host_traps {
    ($($slot:ident),* $(,)?) => {
        mod traps {
            $(
                pub(super) extern "C" fn $slot(a: usize, b: usize, c: usize, d: usize) -> ! {
                    crate::debug::bugcheck(format_args!(
                        concat!(
                            stringify!($slot),
                            ": NK does not implement this extension host routine \
                             (called with {:#x}, {:#x}, {:#x}, {:#x})"
                        ),
                        a, b, c, d
                    ))
                }
            )*
        }
    };
}

host_traps!(
    IoGetIoRateControl,
    IoReleaseIoRateControl,
    IoUpdateThreadIoRateThrottle,
    IoUpdateIrpIoAttributionHandle,
    IoNotifyQuotaState,
    PspTimerDelayProcess,
    PspSetProcessPpmPolicy,
    PspTrySetProcessPebThrottlingFlags,
    PspSetThreadPpmPolicy,
);

/// The I/O rate control host's 12-slot interface expected by `iorate.sys`
/// (driver-observed layout; see `doc/BUGS.md`).
#[repr(C)]
pub(super) struct IoRateInterface {
    get_io_rate_control: Trap,
    release_io_rate_control: Trap,
    is_process_anti_malware: unsafe extern "C" fn(*mut crate::process::process::Process) -> u8,
    is_io_priority_boost_active: unsafe extern "C" fn(*const c_void) -> u8,
    update_thread_io_rate_throttle: Trap,
    update_irp_io_attribution_handle: Trap,
    notify_quota_state: Trap,
    is_kernel_paging_read: unsafe extern "C" fn(*mut nk_ntabi::io::IRP) -> u8,
    timer_delay_process: Trap,
    set_process_ppm_policy: Trap,
    try_set_process_peb_throttling_flags: Trap,
    set_thread_ppm_policy: Trap,
}

const _: () = assert!(core::mem::size_of::<IoRateInterface>() == 12 * 8);

static IO_RATE_INTERFACE: IoRateInterface = IoRateInterface {
    get_io_rate_control: traps::IoGetIoRateControl,
    release_io_rate_control: traps::IoReleaseIoRateControl,
    is_process_anti_malware: crate::process::process::IoIsProcessAntiMalware,
    is_io_priority_boost_active: crate::io::irpinfo::IoIsIoPriorityBoostActive,
    update_thread_io_rate_throttle: traps::IoUpdateThreadIoRateThrottle,
    update_irp_io_attribution_handle: traps::IoUpdateIrpIoAttributionHandle,
    notify_quota_state: traps::IoNotifyQuotaState,
    is_kernel_paging_read: crate::io::irpext::IoIsKernelPagingRead,
    timer_delay_process: traps::PspTimerDelayProcess,
    set_process_ppm_policy: traps::PspSetProcessPpmPolicy,
    try_set_process_peb_throttling_flags: traps::PspTrySetProcessPebThrottlingFlags,
    set_thread_ppm_policy: traps::PspSetThreadPpmPolicy,
};

/// `pcw.sys`'s host.
pub(crate) static PCW: Host = Host::new(1, 1, 5, Some(super::pcw::host_notification));
/// `ksecdd.sys`'s, `cng.sys`'s, and `tcpip.sys`'s hosts.
static AUTHORIZATION: Host = Host::new(2, 1, 6, None);
static CRYPTOGRAPHY: Host = Host::new(3, 1, 0x24, None);
static TCPIP: Host = Host::new(4, 1, 1, None);
/// `iorate.sys`'s host (`IopInitializeIoRate`): three routines, and the
/// kernel's I/O rate control interface for the driver.
static IO_RATE: Host = Host::with_interface(6, 11, 3, None, Some(&IO_RATE_INTERFACE));

/// The hosts NK creates (`ExpInitSystemPhase1`,
/// `SepInitializeAuthorizationCallbacks`, `IopInitializeIoRate`).
pub(super) static HOSTS: [&Host; 5] = [&PCW, &AUTHORIZATION, &CRYPTOGRAPHY, &TCPIP, &IO_RATE];

/// Known `(id, version)` extension host pairs on Windows 10 19045.2006
/// (observed from inbox extension clients; unmeasured kernel-only contract,
/// see `doc/BUGS.md`).
pub(super) const WINDOWS_HOSTS: [(u16, u16); 16] = [
    (1, 1),
    (2, 1),
    (3, 1),
    (4, 1),
    (5, 13),
    (6, 11),
    (7, 1),
    (8, 17),
    (9, 1),
    (10, 2),
    (11, 1),
    (12, 1),
    (13, 2),
    (14, 1),
    (15, 3),
    (16, 3),
];

/// The version of `EX_EXTENSION_REGISTRATION` callers pass, in the high
/// half of the version argument.
pub(super) const REGISTRATION_VERSION: u32 = 0x1_0000;

/// `EX_EXTENSION_REGISTRATION`, as the drivers build it.
#[repr(C)]
pub(super) struct Registration {
    pub(super) id: u16,
    pub(super) version: u16,
    pub(super) functions: u16,
    pub(super) table: *const *const c_void,
    pub(super) host_interface: *mut *mut c_void,
    driver: *mut c_void,
}

/// RAII guard holding run-down protection on a registered extension [`Host`]'s
/// routine table. Wraps [`RundownRef`] so live guards are tracked by the SEH
/// live-guard counter and released automatically on drop.
#[must_use = "dropping ExtensionTable immediately releases rundown protection"]
pub(crate) struct ExtensionTable<'h> {
    _rundown: RundownRef<'h>,
    ptr: *const *const c_void,
}

impl ExtensionTable<'_> {
    /// Raw pointer to the registered routine table (valid while `self` is held).
    pub(crate) fn ptr(&self) -> *const *const c_void {
        self.ptr
    }
}

/// The table registered with `host`, under an RAII run-down protection guard
/// ([`ExtensionTable`]); `None` with no table (`ExGetExtensionTable`).
pub(crate) fn table(host: &Host) -> Option<ExtensionTable<'_>> {
    let rundown = host.rundown.try_acquire()?;
    Some(ExtensionTable {
        _rundown: rundown,
        ptr: host.table.load(Ordering::Acquire).cast_const().cast(),
    })
}
