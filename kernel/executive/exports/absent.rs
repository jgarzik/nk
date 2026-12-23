//! Parts of Windows NK runs without, each answered as the pinned
//! kernel's own routine answers while that part is off: the driver
//! verifier, the headless terminal, a hypervisor's interface.

#![allow(non_snake_case)]
use core::ffi::c_void;
use nk_executive::headless::{self, Verdict};
use nk_ntabi::status::{NTSTATUS, STATUS_SUCCESS};

/// `VfIsVerificationEnabled` (undocumented): whether the driver
/// verifier checks objects of kind `kind`. The verifier is not
/// running, and Windows' routine then answers false before it looks
/// at either argument.
pub(crate) extern "C" fn VfIsVerificationEnabled(_kind: u32, _object: *const c_void) -> u32 {
    0
}

/// `VfFailDeviceNode` (undocumented): the driver verifier's report of
/// a device that broke a rule. It asks `VfIsVerificationEnabled`
/// first, and with the verifier not running reports nothing.
pub(crate) extern "C" fn VfFailDeviceNode(
    _device: *const nk_ntabi::io::DEVICE_OBJECT,
    _bugcheck_major: u32,
    _bugcheck_minor: u32,
) {
}

/// `VfFailSystemBIOS` (undocumented): the driver verifier's report of
/// firmware that broke a rule. With the verifier not running Windows'
/// routine returns at once.
pub(crate) extern "C" fn VfFailSystemBIOS(_bugcheck_major: u32, _bugcheck_minor: u32) {}

/// `VfQueryDispatchTable` (undocumented): returns null while the driver
/// verifier is disabled.
pub(crate) extern "C" fn VfQueryDispatchTable(_table_type: u32, _reserved: usize) -> *mut c_void {
    core::ptr::null_mut()
}

/// `VfCheckNxPoolType` (undocumented): no-op while the driver verifier is
/// disabled.
pub(crate) extern "C" fn VfCheckNxPoolType(
    _pool_type: u32,
    _calling_address: *mut c_void,
    _pool_tag: u32,
) {
}

/// `HeadlessDispatch` (undocumented; `HEADLESS_CMD` in the WDK's
/// `ntddk.h` of old): one command to the headless terminal. NK has
/// none, and answers as Windows does while headless operation is not
/// set up (`nk_executive::headless`): the terminal cannot be enabled, a
/// question is answered with zeros, and output has nowhere to go and
/// succeeds.
///
/// # Safety
/// `output_size` is null or points to the length of the buffer at
/// `output`, which is null or writable for that length.
pub(crate) unsafe extern "C" fn HeadlessDispatch(
    command: u32,
    _input: *const c_void,
    _input_size: usize,
    output: *mut c_void,
    output_size: *mut usize,
) -> NTSTATUS {
    match headless::dispatch(command, !output.is_null() && !output_size.is_null()) {
        Verdict::Status(status) => status,
        Verdict::Zeroed => {
            // SAFETY: caller guarantees non-null `output_size` is readable.
            let len = unsafe { output_size.read_unaligned() };
            // SAFETY: caller guarantees non-null `output` is writable for `len` bytes.
            unsafe { output.cast::<u8>().write_bytes(0, len) };
            STATUS_SUCCESS
        }
    }
}

/// `HviIsAnyHypervisorPresent` (undocumented): whether the processor
/// says it runs under a hypervisor (`arch::platform`).
pub(crate) extern "C" fn HviIsAnyHypervisorPresent() -> u8 {
    u8::from(crate::arch::platform::hypervisor_present())
}

/// `ExGetFirmwareType`: returns `FirmwareTypeUefi` (`2`).
pub(crate) extern "C" fn ExGetFirmwareType() -> u32 {
    2
}

/// `ExIsManufacturingModeEnabled`: manufacturing mode is off (`FALSE`).
pub(crate) extern "C" fn ExIsManufacturingModeEnabled() -> u8 {
    0
}

/// [`ExSystemExceptionFilter`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exsystemexceptionfilter):
/// `EXCEPTION_EXECUTE_HANDLER` (`1`) when called on behalf of user mode,
/// `EXCEPTION_CONTINUE_SEARCH` (`0`) for kernel mode.
pub(crate) extern "C" fn ExSystemExceptionFilter() -> i32 {
    i32::from(crate::kcore::thread::previous_mode().is_user())
}

/// `ExShareAddressSpaceWithDevice`: SVM/PASID device address-space sharing is
/// unavailable on NK.
pub(crate) extern "C" fn ExShareAddressSpaceWithDevice(
    _process: *mut crate::process::process::Process,
    _device: *mut nk_ntabi::io::DEVICE_OBJECT,
    _flags: u32,
) -> NTSTATUS {
    nk_ntabi::status::STATUS_NOT_SUPPORTED
}

/// `EtwpDisableStackWalkApc`: ETW stack-walk APCs are disabled; returns 0.
pub(crate) extern "C" fn EtwpDisableStackWalkApc() -> u8 {
    0
}

/// `EtwpReenableStackWalkApc`: ETW stack-walk APCs are disabled; no-op.
pub(crate) extern "C" fn EtwpReenableStackWalkApc(_prev: u8) {}

/// `EtwTelemetryCoverageReport`: telemetry coverage no-op.
pub(crate) extern "C" fn EtwTelemetryCoverageReport(_report: *const c_void) -> NTSTATUS {
    nk_ntabi::status::STATUS_SUCCESS
}

/// `DbgkLkmdRegisterCallback`: live kernel minidump callback registration (no-op).
pub(crate) extern "C" fn DbgkLkmdRegisterCallback(
    _callback: *const c_void,
    _context: *mut c_void,
    _flags: u32,
) -> NTSTATUS {
    nk_ntabi::status::STATUS_SUCCESS
}

/// `ExRaiseHardError`: raise a hard error dialog (non-interactive kernel returns
/// `ResponseNotHandled = 0` and `STATUS_SUCCESS`).
///
/// # Safety
/// `response` is null or writable.
pub(crate) unsafe extern "C" fn ExRaiseHardError(
    _error_status: NTSTATUS,
    _number_of_parameters: u32,
    _unicode_string_parameter_mask: u32,
    _parameters: *const usize,
    _valid_response_options: u32,
    response: *mut u32,
) -> NTSTATUS {
    if !response.is_null() {
        // SAFETY: per the contract.
        unsafe { response.write_unaligned(0) };
    }
    nk_ntabi::status::STATUS_SUCCESS
}

/// `HviGetHypervisorFeatures` (undocumented): the feature words of a
/// hypervisor that offers Microsoft's interface, zeros under any other
/// and under none.
///
/// # Safety
/// `features` points to room for four `u32`.
pub(crate) unsafe extern "C" fn HviGetHypervisorFeatures(features: *mut [u32; 4]) {
    // SAFETY: per the contract.
    unsafe { features.write_unaligned(crate::arch::platform::hypervisor_features()) };
}

/// `HviGetHardwareFeatures` (undocumented): CPUID leaf `0x40000006`
/// hypervisor hardware features, zeros when no Microsoft hypervisor is active.
///
/// # Safety
/// `features` points to room for four `u32`.
pub(crate) unsafe extern "C" fn HviGetHardwareFeatures(features: *mut [u32; 4]) {
    // SAFETY: per the contract.
    unsafe { features.write_unaligned([0; 4]) };
}

/// `HviIsHypervisorVendorMicrosoft` (undocumented): `1` when running under a
/// Microsoft Hyper-V hypervisor, `0` otherwise.
pub(crate) extern "C" fn HviIsHypervisorVendorMicrosoft() -> u8 {
    0
}

/// `HviIsHypervisorMicrosoftCompatible` (undocumented): `1` when running under
/// a hypervisor exposing Microsoft's `Hv#1` interface (`ataport.sys`, `winhv.sys`),
/// `0` otherwise.
pub(crate) extern "C" fn HviIsHypervisorMicrosoftCompatible() -> u8 {
    0
}

/// `HviGetEnlightenmentInformation` (undocumented): CPUID leaf `0x40000004`
/// Hyper-V enlightenment hints (`vmbus.sys`, `winhv.sys`); zeros when no
/// Microsoft hypervisor is active.
///
/// # Safety
/// `info` points to room for four `u32`.
pub(crate) unsafe extern "C" fn HviGetEnlightenmentInformation(info: *mut [u32; 4]) {
    if !info.is_null() {
        // SAFETY: per caller contract.
        unsafe { info.write_unaligned([0; 4]) };
    }
}

/// `HvlInvokeHypercall` (undocumented): issue a Hyper-V hypercall (`vmbus.sys`,
/// `winhv.sys`). Parameters are unused while no Hyper-V hypervisor is active;
/// returns `HV_STATUS_INVALID_HYPERCALL_CODE` (`2`).
pub(crate) extern "C" fn HvlInvokeHypercall(
    _input_value: u64,
    _input_pa: u64,
    _output_pa: u64,
) -> u64 {
    2 // HV_STATUS_INVALID_HYPERCALL_CODE
}

/// `HvlPerformEndOfInterrupt` (undocumented): Hyper-V enlightened APIC EOI
/// (`vmbus.sys`). No-op while Hyper-V enlightenments are inactive.
pub(crate) extern "C" fn HvlPerformEndOfInterrupt() {}

/// `HvlRegisterInterruptCallback` (undocumented): register a Hyper-V synthetic
/// interrupt callback (`vmbus.sys`). Parameters are unused while no Microsoft
/// hypervisor is active; returns `STATUS_NOT_SUPPORTED`.
pub(crate) extern "C" fn HvlRegisterInterruptCallback(
    _index: u32,
    _callback: usize,
    _context: *mut c_void,
) -> NTSTATUS {
    nk_ntabi::status::STATUS_NOT_SUPPORTED
}

/// `HvlUnregisterInterruptCallback` (undocumented): unregister a Hyper-V
/// synthetic interrupt callback (`vmbus.sys`). Parameters are unused while no
/// Microsoft hypervisor is active; returns `STATUS_NOT_SUPPORTED`.
pub(crate) extern "C" fn HvlUnregisterInterruptCallback(_index: u32, _callback: usize) -> NTSTATUS {
    nk_ntabi::status::STATUS_NOT_SUPPORTED
}
