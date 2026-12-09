//! The questions the Plug and Play manager asks a device stack, and
//! the reading of the answers.
//!
//! An answer that is more than a status is memory the driver allocated
//! from the pool and handed over in `IoStatus.Information`: the manager
//! copies it and frees the block, as on Windows. The copy is as long as
//! the pool says the block is, and everything is read out of the copy:
//! what an answer says of its own length (a list's size field, a
//! string's terminator, a count) is believed only as far as the block
//! reaches. An answer that is not the start of a pool block is not
//! read at all.

use super::node::Pdo;
use crate::io::stack::{ioctl_synchronous, send_synchronous};
use crate::memory::pool;
use alloc::string::String;
use alloc::vec::Vec;
use nk_ntabi::io::{DEVICE_OBJECT, IRP_MJ_PNP};
use nk_ntabi::pnp::*;
use nk_ntabi::status::*;
use nk_pnp::resources::{Requirements, ResourceList};

/// The longest answer, in bytes, the manager copies: far beyond what
/// any device answers.
const LONGEST: usize = 1 << 20;

/// The locale device text is asked for in: US English, the system
/// default of the reference Windows.
const LOCALE: u32 = 0x409;

/// Send a Plug and Play request with caller-supplied raw `parameters` to the
/// stack of `pdo`.
///
/// # Safety
/// `parameters` must name nothing that goes away during the call; caller is at
/// `PASSIVE_LEVEL`.
pub(crate) unsafe fn pnp(pdo: &Pdo, minor: u8, parameters: [u64; 4]) -> (NTSTATUS, usize) {
    // SAFETY: `pdo` owns a live OB reference to its `DEVICE_OBJECT`; caller
    // upholds `parameters` and `PASSIVE_LEVEL`.
    unsafe { send_synchronous(pdo.as_ptr(), IRP_MJ_PNP, minor, parameters, None) }
}

/// Send a Plug and Play request with scalar-only (pointer-free) `parameters`
/// to the stack of `pdo` at `PASSIVE_LEVEL`.
fn pnp_scalar(pdo: &Pdo, minor: u8, parameters: [u64; 4]) -> (NTSTATUS, usize) {
    crate::kcore::irql::expect_passive("pnp::query::pnp_scalar");
    // SAFETY: `pdo` owns a live `DEVICE_OBJECT`, `parameters` carry no pointers,
    // and IRQL is `PASSIVE_LEVEL`.
    unsafe { pnp(pdo, minor, parameters) }
}

/// Send a zero-parameter Plug and Play request (`minor`) to the stack of `pdo`.
pub(crate) fn pnp_simple(pdo: &Pdo, minor: u8) -> (NTSTATUS, usize) {
    pnp_scalar(pdo, minor, [0; 4])
}

/// A copy of the pool block at `address`, as long as the block is.
/// `None` if `address` is not the start of a live pool block, or the
/// block is longer than any answer.
///
/// # Safety
/// If `address` is a pool block, nothing frees it during the call.
pub(crate) unsafe fn block(address: usize) -> Option<Vec<u8>> {
    let (size, _) = pool::info(address)?;
    if size > LONGEST {
        return None;
    }
    let mut bytes = alloc::vec![0u8; size];
    // SAFETY: a live pool block of `size` bytes, per the pool and the
    // contract; the copy is NK's own memory.
    unsafe { (address as *const u8).copy_to_nonoverlapping(bytes.as_mut_ptr(), size) };
    Some(bytes)
}

/// Copy the block a driver handed over, and free it: it is the
/// manager's. What is not a pool block is left alone.
///
/// # Safety
/// `address` is what a driver put in `IoStatus.Information` for a
/// request whose answer is a pool block the receiver frees.
unsafe fn take(address: usize) -> Option<Vec<u8>> {
    // SAFETY: per the contract.
    let bytes = unsafe { block(address) }?;
    // SAFETY: pool block is uniquely owned and no longer referenced.
    drop(unsafe { pool::PoolBlock::adopt(address as *mut u8) });
    Some(bytes)
}

/// The string, or for `multi` the list of strings, `bytes` begin with.
/// `None` if the bytes end before the string does.
fn text_of(bytes: &[u8], multi: bool) -> Option<Vec<u16>> {
    let mut found = Vec::new();
    for unit in bytes.as_chunks::<2>().0 {
        let unit = u16::from_le_bytes(*unit);
        if unit == 0 && (!multi || found.last().is_none_or(|last| *last == 0)) {
            return Some(found);
        }
        found.push(unit);
    }
    None
}

/// What the stack of `pdo` answers `IRP_MN_QUERY_ID` for `kind`
/// with: one identifier, or for the hardware and the compatible
/// identifiers a list of them. `Ok(empty)` if no driver answers.
pub(crate) fn id(pdo: &Pdo, kind: u32) -> Result<Vec<String>, NTSTATUS> {
    let (status, information) = pnp_scalar(pdo, IRP_MN_QUERY_ID, query_id_parameters(kind));
    if !nt_success(status) || information == 0 {
        return if status == STATUS_NOT_SUPPORTED || nt_success(status) {
            Ok(Vec::new())
        } else {
            Err(status)
        };
    }
    let multi = matches!(kind, BUS_QUERY_HARDWARE_IDS | BUS_QUERY_COMPATIBLE_IDS);
    // SAFETY: a successful `IRP_MN_QUERY_ID` answer is a pool string owned by the manager.
    let found = unsafe { take(information) }
        .and_then(|bytes| text_of(&bytes, multi))
        .ok_or(STATUS_PNP_INVALID_ID)?;
    Ok(if multi {
        nk_pnp::ids::multi_sz(&found)
    } else {
        alloc::vec![String::from_utf16_lossy(&found)]
    })
}

/// What the stack answers `IRP_MN_QUERY_DEVICE_TEXT` with, if anything.
pub(crate) fn text(pdo: &Pdo, kind: u32) -> Option<String> {
    let parameters = query_device_text_parameters(kind, LOCALE);
    let (status, information) = pnp_scalar(pdo, IRP_MN_QUERY_DEVICE_TEXT, parameters);
    if !nt_success(status) || information == 0 {
        return None;
    }
    // SAFETY: a successful `IRP_MN_QUERY_DEVICE_TEXT` answer is a pool string owned by the manager.
    let bytes = unsafe { take(information) }?;
    let found = text_of(&bytes, false)?;
    Some(String::from_utf16_lossy(&found))
}

/// The capabilities the stack of `pdo` states: its flags, `Address`
/// and `UINumber`. The structure starts out as Windows sends it:
/// version 1, address and number all ones.
pub(crate) fn capabilities(pdo: &Pdo) -> Result<(u32, u32, u32), NTSTATUS> {
    crate::kcore::irql::expect_passive("pnp::query::capabilities");
    // An all-zero structure is a valid value. It is the drivers' to
    // write: reached by pointer only.
    let mut block_owner =
        pool::PoolBlock::try_alloc_zeroed(size_of::<DEVICE_CAPABILITIES>(), super::TAG)?;
    let block = block_owner.as_mut_ptr().cast::<DEVICE_CAPABILITIES>();
    {
        // SAFETY: `block` is a fresh, zeroed, uniquely owned `DEVICE_CAPABILITIES`.
        let caps = unsafe { &mut *block };
        caps.Size = u16::try_from(size_of::<DEVICE_CAPABILITIES>()).unwrap_or(u16::MAX);
        caps.Version = 1;
        caps.Address = u32::MAX;
        caps.UINumber = u32::MAX;
    }
    let parameters = device_capabilities_parameters(block as u64);
    // SAFETY: `pdo` is a live `DEVICE_OBJECT` and `block` stays allocated until `pnp` returns.
    let (status, _) = unsafe { pnp(pdo, IRP_MN_QUERY_CAPABILITIES, parameters) };
    let answer = {
        // SAFETY: the synchronous IRP completed; `block` is again uniquely owned.
        let caps = unsafe { &*block };
        (caps.Flags, caps.Address, caps.UINumber)
    };
    drop(block_owner);
    if nt_success(status) || status == STATUS_NOT_SUPPORTED {
        Ok(answer)
    } else {
        Err(status)
    }
}

/// What the stack answers `IRP_MN_QUERY_BUS_INFORMATION` with: a
/// `PNP_BUS_INFORMATION` (the bus type's GUID, the legacy bus type,
/// the bus number).
pub(crate) fn bus_information(pdo: &Pdo) -> Option<super::node::BusInformation> {
    crate::kcore::irql::expect_passive("pnp::query::bus_information");
    // SAFETY: `pdo` is a live `DEVICE_OBJECT` and parameters are zeroed.
    let (status, information) = unsafe { pnp(pdo, IRP_MN_QUERY_BUS_INFORMATION, [0; 4]) };
    if !nt_success(status) || information == 0 {
        return None;
    }
    // SAFETY: a successful `IRP_MN_QUERY_BUS_INFORMATION` answer is a pool block owned by the manager.
    let bytes = unsafe { take(information) }?;
    let bytes = bytes.get(..24)?;
    Some(super::node::BusInformation {
        bus_type: bytes[..16].try_into().ok()?,
        legacy_bus_type: u32::from_le_bytes(bytes[16..20].try_into().ok()?),
        bus_number: u32::from_le_bytes(bytes[20..].try_into().ok()?),
    })
}

#[cfg(feature = "selftest")]
/// The bytes of the `CM_RESOURCE_LIST` the pool block at `address`
/// begins with; `None` if it is not a pool block or holds no whole
/// list.
///
/// # Safety
/// As [`block`].
pub(crate) unsafe fn resource_list_at(address: usize) -> Option<Vec<u8>> {
    // SAFETY: per the contract.
    let bytes = unsafe { block(address) }?;
    ResourceList::parse(&bytes).map(|(_, used)| bytes[..used].to_vec())
}

/// What the stack answers `IRP_MN_QUERY_RESOURCE_REQUIREMENTS` with,
/// as bytes; empty if it has no requirements, or answered with what
/// is not a list.
pub(crate) fn requirements(pdo: &Pdo) -> Vec<u8> {
    crate::kcore::irql::expect_passive("pnp::query::requirements");
    // SAFETY: `pdo` is a live `DEVICE_OBJECT` and parameters are zeroed.
    let (status, information) = unsafe { pnp(pdo, IRP_MN_QUERY_RESOURCE_REQUIREMENTS, [0; 4]) };
    if !nt_success(status) || information == 0 {
        return Vec::new();
    }
    // SAFETY: a successful `IRP_MN_QUERY_RESOURCE_REQUIREMENTS` answer is a pool block owned by the manager.
    unsafe { take(information) }
        .and_then(|bytes| Requirements::in_block(&bytes).map(<[u8]>::to_vec))
        .unwrap_or_default()
}

/// What the stack answers `IRP_MN_QUERY_RESOURCES` with (the device's
/// boot configuration), as bytes; empty if it has none.
pub(crate) fn resources(pdo: &Pdo) -> Vec<u8> {
    crate::kcore::irql::expect_passive("pnp::query::resources");
    // SAFETY: `pdo` is a live `DEVICE_OBJECT` and parameters are zeroed.
    let (status, information) = unsafe { pnp(pdo, IRP_MN_QUERY_RESOURCES, [0; 4]) };
    if !nt_success(status) || information == 0 {
        return Vec::new();
    }
    // SAFETY: a successful `IRP_MN_QUERY_RESOURCES` answer is a pool block owned by the manager.
    unsafe { take(information) }
        .and_then(|bytes| ResourceList::parse(&bytes).map(|(_, used)| bytes[..used].to_vec()))
        .unwrap_or_default()
}

/// Have the stack filter `list`, the device's requirements
/// (`IRP_MN_FILTER_RESOURCE_REQUIREMENTS`), and return the list as the
/// drivers left it; empty for none. The request is sent as Windows
/// sends it (`IopFilterResourceRequirementsCall`): with a list, it
/// starts out successful and holding the list; without one, as not
/// supported and holding nothing. A driver that changes the list frees
/// the one it was given and hands over its own.
pub(crate) fn filtered(pdo: &Pdo, list: &[u8]) -> Result<Vec<u8>, NTSTATUS> {
    crate::kcore::irql::expect_passive("pnp::query::filtered");
    let sent = if list.is_empty() {
        core::ptr::null_mut()
    } else {
        let mut sent = pool::PoolBlock::try_alloc(list.len(), super::TAG)?;
        // SAFETY: a fresh block of the list's length.
        unsafe {
            sent.as_mut_ptr()
                .copy_from_nonoverlapping(list.as_ptr(), list.len());
        }
        sent.into_raw()
    };
    let start = (!sent.is_null()).then_some((STATUS_SUCCESS, sent as usize));
    // SAFETY: `pdo` owns a live `DEVICE_OBJECT`; `sent` is a fresh pool block
    // whose ownership transfers per `IRP_MN_FILTER_RESOURCE_REQUIREMENTS`.
    let (status, information) = unsafe {
        send_synchronous(
            pdo.as_ptr(),
            IRP_MJ_PNP,
            IRP_MN_FILTER_RESOURCE_REQUIREMENTS,
            filter_resource_requirements_parameters(sent as u64),
            start,
        )
    };
    if information == 0 {
        // No list is left: the device requires nothing.
        return if nt_success(status) || status == STATUS_NOT_SUPPORTED {
            Ok(Vec::new())
        } else {
            Err(status)
        };
    }
    // SAFETY: `information` is the pool-allocated requirements list returned by the stack.
    let bytes = unsafe { take(information) };
    if !nt_success(status) && status != STATUS_NOT_SUPPORTED {
        return Err(status);
    }
    bytes
        .and_then(|bytes| Requirements::in_block(&bytes).map(<[u8]>::to_vec))
        .ok_or(STATUS_INVALID_PARAMETER)
}

/// The devices the stack of `pdo` reports for `relation`, each adopted into an
/// owned [`Pdo`] reference from the driver's `DEVICE_RELATIONS` report.
/// `Ok(None)` if no driver answers.
pub(crate) fn relations(pdo: &Pdo, relation: u32) -> Result<Option<Vec<Pdo>>, NTSTATUS> {
    let (status, information) = pnp_scalar(
        pdo,
        IRP_MN_QUERY_DEVICE_RELATIONS,
        query_device_relations_parameters(relation),
    );
    if status == STATUS_NOT_SUPPORTED {
        return Ok(None);
    }
    if !nt_success(status) {
        return Err(status);
    }
    if information == 0 {
        return Ok(Some(Vec::new()));
    }
    let (size, _) = pool::info(information).ok_or(STATUS_INVALID_PARAMETER)?;
    if size > LONGEST {
        return Err(STATUS_INVALID_PARAMETER);
    }
    // SAFETY: a successful `IRP_MN_QUERY_DEVICE_RELATIONS` answer is a live pool
    // `DEVICE_RELATIONS` block whose ownership the driver transferred to PnP.
    let Some(block) = (unsafe { pool::PoolBlock::adopt(information as *mut u8) }) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if size < 4 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let base = block.as_ptr();
    // SAFETY: `size >= 4` verified above.
    let count = unsafe { base.cast::<u32>().read_unaligned() } as usize;
    let slots = size.saturating_sub(8) / size_of::<*mut DEVICE_OBJECT>();
    if count > slots {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut out = Vec::new();
    out.try_reserve_exact(count)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    for i in 0..count {
        // SAFETY: `8 + i * 8 + 8 <= size` verified by `count <= slots`.
        let ptr = unsafe {
            base.wrapping_add(8 + i * size_of::<*mut DEVICE_OBJECT>())
                .cast::<*mut DEVICE_OBJECT>()
                .read_unaligned()
        };
        if !ptr.is_null() {
            // SAFETY: each entry in `DEVICE_RELATIONS` carries one OB reference for the manager.
            out.push(unsafe { Pdo::adopt(ptr) });
        }
    }
    Ok(Some(out))
}

/// `PNP_DEVICE_STATE` bits.
pub(crate) const PNP_DEVICE_DISABLED: u32 = 0x1;
pub(crate) const PNP_DEVICE_NOT_DISABLEABLE: u32 = 0x2;
pub(crate) const PNP_DEVICE_FAILED: u32 = 0x4;
pub(crate) const PNP_DEVICE_REMOVED: u32 = 0x8;
pub(crate) const PNP_DEVICE_RESOURCE_REQUIREMENTS_CHANGED: u32 = 0x10;

/// Send `IRP_MN_SET_LOCK` (`Parameters.SetLock.Lock = lock`) to the stack of
/// `pdo` to lock or unlock an ejectable hardware slot.
pub(crate) fn set_lock(pdo: &Pdo, lock: bool) -> NTSTATUS {
    let (status, _) = pnp_scalar(pdo, IRP_MN_SET_LOCK, set_lock_parameters(lock));
    status
}

/// What the stack answers `IRP_MN_QUERY_PNP_DEVICE_STATE` with: the
/// `PNP_DEVICE_STATE` bits, zero if no driver answers.
pub(crate) fn device_state(pdo: &Pdo) -> u32 {
    let (status, information) = pnp_simple(pdo, IRP_MN_QUERY_PNP_DEVICE_STATE);
    if nt_success(status) {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "IRP_MN_QUERY_PNP_DEVICE_STATE returns 32-bit PNP_DEVICE_STATE flags in IoStatus.Information"
        )]
        {
            information as u32
        }
    } else {
        0
    }
}

/// Read the 1-based PCI configuration `InterruptPin` (`0x3D`, 1 = INTA# .. 4 = INTD#)
/// from a PCI PDO via `IRP_MN_READ_CONFIG`. Returns `None` if the device has no
/// INTx pin or does not support config reads.
pub(crate) fn pci_interrupt_pin(pdo: &Pdo) -> Option<u8> {
    crate::kcore::irql::expect_passive("pnp::query::pci_interrupt_pin");
    let mut block_owner = pool::PoolBlock::try_alloc_zeroed(4, super::TAG).ok()?;
    let block = block_owner.as_mut_ptr();
    let params = read_write_config_parameters(PCI_WHICHSPACE_CONFIG, block as u64, 0x3D, 1);
    // SAFETY: `pdo` is live and `block` stays allocated until `pnp` completes.
    let (status, info) = unsafe { pnp(pdo, IRP_MN_READ_CONFIG, params) };
    // SAFETY: the synchronous IRP completed; `block` is a live 4-byte allocation.
    let pin = unsafe { block.read() };
    drop(block_owner);
    (nt_success(status) && info >= 1 && (1..=4).contains(&pin)).then_some(pin)
}

/// Send an ACPI evaluation IOCTL (`IOCTL_ACPI_EVAL_METHOD` or
/// `IOCTL_ACPI_EVAL_METHOD_EX`) to `pdo` and return the `ACPI_EVAL_OUTPUT_BUFFER`
/// bytes on success, retrying once with the required length on
/// `STATUS_BUFFER_OVERFLOW`.
fn acpi_eval_ioctl(pdo: &Pdo, code: u32, input: &[u8]) -> Option<Vec<u8>> {
    crate::kcore::irql::expect_passive("pnp::query::acpi_eval_ioctl");
    const STATUS_BUFFER_OVERFLOW: NTSTATUS = 0x8000_0005_u32 as NTSTATUS;
    let mut out_len = 512usize;
    for _ in 0..2 {
        // SAFETY: `pdo` owns a live `DEVICE_OBJECT` and IRQL is `PASSIVE_LEVEL`.
        let (status, info, mut output) =
            unsafe { ioctl_synchronous(pdo.as_ptr(), code, input, out_len) };
        if nt_success(status) {
            let used = info.min(output.len());
            output.truncate(used);
            return Some(output);
        }
        if status == STATUS_BUFFER_OVERFLOW
            && let Some(needed) = nk_pnp::prt::output_required_length(&output)
            && needed > out_len
            && needed <= LONGEST
        {
            out_len = needed;
            continue;
        }
        return None;
    }
    None
}

/// Evaluate a zero-argument ACPI method (e.g. `*b"_PRT"`) on `pdo` via
/// `IOCTL_ACPI_EVAL_METHOD`. Returns the raw `ACPI_EVAL_OUTPUT_BUFFER` bytes on
/// success.
pub(crate) fn acpi_eval_method(pdo: &Pdo, method: [u8; 4]) -> Option<Vec<u8>> {
    let input = nk_pnp::prt::eval_input(method);
    acpi_eval_ioctl(pdo, nk_pnp::prt::IOCTL_ACPI_EVAL_METHOD, &input)
}

/// Evaluate a zero-argument ACPI method path (e.g. `"GSIH._CRS"`) relative to
/// `pdo` via `IOCTL_ACPI_EVAL_METHOD_EX`.
pub(crate) fn acpi_eval_method_ex(pdo: &Pdo, method_path: &str) -> Option<Vec<u8>> {
    let input = nk_pnp::prt::eval_input_ex(method_path)?;
    acpi_eval_ioctl(pdo, nk_pnp::prt::IOCTL_ACPI_EVAL_METHOD_EX, &input)
}
