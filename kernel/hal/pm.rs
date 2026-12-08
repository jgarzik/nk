//! ACPI's fixed hardware for `acpi.sys`: the HAL's ACPI table has
//! routines that say whether a register block exists and read and
//! write it, and one that gives the driver the FACS. Windows' HAL sets
//! the blocks up from the FADT once (`nk_acpi::pm_registers` has its
//! rules); `acpi.sys` names a block by its number there.

#![allow(non_snake_case)]

use super::dispatch::{HalAcpiDispatchTable, acpi_slot};
use super::platform;
use crate::arch;
use crate::memory::io::IoMapping;
use core::ffi::c_void;
use nk_acpi::{PM_REGISTERS, RegisterSpace};
use nk_kcore::BootOnce;
use nk_ntabi::status::{
    NTSTATUS, STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED,
    STATUS_SUCCESS,
};

/// How an ACPI fixed-hardware register block is reached.
enum Target {
    Port(u16),
    Memory(IoMapping),
}

/// One register block: how it is reached (I/O port base or owned device
/// mapping), the size of an access, and total mapped length.
struct Block {
    target: Target,
    access: u32,
    length: u32,
}

static BLOCKS: [BootOnce<Block>; PM_REGISTERS] = [const { BootOnce::new() }; PM_REGISTERS];

/// Set the blocks up from the firmware's FADT and put the routines in
/// their slots. Once, after the machine's description is known and
/// before any driver runs.
pub(crate) fn init() {
    if let Some(fadt) = platform::acpi_table(b"FACP", None, None) {
        for (slot, register) in BLOCKS.iter().zip(nk_acpi::pm_registers(&fadt)) {
            let Some(register) = register else { continue };
            let mapped_len = register.length.max(8);
            let target = match register.space {
                RegisterSpace::Port(port) => Target::Port(port),
                RegisterSpace::Memory(at) => {
                    let protection = nk_memory::protect::Protection {
                        access: true,
                        write: true,
                        exec: false,
                        cache: nk_memory::pt::Cache::Uncached,
                    };
                    // SAFETY: ACPI FADT describes this fixed-hardware MMIO block.
                    match unsafe {
                        IoMapping::map_device(
                            crate::memory::Pa::new(at),
                            mapped_len as usize,
                            protection,
                        )
                    } {
                        Some(mapping) => Target::Memory(mapping),
                        None => continue,
                    }
                }
            };
            slot.try_init(Block {
                target,
                access: register.access,
                length: mapped_len,
            })
            .ok();
        }
    }
    let table = &HalAcpiDispatchTable;
    table.provide(
        acpi_slot("HalAcpiPmRegisterAvailable"),
        HalAcpiPmRegisterAvailable as *const (),
    );
    table.provide(
        acpi_slot("HalAcpiPmRegisterRead"),
        HalAcpiPmRegisterRead as *const (),
    );
    table.provide(
        acpi_slot("HalAcpiPmRegisterWrite"),
        HalAcpiPmRegisterWrite as *const (),
    );
    table.provide(
        acpi_slot("HalAcpiGetFacsMapping"),
        HalAcpiGetFacsMapping as *const (),
    );
}

/// The block numbered `register`, if the machine has it.
fn block(register: i32) -> Option<&'static Block> {
    BLOCKS.get(usize::try_from(register).ok()?)?.try_get()
}

/// `HalAcpiPmRegisterAvailable`: success if the machine has the block,
/// `STATUS_NOT_SUPPORTED` if not.
pub(crate) extern "C" fn HalAcpiPmRegisterAvailable(register: i32) -> NTSTATUS {
    if block(register).is_some() {
        STATUS_SUCCESS
    } else {
        STATUS_NOT_SUPPORTED
    }
}

/// One access of the block's size, `offset` bytes into it.
fn access(block: &Block, offset: u32, write: Option<u32>) -> u32 {
    let size = block.access;
    match &block.target {
        Target::Port(base) => {
            let Ok(off16) = u16::try_from(offset) else {
                return 0;
            };
            let port = base.wrapping_add(off16);
            match write {
                Some(value) => {
                    // SAFETY: `port` lies within an FADT-verified ACPI fixed-hardware I/O port block.
                    unsafe { arch::port_write(port, size, value) };
                    0
                }
                None => {
                    // SAFETY: `port` lies within an FADT-verified ACPI fixed-hardware I/O port block.
                    unsafe { arch::port_read(port, size) }.unwrap_or(0)
                }
            }
        }
        Target::Memory(mapping) => {
            let mmio = mapping.mmio();
            let off = offset as usize;
            #[expect(
                clippy::cast_possible_truncation,
                reason = "narrowing ACPI PM MMIO write intentionally writes low 8 or 16 bits"
            )]
            match (size, write) {
                (1, Some(value)) => mmio.write8(off, value as u8),
                (2, Some(value)) => mmio.write16(off, value as u16),
                (_, Some(value)) => mmio.write32(off, value),
                (1, None) => return u32::from(mmio.read8(off)),
                (2, None) => return u32::from(mmio.read16(off)),
                (_, None) => return mmio.read32(off),
            }
            0
        }
    }
}

/// Write `sleep_bits` (preserving bits outside `slp_typ_mask`) to PM1a_CNT
/// (`index == 0`) or PM1b_CNT (`index == 1`), reusing the mapped PM1 control
/// block when available so shutdown never synthesizes raw MMIO pointers.
pub(super) fn write_s5_control(
    index: usize,
    reg: nk_acpi::PmRegister,
    slp_typ_mask: u16,
    sleep_bits: u16,
) {
    // In `nk_acpi::pm_registers`, PM1a_CNT is block 1 and PM1b_CNT is block 4.
    if let Some(&block_idx) = [1, 4].get(index)
        && let Some(block) = BLOCKS.get(block_idx).and_then(|s| s.try_get())
        && block.length >= 2
    {
        match &block.target {
            Target::Memory(mapping) => {
                let mmio = mapping.mmio();
                let cur = mmio.read16(0);
                mmio.write16(0, (cur & !slp_typ_mask) | sleep_bits);
                return;
            }
            Target::Port(port) => {
                // SAFETY: `*port` is an FADT-verified ACPI PM1 control I/O port.
                let raw = unsafe { arch::port_read(*port, 2) }.unwrap_or(0);
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "2-byte port_read returns a 16-bit register value in the low 16 bits"
                )]
                let cur = raw as u16;
                let next = u32::from((cur & !slp_typ_mask) | sleep_bits);
                // SAFETY: `*port` is an FADT-verified ACPI PM1 control I/O port.
                unsafe { arch::port_write(*port, 2, next) };
                return;
            }
        }
    }
    match reg.space {
        RegisterSpace::Port(port) => {
            // SAFETY: `port` is a firmware-described ACPI PM1 control I/O port.
            let raw = unsafe { arch::port_read(port, 2) }.unwrap_or(0);
            #[expect(
                clippy::cast_possible_truncation,
                reason = "2-byte port_read returns a 16-bit register value in the low 16 bits"
            )]
            let cur = raw as u16;
            let next = u32::from((cur & !slp_typ_mask) | sleep_bits);
            // SAFETY: `port` is a firmware-described ACPI PM1 control I/O port.
            unsafe { arch::port_write(port, 2, next) };
        }
        RegisterSpace::Memory(pa) => {
            if let Some(base) = crate::memory::try_phys_to_virt(crate::memory::Pa::new(pa))
                // SAFETY: firmware-described ACPI PM1 control MMIO in direct map.
                && let Some(mmio) = unsafe { crate::memory::io::Mmio::new(base, 2) }
            {
                let cur = mmio.read16(0);
                mmio.write16(0, (cur & !slp_typ_mask) | sleep_bits);
            }
        }
    }
}

/// `HalAcpiPmRegisterRead`: read one access of the block `register`,
/// `offset` bytes into it, into `buffer`, and say in `returned` how
/// many bytes that is. A buffer shorter than the block's access size is
/// `STATUS_BUFFER_TOO_SMALL`. Windows' routine reads through a block it
/// does not have; NK answers `STATUS_NOT_SUPPORTED`.
///
/// # Safety
/// `buffer` points to `length` writable bytes; `returned` is null or
/// points to a writable `ULONG`.
pub(crate) unsafe extern "C" fn HalAcpiPmRegisterRead(
    register: i32,
    offset: u32,
    buffer: *mut u8,
    length: u32,
    returned: *mut u32,
) -> NTSTATUS {
    let Some(block) = block(register) else {
        return STATUS_NOT_SUPPORTED;
    };
    let size = block.access;
    if size > length {
        return STATUS_BUFFER_TOO_SMALL;
    }
    let block_len = block.length;
    if offset.checked_add(size).is_none_or(|end| end > block_len) {
        return STATUS_INVALID_PARAMETER;
    }
    let value = access(block, offset, None).to_le_bytes();
    // SAFETY: `size <= length` and `buffer` is writable for `length` bytes per `HalAcpiPmRegisterRead`'s contract.
    unsafe { core::ptr::copy_nonoverlapping(value.as_ptr(), buffer, size as usize) };
    if !returned.is_null() {
        // SAFETY: `returned` is non-null and points to a writable `u32` per `HalAcpiPmRegisterRead`'s contract.
        unsafe { returned.write_unaligned(size) };
    }
    STATUS_SUCCESS
}

/// `HalAcpiPmRegisterWrite`: as [`HalAcpiPmRegisterRead`], writing.
///
/// # Safety
/// `buffer` points to `length` readable bytes; `returned` is null or
/// points to a writable `ULONG`.
pub(crate) unsafe extern "C" fn HalAcpiPmRegisterWrite(
    register: i32,
    offset: u32,
    buffer: *const u8,
    length: u32,
    returned: *mut u32,
) -> NTSTATUS {
    let Some(block) = block(register) else {
        return STATUS_NOT_SUPPORTED;
    };
    let size = block.access;
    if size > length {
        return STATUS_BUFFER_TOO_SMALL;
    }
    let block_len = block.length;
    if offset.checked_add(size).is_none_or(|end| end > block_len) {
        return STATUS_INVALID_PARAMETER;
    }
    let mut value = [0u8; 4];
    // SAFETY: the caller's buffer, of at least the access size.
    unsafe {
        core::ptr::copy_nonoverlapping(buffer, value.as_mut_ptr(), size as usize);
    }
    access(block, offset, Some(u32::from_le_bytes(value)));
    if !returned.is_null() {
        // SAFETY: per caller contract, `returned` is writable when non-null.
        unsafe { returned.write_unaligned(size) };
    }
    STATUS_SUCCESS
}

/// `HalAcpiGetFacsMapping`: the firmware's FACS, which the ACPI driver
/// reads and writes (the waking vector, the global lock), found through
/// the FADT's 32-bit field as Windows' HAL finds it; null if the
/// firmware has none. The address is the table itself in the kernel's
/// map of physical memory.
pub(crate) extern "C" fn HalAcpiGetFacsMapping() -> *mut c_void {
    let Some(at) =
        platform::acpi_table(b"FACP", None, None).and_then(|f| nk_acpi::facs_address(&f))
    else {
        return core::ptr::null_mut();
    };
    // SAFETY: FACS is a mutable firmware table; validate the 4-byte signature
    // with volatile reads rather than creating `&[u8]` over mutable memory.
    let Some(ptr) = (unsafe { platform::firmware_memory_ptr(at, 64) }) else {
        return core::ptr::null_mut();
    };
    let mut sig = [0u8; 4];
    for (i, slot) in sig.iter_mut().enumerate() {
        let byte_ptr = ptr.wrapping_add(i);
        // SAFETY: `firmware_memory_ptr` verified 64 mapped bytes at `ptr`, and `i < 4`.
        *slot = unsafe { byte_ptr.read_volatile() };
    }
    if &sig == b"FACS" {
        ptr.cast()
    } else {
        core::ptr::null_mut()
    }
}

#[cfg(feature = "selftest")]
/// For the self-tests: what the machine has, read as `acpi.sys` reads
/// it, through the slots.
pub(crate) fn test() -> Result<(), &'static str> {
    const TIMER: i32 = 2;
    let fadt = platform::acpi_table(b"FACP", None, None).ok_or("no FADT")?;
    let described = nk_acpi::pm_registers(&fadt);
    for (number, register) in described.iter().enumerate() {
        let number = i32::try_from(number).map_err(|_| "register index overflow")?;
        let available = HalAcpiPmRegisterAvailable(number) == STATUS_SUCCESS;
        if available != register.is_some() {
            return Err("a block's availability is not what the FADT says");
        }
    }
    let pm_count = i32::try_from(PM_REGISTERS).map_err(|_| "register count overflow")?;
    if HalAcpiPmRegisterAvailable(pm_count) != STATUS_NOT_SUPPORTED
        || HalAcpiPmRegisterAvailable(-1) != STATUS_NOT_SUPPORTED
    {
        return Err("a block no HAL has was reported available");
    }
    let table = HalAcpiDispatchTable.address();
    let slot = |offset: usize| {
        let ptr = table.wrapping_byte_add(offset).cast::<usize>();
        // SAFETY: `HalAcpiDispatchTable` is a static table of initialized routine pointers.
        unsafe { ptr.read() }
    };
    if slot(0x78) != HalAcpiPmRegisterAvailable as *const () as usize
        || slot(0x80) != HalAcpiPmRegisterRead as *const () as usize
        || slot(0x88) != HalAcpiPmRegisterWrite as *const () as usize
        || slot(0x68) != HalAcpiGetFacsMapping as *const () as usize
    {
        return Err("a routine is not in Windows' slot for it");
    }
    if described[TIMER as usize].is_some() {
        // The power-management timer counts: two reads differ or the
        // second is the later one, and it is read four bytes at a time.
        let (mut first, mut second, mut size) = ([0u8; 4], [0u8; 4], 0u32);
        // SAFETY: `first` is a 4-byte local buffer and `size` is a writable local `u32`.
        let ok_status =
            unsafe { HalAcpiPmRegisterRead(TIMER, 0, first.as_mut_ptr(), 4, &raw mut size) };
        // SAFETY: `second` is a 4-byte local buffer (passing length 2) and null `returned` is allowed.
        let small_status = unsafe {
            HalAcpiPmRegisterRead(TIMER, 0, second.as_mut_ptr(), 2, core::ptr::null_mut())
        };
        if ok_status != STATUS_SUCCESS || size != 4 || small_status != STATUS_BUFFER_TOO_SMALL {
            return Err("the timer was not read four bytes at a time");
        }
        let mut later = 0;
        for _ in 0..1_000_000 {
            // SAFETY: as above.
            unsafe { HalAcpiPmRegisterRead(TIMER, 0, second.as_mut_ptr(), 4, &raw mut size) };
            later = u32::from_le_bytes(second);
            if later != u32::from_le_bytes(first) {
                break;
            }
        }
        if later == u32::from_le_bytes(first) {
            return Err("the power-management timer does not count");
        }
    }
    let facs = HalAcpiGetFacsMapping();
    let expected = nk_acpi::facs_address(&fadt).is_some();
    // SAFETY: a mapping given starts with the table's signature.
    let signed = !facs.is_null() && unsafe { facs.cast::<[u8; 4]>().read() } == *b"FACS";
    if signed != expected {
        return Err("the FACS was not given where the firmware has one");
    }
    Ok(())
}
