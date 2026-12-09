//! PCI configuration space.
//!
//! A function's configuration registers are reached through memory where
//! the ACPI MCFG table describes them (ECAM: 4096 bytes per function),
//! and otherwise, on an architecture that has them, through the two
//! configuration ports (256 bytes per function, segment 0 only). The
//! arithmetic is `nk_hal::pci`.
//!
//! Every access is made under one lock, held at `HIGH_LEVEL`, as Windows
//! serialises configuration access: the ports are an address register
//! and a data register, and a request that spans several registers is
//! not interleaved with another. So the routines here are callable at
//! any IRQL.
//!
//! [`read`] and [`write`] are the kernel's own interface; the bus-data
//! exports and, later, the HAL's private dispatch routines stand on
//! them.

#![allow(non_snake_case)]

use super::platform::{self, MAX_ECAM};
use crate::arch;
use crate::kcore::{Rank, SpinLock};
use crate::memory::{self, io::Mmio};
use core::ffi::c_void;
pub(crate) use nk_hal::pci::Function;
use nk_hal::pci::{self, Piece};

/// Lock-owned PCI configuration state: the singleton legacy configuration port
/// capability, permanently mapped ECAM [`Mmio`] windows, and the last `0xCF8`
/// address latched by firmware AML.
struct ConfigState {
    ports: Option<arch::PciPorts>,
    ecam: [Option<Mmio<'static>>; MAX_ECAM],
    aml_address: Option<u32>,
}

impl ConfigState {
    const fn new() -> Self {
        Self {
            // SAFETY: sole singleton initialization inside `CONFIG`.
            ports: unsafe { arch::PciPorts::new() },
            ecam: [None; MAX_ECAM],
            aml_address: None,
        }
    }

    fn memory(&self, function: Function) -> Option<Mmio<'static>> {
        platform::get().ecam().find_map(|(index, entry)| {
            if !entry.covers(function.segment, function.bus) {
                return None;
            }
            let offset = entry.function_offset(function.bus, function.device, function.function)?;
            self.ecam[index]?.subrange(crate::rt::usize_from_u64(offset), pci::ECAM_SPACE as usize)
        })
    }

    fn has_ports(&self, function: Function) -> bool {
        self.ports.is_some()
            && function.segment == 0
            && function.device < 32
            && function.function < 8
    }

    fn space(&self, function: Function) -> u32 {
        if self.memory(function).is_some() {
            pci::ECAM_SPACE
        } else if self.has_ports(function) {
            pci::PORT_SPACE
        } else {
            0
        }
    }

    fn get(&mut self, function: Function, piece: Piece) -> Option<u32> {
        if let Some(mmio) = self.memory(function) {
            return Some(read_mmio(mmio, piece));
        }
        if self.has_ports(function)
            && let Some(ports) = self.ports.as_mut()
        {
            return Some(read_ports(ports, function, piece));
        }
        None
    }

    fn put(&mut self, function: Function, piece: Piece, value: u32) -> bool {
        if let Some(mmio) = self.memory(function) {
            write_mmio(mmio, piece, value);
            return true;
        }
        if self.has_ports(function)
            && let Some(ports) = self.ports.as_mut()
        {
            write_ports(ports, function, piece, value);
            return true;
        }
        false
    }

    /// Copy `len` bytes of `function`'s configuration space into `to`.
    ///
    /// # Safety
    /// `to` is valid for `len` bytes of writes and `offset + len` lies in space.
    unsafe fn copy_out(&mut self, function: Function, offset: u32, len: u32, to: *mut u8) {
        for piece in pci::pieces(offset, len) {
            let value = self.get(function, piece).unwrap_or(u32::MAX).to_le_bytes();
            let dst = to.wrapping_add((piece.offset - offset) as usize);
            // SAFETY: `piece` lies within `[offset, offset + len)`, and `to` is valid for `len` bytes of writes per `copy_out`'s contract.
            unsafe { dst.copy_from_nonoverlapping(value.as_ptr(), usize::from(piece.width)) };
        }
    }

    /// Copy `len` bytes from `from` into `function`'s configuration space.
    ///
    /// # Safety
    /// `from` is valid for `len` bytes of reads and `offset + len` lies in space.
    unsafe fn copy_in(&mut self, function: Function, offset: u32, len: u32, from: *const u8) {
        for piece in pci::pieces(offset, len) {
            let mut value = [0u8; 4];
            let src = from.wrapping_add((piece.offset - offset) as usize);
            // SAFETY: `piece` lies within `[offset, offset + len)`, and `from` is valid for `len` bytes of reads per `copy_in`'s contract.
            unsafe { src.copy_to_nonoverlapping(value.as_mut_ptr(), usize::from(piece.width)) };
            let _ = self.put(function, piece, u32::from_le_bytes(value));
        }
    }

    fn copy_out_slice(&mut self, function: Function, offset: u32, to: &mut [u8]) {
        let Ok(len) = u32::try_from(to.len()) else {
            return;
        };
        for piece in pci::pieces(offset, len) {
            let value = self.get(function, piece).unwrap_or(u32::MAX).to_le_bytes();
            let start = (piece.offset - offset) as usize;
            let width = usize::from(piece.width);
            to[start..start + width].copy_from_slice(&value[..width]);
        }
    }

    fn copy_in_slice(&mut self, function: Function, offset: u32, from: &[u8]) {
        let Ok(len) = u32::try_from(from.len()) else {
            return;
        };
        for piece in pci::pieces(offset, len) {
            let mut value = [0u8; 4];
            let start = (piece.offset - offset) as usize;
            let width = usize::from(piece.width);
            value[..width].copy_from_slice(&from[start..start + width]);
            let _ = self.put(function, piece, u32::from_le_bytes(value));
        }
    }

    fn present(&mut self, function: Function) -> bool {
        let mut vendor = [0xFFu8; 2];
        let mut header_type = [0u8; 1];
        self.copy_out_slice(function, 0, &mut vendor);
        if function.function != 0 {
            self.copy_out_slice(function.first(), pci::HEADER_TYPE, &mut header_type);
        }
        pci::present(
            function.function,
            u16::from_le_bytes(vendor),
            header_type[0],
        )
    }
}

fn read_mmio(mmio: Mmio<'_>, piece: Piece) -> u32 {
    let off = piece.offset as usize;
    match piece.width {
        1 => u32::from(mmio.read8(off)),
        2 => u32::from(mmio.read16(off)),
        _ => mmio.read32(off),
    }
}

fn write_mmio(mmio: Mmio<'_>, piece: Piece, value: u32) {
    let off = piece.offset as usize;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "narrowing PCI MMIO write intentionally writes low 8 or 16 bits of value"
    )]
    match piece.width {
        1 => mmio.write8(off, value as u8),
        2 => mmio.write16(off, value as u16),
        _ => mmio.write32(off, value),
    }
}

fn read_ports(ports: &mut arch::PciPorts, function: Function, piece: Piece) -> u32 {
    let Function {
        bus,
        device,
        function,
        ..
    } = function;
    match pci::port_address(bus, device, function, piece.offset) {
        Some(address) => ports.read(address, piece.offset & 3, piece.width),
        None => u32::MAX,
    }
}

fn write_ports(ports: &mut arch::PciPorts, function: Function, piece: Piece, value: u32) {
    let Function {
        bus,
        device,
        function,
        ..
    } = function;
    if let Some(address) = pci::port_address(bus, device, function, piece.offset) {
        ports.write(address, piece.offset & 3, piece.width, value);
    }
}

/// Serialises every configuration access and owns the hardware capabilities.
static CONFIG: SpinLock<ConfigState> = SpinLock::new(Rank::PciConfig, ConfigState::new());

/// Map the configuration space the MCFG describes. A stretch that cannot
/// be mapped is reported and left out: its buses are then reached
/// through the ports, or not at all.
pub(crate) fn init() {
    for (index, entry) in platform::get().ecam() {
        let (base, bytes) = entry.span();
        match memory::map::map_device_for_good(memory::Pa::new(base), bytes).and_then(|va| {
            // SAFETY: `va` is a permanent device-memory ECAM mapping of `bytes`
            // bytes described by ACPI MCFG.
            unsafe { Mmio::new(va as *mut u8, usize::try_from(bytes).ok()?) }
        }) {
            Some(mmio) => {
                CONFIG.lock().ecam[index] = Some(mmio);
                kprintln!(
                    "hal: PCI segment {} buses {:#x}-{:#x}: configuration space at {base:#x}",
                    entry.segment,
                    entry.start_bus,
                    entry.end_bus
                );
            }
            None => kprintln!("hal: cannot map PCI configuration space at {base:#x}"),
        }
    }
}

/// The HAL's ACPI table, `HalPciInterfaceReadConfig`: `acpi.sys` reads
/// `length` bytes of a function's configuration space from `offset`,
/// for firmware's AML and for the bus interface it gives `pci.sys` for
/// a root bus. `bus` and `slot` name the function
/// (`Function::from_interface`). Returns `length`, as Windows' routine
/// does whatever it read; what NK cannot reach reads as all ones, as
/// the bus answers for a function that is not there.
///
/// # Safety
/// `buffer` is writable for `length` bytes.
pub(crate) unsafe extern "C" fn HalPciInterfaceReadConfig(
    _context: *mut c_void,
    bus: u32,
    slot: u32,
    buffer: *mut u8,
    offset: u32,
    length: u32,
) -> u32 {
    let function = Function::from_interface(bus, slot);
    let read = {
        let mut state = CONFIG.lock();
        let space = state.space(function);
        if space == 0 {
            0
        } else {
            let within = pci::within(offset, length, space);
            // SAFETY: `within` is at most `length` and ends in the space.
            unsafe { state.copy_out(function, offset, within, buffer) };
            within
        }
    };
    let tail = buffer.wrapping_add(read as usize);
    // SAFETY: `read <= length`, so `tail` has `length - read` writable bytes in the caller's buffer.
    unsafe { tail.write_bytes(0xFF, (length - read) as usize) };
    length
}

/// The HAL's ACPI table, `HalPciInterfaceWriteConfig`: the write that
/// goes with [`HalPciInterfaceReadConfig`]. Returns `length`; what NK
/// cannot reach is not written.
///
/// # Safety
/// `buffer` is readable for `length` bytes.
pub(crate) unsafe extern "C" fn HalPciInterfaceWriteConfig(
    _context: *mut c_void,
    bus: u32,
    slot: u32,
    buffer: *const u8,
    offset: u32,
    length: u32,
) -> u32 {
    let function = Function::from_interface(bus, slot);
    let mut state = CONFIG.lock();
    let space = state.space(function);
    if space != 0 {
        let within = pci::within(offset, length, space);
        // SAFETY: `within` is at most `length` and ends in the space.
        unsafe { state.copy_in(function, offset, within, buffer) };
    }
    length
}

/// The HAL's ACPI table, `HalSetMaxLegacyPciBusNumber`: `acpi.sys`
/// tells the HAL of a bus number firmware uses. Windows' HAL keeps the
/// highest and answers its bus-data exports only up to it. NK's
/// (`hal::bus`) answer for every bus a configuration mechanism reaches,
/// so there is no maximum to raise.
pub(crate) extern "C" fn HalSetMaxLegacyPciBusNumber(_bus: u32) {}

/// Put the routines of this file in their slots.
pub(crate) fn provide() {
    use super::dispatch::{HalAcpiDispatchTable, acpi_slot};
    HalAcpiDispatchTable.provide(
        acpi_slot("HalPciInterfaceReadConfig"),
        super::dispatch::HalRoutine(HalPciInterfaceReadConfig as *const ()),
    );
    HalAcpiDispatchTable.provide(
        acpi_slot("HalPciInterfaceWriteConfig"),
        super::dispatch::HalRoutine(HalPciInterfaceWriteConfig as *const ()),
    );
    HalAcpiDispatchTable.provide(
        acpi_slot("HalSetMaxLegacyPciBusNumber"),
        super::dispatch::HalRoutine(HalSetMaxLegacyPciBusNumber as *const ()),
    );
}

#[cfg(feature = "selftest")]
/// For the self-tests: the host bridge's first registers read as
/// `acpi.sys` reads them, through the slot at Windows' offset, and a
/// function no mechanism reaches.
pub(crate) fn interface_test() -> Result<(), &'static str> {
    type Read = unsafe extern "C" fn(*mut c_void, u32, u32, *mut u8, u32, u32) -> u32;
    let slot = |offset: usize| {
        let ptr = super::dispatch::HalAcpiDispatchTable
            .address()
            .wrapping_byte_add(offset)
            .cast::<*const ()>();
        // SAFETY: `HalAcpiDispatchTable` is a static table of initialized routine pointers.
        unsafe { ptr.read() }
    };
    // SAFETY: the slot holds `HalPciInterfaceReadConfig`, of this type.
    let read_config: Read = unsafe { core::mem::transmute(slot(0x30)) };
    let bridge = Function {
        segment: 0,
        bus: 0,
        device: 0,
        function: 0,
    };
    let mut own = [0u8; 8];
    if read(bridge, 0, &mut own) != own.len() {
        return Err("the host bridge's registers were not read");
    }
    let mut through = [0u8; 8];
    // SAFETY: a local of the length given.
    let length = unsafe { read_config(core::ptr::null_mut(), 0, 0, through.as_mut_ptr(), 0, 8) };
    if length != 8 || through != own {
        return Err("the interface did not read what the HAL's own access reads");
    }
    // A segment no mechanism reaches reads as all ones, in full.
    let mut absent = [0u8; 4];
    // SAFETY: as above.
    let length = unsafe {
        read_config(
            core::ptr::null_mut(),
            0xFFFF << 8,
            0,
            absent.as_mut_ptr(),
            0,
            4,
        )
    };
    if length != 4 || absent != [0xFF; 4] {
        return Err("a function that cannot be reached did not read as all ones");
    }
    // A write of the vendor identifier, which is read-only, is taken
    // and changes nothing.
    type Write = unsafe extern "C" fn(*mut c_void, u32, u32, *const u8, u32, u32) -> u32;
    // SAFETY: the slot holds `HalPciInterfaceWriteConfig`, of this type.
    let write_config: Write = unsafe { core::mem::transmute(slot(0x38)) };
    // SAFETY: two bytes of a local.
    let length = unsafe { write_config(core::ptr::null_mut(), 0, 0, own.as_ptr(), 0, 2) };
    let mut after = [0u8; 8];
    read(bridge, 0, &mut after);
    if length != 2 || after != own {
        return Err("a write through the interface was not carried out as the HAL's own");
    }
    // SAFETY: the slot holds `HalSetMaxLegacyPciBusNumber`.
    let set_max: extern "C" fn(u32) = unsafe { core::mem::transmute(slot(0x48)) };
    set_max(0xFF);
    Ok(())
}

#[cfg(feature = "selftest")]
/// Bytes of configuration space `function` has, as far as NK can reach
/// them: 4096 through memory, 256 through the ports, 0 for a bus that
/// does not exist. Says nothing about whether a device is there.
pub(crate) fn space(function: Function) -> u32 {
    CONFIG.lock().space(function)
}

/// Carry out an AML access to legacy PCI configuration ports `0xCF8..=0xCFF`
/// under [`CONFIG`] (`Rank::PciConfig`, `HIGH_LEVEL`), keeping the CF8
/// address latch and CFC data access serialized with every other PCI
/// configuration access at any IRQL.
pub(super) fn aml_port_access(
    read: bool,
    port: u32,
    size: u32,
    value: &mut u32,
) -> nk_ntabi::status::NTSTATUS {
    use nk_ntabi::status::{STATUS_SUCCESS, STATUS_UNSUCCESSFUL};
    const ADDRESS: u32 = 0xCF8;
    const DATA: u32 = 0xCFC;
    let mut state = CONFIG.lock();
    if port == ADDRESS {
        if read {
            *value = state.aml_address.unwrap_or(0);
        } else {
            state.aml_address = Some(*value);
        }
        return STATUS_SUCCESS;
    }
    let Some(address) = state.aml_address else {
        return STATUS_UNSUCCESSFUL;
    };
    if !(DATA..DATA + 4).contains(&port) || size == 0 || size > 4 {
        return STATUS_UNSUCCESSFUL;
    }
    let function = Function {
        segment: 0,
        bus: ((address >> 16) & 0xFF) as u8,
        device: (address >> 11 & 0x1F) as u8,
        function: (address >> 8 & 7) as u8,
    };
    let offset = (address & 0xFC) + (port - DATA);
    let space = state.space(function);
    if read {
        let mut bytes = [0u8; 4];
        if space != 0 {
            let len = pci::within(offset, size, space) as usize;
            state.copy_out_slice(function, offset, &mut bytes[..len]);
        }
        *value = u32::from_le_bytes(bytes);
    } else {
        let bytes = value.to_le_bytes();
        if space != 0 {
            let len = pci::within(offset, size, space) as usize;
            state.copy_in_slice(function, offset, &bytes[..len]);
        }
    }
    STATUS_SUCCESS
}

/// Read `buffer.len()` bytes of `function`'s configuration space from
/// `offset`. Returns how many were read: fewer than asked where the
/// space ends, none for a bus that does not exist. A function that is
/// not there reads as all ones, as the bus itself answers.
#[allow(
    dead_code,
    reason = "used by x86-64 VT-d bridge scope resolution and selftests"
)]
pub(crate) fn read(function: Function, offset: u32, buffer: &mut [u8]) -> usize {
    let mut state = CONFIG.lock();
    let space = state.space(function);
    if space == 0 {
        return 0;
    }
    let len = pci::within(
        offset,
        u32::try_from(buffer.len()).unwrap_or(u32::MAX),
        space,
    ) as usize;
    state.copy_out_slice(function, offset, &mut buffer[..len]);
    len
}

/// Write `data` to `function`'s configuration space at `offset`. Returns
/// how many bytes were written, as [`read`] counts them.
#[cfg(feature = "selftest")]
pub(crate) fn write(function: Function, offset: u32, data: &[u8]) -> usize {
    let mut state = CONFIG.lock();
    let space = state.space(function);
    if space == 0 {
        return 0;
    }
    let len = pci::within(offset, u32::try_from(data.len()).unwrap_or(u32::MAX), space) as usize;
    state.copy_in_slice(function, offset, &data[..len]);
    len
}

/// The function a bus-data routine's arguments name, or `None` for another
/// kind of bus data.
fn named_function(bus_data_type: u32, bus_number: u32, slot_number: u32) -> Option<Function> {
    if bus_data_type != pci::PCI_CONFIGURATION {
        return None;
    }
    let (segment, bus) = pci::bus_number(bus_number);
    let (device, function) = pci::slot(slot_number);
    Some(Function {
        segment,
        bus,
        device,
        function,
    })
}

/// [`HalGetBusDataByOffset`](https://learn.microsoft.com/en-us/previous-versions/windows/hardware/drivers/ff546599(v=vs.85)):
/// read a function's PCI configuration space. Returns the bytes read; 0
/// for a bus that does not exist or bus data that is not
/// `PCIConfiguration`; for a slot with no function, the bytes of the
/// vendor register the request covers, set to `PCI_INVALID_VENDORID`
/// (2 for a read of the header).
///
/// # Safety
/// `buffer` is valid for `length` bytes of writes.
pub(crate) unsafe extern "C" fn HalGetBusDataByOffset(
    bus_data_type: u32,
    bus_number: u32,
    slot_number: u32,
    buffer: *mut c_void,
    offset: u32,
    length: u32,
) -> u32 {
    let Some(function) = named_function(bus_data_type, bus_number, slot_number) else {
        return 0;
    };
    let mut state = CONFIG.lock();
    let space = state.space(function);
    if space == 0 {
        return 0;
    }
    if !state.present(function) {
        drop(state);
        let len = pci::absent_read(offset, length);
        // SAFETY: `len` is at most `length`.
        unsafe { buffer.cast::<u8>().write_bytes(0xFF, len as usize) };
        return len;
    }
    let len = pci::within(offset, length, space);
    // SAFETY: per the contract; `len` is at most `length`.
    unsafe { state.copy_out(function, offset, len, buffer.cast()) };
    len
}

/// [`HalSetBusDataByOffset`](https://learn.microsoft.com/en-us/previous-versions/windows/hardware/drivers/ff546628(v=vs.85)):
/// write a function's PCI configuration space. Returns the bytes
/// written: 0 for a bus that does not exist, bus data that is not
/// `PCIConfiguration`, or a slot with no function.
///
/// # Safety
/// `buffer` is valid for `length` bytes of reads.
pub(crate) unsafe extern "C" fn HalSetBusDataByOffset(
    bus_data_type: u32,
    bus_number: u32,
    slot_number: u32,
    buffer: *mut c_void,
    offset: u32,
    length: u32,
) -> u32 {
    let Some(function) = named_function(bus_data_type, bus_number, slot_number) else {
        return 0;
    };
    let mut state = CONFIG.lock();
    let space = state.space(function);
    if space == 0 || !state.present(function) {
        return 0;
    }
    let len = pci::within(offset, length, space);
    // SAFETY: per the contract; `len` is at most `length`.
    unsafe { state.copy_in(function, offset, len, buffer.cast_const().cast()) };
    len
}

#[cfg(feature = "selftest")]
/// The first 64 bytes of `function`, read through memory and through
/// the ports: `None` unless both mechanisms reach it.
pub(crate) fn both_mechanisms(function: Function) -> Option<([u8; 64], [u8; 64])> {
    let mut state = CONFIG.lock();
    let mmio = state.memory(function)?;
    if !state.has_ports(function) {
        return None;
    }
    let ports = state.ports.as_mut()?;
    let (mut a, mut b) = ([0u8; 64], [0u8; 64]);
    for piece in pci::pieces(0, 64) {
        let start = piece.offset as usize;
        let width = usize::from(piece.width);
        let ma = read_mmio(mmio, piece).to_le_bytes();
        let pb = read_ports(ports, function, piece).to_le_bytes();
        a[start..start + width].copy_from_slice(&ma[..width]);
        b[start..start + width].copy_from_slice(&pb[..width]);
    }
    Some((a, b))
}
