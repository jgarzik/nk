//! The I/O APICs: where device interrupt lines arrive, and the message a
//! device sends instead of using a line.
//!
//! Each input of an I/O APIC (a global system interrupt) has a
//! redirection register saying which vector it raises, on which
//! processor, and how the line signals. Every input is masked until an
//! interrupt object is connected to its vector. The registers are behind
//! an index register, so their use is serialised: by the caller, which
//! holds the lock of `hal::interrupt`.
//!
//! A level-triggered interrupt needs no acknowledgement here beyond the
//! local APIC's end-of-interrupt, which the local APIC passes on. The
//! exception is a line whose interrupt remapping delivers it to the
//! processor edge-triggered ([`LineRemapping::EdgeDelivered`]): the local
//! APIC passes on nothing for it, and NK writes the vector to the I/O
//! APIC's EOI register itself ([`line_interrupt_ended`]).

use super::smp;
use crate::hal::platform;
use crate::lib::hal::interrupt::{Line, LineRemapping};
#[cfg(feature = "selftest")]
use crate::lib::hal::interrupt::{Polarity, Trigger};
use crate::lib::hal::x86::{
    DEVICE_VECTORS, MAX_IO_APICS, REDIRECTION_MASKED, VectorMap, device_irql_of_vector,
    io_apic_has_eoi_register, io_apic_inputs, irql_of_vector, message, message_remappable,
    redirection, redirection_remappable, redirection_target,
};
use crate::lib::kcore::BootOnce;
#[cfg(feature = "selftest")]
use crate::memory::io::IoMapping;
use crate::memory::{self, io::MmioRegion};

const INDEX: usize = 0x00;
const DATA: usize = 0x10;
/// The EOI register, a register of its own outside the index register's
/// reach: no lock orders a write to it.
const EOI: usize = 0x40;
const IOAPIC_MMIO_LEN: usize = 0x44;
const REG_VERSION: u32 = 1;
const REG_REDIRECTION: u32 = 0x10;

/// The EOI register of each I/O APIC that has one, in [`LineController`]
/// order.
static EOI_REGISTERS: BootOnce<[Option<MmioRegion<'static, IOAPIC_MMIO_LEN>>; MAX_IO_APICS]> =
    BootOnce::new();

/// The interrupt a level-triggered line raised on `vector` has been served,
/// and the local APIC will pass nothing on, having received it
/// edge-triggered ([`LineRemapping::EdgeDelivered`]): tell the I/O APICs,
/// of which the one that raised it lets the line's next interrupt through.
pub(super) fn line_interrupt_ended(vector: u32) {
    for mmio in EOI_REGISTERS.try_get().into_iter().flatten().flatten() {
        mmio.write_u32::<EOI>(vector);
    }
}

#[derive(Clone, Copy)]
struct IoApicEntry {
    id: u8,
    mmio: MmioRegion<'static, IOAPIC_MMIO_LEN>,
    gsi_base: u32,
    inputs: u32,
    /// It has an EOI register.
    has_eoi: bool,
}

impl IoApicEntry {
    fn read(&self, register: u32) -> u32 {
        self.mmio.write_u32::<INDEX>(register);
        self.mmio.read_u32::<DATA>()
    }

    fn write(&self, register: u32, value: u32) {
        self.mmio.write_u32::<INDEX>(register);
        self.mmio.write_u32::<DATA>(value);
    }
}

/// Exclusive owner of all I/O APIC MMIO register blocks, stored inside
/// `hal::interrupt::STATE` so index/data register pairs are serialized by
/// Rust's borrow checker (`&mut self`) rather than caller convention.
pub(crate) struct LineController {
    entries: [Option<IoApicEntry>; MAX_IO_APICS],
    len: usize,
}

impl LineController {
    pub(crate) const fn new() -> Self {
        Self {
            entries: [None; MAX_IO_APICS],
            len: 0,
        }
    }

    /// Discover all MADT I/O APICs, mint their [`Mmio`] capabilities, and mask
    /// every input (firmware may have left its timer or other lines routed).
    pub(crate) fn init(&mut self) {
        self.len = 0;
        let mut eoi_registers = [None; MAX_IO_APICS];
        for io in platform::get().controllers.io_apics() {
            if self.len >= MAX_IO_APICS {
                break;
            }
            // SAFETY: MADT-described I/O APIC register block in the permanent
            // direct map, owned exclusively by `LineController` under
            // `hal::interrupt::STATE`.
            let Some(mmio) = (unsafe {
                MmioRegion::<IOAPIC_MMIO_LEN>::new(memory::phys_to_virt(memory::Pa::new(
                    io.address,
                )))
            }) else {
                continue;
            };
            let mut entry = IoApicEntry {
                id: io.id,
                mmio,
                gsi_base: io.gsi_base,
                inputs: 0,
                has_eoi: false,
            };
            let version = entry.read(REG_VERSION);
            let inputs = io_apic_inputs(version);
            entry.inputs = inputs;
            if io_apic_has_eoi_register(version) {
                eoi_registers[self.len] = Some(mmio);
                entry.has_eoi = true;
            }
            for input in 0..inputs {
                let register = REG_REDIRECTION + 2 * input;
                let cur = entry.read(register);
                entry.write(register, cur | REDIRECTION_MASKED);
            }
            self.entries[self.len] = Some(entry);
            self.len += 1;
        }
        EOI_REGISTERS.init(eoi_registers);
    }

    /// The I/O APIC that global system interrupt `gsi` is an input of, and
    /// the low register of that input.
    fn input(&self, gsi: u32) -> Option<(&IoApicEntry, u32)> {
        self.entries[..self.len].iter().flatten().find_map(|io| {
            let input = gsi.checked_sub(io.gsi_base)?;
            (input < io.inputs).then_some((io, REG_REDIRECTION + 2 * input))
        })
    }

    /// The global system interrupts of the controller `gsi` is a line of:
    /// the first, and how many.
    pub(crate) fn line_set(&mut self, gsi: u32) -> Option<(u32, u32)> {
        self.entries[..self.len].iter().flatten().find_map(|io| {
            (gsi.checked_sub(io.gsi_base)? < io.inputs).then_some((io.gsi_base, io.inputs))
        })
    }

    /// MADT I/O APIC identifier for global system interrupt `gsi`, if any.
    pub(crate) fn ioapic_id_for_gsi(&self, gsi: u32) -> Option<u8> {
        self.input(gsi).map(|(io, _)| io.id)
    }

    /// Have `line` raise `vector` on processor `processor`, masked for now.
    /// With [`LineRemapping::Handle`] the entry is written in Intel VT-d
    /// Remappable Format (`bit 48 = 1`, `vector` in `[7:0]` for level EOI).
    /// With [`LineRemapping::EdgeDelivered`] a level-triggered line needs
    /// an I/O APIC with an EOI register: `false` if it has none.
    pub(crate) fn line_route(
        &mut self,
        line: Line,
        vector: u32,
        _level: u8,
        processor: usize,
        remapping: LineRemapping,
    ) -> bool {
        let Some((io, register)) = self.input(line.gsi) else {
            return false;
        };
        if remapping.ends_at_controller(line.trigger) && !io.has_eoi {
            return false;
        }
        if let LineRemapping::Handle(handle) = remapping {
            let (lo, hi) =
                redirection_remappable(vector, handle, line.trigger, line.polarity, true);
            // Masked first, so the input never fires half written.
            io.write(register, lo);
            io.write(register + 1, hi);
            return true;
        }
        let target = match redirection_target(smp::hardware_id(processor)) {
            Some(target) => target,
            // Under AMD-Vi edge-delivered remapping, the IOMMU ignores the
            // 8-bit I/O APIC destination and supplies the full 32-bit x2APIC
            // destination from its 128-bit GA/x2APIC IRTE.
            None if matches!(remapping, LineRemapping::EdgeDelivered) => 0,
            None => return false,
        };
        // Masked first, so the input never fires half written.
        io.write(
            register,
            redirection(vector, line.trigger, line.polarity, true),
        );
        io.write(register + 1, target);
        true
    }

    /// Unmask or mask the input `gsi`.
    pub(crate) fn line_enable(&mut self, gsi: u32, on: bool) {
        if let Some((io, register)) = self.input(gsi) {
            let entry = io.read(register);
            io.write(
                register,
                if on {
                    entry & !REDIRECTION_MASKED
                } else {
                    entry | REDIRECTION_MASKED
                },
            );
        }
    }
}

/// The line an ISA interrupt arrives on, by the MADT's interrupt source
/// overrides.
pub(crate) fn isa_line(irq: u8) -> Option<Line> {
    platform::get().controllers.isa_line(irq)
}

/// How a level-triggered line that is not an ISA interrupt signals,
/// when all that is known of it is a resource descriptor, which does
/// not say: active low, as PCI's interrupt lines are.
pub(crate) fn level_line_polarity() -> crate::lib::hal::interrupt::Polarity {
    crate::lib::hal::interrupt::Polarity::Low
}

/// The hardware identifier of the HAL's own device, as Windows' HAL
/// for this architecture answers it.
pub(crate) fn hal_hardware_id() -> Option<&'static str> {
    Some("acpiapic")
}

/// The interrupts the HAL offers the ACPI driver's device, as runs of
/// numbers.
pub(crate) fn acpi_device_interrupts() -> &'static [(u32, u32)] {
    const RUNS: [(u32, u32); 2] = crate::lib::hal::x86::acpi_device_interrupts();
    &RUNS
}

/// The address and data a device writes to interrupt `processor` on
/// `vector`.
pub(crate) fn interrupt_message(vector: u32, processor: usize) -> Option<(u64, u32)> {
    message(vector, smp::hardware_id(processor))
}

/// The unremapped-format address and data (`dest = 0`) a device writes to
/// raise `vector` when AMD-Vi edge-delivered remapping supplies the true
/// 32-bit x2APIC destination from its 128-bit IRTE.
pub(crate) fn interrupt_message_edge_remapped(vector: u32) -> Option<(u64, u32)> {
    message(vector, 0)
}

/// The address and data a device writes in Intel VT-d Remappable MSI format.
pub(crate) fn interrupt_message_remappable(
    handle: u16,
    shv: bool,
    subhandle: u16,
) -> Option<(u64, u32)> {
    Some(message_remappable(handle, shv, subhandle))
}

/// Hardware APIC ID of `processor`, if it fits in 32 bits.
pub(crate) fn processor_apic_id(processor: usize) -> Option<u32> {
    u32::try_from(smp::hardware_id(processor)).ok()
}

/// Which vectors device interrupts have. A line gets any free vector;
/// its IRQL is the vector's upper four bits.
pub(crate) struct InterruptVectors(VectorMap);

impl InterruptVectors {
    /// Devices can be given messages: the local APICs take them.
    pub(crate) const MESSAGES: bool = true;

    pub(crate) const fn new() -> Self {
        Self(VectorMap::new())
    }

    /// The vectors the interrupt self-test sends itself are not devices'.
    fn taking(&mut self, count: u32) -> Option<(u32, u8)> {
        for (vector, _) in [super::TEST_LOW, super::TEST_HIGH, super::TEST_STRAY] {
            self.0.reserve(vector);
        }
        let vector = self.0.take(count)?;
        Some((vector, irql_of_vector(vector)))
    }

    /// A vector and its IRQL for the line `gsi`.
    pub(crate) fn line(&mut self, _gsi: u32) -> Option<(u32, u8)> {
        self.taking(1)
    }

    /// Take `vector`, which the interrupt arbiter chose for the line
    /// `gsi`: its IRQL, or `None` if it is no free device vector.
    pub(crate) fn claim(&mut self, vector: u32, _gsi: u32) -> Option<u8> {
        for (test, _) in [super::TEST_LOW, super::TEST_HIGH, super::TEST_STRAY] {
            self.0.reserve(test);
        }
        self.0.claim(vector).then(|| irql_of_vector(vector))
    }

    /// `count` consecutive vectors of one IRQL for a device's messages:
    /// the first vector, and the IRQL.
    pub(crate) fn messages(&mut self, count: u32) -> Option<(u32, u8)> {
        self.taking(count)
    }

    /// `count` consecutive device vectors without power-of-two or single-IRQL
    /// restrictions (for arbitrary MSI-X table sizes).
    pub(crate) fn messages_contiguous(&mut self, count: u32) -> Option<(u32, u8)> {
        for (vector, _) in [super::TEST_LOW, super::TEST_HIGH, super::TEST_STRAY] {
            self.0.reserve(vector);
        }
        let first = self.0.take_contiguous(count)?;
        Some((first, irql_of_vector(first)))
    }

    /// Give back `count` vectors from `line` or `messages`.
    pub(crate) fn release(&mut self, vector: u32, count: u32) {
        self.0.give_back(vector, count);
    }

    /// Whether `vector` is one a device interrupt can have.
    pub(crate) fn is_device(vector: u32) -> bool {
        DEVICE_VECTORS.contains(&vector)
    }

    /// The IRQL of a device's interrupt on `vector`, as Windows' HAL
    /// tells drivers.
    pub(crate) fn device_irql(vector: u32) -> u8 {
        device_irql_of_vector(vector)
    }
}

#[cfg(feature = "selftest")]
/// A source of real interrupts for the self-tests: a timer of the high
/// precision event timer, which the kernel does not otherwise use.
///
/// The timer is put in level-triggered, one-shot mode on an I/O APIC
/// input no ISA device has; `fire` sets its comparator a moment ahead,
/// and it then holds its line until its status bit is written.
pub(crate) struct TestSource {
    /// The timer block's registers, mapped and automatically unmapped on drop.
    registers: IoMapping,
    timer: usize,
    gsi: u32,
    /// The block's configuration as found.
    was: u64,
}

#[cfg(feature = "selftest")]
const HPET_CAPABILITIES: usize = 0x000;
#[cfg(feature = "selftest")]
const HPET_CONFIGURATION: usize = 0x010;
#[cfg(feature = "selftest")]
const HPET_STATUS: usize = 0x020;
#[cfg(feature = "selftest")]
const HPET_COUNTER: usize = 0x0F0;
#[cfg(feature = "selftest")]
const HPET_ENABLE: u64 = 1;
#[cfg(feature = "selftest")]
const TIMER_LEVEL: u64 = 1 << 1;
#[cfg(feature = "selftest")]
const TIMER_INTERRUPT: u64 = 1 << 2;
#[cfg(feature = "selftest")]
const HPET_PAGE: usize = 0x400;

#[cfg(feature = "selftest")]
impl TestSource {
    fn get(&self, offset: usize) -> u64 {
        self.registers.mmio().read64(offset)
    }

    fn put(&self, offset: usize, value: u64) {
        self.registers.mmio().write64(offset, value);
    }

    fn configuration(&self) -> usize {
        0x100 + 0x20 * self.timer
    }

    fn comparator(&self) -> usize {
        0x108 + 0x20 * self.timer
    }

    /// The machine's event timer, if firmware describes one with a
    /// timer that can be routed to an input above the ISA interrupts.
    pub(crate) fn find() -> Option<Self> {
        let address = platform::get().firmware.hpet?;
        let prot = crate::lib::memory::protect::protection(
            crate::lib::memory::protect::PAGE_READWRITE | crate::lib::memory::protect::PAGE_NOCACHE,
        )?;
        // SAFETY: ACPI HPET table describes this MMIO register block.
        let registers =
            unsafe { IoMapping::map_device(memory::Pa::new(address), HPET_PAGE, prot) }?;
        let mut source = Self {
            registers,
            timer: 0,
            gsi: 0,
            was: 0,
        };
        let timers = (source.get(HPET_CAPABILITIES) >> 8 & 0x1F) as usize + 1;
        // The last timer; the inputs it can use are the upper half of
        // its configuration register.
        source.timer = timers - 1;
        let routes = (source.get(source.configuration()) >> 32) as u32 & !0xFFFF;
        if routes == 0 {
            return None;
        }
        source.gsi = 31 - routes.leading_zeros();
        source.was = source.get(HPET_CONFIGURATION);
        source.quiet();
        source.put(HPET_CONFIGURATION, source.was | HPET_ENABLE);
        Some(source)
    }

    /// The line the source interrupts on.
    pub(crate) fn line(&self) -> Line {
        Line {
            gsi: self.gsi,
            trigger: Trigger::Level,
            polarity: Polarity::High,
        }
    }

    /// Make the device ask for service, very soon.
    pub(crate) fn fire(&self) {
        // Mask the timer and clear any stale level status before programming
        // the comparator so a previous trigger cannot race once
        // `TIMER_INTERRUPT` is enabled.
        self.put(self.configuration(), u64::from(self.gsi) << 9 | TIMER_LEVEL);
        self.put(HPET_STATUS, 1 << self.timer);
        // The period is in femtoseconds per count: a tenth of a
        // millisecond from now.
        let period = (self.get(HPET_CAPABILITIES) >> 32).max(1);
        let ahead = 100_000_000_000 / period;
        self.put(self.comparator(), self.get(HPET_COUNTER) + ahead);
        self.put(
            self.configuration(),
            u64::from(self.gsi) << 9 | TIMER_LEVEL | TIMER_INTERRUPT,
        );
    }

    /// Whether the device is asking for service.
    pub(crate) fn asking(&self) -> bool {
        self.get(HPET_STATUS) & 1 << self.timer != 0
    }

    /// Serve the device: it stops asking. Mask the interrupt and move the
    /// comparator out of the past before clearing `HPET_STATUS` (while the
    /// timer still names its input, which the write releases) so re-arming
    /// on `HPET_TN_CFG` writes cannot immediately re-latch `HPET_STATUS`.
    pub(crate) fn quiet(&self) {
        self.put(self.configuration(), u64::from(self.gsi) << 9 | TIMER_LEVEL);
        self.put(
            self.comparator(),
            self.get(HPET_COUNTER).wrapping_add(u64::from(u32::MAX / 2)),
        );
        self.put(HPET_STATUS, 1 << self.timer);
    }
}

#[cfg(feature = "selftest")]
impl Drop for TestSource {
    fn drop(&mut self) {
        self.quiet();
        self.put(HPET_CONFIGURATION, self.was);
    }
}
