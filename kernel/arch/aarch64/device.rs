//! Device interrupt lines: the GIC's shared peripheral interrupts.
//!
//! A line's global system interrupt is its GIC interrupt id, and that
//! id is also what the kernel calls its vector. The distributor holds,
//! per interrupt, a priority (from the IRQL NK gives it), whether it is
//! edge triggered, and the processor it is routed to. Every line is
//! disabled until an interrupt object is connected to it. The
//! distributor's registers are written under the lock of
//! `hal::interrupt`, which the caller holds.
//!
//! There are no message-signalled interrupts: they need the GIC's
//! interrupt translation service (or a GICv2m frame), which NK does not
//! drive.

use super::gic;
use crate::hal::platform;
use crate::lib::hal::arm::{SPI_BASE, bit_of, config_of, priority, route_to, spi_level};
use crate::lib::hal::interrupt::{Line, Polarity, Trigger};
#[cfg(feature = "selftest")]
use crate::memory::io::IoMapping;
use crate::memory::io::Mmio;

const GICD_IGROUPR: usize = 0x080;
const GICD_ISENABLER: usize = 0x100;
const GICD_ICENABLER: usize = 0x180;
const GICD_IPRIORITYR: usize = 0x400;
const GICD_ICFGR: usize = 0xC00;
const GICD_IROUTER: usize = 0x6000;

/// Whether `intid` is a shared peripheral interrupt this distributor
/// has.
fn is_line(intid: u32) -> bool {
    (SPI_BASE..gic::lines()).contains(&intid)
}

/// Lock-owned GICv3 distributor capability for SPI line routing, stored inside
/// `hal::interrupt::STATE`.
pub(crate) struct LineController {
    distributor: Option<(Mmio<'static>, u32)>,
}

impl LineController {
    pub(crate) const fn new() -> Self {
        Self { distributor: None }
    }

    /// Capture the GICv3 distributor [`Mmio`] initialized by `gic::init`.
    pub(crate) fn init(&mut self) {
        self.distributor = Some((gic::distributor(), gic::lines()));
    }

    /// The global system interrupts of the controller `gsi` is a line of:
    /// the first, and how many. The distributor's shared peripheral
    /// interrupts.
    pub(crate) fn line_set(&mut self, gsi: u32) -> Option<(u32, u32)> {
        let (_, lines) = self.distributor?;
        (SPI_BASE..lines)
            .contains(&gsi)
            .then(|| (SPI_BASE, lines - SPI_BASE))
    }

    /// Have `line` interrupt processor `processor` at IRQL `level`,
    /// disabled for now. `false` if the distributor has no such interrupt,
    /// or the line is active low, which the GIC cannot be told: a board
    /// inverts such a line before the GIC sees it.
    pub(crate) fn line_route(
        &mut self,
        line: Line,
        _vector: u32,
        level: u8,
        processor: usize,
    ) -> bool {
        let Some((distributor, lines)) = self.distributor else {
            return false;
        };
        let intid = line.gsi;
        if !(SPI_BASE..lines).contains(&intid) || line.polarity == Polarity::Low {
            return false;
        }
        let (word, bit) = bit_of(intid);
        distributor.write32(GICD_ICENABLER + word, bit);
        gic::wait_distributor_rwp(distributor);
        // Group 1, the group this kernel takes as ordinary interrupts.
        distributor.write32(
            GICD_IGROUPR + word,
            distributor.read32(GICD_IGROUPR + word) | bit,
        );
        distributor.write8(GICD_IPRIORITYR + intid as usize, priority(level));
        distributor.write64(
            GICD_IROUTER + 8 * intid as usize,
            route_to(platform::get().cpus()[processor].hw_id),
        );
        let (word, edge) = config_of(intid);
        let config = distributor.read32(GICD_ICFGR + word);
        distributor.write32(
            GICD_ICFGR + word,
            match line.trigger {
                Trigger::Edge => config | edge,
                Trigger::Level => config & !edge,
            },
        );
        true
    }

    /// Enable or disable the line `gsi`.
    pub(crate) fn line_enable(&mut self, gsi: u32, on: bool) {
        let Some((distributor, lines)) = self.distributor else {
            return;
        };
        if (SPI_BASE..lines).contains(&gsi) {
            let (word, bit) = bit_of(gsi);
            if on {
                // Ensure prior `LEVELS`/handler stores are globally visible before
                // the distributor can signal this SPI to another CPU.
                // SAFETY: memory barrier only.
                unsafe { core::arch::asm!("dsb ishst", options(nostack)) };
                distributor.write32(GICD_ISENABLER + word, bit);
            } else {
                distributor.write32(GICD_ICENABLER + word, bit);
                gic::wait_distributor_rwp(distributor);
            }
        }
    }
}

/// ISA interrupts: arm64 has none.
pub(crate) fn isa_line(_irq: u8) -> Option<Line> {
    None
}

/// How a level-triggered line signals when all that is known of it is
/// a resource descriptor: active high, the only kind the GIC takes.
pub(crate) fn level_line_polarity() -> crate::lib::hal::interrupt::Polarity {
    crate::lib::hal::interrupt::Polarity::High
}

/// The hardware identifier of the HAL's own device: what Windows' arm64
/// HAL answers is not known to NK (no arm64 kernel is pinned), so the
/// device has none.
pub(crate) fn hal_hardware_id() -> Option<&'static str> {
    None
}

/// The interrupts the HAL offers the ACPI driver's device: none, until
/// the rule of Windows' arm64 HAL is known.
pub(crate) fn acpi_device_interrupts() -> &'static [(u32, u32)] {
    &[]
}

/// The message a device writes to interrupt a processor: there is none
/// to give without an interrupt translation service.
pub(crate) fn interrupt_message(_vector: u32, _processor: usize) -> Option<(u64, u32)> {
    None
}

/// Which vectors device interrupts have: a line's is its interrupt id,
/// so there is nothing to keep.
pub(crate) struct InterruptVectors;

impl InterruptVectors {
    /// Devices cannot be given messages: NK drives no ITS.
    pub(crate) const MESSAGES: bool = false;

    pub(crate) const fn new() -> Self {
        Self
    }

    /// The vector and IRQL of the line `gsi`.
    pub(crate) fn line(&mut self, gsi: u32) -> Option<(u32, u8)> {
        is_line(gsi).then(|| (gsi, spi_level(gsi)))
    }

    /// Take `vector`, which the interrupt arbiter chose for the line
    /// `gsi`: its IRQL, or `None` unless it is the line's own id, the
    /// only vector a line can have here.
    pub(crate) fn claim(&mut self, vector: u32, gsi: u32) -> Option<u8> {
        (vector == gsi && is_line(gsi)).then(|| spi_level(gsi))
    }

    /// Vectors for a device's messages: none.
    pub(crate) fn messages(&mut self, _count: u32) -> Option<(u32, u8)> {
        None
    }

    /// Arbitrary contiguous message vectors: none without ITS.
    pub(crate) fn messages_contiguous(&mut self, _count: u32) -> Option<(u32, u8)> {
        None
    }

    /// Nothing was taken.
    pub(crate) fn release(&mut self, _vector: u32, _count: u32) {}

    /// Whether `vector` is one a device interrupt can have.
    pub(crate) fn is_device(vector: u32) -> bool {
        is_line(vector)
    }

    /// The IRQL of a device's interrupt on `vector`: the level its
    /// interrupt id has.
    pub(crate) fn device_irql(vector: u32) -> u8 {
        spi_level(vector)
    }
}

#[cfg(feature = "selftest")]
/// A source of real interrupts for the self-tests: the console UART's
/// transmit interrupt. A PL011 asks for service whenever its transmit
/// queue has room and the interrupt is unmasked, so unmasking it is
/// asking, and masking it is being served. The console itself never
/// unmasks it.
pub(crate) struct TestSource {
    /// The UART's registers, mapped and automatically unmapped on drop.
    registers: IoMapping,
    gsi: u32,
    /// The interrupt mask as found.
    was: u32,
}

#[cfg(feature = "selftest")]
const UART_MASK: usize = 0x038;
#[cfg(feature = "selftest")]
const UART_MASKED_STATUS: usize = 0x040;
#[cfg(feature = "selftest")]
const UART_TRANSMIT: u32 = 1 << 5;
#[cfg(feature = "selftest")]
const UART_PAGE: usize = 0x1000;

#[cfg(feature = "selftest")]
impl TestSource {
    fn get(&self, offset: usize) -> u32 {
        self.registers.mmio().read32(offset)
    }

    fn put(&self, offset: usize, value: u32) {
        self.registers.mmio().write32(offset, value);
    }

    /// The console UART, if firmware describes it with its interrupt.
    pub(crate) fn find() -> Option<Self> {
        let (address, gsi) = platform::get().firmware.console?;
        let prot = crate::lib::memory::protect::protection(
            crate::lib::memory::protect::PAGE_READWRITE | crate::lib::memory::protect::PAGE_NOCACHE,
        )?;
        // SAFETY: ACPI SPCR describes this PL011 MMIO register page.
        let registers =
            unsafe { IoMapping::map_device(crate::memory::Pa::new(address), UART_PAGE, prot) }?;
        let mut source = Self {
            registers,
            gsi,
            was: 0,
        };
        source.was = source.get(UART_MASK);
        source.quiet();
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

    /// Make the device ask for service.
    pub(crate) fn fire(&self) {
        self.put(UART_MASK, UART_TRANSMIT);
    }

    /// Whether the device is asking for service.
    pub(crate) fn asking(&self) -> bool {
        self.get(UART_MASKED_STATUS) & UART_TRANSMIT != 0
    }

    /// Serve the device: it stops asking.
    pub(crate) fn quiet(&self) {
        self.put(UART_MASK, 0);
    }
}

#[cfg(feature = "selftest")]
impl Drop for TestSource {
    fn drop(&mut self) {
        self.put(UART_MASK, self.was);
    }
}
