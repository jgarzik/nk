//! AMD-Vi (ACPI `IVRS`) hardware IOMMU backend for x86-64.
//!
//! Safe Rust (`#![forbid(unsafe_code)]`) over NK's `IoMapping` and
//! `OwnedFrame` capabilities and the host-tested `crate::lib::acpi::ivrs` and
//! `crate::lib::hal::iommu::amdvi` cores. It follows the AMD I/O Virtualization
//! Technology (IOMMU) Specification (publication 48882).
//!
//! NK's decisions:
//! - A unit's device table reaches the highest source its `IVHD` names, and
//!   every entry in it is valid. An entry no domain is attached to aborts
//!   the device's memory accesses and its interrupts; a request from a
//!   source past the table is refused by the unit itself.
//! - The unit raises no interrupt. A command is followed by a
//!   `COMPLETION_WAIT` whose store is polled, and the event log is read
//!   when the HAL asks for faults. A unit has a second to complete its
//!   commands. One that does not while starting is not used; one that
//!   does not later stops the machine, since NK frees and reuses what it
//!   told the unit to forget.
//! - Nothing a unit cached under firmware's tables outlives them: it is
//!   told to forget everything when it starts, or, where it lacks that
//!   command, each source's entry and interrupt table and the blocked
//!   domain's translations then, and each other domain's translations
//!   before the first entry names the domain.
//! - No exclusion range: both registers are cleared when a unit starts,
//!   whatever firmware left in them.
//! - A source's `DTE setting` is what every `IVHD` entry naming it lets
//!   through (`crate::lib::acpi::ivrs::dte_setting_for`).
//! - `Coherent` is always set: NK writes tables through the processor's
//!   cache. The other transport settings are firmware's, from the `IVHD`.
//! - Page tables have 4 levels, which every unit has.
//! - Interrupts are remapped by a table for each source, where the entry
//!   for a vector is the one the vector numbers. A device or an I/O APIC
//!   therefore sends the message it would send unremapped, and the table
//!   decides whether that source may raise that vector and where. When
//!   every unit advertises `EFR.GASup` and `EFR.XTSup` and x2APIC mode is
//!   active, NK enables `GAEn | XTEn` and writes 128-bit GA/x2APIC entries
//!   carrying full 32-bit APIC IDs; otherwise it writes 32-bit entries
//!   (8-bit destination) and leaves interrupts unremapped if any processor
//!   has an APIC ID of 255 or more. Interrupts are also left unremapped
//!   when the `IVRS` names no source for one of the machine's I/O APICs,
//!   whose lines could not otherwise be routed.
//! - No entry asks for an EOI cycle (`RqEoi`): a remapped interrupt reaches
//!   its processor edge-triggered, and NK tells the I/O APIC of the end of a
//!   level-triggered one itself (`arch::x86_64::ioapic`), the procedure the
//!   specification gives under "vIOMMU and EOI Bus Cycle". QEMU's `amd-iommu`
//!   delivers every remapped interrupt edge-triggered whatever the entry
//!   asks, so the EOI cycle is not something to rely on.

#![forbid(unsafe_code)]

use crate::hal::iommu::{FrameTablePool, HwDomainId, HwFault, IrStatus, ReservedRegion};
use crate::hal::pci;
use crate::hal::platform;
use crate::kcore::time::spin_until;
use crate::lib::acpi::ivrs::{self, DeviceRange, Ivhd, Ivmd, SpecialDevice, parse_ivrs};
use crate::lib::hal::iommu::{
    IommuMapError, IommuTableMem, MappingGroup, PciBdf,
    amdvi::{
        self, CAP_EFR_SUP, CAP_NP_CACHE, CTRL_CMD_BUF_EN, CTRL_COHERENT, CTRL_EVENT_LOG_EN,
        CTRL_GA_EN, CTRL_HT_TUN_EN, CTRL_IOMMU_EN, CTRL_ISOC, CTRL_PASS_PW, CTRL_RES_PASS_PW,
        CTRL_XT_EN, DTE_WORDS, Dte, DteInterrupts, EFR_GA_SUP, EFR_IA_SUP, EFR_XT_SUP, Event,
        IRT_ENTRIES, IRTE_ABSENT, IRTE_GA_ABSENT, REG_CMD_BUF_BASE, REG_CMD_BUF_HEAD,
        REG_CMD_BUF_TAIL, REG_CONTROL, REG_DEV_TAB_BASE, REG_EVT_LOG_BASE, REG_EVT_LOG_HEAD,
        REG_EVT_LOG_TAIL, REG_EXCLUSION_BASE, REG_EXCLUSION_LIMIT, REG_EXT_FEATURES, REG_STATUS,
        RING_ENTRIES, RING_ENTRY_WORDS, STATUS_CMD_BUF_RUN, STATUS_EVENT_LOG_INT,
        STATUS_EVENT_LOG_RUN, STATUS_EVENT_OVERFLOW,
    },
    poll::{ANSWER_MICROS, StallAction, UnitWatchdog, WaitResult, start_all_units},
    vtd::IrteAllocator,
};
use crate::memory::{OwnedFrame, OwnedFrames, PAGE_SIZE, Pa, io::IoMapping};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// The domain number a blocked device table entry carries
/// ([`amdvi::Dte::encode`] with no translation); no domain is given it.
const BLOCKED_DOMAIN: u16 = 0;

/// Commands sent ahead of one `COMPLETION_WAIT`: fewer than the command
/// buffer holds, so the tail never reaches the head.
const BATCH: usize = RING_ENTRIES / 2;

type Command = [u64; RING_ENTRY_WORDS];

/// What NK has set up for one source of requests.
#[derive(Default)]
struct Source {
    /// The I/O page table root and domain its device table entry names.
    translation: Option<(u64, u16)>,
    /// Its interrupt remapping table.
    interrupts: Option<OwnedFrame>,
}

/// One AMD-Vi unit (an `IVHD`).
struct Unit {
    segment: u16,
    /// Where its registers are, to name it by.
    base_address: u64,
    ranges: Vec<DeviceRange>,
    specials: Vec<SpecialDevice>,
    mmio: IoMapping,
    /// The control register, as last written.
    control: u64,
    /// `INVALIDATE_IOMMU_ALL` is a command here.
    invalidate_all: bool,
    /// `EFR.GASup` (128-bit Guest Virtual APIC IRTE format).
    ga_sup: bool,
    /// `EFR.XTSup` (x2APIC 32-bit destination IDs in 128-bit GA IRTEs).
    xt_sup: bool,
    /// The unit caches entries that are not present, so a new mapping
    /// needs an invalidation too.
    caches_not_present: bool,
    /// Interrupts are remapped: a source without a table has its aborted.
    remap_interrupts: bool,
    /// Interrupt remapping uses 128-bit GA/x2APIC IRTEs (`GAEn | XTEn`).
    x2apic_ir: bool,
    watchdog: UnitWatchdog,
    device_table: OwnedFrames,
    device_entries: usize,
    commands: OwnedFrame,
    command_tail: usize,
    /// Where `COMPLETION_WAIT` stores, and the value the last one stores.
    wait: OwnedFrame,
    wait_value: u64,
    events: OwnedFrame,
    sources: BTreeMap<u16, Source>,
}

impl Drop for Unit {
    fn drop(&mut self) {
        self.disable();
    }
}

impl Unit {
    /// Disable the unit's translation, command buffer, event log, and GA/XT modes.
    fn disable(&mut self) {
        self.control &=
            !(CTRL_IOMMU_EN | CTRL_CMD_BUF_EN | CTRL_EVENT_LOG_EN | CTRL_GA_EN | CTRL_XT_EN);
        self.mmio.mmio().write64(REG_CONTROL, self.control);
    }

    /// Map the unit `ivhd` describes and give it its tables, a command
    /// buffer and an event log. It is left disabled.
    fn new(ivhd: &Ivhd<'_>, efr: bool) -> Option<Self> {
        let max_source = ivhd.max_source_id()?;
        let mmio = platform::map_acpi_mmio(Pa::new(ivhd.base_address), amdvi::MMIO_SIZE)?;

        let own = PciBdf::from_requester_id(ivhd.pci_segment_group, ivhd.device_id);
        let function = pci::Function {
            segment: own.segment,
            bus: own.bus,
            device: own.device,
            function: own.function,
        };
        let mut header = [0u8; 4];
        let header = (pci::read(function, u32::from(ivhd.capability_offset), &mut header) == 4)
            .then(|| u32::from_le_bytes(header))
            .filter(|&header| amdvi::cap_header_valid(header));
        // Unread, the unit is taken to have the costlier behaviour and
        // not to have the optional register.
        let caches_not_present = header.is_none_or(|header| (header & CAP_NP_CACHE) != 0);
        let efr_present = efr && header.is_some_and(|header| (header & CAP_EFR_SUP) != 0);
        let efr_val = if efr_present {
            mmio.mmio().read64(REG_EXT_FEATURES)
        } else {
            0
        };
        let invalidate_all = (efr_val & EFR_IA_SUP) != 0;
        let ga_sup = (efr_val & EFR_GA_SUP) != 0;
        let xt_sup = (efr_val & EFR_XT_SUP) != 0;

        let mut control = CTRL_COHERENT;
        for (flag, bit) in [
            (ivrs::IVHD_FLAG_HT_TUN_EN, CTRL_HT_TUN_EN),
            (ivrs::IVHD_FLAG_PASS_PW, CTRL_PASS_PW),
            (ivrs::IVHD_FLAG_RES_PASS_PW, CTRL_RES_PASS_PW),
            (ivrs::IVHD_FLAG_ISOC, CTRL_ISOC),
        ] {
            if (ivhd.flags & flag) != 0 {
                control |= bit;
            }
        }

        let pages = amdvi::dev_tab_pages(max_source);
        let mut ranges = Vec::new();
        let mut specials = Vec::new();
        for range in ivhd.ranges() {
            ranges.try_reserve(1).ok()?;
            ranges.push(range);
        }
        for special in ivhd.special_devices() {
            specials.try_reserve(1).ok()?;
            specials.push(special);
        }
        Some(Self {
            segment: ivhd.pci_segment_group,
            base_address: ivhd.base_address,
            ranges,
            specials,
            mmio,
            control,
            invalidate_all,
            ga_sup,
            xt_sup,
            caches_not_present,
            remap_interrupts: false,
            x2apic_ir: false,
            watchdog: UnitWatchdog::new(),
            device_table: OwnedFrames::alloc(pages)?,
            device_entries: pages * (PAGE_SIZE / (DTE_WORDS * 8)),
            commands: OwnedFrame::alloc()?,
            command_tail: 0,
            wait: OwnedFrame::alloc()?,
            wait_value: 0,
            events: OwnedFrame::alloc()?,
            sources: BTreeMap::new(),
        })
    }

    /// The range of the `IVHD` that describes `device_id`: the narrowest.
    fn range_of(&self, device_id: u16) -> Option<DeviceRange> {
        self.ranges
            .iter()
            .filter(|range| range.contains(device_id))
            .min_by_key(|range| range.last.abs_diff(range.first))
            .copied()
    }

    /// The source `bdf`'s requests arrive under, if this unit serves it.
    fn source_of(&self, bdf: PciBdf) -> Option<u16> {
        if bdf.segment != self.segment {
            return None;
        }
        let device_id = bdf.requester_id();
        let source = self.range_of(device_id)?.source_id(device_id);
        (usize::from(source) < self.device_entries).then_some(source)
    }

    /// Firmware's `DTE setting` for `source`, from every entry naming it.
    fn setting_of(&self, source: u16) -> u8 {
        ivrs::dte_setting_for(&self.ranges, &self.specials, source)
    }

    fn io_apic_source(&self, io_apic_id: u8) -> Option<u16> {
        self.specials
            .iter()
            .find(|s| s.variety == ivrs::SPECIAL_IOAPIC && s.handle == io_apic_id)
            .map(|s| s.device_id)
            .filter(|&source| usize::from(source) < self.device_entries)
    }

    /// The device table entry `source` should have now.
    fn entry_of(&self, source: u16) -> Dte {
        let state = self.sources.get(&source);
        let interrupts = match state.and_then(|s| s.interrupts.as_ref()) {
            _ if !self.remap_interrupts => DteInterrupts::Forward,
            Some(table) => DteInterrupts::Remap {
                table_pa: table.pa().raw(),
            },
            None => DteInterrupts::Abort,
        };
        Dte {
            translation: state.and_then(|s| s.translation),
            interrupts,
            setting: self.setting_of(source),
        }
    }

    /// Write `source`'s device table entry. The unit may read it between
    /// two of the words, so they go in the order that never pairs a page
    /// table with another domain's identifier: the first word, which
    /// grants access, last when granting and first when taking away.
    fn write_entry(&mut self, source: u16) {
        let entry = self.entry_of(source);
        let words = entry.encode();
        let base = usize::from(source) * DTE_WORDS;
        let order: [usize; DTE_WORDS] = if entry.translation.is_some() {
            [1, 2, 3, 0]
        } else {
            [0, 1, 2, 3]
        };
        for word in order {
            self.device_table.write_u64(base + word, words[word]);
        }
    }

    /// Send `commands`, then a `COMPLETION_WAIT`, and wait for its store.
    /// At most [`BATCH`] commands.
    fn submit(&mut self, commands: &[Command]) -> bool {
        self.wait_value += 1;
        let wait = amdvi::cmd_completion_wait(self.wait.pa().raw(), self.wait_value);
        for command in commands.iter().take(BATCH).chain(core::iter::once(&wait)) {
            let slot = self.command_tail * RING_ENTRY_WORDS;
            self.commands.write_u64(slot, command[0]);
            self.commands.write_u64(slot + 1, command[1]);
            self.command_tail = (self.command_tail + 1) % RING_ENTRIES;
        }
        crate::arch::store_barrier();
        let mmio = self.mmio.mmio();
        mmio.write64(REG_CMD_BUF_TAIL, amdvi::ring_pointer(self.command_tail));
        let (wait, wanted) = (&self.wait, self.wait_value);
        if spin_until(ANSWER_MICROS, || wait.read_u64(0) == wanted) {
            return true;
        }
        kprintln!(
            "iommu: AMD-Vi command wait timed out (status={:#x})",
            mmio.read64(REG_STATUS)
        );
        false
    }

    /// [`Self::submit`] on a running unit, for commands that make it forget
    /// what NK has just taken away. The caller goes on to free a table or
    /// hand an address to someone else, so a unit that does not answer
    /// stops the machine: it may still be translating with what it cached.
    fn forget(&mut self, commands: &[Command]) {
        let outcome = WaitResult::from_bool(self.submit(commands));
        if let Err(StallAction::BugcheckRunning) = self.watchdog.on_wait(outcome) {
            crate::debug::bugcheck(format_args!(
                "AMD-Vi unit @{:#x} stopped taking commands",
                self.base_address
            ));
        }
    }

    /// Write `source`'s device table entry and have the unit forget the
    /// old one, with whatever `also` forgets.
    fn update_entry(&mut self, source: u16, also: Command) {
        self.write_entry(source);
        self.forget(&[amdvi::cmd_invalidate_devtab_entry(source), also]);
    }

    /// Have the unit forget every cached translation of `domain_id`.
    fn invalidate_domain(&mut self, domain_id: u16) {
        self.forget(&[amdvi::cmd_invalidate_domain_pages(domain_id)]);
    }

    fn wait_status(&self, bit: u64, set: bool) -> bool {
        let mmio = self.mmio.mmio();
        spin_until(ANSWER_MICROS, || {
            ((mmio.read64(REG_STATUS) & bit) != 0) == set
        })
    }

    /// Start the unit: every source blocked, then the unit, its event log
    /// and its command buffer enabled in that order, since the log and the
    /// buffer start when their enable is set on an enabled unit.
    fn enable(&mut self) -> bool {
        // Firmware may have left the unit running on tables of its own.
        self.mmio.mmio().write64(REG_CONTROL, self.control);
        if !self.wait_status(STATUS_CMD_BUF_RUN | STATUS_EVENT_LOG_RUN, false) {
            return false;
        }
        for source in 0..self.device_entries {
            if let Ok(source) = u16::try_from(source) {
                self.write_entry(source);
            }
        }
        let mmio = self.mmio.mmio();
        let pages = self.device_entries / (PAGE_SIZE / (DTE_WORDS * 8));
        let (Some(device_table), Some(commands), Some(events)) = (
            amdvi::dev_tab_base(self.device_table.pa().raw(), pages),
            amdvi::ring_base(self.commands.pa().raw()),
            amdvi::ring_base(self.events.pa().raw()),
        ) else {
            return false;
        };
        // No exclusion range: one firmware left on would let devices reach
        // it untranslated, blocked or not. Memory firmware needs a device
        // to keep reaching (`IVMD`) is mapped in the device's domain.
        mmio.write64(REG_EXCLUSION_BASE, 0);
        mmio.write64(REG_EXCLUSION_LIMIT, 0);
        mmio.write64(REG_DEV_TAB_BASE, device_table);
        mmio.write64(REG_CMD_BUF_BASE, commands);
        mmio.write64(REG_CMD_BUF_HEAD, 0);
        mmio.write64(REG_CMD_BUF_TAIL, 0);
        mmio.write64(REG_EVT_LOG_BASE, events);
        mmio.write64(REG_EVT_LOG_HEAD, 0);
        mmio.write64(REG_EVT_LOG_TAIL, 0);
        crate::arch::store_barrier();
        // Program `GAEn | XTEn` before enabling the IOMMU so hardware fetches
        // 128-bit GA/x2APIC IRTEs from the first interrupt.
        if self.x2apic_ir {
            self.control |= CTRL_GA_EN | CTRL_XT_EN;
            mmio.write64(REG_CONTROL, self.control);
        }
        for bit in [CTRL_IOMMU_EN, CTRL_EVENT_LOG_EN, CTRL_CMD_BUF_EN] {
            self.control |= bit;
            mmio.write64(REG_CONTROL, self.control);
        }
        let wait_ok = self.wait_status(STATUS_CMD_BUF_RUN, true)
            && self.wait_status(STATUS_EVENT_LOG_RUN, true);
        if self
            .watchdog
            .on_wait(WaitResult::from_bool(wait_ok))
            .is_err()
        {
            return false;
        }
        // Nothing the unit cached under firmware's tables may outlive them.
        if self.invalidate_all {
            let inv_ok = self.submit(&[amdvi::cmd_invalidate_all()]);
            return self.watchdog.on_wait(WaitResult::from_bool(inv_ok)).is_ok();
        }
        // Without that command: each source's entry and interrupt table,
        // and the translations of the domain a blocked entry names. Those of
        // any other domain go when a device is first put in it.
        let mut batch: Vec<Command> = Vec::new();
        if batch.try_reserve_exact(BATCH).is_err() {
            return false;
        }
        let stale = (0..self.device_entries)
            .filter_map(|source| u16::try_from(source).ok())
            .flat_map(|source| {
                [
                    amdvi::cmd_invalidate_devtab_entry(source),
                    amdvi::cmd_invalidate_interrupt_table(source),
                ]
            })
            .chain(core::iter::once(amdvi::cmd_invalidate_domain_pages(
                BLOCKED_DOMAIN,
            )));
        for command in stale {
            if batch.len() == BATCH {
                let batch_ok = self.submit(&batch);
                if self
                    .watchdog
                    .on_wait(WaitResult::from_bool(batch_ok))
                    .is_err()
                {
                    return false;
                }
                batch.clear();
            }
            batch.push(command);
        }
        let tail_ok = self.submit(&batch);
        self.watchdog
            .on_wait(WaitResult::from_bool(tail_ok))
            .is_ok()
    }

    /// Start the event log again after it overflowed, which stops it.
    fn restart_event_log(&mut self) {
        let mmio = self.mmio.mmio();
        let _ = self.wait_status(STATUS_EVENT_LOG_RUN, false);
        mmio.write64(REG_CONTROL, self.control & !CTRL_EVENT_LOG_EN);
        mmio.write64(REG_STATUS, STATUS_EVENT_OVERFLOW);
        mmio.write64(REG_CONTROL, self.control);
    }

    fn drain_events(&mut self, unit: usize, out: &mut Vec<HwFault>) {
        let mmio = self.mmio.mmio();
        let mut head = amdvi::ring_index(mmio.read64(REG_EVT_LOG_HEAD));
        let tail = amdvi::ring_index(mmio.read64(REG_EVT_LOG_TAIL));
        while head != tail {
            let slot = head * RING_ENTRY_WORDS;
            let event = Event::decode([self.events.read_u64(slot), self.events.read_u64(slot + 1)]);
            if out.try_reserve(1).is_ok() {
                out.push(HwFault {
                    unit,
                    source_id: u32::from(event.device_id),
                    is_read: !event.write && !event.interrupt,
                    reason: event.code,
                    address: event.address,
                });
            }
            head = (head + 1) % RING_ENTRIES;
        }
        mmio.write64(REG_EVT_LOG_HEAD, amdvi::ring_pointer(head));
        let status = mmio.read64(REG_STATUS);
        if (status & STATUS_EVENT_LOG_INT) != 0 {
            mmio.write64(REG_STATUS, STATUS_EVENT_LOG_INT);
        }
        if (status & STATUS_EVENT_OVERFLOW) != 0 {
            self.restart_event_log();
        }
    }

    /// Give `source` an interrupt remapping table during startup (abandoning
    /// cleanly instead of bugchecking if the unit stalls).
    fn interrupt_table_starting(&mut self, source: u16) -> bool {
        if self
            .sources
            .get(&source)
            .is_some_and(|s| s.interrupts.is_some())
        {
            return true;
        }
        let Some(table) = OwnedFrame::alloc() else {
            return false;
        };
        self.sources.entry(source).or_default().interrupts = Some(table);
        self.write_entry(source);
        let ok = self.submit(&[
            amdvi::cmd_invalidate_devtab_entry(source),
            amdvi::cmd_invalidate_interrupt_table(source),
        ]);
        self.watchdog.on_wait(WaitResult::from_bool(ok)).is_ok()
    }

    /// Give `source` an interrupt remapping table on a running unit, if it has none.
    fn interrupt_table(&mut self, source: u16) -> bool {
        if self
            .sources
            .get(&source)
            .is_some_and(|s| s.interrupts.is_some())
        {
            return true;
        }
        let Some(table) = OwnedFrame::alloc() else {
            return false;
        };
        self.sources.entry(source).or_default().interrupts = Some(table);
        self.update_entry(source, amdvi::cmd_invalidate_interrupt_table(source));
        true
    }

    /// Set entry `index` of `source`'s interrupt remapping table (`Some((vec,
    /// dest))` to program, `None` to clear). Uses tear-free 128-bit writes
    /// when `x2apic_ir` (`GAEn | XTEn`) is active and 32-bit writes otherwise.
    fn set_interrupt(&mut self, source: u16, index: u8, mapping: Option<(u8, u32)>) {
        let x2apic_ir = self.x2apic_ir;
        let Some(table) = self
            .sources
            .get_mut(&source)
            .and_then(|s| s.interrupts.as_mut())
        else {
            return;
        };
        if x2apic_ir {
            let word = amdvi::irte_ga_word(index);
            match mapping {
                Some((vector, dest)) => {
                    let entry = amdvi::irte_ga(vector, dest);
                    // Publish high qword (vector + upper dest bits) before setting RemapEn=1.
                    table.write_u64(word + 1, entry[1]);
                    crate::arch::store_barrier();
                    table.write_u64(word, entry[0]);
                }
                None => {
                    // Clear RemapEn=0 before zeroing the high qword.
                    table.write_u64(word, IRTE_GA_ABSENT[0]);
                    crate::arch::store_barrier();
                    table.write_u64(word + 1, IRTE_GA_ABSENT[1]);
                }
            }
        } else {
            let entry = match mapping {
                Some((vector, dest)) => {
                    let Ok(dest8) = u8::try_from(dest) else {
                        return;
                    };
                    amdvi::irte(vector, dest8)
                }
                None => IRTE_ABSENT,
            };
            let word = amdvi::irte_word(index);
            table.write_u64(word, amdvi::irte_store(table.read_u64(word), index, entry));
        }
        self.forget(&[amdvi::cmd_invalidate_interrupt_table(source)]);
    }
}

struct Domain {
    /// The identifier the units cache its translations under.
    id: u16,
    root_pa: u64,
    tables: FrameTablePool,
    /// Devices attached: the unit, the device, the source its requests carry.
    attached: Vec<(usize, PciBdf, u16)>,
}

/// The interrupts NK has remapped: for each handle, the unit, the source
/// and the entry of the source's table. Nothing here allocates once built:
/// a handle is taken and given back under the interrupt routing lock, which
/// is inner to the memory locks.
struct Remapping {
    allocator: IrteAllocator,
    entries: Vec<Option<(usize, u16, u8)>>,
    x2apic_ir: bool,
}

/// Active AMD-Vi state across all `IVHD` units.
pub(crate) struct HwIommu {
    units: Vec<Unit>,
    reserved: Vec<ReservedRegion>,
    domains: BTreeMap<u32, Domain>,
    next_domain_handle: u32,
    next_domain_id: u16,
    remapping: Option<Remapping>,
}

/// The devices `ivmd` is for, as the HAL names them: whole buses as bus
/// ranges and the rest function by function.
fn reserved_region(ivmd: &Ivmd) -> Option<ReservedRegion> {
    let mut bdfs = Vec::new();
    let mut bus_ranges = Vec::new();
    let last = u32::from(ivmd.last_device_id);
    let mut next = u32::from(ivmd.first_device_id);
    while next <= last {
        let bdf = PciBdf::from_requester_id(ivmd.pci_segment_group, u16::try_from(next).ok()?);
        let whole_buses = (last + 1 - next) >> 8;
        if bdf.devfn() == 0 && whole_buses != 0 {
            let last_bus = bdf.bus.checked_add(u8::try_from(whole_buses - 1).ok()?)?;
            bus_ranges.try_reserve(1).ok()?;
            bus_ranges.push((bdf.bus, last_bus));
            next += whole_buses << 8;
        } else {
            bdfs.try_reserve(1).ok()?;
            bdfs.push(bdf);
            next += 1;
        }
    }
    Some(ReservedRegion {
        segment: ivmd.pci_segment_group,
        base: ivmd.start_address,
        limit: ivmd.limit,
        bdfs,
        bus_ranges,
    })
}

impl HwIommu {
    /// Probe ACPI `IVRS`, start every unit with all of its sources
    /// blocked, and return `Some(Self)` if one is running.
    pub(crate) fn init() -> Option<Self> {
        let raw = platform::acpi_table(b"IVRS", None, None)?;
        let ivrs = parse_ivrs(&raw)?;

        // Memory firmware needs a device to keep seeing at its own address.
        // A block that asks for no mapping constrains nothing NK does: NK
        // maps only what a driver hands it.
        let mut reserved = Vec::new();
        for ivmd in ivrs.ivmds().filter(Ivmd::identity_mapped) {
            reserved.try_reserve(1).ok()?;
            reserved.push(reserved_region(&ivmd)?);
        }

        let unnamed = platform::get()
            .controllers
            .io_apics()
            .iter()
            .find(|io| !ivrs.names_io_apic(io.id));
        if let Some(io) = unnamed {
            kprintln!(
                "iommu: the IVRS names no source for I/O APIC {}; interrupts are not remapped",
                io.id
            );
        }
        let mut units = Vec::new();
        for ivhd in ivrs.units() {
            let Some(unit) = Unit::new(&ivhd, ivrs.efr_supported()) else {
                kprintln!(
                    "iommu: AMD-Vi unit @{:#x} could not be set up",
                    ivhd.base_address
                );
                return None;
            };
            units.try_reserve(1).ok()?;
            units.push(unit);
        }
        if units.is_empty() {
            return None;
        }
        let has_high_apic = platform::get().cpus().iter().any(|cpu| cpu.hw_id >= 255);
        let use_x2apic_ir = super::apic::is_x2apic() && units.iter().all(|u| u.ga_sup && u.xt_sup);
        let remap_interrupts = unnamed.is_none() && (use_x2apic_ir || !has_high_apic);
        for unit in &mut units {
            unit.remap_interrupts = remap_interrupts;
            unit.x2apic_ir = remap_interrupts && use_x2apic_ir;
        }

        // Start every unit (including pre-allocating I/O APIC interrupt tables
        // while still in the `Starting` phase so any startup stall abandons
        // and rolls back all units cleanly instead of bugchecking).
        let started = start_all_units(
            &mut units,
            |index, unit| {
                if !unit.enable() {
                    kprintln!("iommu: AMD-Vi unit {index} did not start");
                    return false;
                }
                if unit.remap_interrupts {
                    let io_apics: Vec<u16> = unit
                        .specials
                        .iter()
                        .filter(|s| s.variety == ivrs::SPECIAL_IOAPIC)
                        .map(|s| s.device_id)
                        .collect();
                    for source in io_apics {
                        if usize::from(source) < unit.device_entries
                            && !unit.interrupt_table_starting(source)
                        {
                            kprintln!(
                                "iommu: AMD-Vi unit {index} failed I/O APIC interrupt table setup"
                            );
                            return false;
                        }
                    }
                }
                true
            },
            |_index, unit| {
                unit.disable();
                unit.watchdog.mark_abandoned();
            },
        );
        if started.is_err() {
            return None;
        }
        let remapping = if remap_interrupts {
            let allocator = IrteAllocator::new();
            let mut entries = Vec::new();
            entries.try_reserve_exact(allocator.capacity()).ok()?;
            entries.resize(allocator.capacity(), None);
            Some(Remapping {
                allocator,
                entries,
                x2apic_ir: use_x2apic_ir,
            })
        } else {
            None
        };
        for unit in &mut units {
            unit.watchdog.mark_running();
        }
        Some(Self {
            units,
            reserved,
            domains: BTreeMap::new(),
            next_domain_handle: 1,
            next_domain_id: 1,
            remapping,
        })
    }

    pub(crate) fn backend_name(&self) -> &'static str {
        "AMD-Vi"
    }

    pub(crate) fn unit_count(&self) -> usize {
        self.units.len()
    }

    pub(crate) fn reserved_regions(&self) -> &[ReservedRegion] {
        &self.reserved
    }

    pub(crate) fn max_iova_exclusive(&self) -> u64 {
        amdvi::MAX_IOVA
    }

    fn source_of(&self, bdf: PciBdf) -> Option<(usize, u16)> {
        self.units
            .iter()
            .enumerate()
            .find_map(|(index, unit)| Some((index, unit.source_of(bdf)?)))
    }

    pub(crate) fn covers_bdf(&self, bdf: PciBdf) -> bool {
        self.source_of(bdf).is_some()
    }

    pub(crate) fn mapping_group(&self, bdf: PciBdf) -> Option<MappingGroup> {
        self.source_of(bdf).map(|(unit, source)| MappingGroup {
            unit,
            id: u32::from(source),
        })
    }

    pub(crate) fn input_mapping_id(&self, bdf: PciBdf) -> Option<u32> {
        self.mapping_group(bdf).map(|g| g.id)
    }

    /// A domain identifier no domain has. 0 is what blocked entries carry.
    fn alloc_domain_id(&mut self) -> Option<u16> {
        for _ in 1..=u16::MAX {
            let candidate = self.next_domain_id;
            self.next_domain_id = candidate.checked_add(1).unwrap_or(1);
            if !self.domains.values().any(|d| d.id == candidate) {
                return Some(candidate);
            }
        }
        None
    }

    pub(crate) fn create_domain(&mut self) -> Option<HwDomainId> {
        let id = self.alloc_domain_id()?;
        let mut tables = FrameTablePool::new_with_sync(None);
        let root_pa = tables.alloc_table()?;
        let handle = self.next_domain_handle;
        self.next_domain_handle = handle.checked_add(1)?;
        self.domains.insert(
            handle,
            Domain {
                id,
                root_pa,
                tables,
                attached: Vec::new(),
            },
        );
        Some(HwDomainId(handle))
    }

    pub(crate) fn destroy_domain(&mut self, domain: HwDomainId) {
        let attached = self
            .domains
            .get(&domain.0)
            .map(|d| {
                d.attached
                    .iter()
                    .map(|&(_, bdf, _)| bdf)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        for bdf in attached {
            self.detach_bdf(bdf);
        }
        if let Some(mut dom) = self.domains.remove(&domain.0) {
            amdvi::pt_free_all(&mut dom.tables, dom.root_pa);
        }
    }

    pub(crate) fn attach_bdf(&mut self, bdf: PciBdf, domain: HwDomainId) -> bool {
        let Some((unit_index, source)) = self.source_of(bdf) else {
            return false;
        };
        // Devices that share a source share its device table entry, so
        // they can only be in one domain together.
        let shared_elsewhere = self.domains.iter().any(|(&handle, dom)| {
            handle != domain.0
                && dom
                    .attached
                    .iter()
                    .any(|&(u, other, s)| u == unit_index && s == source && other != bdf)
        });
        let Some(dom) = self.domains.get_mut(&domain.0) else {
            return false;
        };
        if shared_elsewhere || dom.attached.try_reserve(1).is_err() {
            return false;
        }
        let translation = (dom.root_pa, dom.id);
        let unit = &mut self.units[unit_index];
        if unit.sources.get(&source).and_then(|s| s.translation) == Some(translation) {
            // Already there, on its own or through a device sharing the source.
            if !dom.attached.iter().any(|&(_, other, _)| other == bdf) {
                dom.attached.push((unit_index, bdf, source));
            }
            return true;
        }
        self.detach_bdf(bdf);
        let unit = &mut self.units[unit_index];
        // Before the entry names the domain: nothing this unit cached under
        // the domain's number, under firmware's tables or an earlier
        // domain's, may be there for the device to use.
        unit.invalidate_domain(translation.1);
        unit.sources.entry(source).or_default().translation = Some(translation);
        unit.update_entry(source, amdvi::cmd_invalidate_domain_pages(translation.1));
        if let Some(dom) = self.domains.get_mut(&domain.0) {
            dom.attached.push((unit_index, bdf, source));
        }
        true
    }

    pub(crate) fn detach_bdf(&mut self, bdf: PciBdf) {
        let mut found = None;
        for dom in self.domains.values_mut() {
            if let Some(position) = dom.attached.iter().position(|&(_, other, _)| other == bdf) {
                let (unit_index, _, source) = dom.attached.remove(position);
                let shared = dom
                    .attached
                    .iter()
                    .any(|&(u, _, s)| u == unit_index && s == source);
                found = Some((unit_index, source, dom.id, shared));
                break;
            }
        }
        let Some((unit_index, source, domain_id, false)) = found else {
            return;
        };
        let unit = &mut self.units[unit_index];
        if let Some(state) = unit.sources.get_mut(&source) {
            state.translation = None;
        }
        unit.update_entry(source, amdvi::cmd_invalidate_domain_pages(domain_id));
    }

    pub(crate) fn lookup_page(&self, domain: HwDomainId, iova: u64) -> Option<Pa> {
        let dom = self.domains.get(&domain.0)?;
        amdvi::pt_lookup_4k(&dom.tables, dom.root_pa, iova).map(Pa::new)
    }

    pub(crate) fn map_page(
        &mut self,
        domain: HwDomainId,
        iova: u64,
        pa: Pa,
        read: bool,
        write: bool,
    ) -> Result<(), IommuMapError> {
        let dom = self
            .domains
            .get_mut(&domain.0)
            .ok_or(IommuMapError::OutOfRange)?;
        amdvi::pt_map_4k(&mut dom.tables, dom.root_pa, iova, pa.raw(), read, write)?;
        let id = dom.id;
        for unit in &mut self.units {
            if unit.caches_not_present {
                unit.invalidate_domain(id);
            }
        }
        Ok(())
    }

    pub(crate) fn unmap_page(&mut self, domain: HwDomainId, iova: u64) -> Option<Pa> {
        let dom = self.domains.get_mut(&domain.0)?;
        amdvi::pt_unmap_4k(&mut dom.tables, dom.root_pa, iova).map(Pa::new)
    }

    /// Have the units with a device in `domain` forget its translations.
    /// A unit with none has forgotten them: a device leaving takes them.
    pub(crate) fn flush_domain(&mut self, domain: HwDomainId) {
        let Some(dom) = self.domains.get(&domain.0) else {
            return;
        };
        let id = dom.id;
        for (index, unit) in self.units.iter_mut().enumerate() {
            if dom.attached.iter().any(|&(u, _, _)| u == index) {
                unit.invalidate_domain(id);
            }
        }
    }

    pub(crate) fn drain_faults(&mut self, out: &mut Vec<HwFault>) {
        for (index, unit) in self.units.iter_mut().enumerate() {
            unit.drain_events(index, out);
        }
    }

    // --- Interrupt remapping ---

    pub(crate) fn ir_active(&self) -> bool {
        self.remapping.is_some()
    }

    /// False: a remapped interrupt is requested by the same message as an
    /// unremapped one, since a table's entry for a vector is the one the
    /// vector numbers.
    pub(crate) fn ir_uses_remappable_format(&self) -> bool {
        false
    }

    /// The shared status, in AMD-Vi's terms: `ires` is every unit enabled,
    /// which is when a device table entry's interrupt fields are obeyed;
    /// `qies` is every command buffer running; `cfis` is false, since no
    /// entry forwards interrupts unremapped.
    pub(crate) fn ir_status(&self) -> Option<IrStatus> {
        let remapping = self.remapping.as_ref()?;
        let all = |register: usize, bit: u64| {
            self.units
                .iter()
                .all(|u| (u.mmio.mmio().read64(register) & bit) != 0)
        };
        let ioapic_count = self
            .units
            .iter()
            .flat_map(|u| u.specials.iter())
            .filter(|s| s.variety == ivrs::SPECIAL_IOAPIC)
            .count();
        Some(IrStatus {
            ires: all(REG_CONTROL, CTRL_IOMMU_EN),
            qies: all(REG_STATUS, STATUS_CMD_BUF_RUN),
            cfis: false,
            eime: remapping.x2apic_ir && all(REG_CONTROL, CTRL_GA_EN | CTRL_XT_EN),
            active_irtes: remapping.allocator.allocated_count(),
            total_irtes: remapping.allocator.capacity(),
            ioapic_count,
        })
    }

    /// Give `bdf` its interrupt remapping table, so that remapping one of
    /// its interrupts later allocates nothing.
    pub(crate) fn ir_prepare(&mut self, bdf: PciBdf) {
        if self.remapping.is_some()
            && let Some((unit_index, source)) = self.source_of(bdf)
        {
            let _ = self.units[unit_index].interrupt_table(source);
        }
    }

    /// Remap `count` vectors from `first_vector` for `source` of unit
    /// `unit_index`, all to `dest_apic_id`. The handles are consecutive.
    /// The source must have its table already.
    fn remap(
        &mut self,
        unit_index: usize,
        source: u16,
        first_vector: u8,
        count: usize,
        dest_apic_id: u32,
    ) -> Option<u16> {
        if count == 0 || usize::from(first_vector) + count > IRT_ENTRIES {
            return None;
        }
        let remapping = self.remapping.as_mut()?;
        if !remapping.x2apic_ir && u8::try_from(dest_apic_id).is_err() {
            return None;
        }
        // One entry cannot serve two handles.
        let taken = remapping.entries.iter().flatten().any(|&(u, s, index)| {
            u == unit_index && s == source && usize::from(index.wrapping_sub(first_vector)) < count
        });
        let unit = self.units.get_mut(unit_index)?;
        let has_table = unit
            .sources
            .get(&source)
            .is_some_and(|s| s.interrupts.is_some());
        if taken || !has_table {
            return None;
        }
        let base = remapping.allocator.alloc_contiguous(count)?;
        for (handle, vector) in (base..).zip(first_vector..=u8::MAX).take(count) {
            *remapping.entries.get_mut(usize::from(handle))? = Some((unit_index, source, vector));
            unit.set_interrupt(source, vector, Some((vector, dest_apic_id)));
        }
        Some(base)
    }

    pub(crate) fn ir_alloc_ioapic(
        &mut self,
        ioapic_id: u8,
        vector: u8,
        dest_apic_id: u32,
        _level_triggered: bool,
    ) -> Option<u16> {
        let (unit_index, source) = self
            .units
            .iter()
            .enumerate()
            .find_map(|(index, unit)| Some((index, unit.io_apic_source(ioapic_id)?)))?;
        self.remap(unit_index, source, vector, 1, dest_apic_id)
    }

    /// `None` without `bdf`: there is no table for a source NK cannot name.
    pub(crate) fn ir_alloc_msi(
        &mut self,
        bdf: Option<PciBdf>,
        vector: u8,
        dest_apic_id: u32,
    ) -> Option<u16> {
        self.ir_alloc_msi_block(bdf, vector, 1, dest_apic_id)
    }

    pub(crate) fn ir_alloc_msi_block(
        &mut self,
        bdf: Option<PciBdf>,
        first_vector: u8,
        count: usize,
        dest_apic_id: u32,
    ) -> Option<u16> {
        let (unit_index, source) = self.source_of(bdf?)?;
        self.remap(unit_index, source, first_vector, count, dest_apic_id)
    }

    pub(crate) fn ir_free(&mut self, handle: u16) {
        let Some(remapping) = self.remapping.as_mut() else {
            return;
        };
        let Some((unit_index, source, index)) = remapping
            .entries
            .get_mut(usize::from(handle))
            .and_then(Option::take)
        else {
            return;
        };
        let _ = remapping.allocator.free(handle);
        if let Some(unit) = self.units.get_mut(unit_index) {
            unit.set_interrupt(source, index, None);
        }
    }
}
