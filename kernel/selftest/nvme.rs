//! Microsoft's inbox NVMe stack (`stornvme.sys` on `storport.sys`) on QEMU's
//! PCIe NVMe controller, proving device ancestry through ACPI/PCI, GPT volume
//! discovery (`partmgr`/`volmgr`/`mountmgr`), and FAT32 read + writeback
//! (`fastfat.sys`) verified offline by the host.

#![deny(unsafe_code)]

use crate::io::service;
use crate::loader;
use crate::pnp::node::{self, State};
use crate::pnp::registry;
use crate::test::{Group, Report};
use nk_bootinfo::BootInfo;

pub(super) static GROUP: Group = Group {
    names: &["nvme.load", "nvme.enumerate", "nvme.fat"],
    run,
    manual: true,
};

pub(super) static BRIDGE_MSIX_GROUP: Group = Group {
    names: &["pci.bridge_msix"],
    run: run_bridge_msix,
    manual: true,
};

pub(super) static GROUPS: &[&Group] = &[&GROUP, &BRIDGE_MSIX_GROUP];

const SCSI_ADAPTER: &str = "{4d36e97b-e325-11ce-bfc1-08002be10318}";
const DISK_DRIVE: &str = "{4d36e967-e325-11ce-bfc1-08002be10318}";

const IMAGES: [&str; 6] = [
    "acpi.sys",
    "pci.sys",
    "storport.sys",
    "stornvme.sys",
    "disk.sys",
    "fastfat.sys",
];

fn load() -> Result<(), &'static str> {
    if !service::running("stornvme") {
        return Err("stornvme service is not running");
    }
    if loader::module_named("stornvme.sys").is_none() {
        return Err("stornvme.sys is not loaded");
    }
    Ok(())
}

/// Confirm that the QEMU NVMe PCI function (`1b36:0010`) started under
/// `ACPI\PNP0A08\0` with `stornvme`, and that a started disk node
/// (`SCSI\Disk&Ven_NVMe...`) is its direct child.
pub(super) fn verify_ancestry() -> Result<(), &'static str> {
    let all: alloc::vec::Vec<_> = node::all().into_iter().filter_map(node::get).collect();
    let nvme = all
        .iter()
        .find(|n| {
            n.instance
                .to_ascii_uppercase()
                .starts_with("PCI\\VEN_1B36&DEV_0010")
        })
        .ok_or("no PCI NVMe controller (1b36:0010) was enumerated")?;
    if nvme.state() != State::Started {
        kprintln!(
            "nvme: controller {} state={:?} problem={}",
            nvme.instance,
            nvme.state(),
            nvme.problem
        );
        return Err("the NVMe controller did not start");
    }
    let parent = node::get(nvme.parent).map(|p| p.instance);
    if parent.as_deref() != Some("ACPI\\PNP0A08\\0") {
        kprintln!("nvme: unexpected parent {parent:?}");
        return Err("the NVMe controller is not under the PCI root bus");
    }
    let key = registry::enum_key(&nvme.instance);
    if registry::string(&key, "Service").as_deref() != Some("stornvme")
        || registry::string(&key, "ClassGUID").as_deref() != Some(SCSI_ADAPTER)
    {
        return Err("the NVMe controller does not have stornvme / SCSIAdapter");
    }

    let disk = all
        .iter()
        .find(|n| {
            n.parent == nvme.pdo() && n.instance.to_ascii_uppercase().starts_with("SCSI\\DISK")
        })
        .ok_or("no disk child was enumerated below the NVMe controller")?;
    if disk.state() != State::Started {
        kprintln!(
            "nvme: disk {} state={:?} problem={}",
            disk.instance,
            disk.state(),
            disk.problem
        );
        return Err("the NVMe disk did not start");
    }
    let dkey = registry::enum_key(&disk.instance);
    if registry::string(&dkey, "Service").as_deref() != Some("disk")
        || registry::string(&dkey, "ClassGUID").as_deref() != Some(DISK_DRIVE)
    {
        return Err("the NVMe disk does not have disk / DiskDrive");
    }
    kprintln!(
        "nvme: verified ancestry {} -> {}",
        nvme.instance,
        disk.instance
    );
    Ok(())
}

/// Read the host's known FAT32 files from C:, then perform the bounded write,
/// overwrite, truncate, flush, rename and delete verified offline by fatdisk.py.
pub(super) fn fat_read_and_write() -> Result<(), &'static str> {
    super::fat::read()?;
    super::fat::write()
}

fn run(r: &mut Report, _: &BootInfo) {
    crate::test::keeps_what_it_started();
    if let Some(absent) = IMAGES.iter().find(|file| loader::boot_file(file).is_none()) {
        r.skip_rest(format_args!("module {absent} not provided"));
        return;
    }
    r.check("nvme.load", load);
    r.check("nvme.enumerate", verify_ancestry);
    r.check("nvme.fat", fat_read_and_write);
}

/// Verify PCIe root-port bridge-window arbitration and multi-queue MSI-X CPU
/// affinity with unmodified `pci.sys` + `stornvme.sys` + `fastfat.sys` on a
/// 4-CPU `q35` topology (`pcie-root-port` -> `nvme`).
fn verify_bridge_and_msix() -> Result<(), &'static str> {
    use crate::hal::interrupt::{self as hal_int, Raw};
    use crate::hal::pci::{self as hal_pci, Function};
    use crate::io::interrupt as io_int;
    use crate::kcore::{kinterrupt, smp, thread};
    use crate::pnp::engine;
    use nk_hal::pci::BridgeWindows;
    use nk_ntabi::io::DEVICE_OBJECT;
    use nk_pnp::assign::Space;

    load()?;

    let all: alloc::vec::Vec<_> = node::all().into_iter().filter_map(node::get).collect();
    let nvme = all
        .iter()
        .find(|n| {
            n.instance
                .to_ascii_uppercase()
                .starts_with("PCI\\VEN_1B36&DEV_0010")
        })
        .ok_or("no PCI NVMe controller (1b36:0010) enumerated behind PCIe root port")?;
    if nvme.state() != State::Started {
        kprintln!(
            "pci-bridge: nvme {} state={:?} problem={}",
            nvme.instance,
            nvme.state(),
            nvme.problem
        );
        return Err("NVMe controller behind PCIe root port did not start");
    }

    // 1. Verify PCIe root port bridge is the direct parent of the NVMe device
    //    and a direct child of ACPI\PNP0A08\0.
    let bridge = node::get(nvme.parent).ok_or("NVMe controller has no parent node")?;
    if !bridge.instance.to_ascii_uppercase().starts_with("PCI\\") {
        kprintln!("pci-bridge: unexpected NVMe parent {}", bridge.instance);
        return Err("NVMe controller is not behind a PCI-to-PCI bridge");
    }
    if bridge.state() != State::Started {
        return Err("PCIe root port bridge is not in Started state");
    }
    let root_bus = node::get(bridge.parent).map(|p| p.instance);
    if root_bus.as_deref() != Some("ACPI\\PNP0A08\\0") {
        kprintln!("pci-bridge: unexpected bridge parent {root_bus:?}");
        return Err("PCIe root port bridge is not under ACPI\\PNP0A08\\0");
    }

    // 2. Decode live Type-1 PCI config space for the root port and confirm its
    //    secondary/subordinate bus and MMIO window match both hardware BAR0 of
    //    the NVMe controller and the PnP manager's arbitrated bridge windows.
    let bridge_dev = ((bridge.address >> 16) & 0x1F) as u8;
    let bridge_fn = (bridge.address & 0x7) as u8;
    let bridge_loc = Function {
        segment: 0,
        bus: 0,
        device: bridge_dev,
        function: bridge_fn,
    };
    let mut cfg = [0u8; 0x34];
    if hal_pci::read(bridge_loc, 0, &mut cfg) != cfg.len() {
        return Err("failed to read PCIe root port Type-1 config header");
    }
    let hw_win = BridgeWindows::parse_type1(&cfg)
        .ok_or("root port config header did not parse as Type-1 PCI bridge")?;
    if hw_win.secondary_bus == 0 || hw_win.subordinate_bus < hw_win.secondary_bus {
        return Err("root port has invalid secondary/subordinate bus range");
    }

    let nvme_dev = ((nvme.address >> 16) & 0x1F) as u8;
    let nvme_fn = (nvme.address & 0x7) as u8;
    let nvme_loc = Function {
        segment: 0,
        bus: hw_win.secondary_bus,
        device: nvme_dev,
        function: nvme_fn,
    };
    let mut nvme_hdr = [0u8; 0x18];
    if hal_pci::read(nvme_loc, 0, &mut nvme_hdr) != nvme_hdr.len() {
        return Err("failed to read downstream NVMe PCI config header on secondary bus");
    }
    let vendor = u16::from_le_bytes([nvme_hdr[0], nvme_hdr[1]]);
    let dev_id = u16::from_le_bytes([nvme_hdr[2], nvme_hdr[3]]);
    if vendor != 0x1B36 || dev_id != 0x0010 {
        return Err("secondary bus device is not the expected QEMU NVMe controller (1b36:0010)");
    }
    let bar0_lo = u32::from_le_bytes(nvme_hdr[0x10..0x14].try_into().unwrap());
    let bar0_hi = if (bar0_lo & 0x6) == 0x4 {
        u32::from_le_bytes(nvme_hdr[0x14..0x18].try_into().unwrap())
    } else {
        0
    };
    let bar0 = (u64::from(bar0_hi) << 32) | u64::from(bar0_lo & !0xF);
    if !hw_win.contains_mmio(bar0, 0x4000) {
        kprintln!(
            "pci-bridge: NVMe BAR0 {bar0:#x} outside hw bridge windows mem={:?} pref={:?}",
            hw_win.mem,
            hw_win.pref_mem
        );
        return Err("NVMe BAR0 is outside the PCIe root port hardware MMIO window");
    }

    let pnp_bridge_ranges = engine::assigned_ranges(bridge.pdo());
    let pnp_nvme_ranges = engine::assigned_ranges(nvme.pdo());
    let nvme_mem = pnp_nvme_ranges
        .iter()
        .find(|r| r.space == Space::Memory)
        .ok_or("NVMe controller has no PnP-arbitrated Memory range")?;
    let in_pnp_bridge = pnp_bridge_ranges
        .iter()
        .any(|w| w.space == Space::Memory && w.start <= nvme_mem.start && nvme_mem.end <= w.end);
    if !in_pnp_bridge {
        return Err("NVMe PnP Memory range is not contained in its parent bridge's PnP window");
    }
    kprintln!(
        "pci-bridge: {} (bus {}..={}) -> {} (BAR0={bar0:#x}, PnP={:#x}..={:#x})",
        bridge.instance,
        hw_win.secondary_bus,
        hw_win.subordinate_bus,
        nvme.instance,
        nvme_mem.start,
        nvme_mem.end,
    );

    // 3. Verify `Raw::MessagesSpread` distributes a multi-vector MSI-X block
    //    across distinct online CPUs with distinct LAPIC destination addresses.
    let online = smp::online_group(0);
    if online.count_ones() < 2 {
        return Err("pci.bridge_msix requires at least 2 online CPUs");
    }
    let spread_count = (online.count_ones().min(4)).next_power_of_two();
    let spread_first = hal_int::translate(Raw::MessagesSpread(spread_count), online)
        .map_err(|_| "Raw::MessagesSpread translation failed")?;
    let mut spread_cpus = 0u64;
    let mut spread_addrs = alloc::vec::Vec::new();
    for i in 0..spread_count {
        let v = spread_first.vector + i;
        let info = hal_int::info(v).ok_or("missing HAL info for spread MSI-X vector")?;
        let msg = hal_int::message(v).ok_or("missing LAPIC message for spread MSI-X vector")?;
        spread_cpus |= 1u64 << info.processor;
        spread_addrs.push(msg.address);
    }
    hal_int::release(spread_first.vector);
    spread_addrs.sort_unstable();
    spread_addrs.dedup();
    if spread_cpus.count_ones() < 2 || spread_addrs.len() < 2 {
        return Err("Raw::MessagesSpread did not target >= 2 distinct CPUs/LAPIC addresses");
    }

    // 4. Verify live unmodified stornvme.sys multi-queue MSI-X vectors target
    //    >= 2 distinct CPUs, and execute FAT32 I/O pinned across CPUs to prove
    //    live hardware MSI-X delivery across >= 2 distinct processors.
    let msgs = io_int::device_messages(nvme.pdo() as *mut DEVICE_OBJECT);
    if msgs.len() < 2 {
        kprintln!(
            "pci-bridge: NVMe only received {} MSI-X message(s)",
            msgs.len()
        );
        return Err("NVMe did not receive >= 2 MSI-X vectors");
    }
    let mut target_cpus = 0u64;
    let mut msg_addrs = alloc::vec::Vec::new();
    for m in &msgs {
        target_cpus |= m.translated.affinity;
        let wire = hal_int::message(m.translated.vector)
            .ok_or("missing LAPIC message for NVMe MSI-X vector")?;
        msg_addrs.push(wire.address);
    }
    msg_addrs.sort_unstable();
    msg_addrs.dedup();
    if target_cpus.count_ones() < 2 || msg_addrs.len() < 2 {
        kprintln!(
            "pci-bridge: NVMe MSI-X vectors={} target_cpus={target_cpus:#x} distinct_addrs={}",
            msgs.len(),
            msg_addrs.len()
        );
        return Err("NVMe MSI-X vectors did not spread across >= 2 distinct CPUs");
    }

    // Drive real FAT32 I/O while pinning the caller thread onto each CPU that
    // owns an NVMe MSI-X queue so stornvme dispatches submissions on multiple
    // per-CPU queues, then perform the standard host-verified FAT32 writeback.
    for cpu in 0..64u32 {
        if (target_cpus & (1u64 << cpu)) != 0 {
            thread::KeSetSystemAffinityThread((1u64 << cpu) as usize);
            super::fat::read()?;
        }
    }
    thread::KeSetSystemAffinityThread(online as usize);
    super::fat::write()?;

    let mut delivered_cpus = 0u64;
    let mut total_irqs = 0u32;
    for m in &msgs {
        let (_, calls) = kinterrupt::served(m.translated.vector);
        let cpus = kinterrupt::delivered_cpus(m.translated.vector);
        total_irqs = total_irqs.wrapping_add(calls);
        delivered_cpus |= cpus;
        if cpus != 0 && (cpus & !m.translated.affinity) != 0 {
            kprintln!(
                "pci-bridge: vector {:#x} delivered on {cpus:#x} outside affinity {:#x}",
                m.translated.vector,
                m.translated.affinity
            );
            return Err("MSI-X interrupt delivered outside its programmed target CPU");
        }
    }
    kprintln!(
        "pci-bridge: NVMe MSI-X vectors={} target_cpus={target_cpus:#x} delivered_cpus={delivered_cpus:#x} total_irqs={total_irqs}",
        msgs.len(),
    );
    if delivered_cpus.count_ones() < 2 {
        return Err("live NVMe MSI-X interrupts were not delivered on >= 2 distinct CPUs");
    }
    Ok(())
}

fn run_bridge_msix(r: &mut Report, _: &BootInfo) {
    crate::test::keeps_what_it_started();
    if let Some(absent) = IMAGES.iter().find(|file| loader::boot_file(file).is_none()) {
        r.skip_rest(format_args!("module {absent} not provided"));
        return;
    }
    r.check("pci.bridge_msix", verify_bridge_and_msix);
}
