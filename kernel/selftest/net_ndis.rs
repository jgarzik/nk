//! Stage 1 networking proof: Microsoft's inbox NDIS 6.x wrapper (`ndis.sys`),
//! NetIO subsystem (`netio.sys`), and Intel PRO/1000 MT NDIS 6.0 miniport
//! (`e1g6032e.sys`) on QEMU's `e1000` NIC (`PCI\VEN_8086&DEV_100E`).

use crate::io::service;
use crate::ldr;
use crate::test::{Group, Report};
use nk_bootinfo::BootInfo;

pub static GROUP: Group = Group {
    names: &["net.ndis.boot"],
    run,
    manual: true,
};

pub static GROUPS: &[&Group] = &[&GROUP];

const ADAPTER_DEVICE: &str = "\\Device\\{ABC39EBC-8142-44AA-B2F9-130DBA598B65}";

fn exists(name: &str) -> bool {
    let wide: alloc::vec::Vec<u16> = name.encode_utf16().collect();
    crate::ob::lookup(None, &wide).is_ok_and(|(_, rest)| rest.is_empty())
}

fn run(r: &mut Report, _: &BootInfo) {
    if ["ndis.sys", "netio.sys", "e1g6032e.sys"]
        .iter()
        .any(|file| ldr::boot_file(file).is_none())
    {
        r.skip_rest(format_args!(
            "ndis.sys, netio.sys or e1g6032e.sys not provided"
        ));
        return;
    }

    // Settle PnP so demand-started E1G60 has finished AddDevice + StartDevice.
    crate::pnp::settle();

    let ndis_ok = service::running("NDIS");
    let e1g60_ok = service::running("E1G60");
    let netio_ok = ldr::module_named("netio.sys").is_some();
    let dev_ok = exists(ADAPTER_DEVICE);
    let ndis_dev_ok = exists("\\Device\\NDIS");

    if ndis_ok && e1g60_ok && netio_ok && dev_ok && ndis_dev_ok {
        r.ok_with(
            "net.ndis.boot",
            format_args!(
                "NDIS + netio + E1G60 running; \\Device\\NDIS and {ADAPTER_DEVICE} present"
            ),
        );
    } else {
        r.fail(
            "net.ndis.boot",
            format_args!(
                "ndis={ndis_ok} e1g60={e1g60_ok} netio={netio_ok} ndis_dev={ndis_dev_ok} adapter_dev={dev_ok}"
            ),
        );
    }
}
