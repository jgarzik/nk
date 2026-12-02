//! Exports implemented in `kernel/pnp`.

use super::super::{Export, NT, State};
use crate::pnp;

pub(in crate::export) static EXPORTS: &[Export] = &[
    export!(Implemented, pnp::export::IoGetConfigurationInformation),
    export!(Implemented, pnp::export::IoGetDeviceNumaNode),
    export!(Implemented, pnp::export::IoGetDeviceProperty),
    export!(Partial, pnp::export::IoGetDevicePropertyData),
    export!(Implemented, pnp::export::IoInvalidateDeviceRelations),
    export!(Implemented, pnp::export::IoInvalidateDeviceState),
    export!(Partial, pnp::root::IoReportDetectedDevice),
    export!(
        Implemented,
        pnp::notify::IoReportTargetDeviceChangeAsynchronous
    ),
    export!(Implemented, pnp::export::IoOpenDeviceRegistryKey),
    export!(Implemented, pnp::interface::IoRegisterDeviceInterface),
    export!(Partial, pnp::depend::IoReserveDependency),
    export!(Partial, pnp::depend::IoResolveDependency),
    export!(Partial, pnp::depend::IoSetDependency),
    export!(Implemented, pnp::depend::IoDuplicateDependency),
    export!(Implemented, pnp::depend::IoTestDependency),
    export!(Implemented, pnp::export::IoRequestDeviceEject),
    export!(Implemented, pnp::export::IoRequestDeviceEjectEx),
    export!(Implemented, pnp::export::IoRequestDeviceRemovalForReset),
    export!(Partial, pnp::notify::IoRegisterPlugPlayNotification),
    export!(
        Implemented,
        pnp::interface::IoSetDeviceInterfacePropertyData
    ),
    export!(Implemented, pnp::interface::IoSetDeviceInterfaceState),
    export!(Implemented, pnp::notify::IoUnregisterPlugPlayNotification),
    export!(Implemented, pnp::notify::IoUnregisterPlugPlayNotificationEx),
    export!(Implemented, pnp::export::IoSetDevicePropertyData),
    export!(Implemented, pnp::interface::IoGetDeviceInterfaces),
    export!(Partial, pnp::root::IoReportRootDevice),
    export!(Implemented, pnp::notify::IoReportTargetDeviceChange),
    export!(
        Implemented,
        pnp::interface::IoOpenDeviceInterfaceRegistryKey
    ),
    export!(Implemented, pnp::export::IoReportResourceForDetection),
];
