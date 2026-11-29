//! Exports implemented in `kernel/hal`.

use super::super::{Export, NT, State};
use crate::hal;

pub(in crate::export) static EXPORTS: &[Export] = &[
    export_variable!(Partial, "HalDispatchTable", hal::dispatch::HalDispatchTable),
    export_variable!(
        Partial,
        "HalPrivateDispatchTable",
        hal::dispatch::HalPrivateDispatchTable
    ),
    export!(Implemented, hal::pci::HalGetBusDataByOffset),
    export!(Implemented, hal::dma::HalTranslateBusAddress),
    export!(Partial, hal::dma::IoGetDmaAdapter),
    export!(Implemented, hal::pci::HalSetBusDataByOffset),
    export!(Partial, hal::target::HalGetInterruptTargetInformation),
    export!(Implemented, hal::fatal::HalBugCheckSystem),
    export!(Implemented, hal::query::HalConvertDeviceIdtToIrql),
    export!(Implemented, hal::query::HalGetMemoryCachingRequirements),
    export!(Implemented, hal::query::HalGetMessageRoutingInfo),
    export!(Implemented, hal::query::HalGetProcessorIdByNtNumber),
    export!(Implemented, hal::variables::NtGetEnvironmentVariableEx),
    export!(
        Implemented,
        hal::variables::NtQueryEnvironmentVariableInfoEx
    ),
    export!(
        Implemented,
        hal::variables::HalEnumerateEnvironmentVariablesEx
    ),
    export!(Implemented, hal::variables::HalSetEnvironmentVariableEx),
    export!(Implemented, hal::dma::IoGetIommuInterface),
    export!(Partial, hal::x86bios::x86BiosAllocateBuffer),
    export!(Partial, hal::x86bios::x86BiosFreeBuffer),
    export!(Partial, hal::x86bios::x86BiosReadMemory),
    export!(Partial, hal::x86bios::x86BiosWriteMemory),
    export!(Partial, hal::x86bios::x86BiosCall),
];
