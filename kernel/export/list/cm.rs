//! Exports implemented in `kernel/cm`.

use super::super::{Export, NT, State};
use crate::cm;

pub(in crate::export) static EXPORTS: &[Export] = &[
    export!(
        Implemented,
        cm::notify::CmRegisterMachineHiveLoadedNotification
    ),
    export!(
        Implemented,
        cm::notify::CmUnregisterMachineHiveLoadedNotification
    ),
    export!(Implemented, cm::RtlQueryRegistryValues),
    export!(Implemented, cm::RtlQueryRegistryValuesEx),
    export!(Implemented, crate::svc::zw_export::ZwCreateKey),
    export!(Implemented, crate::svc::zw_export::ZwDeleteKey),
    export!(Implemented, crate::svc::zw_export::ZwDeleteValueKey),
    export!(Implemented, crate::svc::zw_export::ZwFlushKey),
    export!(Partial, crate::svc::zw_export::ZwNotifyChangeKey),
    export!(Implemented, crate::svc::zw_export::ZwEnumerateKey),
    export!(Implemented, crate::svc::zw_export::ZwEnumerateValueKey),
    export!(Implemented, crate::svc::zw_export::ZwOpenKey),
    export!(Implemented, crate::svc::zw_export::ZwQueryKey),
    export!(Implemented, crate::svc::zw_export::ZwQueryValueKey),
    export!(Implemented, crate::svc::zw_export::ZwSetValueKey),
    export!(Implemented, cm::RtlCheckRegistryKey),
    export!(Implemented, cm::RtlCreateRegistryKey),
    export!(Implemented, cm::RtlDeleteRegistryValue),
    export!(Implemented, cm::RtlWriteRegistryValue),
];
