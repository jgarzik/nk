//! Exports implemented in `kernel/alpc` (15 `ZwAlpc*` system services used by
//! `msrpc.sys` and other kernel ALPC clients).

use super::super::{Export, NT, State};
use crate::svc::zw_export as zw;

pub(in crate::export) static EXPORTS: &[Export] = &[
    export!(Implemented, zw::ZwAlpcCancelMessage),
    export!(Implemented, zw::ZwAlpcConnectPort),
    export!(Implemented, zw::ZwAlpcConnectPortEx),
    export!(Implemented, zw::ZwAlpcCreatePortSection),
    export!(Implemented, zw::ZwAlpcCreateResourceReserve),
    export!(Implemented, zw::ZwAlpcCreateSectionView),
    export!(Implemented, zw::ZwAlpcCreateSecurityContext),
    export!(Implemented, zw::ZwAlpcDeletePortSection),
    export!(Implemented, zw::ZwAlpcDeleteSectionView),
    export!(Implemented, zw::ZwAlpcDeleteSecurityContext),
    export!(Implemented, zw::ZwAlpcDisconnectPort),
    export!(Implemented, zw::ZwAlpcQueryInformation),
    export!(Implemented, zw::ZwAlpcQueryInformationMessage),
    export!(Implemented, zw::ZwAlpcSendWaitReceivePort),
    export!(Implemented, zw::ZwAlpcSetInformation),
    export!(Implemented, zw::ZwAlpcAcceptConnectPort),
    export!(Implemented, zw::ZwAlpcCreatePort),
    export!(Implemented, zw::ZwSecureConnectPort),
    export!(Implemented, crate::alpc::AlpcInitializeMessageAttribute),
    export!(Implemented, crate::alpc::AlpcGetMessageAttribute),
    export!(Implemented, crate::alpc::LpcRequestPort),
    export!(Implemented, crate::alpc::LpcSendWaitReceivePort),
    export!(Implemented, zw::ZwAlpcOpenSenderProcess),
];
