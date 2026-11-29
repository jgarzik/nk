//! Exports implemented in `kernel/ob`.

use super::super::{Export, NT, State};
use crate::ob;

pub(in crate::export) static EXPORTS: &[Export] = &[
    export_variable!(
        Implemented,
        "ExEventObjectType",
        ob::object::ExEventObjectType
    ),
    export!(Implemented, ob::object::IoGetFileObjectGenericMapping),
    export!(Implemented, ob::security::ObDereferenceSecurityDescriptor),
    export!(Implemented, ob::security::ObGetObjectSecurity),
    export!(Implemented, ob::security::ObLogSecurityDescriptor),
    export!(Implemented, ob::security::ObReleaseObjectSecurity),
    export!(Implemented, ob::handle::ObCloseHandle),
    export!(Implemented, ob::handle::ObIsKernelHandle),
    export!(Implemented, ob::handle::ObReferenceObjectByHandle),
    export!(Implemented, ob::handle::ObReferenceObjectByHandleWithTag),
    export!(Implemented, ob::security::ObReferenceSecurityDescriptor),
    export!(Implemented, ob::object::ObCreateObject),
    export!(Implemented, ob::object::ObCreateObjectType),
    export!(Implemented, ob::object::ObGetObjectType),
    export!(Implemented, ob::object::ObInsertObject),
    export!(Implemented, ob::ObMakeTemporaryObject),
    export!(Implemented, ob::ObQueryNameString),
    export!(Implemented, ob::ObReferenceObjectByName),
    export!(Implemented, ob::object::ObfDereferenceObject),
    export!(Implemented, ob::object::ObfDereferenceObjectWithTag),
    export!(Implemented, ob::object::ObfReferenceObject),
    export!(Implemented, ob::object::ObfReferenceObjectWithTag),
    export_variable!(Implemented, "PsJobType", ob::object::PsJobType),
    export_variable!(Implemented, "PsThreadType", ob::object::PsThreadType),
    export_variable!(Implemented, "PsProcessType", ob::object::PsProcessType),
    export!(Partial, ob::event::ZwCreateEvent),
    export!(Implemented, ob::event::ZwOpenEvent),
    export_variable!(
        Implemented,
        "IoDeviceObjectType",
        ob::object::IoDeviceObjectType
    ),
    export!(Implemented, ob::handle::ObOpenObjectByPointer),
    export_variable!(
        Implemented,
        "IoFileObjectType",
        ob::object::IoFileObjectType
    ),
    export_variable!(
        Implemented,
        "MmSectionObjectType",
        ob::object::MmSectionObjectType
    ),
    export_variable!(
        Implemented,
        "ExSemaphoreObjectType",
        ob::object::ExSemaphoreObjectType
    ),
    export_variable!(
        Implemented,
        "LpcPortObjectType",
        ob::object::LpcPortObjectType
    ),
    export!(Implemented, ob::object::ObReferenceObjectByPointer),
    export!(Partial, ob::event::ZwWaitForSingleObject),
    export!(Implemented, crate::svc::zw::ZwWaitForMultipleObjects),
    export!(Implemented, crate::svc::zw::ZwSetEvent),
    export!(Implemented, crate::svc::zw::ZwClearEvent),
    export!(Partial, ob::directory::ZwCreateDirectoryObject),
    export!(Partial, ob::directory::ZwMakeTemporaryObject),
    export!(Implemented, ob::object::ObDereferenceObjectDeferDelete),
    export!(Implemented, ob::handle::ObFindHandleForObject),
    export!(Implemented, ob::ObOpenObjectByName),
    export!(Partial, ob::directory::NtDuplicateObject),
    export!(Partial, crate::svc::zw::ZwDuplicateObject),
    export!(Implemented, crate::svc::zw::ZwOpenSymbolicLinkObject),
    export!(Implemented, crate::svc::zw::ZwQuerySymbolicLinkObject),
    export!(Implemented, ob::event::IoCreateNotificationEvent),
    export!(Partial, ob::object::ObCheckObjectAccess),
    export!(Implemented, ob::object::ObDeleteCapturedInsertInfo),
    export!(Partial, ob::object::ObDuplicateObject),
];
