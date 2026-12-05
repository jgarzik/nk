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
    export!(Partial, crate::svc::zw_export::ZwCreateEvent),
    export!(Implemented, crate::svc::zw_export::ZwOpenEvent),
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
    export_variable!(
        Implemented,
        "ExWindowStationObjectType",
        ob::object::ExWindowStationObjectType
    ),
    export_variable!(
        Implemented,
        "ExDesktopObjectType",
        ob::object::ExDesktopObjectType
    ),
    export_variable!(
        Implemented,
        "ExCompositionObjectType",
        ob::object::ExCompositionObjectType
    ),
    export_variable!(
        Implemented,
        "ExRawInputManagerObjectType",
        ob::object::ExRawInputManagerObjectType
    ),
    export_variable!(
        Implemented,
        "ExCoreMessagingObjectType",
        ob::object::ExCoreMessagingObjectType
    ),
    export_variable!(
        Implemented,
        "ExActivationObjectType",
        ob::object::ExActivationObjectType
    ),
    export_variable!(
        Implemented,
        "ExTimerObjectType",
        ob::object::ExTimerObjectType
    ),
    export_variable!(
        Implemented,
        "IoDriverObjectType",
        ob::object::IoDriverObjectType
    ),
    export_variable!(
        Implemented,
        "SeTokenObjectType",
        ob::object::SeTokenObjectType
    ),
    export_variable!(Implemented, "PsPartitionType", ob::object::PsPartitionType),
    export!(Implemented, ob::object::ObReferenceObjectByPointer),
    export!(Partial, crate::svc::zw_export::ZwWaitForSingleObject),
    export!(Implemented, crate::svc::zw_export::ZwWaitForMultipleObjects),
    export!(Implemented, crate::svc::zw_export::ZwSetEvent),
    export!(Implemented, crate::svc::zw_export::ZwClearEvent),
    export!(Partial, crate::svc::zw_export::ZwCreateDirectoryObject),
    export!(Partial, crate::svc::zw_export::ZwMakeTemporaryObject),
    export!(Implemented, ob::object::ObDereferenceObjectDeferDelete),
    export!(Implemented, ob::handle::ObFindHandleForObject),
    export!(Implemented, ob::ObOpenObjectByName),
    export!(Partial, crate::svc::nt_export::NtDuplicateObject),
    export!(Partial, crate::svc::zw_export::ZwDuplicateObject),
    export!(Implemented, crate::svc::zw_export::ZwOpenSymbolicLinkObject),
    export!(
        Implemented,
        crate::svc::zw_export::ZwQuerySymbolicLinkObject
    ),
    export!(Implemented, ob::event::IoCreateNotificationEvent),
    export!(Partial, ob::object::ObCheckObjectAccess),
    export!(Implemented, ob::object::ObDeleteCapturedInsertInfo),
    export!(Implemented, ob::object::ObReferenceObjectSafe),
    export!(Partial, ob::object::ObDuplicateObject),
    export!(Partial, ob::object::ObAssignSecurity),
    export!(Partial, ob::object::ObCheckCreateObjectAccess),
    export!(Implemented, ob::object::ObQueryNameInfo),
    export!(Implemented, ob::object::ObSetHandleAttributes),
    export!(Implemented, ob::object::ObSetSecurityDescriptorInfo),
    export!(Partial, ob::object::ObWaitForSingleObject),
    export!(Implemented, ob::object::ObWaitForMultipleObjects),
    export!(Implemented, crate::svc::zw_export::ZwOpenDirectoryObject),
    export!(Partial, crate::svc::zw_export::ZwQueryObject),
    export!(Implemented, crate::svc::zw_export::ZwResetEvent),
    export!(Implemented, ob::handle::ObQueryObjectAuditingByHandle),
    export!(Implemented, ob::directory::ObIsDosDeviceLocallyMapped),
    export!(Implemented, crate::svc::zw_export::ZwSetInformationObject),
    export!(Implemented, crate::svc::zw_export::ZwQueryDirectoryObject),
    export!(
        Implemented,
        crate::svc::zw_export::ZwCreateSymbolicLinkObject
    ),
    export!(Implemented, ob::event::IoCreateSynchronizationEvent),
];
