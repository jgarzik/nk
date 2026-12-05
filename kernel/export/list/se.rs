//! Exports implemented in `kernel/se`.

use super::super::{Export, NT, State};
use crate::se;

pub(in crate::export) static EXPORTS: &[Export] = &[
    export!(
        Implemented,
        se::impersonate::PsDereferenceImpersonationToken
    ),
    export!(Implemented, se::impersonate::PsReferenceImpersonationToken),
    export!(Implemented, se::impersonate::PsRevertToSelf),
    export!(Implemented, se::RtlAbsoluteToSelfRelativeSD),
    export!(Implemented, se::RtlAddAccessAllowedAce),
    export!(Implemented, se::RtlAddAccessAllowedAceEx),
    export!(Implemented, se::RtlAddProcessTrustLabelAce),
    export!(Implemented, se::sid::RtlConvertSidToUnicodeString),
    export!(Implemented, se::sid::RtlCopySid),
    export!(Implemented, se::sid::RtlCreateAcl),
    export!(Implemented, se::RtlCreateSecurityDescriptor),
    export!(Implemented, se::sid::RtlEqualSid),
    export!(Implemented, se::RtlGetAce),
    export!(Implemented, se::sid::RtlGetAppContainerParent),
    export!(Implemented, se::sid::RtlGetAppContainerSidType),
    export!(Implemented, se::RtlGetDaclSecurityDescriptor),
    export!(Implemented, se::RtlGetGroupSecurityDescriptor),
    export!(Implemented, se::RtlGetOwnerSecurityDescriptor),
    export!(Implemented, se::RtlGetSaclSecurityDescriptor),
    export!(Implemented, se::sid::RtlInitializeSid),
    export!(Implemented, se::sid::RtlLengthRequiredSid),
    export!(Implemented, se::RtlLengthSecurityDescriptor),
    export!(Implemented, se::RtlLengthSid),
    export!(Implemented, se::access::RtlMapGenericMask),
    export!(Implemented, se::RtlSelfRelativeToAbsoluteSD),
    export!(Implemented, se::RtlSetDaclSecurityDescriptor),
    export!(Implemented, se::RtlSetGroupSecurityDescriptor),
    export!(Implemented, se::RtlSetOwnerSecurityDescriptor),
    export!(Implemented, se::RtlSetSaclSecurityDescriptor),
    export!(Implemented, se::sid::RtlSubAuthorityCountSid),
    export!(Implemented, se::sid::RtlSubAuthoritySid),
    export!(Implemented, se::RtlValidRelativeSecurityDescriptor),
    export!(Implemented, se::RtlValidSecurityDescriptor),
    export!(Implemented, se::sid::RtlValidSid),
    export!(Implemented, se::access::SeAccessCheck),
    export!(Implemented, se::access::SeAccessCheckFromState),
    export!(Implemented, se::access::SeAccessCheckFromStateEx),
    export!(Implemented, se::access::SeAppendPrivileges),
    export!(Implemented, se::descriptor::SeAssignSecurity),
    export!(Implemented, se::SeCaptureSecurityDescriptor),
    export!(Implemented, se::token::SeCaptureSubjectContext),
    export!(Implemented, se::token::SeCaptureSubjectContextEx),
    export!(Implemented, se::token::SeCreateAccessState),
    export!(Partial, se::impersonate::SeCreateClientSecurity),
    export!(
        Partial,
        se::impersonate::SeCreateClientSecurityFromSubjectContext
    ),
    export!(Implemented, se::descriptor::SeDeassignSecurity),
    export!(Implemented, se::token::SeDeleteAccessState),
    export!(Partial, se::token::SeFilterToken),
    export_variable!(Implemented, "SeExports", se::SeExports),
    export!(Implemented, se::access::SeFreePrivileges),
    export!(Implemented, se::impersonate::SeImpersonateClientEx),
    export!(Implemented, se::token::SeLocateProcessImageName),
    export!(Implemented, se::token::SeLockSubjectContext),
    export!(Implemented, se::audit::SeOpenObjectAuditAlarm),
    export!(Implemented, se::access::SePrivilegeCheck),
    export!(Implemented, se::token::SeQueryInformationToken),
    export!(Implemented, se::SeQuerySecurityAttributesToken),
    export!(
        Implemented,
        se::SeQuerySecurityAttributesTokenAccessInformation
    ),
    export!(Implemented, se::token::SeQuerySessionIdToken),
    export!(Implemented, se::descriptor::SeQuerySecurityDescriptorInfo),
    export!(Implemented, se::token::SeReleaseSubjectContext),
    export!(Implemented, se::SeSecurityAttributePresent),
    export!(Implemented, se::descriptor::SeSetSecurityDescriptorInfo),
    export!(Implemented, se::access::SeSinglePrivilegeCheck),
    export!(Implemented, se::token::SeTokenFromAccessInformation),
    export!(Implemented, se::token::SeTokenImpersonationLevel),
    export!(Implemented, se::token::SeTokenIsAdmin),
    export!(Implemented, se::token::RtlIsSandboxedToken),
    export!(Implemented, se::RtlSelfRelativeToAbsoluteSD2),
    export!(Partial, crate::svc::zw_export::ZwAdjustPrivilegesToken),
    export!(Implemented, se::token::SeTokenType),
    export!(Implemented, se::token::SeUnlockSubjectContext),
    export!(Implemented, crate::svc::zw_export::ZwDuplicateToken),
    export!(
        Implemented,
        crate::svc::zw_export::ZwImpersonateAnonymousToken
    ),
    export!(Implemented, crate::svc::zw_export::ZwOpenProcessTokenEx),
    export!(Implemented, crate::svc::zw_export::ZwOpenThreadTokenEx),
    export!(Implemented, crate::svc::zw_export::ZwQueryInformationToken),
    export!(Implemented, crate::svc::zw_export::ZwSetSecurityObject),
    export!(Implemented, crate::svc::zw_export::ZwQuerySecurityObject),
    export!(Implemented, se::ObSetSecurityObjectByPointer),
    export!(Implemented, se::impersonate::PsImpersonateClient),
    export!(
        Partial,
        crate::svc::zw_export::ZwQuerySecurityAttributesToken
    ),
    export!(Implemented, se::RtlAddAce),
    export!(Partial, se::RtlCheckTokenMembership),
    export!(Partial, se::RtlCapabilityCheck),
    export!(Implemented, se::SeAssignSecurityEx),
    export!(
        Partial,
        se::SeConvertStringSecurityDescriptorToSecurityDescriptor
    ),
    export!(Implemented, se::SeIsParentOfChildAppContainer),
    export!(Implemented, se::SePrivilegeObjectAuditAlarm),
    export!(Implemented, se::SeTokenIsRestricted),
    export!(Implemented, se::SeQueryAuthenticationIdToken),
    export!(Implemented, se::SeReleaseSecurityDescriptor),
    export!(Implemented, se::RtlFindAceByType),
    export!(Implemented, se::RtlNormalizeSecurityDescriptor),
    export!(Implemented, se::RtlOwnerAcesPresent),
    export!(Implemented, se::RtlReplaceSidInSd),
    export!(Implemented, se::access::SeAccessCheckEx),
    export!(Implemented, se::access::SeAccessCheckWithHint),
    export!(
        Implemented,
        se::access::SeAdjustAccessStateForAccessConstraints
    ),
    export!(
        Implemented,
        se::access::SeShouldCheckForAccessRightsFromParent
    ),
    export!(Implemented, se::descriptor::SeValidSecurityDescriptor),
    export!(Implemented, se::descriptor::SeSetSecurityDescriptorInfoEx),
    export!(Implemented, se::descriptor::SeAdjustObjectSecurity),
    export!(Implemented, se::descriptor::SeCheckForCriticalAceRemoval),
    export!(
        Implemented,
        se::descriptor::SeComputeAutoInheritByObjectType
    ),
    export!(Implemented, se::audit::SeAuditHardLinkCreation),
    export!(
        Implemented,
        se::audit::SeAuditHardLinkCreationWithTransaction
    ),
    export!(Implemented, se::audit::SeAuditTransactionStateChange),
    export!(Implemented, se::audit::SeAuditingAnyFileEventsWithContextEx),
    export!(Implemented, se::audit::SeAuditingFileEventsWithContextEx),
    export!(Implemented, se::audit::SeAuditingHardLinkEventsWithContext),
    export!(Implemented, se::audit::SeDeleteObjectAuditAlarm),
    export!(
        Implemented,
        se::audit::SeDeleteObjectAuditAlarmWithTransaction
    ),
    export!(
        Implemented,
        se::audit::SeOpenObjectAuditAlarmWithTransaction
    ),
    export!(Implemented, se::audit::SeOpenObjectForDeleteAuditAlarm),
    export!(
        Implemented,
        se::audit::SeOpenObjectForDeleteAuditAlarmWithTransaction
    ),
    export!(Implemented, se::audit::SeAuditFipsCryptoSelftests),
    export!(Implemented, se::audit::SeOpenObjectAuditAlarmForNonObObject),
    export!(Implemented, se::audit::SeReportSecurityEventWithSubCategory),
    export!(Implemented, se::audit::SeSetAuditParameter),
    export!(Implemented, se::token::SeSetSessionIdTokenWithLinked),
    export!(Partial, se::access::SeSrpAccessCheck),
    export!(Implemented, se::sid::SeConvertStringSidToSid),
    export_variable!(Implemented, "SePublicDefaultDacl", se::SePublicDefaultDacl),
    export!(Implemented, se::audit::SeAuditingFileEventsWithContext),
    export!(Implemented, se::sid::SeGetLinkedToken),
    export_entry!(
        Implemented,
        "RtlInitializeSidEx",
        se::sid::nk_variadic_RtlInitializeSidEx
    ),
    export!(Implemented, se::sid::RtlCheckTokenCapability),
    export!(Implemented, se::LsaFreeReturnBuffer),
    export!(
        Implemented,
        se::rm::SeMarkLogonSessionForTerminationNotification
    ),
    export!(
        Implemented,
        se::rm::SeRegisterLogonSessionTerminatedRoutineEx
    ),
    export!(
        Implemented,
        se::rm::SeUnregisterLogonSessionTerminatedRoutineEx
    ),
];
