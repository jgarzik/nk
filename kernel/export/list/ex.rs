//! Exports implemented in `kernel/ex`.

use super::super::{Export, NT, State};
use crate::ex;

pub(in crate::export) static EXPORTS: &[Export] = &[
    export!(Partial, ex::wnf::ExQueryWnfStateData),
    export!(Partial, ex::wnf::ExSubscribeWnfStateChange),
    export!(Partial, ex::wnf::ExUnsubscribeWnfStateChange),
    export!(Partial, crate::svc::zw_export::ZwQueryWnfStateData),
    export!(
        Partial,
        crate::svc::zw_export::ZwQueryWnfStateNameInformation
    ),
    export!(Implemented, ex::absent::HeadlessDispatch),
    export!(Implemented, ex::bootgfx::InbvNotifyDisplayOwnershipChange),
    export!(Implemented, ex::bootgfx::InbvSetVirtualFrameBuffer),
    export!(Partial, ex::bootgfx::BgkDisplayCharacter),
    export!(Partial, ex::bootgfx::BgkGetConsoleState),
    export!(Partial, ex::bootgfx::BgkSetCursor),
    export!(Implemented, ex::extension::ExRegisterExtension),
    export!(Implemented, ex::extension::ExUnregisterExtension),
    export!(Implemented, ex::pcw::PcwAddInstance),
    export!(Implemented, ex::pcw::PcwCloseInstance),
    export!(Implemented, ex::pcw::PcwCreateInstance),
    export!(Implemented, ex::pcw::PcwRegister),
    export!(Implemented, ex::pcw::PcwUnregister),
    export!(Implemented, ex::absent::HviGetHypervisorFeatures),
    export!(Implemented, ex::absent::HviIsAnyHypervisorPresent),
    export!(Implemented, ex::absent::VfCheckNxPoolType),
    export!(Implemented, ex::absent::VfFailDeviceNode),
    export!(Implemented, ex::absent::VfFailSystemBIOS),
    export!(Implemented, ex::absent::VfIsVerificationEnabled),
    export!(Implemented, ex::absent::VfQueryDispatchTable),
    export!(
        Implemented,
        ex::vsl::VslGetSecurePciDeviceAlternateFunctionNumberForVtl0Dma
    ),
    export!(Implemented, ex::vsl::VslQuerySecureDevice),
    export!(Implemented, ex::vsl::SkIsSecureKernel),
    export!(Implemented, ex::vsl::VslExchangeEntropy),
    export!(Implemented, ex::vsl::VslCreateSecureSection),
    export!(Implemented, ex::vsl::VslDeleteSecureSection),
    export_entry!(
        Implemented,
        "SkAcquirePushLockExclusive",
        ex::vsl::secure_kernel_only
    ),
    export_entry!(Implemented, "SkAllocatePool", ex::vsl::secure_kernel_only),
    export_entry!(Implemented, "SkFreePool", ex::vsl::secure_kernel_only),
    export_entry!(
        Implemented,
        "SkInitializePushLock",
        ex::vsl::secure_kernel_only
    ),
    export_entry!(
        Implemented,
        "SkQuerySecureKernelInformation",
        ex::vsl::secure_kernel_only
    ),
    export_entry!(
        Implemented,
        "SkReleasePushLockExclusive",
        ex::vsl::secure_kernel_only
    ),
    export!(Partial, ex::em::EmClientQueryRuleState),
    export!(Partial, ex::em::EmClientRuleEvaluate),
    export!(Implemented, ex::em::EmProviderDeregister),
    export!(Implemented, ex::em::EmProviderRegister),
    export!(Implemented, ex::sysinfo::MmIsDriverVerifying),
    export!(Implemented, ex::sysinfo::MmIsDriverVerifyingByAddress),
    export!(Implemented, ex::sysinfo::MmIsDriverSuspectForVerifier),
    export!(Implemented, ex::sysinfo::MmIsThisAnNtAsSystem),
    export!(Implemented, ex::sysinfo::RtlQueryModuleInformation),
    export!(Implemented, ex::pushlock::ExAcquirePushLockExclusiveEx),
    export!(Implemented, ex::pushlock::ExAcquirePushLockSharedEx),
    export!(
        Implemented,
        ex::pushlock::ExAcquireCacheAwarePushLockExclusive
    ),
    export!(
        Implemented,
        ex::pushlock::ExAcquireCacheAwarePushLockSharedEx
    ),
    export!(Implemented, ex::pushlock::ExAllocateCacheAwarePushLock),
    export!(Implemented, ex::pushlock::ExFreeCacheAwarePushLock),
    export!(
        Implemented,
        ex::pushlock::ExReleaseCacheAwarePushLockExclusive
    ),
    export!(
        Implemented,
        ex::pushlock::ExReleaseCacheAwarePushLockSharedEx
    ),
    export!(Implemented, ex::resource::ExAcquireResourceExclusiveLite),
    export!(Implemented, ex::resource::ExAcquireResourceSharedLite),
    export!(
        Implemented,
        ex::resource::ExEnterCriticalRegionAndAcquireResourceExclusive
    ),
    export!(
        Implemented,
        ex::resource::ExEnterCriticalRegionAndAcquireResourceShared
    ),
    export!(
        Implemented,
        ex::resource::ExReleaseResourceAndLeaveCriticalRegion
    ),
    export!(Implemented, ex::resource::ExAcquireSharedStarveExclusive),
    export!(Implemented, ex::resource::ExAcquireSharedWaitForExclusive),
    export!(Partial, ex::timer::ExAllocateTimer),
    export!(Implemented, ex::timer::ExCancelTimer),
    export!(Implemented, ex::resource::ExConvertExclusiveToSharedLite),
    export!(Implemented, ex::lookaside::ExDeleteNPagedLookasideList),
    export!(Implemented, ex::lookaside::ExDeleteLookasideListEx),
    export!(Implemented, ex::lookaside::ExInitializeLookasideListEx),
    export!(Implemented, ex::lookaside::ExDeletePagedLookasideList),
    export!(Implemented, ex::resource::ExDeleteResourceLite),
    export!(Implemented, ex::timer::ExDeleteTimer),
    export!(Implemented, ex::resource::ExGetExclusiveWaiterCount),
    export!(Implemented, ex::resource::ExGetSharedWaiterCount),
    export!(Implemented, ex::lookaside::ExInitializeNPagedLookasideList),
    export!(Implemented, ex::lookaside::ExInitializePagedLookasideList),
    export!(Implemented, ex::resource::ExInitializeResourceLite),
    export!(Implemented, ex::resource::ExInitializeFastResource),
    export!(Implemented, ex::resource::ExDeleteFastResource),
    export!(Implemented, ex::resource::ExInitializeFastOwnerEntry),
    export!(Implemented, ex::resource::ExAcquireFastResourceExclusive),
    export!(Implemented, ex::resource::ExAcquireFastResourceShared),
    export!(Implemented, ex::resource::ExReleaseFastResource),
    export!(Implemented, ex::resource::ExIsResourceAcquiredExclusiveLite),
    export!(Implemented, ex::resource::ExIsResourceAcquiredSharedLite),
    export!(Implemented, ex::slist::ExQueryDepthSList),
    export!(Implemented, ex::work::ExQueueWorkItem),
    export!(Implemented, ex::resource::ExReinitializeResourceLite),
    export!(Implemented, ex::pushlock::ExReleasePushLockEx),
    export!(Implemented, ex::pushlock::ExReleasePushLockExclusiveEx),
    export!(Implemented, ex::pushlock::ExReleasePushLockSharedEx),
    export!(Implemented, ex::resource::ExReleaseResourceForThreadLite),
    export!(Implemented, ex::resource::ExReleaseResourceLite),
    export!(Partial, ex::timer::ExSetTimer),
    export!(Implemented, ex::pushlock::ExTryAcquirePushLockExclusiveEx),
    export!(Implemented, ex::uuid::ExUuidCreate),
    export!(Implemented, ex::slist::ExpInterlockedFlushSList),
    export!(Implemented, ex::slist::ExpInterlockedPopEntrySList),
    export!(Implemented, ex::slist::ExpInterlockedPushEntrySList),
    export!(Implemented, ex::slist::InitializeSListHead),
    export!(Implemented, ex::work::IoAllocateWorkItem),
    export!(Implemented, ex::work::IoFreeWorkItem),
    export!(Implemented, ex::work::IoQueueWorkItem),
    export!(Implemented, ex::work::IoInitializeWorkItem),
    export!(Implemented, ex::work::IoQueueWorkItemEx),
    export!(Implemented, ex::work::IoSizeofWorkItem),
    export!(Implemented, ex::work::IoUninitializeWorkItem),
    export!(Implemented, ex::sysinfo::DbgkWerCaptureLiveKernelDump),
    export!(Implemented, crate::ke::thread::ExGetPreviousMode),
    export!(Partial, crate::svc::nt_export::NtQuerySystemInformation),
    export!(Implemented, ex::sysinfo::PsGetVersion),
    export!(Partial, crate::svc::zw_export::ZwQuerySystemInformation),
    export!(Partial, crate::svc::nt_export::NtQuerySystemInformationEx),
    export!(Partial, crate::svc::zw_export::ZwQuerySystemInformationEx),
    export!(Implemented, crate::svc::zw_export::ZwQueryLicenseValue),
    export!(Partial, crate::svc::zw_export::ZwSetSystemInformation),
    export!(Implemented, ex::shim::KseQueryDeviceFlags),
    export!(Implemented, ex::shim::KseRegisterShim),
    export!(Implemented, ex::vsl::VslGetSecurePciEnabled),
    export!(Implemented, ex::rundown::ExInitializeRundownProtection),
    export!(Implemented, ex::rundown::ExReInitializeRundownProtection),
    export!(Implemented, ex::rundown::ExRundownCompleted),
    export!(Implemented, ex::rundown::ExAcquireRundownProtection),
    export!(Implemented, ex::rundown::ExAcquireRundownProtectionEx),
    export!(Implemented, ex::rundown::ExReleaseRundownProtection),
    export!(Implemented, ex::rundown::ExReleaseRundownProtectionEx),
    export!(Implemented, ex::rundown::ExWaitForRundownProtectionRelease),
    export!(
        Implemented,
        ex::rundown::ExAllocateCacheAwareRundownProtection
    ),
    export!(Implemented, ex::rundown::ExFreeCacheAwareRundownProtection),
    export!(
        Implemented,
        ex::rundown::ExSizeOfRundownProtectionCacheAware
    ),
    export!(
        Implemented,
        ex::rundown::ExInitializeRundownProtectionCacheAware
    ),
    export!(
        Implemented,
        ex::rundown::ExReInitializeRundownProtectionCacheAware
    ),
    export!(
        Implemented,
        ex::rundown::ExAcquireRundownProtectionCacheAware
    ),
    export!(
        Implemented,
        ex::rundown::ExAcquireRundownProtectionCacheAwareEx
    ),
    export!(
        Implemented,
        ex::rundown::ExReleaseRundownProtectionCacheAware
    ),
    export!(
        Implemented,
        ex::rundown::ExReleaseRundownProtectionCacheAwareEx
    ),
    export!(
        Implemented,
        ex::rundown::ExWaitForRundownProtectionReleaseCacheAware
    ),
    export!(Implemented, ex::spinlock::ExInterlockedAddUlong),
    export!(Implemented, ex::spinlock::ExInterlockedAddLargeInteger),
    export!(Implemented, ex::spinlock::ExAcquireSpinLockExclusive),
    export!(Implemented, ex::spinlock::ExAcquireSpinLockShared),
    export!(
        Implemented,
        ex::spinlock::ExAcquireSpinLockExclusiveAtDpcLevel
    ),
    export!(Implemented, ex::spinlock::ExAcquireSpinLockSharedAtDpcLevel),
    export!(Implemented, ex::spinlock::ExReleaseSpinLockExclusive),
    export!(Implemented, ex::spinlock::ExReleaseSpinLockShared),
    export!(
        Implemented,
        ex::spinlock::ExReleaseSpinLockExclusiveFromDpcLevel
    ),
    export!(
        Implemented,
        ex::spinlock::ExReleaseSpinLockSharedFromDpcLevel
    ),
    export!(Implemented, ex::spinlock::ExInterlockedInsertHeadList),
    export!(Implemented, ex::spinlock::ExInterlockedInsertTailList),
    export!(Implemented, ex::spinlock::ExInterlockedRemoveHeadList),
    export!(Implemented, ex::spinlock::ExInterlockedPopEntryList),
    export!(Implemented, ex::spinlock::ExInterlockedPushEntryList),
    export!(Implemented, ex::slist::FirstEntrySList),
    export!(Implemented, ex::work::ExTryQueueWorkItem),
    export!(Implemented, ex::sysinfo::MmIsVerifierEnabled),
    export!(Implemented, ex::sysinfo::MmAddVerifierThunks),
    export!(Implemented, ex::sysinfo::ExIsSoftBoot),
    export!(Implemented, ex::sysinfo::MmIsAddressValid),
    export!(Partial, ex::callback::ExCreateCallback),
    export!(Implemented, ex::callback::ExRegisterCallback),
    export!(Partial, crate::svc::nt_export::NtShutdownSystem),
    export!(Implemented, ex::callback::ExUnregisterCallback),
    export!(Implemented, ex::callback::ExNotifyCallback),
    export!(Partial, ex::timer::ExAllocateTimerInternal2),
    export!(Implemented, ex::resource::ExSetResourceOwnerPointer),
    export!(Implemented, ex::timezone::ExSystemTimeToLocalTime),
    export!(Implemented, ex::timezone::ExLocalTimeToSystemTime),
    export!(Implemented, ex::pushlock::ExTryAcquirePushLockSharedEx),
    export!(Implemented, ex::license::ExQueryFastCacheDevLicense),
    export!(Implemented, ex::absent::ExGetFirmwareType),
    export!(Implemented, ex::absent::ExIsManufacturingModeEnabled),
    export!(Implemented, ex::absent::ExSystemExceptionFilter),
    export!(Partial, ex::absent::ExShareAddressSpaceWithDevice),
    export!(Implemented, ex::absent::EtwpDisableStackWalkApc),
    export!(Implemented, ex::absent::EtwpReenableStackWalkApc),
    export!(Implemented, ex::absent::EtwTelemetryCoverageReport),
    export!(Partial, ex::absent::DbgkLkmdRegisterCallback),
    export!(Partial, ex::absent::ExRaiseHardError),
    export!(
        Implemented,
        ex::resource::ExEnterPriorityRegionAndAcquireResourceShared
    ),
    export!(Implemented, crate::mm::pool::ExQueryPoolBlockSize),
    export!(Implemented, crate::svc::zw_export::ZwAllocateReserveObject),
    export!(
        Implemented,
        crate::svc::zw_export::ZwAssociateWaitCompletionPacket
    ),
    export!(
        Implemented,
        crate::svc::zw_export::ZwCancelWaitCompletionPacket
    ),
    export!(
        Implemented,
        crate::svc::zw_export::ZwCreateWaitCompletionPacket
    ),
    export!(Implemented, crate::svc::zw_export::ZwCreateTimer),
    export!(Implemented, crate::svc::zw_export::ZwCancelTimer),
    export!(Partial, crate::svc::zw_export::ZwSetTimer),
    export!(Implemented, ex::sysinfo::ExIsProcessorFeaturePresent),
    export!(Implemented, ex::pushlock::ExInitializeAutoExpandPushLock),
    export!(Implemented, ex::pushlock::ExCleanupAutoExpandPushLock),
    export!(
        Implemented,
        ex::pushlock::ExAcquireAutoExpandPushLockExclusive
    ),
    export!(
        Implemented,
        ex::pushlock::ExReleaseAutoExpandPushLockExclusive
    ),
    export!(Implemented, ex::pushlock::ExAcquireAutoExpandPushLockShared),
    export!(Implemented, ex::pushlock::ExReleaseAutoExpandPushLockShared),
    export!(Implemented, ex::resource::ExSetResourceOwnerPointerEx),
    export!(Implemented, ex::absent::HviGetHardwareFeatures),
    export!(Implemented, ex::absent::HviIsHypervisorVendorMicrosoft),
    export!(
        Implemented,
        ex::pushlock::ExTryConvertPushLockSharedToExclusiveEx
    ),
    export!(Implemented, ex::pushlock::ExBlockOnAddressPushLock),
    export!(Implemented, ex::pushlock::ExUnblockOnAddressPushLockEx),
    export!(Implemented, ex::pushlock::ExInitializePushLock),
    export!(Implemented, ex::pushlock::ExfAcquirePushLockExclusive),
    export!(Implemented, ex::pushlock::ExfReleasePushLockExclusive),
    export!(Implemented, ex::pushlock::ExfReleasePushLockShared),
    export!(Implemented, ex::pushlock::ExfAcquirePushLockShared),
    export!(Implemented, ex::pushlock::ExfReleasePushLock),
    export!(
        Implemented,
        ex::spinlock::ExTryConvertSharedSpinLockExclusive
    ),
    export!(Implemented, ex::firmware::ExGetSystemFirmwareTable),
    export!(Implemented, ex::firmware::ExVerifySuite),
    export!(Implemented, ex::work::IoTryQueueWorkItem),
    export!(Implemented, ex::absent::HviIsHypervisorMicrosoftCompatible),
    export!(Implemented, ex::absent::HviGetEnlightenmentInformation),
    export!(Implemented, ex::absent::HvlInvokeHypercall),
    export!(Implemented, ex::absent::HvlPerformEndOfInterrupt),
    export!(Implemented, ex::absent::HvlRegisterInterruptCallback),
    export!(Implemented, ex::absent::HvlUnregisterInterruptCallback),
];
