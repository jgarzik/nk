//! Exports implemented in `kernel/fsrtl`.

use super::super::{Export, NT, State};
use crate::arch;
use crate::fsrtl;

pub(in crate::export) static EXPORTS: &[Export] = &[
    export!(Implemented, fsrtl::FsRtlIsSystemPagingFile),
    export!(Implemented, fsrtl::fastio::FsRtlCopyRead),
    export!(Implemented, fsrtl::fastio::FsRtlCopyWrite),
    export!(Implemented, fsrtl::fastio::FsRtlMdlRead),
    export!(Implemented, fsrtl::fastio::FsRtlMdlReadEx),
    export!(Implemented, fsrtl::fastio::FsRtlMdlReadComplete),
    export!(Implemented, fsrtl::fastio::FsRtlMdlReadDev),
    export!(Implemented, fsrtl::fastio::FsRtlMdlReadCompleteDev),
    export!(Implemented, fsrtl::fastio::FsRtlPrepareMdlWriteDev),
    export!(Implemented, fsrtl::fastio::FsRtlPrepareMdlWriteEx),
    export!(Implemented, fsrtl::fastio::FsRtlIncrementCcFastMdlReadWait),
    export!(Implemented, fsrtl::fastio::FsRtlIncrementCcFastReadNoWait),
    export!(
        Implemented,
        fsrtl::fastio::FsRtlIncrementCcFastReadNotPossible
    ),
    export!(
        Implemented,
        fsrtl::fastio::FsRtlIncrementCcFastReadResourceMiss
    ),
    export!(Implemented, fsrtl::fastio::FsRtlIncrementCcFastReadWait),
    export_entry!(
        Implemented,
        "FsRtlMdlWriteCompleteDev",
        arch::seh::nk_entry_FsRtlMdlWriteCompleteDev
    ),
    export!(Implemented, fsrtl::FsRtlGetVirtualDiskNestingLevel),
    export!(Implemented, fsrtl::FsRtlQueryMaximumVirtualDiskNestingLevel),
    export!(Implemented, fsrtl::FsRtlTeardownPerStreamContexts),
    export!(
        Implemented,
        fsrtl::filter::FsRtlRegisterFileSystemFilterCallbacks
    ),
    export_entry!(
        Implemented,
        "FsRtlInitializeLargeMcb",
        arch::seh::nk_entry_FsRtlInitializeLargeMcb
    ),
    export!(Implemented, fsrtl::mcb::FsRtlUninitializeLargeMcb),
    export!(Implemented, fsrtl::mcb::FsRtlResetLargeMcb),
    export_entry!(
        Implemented,
        "FsRtlAddLargeMcbEntry",
        arch::seh::nk_entry_FsRtlAddLargeMcbEntry
    ),
    export_entry!(
        Implemented,
        "FsRtlRemoveLargeMcbEntry",
        arch::seh::nk_entry_FsRtlRemoveLargeMcbEntry
    ),
    export_entry!(
        Implemented,
        "FsRtlTruncateLargeMcb",
        arch::seh::nk_entry_FsRtlTruncateLargeMcb
    ),
    export!(Implemented, fsrtl::mcb::FsRtlLookupLargeMcbEntry),
    export!(
        Implemented,
        fsrtl::mcb::FsRtlLookupLastLargeMcbEntryAndIndex
    ),
    export!(Implemented, fsrtl::mcb::FsRtlGetNextLargeMcbEntry),
    export!(Implemented, fsrtl::mcb::FsRtlNumberOfRunsInLargeMcb),
    export!(Implemented, fsrtl::mcb::FsRtlInitializeBaseMcb),
    export!(Implemented, fsrtl::mcb::FsRtlInitializeBaseMcbEx),
    export!(Implemented, fsrtl::mcb::FsRtlUninitializeBaseMcb),
    export!(Implemented, fsrtl::mcb::FsRtlResetBaseMcb),
    export!(Implemented, fsrtl::mcb::FsRtlAddBaseMcbEntry),
    export!(Implemented, fsrtl::mcb::FsRtlAddBaseMcbEntryEx),
    export!(Implemented, fsrtl::mcb::FsRtlRemoveBaseMcbEntry),
    export!(Implemented, fsrtl::mcb::FsRtlTruncateBaseMcb),
    export!(Implemented, fsrtl::mcb::FsRtlLookupBaseMcbEntry),
    export!(Implemented, fsrtl::mcb::FsRtlLookupLastBaseMcbEntry),
    export!(Implemented, fsrtl::mcb::FsRtlLookupLastBaseMcbEntryAndIndex),
    export!(Implemented, fsrtl::mcb::FsRtlGetNextBaseMcbEntry),
    export!(Implemented, fsrtl::mcb::FsRtlNumberOfRunsInBaseMcb),
    export!(Implemented, fsrtl::eof::FsRtlInitializeEofLock),
    export!(Implemented, fsrtl::eof::FsRtlAcquireEofLock),
    export!(Implemented, fsrtl::eof::FsRtlReleaseEofLock),
    export!(Implemented, fsrtl::eof::FsRtlGetIoAtEof),
    export!(Implemented, fsrtl::eof::FsRtlAcquireHeaderMutex),
    export!(Implemented, fsrtl::eof::FsRtlTryToAcquireHeaderMutex),
    export!(Implemented, fsrtl::eof::FsRtlReleaseHeaderMutex),
    export!(Implemented, fsrtl::overflow::FsRtlPostStackOverflow),
    export!(
        Implemented,
        fsrtl::overflow::FsRtlPostPagingFileStackOverflow
    ),
    export!(Implemented, fsrtl::name::FsRtlDissectName),
    export!(Implemented, fsrtl::name::FsRtlAreNamesEqual),
    export!(Implemented, fsrtl::name::FsRtlDoesNameContainWildCards),
    export!(Implemented, fsrtl::name::FsRtlIsFatDbcsLegal),
    export!(Implemented, fsrtl::name::FsRtlIsDbcsInExpression),
    export!(Implemented, fsrtl::name::FsRtlIsNameInUnUpcasedExpression),
    export!(Implemented, fsrtl::lock::FsRtlInitializeFileLock),
    export!(Implemented, fsrtl::lock::FsRtlUninitializeFileLock),
    export!(Implemented, fsrtl::lock::FsRtlProcessFileLock),
    export!(Implemented, fsrtl::lock::FsRtlPrivateLock),
    export!(Implemented, fsrtl::lock::FsRtlCheckLockForReadAccess),
    export!(Implemented, fsrtl::lock::FsRtlCheckLockForWriteAccess),
    export!(Implemented, fsrtl::lock::FsRtlCheckLockForOplockRequest),
    export!(Implemented, fsrtl::lock::FsRtlFastCheckLockForRead),
    export!(Implemented, fsrtl::lock::FsRtlFastCheckLockForWrite),
    export!(Implemented, fsrtl::lock::FsRtlAreThereWaitingFileLocks),
    export!(
        Implemented,
        fsrtl::lock::FsRtlAreThereCurrentOrInProgressFileLocks
    ),
    export!(Implemented, fsrtl::lock::FsRtlFastUnlockSingle),
    export!(Implemented, fsrtl::lock::FsRtlFastUnlockAll),
    export!(Implemented, fsrtl::lock::FsRtlFastUnlockAllByKey),
    export!(Implemented, fsrtl::oplock::FsRtlInitializeOplock),
    export!(Implemented, fsrtl::oplock::FsRtlUninitializeOplock),
    export!(Implemented, fsrtl::oplock::FsRtlCheckOplock),
    export!(Implemented, fsrtl::oplock::FsRtlCheckOplockEx),
    export!(Implemented, fsrtl::oplock::FsRtlCheckOplockEx2),
    export!(Implemented, fsrtl::oplock::FsRtlOplockBreakH),
    export!(Implemented, fsrtl::oplock::FsRtlOplockIsFastIoPossible),
    export!(Implemented, fsrtl::oplock::FsRtlCurrentBatchOplock),
    export!(Implemented, fsrtl::oplock::FsRtlCurrentOplockH),
    export!(Implemented, fsrtl::oplock::FsRtlOplockIsSharedRequest),
    export!(Implemented, fsrtl::oplock::FsRtlOplockFsctrl),
    export!(
        Implemented,
        fsrtl::oplock::FsRtlOplockGetAnyBreakOwnerProcess
    ),
    export!(Implemented, fsrtl::notify::FsRtlNotifyInitializeSync),
    export!(Implemented, fsrtl::notify::FsRtlNotifyUninitializeSync),
    export!(Implemented, fsrtl::notify::FsRtlNotifyFullChangeDirectory),
    export!(
        Implemented,
        fsrtl::notify::FsRtlNotifyFilterChangeDirectoryLite
    ),
    export!(Implemented, fsrtl::notify::FsRtlNotifyFullReportChange),
    export!(Implemented, fsrtl::notify::FsRtlNotifyFilterReportChange),
    export!(
        Implemented,
        fsrtl::notify::FsRtlNotifyFilterReportChangeLiteEx
    ),
    export!(Implemented, fsrtl::notify::FsRtlNotifyCleanup),
    export!(Implemented, fsrtl::tunnel::FsRtlInitializeTunnelCache),
    export!(Implemented, fsrtl::tunnel::FsRtlDeleteTunnelCache),
    export!(Implemented, fsrtl::tunnel::FsRtlAddToTunnelCache),
    export!(Implemented, fsrtl::tunnel::FsRtlAddToTunnelCacheEx),
    export!(Implemented, fsrtl::tunnel::FsRtlFindInTunnelCache),
    export!(Implemented, fsrtl::tunnel::FsRtlFindInTunnelCacheEx),
    export!(Implemented, fsrtl::tunnel::FsRtlDeleteKeyFromTunnelCache),
    export!(Implemented, fsrtl::volume::FsRtlNotifyVolumeEvent),
    export!(Implemented, fsrtl::volume::FsRtlNotifyVolumeEventEx),
    export!(Implemented, fsrtl::volume::FsRtlDismountComplete),
    export!(Implemented, fsrtl::device::FsRtlVolumeDeviceToCorrelationId),
    export!(Implemented, fsrtl::device::FsRtlGetSectorSizeInformation),
    export!(Implemented, fsrtl::device::FsRtlGetEcpListFromIrp),
    export!(
        Implemented,
        fsrtl::device::FsRtlAreVolumeStartupApplicationsComplete
    ),
    export!(Implemented, fsrtl::device::FsRtlUpdateDiskCounters),
    export!(Implemented, fsrtl::device::FsRtlBalanceReads),
    export!(Implemented, fsrtl::status::FsRtlIsNtstatusExpected),
    export!(Implemented, fsrtl::status::FsRtlNormalizeNtstatus),
    export!(Implemented, fsrtl::status::FsRtlIsTotalDeviceFailure),
    export!(
        Implemented,
        fsrtl::ecp::FsRtlAllocateExtraCreateParameterList
    ),
    export!(
        Implemented,
        fsrtl::ecp::FsRtlInitializeExtraCreateParameterList
    ),
    export!(Implemented, fsrtl::ecp::FsRtlFreeExtraCreateParameterList),
    export!(Implemented, fsrtl::ecp::FsRtlAllocateExtraCreateParameter),
    export!(Implemented, fsrtl::ecp::FsRtlInitializeExtraCreateParameter),
    export!(Implemented, fsrtl::ecp::FsRtlFreeExtraCreateParameter),
    export!(Implemented, fsrtl::ecp::FsRtlInsertExtraCreateParameter),
    export!(Implemented, fsrtl::ecp::FsRtlFindExtraCreateParameter),
    export!(Implemented, fsrtl::ecp::FsRtlRemoveExtraCreateParameter),
    export!(Implemented, fsrtl::ecp::FsRtlGetNextExtraCreateParameter),
    export!(Implemented, fsrtl::ecp::FsRtlAcknowledgeEcp),
    export!(Implemented, fsrtl::ecp::FsRtlIsEcpAcknowledged),
    export!(Implemented, fsrtl::ecp::FsRtlIsEcpFromUserMode),
    export!(Implemented, fsrtl::ecp::FsRtlPrepareToReuseEcp),
    export!(Implemented, fsrtl::ecp::FsRtlSetEcpListIntoIrp),
    export!(
        Implemented,
        fsrtl::ecp::FsRtlInitExtraCreateParameterLookasideList
    ),
    export!(
        Implemented,
        fsrtl::ecp::FsRtlDeleteExtraCreateParameterLookasideList
    ),
    export!(
        Implemented,
        fsrtl::ecp::FsRtlAllocateExtraCreateParameterFromLookasideList
    ),
    export!(Implemented, fsrtl::context::FsRtlInsertPerStreamContext),
    export!(
        Implemented,
        fsrtl::context::FsRtlLookupPerStreamContextInternal
    ),
    export!(Implemented, fsrtl::context::FsRtlRemovePerStreamContext),
    export!(Implemented, fsrtl::context::FsRtlInsertPerFileContext),
    export!(Implemented, fsrtl::context::FsRtlLookupPerFileContext),
    export!(Implemented, fsrtl::context::FsRtlRemovePerFileContext),
    export!(Implemented, fsrtl::context::FsRtlTeardownPerFileContexts),
    export!(Implemented, fsrtl::context::FsRtlInsertPerFileObjectContext),
    export!(Implemented, fsrtl::context::FsRtlLookupPerFileObjectContext),
    export!(Implemented, fsrtl::context::FsRtlRemovePerFileObjectContext),
    export!(Implemented, fsrtl::context::FsRtlRegisterFltMgrCalls),
    export!(Implemented, fsrtl::lock::FsRtlAllocateFileLock),
    export!(Implemented, fsrtl::lock::FsRtlFreeFileLock),
    export!(Implemented, fsrtl::oplock::FsRtlCurrentOplock),
    export!(Implemented, fsrtl::oplock::FsRtlOplockBreakToNone),
    export!(Implemented, fsrtl::oplock::FsRtlOplockBreakToNoneEx),
    export!(Implemented, fsrtl::oplock::FsRtlOplockFsctrlEx),
    export!(Implemented, fsrtl::oplock::FsRtlOplockKeysEqual),
    export!(Implemented, fsrtl::notify::FsRtlNotifyFilterChangeDirectory),
    export!(Implemented, fsrtl::FsRtlCancellableWaitForSingleObject),
    export!(Implemented, fsrtl::FsRtlCancellableWaitForMultipleObjects),
    export!(Implemented, fsrtl::FsRtlIsPagingFile),
    export!(Implemented, fsrtl::FsRtlIsMobileOS),
    export!(
        Implemented,
        fsrtl::FsRtlIsNonEmptyDirectoryReparsePointAllowed
    ),
    export!(Implemented, fsrtl::FsRtlSetDriverBacking),
    export!(Implemented, fsrtl::FsRtlCreateSectionForDataScan),
    export!(Implemented, fsrtl::FsRtlValidateReparsePointBuffer),
    export!(Implemented, fsrtl::FsRtlChangeBackingFileObject),
    export!(Implemented, fsrtl::FsRtlHeatInit),
    export!(Implemented, fsrtl::FsRtlHeatLogIo),
    export!(Implemented, fsrtl::FsRtlHeatUninit),
    export!(Implemented, fsrtl::FsRtlIsExtentDangling),
    export!(Implemented, fsrtl::FsRtlGetCurrentProcessLoaderList),
    export!(Implemented, fsrtl::FsRtlIs32BitProcess),
    export!(Implemented, fsrtl::FsRtlSendModernAppTermination),
    export!(Implemented, fsrtl::FsRtlRegisterMupCalls),
    export!(Implemented, fsrtl::oplock::FsRtlCheckUpperOplock),
    export!(Implemented, fsrtl::oplock::FsRtlUpperOplockFsctrl),
    export!(Implemented, fsrtl::lock::FsRtlGetNextFileLock),
    export!(Implemented, fsrtl::FsRtlRegisterUncProviderEx2),
    export!(Implemented, fsrtl::FsRtlDeregisterUncProvider),
    export!(Implemented, fsrtl::FsRtlLogCcFlushError),
];
