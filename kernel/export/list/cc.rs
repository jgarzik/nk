//! Exports implemented in `kernel/cc`.

use super::super::{Export, NT, State};
use crate::arch;
use crate::cc;

pub(in crate::export) static EXPORTS: &[Export] = &[
    export_entry!(
        Implemented,
        "CcInitializeCacheMap",
        arch::seh::nk_entry_CcInitializeCacheMap
    ),
    export!(Implemented, cc::map::CcInitializeCacheMapEx),
    export!(Implemented, cc::map::CcUninitializeCacheMap),
    export_entry!(Implemented, "CcMapData", arch::seh::nk_entry_CcMapData),
    export_entry!(Implemented, "CcPinRead", arch::seh::nk_entry_CcPinRead),
    export_entry!(
        Implemented,
        "CcPinMappedData",
        arch::seh::nk_entry_CcPinMappedData
    ),
    export_entry!(
        Implemented,
        "CcPreparePinWrite",
        arch::seh::nk_entry_CcPreparePinWrite
    ),
    export!(Implemented, cc::pin::CcSetDirtyPinnedData),
    export!(Implemented, cc::pin::CcUnpinData),
    export!(Implemented, cc::pin::CcRemapBcb),
    export!(Implemented, cc::pin::CcRepinBcb),
    export!(Implemented, cc::pin::CcUnpinRepinnedBcb),
    export!(Implemented, cc::pin::CcGetFileObjectFromBcb),
    export_entry!(Implemented, "CcCopyRead", arch::seh::nk_entry_CcCopyRead),
    export_entry!(
        Implemented,
        "CcCopyReadEx",
        arch::seh::nk_entry_CcCopyReadEx
    ),
    export!(Implemented, cc::copy::CcAsyncCopyRead),
    export_entry!(Implemented, "CcCopyWrite", arch::seh::nk_entry_CcCopyWrite),
    export_entry!(
        Implemented,
        "CcCopyWriteEx",
        arch::seh::nk_entry_CcCopyWriteEx
    ),
    export!(Implemented, cc::copy::CcCopyWriteWontFlush),
    export_entry!(Implemented, "CcMdlRead", arch::seh::nk_entry_CcMdlRead),
    export!(Implemented, cc::mdl::CcMdlReadComplete),
    export_entry!(
        Implemented,
        "CcPrepareMdlWrite",
        arch::seh::nk_entry_CcPrepareMdlWrite
    ),
    export_entry!(
        Implemented,
        "CcMdlWriteComplete",
        arch::seh::nk_entry_CcMdlWriteComplete
    ),
    export!(Implemented, cc::mdl::CcMdlWriteAbort),
    export!(Implemented, cc::flush::CcFlushCache),
    export!(Implemented, cc::flush::CcFlushCacheToLsn),
    export!(Implemented, cc::flush::CcIsThereDirtyData),
    export!(Implemented, cc::CcSetLogHandleForFileEx),
    export!(Implemented, cc::CcGetDirtyPages),
    export!(Implemented, cc::CcIsThereDirtyLoggedPages),
    export!(Implemented, cc::CcSetLoggedDataThreshold),
    export!(Implemented, cc::CcGetCachedDirtyPageCountForFile),
    export!(Implemented, cc::CcSetParallelFlushFile),
    export!(Implemented, cc::CcIsCacheManagerCallbackNeeded),
    export!(Implemented, cc::CcErrorCallbackRoutine),
    export!(Implemented, cc::size::CcPurgeCacheSection),
    export!(Implemented, cc::size::CcUnmapFileOffsetFromSystemCache),
    export!(Implemented, cc::size::CcCoherencyFlushAndPurgeCache),
    export_entry!(
        Implemented,
        "CcSetFileSizes",
        arch::seh::nk_entry_CcSetFileSizes
    ),
    export!(Implemented, cc::size::CcSetFileSizesEx),
    export_entry!(Implemented, "CcZeroData", arch::seh::nk_entry_CcZeroData),
    export!(Implemented, cc::size::CcSetReadAheadGranularity),
    export!(Implemented, cc::size::CcSetAdditionalCacheAttributes),
    export!(Implemented, cc::size::CcSetAdditionalCacheAttributesEx),
    export!(Implemented, cc::throttle::CcCanIWrite),
    export!(Implemented, cc::throttle::CcDeferWrite),
    export!(Implemented, cc::lazy::CcWaitForCurrentLazyWriterActivity),
    export_entry!(
        Implemented,
        "CcFastCopyRead",
        arch::seh::nk_entry_CcFastCopyRead
    ),
    export_entry!(
        Implemented,
        "CcFastCopyWrite",
        arch::seh::nk_entry_CcFastCopyWrite
    ),
    export!(Implemented, cc::size::CcSetReadAheadGranularityEx),
];
