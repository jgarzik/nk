//! Typed, safe accessors for the `KUSER_SHARED_DATA` page.
//!
//! Backed by a compile-time-bounded [`MmioRegion`] minted once in
//! `kcore::time::init` right after mapping `SHARED_DATA`. All kernel reads and
//! writes of `KUSER_SHARED_DATA` fields flow through [`KuserShared`], keeping
//! volatile pointer arithmetic out of `kcore`, `arch`, and `executive`.

#![deny(unsafe_code)]

use crate::kcore::spinlock::{Rank, SpinLock};
use crate::lib::kcore::BootOnce;
use crate::memory::{PAGE_SIZE, io::MmioRegion};
use nk_ntabi::ke::{
    SHARED_ACTIVE_GROUP_COUNT, SHARED_ACTIVE_PROCESSOR_COUNT, SHARED_IMAGE_FILE_EXECUTION_OPTIONS,
    SHARED_PROCESSOR_FEATURES, SHARED_UNPARKED_PROCESSOR_COUNT, SHARED_XSTATE_ENABLED,
    SHARED_XSTATE_SUPERVISOR,
};

static KUSER: BootOnce<MmioRegion<'static, PAGE_SIZE>> = BootOnce::new();
static IFEO_FLAGS: SpinLock<u32> = SpinLock::new(Rank::TableLeaf, 0);

/// Handle to the permanently mapped 4 KiB `KUSER_SHARED_DATA` page.
#[derive(Clone, Copy)]
pub(crate) struct KuserShared {
    region: MmioRegion<'static, PAGE_SIZE>,
}

impl KuserShared {
    /// Register the permanently mapped `KUSER_SHARED_DATA` region once during
    /// `kcore::time::init` and return a typed handle to it.
    pub(crate) fn init(region: MmioRegion<'static, PAGE_SIZE>) -> Self {
        KUSER.init(region);
        Self { region }
    }

    /// Return the `KUSER_SHARED_DATA` handle once initialized (`None` before
    /// `kcore::time::init`).
    #[inline]
    pub(crate) fn try_get() -> Option<Self> {
        KUSER.try_get().copied().map(|region| Self { region })
    }

    /// Return the `KUSER_SHARED_DATA` handle (panics if called before
    /// `kcore::time::init`).
    #[inline]
    pub(crate) fn get() -> Self {
        Self {
            region: *KUSER.get(),
        }
    }

    #[inline(always)]
    pub(crate) fn write_u8<const OFFSET: usize>(self, val: u8) {
        self.region.write_u8::<OFFSET>(val);
    }

    #[inline(always)]
    #[allow(dead_code)]
    pub(crate) fn read_u16<const OFFSET: usize>(self) -> u16 {
        self.region.read_u16::<OFFSET>()
    }

    #[inline(always)]
    pub(crate) fn write_u16<const OFFSET: usize>(self, val: u16) {
        self.region.write_u16::<OFFSET>(val);
    }

    #[inline(always)]
    #[allow(dead_code)]
    pub(crate) fn read_u32<const OFFSET: usize>(self) -> u32 {
        self.region.read_u32::<OFFSET>()
    }

    #[inline(always)]
    pub(crate) fn write_u32<const OFFSET: usize>(self, val: u32) {
        self.region.write_u32::<OFFSET>(val);
    }

    #[inline(always)]
    pub(crate) fn read_u64<const OFFSET: usize>(self) -> u64 {
        self.region.read_u64::<OFFSET>()
    }

    #[inline(always)]
    pub(crate) fn write_u64<const OFFSET: usize>(self, val: u64) {
        self.region.write_u64::<OFFSET>(val);
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn write_val<const OFFSET: usize, T: nk_pod::IntoBytes>(self, val: T) {
        self.region.write_val::<OFFSET, T>(val);
    }

    /// Write a UTF-16 code-unit slice starting at `OFFSET`.
    #[inline]
    pub(crate) fn write_utf16<const OFFSET: usize>(self, units: &[u16]) {
        let bytes = units
            .len()
            .checked_mul(2)
            .expect("KuserShared::write_utf16 length overflow");
        assert!(
            OFFSET
                .checked_add(bytes)
                .is_some_and(|end| end <= PAGE_SIZE),
            "KuserShared::write_utf16 out of bounds",
        );
        for (i, ch) in units.iter().enumerate() {
            self.region.write16(OFFSET + i * 2, *ch);
        }
    }

    /// Set a single `KUSER_SHARED_DATA.ProcessorFeatures[index]` entry (`0..64`).
    #[inline]
    pub(crate) fn write_processor_feature(self, index: usize, present: bool) {
        if index < 64 {
            self.region
                .write8(SHARED_PROCESSOR_FEATURES + index, u8::from(present));
        }
    }

    /// Read `KUSER_SHARED_DATA.ProcessorFeatures[feature]` (`0` if out of range
    /// or before `kcore::time::init`).
    #[inline]
    pub(crate) fn processor_feature(feature: u32) -> u8 {
        if feature >= 64 {
            return 0;
        }
        let Some(kuser) = Self::try_get() else {
            return 0;
        };
        kuser
            .region
            .read8(SHARED_PROCESSOR_FEATURES + feature as usize)
    }

    /// Read enabled user + supervisor XState feature bits masked by `mask`.
    #[inline]
    pub(crate) fn enabled_extended_features(mask: u64) -> u64 {
        let kuser = Self::get();
        let user = kuser.read_u64::<SHARED_XSTATE_ENABLED>();
        let supervisor = kuser.read_u64::<SHARED_XSTATE_SUPERVISOR>();
        (user | supervisor) & mask
    }

    /// Update processor and group counts once APs have come online.
    #[inline]
    pub(crate) fn update_processor_counts(active: u32, unparked: u16, active_groups: u8) {
        let kuser = Self::get();
        kuser.write_u32::<SHARED_ACTIVE_PROCESSOR_COUNT>(active);
        kuser.write_u16::<SHARED_UNPARKED_PROCESSOR_COUNT>(unparked);
        kuser.write_u8::<SHARED_ACTIVE_GROUP_COUNT>(active_groups);
    }

    /// Atomically update `KUSER_SHARED_DATA.ImageFileExecutionOptions`
    /// (`(cur | enable) & !disable`), returning the new flags value.
    pub(crate) fn update_image_file_execution_options(enable: u32, disable: u32) -> u32 {
        let mut flags = IFEO_FLAGS.lock();
        let next = (*flags | enable) & !disable;
        *flags = next;
        if let Some(kuser) = Self::try_get() {
            kuser.write_u32::<SHARED_IMAGE_FILE_EXECUTION_OPTIONS>(next);
        }
        next
    }
}
