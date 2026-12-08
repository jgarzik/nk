//! Strongly typed physical addresses, page frame numbers, page counts, and
//! page-table entry words.
//!
//! Keeping [`Pa`], [`Pfn`], [`PageCount`], [`ProtoPte`], and [`Pte`] distinct
//! prevents confusing byte addresses with 4 KiB frame indices, page counts with
//! byte counts, or prototype PTEs with hardware page-table entries. None of
//! these types implement implicit `From<u64>` or `Into<u64>`: every conversion
//! crosses a named boundary method.

use crate::PAGE_SIZE;
use core::fmt;
use core::marker::PhantomData;

/// Physical byte address.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct Pa(u64);

impl Pa {
    pub const ZERO: Self = Self(0);

    #[inline]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn from_pfn(pfn: Pfn) -> Self {
        Self(pfn.0 << 12)
    }

    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub const fn pfn(self) -> Pfn {
        Pfn(self.0 >> 12)
    }

    #[inline]
    pub const fn page_offset(self) -> u64 {
        self.0 & (PAGE_SIZE - 1)
    }

    #[inline]
    pub const fn is_page_aligned(self) -> bool {
        self.0 & (PAGE_SIZE - 1) == 0
    }

    #[inline]
    pub const fn is_aligned(self, align: u64) -> bool {
        self.0.is_multiple_of(align)
    }

    #[inline]
    pub const fn page_floor(self) -> Self {
        Self(self.0 & !(PAGE_SIZE - 1))
    }

    #[inline]
    pub const fn align_down(self, align: u64) -> Self {
        Self(self.0 & !(align - 1))
    }

    #[inline]
    pub const fn checked_add(self, bytes: u64) -> Option<Self> {
        match self.0.checked_add(bytes) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[inline]
    pub const fn checked_sub(self, bytes: u64) -> Option<Self> {
        match self.0.checked_sub(bytes) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[inline]
    pub const fn checked_add_pages(self, pages: PageCount) -> Option<Self> {
        match pages.checked_bytes() {
            Some(bytes) => self.checked_add(bytes),
            None => None,
        }
    }

    #[inline]
    pub const fn checked_diff(self, start: Self) -> Option<u64> {
        self.0.checked_sub(start.0)
    }

    #[inline]
    pub const fn saturating_add(self, bytes: u64) -> Self {
        Self(self.0.saturating_add(bytes))
    }
}

impl fmt::Debug for Pa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Pa({:#x})", self.0)
    }
}

impl fmt::Display for Pa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}", self.0)
    }
}

impl fmt::LowerHex for Pa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::LowerHex::fmt(&self.0, f)
    }
}

impl fmt::UpperHex for Pa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::UpperHex::fmt(&self.0, f)
    }
}

/// 4 KiB physical page frame number (`pa >> 12`).
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct Pfn(u64);

impl Pfn {
    pub const ZERO: Self = Self(0);
    pub const MAX: Self = Self(u64::MAX);

    #[inline]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn from_pa(pa: Pa) -> Self {
        pa.pfn()
    }

    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn as_usize(self) -> usize {
        self.0 as usize
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub const fn pa(self) -> Pa {
        Pa(self.0 << 12)
    }

    #[inline]
    pub const fn checked_pa(self) -> Option<Pa> {
        match self.0.checked_mul(PAGE_SIZE) {
            Some(v) => Some(Pa(v)),
            None => None,
        }
    }

    #[inline]
    pub const fn checked_add(self, count: PageCount) -> Option<Self> {
        match self.0.checked_add(count.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[inline]
    pub const fn checked_add_one(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[inline]
    pub const fn checked_sub(self, count: PageCount) -> Option<Self> {
        match self.0.checked_sub(count.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[inline]
    pub const fn checked_diff(self, start: Self) -> Option<PageCount> {
        match self.0.checked_sub(start.0) {
            Some(v) => Some(PageCount(v)),
            None => None,
        }
    }

    #[inline]
    pub const fn saturating_add(self, count: PageCount) -> Self {
        Self(self.0.saturating_add(count.0))
    }

    #[inline]
    pub const fn checked_next_multiple_of(self, align: PageCount) -> Option<Self> {
        match self.0.checked_next_multiple_of(align.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Iterate `count` consecutive frame numbers starting at `self`.
    #[inline]
    pub fn range(self, count: PageCount) -> impl Iterator<Item = Self> {
        let start = self.0;
        let end = start.saturating_add(count.0);
        (start..end).map(Self)
    }
}

impl fmt::Debug for Pfn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Pfn({:#x})", self.0)
    }
}

impl fmt::Display for Pfn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}", self.0)
    }
}

impl fmt::LowerHex for Pfn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::LowerHex::fmt(&self.0, f)
    }
}

impl fmt::UpperHex for Pfn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::UpperHex::fmt(&self.0, f)
    }
}

/// A count of 4 KiB pages.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct PageCount(u64);

impl PageCount {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);

    #[inline]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn from_usize(n: usize) -> Self {
        Self(n as u64)
    }

    #[inline]
    pub const fn from_bytes_ceil(bytes: u64) -> Self {
        Self(bytes.div_ceil(PAGE_SIZE))
    }

    #[inline]
    pub const fn from_bytes_floor(bytes: u64) -> Self {
        Self(bytes / PAGE_SIZE)
    }

    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn as_usize(self) -> usize {
        self.0 as usize
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub const fn bytes(self) -> u64 {
        self.0 * PAGE_SIZE
    }

    #[inline]
    pub const fn bytes_usize(self) -> usize {
        self.0 as usize * PAGE_SIZE as usize
    }

    #[inline]
    pub const fn checked_bytes(self) -> Option<u64> {
        self.0.checked_mul(PAGE_SIZE)
    }

    #[inline]
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.0.checked_add(rhs.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[inline]
    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        match self.0.checked_sub(rhs.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[inline]
    pub const fn saturating_add(self, rhs: Self) -> Self {
        Self(self.0.saturating_add(rhs.0))
    }

    #[inline]
    pub const fn saturating_sub(self, rhs: Self) -> Self {
        Self(self.0.saturating_sub(rhs.0))
    }
}

impl fmt::Debug for PageCount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PageCount({})", self.0)
    }
}

impl fmt::Display for PageCount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// An encoded prototype PTE word inside a section's subsection array.
///
/// Prototype PTEs are never walked by hardware and use NK's architecture-neutral
/// encoding ([`crate::pte::Proto`]), keeping them type-distinct from hardware
/// [`Pte`].
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct ProtoPte(u64);

impl ProtoPte {
    pub const ZERO: Self = Self(0);

    #[inline]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub const fn is_valid(self) -> bool {
        self.0 & 1 != 0
    }

    #[inline]
    pub fn encode(proto: crate::pte::Proto) -> Self {
        proto.encode()
    }

    #[inline]
    pub fn decode(self) -> crate::pte::Proto {
        crate::pte::Proto::decode(self)
    }
}

impl fmt::Debug for ProtoPte {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProtoPte({:#018x})", self.0)
    }
}

/// Decoded leaf page-table entry returned by [`Pte::decode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodedPte {
    /// Hardware-valid leaf entry mapping `pfn`.
    Present {
        pfn: Pfn,
        writable: bool,
        logical_writable: bool,
        user: bool,
        executable: bool,
        dirty: bool,
        cow: bool,
        cache: crate::pt::Cache,
    },
    /// Non-present software PTE (bit 0 clear).
    Software(crate::pte::UserSwPte),
}

/// Architecture-typed hardware page-table entry word.
#[repr(transparent)]
pub struct Pte<A>(u64, PhantomData<fn() -> A>);

impl<A> Clone for Pte<A> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<A> Copy for Pte<A> {}

impl<A> Default for Pte<A> {
    #[inline]
    fn default() -> Self {
        Self::ZERO
    }
}

impl<A> PartialEq for Pte<A> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl<A> Eq for Pte<A> {}

impl<A> fmt::Debug for Pte<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Pte({:#018x})", self.0)
    }
}

impl<A> Pte<A> {
    pub const ZERO: Self = Self(0, PhantomData);

    #[inline]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw, PhantomData)
    }

    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub const fn software(sw: crate::pte::UserSwPte) -> Self {
        Self(sw.encode(), PhantomData)
    }

    #[inline]
    pub fn prototype_pointer(proto_va: u64) -> Self {
        Self(crate::pte::prototype_pointer(proto_va), PhantomData)
    }

    #[inline]
    pub fn prototype_target(self) -> Option<u64> {
        crate::pte::prototype_target(self.0)
    }

    #[inline]
    pub const fn with_bits(self, mask: u64) -> Self {
        Self(self.0 | mask, PhantomData)
    }

    #[inline]
    pub const fn clear_bits(self, mask: u64) -> Self {
        Self(self.0 & !mask, PhantomData)
    }
}

impl<A: crate::pt::Arch> Pte<A> {
    #[inline]
    pub fn table(arch: &A, pa: Pa) -> Self {
        Self(arch.table(pa), PhantomData)
    }

    #[inline]
    pub fn table_for(arch: &A, pa: Pa, user: bool) -> Self {
        Self(arch.table_for(pa, user), PhantomData)
    }

    #[inline]
    pub fn leaf(arch: &A, pa: Pa, level: u8, prot: crate::pt::Prot) -> Self {
        Self(arch.leaf(pa, level, prot), PhantomData)
    }

    #[inline]
    pub fn is_present(self, arch: &A) -> bool {
        arch.present(self.0)
    }

    #[inline]
    pub fn is_leaf(self, arch: &A, level: u8) -> bool {
        arch.is_leaf(self.0, level)
    }

    #[inline]
    pub fn pa(self, arch: &A) -> Pa {
        arch.addr(self.0)
    }

    #[inline]
    pub fn pfn(self, arch: &A) -> Pfn {
        arch.addr(self.0).pfn()
    }

    #[inline]
    pub fn writable(self, arch: &A) -> bool {
        arch.writable(self.0)
    }

    #[inline]
    pub fn logical_writable(self, arch: &A) -> bool {
        arch.logical_writable(self.0)
    }

    #[inline]
    pub fn user(self, arch: &A) -> bool {
        arch.user(self.0)
    }

    #[inline]
    pub fn executable(self, arch: &A) -> bool {
        arch.executable(self.0)
    }

    #[inline]
    pub fn dirty(self, arch: &A) -> bool {
        arch.dirty(self.0)
    }

    #[inline]
    pub fn clean(self, arch: &A) -> Self {
        Self(arch.clean(self.0), PhantomData)
    }

    #[inline]
    pub fn has_cow(self, arch: &A) -> bool {
        (self.0 & arch.cow_bit()) != 0
    }

    #[inline]
    pub fn with_cow(self, arch: &A) -> Self {
        Self(self.0 | arch.cow_bit(), PhantomData)
    }

    #[inline]
    pub fn is_write_watch_armed(self, arch: &A) -> bool {
        arch.is_write_watch_armed(self.0)
    }

    #[inline]
    pub fn arm_write_watch(self, arch: &A) -> Self {
        Self(arch.arm_write_watch(self.0), PhantomData)
    }

    #[inline]
    pub fn disarm_write_watch(self, arch: &A) -> Self {
        Self(arch.disarm_write_watch(self.0), PhantomData)
    }

    #[inline]
    pub fn cache(self, arch: &A) -> crate::pt::Cache {
        arch.cache(self.0)
    }

    #[inline]
    pub fn set_cache(self, arch: &A, level: u8, cache: crate::pt::Cache) -> Self {
        Self(arch.set_cache(self.0, level, cache), PhantomData)
    }

    /// Decode a leaf PTE into either a present hardware mapping or a software
    /// PTE (`UserSwPte`).
    #[inline]
    pub fn decode(self, arch: &A) -> DecodedPte {
        if arch.present(self.0) {
            DecodedPte::Present {
                pfn: arch.addr(self.0).pfn(),
                writable: arch.writable(self.0),
                logical_writable: arch.logical_writable(self.0),
                user: arch.user(self.0),
                executable: arch.executable(self.0),
                dirty: arch.dirty(self.0),
                cow: (self.0 & arch.cow_bit()) != 0,
                cache: arch.cache(self.0),
            }
        } else {
            DecodedPte::Software(crate::pte::UserSwPte::decode(self.0))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pt::{Aarch64, Cache, Prot, X86_64};
    use crate::pte::{Proto, UserSwPte};

    #[test]
    fn pa_pfn_page_count_conversions_and_checked_math() {
        let pfn = Pfn::new(0x123);
        let pa = pfn.pa();
        assert_eq!(pa, Pa::new(0x123_000));
        assert_eq!(pa.pfn(), pfn);
        assert!(pa.is_page_aligned());
        let inside = pa.checked_add(0x456).unwrap();
        assert!(!inside.is_page_aligned());
        assert_eq!(inside.page_offset(), 0x456);
        assert_eq!(inside.page_floor(), pa);
        assert_eq!(inside.pfn(), pfn);

        assert_eq!(Pa::new(u64::MAX).checked_add(1), None);
        assert_eq!(Pfn::MAX.checked_add(PageCount::ONE), None);
        assert_eq!(Pfn::MAX.checked_pa(), None);
        assert_eq!(PageCount::from_bytes_ceil(0), PageCount::ZERO);
        assert_eq!(PageCount::from_bytes_ceil(1), PageCount::ONE);
        assert_eq!(PageCount::from_bytes_ceil(PAGE_SIZE), PageCount::ONE);
        assert_eq!(PageCount::from_bytes_ceil(PAGE_SIZE + 1), PageCount::new(2));
        assert_eq!(
            Pfn::new(10)
                .range(PageCount::new(3))
                .collect::<alloc::vec::Vec<_>>(),
            [Pfn::new(10), Pfn::new(11), Pfn::new(12)]
        );
    }

    #[test]
    fn pte_decode_distinguishes_present_and_software() {
        let leaf = Pte::leaf(&X86_64, Pa::new(0x5000), 0, Prot::USER_RW).with_cow(&X86_64);
        assert_eq!(
            leaf.decode(&X86_64),
            DecodedPte::Present {
                pfn: Pfn::new(5),
                writable: true,
                logical_writable: true,
                user: true,
                executable: false,
                dirty: false,
                cow: true,
                cache: Cache::Cached,
            }
        );

        let sw = Pte::<X86_64>::software(UserSwPte::Transition {
            pfn: Pfn::new(0x42),
            mm_prot: 4,
        });
        assert_eq!(
            sw.decode(&X86_64),
            DecodedPte::Software(UserSwPte::Transition {
                pfn: Pfn::new(0x42),
                mm_prot: 4,
            })
        );

        let arm = Aarch64 {
            mair_normal: 3,
            mair_wc: 1,
            mair_device: 0,
        };
        let arm_leaf = Pte::leaf(&arm, Pa::new(0x9000), 0, Prot::USER_RX);
        assert_eq!(
            arm_leaf.decode(&arm),
            DecodedPte::Present {
                pfn: Pfn::new(9),
                writable: false,
                logical_writable: false,
                user: true,
                executable: true,
                dirty: false,
                cow: false,
                cache: Cache::Cached,
            }
        );

        let proto = ProtoPte::encode(Proto::Valid(Pfn::new(0x77)));
        assert!(proto.is_valid());
        assert_eq!(proto.decode(), Proto::Valid(Pfn::new(0x77)));
    }
}
