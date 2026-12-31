//! Strongly typed physical addresses, page frame numbers, page counts, and
//! prototype page-table entry words.
//!
//! Keeping [`Pa`], [`Pfn`], [`PageCount`], and [`ProtoPte`] distinct prevents
//! confusing byte addresses with 4 KiB frame indices, page counts with byte
//! counts, or prototype PTEs with raw integers. None of these types implement
//! implicit `From<u64>` or `Into<u64>`: every conversion crosses a named
//! boundary method.

use crate::lib::memory::PAGE_SIZE;
use core::fmt;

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
    pub const fn checked_sub(self, count: PageCount) -> Option<Self> {
        match self.0.checked_sub(count.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[inline]
    pub const fn saturating_add(self, count: PageCount) -> Self {
        Self(self.0.saturating_add(count.0))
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
/// encoding ([`crate::lib::memory::pte::Proto`]), keeping them type-distinct from hardware
/// PTE words.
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
    pub const fn is_valid(self) -> bool {
        self.0 & 1 != 0
    }

    #[inline]
    pub fn encode(proto: crate::lib::memory::pte::Proto) -> Self {
        proto.encode()
    }

    #[inline]
    pub fn decode(self) -> crate::lib::memory::pte::Proto {
        crate::lib::memory::pte::Proto::decode(self)
    }
}

impl fmt::Debug for ProtoPte {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProtoPte({:#018x})", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lib::memory::pte::Proto;

    #[test]
    fn pa_pfn_page_count_conversions_and_checked_math() {
        let pfn = Pfn::new(0x123);
        let pa = pfn.pa();
        assert_eq!(pa, Pa::new(0x123_000));
        assert!(!pa.is_zero());
        assert!(Pa::ZERO.is_zero());
        assert_eq!(pa.pfn(), pfn);
        assert!(pa.is_page_aligned());
        assert!(pa.is_aligned(PAGE_SIZE));
        let inside = pa.checked_add(0x456).unwrap();
        assert!(!inside.is_page_aligned());
        assert_eq!(inside.page_offset(), 0x456);
        assert_eq!(inside.page_floor(), pa);
        assert_eq!(inside.align_down(0x100), Pa::new(0x123_400));
        assert_eq!(inside.pfn(), pfn);
        assert_eq!(inside.checked_sub(0x456), Some(pa));
        assert_eq!(Pa::ZERO.checked_sub(1), None);
        assert_eq!(
            pa.checked_add_pages(PageCount::new(2)),
            Some(Pa::new(0x125_000))
        );
        assert_eq!(pa.checked_add_pages(PageCount::new(u64::MAX)), None);
        assert_eq!(Pa::new(u64::MAX).checked_add(1), None);
        assert_eq!(Pa::new(u64::MAX).saturating_add(10), Pa::new(u64::MAX));
        assert_eq!(alloc::format!("{pa:?}"), "Pa(0x123000)");
        assert_eq!(alloc::format!("{pa}"), "0x123000");
        assert_eq!(alloc::format!("{pa:x}"), "123000");
        assert_eq!(alloc::format!("{pa:X}"), "123000");

        assert!(Pfn::ZERO.is_zero());
        assert!(!pfn.is_zero());
        assert_eq!(pfn.as_usize(), 0x123);
        assert_eq!(pfn.checked_pa(), Some(pa));
        assert_eq!(Pfn::MAX.checked_pa(), None);
        assert_eq!(pfn.checked_add(PageCount::ONE), Some(Pfn::new(0x124)));
        assert_eq!(Pfn::MAX.checked_add(PageCount::ONE), None);
        assert_eq!(pfn.checked_sub(PageCount::ONE), Some(Pfn::new(0x122)));
        assert_eq!(Pfn::ZERO.checked_sub(PageCount::ONE), None);
        assert_eq!(Pfn::MAX.saturating_add(PageCount::ONE), Pfn::MAX);
        assert_eq!(alloc::format!("{pfn:?}"), "Pfn(0x123)");
        assert_eq!(alloc::format!("{pfn}"), "0x123");
        assert_eq!(alloc::format!("{pfn:x}"), "123");
        assert_eq!(alloc::format!("{pfn:X}"), "123");

        assert!(PageCount::ZERO.is_zero());
        assert!(!PageCount::ONE.is_zero());
        assert_eq!(PageCount::from_usize(3).as_usize(), 3);
        assert_eq!(PageCount::from_bytes_ceil(0), PageCount::ZERO);
        assert_eq!(PageCount::from_bytes_ceil(1), PageCount::ONE);
        assert_eq!(PageCount::from_bytes_ceil(PAGE_SIZE), PageCount::ONE);
        assert_eq!(PageCount::from_bytes_ceil(PAGE_SIZE + 1), PageCount::new(2));
        assert_eq!(
            PageCount::from_bytes_floor(PAGE_SIZE * 2 - 1),
            PageCount::ONE
        );
        assert_eq!(PageCount::new(2).bytes(), 2 * PAGE_SIZE);
        assert_eq!(PageCount::new(2).checked_bytes(), Some(2 * PAGE_SIZE));
        assert_eq!(PageCount::new(u64::MAX).checked_bytes(), None);
        assert_eq!(
            PageCount::ONE.checked_add(PageCount::ONE),
            Some(PageCount::new(2))
        );
        assert_eq!(PageCount::new(u64::MAX).checked_add(PageCount::ONE), None);
        assert_eq!(
            PageCount::ONE.checked_sub(PageCount::ONE),
            Some(PageCount::ZERO)
        );
        assert_eq!(PageCount::ZERO.checked_sub(PageCount::ONE), None);
        assert_eq!(
            PageCount::new(u64::MAX).saturating_add(PageCount::ONE),
            PageCount::new(u64::MAX)
        );
        assert_eq!(
            PageCount::ZERO.saturating_sub(PageCount::ONE),
            PageCount::ZERO
        );
        assert_eq!(alloc::format!("{:?}", PageCount::new(5)), "PageCount(5)");
        assert_eq!(alloc::format!("{}", PageCount::new(5)), "5");
        assert_eq!(
            Pfn::new(10)
                .range(PageCount::new(3))
                .collect::<alloc::vec::Vec<_>>(),
            [Pfn::new(10), Pfn::new(11), Pfn::new(12)]
        );
    }

    #[test]
    fn proto_pte_encode_decode_and_debug() {
        let proto = ProtoPte::encode(Proto::Valid(Pfn::new(0x77)));
        assert!(proto.is_valid());
        assert_eq!(proto.decode(), Proto::Valid(Pfn::new(0x77)));
        assert_eq!(ProtoPte::from_raw(proto.raw()), proto);
        assert!(alloc::format!("{proto:?}").starts_with("ProtoPte(0x"));
    }
}
