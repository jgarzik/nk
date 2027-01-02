//! Software page-table entries: what an entry holds while it maps
//! nothing, and what a prototype PTE holds.
//!
//! NK keeps Windows' x64 encodings (`_MMPTE`), which no driver sees but
//! which are a compact and proven design. Bit 0 clear means "not valid"
//! to both processors NK runs on, so the same formats serve arm64; a
//! valid entry in a page table is the processor's own
//! (`pt::Arch::leaf`). A prototype PTE is never walked by a processor,
//! so its valid form is NK's: bit 0 set and the frame number.
//!
//! - prototype pointer (a page table's entry for a page of a section
//!   view): bit 10 set, bits 16-63 the address of the prototype PTE;
//! - transition (a prototype PTE whose frame is on a list or under
//!   I/O): bit 11 set, bit 10 clear, bits 12-47 the frame number;
//! - subsection (a prototype PTE whose page is in the file only): bit 10
//!   set, bits 16-63 the address of its subsection;
//! - protection, in the invalid forms: bits 5-9.

use crate::lib::memory::addr::{Pfn, ProtoPte};

/// Windows' protection code for read-write pages (`MM_READWRITE`).
pub const MM_READWRITE: u64 = 4;

const VALID: u64 = 1;
const PF_INDEX_SHIFT: u32 = 1;
const PF_INDEX_MASK: u64 = 0xF << PF_INDEX_SHIFT;
const PROTOTYPE: u64 = 1 << 10;
const TRANSITION: u64 = 1 << 11;
/// Marker bit for an explicitly decommitted page inside a lazily committed
/// (`default_committed`) private VAD (valid only when `VALID`, `PROTOTYPE`,
/// `TRANSITION`, and `page_offset` are all zero).
const DECOMMITTED: u64 = 1 << 12;
const PFN_MASK: u64 = 0x0000_FFFF_FFFF_F000;
const PROT_SHIFT: u32 = 5;
const PROT_MASK: u64 = 0x1F << PROT_SHIFT;

/// Software-available Copy-on-Write bit in a valid hardware PTE:
/// bit 9 (AVL) on x86-64, bit 55 (SW) on arm64 (checked via `pt::Arch`).
#[cfg_attr(target_arch = "aarch64", allow(dead_code, reason = "x86-64's"))]
pub const X64_COW_BIT: u64 = 1 << 9;
#[cfg_attr(target_arch = "x86_64", allow(dead_code, reason = "arm64's"))]
pub const ARM64_COW_BIT: u64 = 1 << 55;
/// Software-available write-watch bit in a valid arm64 leaf PTE (bit 56).
/// Set together with `AP_RO` on clean writable pages in a `MEM_WRITE_WATCH`
/// VAD so the next write faults, records the page, and restores write access.
#[cfg_attr(target_arch = "x86_64", allow(dead_code, reason = "arm64's"))]
pub const ARM64_WW_BIT: u64 = 1 << 56;

/// Decoded state of a user-mode leaf PTE when bit 0 (`VALID`) is clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserSwPte {
    /// No per-page override (`0`): inherits the enclosing VAD's default state
    /// (reserved-only when `!vad.default_committed`, demand-zero with
    /// `vad.protect` on a lazily committed private VAD, or default prototype on
    /// a mapped VAD).
    Zero,
    /// Explicitly decommitted page inside a lazily committed private VAD.
    Decommitted,
    /// Demand-zero committed page with 5-bit `mm_prot` (`1..=31`).
    DemandZero { mm_prot: u8 },
    /// Swapped out to disk paging file `pf_index` (`0..16`) at 1-based
    /// `page_offset` (`>= 1`, matching Windows x64 `_MMPTE_SOFTWARE`).
    Pagefile {
        pf_index: u8,
        page_offset: u32,
        mm_prot: u8,
    },
    /// Private frame held in a non-valid software PTE (e.g. `PAGE_NOACCESS`,
    /// `PAGE_GUARD`, or in-flight swap-out transition).
    Transition { pfn: Pfn, mm_prot: u8 },
    /// Prototype pointer referencing a section's prototype PTE, with an
    /// optional per-page 5-bit `mm_prot` override (`0` = inherit VAD/image
    /// default; `1..=31` = explicit protection from `NtProtectVirtualMemory`,
    /// preserved across working-set trim).
    Prototype { proto_va: u64, mm_prot: u8 },
}

impl UserSwPte {
    pub const fn encode(self) -> u64 {
        match self {
            Self::Zero => 0,
            Self::Decommitted => DECOMMITTED,
            Self::DemandZero { mm_prot } => ((mm_prot as u64) & 0x1F) << PROT_SHIFT,
            Self::Pagefile {
                pf_index,
                page_offset,
                mm_prot,
            } => {
                debug_assert!(page_offset != 0);
                debug_assert!(pf_index < 16);
                ((page_offset as u64) << 32)
                    | (((mm_prot as u64) & 0x1F) << PROT_SHIFT)
                    | (((pf_index as u64) & 0xF) << PF_INDEX_SHIFT)
            }
            Self::Transition { pfn, mm_prot } => {
                ((pfn.raw() << 12) & PFN_MASK)
                    | TRANSITION
                    | (((mm_prot as u64) & 0x1F) << PROT_SHIFT)
            }
            Self::Prototype { proto_va, mm_prot } => {
                (proto_va << 16) | PROTOTYPE | (((mm_prot as u64) & 0x1F) << PROT_SHIFT)
            }
        }
    }

    pub const fn decode(entry: u64) -> Self {
        debug_assert!(entry & VALID == 0);
        if entry == 0 {
            Self::Zero
        } else if entry & PROTOTYPE != 0 {
            Self::Prototype {
                proto_va: ((entry as i64) >> 16) as u64,
                mm_prot: ((entry & PROT_MASK) >> PROT_SHIFT) as u8,
            }
        } else if entry & TRANSITION != 0 {
            Self::Transition {
                pfn: Pfn::new((entry & PFN_MASK) >> 12),
                mm_prot: ((entry & PROT_MASK) >> PROT_SHIFT) as u8,
            }
        } else {
            let page_offset = (entry >> 32) as u32;
            let mm_prot = ((entry & PROT_MASK) >> PROT_SHIFT) as u8;
            if page_offset != 0 {
                Self::Pagefile {
                    pf_index: ((entry & PF_INDEX_MASK) >> PF_INDEX_SHIFT) as u8,
                    page_offset,
                    mm_prot,
                }
            } else if entry & DECOMMITTED != 0 {
                Self::Decommitted
            } else {
                Self::DemandZero { mm_prot }
            }
        }
    }
}

/// The 48 bits of a canonical address kept in bits 16-63.
fn pack(address: u64) -> u64 {
    address << 16
}

/// A canonical address again, its bit 47 extended.
fn unpack(entry: u64) -> u64 {
    ((entry as i64) >> 16) as u64
}

/// A page table's entry for a page of a view, pointing at the
/// prototype PTE at `proto`.
pub fn prototype_pointer(proto: u64) -> u64 {
    pack(proto) | PROTOTYPE
}

/// The prototype PTE a page table's invalid entry points at, if it is a
/// prototype pointer.
pub fn prototype_target(entry: u64) -> Option<u64> {
    (entry & VALID == 0 && entry & PROTOTYPE != 0).then(|| unpack(entry))
}

/// What a prototype PTE says of its page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    /// In memory and mapped: the frame number.
    Valid(Pfn),
    /// In memory, on a list or under I/O: the frame number.
    Transition(Pfn),
    /// In the file only (or unallocated demand-zero for a pagefile section):
    /// the address of the subsection.
    Subsection(u64),
    /// Swapped out to disk paging file `pf_index` (`0..16`) at 1-based
    /// `page_offset` (`>= 1`) for a pagefile-backed section (`M-10`).
    Pagefile { pf_index: u8, page_offset: u32 },
    /// Not a page of any section.
    Zero,
}

impl Proto {
    pub fn encode(self) -> ProtoPte {
        let raw = match self {
            Self::Valid(pfn) => pfn.raw() << 12 | VALID,
            Self::Transition(pfn) => pfn.raw() << 12 & PFN_MASK | TRANSITION | MM_READWRITE << 5,
            Self::Subsection(address) => pack(address) | PROTOTYPE | MM_READWRITE << 5,
            Self::Pagefile {
                pf_index,
                page_offset,
            } => {
                debug_assert!(page_offset != 0);
                debug_assert!(pf_index < 16);
                (u64::from(page_offset) << 32)
                    | (MM_READWRITE << PROT_SHIFT)
                    | ((u64::from(pf_index) & 0xF) << PF_INDEX_SHIFT)
            }
            Self::Zero => 0,
        };
        ProtoPte::from_raw(raw)
    }

    pub fn decode(entry: ProtoPte) -> Self {
        let entry = entry.raw();
        if entry & VALID != 0 {
            Self::Valid(Pfn::new((entry & PFN_MASK) >> 12))
        } else if entry & PROTOTYPE != 0 {
            Self::Subsection(unpack(entry))
        } else if entry & TRANSITION != 0 {
            Self::Transition(Pfn::new((entry & PFN_MASK) >> 12))
        } else {
            let page_offset = (entry >> 32) as u32;
            if page_offset != 0 {
                Self::Pagefile {
                    pf_index: ((entry & PF_INDEX_MASK) >> PF_INDEX_SHIFT) as u8,
                    page_offset,
                }
            } else {
                Self::Zero
            }
        }
    }
}

/// How a memory access is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
    Execute,
}

/// What a page-table entry of a system-cache view holds, as a fault
/// sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewEntry {
    /// Nothing is mapped.
    Empty,
    /// A prototype pointer: the page is to be resolved.
    Prototype,
    /// A valid entry, which allows writes or not.
    Valid { writable: bool },
}

/// What becomes of a fault on a system-cache view's page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewFault {
    /// Resolve the page from its prototype PTE.
    Resolve,
    /// The entry already allows the access (another processor made it
    /// valid meanwhile): run the access again.
    Again,
    /// Not the memory manager's to resolve: an access violation, or the
    /// kernel's rule for a fault on a kernel address.
    Refuse,
}

/// `MmAccessFault`'s first questions for a system-cache view: user mode
/// may not touch system addresses at all; view pages hold data, never
/// code; a valid entry is resolved again only for an access it allows,
/// so a protection fault is never taken for a page to bring in.
pub fn view_fault(entry: ViewEntry, access: Access, user_mode: bool) -> ViewFault {
    if user_mode || access == Access::Execute {
        return ViewFault::Refuse;
    }
    match entry {
        ViewEntry::Empty => ViewFault::Refuse,
        ViewEntry::Prototype => ViewFault::Resolve,
        ViewEntry::Valid { writable } if writable || access == Access::Read => ViewFault::Again,
        ViewEntry::Valid { .. } => ViewFault::Refuse,
    }
}

/// Return `true` if `access` is permitted by non-guard `mm_prot`.
pub const fn access_allowed(mm_prot: u8, access: Access) -> bool {
    use super::protect::{
        MM_PROT_EXECUTE, MM_PROT_EXECUTE_READ, MM_PROT_EXECUTE_READWRITE,
        MM_PROT_EXECUTE_WRITECOPY, MM_PROT_READONLY, MM_PROT_READWRITE, MM_PROT_WRITECOPY,
    };
    match mm_prot {
        MM_PROT_READONLY => matches!(access, Access::Read),
        MM_PROT_READWRITE | MM_PROT_WRITECOPY => matches!(access, Access::Read | Access::Write),
        MM_PROT_EXECUTE | MM_PROT_EXECUTE_READ => {
            matches!(access, Access::Read | Access::Execute)
        }
        MM_PROT_EXECUTE_READWRITE | MM_PROT_EXECUTE_WRITECOPY => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_view_fault_resolves_only_what_it_may() {
        use super::{Access::*, ViewEntry::*, ViewFault::*, view_fault};
        assert_eq!(view_fault(Prototype, Read, false), Resolve);
        assert_eq!(view_fault(Prototype, Write, false), Resolve);
        assert_eq!(view_fault(Prototype, Execute, false), Refuse);
        assert_eq!(view_fault(Prototype, Read, true), Refuse);
        assert_eq!(view_fault(Empty, Read, false), Refuse);
        assert_eq!(view_fault(Valid { writable: true }, Write, false), Again);
        assert_eq!(view_fault(Valid { writable: false }, Read, false), Again);
        // A protection fault is no page to bring in, again and again.
        assert_eq!(view_fault(Valid { writable: false }, Write, false), Refuse);
        assert_eq!(view_fault(Valid { writable: true }, Execute, false), Refuse);
        assert_eq!(view_fault(Valid { writable: true }, Read, true), Refuse);
    }

    use super::*;

    #[test]
    fn every_format_round_trips() {
        for p in [
            Proto::Valid(Pfn::new(0x12_3456)),
            Proto::Transition(Pfn::new(0xF_FFFF_FFFF)),
            Proto::Subsection(0xFFFF_9100_0000_1238),
            Proto::Subsection(0x0000_7FFF_0000_0040),
            Proto::Pagefile {
                pf_index: 0,
                page_offset: 1,
            },
            Proto::Pagefile {
                pf_index: 15,
                page_offset: 0x00AB_CDEF,
            },
            Proto::Zero,
        ] {
            assert_eq!(Proto::decode(p.encode()), p);
        }
    }

    #[test]
    fn the_encodings_are_windows() {
        let s = Proto::Subsection(0xFFFF_9100_0000_1238).encode().raw();
        assert_eq!(s & 1, 0);
        assert_eq!(s & 1 << 10, 1 << 10);
        assert_eq!(s >> 16, 0xFFFF_9100_0000_1238 & 0xFFFF_FFFF_FFFF);
        assert_eq!(s >> 5 & 0x1F, MM_READWRITE);
        let t = Proto::Transition(Pfn::new(0x1234)).encode().raw();
        assert_eq!(t & (1 | 1 << 10 | 1 << 11), 1 << 11);
        assert_eq!(t >> 12 & 0xF_FFFF_FFFF, 0x1234);
    }

    #[test]
    fn a_prototype_pointer_names_its_prototype_pte() {
        let proto = 0xFFFF_9100_0000_2000;
        let e = prototype_pointer(proto);
        assert_eq!(e & 1, 0);
        assert_eq!(prototype_target(e), Some(proto));
        assert_eq!(prototype_target(0), None);
        assert_eq!(
            prototype_target(e | 1),
            None,
            "a valid entry points at no prototype"
        );
    }

    #[test]
    fn user_sw_pte_round_trips() {
        for pte in [
            UserSwPte::Zero,
            UserSwPte::Decommitted,
            UserSwPte::DemandZero { mm_prot: 4 },
            UserSwPte::DemandZero { mm_prot: 4 | 0x10 },
            UserSwPte::Pagefile {
                pf_index: 0,
                page_offset: 1,
                mm_prot: 4,
            },
            UserSwPte::Pagefile {
                pf_index: 15,
                page_offset: 0x1234_5678,
                mm_prot: 6 | 0x10,
            },
            UserSwPte::Transition {
                pfn: Pfn::new(0x12_3456),
                mm_prot: 8,
            },
            UserSwPte::Transition {
                pfn: Pfn::new(0xAB_CDEF),
                mm_prot: 4 | 0x10,
            },
            UserSwPte::Prototype {
                proto_va: 0xFFFF_9100_0000_2008,
                mm_prot: 0,
            },
            UserSwPte::Prototype {
                proto_va: 0,
                mm_prot: 1,
            },
            UserSwPte::Prototype {
                proto_va: 0xFFFF_9100_0000_2008,
                mm_prot: 4 | 0x10,
            },
        ] {
            let raw = pte.encode();
            assert_eq!(raw & 1, 0);
            assert_eq!(UserSwPte::decode(raw), pte);
        }
    }

    #[test]
    fn access_allowed_matrix() {
        use super::super::protect::*;
        assert!(access_allowed(MM_PROT_READONLY, Access::Read));
        assert!(!access_allowed(MM_PROT_READONLY, Access::Write));
        assert!(!access_allowed(MM_PROT_READONLY, Access::Execute));
        for p in [MM_PROT_READWRITE, MM_PROT_WRITECOPY] {
            assert!(access_allowed(p, Access::Read));
            assert!(access_allowed(p, Access::Write));
            assert!(!access_allowed(p, Access::Execute));
        }
        for p in [MM_PROT_EXECUTE, MM_PROT_EXECUTE_READ] {
            assert!(access_allowed(p, Access::Read));
            assert!(!access_allowed(p, Access::Write));
            assert!(access_allowed(p, Access::Execute));
        }
        for p in [MM_PROT_EXECUTE_READWRITE, MM_PROT_EXECUTE_WRITECOPY] {
            assert!(access_allowed(p, Access::Read));
            assert!(access_allowed(p, Access::Write));
            assert!(access_allowed(p, Access::Execute));
        }
        assert!(!access_allowed(MM_PROT_NOACCESS, Access::Read));
        assert!(!access_allowed(MM_PROT_EMPTY, Access::Read));
        assert!(!access_allowed(
            MM_PROT_READWRITE | MM_PROT_GUARD,
            Access::Read
        ));
    }
}
