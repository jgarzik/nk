//! Pure Windows RTL Atom Table logic (`Rtl*AtomTable*`, `RtlGetIntegerAtom`).
//!
//! String atoms occupy `0xC000..=0xFFFF` (up to 16,384 string atoms per table),
//! matched case-insensitively on UTF-16 BMP characters. Integer atoms occupy
//! `0x0001..=0xBFFF` (`#1`..`#49151` or `IS_INTRESOURCE` pointers).

use alloc::vec::Vec;

pub const MIN_STRING_ATOM: u16 = 0xC000;
pub const MAX_ATOM_CHARS: usize = 255;
pub const ATOM_FLAG_PINNED: u32 = 1;

/// Result of deleting an atom from an [`AtomTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteResult {
    Deleted,
    WasLocked,
    InvalidHandle,
}

/// Result of adding a string atom to an [`AtomTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddError {
    EmptyName,
    Full,
}

/// Snapshot of a queried string atom entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtomInfo {
    pub ref_count: u32,
    pub pinned: bool,
    pub name: Vec<u16>,
}

struct AtomEntry {
    name: Vec<u16>,
    ref_count: u32,
    pinned: bool,
}

/// Lock-free core of a Windows kernel RTL atom table.
pub struct AtomTable {
    slots: Vec<Option<AtomEntry>>,
}

impl AtomTable {
    pub const fn new() -> Self {
        Self { slots: Vec::new() }
    }

    /// Add or increment a case-insensitive string atom.
    pub fn add(&mut self, name: Vec<u16>, pinned: bool) -> Result<u16, AddError> {
        if name.is_empty() {
            return Err(AddError::EmptyName);
        }
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if let Some(entry) = slot
                && eq_case_insensitive(&entry.name, &name)
            {
                if !entry.pinned {
                    entry.ref_count = entry.ref_count.saturating_add(1);
                }
                if pinned {
                    entry.pinned = true;
                }
                return Ok(MIN_STRING_ATOM + idx as u16);
            }
        }
        let idx = match self.slots.iter().position(Option::is_none) {
            Some(i) => i,
            None => {
                if self.slots.len() >= (0x10000 - usize::from(MIN_STRING_ATOM)) {
                    return Err(AddError::Full);
                }
                self.slots.push(None);
                self.slots.len() - 1
            }
        };
        self.slots[idx] = Some(AtomEntry {
            name,
            ref_count: 1,
            pinned,
        });
        Ok(MIN_STRING_ATOM + idx as u16)
    }

    /// Look up a string atom case-insensitively without altering its refcount.
    pub fn lookup(&self, name: &[u16]) -> Option<u16> {
        if name.is_empty() {
            return None;
        }
        for (idx, slot) in self.slots.iter().enumerate() {
            if let Some(entry) = slot
                && eq_case_insensitive(&entry.name, name)
            {
                return Some(MIN_STRING_ATOM + idx as u16);
            }
        }
        None
    }

    /// Permanently pin `atom`. Returns `false` if `atom` is invalid.
    pub fn pin(&mut self, atom: u16) -> bool {
        if atom == 0 {
            return false;
        }
        if atom < MIN_STRING_ATOM {
            return true;
        }
        let idx = usize::from(atom - MIN_STRING_ATOM);
        match self.slots.get_mut(idx).and_then(Option::as_mut) {
            Some(entry) => {
                entry.pinned = true;
                true
            }
            None => false,
        }
    }

    /// Decrement refcount and free `atom` at zero unless pinned.
    pub fn delete(&mut self, atom: u16) -> DeleteResult {
        if atom == 0 {
            return DeleteResult::InvalidHandle;
        }
        if atom < MIN_STRING_ATOM {
            return DeleteResult::Deleted;
        }
        let idx = usize::from(atom - MIN_STRING_ATOM);
        let Some(slot) = self.slots.get_mut(idx) else {
            return DeleteResult::InvalidHandle;
        };
        let Some(entry) = slot.as_mut() else {
            return DeleteResult::InvalidHandle;
        };
        if entry.pinned {
            return DeleteResult::WasLocked;
        }
        entry.ref_count = entry.ref_count.saturating_sub(1);
        if entry.ref_count == 0 {
            *slot = None;
        }
        DeleteResult::Deleted
    }

    /// Query a string atom (`>= MIN_STRING_ATOM`).
    pub fn query(&self, atom: u16) -> Option<AtomInfo> {
        if atom < MIN_STRING_ATOM {
            return None;
        }
        let idx = usize::from(atom - MIN_STRING_ATOM);
        let entry = self.slots.get(idx)?.as_ref()?;
        Some(AtomInfo {
            ref_count: entry.ref_count,
            pinned: entry.pinned,
            name: entry.name.clone(),
        })
    }
}

/// ASCII-folded case-insensitive UTF-16 comparison matching Windows atom tables.
pub fn eq_case_insensitive(a: &[u16], b: &[u16]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .all(|(&x, &y)| crate::lib::rtl::upcase_char(x) == crate::lib::rtl::upcase_char(y))
}

/// Parse an integer atom encoded as `#<digits>` (UTF-16 slice without NUL).
/// Returns `Some(atom)` (`MIN_STRING_ATOM` on 0 or overflow >= `0xC000`, matching
/// Windows `RtlGetIntegerAtom`), or `None` if not an integer atom string.
pub fn parse_integer_atom_str(name: &[u16]) -> Option<u16> {
    if name.len() < 2 || name[0] != u16::from(b'#') {
        return None;
    }
    let digits = &name[1..];
    if digits.len() > 10 {
        return None;
    }
    let mut val: u32 = 0;
    for &ch in digits {
        if !(u16::from(b'0')..=u16::from(b'9')).contains(&ch) {
            return None;
        }
        val = val
            .saturating_mul(10)
            .saturating_add(u32::from(ch - u16::from(b'0')));
    }
    Some(if val == 0 || val >= u32::from(MIN_STRING_ATOM) {
        MIN_STRING_ATOM
    } else {
        val as u16
    })
}

/// Parse an `IS_INTRESOURCE` integer atom (`1..0xC000`).
pub fn parse_integer_atom_addr(addr: usize) -> Option<u16> {
    if addr == 0 || addr >= 0x10000 {
        return None;
    }
    let val = addr as u16;
    if val == 0 || val >= MIN_STRING_ATOM {
        None
    } else {
        Some(val)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn add_lookup_case_insensitive_refcount_and_slot_reuse() {
        let mut t = AtomTable::new();
        assert_eq!(t.add(Vec::new(), false), Err(AddError::EmptyName));
        let a1 = t.add(wide("ConsoleWindowClass"), false).unwrap();
        assert_eq!(a1, MIN_STRING_ATOM);
        // Case-insensitive match bumps refcount without allocating a new slot.
        let a2 = t.add(wide("consolewindowclass"), false).unwrap();
        assert_eq!(a2, a1);
        assert_eq!(t.lookup(&wide("CONSOLEWINDOWCLASS")), Some(a1));
        assert_eq!(t.query(a1).unwrap().ref_count, 2);

        // First delete drops refcount to 1; second deletes and frees slot 0.
        assert_eq!(t.delete(a1), DeleteResult::Deleted);
        assert_eq!(t.query(a1).unwrap().ref_count, 1);
        assert_eq!(t.delete(a1), DeleteResult::Deleted);
        assert!(t.query(a1).is_none());

        // Slot 0 is reused by the next distinct string atom.
        let b1 = t.add(wide("SecondAtom"), false).unwrap();
        assert_eq!(b1, MIN_STRING_ATOM);
    }

    #[test]
    fn pinning_prevents_deletion_and_freezes_refcount() {
        let mut t = AtomTable::new();
        let a = t.add(wide("PinnedClass"), true).unwrap();
        let info = t.query(a).unwrap();
        assert!(info.pinned);
        assert_eq!(info.ref_count, 1);
        assert_eq!(t.add(wide("PINNEDCLASS"), false).unwrap(), a);
        assert_eq!(t.query(a).unwrap().ref_count, 1);
        assert_eq!(t.delete(a), DeleteResult::WasLocked);
        assert!(t.query(a).is_some());
    }

    #[test]
    fn integer_atom_parsing() {
        assert_eq!(parse_integer_atom_addr(0), None);
        assert_eq!(parse_integer_atom_addr(42), Some(42));
        assert_eq!(parse_integer_atom_addr(0xC000), None);
        assert_eq!(parse_integer_atom_str(&wide("#123")), Some(123));
        assert_eq!(parse_integer_atom_str(&wide("#0")), Some(MIN_STRING_ATOM));
        assert_eq!(
            parse_integer_atom_str(&wide("#50000")),
            Some(MIN_STRING_ATOM)
        );
        assert_eq!(parse_integer_atom_str(&wide("#")), None);
        assert_eq!(parse_integer_atom_str(&wide("#12a")), None);
        assert_eq!(parse_integer_atom_str(&wide("abc")), None);
        assert_eq!(parse_integer_atom_str(&wide("#12345678901")), None);
    }

    #[test]
    fn pin_delete_lookup_and_query_edge_cases() {
        let mut t = AtomTable::new();
        assert_eq!(t.lookup(&[]), None);
        assert_eq!(t.lookup(&wide("Missing")), None);
        assert!(!t.pin(0));
        assert!(t.pin(42));
        assert!(!t.pin(MIN_STRING_ATOM));

        assert_eq!(t.delete(0), DeleteResult::InvalidHandle);
        assert_eq!(t.delete(42), DeleteResult::Deleted);
        assert_eq!(t.delete(MIN_STRING_ATOM), DeleteResult::InvalidHandle);
        assert!(t.query(0).is_none());
        assert!(t.query(42).is_none());

        assert!(!eq_case_insensitive(&wide("ab"), &wide("abc")));

        // Add unpinned, then re-add with pinned=true to upgrade in place.
        let a = t.add(wide("UpgradePin"), false).unwrap();
        assert!(!t.query(a).unwrap().pinned);
        assert_eq!(t.add(wide("upgradepin"), true).unwrap(), a);
        assert!(t.query(a).unwrap().pinned);
        assert_eq!(t.delete(a), DeleteResult::WasLocked);

        // Pin via pin(), delete a second unpinned atom, then verify stale slot rejects pin/delete.
        let b = t.add(wide("Second"), false).unwrap();
        let c = t.add(wide("Third"), false).unwrap();
        assert!(t.pin(b));
        assert_eq!(t.delete(b), DeleteResult::WasLocked);
        assert_eq!(t.delete(c), DeleteResult::Deleted);
        assert_eq!(t.delete(c), DeleteResult::InvalidHandle);
        assert!(!t.pin(c));
        assert_eq!(t.lookup(&wide("Third")), None);
    }
}
