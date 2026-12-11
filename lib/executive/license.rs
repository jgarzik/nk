//! The product policy: the licence values of the installed edition, kept
//! by Windows as the `ProductPolicy` value of
//! `SYSTEM\CurrentControlSet\Control\ProductOptions` (`REG_BINARY`).
//!
//! The blob, as an installed SYSTEM hive holds it:
//!
//! - a 20-byte header: total size, size of the entries, size of the end
//!   marker (4), a reserved word, and version 1;
//! - the entries, back to back: `u16` entry size, `u16` name size,
//!   `u16` value type (`REG_*`), `u16` data size, `u32` flags,
//!   `u32` reserved, the UTF-16 name (no terminator), the data, padding
//!   up to the entry size;
//! - the end marker.
//!
//! A name is matched exactly, case included, as Windows'
//! `NtQueryLicenseValue` compares names.

const HEADER: usize = 20;
const ENTRY_HEADER: usize = 16;
const END_MARKER_SIZE: usize = 4;
const VERSION: u32 = 1;

/// Why a blob is not a product policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// Shorter than its header, or its sizes do not add up to its length.
    Sizes,
    /// A version other than 1.
    Version,
    /// An entry runs past the entries, or its name and data past itself.
    Entry,
}

/// One licence value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LicenseValue<'a> {
    /// The `REG_*` type.
    pub kind: u32,
    pub data: &'a [u8],
}

/// A product-policy blob whose header and entries hold together.
#[derive(Clone, Copy, Debug)]
pub struct ProductPolicy<'a> {
    entries: &'a [u8],
}

fn u16_at(b: &[u8], at: usize) -> usize {
    usize::from(u16::from_le_bytes([b[at], b[at + 1]]))
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

impl<'a> ProductPolicy<'a> {
    /// Check `blob` and every entry in it.
    pub fn parse(blob: &'a [u8]) -> Result<Self, PolicyError> {
        if blob.len() < HEADER + END_MARKER_SIZE {
            return Err(PolicyError::Sizes);
        }
        let total = u32_at(blob, 0) as usize;
        let data = u32_at(blob, 4) as usize;
        let end = u32_at(blob, 8) as usize;
        if total != blob.len() || end != END_MARKER_SIZE || HEADER + data + end != total {
            return Err(PolicyError::Sizes);
        }
        if u32_at(blob, 16) != VERSION {
            return Err(PolicyError::Version);
        }
        let policy = Self {
            entries: &blob[HEADER..HEADER + data],
        };
        let mut at = 0;
        while at < policy.entries.len() {
            at = policy.entry_end(at).ok_or(PolicyError::Entry)?;
        }
        Ok(policy)
    }

    /// Where the entry at `at` ends, if it fits.
    fn entry_end(&self, at: usize) -> Option<usize> {
        let e = self.entries;
        if e.len() - at < ENTRY_HEADER {
            return None;
        }
        let size = u16_at(e, at);
        let used = ENTRY_HEADER + u16_at(e, at + 2) + u16_at(e, at + 6);
        if size < used || size > e.len() - at {
            return None;
        }
        Some(at + size)
    }

    /// The value named `name` (UTF-16, exact match).
    pub fn lookup(&self, name: &[u16]) -> Option<LicenseValue<'a>> {
        let e = self.entries;
        let mut at = 0;
        while at < e.len() {
            let next = self.entry_end(at)?;
            let name_len = u16_at(e, at + 2);
            let data_len = u16_at(e, at + 6);
            let name_at = at + ENTRY_HEADER;
            let stored = &e[name_at..name_at + name_len];
            if name_len == name.len() * 2
                && stored
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .zip(name)
                    .all(|(&c, &n)| u16::from_le_bytes(c) == n)
            {
                let data_at = name_at + name_len;
                return Some(LicenseValue {
                    kind: u32::from(u16::from_le_bytes([e[at + 4], e[at + 5]])),
                    data: &e[data_at..data_at + data_len],
                });
            }
            at = next;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn entry(name: &str, kind: u16, data: &[u8], pad: usize) -> Vec<u8> {
        let n: Vec<u8> = wide(name).iter().flat_map(|c| c.to_le_bytes()).collect();
        let size = ENTRY_HEADER + n.len() + data.len() + pad;
        let mut e = Vec::new();
        for v in [size, n.len(), usize::from(kind), data.len()] {
            e.extend_from_slice(&(v as u16).to_le_bytes());
        }
        e.extend_from_slice(&[0; 8]);
        e.extend_from_slice(&n);
        e.extend_from_slice(data);
        e.extend(core::iter::repeat_n(0, pad));
        e
    }

    fn blob(entries: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = entries.concat();
        let total = HEADER + body.len() + END_MARKER_SIZE;
        let mut b = Vec::new();
        for v in [total, body.len(), END_MARKER_SIZE, 0, 1] {
            b.extend_from_slice(&(v as u32).to_le_bytes());
        }
        b.extend_from_slice(&body);
        b.extend_from_slice(&0x45u32.to_le_bytes());
        b
    }

    fn sample() -> Vec<u8> {
        blob(&[
            entry("Kernel-EditionName", 1, &[b'E', 0, 0, 0], 2),
            entry("Kernel-ProductInfo", 4, &0x48u32.to_le_bytes(), 0),
            entry("Kernel-Empty", 3, &[], 4),
        ])
    }

    #[test]
    fn finds_each_value_with_its_type() {
        let b = sample();
        let p = ProductPolicy::parse(&b).unwrap();
        let v = p.lookup(&wide("Kernel-ProductInfo")).unwrap();
        assert_eq!((v.kind, v.data), (4, &0x48u32.to_le_bytes()[..]));
        let v = p.lookup(&wide("Kernel-EditionName")).unwrap();
        assert_eq!((v.kind, v.data), (1, &[b'E', 0, 0, 0][..]));
        let v = p.lookup(&wide("Kernel-Empty")).unwrap();
        assert_eq!((v.kind, v.data.len()), (3, 0));
    }

    #[test]
    fn names_match_exactly() {
        let b = sample();
        let p = ProductPolicy::parse(&b).unwrap();
        assert_eq!(p.lookup(&wide("kernel-productinfo")), None);
        assert_eq!(p.lookup(&wide("Kernel-ProductInf")), None);
        assert_eq!(p.lookup(&wide("Kernel-ProductInfoX")), None);
        assert_eq!(p.lookup(&[]), None);
    }

    #[test]
    fn refuses_sizes_that_do_not_add_up() {
        let mut b = sample();
        b.push(0);
        assert_eq!(ProductPolicy::parse(&b).err(), Some(PolicyError::Sizes));
        assert_eq!(
            ProductPolicy::parse(&b[..10]).err(),
            Some(PolicyError::Sizes)
        );
        let mut b = sample();
        b[8] = 8;
        assert_eq!(ProductPolicy::parse(&b).err(), Some(PolicyError::Sizes));
        let mut b = sample();
        b[16] = 2;
        assert_eq!(ProductPolicy::parse(&b).err(), Some(PolicyError::Version));
    }

    #[test]
    fn refuses_entries_that_overrun() {
        // An entry claiming more than the entries hold.
        let mut b = sample();
        b[HEADER] = 0xFF;
        b[HEADER + 1] = 0x7F;
        assert_eq!(ProductPolicy::parse(&b).err(), Some(PolicyError::Entry));
        // An entry smaller than its own name and data.
        let mut b = sample();
        b[HEADER] = (ENTRY_HEADER + 2) as u8;
        assert_eq!(ProductPolicy::parse(&b).err(), Some(PolicyError::Entry));
        // Fewer than an entry header's bytes left at the end.
        let mut b = blob(&[entry("A", 4, &[1, 0, 0, 0], 0), vec![0; 8]]);
        assert_eq!(ProductPolicy::parse(&b).err(), Some(PolicyError::Entry));
        // A zero-size entry never ends.
        b = blob(&[vec![0; ENTRY_HEADER]]);
        assert_eq!(ProductPolicy::parse(&b).err(), Some(PolicyError::Entry));
    }
}
