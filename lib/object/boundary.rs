//! Boundary descriptors: what a private namespace is known by
//! ([`CreateBoundaryDescriptorW`](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createboundarydescriptorw),
//! [`RtlCreateBoundaryDescriptor`](https://learn.microsoft.com/en-us/windows/win32/devnotes/rtlcreateboundarydescriptor)).
//! Microsoft documents the routines that build one and not its bytes;
//! the layout here is what those routines were seen to build on Windows
//! 10 19045, and the rules are what `NtCreatePrivateNamespace` was
//! measured to accept and refuse there.
//!
//! A descriptor is a header of four 32-bit words (version 1, how many
//! items, the size of all of it in bytes, flags) and then the items,
//! each at a multiple of eight bytes: a type (1 a name, 2 a SID, 3 an
//! integrity label, which is a SID too), the item's size with these two
//! words, and its data. A name is UTF-16 with no terminator; a SID item
//! may be longer than its SID.
//!
//! Two descriptors name the same namespace when their items are the
//! same, in the same order: the same name to the letter and its case,
//! the same SIDs, the same label. The flags and anything after the last
//! item take no part.

/// The size of the header before the first item.
pub const HEADER: usize = 16;

/// The size of the two words each item begins with.
const ITEM_HEADER: usize = 8;

/// Why a descriptor is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// It is not a descriptor: `STATUS_INVALID_PARAMETER`.
    Invalid,
    /// It has two names: `STATUS_DUPLICATE_NAME`.
    DuplicateName,
}

/// What an item is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The namespace's name, as UTF-16 bytes.
    Name = 1,
    /// A SID the creator must hold.
    Sid = 2,
    /// An integrity label, as a SID.
    Label = 3,
}

/// One item: for a name its bytes, for a SID or a label the SID's own
/// bytes, without what the item carries after them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Item<'a> {
    pub kind: Kind,
    pub data: &'a [u8],
}

/// A descriptor whose every item has been checked.
#[derive(Debug, Clone, Copy)]
pub struct Boundary<'a> {
    /// The items, from the first one's type to the end of the last one's
    /// data.
    items: &'a [u8],
    count: u32,
}

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    let field = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([field[0], field[1], field[2], field[3]]))
}

/// The length of the SID `data` begins with, if it begins with one:
/// revision 1, at most fifteen sub-authorities, all of them there.
fn sid_length(data: &[u8]) -> Option<usize> {
    let (&revision, &count) = (data.first()?, data.get(1)?);
    let length = 8 + 4 * usize::from(count);
    (revision == 1 && count <= 15 && length <= data.len()).then_some(length)
}

/// The item at the start of `bytes`, and how many bytes it takes up to
/// the next one (which starts at a multiple of eight) or to the end.
fn read_item(bytes: &[u8]) -> Option<(Item<'_>, usize)> {
    let size = usize::try_from(word(bytes, 4)?).ok()?;
    let data = bytes.get(ITEM_HEADER..size)?;
    let item = match word(bytes, 0)? {
        1 => Item {
            kind: Kind::Name,
            data,
        },
        kind @ (2 | 3) => Item {
            kind: if kind == 2 { Kind::Sid } else { Kind::Label },
            data: &data[..sid_length(data)?],
        },
        _ => return None,
    };
    Some((item, size.next_multiple_of(8).min(bytes.len())))
}

/// The descriptor in `bytes`, which is as long as the descriptor's own
/// header says it is ([`total_size`]).
pub fn parse(bytes: &[u8]) -> Result<Boundary<'_>, Error> {
    let (version, count) = (word(bytes, 0), word(bytes, 4));
    let (Some(1), Some(count)) = (version, count) else {
        return Err(Error::Invalid);
    };
    if count == 0 || total_size(bytes) != Some(bytes.len()) {
        return Err(Error::Invalid);
    }
    let mut rest = &bytes[HEADER..];
    let mut named = false;
    for _ in 0..count {
        let (item, step) = read_item(rest).ok_or(Error::Invalid)?;
        if item.kind == Kind::Name && core::mem::replace(&mut named, true) {
            return Err(Error::DuplicateName);
        }
        rest = &rest[step..];
    }
    // Windows takes a descriptor with eight bytes after its last item and
    // refuses one with another item there.
    if rest.len() > ITEM_HEADER {
        return Err(Error::Invalid);
    }
    Ok(Boundary {
        items: &bytes[HEADER..bytes.len() - rest.len()],
        count,
    })
}

/// The size a descriptor says it has, from its header: how many bytes of
/// it there are to read. `None` if `header` is not a whole header or
/// the size does not hold one.
pub fn total_size(header: &[u8]) -> Option<usize> {
    let total = usize::try_from(word(header, 8)?).ok()?;
    (total >= HEADER).then_some(total)
}

impl<'a> Boundary<'a> {
    /// The items in the order the descriptor has them.
    pub fn items(&self) -> impl Iterator<Item = Item<'a>> + use<'a> {
        let mut rest = self.items;
        (0..self.count).map_while(move |_| {
            let (item, step) = read_item(rest)?;
            rest = &rest[step..];
            Some(item)
        })
    }

    /// The size of the descriptor's key ([`Self::write_key`]).
    pub fn key_size(&self) -> usize {
        self.items()
            .map(|item| ITEM_HEADER + item.data.len().next_multiple_of(8))
            .sum()
    }

    /// Write the key to `out`, which is [`Self::key_size`] bytes: two
    /// descriptors name the same namespace exactly when their keys are
    /// the same bytes. Each item is its type, the length of its data
    /// and the data, filled with zero to a multiple of eight.
    pub fn write_key(&self, out: &mut [u8]) {
        let mut at = 0;
        for item in self.items() {
            let length = u32::try_from(item.data.len()).unwrap_or(u32::MAX);
            out[at..at + 4].copy_from_slice(&(item.kind as u32).to_le_bytes());
            out[at + 4..at + 8].copy_from_slice(&length.to_le_bytes());
            let end = at + ITEM_HEADER + item.data.len();
            out[at + ITEM_HEADER..end].copy_from_slice(item.data);
            let next = at + ITEM_HEADER + item.data.len().next_multiple_of(8);
            out[end..next].fill(0);
            at = next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len() / 2)
            .map(|at| u8::from_str_radix(&text[at * 2..at * 2 + 2], 16).unwrap())
            .collect()
    }

    /// What `RtlCreateBoundaryDescriptor("NkBoundary", 0)` and
    /// `RtlAddSIDToBoundaryDescriptor(Everyone)` built on Windows 10.
    const NAME_AND_EVERYONE: &str = "0100000002000000480000000000000001000000\
        1c0000004e006b0042006f0075006e0064006100720079000000000002000000\
        18000000010100000000000100000000";
    /// The same name alone.
    const NAME_ONLY: &str = "0100000001000000300000000000000001000000\
        1c0000004e006b0042006f0075006e00640061007200790000000000";
    /// The name and `RtlAddIntegrityLabelToBoundaryDescriptor(S-1-16-4096)`.
    const NAME_AND_LOW_LABEL: &str = "0100000002000000480000000000000001000000\
        1c0000004e006b0042006f0075006e0064006100720079000000000003000000\
        1800000001010000000000100010000000000000";

    /// Windows' descriptor, as long as its header says (the text above
    /// stops where the measurement's print-out did).
    fn windows(text: &str) -> Vec<u8> {
        let mut bytes = hex(&text.replace(char::is_whitespace, ""));
        let total = total_size(&bytes).unwrap();
        bytes.resize(total, 0);
        bytes
    }

    fn key(bytes: &[u8]) -> Vec<u8> {
        let boundary = parse(bytes).unwrap();
        let mut key = alloc::vec![0xEEu8; boundary.key_size()];
        boundary.write_key(&mut key);
        key
    }

    fn set(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    const EVERYONE: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];

    #[test]
    fn windows_descriptors_are_read_item_by_item() {
        let bytes = windows(NAME_AND_EVERYONE);
        assert_eq!(bytes.len(), 72);
        let items: Vec<Item<'_>> = parse(&bytes).unwrap().items().collect();
        let name: Vec<u8> = "NkBoundary"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(
            items,
            [
                Item {
                    kind: Kind::Name,
                    data: &name
                },
                // The item is 16 bytes of data; the SID is 12 of them.
                Item {
                    kind: Kind::Sid,
                    data: &EVERYONE
                },
            ]
        );
        let bytes = windows(NAME_AND_LOW_LABEL);
        let items: Vec<Item<'_>> = parse(&bytes).unwrap().items().collect();
        assert_eq!(items[1].kind, Kind::Label);
        assert_eq!(items[1].data, [1, 1, 0, 0, 0, 0, 0, 16, 0, 16, 0, 0]);
        assert_eq!(parse(&windows(NAME_ONLY)).unwrap().items().count(), 1);
    }

    #[test]
    fn what_windows_refuses_is_refused() {
        let good = windows(NAME_AND_EVERYONE);
        let broken = |change: &dyn Fn(&mut Vec<u8>)| {
            let mut bytes = good.clone();
            change(&mut bytes);
            parse(&bytes).map(|_| ())
        };
        // Version 2, version 0.
        assert_eq!(broken(&|b| set(b, 0, 2)), Err(Error::Invalid));
        assert_eq!(broken(&|b| set(b, 0, 0)), Err(Error::Invalid));
        // No items; more items than there are; fewer than there are.
        assert_eq!(broken(&|b| set(b, 4, 0)), Err(Error::Invalid));
        assert_eq!(broken(&|b| set(b, 4, 5)), Err(Error::Invalid));
        assert_eq!(broken(&|b| set(b, 4, 1)), Err(Error::Invalid));
        // A size that is not the descriptor's: 8, 16, four short.
        for total in [8, 16, 68] {
            let cut = |b: &mut Vec<u8>| {
                set(b, 8, total);
                b.truncate(total.max(16) as usize);
            };
            assert_eq!(broken(&cut), Err(Error::Invalid));
        }
        // An item of no known type; a name called a SID; an item
        // shorter than its own two words; one longer than everything.
        assert_eq!(broken(&|b| set(b, 16, 9)), Err(Error::Invalid));
        assert_eq!(broken(&|b| set(b, 16, 2)), Err(Error::Invalid));
        assert_eq!(broken(&|b| set(b, 20, 4)), Err(Error::Invalid));
        assert_eq!(broken(&|b| set(b, 20, 0x7FFF_FFF0)), Err(Error::Invalid));
        // The flags are not judged, and eight bytes after the last item
        // are let be.
        assert_eq!(broken(&|b| set(b, 12, 0x80)), Ok(()));
        assert_eq!(broken(&|b| set(b, 12, 1)), Ok(()));
        let longer = |b: &mut Vec<u8>| {
            set(b, 8, 80);
            b.resize(80, 0);
        };
        assert_eq!(broken(&longer), Ok(()));
        // A header that is not all there.
        assert_eq!(parse(&good[..12]).map(|_| ()), Err(Error::Invalid));
        assert_eq!(parse(&[]).map(|_| ()), Err(Error::Invalid));
    }

    #[test]
    fn two_names_are_a_duplicate_name_and_no_name_is_allowed() {
        let one = windows(NAME_ONLY);
        let mut two = one.clone();
        two.extend_from_slice(&one[16..]);
        set(&mut two, 4, 2);
        set(&mut two, 8, 80);
        assert_eq!(parse(&two).map(|_| ()), Err(Error::DuplicateName));
        // A SID and no name: Windows makes the namespace.
        let both = windows(NAME_AND_EVERYONE);
        let mut sid_only = both[..16].to_vec();
        sid_only.extend_from_slice(&both[48..]);
        set(&mut sid_only, 4, 1);
        set(&mut sid_only, 8, 40);
        let items: Vec<Item<'_>> = parse(&sid_only).unwrap().items().collect();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].kind, Kind::Sid);
    }

    #[test]
    fn a_sid_that_is_not_all_there_is_refused() {
        let mut bytes = windows(NAME_AND_EVERYONE);
        // Three sub-authorities in an item with room for two.
        bytes[48 + 8 + 1] = 3;
        assert_eq!(parse(&bytes).map(|_| ()), Err(Error::Invalid));
        bytes[48 + 8 + 1] = 16;
        assert_eq!(parse(&bytes).map(|_| ()), Err(Error::Invalid));
        bytes[48 + 8 + 1] = 1;
        bytes[48 + 8] = 2;
        assert_eq!(parse(&bytes).map(|_| ()), Err(Error::Invalid));
    }

    #[test]
    fn the_key_is_the_items_and_nothing_else() {
        let base = windows(NAME_AND_EVERYONE);
        let same = key(&base);
        assert_eq!(same.len(), 8 + 24 + 8 + 16);
        // Flags, and bytes that belong to no item, change nothing:
        // Windows opens by a descriptor made with flags 1.
        let mut other = base.clone();
        set(&mut other, 12, 1);
        other[44..48].fill(0xAA);
        other[68..72].fill(0xBB);
        set(&mut other, 8, 80);
        other.resize(80, 0xCC);
        assert_eq!(key(&other), same);
        // The name alone, another name, the name in another case, a
        // label where the SID was: each is another namespace.
        assert_ne!(key(&windows(NAME_ONLY)), same);
        let mut renamed = base.clone();
        renamed[24] = b'n';
        assert_ne!(key(&renamed), same);
        let mut labelled = base.clone();
        set(&mut labelled, 48, 3);
        assert_ne!(key(&labelled), same);
        assert_ne!(key(&windows(NAME_AND_LOW_LABEL)), same);
        // A name that is another's beginning is another name.
        let mut shorter = windows(NAME_ONLY);
        set(&mut shorter, 20, 0x1A);
        assert_ne!(key(&shorter), key(&windows(NAME_ONLY)));
    }
}
