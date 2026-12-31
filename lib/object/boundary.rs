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
//! A descriptor holds at most one name and one label, and no SID twice,
//! and is less than 32768 bytes. Eight bytes or fewer after an item are
//! padding, not an item, even if the header counts one there: that is why
//! a name of no characters is nowhere valid as the last item.
//!
//! One that is wrong in several ways is refused for the first of these, in
//! the order Windows was seen to look: the header; then item by item,
//! that it is one, a second name, a second label, and what is wrong with
//! its SID; then the number of items; then a SID that is there twice.
//!
//! Two descriptors name the same namespace when their items are the
//! same, in whatever order: the same name to the letter and its case,
//! the same SIDs, the same label. The flags and anything after the last
//! item take no part.

use alloc::vec::Vec;

/// The size of the header before the first item.
pub const HEADER: usize = 16;

/// The most bytes a descriptor may be: Windows takes one of 32760 bytes
/// and refuses one of 32768, whatever is in it.
pub const MOST: usize = 0x7FFF;

/// The most bytes of items after the header.
pub const MOST_ITEMS: usize = MOST - HEADER;

/// The size of the two words each item begins with.
const ITEM_HEADER: usize = 8;

/// Why a descriptor is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// It is not a descriptor: `STATUS_INVALID_PARAMETER`.
    Invalid,
    /// It has two names: `STATUS_DUPLICATE_NAME`.
    DuplicateName,
    /// It has two integrity labels: `STATUS_DUPLICATE_OBJECTID`.
    DuplicateLabel,
    /// No memory to list its SIDs: `STATUS_INSUFFICIENT_RESOURCES`.
    NoMemory,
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

/// A descriptor whose every item has been checked. Each item is read
/// once, however many there are: the descriptor is a user-mode
/// caller's, and its cost must not grow faster than its length.
#[derive(Debug)]
pub struct Boundary<'a> {
    flags: u32,
    name: Option<&'a [u8]>,
    /// The SIDs from the least up, as bytes; none is there twice.
    sids: Vec<&'a [u8]>,
    label: Option<&'a [u8]>,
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

#[cfg(test)]
std::thread_local! {
    /// How many items this thread has read, for the test that a
    /// descriptor's cost grows with its length and no faster.
    static ITEMS_READ: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// The type and all the data of the item at the start of `bytes`, and how
/// many bytes it takes up to the next one (which starts at a multiple of
/// eight) or to the end. Whether the data is a SID is not looked at.
fn read_item(bytes: &[u8]) -> Option<(Kind, &[u8], usize)> {
    #[cfg(test)]
    ITEMS_READ.with(|read| read.set(read.get() + 1));
    let kind = match word(bytes, 0)? {
        1 => Kind::Name,
        2 => Kind::Sid,
        3 => Kind::Label,
        _ => return None,
    };
    let size = usize::try_from(word(bytes, 4)?).ok()?;
    let data = bytes.get(ITEM_HEADER..size)?;
    Some((kind, data, size.next_multiple_of(8).min(bytes.len())))
}

/// The descriptor in `bytes`, which is as long as the descriptor's own
/// header says it is ([`total_size`]).
pub fn parse(bytes: &[u8]) -> Result<Boundary<'_>, Error> {
    let (version, count, flags) = (word(bytes, 0), word(bytes, 4), word(bytes, 12));
    let (Some(1), Some(count), Some(flags)) = (version, count, flags) else {
        return Err(Error::Invalid);
    };
    if total_size(bytes) != Some(bytes.len()) {
        return Err(Error::Invalid);
    }
    let mut rest = &bytes[HEADER..];
    let mut boundary = Boundary {
        flags,
        name: None,
        sids: Vec::new(),
        label: None,
    };
    let mut found = 0;
    while rest.len() > ITEM_HEADER {
        let (kind, data, step) = read_item(rest).ok_or(Error::Invalid)?;
        let sid = || {
            sid_length(data)
                .map(|length| &data[..length])
                .ok_or(Error::Invalid)
        };
        match kind {
            Kind::Name if boundary.name.is_some() => return Err(Error::DuplicateName),
            Kind::Name => boundary.name = Some(data),
            Kind::Label if boundary.label.is_some() => return Err(Error::DuplicateLabel),
            Kind::Label => boundary.label = Some(sid()?),
            Kind::Sid => {
                boundary.sids.try_reserve(1).map_err(|_| Error::NoMemory)?;
                boundary.sids.push(sid()?);
            }
        }
        rest = &rest[step..];
        found += 1;
    }
    if found != count {
        return Err(Error::Invalid);
    }
    // Sorted, a SID that is there twice is next to itself.
    boundary.sids.sort_unstable();
    if boundary.sids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(Error::Invalid);
    }
    Ok(boundary)
}

/// The size a descriptor says it has, from its header: how many bytes of
/// it there are to read. `None` if `header` is not a whole header or
/// the size does not hold one.
pub fn total_size(header: &[u8]) -> Option<usize> {
    let total = usize::try_from(word(header, 8)?).ok()?;
    (HEADER..=MOST).contains(&total).then_some(total)
}

impl<'a> Boundary<'a> {
    /// Raw header `Flags` word (offset 12).
    #[cfg(test)]
    pub fn flags(&self) -> u32 {
        self.flags
    }

    /// Whether `BOUNDARY_DESCRIPTOR_ADD_APPCONTAINER_SID` (bit 0) is set.
    pub fn add_appcontainer_sid(&self) -> bool {
        (self.flags & 1) != 0
    }

    /// Include `sid` in the sorted SID set (used when bit 0 asks for the
    /// caller's AppContainer package SID to be folded into the boundary key),
    /// ignoring it if already present.
    pub fn add_sid(&mut self, sid: &'a [u8]) -> Result<(), Error> {
        match self.sids.binary_search(&sid) {
            Ok(_) => Ok(()),
            Err(pos) => {
                self.sids.try_reserve(1).map_err(|_| Error::NoMemory)?;
                self.sids.insert(pos, sid);
                Ok(())
            }
        }
    }

    /// The items in the order the key has them, which is the same for
    /// every order a descriptor may have them in: the name, the SIDs
    /// from the least up, the label.
    pub fn items(&self) -> impl Iterator<Item = Item<'a>> + use<'a, '_> {
        let item = |kind| move |data| Item { kind, data };
        let sids = self.sids.iter().copied().map(item(Kind::Sid));
        (self.name.map(item(Kind::Name)).into_iter())
            .chain(sids)
            .chain(self.label.map(item(Kind::Label)))
    }

    /// The integrity level the descriptor's label asks of whoever makes
    /// the namespace: the last sub-authority of a SID of the mandatory
    /// label authority (`S-1-16-...`), zero if it has none. `None` with
    /// no label, or with a label whose SID is of another authority,
    /// which Windows does not judge.
    pub fn label_level(&self) -> Option<u32> {
        const LABEL_AUTHORITY: [u8; 6] = [0, 0, 0, 0, 0, 16];
        let label = self.label?;
        if label.get(2..8)? != LABEL_AUTHORITY {
            return None;
        }
        // A SID with no sub-authority ends in its authority.
        if label.len() == 8 {
            return Some(0);
        }
        word(label, label.len().checked_sub(4)?)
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
        // Any flags are accepted, and eight bytes after the last item.
        for flags in [1, 2, 3, 4, 0x80, 0x82, 0x8000_0000, u32::MAX] {
            assert_eq!(broken(&|b| set(b, 12, flags)), Ok(()));
        }
        // So is a descriptor of no items that says it has none.
        for (count, want) in [(0, Ok(())), (1, Err(Error::Invalid))] {
            let mut empty = alloc::vec![0u8; HEADER];
            set(&mut empty, 0, 1);
            set(&mut empty, 4, count);
            set(&mut empty, 8, HEADER as u32);
            assert_eq!(parse(&empty).map(|_| ()), want);
        }
        let mut with_flag1 = made("NkBoundary", &[(2, &EVERYONE)]);
        set(&mut with_flag1, 12, 1);
        let mut parsed_flag1 = parse(&with_flag1).unwrap();
        assert!(parsed_flag1.add_appcontainer_sid());
        assert_eq!(parsed_flag1.flags(), 1);
        let pkg: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0, 42, 0, 0, 0];
        parsed_flag1.add_sid(&pkg).unwrap();
        // Adding the same SID again is idempotent.
        parsed_flag1.add_sid(&pkg).unwrap();
        let mut k1 = alloc::vec![0u8; parsed_flag1.key_size()];
        parsed_flag1.write_key(&mut k1);
        let explicit = made("NkBoundary", &[(2, &EVERYONE), (2, &pkg)]);
        assert_eq!(k1, key(&explicit));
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

    /// The name, `S-1-1-0` and `S-1-16-4096` as a label, which Windows
    /// built in this order and with the last two the other way round.
    const SID_THEN_LABEL: &str = "0100000003000000580000000000000001000000        180000004e006b004f0072006400650072003200020000001800000001010000        0000000100000000000000000300000018000000010100000000001000100000        00000000";
    const LABEL_THEN_SID: &str = "0100000003000000580000000000000001000000        180000004e006b004f0072006400650072003200030000001800000001010000        0000001000100000000000000200000018000000010100000000000100000000        00000000";
    /// `S-1-5-32-544`.
    const ADMINISTRATORS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0];

    /// A descriptor of `name` and then `items`, each a type and a SID.
    fn made(name: &str, items: &[(u32, &[u8])]) -> Vec<u8> {
        let mut bytes = alloc::vec![0u8; 16];
        let mut item = |kind: u32, data: &[u8]| {
            bytes.extend_from_slice(&kind.to_le_bytes());
            bytes.extend_from_slice(&((8 + data.len().next_multiple_of(8)) as u32).to_le_bytes());
            bytes.extend_from_slice(data);
            bytes.resize(bytes.len().next_multiple_of(8), 0);
        };
        let text: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        item(1, &text);
        for &(kind, sid) in items {
            item(kind, sid);
        }
        let total = bytes.len() as u32;
        set(&mut bytes, 0, 1);
        set(&mut bytes, 4, 1 + items.len() as u32);
        set(&mut bytes, 8, total);
        bytes
    }

    #[test]
    fn the_order_of_the_items_takes_no_part_in_the_key() {
        // Windows opens by either what was made by the other.
        assert_eq!(key(&windows(SID_THEN_LABEL)), key(&windows(LABEL_THEN_SID)));
        let sids: [&[u8]; 3] = [
            &EVERYONE,
            &ADMINISTRATORS,
            &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0],
        ];
        let one = made("Nk", &[(2, sids[0]), (2, sids[1]), (2, sids[2])]);
        for other in [[2, 0, 1], [1, 2, 0], [2, 1, 0], [0, 2, 1]] {
            let other = made("Nk", &other.map(|at| (2, sids[at])));
            assert_eq!(key(&other), key(&one));
        }
        // One SID fewer, or another in its place, is another namespace.
        assert_ne!(key(&made("Nk", &[(2, sids[0]), (2, sids[1])])), key(&one));
        assert_ne!(
            key(&made(
                "Nk",
                &[(2, sids[0]), (2, sids[1]), (2, &[1, 0, 0, 0, 0, 0, 0, 5])]
            )),
            key(&one)
        );
        // A SID is not the label of the same bytes.
        assert_ne!(
            key(&made("Nk", &[(2, sids[0]), (3, sids[1])])),
            key(&made("Nk", &[(3, sids[0]), (2, sids[1])]))
        );
    }

    #[test]
    fn a_sid_twice_or_a_second_label_is_refused() {
        let refused = |items: &[(u32, &[u8])]| parse(&made("Nk", items)).map(|_| ());
        assert_eq!(refused(&[(2, &EVERYONE), (2, &ADMINISTRATORS)]), Ok(()));
        // Windows: STATUS_INVALID_PARAMETER, next to each other or not.
        assert_eq!(
            refused(&[(2, &EVERYONE), (2, &EVERYONE)]),
            Err(Error::Invalid)
        );
        assert_eq!(
            refused(&[(2, &EVERYONE), (2, &ADMINISTRATORS), (2, &EVERYONE)]),
            Err(Error::Invalid)
        );
        // A label may hold the SID a SID item holds.
        assert_eq!(refused(&[(2, &EVERYONE), (3, &EVERYONE)]), Ok(()));
        // Windows: STATUS_DUPLICATE_OBJECTID, whatever the two levels.
        let (low, high) = (
            [1, 1, 0, 0, 0, 0, 0, 16, 0, 16, 0, 0],
            [1, 1, 0, 0, 0, 0, 0, 16, 0, 48, 0, 0],
        );
        assert_eq!(
            refused(&[(3, &low), (3, &high)]),
            Err(Error::DuplicateLabel)
        );
        assert_eq!(
            refused(&[(3, &low), (2, &EVERYONE), (3, &low)]),
            Err(Error::DuplicateLabel)
        );
    }

    /// A descriptor comes from user mode: reading it and writing its
    /// key look at each item a fixed number of times, however many
    /// there are.
    #[test]
    fn a_long_descriptor_is_read_once() {
        // About as many as fit below the size limit.
        const SIDS: u32 = 1300;
        let sids: Vec<[u8; 16]> = (0..SIDS)
            .map(|at| {
                // S-1-5-21-n, the later ones first.
                let mut sid = [1, 2, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 0, 0, 0, 0];
                sid[12..].copy_from_slice(&(SIDS - at).to_le_bytes());
                sid
            })
            .collect();
        let items: Vec<(u32, &[u8])> = sids.iter().map(|sid| (2, &sid[..])).collect();
        let bytes = made("Nk", &items);
        ITEMS_READ.with(|read| read.set(0));
        let first = key(&bytes);
        let read = ITEMS_READ.with(core::cell::Cell::get);
        assert!(read <= 2 * (SIDS as usize + 1), "{read} items read");
        // The key has them from the least up as bytes, whatever the
        // order: after the name's 16 bytes and the item's two words.
        let mut other_way = items.clone();
        other_way.reverse();
        assert_eq!(key(&made("Nk", &other_way)), first);
        assert_eq!(first[24..40], *sids.iter().min().unwrap());
        // The same SID at both ends is found.
        let mut twice = items.clone();
        twice.push(items[0]);
        assert_eq!(parse(&made("Nk", &twice)).map(|_| ()), Err(Error::Invalid));
    }

    #[test]
    fn a_descriptor_is_less_than_32768_bytes() {
        // Windows: a name of 16368 characters alone, 32760 bytes, is a
        // descriptor, and with one more item it is 32768 bytes and none.
        let name: alloc::string::String = core::iter::repeat_n('n', 16368).collect();
        let longest = made(&name, &[]);
        assert_eq!(longest.len(), 32760);
        assert_eq!(parse(&longest).map(|_| ()), Ok(()));
        let longer = made(&name, &[(2, &[1, 0, 0, 0, 0, 0, 0, 5])]);
        assert_eq!(longer.len(), 32776);
        assert_eq!(total_size(&longer), None);
        assert_eq!(parse(&longer).map(|_| ()), Err(Error::Invalid));
        let mut header = longest[..16].to_vec();
        set(&mut header, 8, 32768);
        assert_eq!(total_size(&header), None);
        set(&mut header, 8, 32767);
        assert_eq!(total_size(&header), Some(32767));
    }

    #[test]
    fn a_name_of_no_characters_is_not_a_descriptor_alone() {
        // Windows refuses it alone and takes it beside Everyone.
        assert_eq!(parse(&made("", &[])).map(|_| ()), Err(Error::Invalid));
        assert_eq!(parse(&made("", &[(2, &EVERYONE)])).map(|_| ()), Ok(()));
        assert_eq!(parse(&made("", &[(3, &EVERYONE)])).map(|_| ()), Ok(()));
    }

    #[test]
    fn the_level_of_a_label_is_its_last_number_under_authority_16() {
        let level = |sid: &[u8]| parse(&made("Nk", &[(3, sid)])).unwrap().label_level();
        // No label item at all.
        assert_eq!(
            parse(&windows(NAME_AND_EVERYONE)).unwrap().label_level(),
            None
        );
        assert_eq!(
            parse(&windows(NAME_AND_LOW_LABEL)).unwrap().label_level(),
            Some(0x1000)
        );
        assert_eq!(level(&[1, 1, 0, 0, 0, 0, 0, 16, 1, 48, 0, 0]), Some(0x3001));
        // S-1-16-4096-20000 is level 20000 and S-1-16-20000-4096 level
        // 4096: Windows refuses the first to a caller at 12288 and
        // takes the second.
        assert_eq!(
            level(&[1, 2, 0, 0, 0, 0, 0, 16, 0, 16, 0, 0, 0x20, 0x4E, 0, 0]),
            Some(20000)
        );
        assert_eq!(
            level(&[1, 2, 0, 0, 0, 0, 0, 16, 0x20, 0x4E, 0, 0, 0, 16, 0, 0]),
            Some(4096)
        );
        // S-1-16 with no number is taken by Windows from any caller.
        assert_eq!(level(&[1, 0, 0, 0, 0, 0, 0, 16]), Some(0));
        // A SID of another authority in a label item is not judged:
        // Windows takes S-1-5-20000 and S-1-1-20000 from a caller at
        // 12288.
        assert_eq!(level(&[1, 1, 0, 0, 0, 0, 0, 5, 0x20, 0x4E, 0, 0]), None);
        assert_eq!(level(&[1, 1, 0, 0, 0, 0, 0, 1, 0x20, 0x4E, 0, 0]), None);
    }

    /// The bytes of one item of the table below, by its letter.
    fn lettered(letter: u8) -> Vec<u8> {
        let mut data: Vec<u8> = Vec::new();
        let kind = match letter {
            b'N' | b'M' => {
                data.extend([b'N', 0, b'k', 0, b'B', 0, letter, 0]);
                1u32
            }
            b'E' => 1,
            b'S' | b'I' => {
                data.extend(EVERYONE);
                2
            }
            b'T' => {
                data.extend(ADMINISTRATORS);
                2
            }
            b'J'..=b'L' => {
                data.extend([1, 1, 0, 0, 0, 0, 0, 16, 0, letter, 0, 0]);
                3
            }
            b'B' => {
                data.extend([0; 8]);
                9
            }
            b'Z' | b'Y' => 2,
            _ => panic!("no item {letter}"),
        };
        if matches!(letter, b'I' | b'J') {
            data[0] = 7;
        }
        let size = match letter {
            b'Z' => 4,
            b'Y' => 0x1000,
            _ => 8 + data.len() as u32,
        };
        if letter == b'Y' {
            data.extend([0; 16]);
        }
        let mut item = kind.to_le_bytes().to_vec();
        item.extend(size.to_le_bytes());
        item.extend(data);
        item.resize(item.len().next_multiple_of(8), 0);
        item
    }

    /// What Windows 10 19045 answered to every run of some items: `N`, `M`
    /// two names, `E` a name of no characters, `S`, `T` two SIDs, `L`, `K`
    /// two labels, `B` no known type, `I` a SID and `J` a label of
    /// another revision, `Z` a size of 4, `Y` one past the end. The
    /// answers go through the runs in order, the last item changing
    /// fastest: `o` a descriptor, `p` STATUS_INVALID_PARAMETER, `n`
    /// STATUS_DUPLICATE_NAME, `d` STATUS_DUPLICATE_OBJECTID. The numbers
    /// are the items in a run, how many more the header counts, and how
    /// many zero bytes follow the last.
    #[test]
    fn a_descriptor_wrong_in_several_ways_is_refused_for_what_windows_sees_first() {
        let measured: [(&str, u32, i32, usize, &str); 7] = [
            (
                "NSTLBI",
                3,
                0,
                0,
                "nnnnnnnpooppnopoppnoodppppppppppppppnpooppppppppoppoppopodpp\
                 ppppppppppppnopoppoppoppppppppoopdppppppppppppppnoodppopodpp\
                 oopdppddddddpppppppppppppppppppppppppppppppppppppppppppppppp\
                 pppppppppppppppppppppppppppppppppppp",
            ),
            (
                "NMEKLJSZY",
                2,
                0,
                0,
                "nnpoopoppnnpoopoppnnpoopoppoopdddoppoopdddopppppppppppoopoop\
                 ppppppppppppppppppppp",
            ),
            (
                "NSL",
                4,
                0,
                0,
                "nnnnnnnnnnnnnppnpdnnnnpddddnnnnppnpdnpppppppdnpdppddddnnnnpd\
                 dddnpdppddddddddddddd",
            ),
            ("NSLBI", 2, -1, 0, "npppppppppppdpppppppppppp"),
            ("NSLBI", 2, 1, 0, "npppppppppppdpppppppppppp"),
            ("NSLBI", 2, 0, 8, "nooppopoppoodpppppppppppp"),
            ("NSLBI", 2, 0, 16, "npppppppppppdpppppppppppp"),
        ];
        for (letters, length, more, after, answers) in measured {
            let letters = letters.as_bytes();
            let runs = letters.len().pow(length);
            assert_eq!(answers.len(), runs);
            for (run, want) in answers.bytes().enumerate() {
                let items: Vec<u8> = (0..length)
                    .rev()
                    .map(|place| letters[run / letters.len().pow(place) % letters.len()])
                    .collect();
                let mut bytes = alloc::vec![0u8; HEADER];
                for &letter in &items {
                    bytes.extend(lettered(letter));
                }
                bytes.resize(bytes.len() + after, 0);
                let size = bytes.len() as u32;
                set(&mut bytes, 0, 1);
                set(&mut bytes, 4, length.wrapping_add_signed(more));
                set(&mut bytes, 8, size);
                let got = match parse(&bytes) {
                    Ok(_) => b'o',
                    Err(Error::Invalid) => b'p',
                    Err(Error::DuplicateName) => b'n',
                    Err(Error::DuplicateLabel) => b'd',
                    Err(other) => panic!("{other:?}"),
                };
                let items = core::str::from_utf8(&items).unwrap();
                assert_eq!(got, want, "{items} {more} {after}");
            }
        }
    }
}
