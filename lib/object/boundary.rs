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
//! A descriptor holds at most one name and one label, and no SID twice.
//!
//! Two descriptors name the same namespace when their items are the
//! same, in whatever order: the same name to the letter and its case,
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
    /// It has two integrity labels: `STATUS_DUPLICATE_OBJECTID`.
    DuplicateLabel,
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
    let (mut named, mut labelled) = (false, false);
    for index in 0..count {
        let (item, step) = read_item(rest).ok_or(Error::Invalid)?;
        match item.kind {
            Kind::Name if core::mem::replace(&mut named, true) => {
                return Err(Error::DuplicateName);
            }
            Kind::Label if core::mem::replace(&mut labelled, true) => {
                return Err(Error::DuplicateLabel);
            }
            Kind::Sid => {
                let earlier = Boundary {
                    items: &bytes[HEADER..],
                    count: index,
                };
                if earlier.items().any(|other| other == item) {
                    return Err(Error::Invalid);
                }
            }
            Kind::Name | Kind::Label => {}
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

    /// The integrity level the descriptor's label asks of whoever makes
    /// the namespace: the last sub-authority of a SID of the mandatory
    /// label authority (`S-1-16-...`), zero if it has none. `None` with
    /// no label, or with a label whose SID is of another authority,
    /// which Windows does not judge.
    pub fn label_level(&self) -> Option<u32> {
        const LABEL_AUTHORITY: [u8; 6] = [0, 0, 0, 0, 0, 16];
        let label = self.items().find(|item| item.kind == Kind::Label)?.data;
        if label.get(2..8)? != LABEL_AUTHORITY {
            return None;
        }
        // A SID with no sub-authority ends in its authority.
        if label.len() == 8 {
            return Some(0);
        }
        word(label, label.len().checked_sub(4)?)
    }

    /// The items in the order the key has them, which is the same for
    /// every order the descriptor may have them in: the name, the SIDs
    /// from the least up as bytes, the label.
    fn in_key_order(self) -> impl Iterator<Item = Item<'a>> + use<'a> {
        let of = move |kind| self.items().filter(move |item| item.kind == kind);
        let mut last: Option<&[u8]> = None;
        // No SID is there twice, so each is found once.
        let sids = core::iter::from_fn(move || {
            let next = of(Kind::Sid)
                .filter(|item| last.is_none_or(|last| item.data > last))
                .min_by_key(|item| item.data)?;
            last = Some(next.data);
            Some(next)
        });
        of(Kind::Name).chain(sids).chain(of(Kind::Label))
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
        for item in self.in_key_order() {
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
}
