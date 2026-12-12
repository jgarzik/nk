//! What `NtQueryObject` writes about an object and about its type, as
//! bytes: the shapes Windows 10 19045 was measured to return, field by
//! field. The kernel gathers the numbers and copies the bytes out; nothing
//! here reads an object.
//!
//! [`Basic`] is `OBJECT_BASIC_INFORMATION`
//! ([`PUBLIC_OBJECT_BASIC_INFORMATION`](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntqueryobject)
//! names its first four fields). [`TypeInformation`] is
//! `OBJECT_TYPE_INFORMATION`, of which Microsoft documents the leading
//! name; [`types`] is the list of them that the class
//! `ObjectTypesInformation` returns.

/// The attribute bits `OBJECT_BASIC_INFORMATION.Attributes` reports for
/// the handle: `OBJ_PROTECT_CLOSE`, `OBJ_INHERIT`.
pub const ATTRIBUTE_PROTECT_CLOSE: u32 = 0x01;
pub const ATTRIBUTE_INHERIT: u32 = 0x02;
/// The attribute bits it reports for the object: `OBJ_PERMANENT`,
/// `OBJ_EXCLUSIVE`.
pub const ATTRIBUTE_PERMANENT: u32 = 0x10;
pub const ATTRIBUTE_EXCLUSIVE: u32 = 0x20;

/// The size of a counted string's header in the caller's buffer
/// (`UNICODE_STRING`, 64-bit).
pub const STRING_HEADER: usize = 16;

/// Why a structure was not written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// A name is longer than a counted string holds.
    NameTooLong,
    /// The caller's buffer is at an address so high that the structure
    /// would run off the end of the address space: no such buffer can be
    /// addressed, and the address of the name's characters, which is the
    /// buffer's address plus an offset, cannot be computed.
    Address,
}

/// `OBJECT_BASIC_INFORMATION`: what a handle is and what it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Basic {
    /// The handle's attributes and the object's, as the `ATTRIBUTE_*` bits.
    pub attributes: u32,
    pub granted_access: u32,
    pub handle_count: u32,
    pub pointer_count: u32,
    pub paged_pool_charge: u32,
    pub non_paged_pool_charge: u32,
    /// What `ObjectNameInformation` needs for the object's name
    /// ([`name_size`]); 0 for an object with no name.
    pub name_info_size: u32,
    /// What the type's name takes in `ObjectTypeInformation`
    /// ([`TypeInformation::plain_size`]).
    pub type_info_size: u32,
    /// The length of the object's security descriptor; 0 if it has none
    /// or the handle may not read it.
    pub security_descriptor_size: u32,
    /// When a symbolic link was made; 0 for anything else.
    pub creation_time: i64,
}

impl Basic {
    /// The structure's size: the only buffer length the class accepts.
    pub const SIZE: u32 = 56;

    pub fn bytes(&self) -> [u8; Self::SIZE as usize] {
        let mut out = [0u8; Self::SIZE as usize];
        let fields = [
            self.attributes,
            self.granted_access,
            self.handle_count,
            self.pointer_count,
            self.paged_pool_charge,
            self.non_paged_pool_charge,
        ];
        for (at, field) in fields.iter().enumerate() {
            out[at * 4..at * 4 + 4].copy_from_slice(&field.to_le_bytes());
        }
        // Three reserved words follow the charges.
        out[36..40].copy_from_slice(&self.name_info_size.to_le_bytes());
        out[40..44].copy_from_slice(&self.type_info_size.to_le_bytes());
        out[44..48].copy_from_slice(&self.security_descriptor_size.to_le_bytes());
        out[48..56].copy_from_slice(&self.creation_time.to_le_bytes());
        out
    }
}

/// What `ObjectNameInformation` needs for a name of `name_bytes` bytes:
/// the string's header, the name and a terminator. An object with no name
/// needs the header alone.
pub const fn name_size(name_bytes: Option<usize>) -> usize {
    match name_bytes {
        None => STRING_HEADER,
        Some(bytes) => STRING_HEADER + bytes + 2,
    }
}

/// Write `OBJECT_NAME_INFORMATION` for the name `name` to `out`, which
/// is [`name_size`] bytes the caller has at address `at`: the header, the
/// name, a terminator. With no name: an empty string with no buffer.
/// `at` is whatever address the caller of the service gave and is not
/// trusted to be one a buffer can have: see [`Refused`].
pub fn write_name(out: &mut [u8], name: Option<&[u16]>, at: u64) -> Result<(), Refused> {
    out.fill(0);
    match name {
        Some(name) => write_string(out, 0, name, STRING_HEADER, at),
        None => Ok(()),
    }
}

/// A counted string's header at `header` in `out`, and its characters and
/// a terminator at `text`; `at` is the address the caller has `out[0]` at.
/// Nothing is written if the string is refused.
fn write_string(
    out: &mut [u8],
    header: usize,
    name: &[u16],
    text: usize,
    at: u64,
) -> Result<(), Refused> {
    let bytes = name.len() * 2;
    let length = u16::try_from(bytes).map_err(|_| Refused::NameTooLong)?;
    let maximum = u16::try_from(bytes + 2).map_err(|_| Refused::NameTooLong)?;
    // `at` is the caller's to choose. The characters are at `at + text`
    // and end `maximum` bytes later, and both must be addresses.
    let characters = u64::try_from(text)
        .ok()
        .and_then(|text| at.checked_add(text))
        .ok_or(Refused::Address)?;
    characters
        .checked_add(u64::from(maximum))
        .ok_or(Refused::Address)?;
    out[header..header + 2].copy_from_slice(&length.to_le_bytes());
    out[header + 2..header + 4].copy_from_slice(&maximum.to_le_bytes());
    out[header + 4..header + 8].fill(0);
    out[header + 8..header + 16].copy_from_slice(&characters.to_le_bytes());
    for (index, unit) in name.iter().enumerate() {
        out[text + index * 2..text + index * 2 + 2].copy_from_slice(&unit.to_le_bytes());
    }
    out[text + bytes..text + bytes + 2].fill(0);
    Ok(())
}

/// `OBJECT_TYPE_INFORMATION`: a type's name, how many objects and handles
/// of it there are, and what it was made from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeInformation<'a> {
    pub name: &'a [u16],
    pub objects: u32,
    pub handles: u32,
    pub most_objects: u32,
    pub most_handles: u32,
    pub invalid_attributes: u32,
    /// Generic read, write, execute and all.
    pub generic_mapping: [u32; 4],
    pub valid_access: u32,
    pub security_required: bool,
    pub maintain_handle_count: bool,
    pub index: u8,
    pub pool_type: u32,
    pub paged_pool_charge: u32,
    pub non_paged_pool_charge: u32,
}

impl TypeInformation<'_> {
    /// The fixed part, before the name's characters.
    pub const HEADER: usize = 104;

    /// The fixed part, the name and its terminator: what
    /// `OBJECT_BASIC_INFORMATION.TypeInfoSize` reports.
    pub const fn plain_size(&self) -> usize {
        Self::HEADER + self.name.len() * 2 + 2
    }

    /// What the structure takes in a buffer: [`Self::plain_size`] rounded
    /// up to eight bytes, which is also where the next one of a list
    /// begins.
    pub const fn size(&self) -> usize {
        self.plain_size().next_multiple_of(8)
    }

    /// Write the structure at `offset` in `out`, which the caller has at
    /// address `at`. The words Windows leaves alone (two runs of four
    /// after the counts) are written as zero. `at` is the caller's to
    /// choose: see [`Refused`].
    pub fn write(&self, out: &mut [u8], offset: usize, at: u64) -> Result<(), Refused> {
        let end = offset + self.size();
        out[offset..end].fill(0);
        write_string(out, offset, self.name, offset + Self::HEADER, at)?;
        let mut word = |field: usize, value: u32| {
            out[offset + field..offset + field + 4].copy_from_slice(&value.to_le_bytes());
        };
        word(16, self.objects);
        word(20, self.handles);
        word(40, self.most_objects);
        word(44, self.most_handles);
        word(64, self.invalid_attributes);
        for (index, right) in self.generic_mapping.iter().enumerate() {
            word(68 + index * 4, *right);
        }
        word(84, self.valid_access);
        word(92, self.pool_type);
        word(96, self.paged_pool_charge);
        word(100, self.non_paged_pool_charge);
        out[offset + 88] = u8::from(self.security_required);
        out[offset + 89] = u8::from(self.maintain_handle_count);
        out[offset + 90] = self.index;
        Ok(())
    }
}

/// Where the first type of `OBJECT_TYPES_INFORMATION` begins: after the
/// count, at the next multiple of eight.
pub const TYPES_HEADER: u32 = 8;

/// What `ObjectTypesInformation` takes for `types`.
pub fn types_size(types: &[TypeInformation<'_>]) -> usize {
    TYPES_HEADER as usize + types.iter().map(TypeInformation::size).sum::<usize>()
}

/// Write `OBJECT_TYPES_INFORMATION` for `types` to `out`, which is
/// [`types_size`] bytes the caller has at address `at`: how many there
/// are, then each in turn. `at` is the caller's to choose: see
/// [`Refused`].
pub fn write_types(out: &mut [u8], types: &[TypeInformation<'_>], at: u64) -> Result<(), Refused> {
    // A type's index is a byte: no table of types has more than a `u32` counts.
    let count = u32::try_from(types.len()).unwrap_or(u32::MAX);
    out[..TYPES_HEADER as usize].fill(0);
    out[..4].copy_from_slice(&count.to_le_bytes());
    let mut offset = TYPES_HEADER as usize;
    for ty in types {
        ty.write(out, offset, at)?;
        offset += ty.size();
    }
    Ok(())
}

/// How much of the list of `types` a buffer of `length` bytes is given
/// when it is too short for all of it: the count, if it fits, and every
/// whole type that does.
pub fn types_prefix(types: &[TypeInformation<'_>], length: usize) -> usize {
    if length < 4 {
        return 0;
    }
    let mut end = 4;
    let mut offset = TYPES_HEADER as usize;
    for ty in types {
        offset += ty.size();
        if offset > length {
            break;
        }
        end = offset;
    }
    end
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    fn word(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
    }

    /// The event type as Windows 10 19045 reports it.
    fn event(name: &[u16]) -> TypeInformation<'_> {
        TypeInformation {
            name,
            objects: 0x283d,
            handles: 0x2b1f,
            most_objects: 0x2871,
            most_handles: 0x2b5c,
            invalid_attributes: 0x100,
            generic_mapping: [0x2_0001, 0x2_0002, 0x12_0000, 0x1F_0003],
            valid_access: 0x1F_0003,
            security_required: false,
            maintain_handle_count: false,
            index: 16,
            pool_type: 0x200,
            paged_pool_charge: 0,
            non_paged_pool_charge: 0x70,
        }
    }

    #[test]
    fn basic_information_is_fifty_six_bytes_in_windows_order() {
        let basic = Basic {
            attributes: ATTRIBUTE_INHERIT | ATTRIBUTE_PERMANENT,
            granted_access: 0x1F_0003,
            handle_count: 2,
            pointer_count: 5,
            paged_pool_charge: 88,
            non_paged_pool_charge: 344,
            name_info_size: 78,
            type_info_size: 116,
            security_descriptor_size: 144,
            creation_time: 0x0102_0304_0506_0708,
        };
        let bytes = basic.bytes();
        assert_eq!(bytes.len(), 56);
        let words: Vec<u32> = (0..12).map(|at| word(&bytes, at * 4)).collect();
        assert_eq!(
            words,
            [0x12, 0x1F_0003, 2, 5, 88, 344, 0, 0, 0, 78, 116, 144]
        );
        assert_eq!(bytes[48..56], 0x0102_0304_0506_0708_i64.to_le_bytes());
    }

    #[test]
    fn a_name_takes_its_header_its_characters_and_a_terminator() {
        // Windows: an unnamed event needs 16 bytes and gets an empty
        // string with no buffer.
        assert_eq!(name_size(None), 16);
        let mut out = [0xEEu8; 16];
        write_name(&mut out, None, 0x1000).unwrap();
        assert_eq!(out, [0u8; 16]);
        // "\BaseNamedObjects\NkOb\q_event", 60 bytes, needs 78.
        let name = wide("\\BaseNamedObjects\\NkOb\\q_event");
        assert_eq!(name_size(Some(name.len() * 2)), 78);
        let mut out = alloc::vec![0xEEu8; 78];
        write_name(&mut out, Some(&name), 0x1000).unwrap();
        assert_eq!(u16::from_le_bytes([out[0], out[1]]), 60);
        assert_eq!(u16::from_le_bytes([out[2], out[3]]), 62);
        assert_eq!(u64::from_le_bytes(out[8..16].try_into().unwrap()), 0x1010);
        assert_eq!(out[16..18], [b'\\', 0]);
        assert_eq!(out[76..78], [0, 0]);
    }

    #[test]
    fn a_name_too_long_for_a_counted_string_is_refused() {
        let name = alloc::vec![u16::from(b'a'); 0x8000];
        let mut out = alloc::vec![0u8; name_size(Some(name.len() * 2))];
        assert_eq!(
            write_name(&mut out, Some(&name), 0),
            Err(Refused::NameTooLong)
        );
    }

    /// The address of the characters is the caller's buffer address plus
    /// an offset, and the caller chooses the address: one so high that
    /// the structure would run off the end of the address space is
    /// refused, never added past.
    #[test]
    fn a_buffer_at_the_top_of_the_address_space_is_refused() {
        let name = wide("\\BaseNamedObjects\\NkOb\\q_event");
        let size = name_size(Some(name.len() * 2));
        let mut out = alloc::vec![0u8; size];
        for at in [
            u64::MAX,
            u64::MAX - 8,
            u64::MAX - 16,
            u64::MAX - size as u64 + 1,
        ] {
            assert_eq!(write_name(&mut out, Some(&name), at), Err(Refused::Address));
        }
        // The highest address at which all of it can be addressed.
        let last = u64::MAX - size as u64;
        assert_eq!(write_name(&mut out, Some(&name), last), Ok(()));
        assert_eq!(
            u64::from_le_bytes(out[8..16].try_into().unwrap()),
            last + 16
        );
        // A name that is not there has no address to compute.
        assert_eq!(write_name(&mut out[..16], None, u64::MAX), Ok(()));

        let type_name = wide("Event");
        let ty = event(&type_name);
        let mut out = alloc::vec![0u8; ty.size()];
        assert_eq!(ty.write(&mut out, 0, u64::MAX - 100), Err(Refused::Address));
        assert_eq!(ty.write(&mut out, 0, u64::MAX - 104), Err(Refused::Address));
        assert_eq!(ty.write(&mut out, 0, u64::MAX - 116), Ok(()));

        // In a list, the type that would run off the end is the one refused.
        let names = [wide("Type"), wide("Directory"), wide("SymbolicLink")];
        let list: Vec<TypeInformation<'_>> = names.iter().map(|name| event(name)).collect();
        let mut out = alloc::vec![0u8; types_size(&list)];
        assert_eq!(
            write_types(&mut out, &list, u64::MAX - 300),
            Err(Refused::Address)
        );
        assert_eq!(write_types(&mut out, &list, u64::MAX - 392), Ok(()));
    }

    #[test]
    fn type_information_has_windows_fields_where_windows_has_them() {
        let name = wide("Event");
        let ty = event(&name);
        // Windows: 116 in the basic information, 120 asked of the caller.
        assert_eq!(ty.plain_size(), 116);
        assert_eq!(ty.size(), 120);
        let mut out = alloc::vec![0xEEu8; 128];
        ty.write(&mut out, 0, 0x2000).unwrap();
        assert_eq!(u16::from_le_bytes([out[0], out[1]]), 10);
        assert_eq!(u16::from_le_bytes([out[2], out[3]]), 12);
        assert_eq!(
            u64::from_le_bytes(out[8..16].try_into().unwrap()),
            0x2000 + 104
        );
        let words: Vec<u32> = (4..26).map(|at| word(&out, at * 4)).collect();
        assert_eq!(
            words,
            [
                0x283d,
                0x2b1f,
                0,
                0,
                0,
                0,
                0x2871,
                0x2b5c,
                0,
                0,
                0,
                0,
                0x100,
                0x2_0001,
                0x2_0002,
                0x12_0000,
                0x1F_0003,
                0x1F_0003,
                0x0010_0000,
                0x200,
                0,
                0x70
            ]
        );
        assert_eq!(out[104..116], *b"E\0v\0e\0n\0t\0\0\0");
        // The padding up to the next multiple of eight is the structure's.
        assert_eq!(out[116..120], [0; 4]);
        assert_eq!(out[120..], [0xEE; 8]);
    }

    #[test]
    fn the_flags_of_a_type_are_a_byte_each() {
        let name = wide("Directory");
        let ty = TypeInformation {
            security_required: true,
            maintain_handle_count: true,
            index: 3,
            ..event(&name)
        };
        let mut out = alloc::vec![0u8; ty.size()];
        ty.write(&mut out, 0, 0).unwrap();
        assert_eq!(out[88..92], [1, 1, 3, 0]);
        // "Directory": 124 in the basic information, 128 in a buffer.
        assert_eq!((ty.plain_size(), ty.size()), (124, 128));
    }

    #[test]
    fn a_list_of_types_is_a_count_then_each_type_at_a_multiple_of_eight() {
        // Windows' first three: "Type" at 8, "Directory" at 128,
        // "SymbolicLink" at 256, "Token" at 392.
        let names = [wide("Type"), wide("Directory"), wide("SymbolicLink")];
        let list: Vec<TypeInformation<'_>> = names.iter().map(|name| event(name)).collect();
        assert_eq!(types_size(&list), 392);
        let mut out = alloc::vec![0xEEu8; 392];
        write_types(&mut out, &list, 0x4000).unwrap();
        assert_eq!(out[4..8], [0; 4]);
        assert_eq!(word(&out, 0), 3);
        for (offset, length) in [(8, 8), (128, 18), (256, 24)] {
            assert_eq!(u16::from_le_bytes([out[offset], out[offset + 1]]), length);
            assert_eq!(
                u64::from_le_bytes(out[offset + 8..offset + 16].try_into().unwrap()),
                0x4000 + offset as u64 + 104
            );
        }
    }

    #[test]
    fn a_short_buffer_gets_the_count_and_the_types_that_fit() {
        let names = [wide("Type"), wide("Directory"), wide("SymbolicLink")];
        let list: Vec<TypeInformation<'_>> = names.iter().map(|name| event(name)).collect();
        assert_eq!(types_prefix(&list, 0), 0);
        assert_eq!(types_prefix(&list, 3), 0);
        assert_eq!(types_prefix(&list, 4), 4);
        assert_eq!(types_prefix(&list, 127), 4);
        assert_eq!(types_prefix(&list, 128), 128);
        assert_eq!(types_prefix(&list, 391), 256);
    }
}
