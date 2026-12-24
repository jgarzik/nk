//! Drive letters: which names in a DOS device directory are drives, and what
//! type of drive a device is
//! ([`GetDriveType`](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getdrivetypew)).

/// What the drive leads to is not of a type that is told.
pub const DRIVE_UNKNOWN: u8 = 0;
/// The drive leads nowhere.
pub const DRIVE_NO_ROOT_DIR: u8 = 1;
pub const DRIVE_REMOVABLE: u8 = 2;
pub const DRIVE_FIXED: u8 = 3;
pub const DRIVE_REMOTE: u8 = 4;
pub const DRIVE_CDROM: u8 = 5;
pub const DRIVE_RAMDISK: u8 = 6;

/// `DEVICE_OBJECT.DeviceType`, `FILE_DEVICE_*` in `wdm.h` and `winioctl.h`.
const CD_ROM: u32 = 0x02;
const CD_ROM_FILE_SYSTEM: u32 = 0x03;
const DISK: u32 = 0x07;
const DISK_FILE_SYSTEM: u32 = 0x08;
const MULTI_UNC_PROVIDER: u32 = 0x10;
const NETWORK_FILE_SYSTEM: u32 = 0x14;
const VIRTUAL_DISK: u32 = 0x24;
const NETWORK_REDIRECTOR: u32 = 0x28;
/// `DEVICE_OBJECT.Characteristics`.
const REMOVABLE_MEDIA: u32 = 0x01;

/// The place in the alphabet of the drive that `name` is, 0 for `A:`.
pub fn letter(name: &[u16]) -> Option<usize> {
    let &[letter, 0x3A] = name else {
        return None;
    };
    let letter = u8::try_from(letter).ok()?.to_ascii_uppercase();
    letter
        .is_ascii_uppercase()
        .then(|| usize::from(letter - b'A'))
}

/// The `DRIVE_*` type of a drive that is a device of the type `device` with
/// these characteristics.
pub fn drive_type(device: u32, characteristics: u32) -> u8 {
    match device {
        CD_ROM | CD_ROM_FILE_SYSTEM => DRIVE_CDROM,
        DISK | DISK_FILE_SYSTEM if characteristics & REMOVABLE_MEDIA != 0 => DRIVE_REMOVABLE,
        DISK | DISK_FILE_SYSTEM => DRIVE_FIXED,
        MULTI_UNC_PROVIDER | NETWORK_FILE_SYSTEM | NETWORK_REDIRECTOR => DRIVE_REMOTE,
        VIRTUAL_DISK => DRIVE_RAMDISK,
        _ => DRIVE_UNKNOWN,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_drive_is_a_letter_and_a_colon() {
        let of = |name: &str| letter(&name.encode_utf16().collect::<Vec<u16>>());
        assert_eq!((of("A:"), of("c:"), of("Z:")), (Some(0), Some(2), Some(25)));
        for name in ["", "A", ":", "::", "1:", "AB:", "A:\\", "[:", "\u{104}:"] {
            assert_eq!(of(name), None, "{name}");
        }
    }

    #[test]
    fn a_drive_is_of_its_devices_type() {
        for (device, characteristics, want) in [
            (0x07, 0, DRIVE_FIXED),
            (0x07, 0x100, DRIVE_FIXED),
            (0x07, 0x101, DRIVE_REMOVABLE),
            (0x02, 0x101, DRIVE_CDROM),
            (0x10, 0, DRIVE_REMOTE),
            (0x14, 0x10, DRIVE_REMOTE),
            (0x24, 0, DRIVE_RAMDISK),
            // `\Device\Null`.
            (0x15, 0x100, DRIVE_UNKNOWN),
        ] {
            assert_eq!(drive_type(device, characteristics), want, "{device:#x}");
        }
    }
}
