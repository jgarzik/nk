//! What is read from a hive file before there is a registry: single values,
//! and the boot-start drivers to load.

use super::regf::{Name, Regf, RegfError, normalize_windows_relative};

/// Why [`Regf::read_value`] found no data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup {
    /// A key on the path is not there.
    NoKey,
    /// The key has no value of that name.
    NoValue,
    /// The data are longer than the buffer: their length.
    TooLong(usize),
    /// The file is malformed on the way.
    Bad(RegfError),
}

impl From<RegfError> for Lookup {
    fn from(error: RegfError) -> Self {
        Self::Bad(error)
    }
}

/// Whether `name` is `text`, letter case aside (ASCII), as registry names
/// compare for the names a loader looks up.
fn same_name(name: Name<'_>, text: &str) -> bool {
    name.len() == text.len()
        && name
            .units()
            .zip(text.bytes())
            .all(|(a, b)| a < 0x80 && (a as u8).eq_ignore_ascii_case(&b))
}

impl<'a> Regf<'a> {
    /// Copy the data of the value `value` of the key at `path` (key
    /// names from the root, ASCII) into `out`, and give their length: the
    /// look-up a boot loader makes in the SYSTEM hive before there is a
    /// registry.
    pub fn read_value(&self, path: &[&str], value: &str, out: &mut [u8]) -> Result<usize, Lookup> {
        let mut key = self.root()?;
        for part in path {
            let mut found = None;
            for subkey in self.subkeys(&key)? {
                let subkey = subkey?;
                if same_name(subkey.name, part) {
                    found = Some(subkey);
                    break;
                }
            }
            key = found.ok_or(Lookup::NoKey)?;
        }
        for v in self.values(&key)? {
            let v = v?;
            if !same_name(v.name, value) {
                continue;
            }
            let data = self.data(&v)?;
            let len = data.len();
            if len > out.len() {
                return Err(Lookup::TooLong(len));
            }
            let mut at = 0usize;
            for piece in data {
                let piece = piece?;
                let end = at
                    .checked_add(piece.len())
                    .ok_or(Lookup::Bad(RegfError::BadCell))?;
                out.get_mut(at..end)
                    .ok_or(Lookup::Bad(RegfError::BadCell))?
                    .copy_from_slice(piece);
                at = end;
            }
            return Ok(at);
        }
        Err(Lookup::NoValue)
    }

    /// Enumerate boot-start (`Start == 0`, `Type` in `{1, 2, 8}`) driver
    /// services from the hive's active control set (`Select\Current`,
    /// defaulting to `ControlSet001`). Calls `visit(service_name, image_path)`
    /// with ASCII/UTF-8 paths normalized relative to `\Windows\` (e.g.
    /// `System32\drivers\acpi.sys`); services without an explicit `ImagePath`
    /// default to `System32\drivers\<name>.sys`.
    pub fn for_each_boot_start_driver(
        &self,
        mut visit: impl FnMut(&str, &str),
    ) -> Result<(), RegfError> {
        let mut cur_buf = [0u8; 4];
        let current = match self.read_value(&["Select"], "Current", &mut cur_buf) {
            Ok(4) => u32::from_le_bytes(cur_buf),
            Ok(_) | Err(Lookup::NoKey | Lookup::NoValue | Lookup::TooLong(_)) => 1,
            Err(Lookup::Bad(e)) => return Err(e),
        };
        let cs_name = alloc::format!("ControlSet{current:03}");
        let root = self.root()?;
        let mut cs_key = None;
        for k in self.subkeys(&root)? {
            let k = k?;
            if same_name(k.name, &cs_name) {
                cs_key = Some(k);
                break;
            }
        }
        let Some(cs_key) = cs_key else {
            return Ok(());
        };
        let mut svcs_key = None;
        for k in self.subkeys(&cs_key)? {
            let k = k?;
            if same_name(k.name, "Services") {
                svcs_key = Some(k);
                break;
            }
        }
        let Some(svcs_key) = svcs_key else {
            return Ok(());
        };

        let mut svc_name = alloc::string::String::new();
        let mut img_path = alloc::string::String::new();
        let mut raw_buf = alloc::vec::Vec::new();

        for sub in self.subkeys(&svcs_key)? {
            let sub = sub?;
            let mut start: Option<u32> = None;
            let mut kind: Option<u32> = None;
            let mut has_image = false;
            img_path.clear();

            for v in self.values(&sub)? {
                let v = v?;
                if same_name(v.name, "Start") && v.kind == 4 {
                    raw_buf.clear();
                    for piece in self.data(&v)? {
                        raw_buf.extend_from_slice(piece?);
                    }
                    if let Ok(word) = <[u8; 4]>::try_from(raw_buf.as_slice()) {
                        start = Some(u32::from_le_bytes(word));
                    }
                } else if same_name(v.name, "Type") && v.kind == 4 {
                    raw_buf.clear();
                    for piece in self.data(&v)? {
                        raw_buf.extend_from_slice(piece?);
                    }
                    if let Ok(word) = <[u8; 4]>::try_from(raw_buf.as_slice()) {
                        kind = Some(u32::from_le_bytes(word));
                    }
                } else if same_name(v.name, "ImagePath") && (v.kind == 1 || v.kind == 2) {
                    raw_buf.clear();
                    for piece in self.data(&v)? {
                        raw_buf.extend_from_slice(piece?);
                    }
                    img_path.clear();
                    for &pair in raw_buf.as_chunks::<2>().0 {
                        let u = u16::from_le_bytes(pair);
                        if u == 0 {
                            break;
                        }
                        if let Some(ch) = char::from_u32(u32::from(u)) {
                            img_path.push(ch);
                        }
                    }
                    has_image = !img_path.is_empty();
                }
            }

            if start != Some(0) {
                continue;
            }
            if !matches!(kind, Some(1 | 2 | 8)) {
                continue;
            }
            svc_name.clear();
            for u in sub.name.units() {
                if let Some(ch) = char::from_u32(u32::from(u)) {
                    svc_name.push(ch);
                }
            }
            if !has_image {
                img_path.clear();
                img_path.push_str("System32\\drivers\\");
                img_path.push_str(&svc_name);
                img_path.push_str(".sys");
            }
            let rel = normalize_windows_relative(&img_path);
            if !rel.is_empty() {
                visit(&svc_name, rel);
            }
        }
        Ok(())
    }
}
