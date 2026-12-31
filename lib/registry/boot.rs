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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lib::registry::Hive;
    use crate::lib::registry::save::save;
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn utf16z(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain(core::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn collect_drivers(regf: &Regf<'_>) -> Vec<(String, String)> {
        let mut out = Vec::new();
        regf.for_each_boot_start_driver(|n, p| {
            out.push((String::from(n), String::from(p)));
        })
        .unwrap();
        out.sort();
        out
    }

    #[test]
    fn read_value_and_boot_start_driver_error_and_default_paths() {
        assert_eq!(
            Lookup::from(RegfError::BadCell),
            Lookup::Bad(RegfError::BadCell)
        );

        // 1. Hive with no Select / no ControlSet001 returns Ok(()) cleanly.
        let mut empty_hive = Hive::new();
        let er = empty_hive.root().unwrap();
        let (etop, _) = empty_hive.create(er, &w("Root")).unwrap();
        empty_hive.create(etop, &w("Other")).unwrap();
        let empty_bytes = save(&empty_hive, etop, 1).unwrap();
        let empty_regf = Regf::parse(&empty_bytes).unwrap();
        let mut buf = [0u8; 4];
        assert_eq!(
            empty_regf.read_value(&["Missing"], "V", &mut buf),
            Err(Lookup::NoKey)
        );
        assert_eq!(
            empty_regf.read_value(&["Other"], "Missing", &mut buf),
            Err(Lookup::NoValue)
        );
        assert!(collect_drivers(&empty_regf).is_empty());

        // 2. Hive with ControlSet001 + non-Services sibling (no Services key).
        let mut no_svcs = Hive::new();
        let nr = no_svcs.root().unwrap();
        let (ntop, _) = no_svcs.create(nr, &w("Root")).unwrap();
        let (ncs, _) = no_svcs.create(ntop, &w("ControlSet001")).unwrap();
        no_svcs.create(ncs, &w("Control")).unwrap();
        let no_svcs_bytes = save(&no_svcs, ntop, 1).unwrap();
        let no_svcs_regf = Regf::parse(&no_svcs_bytes).unwrap();
        assert!(collect_drivers(&no_svcs_regf).is_empty());

        // 3. Hive with Select\Current=2, Services containing:
        //    - explicit ImagePath boot driver (Start=0, Type=1)
        //    - default ImagePath boot driver (Start=0, Type=2, no ImagePath)
        //    - non-boot driver (Start=3, Type=1)
        //    - non-driver service (Start=0, Type=16)
        let mut hive = Hive::new();
        let root = hive.root().unwrap();
        let (top, _) = hive.create(root, &w("System")).unwrap();
        let (sel, _) = hive.create(top, &w("Select")).unwrap();
        hive.set_value(sel, &w("Current"), 4, &2u32.to_le_bytes())
            .unwrap();
        let (cs, _) = hive.create(top, &w("ControlSet002")).unwrap();
        hive.create(cs, &w("Control")).unwrap();
        let (svcs, _) = hive.create(cs, &w("Services")).unwrap();

        let (explicit, _) = hive.create(svcs, &w("Explicit")).unwrap();
        hive.set_value(explicit, &w("Start"), 4, &0u32.to_le_bytes())
            .unwrap();
        hive.set_value(explicit, &w("Type"), 4, &1u32.to_le_bytes())
            .unwrap();
        hive.set_value(
            explicit,
            &w("ImagePath"),
            2,
            &utf16z("\\SystemRoot\\System32\\drivers\\explicit.sys"),
        )
        .unwrap();
        hive.set_value(explicit, &w("Other"), 4, &1u32.to_le_bytes())
            .unwrap();

        let (def_path, _) = hive.create(svcs, &w("DefaultPath")).unwrap();
        hive.set_value(def_path, &w("Start"), 4, &0u32.to_le_bytes())
            .unwrap();
        hive.set_value(def_path, &w("Type"), 4, &2u32.to_le_bytes())
            .unwrap();

        let (manual, _) = hive.create(svcs, &w("Manual")).unwrap();
        hive.set_value(manual, &w("Start"), 4, &3u32.to_le_bytes())
            .unwrap();
        hive.set_value(manual, &w("Type"), 4, &1u32.to_le_bytes())
            .unwrap();

        let (user_svc, _) = hive.create(svcs, &w("UserSvc")).unwrap();
        hive.set_value(user_svc, &w("Start"), 4, &0u32.to_le_bytes())
            .unwrap();
        hive.set_value(user_svc, &w("Type"), 4, &16u32.to_le_bytes())
            .unwrap();

        let bytes = save(&hive, top, 1).unwrap();
        let regf = Regf::parse(&bytes).unwrap();
        let mut tiny = [0u8; 2];
        assert_eq!(
            regf.read_value(&["Select"], "Current", &mut tiny),
            Err(Lookup::TooLong(4))
        );
        assert_eq!(
            collect_drivers(&regf),
            vec![
                (
                    String::from("DefaultPath"),
                    String::from("System32\\drivers\\DefaultPath.sys"),
                ),
                (
                    String::from("Explicit"),
                    String::from("System32\\drivers\\explicit.sys"),
                ),
            ]
        );
    }
}
