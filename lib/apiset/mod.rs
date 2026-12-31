//! Windows API-Set Schema v6 (`API_SET_NAMESPACE`) builder and resolver.
//!
//! Layout verified against Windows 10 22H2 `apisetschema.dll` (`.apiset`
//! section, version 6):
//! - `API_SET_NAMESPACE` (28 bytes): `version=6`, `size`, `flags`, `count`,
//!   `entry_offset`, `hash_offset`, `hash_factor=31`.
//! - `API_SET_NAMESPACE_ENTRY` (24 bytes): `flags`, `name_offset`,
//!   `name_length`, `hashed_length`, `value_offset`, `value_count`.
//! - `API_SET_VALUE_ENTRY` (20 bytes): `flags`, `name_offset`, `name_length`,
//!   `value_offset`, `value_length`.
//! - `API_SET_HASH_ENTRY` (8 bytes): `hash`, `index` — sorted ascending by
//!   `hash` for binary search by `ntdll!ApiSetResolveToHost`.

#![forbid(unsafe_code)]

mod contracts;

use alloc::vec::Vec;

pub const VERSION: u32 = 6;
pub const HASH_FACTOR: u32 = 31;
pub const FLAG_SEALED: u32 = 1;

const HEADER_SIZE: usize = 28;
const ENTRY_SIZE: usize = 24;
const VALUE_SIZE: usize = 20;
const HASH_SIZE: usize = 8;

/// One redirection target for an API-set contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Host<'a> {
    /// Optional importing module override (empty string for default target).
    pub alias: &'a str,
    /// Target host DLL name (e.g. `"ntdll.dll"`).
    pub target: &'a str,
}

/// One API-set namespace entry to encode.
#[derive(Debug, Clone, Copy)]
pub struct Entry<'a> {
    /// Contract name without `.dll` suffix (e.g. `"api-ms-win-core-crt-l1-1-0"`).
    pub name: &'a str,
    pub sealed: bool,
    pub hosts: &'a [Host<'a>],
}

fn ascii_lower_u16(unit: u16) -> u16 {
    if (u16::from(b'A')..=u16::from(b'Z')).contains(&unit) {
        unit + 32
    } else {
        unit
    }
}

/// Compute the v6 hash of the hashed portion of an API-set name (everything
/// before the final `'-'`, ASCII-lowercased).
pub fn hash_name(name: &str, factor: u32) -> u32 {
    let prefix = hashed_prefix(name);
    let mut h = 0u32;
    for unit in prefix.encode_utf16() {
        h = h
            .wrapping_mul(factor)
            .wrapping_add(u32::from(ascii_lower_u16(unit)));
    }
    h
}

fn hashed_prefix(name: &str) -> &str {
    let trimmed = strip_dll_suffix(name);
    match trimmed.rfind('-') {
        Some(pos) => &trimmed[..pos],
        None => trimmed,
    }
}

fn strip_dll_suffix(name: &str) -> &str {
    if name.len() >= 4 && name[name.len() - 4..].eq_ignore_ascii_case(".dll") {
        &name[..name.len() - 4]
    } else {
        name
    }
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_u32(out: &mut [u8], at: usize, v: u32) {
    out[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn push_utf16_aligned(out: &mut Vec<u8>, s: &str) -> (u32, u32) {
    if s.is_empty() {
        return (0, 0);
    }
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    let off = out.len() as u32;
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    let len = out.len() as u32 - off;
    (off, len)
}

/// Build a Windows API-Set Schema v6 binary namespace blob.
pub fn build(entries: &[Entry<'_>]) -> Vec<u8> {
    let count = entries.len();
    let entry_offset = HEADER_SIZE;
    let values_start = entry_offset + count * ENTRY_SIZE;
    let total_values: usize = entries.iter().map(|e| e.hosts.len()).sum();
    let strings_start = values_start + total_values * VALUE_SIZE;

    let mut out = Vec::new();
    out.try_reserve_exact(strings_start + count * 64 + count * HASH_SIZE)
        .ok();
    out.resize(strings_start, 0);

    let mut hashes: Vec<(u32, u32)> = Vec::new();
    hashes.try_reserve_exact(count).ok();
    let mut val_cursor = values_start;

    for (idx, entry) in entries.iter().enumerate() {
        let name = strip_dll_suffix(entry.name);
        let (name_off, name_len) = push_utf16_aligned(&mut out, name);
        let hashed_len = (hashed_prefix(name).encode_utf16().count() * 2) as u32;
        let val_off = if entry.hosts.is_empty() {
            0
        } else {
            val_cursor as u32
        };

        for host in entry.hosts {
            let (alias_off, alias_len) = push_utf16_aligned(&mut out, host.alias);
            let (target_off, target_len) = push_utf16_aligned(&mut out, host.target);
            write_u32(&mut out, val_cursor, 0); // flags
            write_u32(&mut out, val_cursor + 4, alias_off);
            write_u32(&mut out, val_cursor + 8, alias_len);
            write_u32(&mut out, val_cursor + 12, target_off);
            write_u32(&mut out, val_cursor + 16, target_len);
            val_cursor += VALUE_SIZE;
        }

        let e_at = entry_offset + idx * ENTRY_SIZE;
        write_u32(&mut out, e_at, if entry.sealed { FLAG_SEALED } else { 0 });
        write_u32(&mut out, e_at + 4, name_off);
        write_u32(&mut out, e_at + 8, name_len);
        write_u32(&mut out, e_at + 12, hashed_len);
        write_u32(&mut out, e_at + 16, val_off);
        write_u32(&mut out, e_at + 20, entry.hosts.len() as u32);

        hashes.push((hash_name(name, HASH_FACTOR), idx as u32));
    }

    hashes.sort_unstable_by_key(|&(h, idx)| (h, idx));
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    let hash_offset = out.len() as u32;
    for (h, idx) in hashes {
        push_u32(&mut out, h);
        push_u32(&mut out, idx);
    }
    let total_size = out.len() as u32;

    write_u32(&mut out, 0, VERSION);
    write_u32(&mut out, 4, total_size);
    write_u32(&mut out, 8, 0); // flags
    write_u32(&mut out, 12, count as u32);
    write_u32(&mut out, 16, entry_offset as u32);
    write_u32(&mut out, 20, hash_offset);
    write_u32(&mut out, 24, HASH_FACTOR);
    out
}

/// Build the Windows 10 22H2 API-set v6 map, clearing host targets on
/// `ext-ms-*` extension contracts whose host DLL is not present according to
/// `has_host`.
///
/// Windows encodes absent optional `ext-ms-*` extensions with an empty host
/// target (`""`) in `apisetschema.dll` so `ApiSetQueryApiSetPresence` /
/// `Is*Present()` stubs return `FALSE` cleanly (as on WinPE / Server Core).
pub fn build_filtered_map(mut has_host: impl FnMut(&str) -> bool) -> Vec<u8> {
    let mut host_storage: Vec<Vec<Host<'static>>> = Vec::new();
    host_storage
        .try_reserve_exact(contracts::CONTRACTS.len())
        .ok();
    for entry in contracts::CONTRACTS {
        let is_ext = entry.name.len() >= 7 && entry.name[..7].eq_ignore_ascii_case("ext-ms-");
        let mut hosts = Vec::new();
        hosts.try_reserve_exact(entry.hosts.len()).ok();
        for host in entry.hosts {
            let target = if is_ext && !host.target.is_empty() && !has_host(host.target) {
                ""
            } else {
                host.target
            };
            hosts.push(Host {
                alias: host.alias,
                target,
            });
        }
        host_storage.push(hosts);
    }
    let entries: Vec<Entry<'_>> = contracts::CONTRACTS
        .iter()
        .zip(host_storage.iter())
        .map(|(entry, hosts)| Entry {
            name: entry.name,
            sealed: entry.sealed,
            hosts: hosts.as_slice(),
        })
        .collect();
    build(&entries)
}

/// Result of resolving an `api-ms-*` or `ext-ms-*` contract against the
/// compiled Windows 10 22H2 v6 API-set schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution<'a> {
    /// Contract resolves to a concrete host binary (e.g. `"dxgkrnl.sys"`).
    Host(&'a str),
    /// Contract exists in the schema with an empty host (use importer fallback).
    EmptyHost,
    /// Contract does not appear in the schema.
    Unknown,
}

/// Resolve `contract` (with or without `.dll`), optionally for importing
/// module `parent`, directly against the compiled Windows 10 22H2 v6 contract
/// table without heap allocation.
pub fn resolve_default(contract: &str, parent: Option<&str>) -> Resolution<'static> {
    let want = hashed_prefix(contract);
    let Some(entry) = contracts::CONTRACTS
        .iter()
        .find(|e| hashed_prefix(e.name).eq_ignore_ascii_case(want))
    else {
        return Resolution::Unknown;
    };
    if entry.hosts.is_empty() {
        return Resolution::EmptyHost;
    }
    if let Some(parent_name) = parent {
        for host in entry.hosts.iter().skip(1) {
            if !host.alias.is_empty() && host.alias.eq_ignore_ascii_case(parent_name) {
                return if host.target.is_empty() {
                    Resolution::EmptyHost
                } else {
                    Resolution::Host(host.target)
                };
            }
        }
    }
    let default_target = entry.hosts[0].target;
    if default_target.is_empty() {
        Resolution::EmptyHost
    } else {
        Resolution::Host(default_target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    /// Parsed view of a v6 API-set namespace blob.
    #[derive(Debug, Clone, Copy)]
    struct Namespace<'a> {
        data: &'a [u8],
        count: u32,
        entry_offset: usize,
        hash_offset: usize,
        hash_factor: u32,
    }

    impl<'a> Namespace<'a> {
        fn parse(data: &'a [u8]) -> Option<Self> {
            if data.len() < HEADER_SIZE {
                return None;
            }
            let u = |at: usize| -> Option<u32> {
                Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
            };
            if u(0)? != VERSION {
                return None;
            }
            let size = u(4)? as usize;
            if size > data.len() {
                return None;
            }
            let count = u(12)?;
            let entry_offset = u(16)? as usize;
            let hash_offset = u(20)? as usize;
            let hash_factor = u(24)?;
            entry_offset
                .checked_add((count as usize).checked_mul(ENTRY_SIZE)?)
                .filter(|&end| end <= size)?;
            hash_offset
                .checked_add((count as usize).checked_mul(HASH_SIZE)?)
                .filter(|&end| end <= size)?;
            Some(Self {
                data: &data[..size],
                count,
                entry_offset,
                hash_offset,
                hash_factor,
            })
        }

        fn u32_at(&self, at: usize) -> Option<u32> {
            Some(u32::from_le_bytes(
                self.data.get(at..at + 4)?.try_into().ok()?,
            ))
        }

        fn utf16_eq_ignore_ascii_case(&self, off: usize, len: usize, needle: &str) -> bool {
            let Some(slice) = self.data.get(off..off + len) else {
                return false;
            };
            if len % 2 != 0 {
                return false;
            }
            let mut units = slice
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c));
            let mut want = needle.encode_utf16();
            loop {
                match (units.next(), want.next()) {
                    (None, None) => return true,
                    (Some(a), Some(b)) => {
                        if ascii_lower_u16(a) != ascii_lower_u16(b) {
                            return false;
                        }
                    }
                    _ => return false,
                }
            }
        }

        fn decode_utf16(&self, off: usize, len: usize) -> Option<String> {
            let slice = self.data.get(off..off + len)?;
            if len % 2 != 0 {
                return None;
            }
            let units = slice
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c));
            char::decode_utf16(units)
                .collect::<Result<String, _>>()
                .ok()
        }

        /// Resolve `contract` (with or without `.dll`), optionally for
        /// importing module `parent`, returning the target host DLL name if
        /// mapped.
        fn resolve(&self, contract: &str, parent: Option<&str>) -> Option<String> {
            if self.count == 0 {
                return None;
            }
            let prefix = hashed_prefix(contract);
            let target_hash = hash_name(contract, self.hash_factor);
            // Binary search the sorted hash table for the first matching hash.
            let mut lo = 0u32;
            let mut hi = self.count;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let h = self.u32_at(self.hash_offset + mid as usize * HASH_SIZE)?;
                if h < target_hash {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            let mut pos = lo;
            while pos < self.count {
                let h_at = self.hash_offset + pos as usize * HASH_SIZE;
                if self.u32_at(h_at)? != target_hash {
                    break;
                }
                let idx = self.u32_at(h_at + 4)? as usize;
                let e_at = self.entry_offset + idx * ENTRY_SIZE;
                let name_off = self.u32_at(e_at + 4)? as usize;
                let hashed_len = self.u32_at(e_at + 12)? as usize;
                if self.utf16_eq_ignore_ascii_case(name_off, hashed_len, prefix) {
                    let val_off = self.u32_at(e_at + 16)? as usize;
                    let val_cnt = self.u32_at(e_at + 20)? as usize;
                    if val_cnt == 0 {
                        return None;
                    }
                    // Check host-specific overrides (entries 1..val_cnt) first.
                    if let Some(parent_name) = parent {
                        for k in 1..val_cnt {
                            let v_at = val_off + k * VALUE_SIZE;
                            let a_off = self.u32_at(v_at + 4)? as usize;
                            let a_len = self.u32_at(v_at + 8)? as usize;
                            if self.utf16_eq_ignore_ascii_case(a_off, a_len, parent_name) {
                                let t_off = self.u32_at(v_at + 12)? as usize;
                                let t_len = self.u32_at(v_at + 16)? as usize;
                                return self.decode_utf16(t_off, t_len);
                            }
                        }
                    }
                    // Default host entry is index 0.
                    let t_off = self.u32_at(val_off + 12)? as usize;
                    let t_len = self.u32_at(val_off + 16)? as usize;
                    return self.decode_utf16(t_off, t_len);
                }
                pos += 1;
            }
            None
        }
    }

    #[test]
    fn build_and_resolve_round_trip() {
        let map = build(&[
            Entry {
                name: "api-ms-win-core-crt-l1-1-0",
                sealed: true,
                hosts: &[Host {
                    alias: "",
                    target: "ntdll.dll",
                }],
            },
            Entry {
                name: "api-ms-win-core-synch-l1-2-0",
                sealed: true,
                hosts: &[
                    Host {
                        alias: "",
                        target: "kernelbase.dll",
                    },
                    Host {
                        alias: "kernelbase.dll",
                        target: "kernel32.dll",
                    },
                ],
            },
        ]);
        let ns = Namespace::parse(&map).expect("valid v6 namespace");
        assert_eq!(ns.count, 2);
        assert_eq!(
            ns.resolve("API-MS-WIN-CORE-CRT-L1-1-0.DLL", None)
                .as_deref(),
            Some("ntdll.dll")
        );
        // Revision suffix after final '-' is ignored by v6 hashing.
        assert_eq!(
            ns.resolve("api-ms-win-core-crt-l1-1-9", None).as_deref(),
            Some("ntdll.dll")
        );
        assert_eq!(
            ns.resolve("api-ms-win-core-synch-l1-2-0.dll", None)
                .as_deref(),
            Some("kernelbase.dll")
        );
        assert_eq!(
            ns.resolve("api-ms-win-core-synch-l1-2-0.dll", Some("KERNELBASE.DLL"))
                .as_deref(),
            Some("kernel32.dll")
        );
        assert_eq!(ns.resolve("api-ms-win-nonexistent-l1-1-0", None), None);
    }

    #[test]
    fn empty_and_default_maps_parse() {
        let empty = build(&[]);
        let ns = Namespace::parse(&empty).expect("empty v6 namespace");
        assert_eq!(ns.count, 0);
        assert_eq!(ns.resolve("api-ms-win-core-crt-l1-1-0", None), None);

        let def = build(contracts::CONTRACTS);
        let ns = Namespace::parse(&def).expect("default v6 namespace");
        assert_eq!(ns.count as usize, contracts::CONTRACTS.len());
        assert_eq!(
            ns.resolve("api-ms-win-core-crt-l1-1-0.dll", None)
                .as_deref(),
            Some("ntdll.dll")
        );
        assert_eq!(
            ns.resolve("api-ms-win-core-processthreads-l1-1-4.dll", None)
                .as_deref(),
            Some("kernel32.dll")
        );
        assert_eq!(
            ns.resolve(
                "api-ms-win-core-processthreads-l1-1-4.dll",
                Some("kernel32.dll")
            )
            .as_deref(),
            Some("kernelbase.dll")
        );
        assert_eq!(
            ns.resolve("api-ms-win-crt-runtime-l1-1-0.dll", None)
                .as_deref(),
            Some("ucrtbase.dll")
        );
        assert_eq!(
            ns.resolve("ext-ms-win32-subsystem-query-l1-1-0.dll", None)
                .as_deref(),
            Some("")
        );
    }

    #[test]
    fn filtered_map_clears_missing_ext_ms_hosts_only() {
        let blob = build_filtered_map(|target| target.eq_ignore_ascii_case("dwminit.dll"));
        let ns = Namespace::parse(&blob).expect("filtered v6 namespace");
        // Present ext-ms host stays resolved.
        assert_eq!(
            ns.resolve("ext-ms-win-composition-init-l1-1-0.dll", None)
                .as_deref(),
            Some("dwminit.dll")
        );
        // Absent ext-ms host becomes empty string (ApiSetQueryApiSetPresence -> FALSE).
        assert_eq!(
            ns.resolve("ext-ms-win-session-winsta-l1-1-0.dll", None)
                .as_deref(),
            Some("")
        );
        // Core api-ms-* contracts are never stripped by ext-ms filtering.
        assert_eq!(
            ns.resolve("api-ms-win-core-crt-l1-1-0.dll", None)
                .as_deref(),
            Some("ntdll.dll")
        );
    }

    #[test]
    fn resolve_default_matches_kernel_and_user_contracts() {
        assert_eq!(
            resolve_default("ext-ms-win-core-win32k-dxgk-l1-1-0.dll", Some("win32k.sys")),
            Resolution::Host("dxgkrnl.sys")
        );
        assert_eq!(
            resolve_default("ext-ms-win-core-win32k-flipmgr-l1-1-0.dll", None),
            Resolution::Host("dxgkrnl.sys")
        );
        assert_eq!(
            resolve_default("ext-ms-win-core-win32k-base-export-l1-1-0.dll", None),
            Resolution::Host("win32kbase.sys")
        );
        assert_eq!(
            resolve_default("ext-ms-win-core-win32k-common-user-l1-1-0.dll", None),
            Resolution::Host("win32kfull.sys")
        );
        assert_eq!(
            resolve_default("ext-ms-win-ntos-ksr-l1-1-3.dll", Some("acpi.sys")),
            Resolution::EmptyHost
        );
        // v6 revision-agnostic matching: l1-1-0 matches l1-1-1 entry.
        assert_eq!(
            resolve_default("ext-ms-win-ntos-werkernel-l1-1-0.dll", Some("watchdog.sys")),
            Resolution::Host("werkernel.sys")
        );
        assert_eq!(
            resolve_default(
                "api-ms-win-core-processthreads-l1-1-4.dll",
                Some("kernel32.dll")
            ),
            Resolution::Host("kernelbase.dll")
        );
        assert_eq!(
            resolve_default("ext-ms-win-does-not-exist-l1-1-0.dll", None),
            Resolution::Unknown
        );
    }

    #[test]
    fn reference_apisetschema_matches_parser_and_rebuilds_equivalently() {
        let Some(home) = std::env::var_os("HOME") else {
            assert!(
                std::env::var_os("NK_REQUIRE_WINVM").is_none(),
                "NK_REQUIRE_WINVM=1 set but HOME is unset"
            );
            return;
        };
        let path = std::path::PathBuf::from(home).join(".cache/nk/extracted/apisetschema.dll");
        let Ok(file) = std::fs::read(&path) else {
            assert!(
                std::env::var_os("NK_REQUIRE_WINVM").is_none(),
                "NK_REQUIRE_WINVM=1 set but {} is missing (run tools/extract_winvm_data.py)",
                path.display()
            );
            eprintln!(
                "SKIP: no reference apisetschema.dll ({}; run tools/extract_winvm_data.py)",
                path.display()
            );
            return;
        };
        let pe_off = u32::from_le_bytes(file[0x3C..0x40].try_into().unwrap()) as usize;
        let nsect = u16::from_le_bytes(file[pe_off + 6..pe_off + 8].try_into().unwrap()) as usize;
        let opt_sz =
            u16::from_le_bytes(file[pe_off + 20..pe_off + 22].try_into().unwrap()) as usize;
        let sect_off = pe_off + 24 + opt_sz;
        let mut apiset = None;
        for i in 0..nsect {
            let s = &file[sect_off + i * 40..sect_off + (i + 1) * 40];
            if s[..8].starts_with(b".apiset\0") {
                let vsz = u32::from_le_bytes(s[8..12].try_into().unwrap()) as usize;
                let raw = u32::from_le_bytes(s[20..24].try_into().unwrap()) as usize;
                apiset = Some(&file[raw..raw + vsz]);
                break;
            }
        }
        let section = apiset.expect(".apiset section");
        let ns = Namespace::parse(section).expect("parse reference apisetschema.dll");
        let ours_blob = build(contracts::CONTRACTS);
        let ours = Namespace::parse(&ours_blob).expect("parse NK default_map");
        assert_eq!(ours.count, ns.count);
        // Verify every single hash entry resolves cleanly and matches our built map.
        for pos in 0..ns.count as usize {
            let h_at = ns.hash_offset + pos * HASH_SIZE;
            let stored_hash = ns.u32_at(h_at).unwrap();
            let idx = ns.u32_at(h_at + 4).unwrap() as usize;
            let e_at = ns.entry_offset + idx * ENTRY_SIZE;
            let name_off = ns.u32_at(e_at + 4).unwrap() as usize;
            let name_len = ns.u32_at(e_at + 8).unwrap() as usize;
            let val_off = ns.u32_at(e_at + 16).unwrap() as usize;
            let val_cnt = ns.u32_at(e_at + 20).unwrap() as usize;
            let name = ns.decode_utf16(name_off, name_len).unwrap();
            assert_eq!(hash_name(&name, ns.hash_factor), stored_hash, "{name}");
            let resolved = ns.resolve(&name, None);
            assert_eq!(resolved.is_some(), val_cnt > 0, "{name}");
            assert_eq!(
                ours.resolve(&name, None)
                    .as_deref()
                    .map(str::to_ascii_lowercase),
                resolved.as_deref().map(str::to_ascii_lowercase),
                "default host mismatch for {name}"
            );
            for k in 1..val_cnt {
                let v_at = val_off + k * VALUE_SIZE;
                let a_off = ns.u32_at(v_at + 4).unwrap() as usize;
                let a_len = ns.u32_at(v_at + 8).unwrap() as usize;
                let alias = ns.decode_utf16(a_off, a_len).unwrap();
                assert_eq!(
                    ours.resolve(&name, Some(&alias))
                        .as_deref()
                        .map(str::to_ascii_lowercase),
                    ns.resolve(&name, Some(&alias))
                        .as_deref()
                        .map(str::to_ascii_lowercase),
                    "alias {alias} mismatch for {name}"
                );
            }
        }
        assert_eq!(
            ns.resolve("api-ms-win-core-crt-l1-1-0.dll", None)
                .as_deref(),
            Some("ntdll.dll")
        );
    }

    #[test]
    fn parser_and_resolver_edge_cases_and_malformed_blobs() {
        // Contract without '-', entry with empty hosts (val_cnt == 0), and odd-length
        // UTF-16 target forcing 4-byte alignment padding before the hash table.
        let blob = build(&[
            Entry {
                name: "nohyphen",
                sealed: false,
                hosts: &[
                    Host {
                        alias: "",
                        target: "a.dll", // 5 UTF-16 units = 10 bytes (not 4-byte aligned)
                    },
                    Host {
                        alias: "foo.dll",
                        target: "bar.dll",
                    },
                ],
            },
            Entry {
                name: "api-ms-win-empty-l1-1-0",
                sealed: true,
                hosts: &[],
            },
        ]);
        let ns = Namespace::parse(&blob).expect("valid blob");
        assert_eq!(ns.resolve("nohyphen", None).as_deref(), Some("a.dll"));
        // Non-matching parent (same length mismatch + different length mismatch) falls back to default.
        assert_eq!(
            ns.resolve("nohyphen", Some("fxx.dll")).as_deref(),
            Some("a.dll")
        );
        assert_eq!(
            ns.resolve("nohyphen", Some("longer.dll")).as_deref(),
            Some("a.dll")
        );
        // Entry with zero value entries resolves to None.
        assert_eq!(ns.resolve("api-ms-win-empty-l1-1-0", None), None);

        // resolve_default with non-matching parent falls back to default host.
        assert_eq!(
            resolve_default(
                "api-ms-win-core-processthreads-l1-1-4.dll",
                Some("unrelated.dll")
            ),
            Resolution::Host("kernel32.dll")
        );

        // Namespace::parse rejects short header, wrong version, and truncated size.
        assert!(Namespace::parse(&[0u8; HEADER_SIZE - 1]).is_none());
        let mut bad_ver = blob.clone();
        write_u32(&mut bad_ver, 0, VERSION + 1);
        assert!(Namespace::parse(&bad_ver).is_none());
        let mut bad_size = blob.clone();
        write_u32(&mut bad_size, 4, (blob.len() + 4) as u32);
        assert!(Namespace::parse(&bad_size).is_none());

        // Hash collision probe: set hash_factor = 0 and hash = 0 for two entries so
        // binary search scans past the non-matching first entry to find the second.
        let mut collide = build(&[
            Entry {
                name: "api-ms-win-aaa-l1-1-0",
                sealed: true,
                hosts: &[Host {
                    alias: "",
                    target: "first.dll",
                }],
            },
            Entry {
                name: "api-ms-win-bbb-l1-1-0",
                sealed: true,
                hosts: &[Host {
                    alias: "",
                    target: "second.dll",
                }],
            },
        ]);
        let h_off = u32::from_le_bytes(collide[20..24].try_into().unwrap()) as usize;
        write_u32(&mut collide, 24, 0); // hash_factor = 0 -> all hashes equal last char!
        let h_a = hash_name("api-ms-win-aaa-l1-1-0", 0);
        write_u32(&mut collide, h_off, h_a);
        write_u32(&mut collide, h_off + 4, 0);
        write_u32(&mut collide, h_off + 8, h_a);
        write_u32(&mut collide, h_off + 12, 1);
        let ns_col = Namespace::parse(&collide).unwrap();
        assert_eq!(
            ns_col.resolve("api-ms-win-bbb-l1-1-0", None).as_deref(),
            Some("second.dll")
        );
        // Unmatched name with same hash scans both entries and returns None.
        assert_eq!(ns_col.resolve("api-ms-win-ccc-l1-1-0", None), None);

        // Corrupted entry offsets/lengths: OOB name offset, odd name length, odd target length.
        let mut oob_name = blob.clone();
        write_u32(&mut oob_name, HEADER_SIZE + 4, (blob.len() + 8) as u32);
        assert_eq!(
            Namespace::parse(&oob_name)
                .unwrap()
                .resolve("nohyphen", None),
            None
        );

        let mut odd_name = blob.clone();
        write_u32(&mut odd_name, HEADER_SIZE + 12, 3); // odd hashed_len
        assert_eq!(
            Namespace::parse(&odd_name)
                .unwrap()
                .resolve("nohyphen", None),
            None
        );

        let mut odd_target = blob.clone();
        let val_off = u32::from_le_bytes(
            odd_target[HEADER_SIZE + 16..HEADER_SIZE + 20]
                .try_into()
                .unwrap(),
        ) as usize;
        write_u32(&mut odd_target, val_off + 16, 3); // odd target_len
        assert_eq!(
            Namespace::parse(&odd_target)
                .unwrap()
                .resolve("nohyphen", None),
            None
        );
    }
}
