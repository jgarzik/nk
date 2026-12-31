//! Tests run against small PE32+ images assembled here, so they need no
//! fixture files. `Builder` is also the documentation of the layout the
//! loader expects.

use super::*;

const BASE: u64 = 0x1_4000_0000;
const TEXT: u32 = 0x1000;
const DATA: u32 = 0x2000;
const IMAGE_SIZE: u32 = 0x3000;

/// Offsets inside the data section.
const PTR_SLOT: u32 = DATA; // a pointer that needs relocating
const COOKIE: u32 = DATA + 8;
const RELOC: u32 = DATA + 0x100;
const LOADCFG: u32 = DATA + 0x200;
const IMPORTS: u32 = DATA + 0x400;

struct Builder {
    machine: u16,
    imports: Vec<(&'static str, Vec<&'static str>)>,
    ordinal: Option<u16>,
    relocs: bool,
    reloc_type: u16,
    lookup_table: bool,
}

impl Builder {
    fn new() -> Self {
        Self {
            machine: MACHINE_AMD64,
            imports: vec![("ntoskrnl.exe", vec!["IoCreateDevice", "IofCompleteRequest"])],
            ordinal: None,
            relocs: true,
            reloc_type: REL_DIR64,
            lookup_table: true,
        }
    }

    fn build(&self) -> Vec<u8> {
        let mut data = vec![0u8; 0x1000];
        let at = |rva: u32| (rva - DATA) as usize;
        data[at(PTR_SLOT)..][..8].copy_from_slice(&(BASE + u64::from(TEXT) + 0x10).to_le_bytes());
        data[at(COOKIE)..][..8].copy_from_slice(&0x2B99_2DDF_A232u64.to_le_bytes());

        // One relocation block for the data page: the pointer, plus padding.
        let entries = [(self.reloc_type << 12) | (PTR_SLOT - DATA) as u16, 0];
        data[at(RELOC)..][..4].copy_from_slice(&DATA.to_le_bytes());
        data[at(RELOC) + 4..][..4].copy_from_slice(&12u32.to_le_bytes());
        for (i, e) in entries.iter().enumerate() {
            data[at(RELOC) + 8 + 2 * i..][..2].copy_from_slice(&e.to_le_bytes());
        }

        data[at(LOADCFG)..][..4].copy_from_slice(&0x100u32.to_le_bytes());
        let cookie_va = BASE + u64::from(COOKIE);
        data[at(LOADCFG) + LOAD_CONFIG_COOKIE..][..8].copy_from_slice(&cookie_va.to_le_bytes());

        // Import descriptors, then per-DLL: name, hint/name entries, ILT, IAT.
        let ndesc = self.imports.len() + 1;
        let mut next = IMPORTS + (ndesc * IMPORT_DESC_SIZE) as u32;
        let mut put = |data: &mut Vec<u8>, bytes: &[u8]| {
            let rva = next;
            data[at(rva)..][..bytes.len()].copy_from_slice(bytes);
            next += (bytes.len() as u32).next_multiple_of(8);
            rva
        };
        for (i, (dll, names)) in self.imports.iter().enumerate() {
            let dll_rva = put(&mut data, format!("{dll}\0").as_bytes());
            let mut thunks: Vec<u64> = names
                .iter()
                .map(|n| u64::from(put(&mut data, format!("\0\0{n}\0").as_bytes())))
                .collect();
            if let (0, Some(o)) = (i, self.ordinal) {
                thunks.push(ORDINAL_FLAG | u64::from(o));
            }
            thunks.push(0);
            let table: Vec<u8> = thunks.iter().flat_map(|t| t.to_le_bytes()).collect();
            let ilt = if self.lookup_table {
                put(&mut data, &table)
            } else {
                0
            };
            let iat = put(&mut data, &table);
            let d = at(IMPORTS) + i * IMPORT_DESC_SIZE;
            data[d..][..4].copy_from_slice(&ilt.to_le_bytes());
            data[d + 12..][..4].copy_from_slice(&dll_rva.to_le_bytes());
            data[d + 16..][..4].copy_from_slice(&iat.to_le_bytes());
        }

        let mut f = vec![0u8; 0x400];
        f[..2].copy_from_slice(b"MZ");
        f[0x3C..][..4].copy_from_slice(&0x80u32.to_le_bytes());
        f[0x80..][..4].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        f[coff..][..2].copy_from_slice(&self.machine.to_le_bytes());
        f[coff + 2..][..2].copy_from_slice(&2u16.to_le_bytes());
        f[coff + 4..][..4].copy_from_slice(&0x5F00_0000u32.to_le_bytes());
        f[coff + 16..][..2].copy_from_slice(&240u16.to_le_bytes());
        let opt = coff + 20;
        f[opt..][..2].copy_from_slice(&0x20Bu16.to_le_bytes());
        f[opt + 16..][..4].copy_from_slice(&(TEXT + 0x10).to_le_bytes());
        f[opt + 24..][..8].copy_from_slice(&BASE.to_le_bytes());
        f[opt + 32..][..4].copy_from_slice(&0x1000u32.to_le_bytes());
        f[opt + 56..][..4].copy_from_slice(&IMAGE_SIZE.to_le_bytes());
        f[opt + 60..][..4].copy_from_slice(&0x400u32.to_le_bytes());
        f[opt + 68..][..2].copy_from_slice(&1u16.to_le_bytes());
        f[opt + 70..][..2].copy_from_slice(&0x4160u16.to_le_bytes());
        f[opt + 108..][..4].copy_from_slice(&16u32.to_le_bytes());
        let mut dir = |i: usize, rva: u32, size: u32| {
            f[opt + 112 + 8 * i..][..4].copy_from_slice(&rva.to_le_bytes());
            f[opt + 116 + 8 * i..][..4].copy_from_slice(&size.to_le_bytes());
        };
        dir(DIR_IMPORT, IMPORTS, (ndesc * IMPORT_DESC_SIZE) as u32);
        dir(DIR_LOAD_CONFIG, LOADCFG, 0x100);
        if self.relocs {
            dir(DIR_BASERELOC, RELOC, 12);
        }
        let sect = opt + 240;
        let mut section =
            |i: usize, name: &[u8], rva: u32, vsize: u32, raw: u32, rsize: u32, ch: u32| {
                let s = sect + i * SECTION_HEADER_SIZE;
                f[s..][..name.len()].copy_from_slice(name);
                for (o, v) in [(8, vsize), (12, rva), (16, rsize), (20, raw), (36, ch)] {
                    f[s + o..][..4].copy_from_slice(&v.to_le_bytes());
                }
            };
        // .text has less raw data than virtual size: the tail must be zeroed.
        section(
            0,
            b".text",
            TEXT,
            0x800,
            0x400,
            0x200,
            SCN_MEM_EXECUTE | SCN_MEM_READ,
        );
        section(
            1,
            b".data",
            DATA,
            0x1000,
            0x600,
            0x1000,
            SCN_MEM_READ | SCN_MEM_WRITE,
        );
        f.extend(std::iter::repeat_n(0xCC, 0x200));
        f.extend(data);
        f
    }
}

fn mapped(file: &[u8]) -> (Headers, Vec<u8>) {
    let pe = Pe::parse(file).unwrap();
    // Dirty memory: map_into must not rely on a zeroed buffer.
    let mut image = vec![0xAA; pe.headers().size_of_image as usize];
    pe.map_into(&mut image).unwrap();
    (pe.headers(), image)
}

fn kernel_resolver(dll: &[u8], sym: Symbol<'_>) -> Option<Bind> {
    match (dll, sym) {
        (b"ntoskrnl.exe", Symbol::Name(b"IoCreateDevice")) => {
            Some(Bind::Address(0xFFFF_F800_0000_1000))
        }
        (b"ntoskrnl.exe", Symbol::Name(b"IofCompleteRequest")) => {
            Some(Bind::Address(0xFFFF_F800_0000_2000))
        }
        _ => None,
    }
}

fn import_names(image: &[u8], h: &Headers) -> Vec<String> {
    let mut out = Vec::new();
    for_each_import(image, h, |dll, sym| {
        let dll = String::from_utf8_lossy(dll);
        out.push(match sym {
            Symbol::Name(n) => format!("{dll}!{}", String::from_utf8_lossy(n)),
            Symbol::Ordinal(o) => format!("{dll}!#{o}"),
        });
    })
    .unwrap();
    out
}

#[test]
fn headers_and_sections() {
    let file = Builder::new().build();
    let pe = Pe::parse(&file).unwrap();
    let h = pe.headers();
    assert_eq!(
        (h.machine, h.image_base, h.size_of_image),
        (MACHINE_AMD64, BASE, IMAGE_SIZE)
    );
    assert_eq!(
        (h.entry_rva, h.subsystem, h.section_alignment),
        (TEXT + 0x10, 1, 0x1000)
    );
    assert_eq!(h.dll_characteristics, 0x4160);
    let s: Vec<Section> = pe.sections().collect();
    assert_eq!(s.len(), 2);
    assert_eq!(&s[0].name[..5], b".text");
    assert_eq!((s[0].rva, s[0].mem_size()), (TEXT, 0x800));
    assert_eq!(s[1].characteristics, SCN_MEM_READ | SCN_MEM_WRITE);
    assert_eq!(h.dir(DIR_EXCEPTION), DataDir::default());
    assert_eq!(h.dir(99), DataDir::default());
}

/// An image in memory answers for its headers from its first page
/// alone, though the file's sections are not where a file has them.
#[test]
fn headers_are_read_from_a_mapped_image() {
    let (h, image) = mapped(&Builder::new().build());
    assert_eq!(image_headers(&image[..0x1000]), Ok(h));
    assert_eq!(image_headers(&image[..0x40]), Err(PeError::BadHeader));
    assert_eq!(image_headers(b"MZ"), Err(PeError::BadHeader));
}

#[test]
fn page_flags_follow_sections() {
    let file = Builder::new().build();
    let pe = Pe::parse(&file).unwrap();
    assert_eq!(
        pe.page_flags(0),
        Some(SCN_MEM_READ),
        "headers are read-only"
    );
    assert_eq!(pe.page_flags(TEXT), Some(SCN_MEM_EXECUTE | SCN_MEM_READ));
    assert_eq!(
        pe.page_flags(DATA + 0xFFF),
        Some(SCN_MEM_READ | SCN_MEM_WRITE)
    );
    assert_eq!(pe.page_flags(IMAGE_SIZE), None, "past the image");
}

#[test]
fn page_flags_are_read_from_a_mapped_image_s_headers() {
    let file = Builder::new().build();
    let pe = Pe::parse(&file).unwrap();
    let (_, image) = mapped(&file);
    for rva in (0..=IMAGE_SIZE).step_by(0x1000) {
        assert_eq!(image_page_flags(&image[..0x1000], rva), pe.page_flags(rva));
    }
    // Headers that end before the section table describe no page.
    assert_eq!(image_page_flags(&image[..0x100], TEXT), None);
    assert_eq!(image_page_flags(b"MZ", 0), None);
}

#[test]
fn machine_check() {
    let pe_file = Builder {
        machine: MACHINE_ARM64,
        ..Builder::new()
    }
    .build();
    let pe = Pe::parse(&pe_file).unwrap();
    assert_eq!(pe.check_machine(MACHINE_ARM64), Ok(()));
    assert_eq!(
        pe.check_machine(MACHINE_AMD64),
        Err(PeError::WrongMachine(MACHINE_ARM64))
    );
}

#[test]
fn map_zero_fills_and_places_sections() {
    let file = Builder::new().build();
    let (_, image) = mapped(&file);
    assert_eq!(&image[..2], b"MZ");
    assert!(
        image[0x400..TEXT as usize].iter().all(|&b| b == 0),
        "gap after headers"
    );
    assert!(image[TEXT as usize..][..0x200].iter().all(|&b| b == 0xCC));
    assert!(
        image[TEXT as usize + 0x200..DATA as usize]
            .iter()
            .all(|&b| b == 0),
        "bss tail"
    );
}

#[test]
fn map_rejects_small_buffer() {
    let file = Builder::new().build();
    let pe = Pe::parse(&file).unwrap();
    assert_eq!(
        pe.map_into(&mut [0u8; 0x1000]),
        Err(PeError::BufferTooSmall)
    );
}

#[test]
fn relocate_moves_pointers() {
    let file = Builder::new().build();
    let (h, mut image) = mapped(&file);
    let new_base = 0xFFFF_F880_0000_0000;
    relocate(&mut image, &h, new_base).unwrap();
    assert_eq!(
        u64_at(&image, PTR_SLOT as usize),
        Ok(new_base + u64::from(TEXT) + 0x10)
    );
    // The cookie is data, not a pointer: untouched.
    assert_eq!(u64_at(&image, COOKIE as usize), Ok(0x2B99_2DDF_A232));
}

#[test]
fn relocate_same_base_needs_no_table() {
    let file = Builder {
        relocs: false,
        ..Builder::new()
    }
    .build();
    let (h, mut image) = mapped(&file);
    assert_eq!(relocate(&mut image, &h, BASE), Ok(()));
    assert_eq!(
        relocate(&mut image, &h, BASE + 0x1000),
        Err(PeError::NotRelocatable)
    );
}

#[test]
fn relocate_rejects_unknown_type() {
    let file = Builder {
        reloc_type: 3,
        ..Builder::new()
    }
    .build();
    let (h, mut image) = mapped(&file);
    assert_eq!(
        relocate(&mut image, &h, BASE + 0x1000),
        Err(PeError::UnsupportedReloc(3))
    );
}

#[test]
fn imports_listed() {
    let b = Builder {
        imports: vec![
            ("ntoskrnl.exe", vec!["IoCreateDevice"]),
            ("HAL.dll", vec!["KeStallExecutionProcessor"]),
        ],
        ordinal: Some(7),
        ..Builder::new()
    };
    let (h, image) = mapped(&b.build());
    assert_eq!(
        import_names(&image, &h),
        [
            "ntoskrnl.exe!IoCreateDevice",
            "ntoskrnl.exe!#7",
            "HAL.dll!KeStallExecutionProcessor"
        ]
    );
}

fn bind(
    mut image: &mut [u8],
    h: &Headers,
    loaded_base: u64,
    resolve: impl FnMut(&[u8], Symbol<'_>) -> Option<Bind>,
) -> Result<(), PeError> {
    bind_imports_foreign(&mut image, h, loaded_base, resolve)
}

#[test]
fn bind_fills_iat() {
    for lookup_table in [true, false] {
        let file = Builder {
            lookup_table,
            ..Builder::new()
        }
        .build();
        let (h, mut image) = mapped(&file);
        bind(&mut image, &h, h.image_base, kernel_resolver).unwrap();
        let iat = u32_at(&image, IMPORTS as usize + 16).unwrap() as usize;
        assert_eq!(u64_at(&image, iat), Ok(0xFFFF_F800_0000_1000));
        assert_eq!(u64_at(&image, iat + 8), Ok(0xFFFF_F800_0000_2000));
        assert_eq!(u64_at(&image, iat + 16), Ok(0));
    }
}

/// An import the image has a routine of its own for keeps it: the slot
/// is left alone if it holds an address inside the image, and the
/// import is unresolved if it holds only the import's name.
#[test]
fn an_import_bound_to_the_images_own_routine_keeps_what_the_slot_holds() {
    let (h, mut image) = mapped(&Builder::new().build());
    let iat = u32_at(&image, IMPORTS as usize + 16).unwrap() as usize;
    let own = |_: &[u8], _: Symbol<'_>| Some(Bind::Own);
    // As linked, the slots hold the names: there is no routine to keep.
    let before = image.clone();
    assert!(matches!(
        bind(&mut image, &h, h.image_base, own),
        Err(PeError::Unresolved { .. })
    ));
    assert_eq!(image, before);
    // With the image's own routines in them, they stay.
    let stub = h.image_base + 0x1000;
    put_u64(&mut image, iat, stub).unwrap();
    put_u64(&mut image, iat + 8, stub + 0x10).unwrap();
    bind(&mut image, &h, h.image_base, own).unwrap();
    assert_eq!(u64_at(&image, iat), Ok(stub));
    assert_eq!(u64_at(&image, iat + 8), Ok(stub + 0x10));
    // An address outside the image is not the image's routine.
    put_u64(&mut image, iat, h.image_base + u64::from(h.size_of_image)).unwrap();
    assert!(matches!(
        bind(&mut image, &h, h.image_base, own),
        Err(PeError::Unresolved { .. })
    ));
}

#[test]
fn an_image_with_no_import_directory_binds_and_lists_nothing() {
    let (mut h, mut image) = mapped(&Builder::new().build());
    h.dirs[DIR_IMPORT] = DataDir::default();
    let before = image.clone();
    // The descriptors are still in the image; without the directory
    // nothing leads to them, and nobody is asked to resolve anything.
    bind(&mut image, &h, h.image_base, |_, _| {
        panic!("asked to resolve an import")
    })
    .unwrap();
    assert_eq!(image, before);
    for_each_import(&image, &h, |_, _| panic!("an import was listed")).unwrap();
}

#[test]
fn unresolved_import_is_named_and_nothing_is_bound() {
    let b = Builder {
        imports: vec![("ntoskrnl.exe", vec!["IoCreateDevice", "NoSuchRoutine"])],
        ..Builder::new()
    };
    let (h, mut image) = mapped(&b.build());
    let before = image.clone();
    let Err(PeError::Unresolved {
        dll_rva,
        name_rva,
        ordinal,
    }) = bind(&mut image, &h, h.image_base, kernel_resolver)
    else {
        panic!("bind must fail");
    };
    assert_eq!(cstr_at(&image, dll_rva).unwrap(), b"ntoskrnl.exe");
    assert_eq!(cstr_at(&image, name_rva).unwrap(), b"NoSuchRoutine");
    assert_eq!(ordinal, 0);
    assert_eq!(
        image, before,
        "a failed bind must leave the image untouched"
    );
}

#[test]
fn unresolved_ordinal_is_reported() {
    let (h, mut image) = mapped(
        &Builder {
            ordinal: Some(42),
            ..Builder::new()
        }
        .build(),
    );
    let err = bind(&mut image, &h, h.image_base, kernel_resolver).unwrap_err();
    assert!(matches!(
        err,
        PeError::Unresolved {
            name_rva: 0,
            ordinal: 42,
            ..
        }
    ));
}

#[test]
fn security_cookie_located_after_relocation() {
    let file = Builder::new().build();
    let (h, mut image) = mapped(&file);
    assert_eq!(security_cookie_rva(&image, &h, BASE), Some(COOKIE));
    let new_base = BASE + 0x10_0000;
    // The load-config pointer is not in this image's relocation table, so
    // patch it the way a real table would.
    put_u64(
        &mut image,
        LOADCFG as usize + LOAD_CONFIG_COOKIE,
        new_base + u64::from(COOKIE),
    )
    .unwrap();
    assert_eq!(security_cookie_rva(&image, &h, new_base), Some(COOKIE));
    assert_eq!(
        security_cookie_rva(&image, &h, new_base + 0x1000_0000),
        None
    );
}

#[test]
fn garbage_is_rejected_not_panicked_on() {
    assert_eq!(Pe::parse(b"").unwrap_err(), PeError::BadHeader);
    assert_eq!(
        Pe::parse(b"\x7fELF\0\0\0\0").unwrap_err(),
        PeError::BadHeader
    );
    let good = Builder::new().build();
    let mut pe32 = good.clone();
    pe32[0x98..0x9A].copy_from_slice(&0x10Bu16.to_le_bytes());
    assert_eq!(Pe::parse(&pe32).unwrap_err(), PeError::NotPe32Plus);
    // Every truncation and every single-byte corruption of the headers must
    // yield Ok or Err, never a panic or an out-of-bounds read.
    for len in 0..good.len().min(0x400) {
        Pe::parse(&good[..len]).ok();
    }
    for i in 0..0x400 {
        let mut bad = good.clone();
        bad[i] ^= 0xFF;
        if let Ok(pe) = Pe::parse(&bad) {
            let mut image = vec![0; pe.headers().size_of_image as usize];
            if pe.map_into(&mut image).is_ok() {
                let h = pe.headers();
                relocate(&mut image, &h, BASE + 0x1000).ok();
                bind(&mut image, &h, h.image_base, kernel_resolver).ok();
                let _ = security_cookie_rva(&image, &h, BASE);
            }
        }
    }
}

#[test]
fn section_outside_image_is_rejected() {
    let mut file = Builder::new().build();
    // .data virtual size: push it past size_of_image.
    let vsize = 0x84 + 20 + 240 + SECTION_HEADER_SIZE + 8;
    file[vsize..][..4].copy_from_slice(&0x10_0000u32.to_le_bytes());
    assert_eq!(Pe::parse(&file).unwrap_err(), PeError::OutOfBounds);
}

/// The entropy that mixes to `mixed`, before the top bits are dropped:
/// each step of the mixing is undone in turn.
fn entropy_for(mixed: u64) -> u64 {
    // `y = x ^ (x >> s)` gives back `x` by repeating the fold.
    fn unfold(y: u64, s: u32) -> u64 {
        (0..64 / s).fold(y, |x, _| y ^ (x >> s))
    }
    // The inverse of an odd number modulo 2^64, by Newton's iteration.
    let inverse = (0..6).fold(COOKIE_MULTIPLIER, |x, _| {
        x.wrapping_mul(2u64.wrapping_sub(COOKIE_MULTIPLIER.wrapping_mul(x)))
    });
    assert_eq!(COOKIE_MULTIPLIER.wrapping_mul(inverse), 1);
    unfold(unfold(mixed, 27).wrapping_mul(inverse), 30) ^ COOKIE_SEED
}

#[test]
fn security_cookies_fit_the_check_routine() {
    let mut seen = std::collections::HashSet::new();
    // Counter values as a loader would see them, and the extremes.
    let counters = (0..2000u64)
        .map(|n| 0x0000_0123_4567_89AB + n * 977)
        .chain([0, 1, u64::MAX, COOKIE_SEED, 1 << 63]);
    for entropy in counters {
        let cookie = security_cookie(entropy);
        assert_ne!(cookie, 0, "entropy {entropy:#x}");
        assert_ne!(cookie, DEFAULT_SECURITY_COOKIE, "entropy {entropy:#x}");
        assert_eq!(cookie >> 48, 0, "entropy {entropy:#x}");
        seen.insert(cookie);
    }
    // Nearby counter values do not give the same cookie.
    assert_eq!(seen.len(), 2005);
}

#[test]
fn security_cookie_mixing_is_the_documented_one() {
    // The steps undone: any 48-bit value can be reached, so the helper
    // below really does steer the mixing.
    assert_eq!(security_cookie(entropy_for(0x1234)), 0x1234);
    assert_eq!(
        security_cookie(entropy_for(0x0000_FFFF_FFFF_FFFF)),
        0x0000_FFFF_FFFF_FFFF
    );
    // The top 16 bits of the mix are dropped.
    assert_eq!(security_cookie(entropy_for(0xABCD_0000_0000_1234)), 0x1234);
}

#[test]
fn a_security_cookie_that_would_be_zero_or_the_default_is_replaced() {
    for forbidden in [0, DEFAULT_SECURITY_COOKIE] {
        // With the dropped bits clear, and with them set.
        for top in [0, 1 << 48, 0xFFFF << 48] {
            let cookie = security_cookie(entropy_for(forbidden | top));
            assert_eq!(cookie, FALLBACK_SECURITY_COOKIE);
        }
    }
    // The replacement is itself a cookie an image may have.
    assert_ne!(FALLBACK_SECURITY_COOKIE, 0);
    assert_ne!(FALLBACK_SECURITY_COOKIE, DEFAULT_SECURITY_COOKIE);
    assert_eq!(FALLBACK_SECURITY_COOKIE >> 48, 0);
    // One off from a forbidden value is fine as it is.
    assert_eq!(security_cookie(entropy_for(1)), 1);
    assert_eq!(
        security_cookie(entropy_for(DEFAULT_SECURITY_COOKIE + 1)),
        DEFAULT_SECURITY_COOKIE + 1
    );
}

#[test]
fn subpage_section_alignment_unions_overlapping_page_flags() {
    let mut file = Builder::new().build();
    // Patch SectionAlignment and FileAlignment to 0x80 (as in WDK /ALIGN:128
    // drivers like e1g6032e.sys) and place .text (RVA 0x400) and .data
    // (RVA 0x800) inside the first 4 KiB page alongside the headers.
    let pe_off = u32_at(&file, 0x3C).unwrap() as usize;
    let opt = pe_off + 24;
    file[opt + 32..opt + 36].copy_from_slice(&0x80u32.to_le_bytes());
    file[opt + 36..opt + 40].copy_from_slice(&0x80u32.to_le_bytes());
    let sec0 = opt + 240;
    // .text RVA -> 0x400, virtual size -> 0x200
    file[sec0 + 8..sec0 + 12].copy_from_slice(&0x200u32.to_le_bytes());
    file[sec0 + 12..sec0 + 16].copy_from_slice(&0x400u32.to_le_bytes());
    // .data RVA -> 0x800, virtual size -> 0x200
    let sec1 = sec0 + SECTION_HEADER_SIZE;
    file[sec1 + 8..sec1 + 12].copy_from_slice(&0x200u32.to_le_bytes());
    file[sec1 + 12..sec1 + 16].copy_from_slice(&0x800u32.to_le_bytes());
    let pe = Pe::parse(&file).unwrap();
    assert_eq!(pe.headers().section_alignment, 0x80);
    assert_eq!(pe.headers().file_alignment, 0x80);
    // Page 0 overlaps headers (R), .text (RX), and .data (RW) -> RWX.
    assert_eq!(
        pe.page_flags(0),
        Some(SCN_MEM_READ | SCN_MEM_WRITE | SCN_MEM_EXECUTE)
    );
}

#[test]
fn security_cookie_rva_rejects_near_max_va_without_overflow() {
    let mut file = Builder::new().build();
    let pe_off = u32_at(&file, 0x3C).unwrap() as usize;
    let opt = pe_off + 24;
    // Point DIR_LOAD_CONFIG (index 10) at RVA 0x1000 inside `.text`.
    let lc_dir = opt + 112 + 8 * DIR_LOAD_CONFIG;
    file[lc_dir..lc_dir + 4].copy_from_slice(&0x1000u32.to_le_bytes());
    file[lc_dir + 4..lc_dir + 8].copy_from_slice(&0x80u32.to_le_bytes());
    let pe = Pe::parse(&file).unwrap();
    let h = pe.headers();
    let mut image = vec![0u8; h.size_of_image as usize];
    // Write a load config struct at 0x1000 with Size = 0x80 and SecurityCookie = u64::MAX - 2.
    image[0x1000..0x1004].copy_from_slice(&0x80u32.to_le_bytes());
    image[0x1000 + LOAD_CONFIG_COOKIE..0x1000 + LOAD_CONFIG_COOKIE + 8]
        .copy_from_slice(&(u64::MAX - 2).to_le_bytes());
    assert_eq!(security_cookie_rva(&image, &h, 0), None);
}

#[test]
fn malformed_headers_and_relocs_are_rejected() {
    // 1. Optional header smaller than PE32+ minimum (112 bytes).
    let mut small_opt = Builder::new().build();
    let coff = 0x84;
    small_opt[coff + 16..coff + 18].copy_from_slice(&64u16.to_le_bytes());
    assert_eq!(Pe::parse(&small_opt).unwrap_err(), PeError::BadHeader);

    // 2. e_lfanew near u32::MAX must not wrap.
    let mut max_pe = Builder::new().build();
    max_pe[0x3C..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(Pe::parse(&max_pe).unwrap_err(), PeError::BadHeader);

    // 3. size_of_headers > size_of_image is rejected.
    let mut bad_hdrs = Builder::new().build();
    let opt = coff + 20;
    bad_hdrs[opt + 60..opt + 64].copy_from_slice(&(IMAGE_SIZE + 0x1000).to_le_bytes());
    assert_eq!(Pe::parse(&bad_hdrs).unwrap_err(), PeError::BadHeader);

    // 4. Odd relocation block size is rejected.
    let (h, mut img) = mapped(&Builder::new().build());
    img[RELOC as usize + 4..RELOC as usize + 8].copy_from_slice(&9u32.to_le_bytes());
    assert_eq!(
        relocate(&mut img, &h, BASE + 0x1000),
        Err(PeError::OutOfBounds)
    );
}

#[test]
fn overlapping_sections_union_page_flags_and_discardable_init_filters() {
    let mut file = Builder::new().build();
    let coff = 0x84;
    let opt = coff + 20;
    let sec0 = opt + 240;
    let sec1 = sec0 + SECTION_HEADER_SIZE;
    // Place .data on the SAME 4 KiB page as .text with page alignment -> union yields W|X.
    file[sec1 + 12..sec1 + 16].copy_from_slice(&TEXT.to_le_bytes());
    file[sec1 + 8..sec1 + 12].copy_from_slice(&0x100u32.to_le_bytes());
    let pe = Pe::parse(&file).unwrap();
    let flags = pe.page_flags(TEXT).unwrap();
    assert_eq!(
        flags & (SCN_MEM_WRITE | SCN_MEM_EXECUTE),
        SCN_MEM_WRITE | SCN_MEM_EXECUTE
    );

    // Mark section 1 as discardable INIT (R|W|X|DISCARDABLE) sharing page with RO section 0.
    file[sec0 + 36..sec0 + 40].copy_from_slice(&SCN_MEM_READ.to_le_bytes());
    file[sec1..sec1 + 8].copy_from_slice(b"INIT\0\0\0\0");
    file[sec1 + 36..sec1 + 40].copy_from_slice(
        &(SCN_MEM_READ | SCN_MEM_WRITE | SCN_MEM_EXECUTE | SCN_MEM_DISCARDABLE).to_le_bytes(),
    );
    let pe2 = Pe::parse(&file).unwrap();
    // During DriverEntry, page has RWX.
    assert_eq!(
        pe2.page_flags(TEXT).unwrap() & (SCN_MEM_WRITE | SCN_MEM_EXECUTE),
        SCN_MEM_WRITE | SCN_MEM_EXECUTE
    );
    // Excluding discardable INIT, page drops back to RO.
    assert_eq!(
        pe2.page_flags_without_discardable_init(TEXT),
        Some(SCN_MEM_READ)
    );
    let (_, mapped_img) = mapped(&file);
    assert!(image_page_has_discardable_init(&mapped_img, TEXT));
    assert_eq!(
        image_page_flags_without_discardable_init(&mapped_img, TEXT),
        Some(SCN_MEM_READ)
    );
}

#[test]
fn for_each_import_dll_reads_raw_pe_without_mapping() {
    let mut b = Builder::new();
    b.imports = vec![
        ("ntoskrnl.exe", vec!["DbgPrint"]),
        ("STORPORT.SYS", vec!["StorPortInitialize"]),
    ];
    let file = b.build();
    let pe = Pe::parse(&file).unwrap();
    let mut dlls = Vec::new();
    pe.for_each_import_dll(|d| dlls.push(String::from_utf8_lossy(d).into_owned()))
        .unwrap();
    assert_eq!(dlls, vec!["ntoskrnl.exe", "STORPORT.SYS"]);
}

#[test]
fn map_into_rejects_out_of_bounds_without_panicking() {
    let file = Builder::new().build();
    let pe = Pe::parse(&file).unwrap();
    let mut img = vec![0u8; pe.headers().size_of_image as usize];
    assert_eq!(pe.map_into(&mut img[..16]), Err(PeError::BufferTooSmall));
    assert_eq!(pe.map_into(&mut img), Ok(()));
    // Construct a `Pe` whose `file` slice is shorter than `size_of_headers` or
    // section `raw_off + n`, proving `map_into` returns `Err(OutOfBounds)`
    // instead of panicking on slice indexing.
    let truncated_hdr = Pe {
        file: &file[..16],
        ..pe
    };
    assert_eq!(truncated_hdr.map_into(&mut img), Err(PeError::OutOfBounds));
    let truncated_sec = Pe {
        file: &file[..pe.headers.size_of_headers as usize],
        ..pe
    };
    assert_eq!(truncated_sec.map_into(&mut img), Err(PeError::OutOfBounds));
}

#[test]
fn directory_entry_offset_mapped_raw_and_corruption_sweep() {
    let file = Builder::new().build();
    assert_eq!(nt_header_offset(&file), Some(0x80));
    let mapped_reloc = directory_entry_offset(&file, true, DIR_BASERELOC as u16);
    assert_eq!(mapped_reloc.map(|(off, _)| off), Some(RELOC as usize));
    let raw_reloc = directory_entry_offset(&file, false, DIR_BASERELOC as u16);
    assert!(raw_reloc.is_some());
    // Truncation sweep.
    for len in 0..=file.len().min(1024) {
        let _ = nt_header_offset(&file[..len]);
        let _ = directory_entry_offset(&file[..len], true, DIR_BASERELOC as u16);
        let _ = directory_entry_offset(&file[..len], false, DIR_BASERELOC as u16);
    }
    // Single-byte corruption sweep across headers.
    let interesting = [0u8, 0x01, 0x0B, 0x02, 0x7F, 0xFF];
    for pos in 0..file.len().min(512) {
        for &b in &interesting {
            let mut mutated = file.clone();
            mutated[pos] = b;
            let _ = nt_header_offset(&mutated);
            let _ = directory_entry_offset(&mutated, true, DIR_BASERELOC as u16);
            let _ = directory_entry_offset(&mutated, false, DIR_BASERELOC as u16);
        }
    }
}

#[test]
fn exec_ranges_collects_coalesces_and_handles_invalid_images() {
    let file = Builder::new().build();
    let pe = Pe::parse(&file).unwrap();
    let ranges = pe.exec_ranges();
    assert_eq!(ranges[0].0, TEXT);
    assert!(ranges[0].1 > TEXT);
    assert_eq!(ranges[1], (0, 0));

    let (_, mapped_img) = mapped(&file);
    assert_eq!(image_exec_ranges(&mapped_img), ranges);
    // Truncated / malformed image yields all-zero ranges cleanly.
    assert_eq!(image_exec_ranges(&[]), [(0, 0); modules::MAX_EXEC_RANGES]);
    assert_eq!(
        image_exec_ranges(&mapped_img[..16]),
        [(0, 0); modules::MAX_EXEC_RANGES]
    );

    // Adjacent executable sections coalesce into a single range; >8 disjoint
    // ranges clamp cleanly by extending the final entry.
    let mut adj = [Section {
        name: *b".text\0\0\0",
        virt_size: 0x1000,
        rva: 0x1000,
        raw_size: 0x1000,
        raw_off: 0,
        characteristics: SCN_MEM_EXECUTE | SCN_MEM_READ,
    }; 12];
    adj[1].rva = 0x2000; // touches adj[0] -> coalesces into 0x1000..0x3000
    adj[2].characteristics = SCN_MEM_READ; // non-exec -> skipped
    adj[2].rva = 0x4000;
    for (i, sec) in adj.iter_mut().enumerate().skip(3) {
        sec.rva = ((i as u32) * 2 + 1) * 0x1000;
    }
    let coalesced = collect_exec_ranges(adj.into_iter());
    assert_eq!(coalesced[0], (0x1000, 0x3000));
    assert_eq!(coalesced[1], (0x7000, 0x8000));
    assert_eq!(
        coalesced[modules::MAX_EXEC_RANGES - 1].1,
        adj[11].rva + 0x1000
    );

    // Zero-sized exec section, raw_size fallback (`virt_size == 0`), and >32 exec sections.
    let mut many = vec![
        Section {
            name: *b".text\0\0\0",
            virt_size: 0,
            rva: 0x1000,
            raw_size: 0,
            raw_off: 0,
            characteristics: SCN_MEM_EXECUTE,
        },
        Section {
            name: *b".text2\0\0",
            virt_size: 0,
            rva: 0x2000,
            raw_size: 0x400,
            raw_off: 0,
            characteristics: SCN_MEM_EXECUTE,
        },
    ];
    for i in 0..36u32 {
        many.push(Section {
            name: *b".code\0\0\0",
            virt_size: 0x100,
            rva: 0x3000 + i * 0x1000,
            raw_size: 0x100,
            raw_off: 0,
            characteristics: SCN_MEM_EXECUTE,
        });
    }
    assert_eq!(many[1].mem_size(), 0x400);
    let r = collect_exec_ranges(many.into_iter());
    assert_eq!(r[0], (0x2000, 0x2400));
    assert!(r[modules::MAX_EXEC_RANGES - 1].1 >= 0x3000 + 35 * 0x1000 + 0x100);

    // Malformed / truncated images return false for image_page_has_discardable_init.
    assert!(!image_page_has_discardable_init(&[], TEXT));
    assert!(!image_page_has_discardable_init(&mapped_img[..0x180], TEXT));
}

#[test]
fn read_cstr_at_and_bind_imports_foreign_cover_all_paths() {
    // Direct read_cstr_at checks: valid, truncated buffer, unterminated, OOB.
    let sample = b"hello\0world";
    let mut buf = [0u8; 4];
    assert_eq!(read_cstr_at(sample.as_slice(), 0, &mut buf), Ok(5));
    assert_eq!(&buf, b"hell");
    assert_eq!(
        read_cstr_at(sample.as_slice(), 6, &mut buf),
        Err(PeError::OutOfBounds)
    );
    assert_eq!(
        read_cstr_at(sample.as_slice(), 64, &mut buf),
        Err(PeError::OutOfBounds)
    );

    // Bind name + ordinal imports via bind_imports_foreign (with lookup table and without).
    for lookup_table in [true, false] {
        let mut b = Builder::new();
        b.lookup_table = lookup_table;
        b.ordinal = Some(42);
        let file = b.build();
        let (h, mut img) = mapped(&file);

        let mut seen = Vec::new();
        bind_imports_foreign(&mut img.as_mut_slice(), &h, BASE, |dll, sym| {
            let dll_s = String::from_utf8_lossy(dll).into_owned();
            let sym_s = match sym {
                Symbol::Name(n) => String::from_utf8_lossy(n).into_owned(),
                Symbol::Ordinal(o) => format!("#{o}"),
            };
            seen.push((dll_s, sym_s));
            Some(Bind::Address(0xFFFF_F800_0001_0000))
        })
        .unwrap();
        // Two passes (validate + write) over 3 imports = 6 resolve calls.
        assert_eq!(seen.len(), 6);
        assert!(seen.iter().any(|(_, s)| s == "IoCreateDevice"));
        assert!(seen.iter().any(|(_, s)| s == "#42"));

        // Unresolved name import returns PeError::Unresolved.
        let (h2, mut img2) = mapped(&file);
        let err =
            bind_imports_foreign(&mut img2.as_mut_slice(), &h2, BASE, |_dll, sym| match sym {
                Symbol::Name(b"IofCompleteRequest") => None,
                _ => Some(Bind::Address(0xFFFF_F800_0001_0000)),
            })
            .unwrap_err();
        assert!(matches!(err, PeError::Unresolved { ordinal: 0, .. }));

        // Bind::Own fails when IAT still holds the unbound thunk (not an in-image address).
        let (h3, mut img3) = mapped(&file);
        let own_err = bind_imports_foreign(&mut img3.as_mut_slice(), &h3, BASE, |_dll, _sym| {
            Some(Bind::Own)
        })
        .unwrap_err();
        assert!(matches!(own_err, PeError::Unresolved { .. }));
    }

    // Bind::Own succeeds when IAT slot already points inside [loaded_base, loaded_base + size).
    let b = Builder::new();
    let file = b.build();
    let (h, mut img) = mapped(&file);
    let iat_rva = u32_at(&img, (IMPORTS + 16) as usize).unwrap() as usize;
    put_u64(&mut img, iat_rva, BASE + u64::from(TEXT) + 0x20).unwrap();
    bind_imports_foreign(&mut img.as_mut_slice(), &h, BASE, |_dll, sym| match sym {
        Symbol::Name(b"IoCreateDevice") => Some(Bind::Own),
        _ => Some(Bind::Address(0xFFFF_F800_0002_0000)),
    })
    .unwrap();
    assert_eq!(
        u64_at(&img, iat_rva).unwrap(),
        BASE + u64::from(TEXT) + 0x20
    );

    // Empty import directory succeeds immediately in bind_imports_foreign and for_each_import_dll.
    let mut no_imp = Builder::new();
    no_imp.imports.clear();
    let file_no_imp = no_imp.build();
    let pe_no_imp = Pe::parse(&file_no_imp).unwrap();
    assert_eq!(pe_no_imp.rva_to_offset(0x40), Some(0x40));
    assert_eq!(pe_no_imp.rva_to_offset(0x9000), None);
    let mut count = 0usize;
    pe_no_imp.for_each_import_dll(|_| count += 1).unwrap();
    assert_eq!(count, 0);
    let (mut h0, mut img0) = mapped(&file_no_imp);
    h0.dirs[DIR_IMPORT] = DataDir::default();
    bind_imports_foreign(&mut img0.as_mut_slice(), &h0, BASE, |_, _| None).unwrap();
}

/// The `RtlImageNtHeader(Ex)` lines of `oracle/user/rtl-more.txt`. The
/// kernel checks the flags and that a checked image holds a DOS header.
#[test]
fn headers_are_found_where_windows_finds_them() {
    let transcript = include_str!("../../oracle/user/rtl-more.txt");
    let hex = |text: &str| u64::from_str_radix(text, 16).unwrap();
    let mut lines = 0;
    for line in transcript.lines() {
        let (call, windows) = line.split_once(" = ").unwrap();
        let args: Vec<&str> = call.split(' ').collect();
        let (flags, args) = match args[0] {
            "nt_header" => (hex(args[1]), &args[2..]),
            "nt_header_old" => (1, &args[1..]),
            _ => continue,
        };
        if flags > 3 {
            assert!(windows.starts_with("c000000d"));
            continue;
        }
        let place = hex(args[1]) as usize;
        let mut image = vec![0u8; 0x2000];
        if args[0] == "1" {
            image[..2].copy_from_slice(b"MZ");
        }
        image[0x3C..0x40].copy_from_slice(&(place as u32).to_le_bytes());
        if args[2] == "1" {
            image[place..place + 4].copy_from_slice(b"PE\0\0");
        }
        let size = (flags & 1 == 0).then(|| hex(args[3]));
        let found = nt_header_place(image[..0x40].try_into().unwrap(), size)
            .filter(|&at| &image[at..at + 4] == b"PE\0\0" && size.is_none_or(|size| size >= 0x40));
        let expected = windows.rsplit(' ').next().unwrap();
        assert_eq!(
            found,
            (expected != "-").then(|| hex(expected) as usize),
            "{line}"
        );
        lines += 1;
    }
    assert!(lines > 200);
}

/// The `RtlImageDirectoryEntryToData` lines of `oracle/user/rtl-more.txt`.
#[test]
fn directories_are_found_where_windows_finds_them() {
    let transcript = include_str!("../../oracle/user/rtl-more.txt");
    let mut lines = 0;
    for line in transcript.lines().filter(|l| l.starts_with("directory ")) {
        let (call, windows) = line.split_once(" = ").unwrap();
        let args: Vec<&str> = call.split(' ').collect();
        let (kind, mapped) = (args[1], args[3] == "1");
        let at = usize::from_str_radix(args[2], 16).unwrap();
        let optional = at + 24;
        let mut image = vec![0u8; 0x2000];
        let mut put = |at: usize, value: u32, size: usize| {
            image[at..at + size].copy_from_slice(&value.to_le_bytes()[..size]);
        };
        put(at + 4, 0x8664, 2);
        let optional_size = kind.strip_prefix("optional_").unwrap_or("f0");
        put(at + 20, u32::from_str_radix(optional_size, 16).unwrap(), 2);
        put(optional, 0x20B, 2);
        put(optional + 56, 0x2000, 4);
        put(optional + 60, 0x400, 4);
        put(optional + 108, if kind == "few" { 1 } else { 16 }, 4);
        if kind != "empty" {
            put(optional + 120, 0x300, 4);
            put(optional + 124, 0x30, 4);
        }
        if kind != "no_mz" {
            put(0, 0x5A4D, 2);
        }
        put(0x3C, at as u32, 4);
        if kind != "unsigned" {
            put(at, 0x4550, 4);
        }
        // Without one, the caller's size keeps what it had.
        let answer = match directory_entry_offset(&image, mapped, 1) {
            Some((offset, size)) => format!("{offset:x} {size:x}"),
            None => String::from("- eeeeeeee"),
        };
        assert_eq!(answer, windows, "{line}");
        lines += 1;
    }
    assert_eq!(lines, 72);
}
