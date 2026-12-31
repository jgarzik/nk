//! The table of loaded images: which image an address is in, and where
//! that image keeps its function table.

use crate::lib::pe::DataDir;

/// The longest image name kept, in bytes.
pub const NAME_MAX: usize = 47;

/// Maximum number of disjoint executable RVA ranges kept per loaded image.
pub const MAX_EXEC_RANGES: usize = 8;

/// Coalesced half-open `[start_rva, end_rva)` executable section ranges
/// (`SCN_MEM_EXECUTE`); `(0, 0)` marks unused trailing entries.
pub type ExecRanges = [(u32, u32); MAX_EXEC_RANGES];

/// One loaded image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Module {
    name: [u8; NAME_MAX],
    name_len: u8,
    pub base: u64,
    pub size: u64,
    /// The image's exception directory (`.pdata`), empty if it has none.
    pub pdata: DataDir,
    /// Where the kernel reads the image's bytes: an address at which all
    /// `size` bytes are mapped and none can be written.
    pub view: u64,
    /// The image's export directory, empty if it exports nothing.
    pub exports: DataDir,
    /// Loaded because another image imports from it (an export driver),
    /// not started as a driver.
    pub library: bool,
    /// How many loaded images import from it: what keeps a library
    /// loaded.
    pub references: u32,
    /// Unload has been claimed: no new importer may bind to this image.
    pub unloading: bool,
    /// Active [`ModuleView`] readers pinning this image's read-only view.
    view_users: u32,
    /// Unmap has begun: reject new view pins so `view_users` drains to zero.
    view_closing: bool,
    /// Its place in the order images were loaded in, given when it is
    /// entered in a table.
    order: u64,
}

impl Module {
    /// `None` if the name is longer than [`NAME_MAX`] or the image is
    /// empty or wraps the address space.
    pub fn new(name: &[u8], base: u64, size: u64, pdata: DataDir, view: u64) -> Option<Self> {
        if name.len() > NAME_MAX || size == 0 || base.checked_add(size).is_none() {
            return None;
        }
        let mut copy = [0; NAME_MAX];
        copy.get_mut(..name.len())?.copy_from_slice(name);
        Some(Self {
            name: copy,
            name_len: name.len() as u8,
            base,
            size,
            pdata,
            view,
            exports: DataDir::default(),
            library: false,
            references: 0,
            unloading: false,
            view_users: 0,
            view_closing: false,
            order: 0,
        })
    }

    /// The image's file name without its extension: what a forwarded
    /// export names a module by (`NTOSKRNL.Name`).
    pub fn stem(&self) -> &[u8] {
        let name = self.name();
        match name.iter().rposition(|&b| b == b'.') {
            Some(dot) => name.get(..dot).unwrap_or(name),
            None => name,
        }
    }

    /// The image's file name.
    pub fn name(&self) -> &[u8] {
        let len = usize::from(self.name_len);
        self.name.get(..len).unwrap_or(&self.name)
    }

    pub fn contains(&self, address: u64) -> bool {
        let end = self.base.saturating_add(self.size);
        (self.base..end).contains(&address)
    }
}

fn ranges_contain_code(module: &Module, ranges: &ExecRanges, address: u64) -> bool {
    if !module.contains(address) {
        return false;
    }
    let Some(offset) = address.checked_sub(module.base) else {
        return false;
    };
    let Ok(rva) = u32::try_from(offset) else {
        return false;
    };
    ranges
        .iter()
        .any(|&(start, end)| start < end && rva >= start && rva < end)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertError {
    /// Every slot is taken.
    Full,
    /// The image's addresses are partly another image's.
    Overlaps,
}

/// Up to `N` loaded images. It holds no memory beyond itself, so it can
/// be searched and changed at any IRQL.
#[derive(Debug)]
pub struct Modules<const N: usize> {
    slots: [Option<Module>; N],
    /// Parallel executable RVA ranges for each occupied entry in `slots`.
    /// Stored out-of-line so [`Module`] stays compact when copied by value.
    exec_ranges: [ExecRanges; N],
    /// How many images were ever entered.
    entered: u64,
}

impl<const N: usize> Modules<N> {
    pub const fn new() -> Self {
        Self {
            slots: [None; N],
            exec_ranges: [[(0, 0); MAX_EXEC_RANGES]; N],
            entered: 0,
        }
    }

    #[cfg(any(test, feature = "selftest"))]
    pub fn insert(&mut self, module: Module) -> Result<(), InsertError> {
        self.insert_with_exec(module, [(0, 0); MAX_EXEC_RANGES])
    }

    /// Enter `module` along with its coalesced executable section RVA ranges.
    pub fn insert_with_exec(
        &mut self,
        mut module: Module,
        ranges: ExecRanges,
    ) -> Result<(), InsertError> {
        let end = module.base.saturating_add(module.size);
        if self
            .slots
            .iter()
            .flatten()
            .any(|m| module.base < m.base.saturating_add(m.size) && m.base < end)
        {
            return Err(InsertError::Overlaps);
        }
        let (idx, slot) = self
            .slots
            .iter_mut()
            .enumerate()
            .find(|(_, s)| s.is_none())
            .ok_or(InsertError::Full)?;
        self.entered = self.entered.saturating_add(1);
        module.order = self.entered;
        *slot = Some(module);
        if let Some(exec_slot) = self.exec_ranges.get_mut(idx) {
            *exec_slot = ranges;
        }
        Ok(())
    }

    /// Take out the image loaded at `base`.
    #[cfg(any(test, feature = "selftest"))]
    pub fn remove(&mut self, base: u64) -> Option<Module> {
        let (idx, slot) = self
            .slots
            .iter_mut()
            .enumerate()
            .find(|(_, s)| s.is_some_and(|m| m.base == base))?;
        if let Some(exec_slot) = self.exec_ranges.get_mut(idx) {
            *exec_slot = [(0, 0); MAX_EXEC_RANGES];
        }
        slot.take()
    }

    /// The image whose file name is `name`, whatever the letter case.
    pub fn named(&self, name: &[u8]) -> Option<Module> {
        self.slots
            .iter()
            .flatten()
            .copied()
            .find(|m| m.name().eq_ignore_ascii_case(name))
    }

    /// The image whose file name without its extension is `stem`,
    /// whatever the letter case.
    pub fn with_stem(&self, stem: &[u8]) -> Option<Module> {
        self.slots
            .iter()
            .flatten()
            .copied()
            .find(|m| m.stem().eq_ignore_ascii_case(stem))
    }

    /// Count one more importer of the image loaded at `base`, or one
    /// fewer (`by` is 1 or -1). Returns how many it has now; `None` if
    /// no image is loaded there, it is unloading on an increment, or the
    /// count would leave its range.
    pub fn count_importer(&mut self, base: u64, by: i32) -> Option<u32> {
        let module = self.slots.iter_mut().flatten().find(|m| m.base == base)?;
        if by > 0 && module.unloading {
            return None;
        }
        module.references = module.references.checked_add_signed(by)?;
        Some(module.references)
    }

    /// Claim unload of the image at `base`: succeeds once when it has zero
    /// importers and is not already unloading, preventing new bindings.
    pub fn begin_unload(&mut self, base: u64) -> bool {
        let Some(module) = self.slots.iter_mut().flatten().find(|m| m.base == base) else {
            return false;
        };
        if module.references != 0 || module.unloading {
            return false;
        }
        module.unloading = true;
        true
    }

    /// Undo [`begin_unload`] when a library's `DllUnload` fails and the image
    /// stays loaded so future importers may bind to it again.
    pub fn cancel_unload(&mut self, base: u64) {
        if let Some(module) = self.slots.iter_mut().flatten().find(|m| m.base == base) {
            module.unloading = false;
        }
    }

    /// Hand the images to `take`, oldest load first, for as long as it
    /// takes them (it says so by returning `true`), and return how many
    /// there are. Nothing is allocated here.
    pub fn in_load_order(&self, mut take: impl FnMut(Module) -> bool) -> usize {
        let mut count = 0usize;
        let mut after = 0;
        let mut taking = true;
        // Each pass finds the oldest image not yet handed over.
        while let Some(next) = self
            .slots
            .iter()
            .flatten()
            .filter(|m| m.order > after)
            .min_by_key(|m| m.order)
        {
            taking = taking && take(*next);
            after = next.order;
            count = count.saturating_add(1);
        }
        count
    }

    /// The image `address` is in.
    pub fn containing(&self, address: u64) -> Option<Module> {
        self.slots
            .iter()
            .flatten()
            .copied()
            .find(|m| m.contains(address))
    }

    /// The image whose executable section covers `address`.
    pub fn containing_code(&self, address: u64) -> Option<Module> {
        self.slots
            .iter()
            .zip(self.exec_ranges.iter())
            .find_map(|(slot, ranges)| {
                let m = (*slot)?;
                ranges_contain_code(&m, ranges, address).then_some(m)
            })
    }

    /// Pin the read-only view of the image containing `address` by incrementing
    /// its active view-reader count. Returns `None` if no image covers `address`
    /// or its view is already closing for unmap.
    pub fn pin_view(&mut self, address: u64) -> Option<Module> {
        let module = self
            .slots
            .iter_mut()
            .flatten()
            .find(|m| m.contains(address))?;
        if module.view_closing {
            return None;
        }
        module.view_users = module.view_users.checked_add(1)?;
        Some(*module)
    }

    /// Release one view pin previously acquired by [`Self::pin_view`].
    pub fn unpin_view(&mut self, base: u64) {
        if let Some(module) = self.slots.iter_mut().flatten().find(|m| m.base == base) {
            module.view_users = module.view_users.saturating_sub(1);
        }
    }

    /// Mark the image at `base` as closing its view and remove it once all
    /// active [`Self::pin_view`] holders have dropped.
    ///
    /// Returns `None` if no image is loaded at `base`, `Some(Ok(module))` once
    /// removed with zero active view readers, or `Some(Err(()))` if readers are
    /// still active (with `view_closing` now set so no new pins can start).
    pub fn try_remove_for_unmap(&mut self, base: u64) -> Option<Result<Module, ()>> {
        let (idx, slot) = self
            .slots
            .iter_mut()
            .enumerate()
            .find(|(_, s)| s.is_some_and(|m| m.base == base))?;
        let module = slot.as_mut()?;
        module.view_closing = true;
        if module.view_users != 0 {
            return Some(Err(()));
        }
        if let Some(exec_slot) = self.exec_ranges.get_mut(idx) {
            *exec_slot = [(0, 0); MAX_EXEC_RANGES];
        }
        slot.take().map(Ok)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn module(name: &str, base: u64, size: u64) -> Module {
        Module::new(name.as_bytes(), base, size, DataDir::default(), 0).unwrap()
    }

    #[test]
    fn a_module_keeps_its_name_and_range() {
        let pdata = DataDir {
            rva: 0x3000,
            size: 0x24,
        };
        let m = Module::new(b"sioctl.sys", 0x1000, 0x2000, pdata, 0x9000).unwrap();
        assert_eq!(m.name(), b"sioctl.sys");
        assert_eq!(m.pdata, pdata);
        assert_eq!(m.view, 0x9000);
        assert!(!m.contains(0xFFF));
        assert!(m.contains(0x1000));
        assert!(m.contains(0x2FFF));
        assert!(!m.contains(0x3000));
    }

    #[test]
    fn a_module_that_cannot_be_described_is_refused() {
        let dir = DataDir::default();
        assert!(Module::new(&[b'a'; NAME_MAX], 0x1000, 1, dir, 0).is_some());
        assert!(Module::new(&[b'a'; NAME_MAX + 1], 0x1000, 1, dir, 0).is_none());
        assert!(Module::new(b"empty", 0x1000, 0, dir, 0).is_none());
        assert!(Module::new(b"wraps", u64::MAX, 2, dir, 0).is_none());
        assert!(Module::new(b"last", u64::MAX, 1, dir, 0).is_none());
    }

    #[test]
    fn images_are_listed_in_the_order_they_were_loaded() {
        let mut table = Modules::<4>::new();
        table.insert(module("kernel", 0x9000, 0x1000)).unwrap();
        table.insert(module("a.sys", 0x1000, 0x1000)).unwrap();
        table.insert(module("b.sys", 0x2000, 0x1000)).unwrap();
        // An unloaded image's slot goes to the next one loaded, which is
        // still the newest.
        table.remove(0x1000).unwrap();
        table.insert(module("c.sys", 0x5000, 0x1000)).unwrap();
        let mut out = Vec::new();
        let all = |out: &mut Vec<Module>, room: usize, table: &Modules<4>| {
            out.clear();
            table.in_load_order(|module| {
                let fits = out.len() < room;
                if fits {
                    out.push(module);
                }
                fits
            })
        };
        assert_eq!(all(&mut out, 4, &table), 3);
        let names: Vec<&[u8]> = out.iter().map(|m| m.name()).collect();
        assert_eq!(names, [&b"kernel"[..], b"b.sys", b"c.sys"]);
        // With too little room the count is still all of them, and
        // nothing is offered once one was declined.
        assert_eq!(all(&mut out, 1, &table), 3);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].name(), b"kernel");
        let mut offered = 0;
        let count = table.in_load_order(|_| {
            offered += 1;
            false
        });
        assert_eq!((count, offered), (3, 1));
        assert_eq!(all(&mut out, 4, &Modules::<4>::new()), 0);
    }

    #[test]
    fn an_address_finds_its_image() {
        let mut table = Modules::<4>::new();
        table.insert(module("a.sys", 0x1000, 0x1000)).unwrap();
        table.insert(module("b.sys", 0x2000, 0x1000)).unwrap();
        assert_eq!(table.containing(0x1FFF).unwrap().name(), b"a.sys");
        assert_eq!(table.containing(0x2000).unwrap().name(), b"b.sys");
        assert_eq!(table.containing(0x3000), None);
        assert_eq!(table.containing(0xFFF), None);
    }

    #[test]
    fn an_image_is_found_by_its_file_name_and_by_its_stem() {
        let mut table = Modules::<4>::new();
        table
            .insert(module("ntoskrnl.exe", 0x1000, 0x1000))
            .unwrap();
        table.insert(module("nkc-lib.sys", 0x2000, 0x1000)).unwrap();
        table.insert(module("a.b.sys", 0x3000, 0x1000)).unwrap();
        table.insert(module("bare", 0x4000, 0x1000)).unwrap();
        assert_eq!(table.named(b"NKC-LIB.SYS").unwrap().base, 0x2000);
        assert_eq!(table.named(b"nkc-lib"), None);
        assert_eq!(table.named(b"nkc-lib.sy"), None);
        assert_eq!(table.with_stem(b"NTOSKRNL").unwrap().base, 0x1000);
        assert_eq!(table.with_stem(b"nkc-lib").unwrap().base, 0x2000);
        // Only the last dot ends the stem.
        assert_eq!(table.with_stem(b"a.b").unwrap().base, 0x3000);
        assert_eq!(table.with_stem(b"a"), None);
        assert_eq!(table.with_stem(b"bare").unwrap().base, 0x4000);
        assert_eq!(table.with_stem(b"nkc-lib.sys"), None);
    }

    #[test]
    fn importers_are_counted_per_image() {
        let mut table = Modules::<4>::new();
        let mut library = module("nkc-lib.sys", 0x2000, 0x1000);
        library.library = true;
        library.exports = DataDir {
            rva: 0x800,
            size: 0x60,
        };
        table.insert(library).unwrap();
        table.insert(module("user.sys", 0x4000, 0x1000)).unwrap();
        assert_eq!(table.count_importer(0x2000, 1), Some(1));
        assert_eq!(table.count_importer(0x2000, 1), Some(2));
        assert_eq!(table.count_importer(0x2000, -1), Some(1));
        let found = table.named(b"nkc-lib.sys").unwrap();
        assert_eq!((found.references, found.library), (1, true));
        assert_eq!(found.exports.rva, 0x800);
        assert_eq!(table.named(b"user.sys").unwrap().references, 0);
        assert_eq!(table.count_importer(0x2000, -1), Some(0));
        // Never below none; only a base address names an image.
        assert_eq!(table.count_importer(0x2000, -1), None);
        assert_eq!(table.count_importer(0x2800, 1), None);
        assert_eq!(table.containing(0x2000).unwrap().references, 0);
    }

    #[test]
    fn mutual_import_modules_bind_each_other() {
        let mut table = Modules::<4>::new();
        let mut a = module("ndis.sys", 0x1000, 0x1000);
        a.exports = DataDir {
            rva: 0x400,
            size: 0x80,
        };
        let mut b = module("netio.sys", 0x2000, 0x1000);
        b.library = true;
        b.exports = DataDir {
            rva: 0x400,
            size: 0x80,
        };
        table.insert(a).unwrap();
        table.insert(b).unwrap();
        assert_eq!(table.count_importer(0x1000, 1), Some(1));
        assert_eq!(table.count_importer(0x2000, 1), Some(1));
    }

    #[test]
    fn overlapping_images_are_refused() {
        let mut table = Modules::<4>::new();
        table.insert(module("a.sys", 0x2000, 0x2000)).unwrap();
        for (base, size) in [
            (0x2000, 0x2000),
            (0x1000, 0x1001),
            (0x3FFF, 0x10),
            (0x2800, 0x100),
            (0x1000, 0x8000),
        ] {
            assert_eq!(
                table.insert(module("b.sys", base, size)),
                Err(InsertError::Overlaps),
                "{base:#x}+{size:#x}"
            );
        }
        // Touching is not overlapping.
        table.insert(module("below.sys", 0x1000, 0x1000)).unwrap();
        table.insert(module("above.sys", 0x4000, 0x1000)).unwrap();
    }

    #[test]
    fn a_full_table_refuses_and_a_removed_slot_is_reused() {
        let mut table = Modules::<2>::new();
        table.insert(module("a.sys", 0x1000, 0x1000)).unwrap();
        table.insert(module("b.sys", 0x2000, 0x1000)).unwrap();
        assert_eq!(
            table.insert(module("c.sys", 0x3000, 0x1000)),
            Err(InsertError::Full)
        );
        // Only a base address names an image to remove.
        assert_eq!(table.remove(0x1800), None);
        assert_eq!(table.remove(0x1000).unwrap().name(), b"a.sys");
        assert_eq!(table.remove(0x1000), None);
        assert_eq!(table.containing(0x1000), None);
        table.insert(module("c.sys", 0x3000, 0x1000)).unwrap();
        assert_eq!(table.containing(0x3000).unwrap().name(), b"c.sys");
        assert_eq!(table.containing(0x2000).unwrap().name(), b"b.sys");
    }

    #[test]
    fn begin_unload_blocks_importers_and_duplicate_claims() {
        let mut table = Modules::<4>::new();
        table.insert(module("drv.sys", 0x2000, 0x1000)).unwrap();
        assert_eq!(table.count_importer(0x2000, 1), Some(1));
        assert!(!table.begin_unload(0x2000));
        assert_eq!(table.count_importer(0x2000, -1), Some(0));
        assert!(table.begin_unload(0x2000));
        // Once unloading is claimed, duplicate claims and new importers fail.
        assert!(!table.begin_unload(0x2000));
        assert_eq!(table.count_importer(0x2000, 1), None);
        // Canceling a failed `DllUnload` restores bindability.
        table.cancel_unload(0x2000);
        assert_eq!(table.count_importer(0x2000, 1), Some(1));
    }

    #[test]
    fn view_pin_delays_unmap_removal_until_released() {
        let mut table = Modules::<4>::new();
        table.insert(module("drv.sys", 0x2000, 0x1000)).unwrap();
        let pinned = table.pin_view(0x2100).unwrap();
        assert_eq!(pinned.base, 0x2000);
        // `begin_unload` (DriverUnload running) still allows pinning for SEH/unwind.
        assert!(table.begin_unload(0x2000));
        assert!(table.pin_view(0x2200).is_some());
        // `try_remove_for_unmap` marks view closing and waits while `view_users > 0`.
        assert_eq!(table.try_remove_for_unmap(0x2000), Some(Err(())));
        // Once closing, new pins are rejected so the count drains monotonically.
        assert_eq!(table.pin_view(0x2100), None);
        table.unpin_view(0x2000);
        assert_eq!(table.try_remove_for_unmap(0x2000), Some(Err(())));
        table.unpin_view(0x2000);
        assert_eq!(
            table.try_remove_for_unmap(0x2000).unwrap().unwrap().base,
            0x2000
        );
        assert_eq!(table.try_remove_for_unmap(0x2000), None);
    }

    #[test]
    fn containing_code_filters_to_executable_ranges() {
        let mut table = Modules::<4>::new();
        let drv = module("drv.sys", 0x10_0000, 0x8000);
        let mut ranges = [(0u32, 0u32); MAX_EXEC_RANGES];
        ranges[0] = (0x1000, 0x3000);
        ranges[1] = (0x6000, 0x7000);
        table.insert_with_exec(drv, ranges).unwrap();

        assert!(table.containing_code(0x10_0fff).is_none());
        assert_eq!(table.containing_code(0x10_1000).unwrap().name(), b"drv.sys");
        assert_eq!(table.containing_code(0x10_2fff).unwrap().name(), b"drv.sys");
        // `.rdata` / `.data` gap between executable sections is excluded.
        assert!(table.containing_code(0x10_3000).is_none());
        assert!(table.containing_code(0x10_5fff).is_none());
        assert_eq!(table.containing_code(0x10_6000).unwrap().name(), b"drv.sys");
        assert!(table.containing_code(0x10_7000).is_none());
        // Module without exec ranges never matches `containing_code`.
        table.insert(module("data.sys", 0x20_0000, 0x2000)).unwrap();
        assert!(table.containing_code(0x20_1000).is_none());
        // Removing clears its slot's exec ranges too.
        table.remove(0x10_0000).unwrap();
        assert!(table.containing_code(0x10_1000).is_none());
    }
}
