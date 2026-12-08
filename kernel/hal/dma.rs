//! DMA: the adapter a bus-master device's driver gets from
//! [`IoGetDmaAdapter`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdmaadapter)
//! and the operations it calls through it.
//!
//! The machines NK runs on have no I/O memory management unit, so a bus
//! address is a physical address, and devices see memory as the
//! processor wrote it. What an adapter is for is the device that cannot
//! drive every address bit:
//!
//! - **common buffers** are contiguous memory at addresses the device
//!   reaches (`mm::contig`);
//! - **a transfer** of memory the device cannot reach goes through a
//!   bounce page it can: the data is copied to the page before the
//!   device reads it, and from the page after the device wrote it. A
//!   scatter/gather list names the bounce page in place of the memory;
//!   `MapTransfer` returns its address. Windows counts such pages as map
//!   registers.
//!
//! A driver calls the operations through the table in its adapter. The
//! table is the pinned build's, every slot filled: with the routine, or
//! with a trap that stops the system naming the slot. Trapped are the
//! operations of a device that is not a bus master (a system DMA
//! controller's), the version 3 forms that take a transfer context,
//! DMA domains (an IOMMU's) and common-buffer vectors.
//!
//! Execution routines are called before the routine that was asked
//! returns: nothing here ever has to wait for map registers.
//!
//! The adapter block is NK's state followed by the `DMA_ADAPTER` the
//! driver is handed: the driver's pointer names exactly a `DMA_ADAPTER`.

#![allow(non_snake_case)]

use crate::kcore::{Rank, SpinLock, irql, seh};
use crate::memory::{self, PAGE_SIZE, contig, pool};
use core::ffi::c_void;
use core::sync::atomic::{AtomicU64, Ordering};
use nk_hal::dma::{
    self, AllocFailDisposition, ChannelLease, ChannelQueue, Description, Limits, Runs,
};
use nk_memory::frames::Within;
use nk_ntabi::dma::*;
use nk_ntabi::io::{DEVICE_OBJECT, MDL, MDL_PARTIAL};
use nk_ntabi::status::{
    NTSTATUS, STATUS_BUFFER_TOO_SMALL, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER,
    STATUS_NOT_SUPPORTED, STATUS_SUCCESS,
};

const TAG_ADAPTER: u32 = u32::from_le_bytes(*b"Dma ");
const TAG_LIST: u32 = u32::from_le_bytes(*b"DmaS");
const TAG_REGISTERS: u32 = u32::from_le_bytes(*b"DmaR");
const ADAPTER_MAGIC: u32 = u32::from_le_bytes(*b"NKDA");
const RECORD_MAGIC: u32 = u32::from_le_bytes(*b"NKDT");
const REGISTERS_MAGIC: u32 = u32::from_le_bytes(*b"NKDR");
const TRANSFER_CTX_MAGIC: u32 = u32::from_le_bytes(*b"NKDC");
/// Size of a Windows DMA v3 transfer context (`DMA_TRANSFER_CONTEXT_SIZE_V1`).
const TRANSFER_CTX_BYTES: usize = 128;
const PAGE: u64 = PAGE_SIZE as u64;

/// Queued `AllocateAdapterChannel` waiter when the adapter channel is busy.
struct ChannelWaiter {
    device: usize,
    irp: usize,
    map_registers: u32,
    routine: DRIVER_CONTROL,
    context: usize,
}

/// Monotonic counter incremented whenever [`Registers`] drops and returns bounce
/// frames/map registers to the allocator, so a queued channel waiter whose
/// [`MapRegisters::alloc`] call failed concurrently with a release on any
/// adapter retries instead of parking on an idle channel.
// ATOMIC(protocol(Lock-Free Publication and Claims)): monotonic release epoch preventing lost map-register retries
static REGISTER_RELEASE_EPOCH: AtomicU64 = AtomicU64::new(0);

/// Synchronized per-adapter channel occupancy and waiter queue (eliminates the
/// `CHANNEL_BUSY` sentinel ABA race and queues concurrent callers per WDM).
struct ChannelState {
    queue: ChannelQueue<ChannelWaiter>,
    kept: Option<MapRegisters>,
}

/// Owned non-cached common buffer alias allocated on architectures where
/// `CacheEnabled == FALSE` requires a non-cached mapping. Automatically unmaps
/// the alias and frees both its VA reservation and backing contiguous buffer
/// on [`Drop`].
/// RAII owner of a contiguous allocation from `mm::contig`.
struct ContigBuffer(usize);

impl Drop for ContigBuffer {
    fn drop(&mut self) {
        // SAFETY: `self` uniquely owns this contiguous buffer; when embedded in
        // `UncachedCommon`, `mapping` is declared first so its uncached alias
        // is unmapped and freed before this physical buffer is released.
        unsafe { contig::free(core::ptr::with_exposed_provenance_mut(self.0)) };
    }
}

/// Owned non-cached common buffer alias allocated on architectures where
/// `CacheEnabled == FALSE` requires a non-cached mapping. Rust drops fields in
/// declaration order, so `mapping` unmaps and frees the VA alias BEFORE
/// `_backing` frees the physical contiguous buffer.
struct UncachedCommon {
    mapping: memory::map::KernelMapping,
    _backing: ContigBuffer,
}

/// NK's state of an adapter.
struct Own {
    magic: u32,
    limits: Limits,
    /// Synchronized adapter channel state and pending waiter queue.
    channel: SpinLock<ChannelState>,
    /// Non-cached common buffer aliases owned by this adapter on architectures
    /// where `CacheEnabled == FALSE` requires a non-cached alias.
    uncached_common: SpinLock<pool::PoolVec<UncachedCommon>>,
}

/// Architecture cache maintenance for DMA transfers (delegated to `kernel/arch`).
#[inline]
fn dma_cache_sync(pa: u64, len: u32, write_to_device: bool) {
    if len == 0 {
        return;
    }
    crate::arch::dma_cache_sync_ram(memory::Pa::new(pa), len as usize, write_to_device);
}

/// An adapter: NK's state, then what the driver sees.
#[repr(C)]
struct Block {
    own: Own,
    adapter: DMA_ADAPTER,
}

/// NK's state of the adapter a driver passed.
///
/// # Safety
/// `adapter` came from [`get_adapter`] and has not been put back.
unsafe fn own<'a>(adapter: *mut DMA_ADAPTER) -> &'a Own {
    // SAFETY: per the contract the adapter lies in a `Block`, whose
    // `own` is NK's alone.
    let own = unsafe {
        &*adapter
            .byte_sub(core::mem::offset_of!(Block, adapter))
            .cast::<Own>()
    };
    if own.magic != ADAPTER_MAGIC {
        crate::debug::bugcheck(format_args!("{adapter:p} is not a DMA adapter"));
    }
    own
}

/// The frames a device of these limits can reach.
fn reach(limits: &Limits) -> Within {
    Within {
        lowest: memory::Pfn::ZERO,
        // The last frame that lies wholly at or below the highest
        // address.
        highest: memory::Pfn::new((limits.highest() - (PAGE - 1)) / PAGE),
        align: memory::PageCount::ONE,
        boundary: memory::PageCount::ZERO,
    }
}

/// Whether some memory is beyond a device of these limits, so that its
/// transfers may need bounce pages.
fn may_bounce(limits: &Limits) -> bool {
    memory::direct_map_bytes() - 1 > limits.highest()
}

/// Make an adapter for the device a description describes, and say how
/// many map registers it has: the pages a transfer may span, plus one.
/// `None` for a description NK makes no adapter for (`nk_hal::dma`) or
/// when there is no memory.
pub(crate) fn get_adapter(description: &Description) -> Option<(*mut DMA_ADAPTER, u32)> {
    let limits = dma::limits(description)?;
    let block = pool::alloc(size_of::<Block>(), TAG_ADAPTER).cast::<Block>();
    if block.is_null() {
        return None;
    }
    // SAFETY: a fresh block of the right size.
    unsafe {
        block.write(Block {
            own: Own {
                magic: ADAPTER_MAGIC,
                limits,
                channel: SpinLock::new(
                    Rank::TableLeaf,
                    ChannelState {
                        queue: ChannelQueue::new(),
                        kept: None,
                    },
                ),
                uncached_common: SpinLock::new(Rank::TableLeaf, pool::PoolVec::new()),
            },
            adapter: DMA_ADAPTER {
                Version: description.version as u16,
                Size: size_of::<DMA_ADAPTER>() as u16,
                DmaOperations: &raw const OPERATIONS.0,
            },
        });
        Some((&raw mut (*block).adapter, limits.map_registers))
    }
}

/// `IoGetDmaAdapter`: an adapter for a device. NK asks no bus driver:
/// on these machines every bus's addresses are physical addresses, so
/// the physical device object is not looked at. Null for a device that
/// is not a bus master, a description version above 3, or no memory.
///
/// # Safety
/// `description` points to a `DEVICE_DESCRIPTION` of the version it
/// states; `number_of_map_registers` is valid for a write.
pub(crate) unsafe extern "C" fn IoGetDmaAdapter(
    _physical_device_object: *mut DEVICE_OBJECT,
    description: *const DEVICE_DESCRIPTION,
    number_of_map_registers: *mut u32,
) -> *mut DMA_ADAPTER {
    // SAFETY: per the contract; the width is a field of version 3 only.
    let described = unsafe {
        let version = (&raw const (*description).Version).read();
        Description {
            version,
            master: (&raw const (*description).Master).read() != 0,
            scatter_gather: (&raw const (*description).ScatterGather).read() != 0,
            dma32: (&raw const (*description).Dma32BitAddresses).read() != 0,
            dma64: (&raw const (*description).Dma64BitAddresses).read() != 0,
            maximum_length: (&raw const (*description).MaximumLength).read(),
            address_width: if version == DEVICE_DESCRIPTION_VERSION3 {
                (&raw const (*description).DmaAddressWidth).read()
            } else {
                0
            },
        }
    };
    match get_adapter(&described) {
        Some((adapter, registers)) => {
            // SAFETY: per the contract.
            unsafe { number_of_map_registers.write(registers) };
            adapter
        }
        None => core::ptr::null_mut(),
    }
}

// ---- the operations ------------------------------------------------------

/// `PutDmaAdapter`: free the adapter.
///
/// # Safety
/// Called by a driver through its adapter's table, with this
/// operation's arguments.
unsafe extern "C" fn PutDmaAdapter(adapter: *mut DMA_ADAPTER) {
    // SAFETY: the adapter is the driver's to give back.
    unsafe {
        // Release any kept map registers and drop any queued waiters without
        // invoking driver callbacks on an adapter that is being freed.
        let kept = {
            let mut st = own(adapter).channel.lock();
            st.queue.reset();
            st.kept.take()
        };
        drop(kept);
        let block = adapter.byte_sub(core::mem::offset_of!(Block, adapter));
        (*block.cast::<Own>()).magic = 0;
        core::ptr::drop_in_place(block.cast::<Block>());
        if pool::free(block.cast()).is_err() {
            crate::debug::bugcheck(format_args!(
                "PutDmaAdapter: {adapter:p} is not a DMA adapter"
            ));
        }
    }
}

/// Contiguous memory the adapter's device reaches, between `lowest` and
/// `highest` besides; its bus address goes to `logical_address`. On ARM64,
/// honors `cache_enabled == false` by returning a non-cached mapping alias.
///
/// # Safety
/// As [`own`]; `logical_address` is valid for a write.
unsafe fn common_buffer(
    adapter: *mut DMA_ADAPTER,
    lowest: u64,
    highest: u64,
    length: u32,
    logical_address: *mut i64,
    cache_enabled: bool,
) -> *mut c_void {
    // SAFETY: per the contract.
    let adapter_own = unsafe { own(adapter) };
    let limits = adapter_own.limits;
    let buffer = contig::alloc(length as usize, lowest, highest.min(limits.highest()), 0);
    if buffer.is_null() {
        return core::ptr::null_mut();
    }
    let pa = memory::direct_to_phys(buffer);
    if crate::arch::DMA_NEEDS_UNCACHED_COMMON && !cache_enabled {
        let pages = (length as usize).div_ceil(PAGE_SIZE).max(1);
        dma_cache_sync(pa.raw(), (pages * PAGE_SIZE) as u32, false);
        let prot = nk_memory::pt::Prot {
            write: true,
            exec: false,
            user: false,
            // On aarch64, `Cache::WriteCombine` maps to MAIR Normal Non-Cacheable (0x44).
            cache: nk_memory::pt::Cache::WriteCombine,
        };
        if let Some(mapping) = memory::map::KernelMapping::map_contiguous(pa, pages, prot) {
            let va = mapping.va();
            let alias = UncachedCommon {
                mapping,
                _backing: ContigBuffer(buffer.addr()),
            };
            let pushed = {
                let mut list = adapter_own.uncached_common.lock();
                if list.try_reserve(1).is_ok() {
                    list.try_push(alias).ok();
                    Ok(())
                } else {
                    Err(alias)
                }
            };
            if pushed.is_ok() {
                // SAFETY: per the contract.
                unsafe { logical_address.write(pa.raw() as i64) };
                return core::ptr::with_exposed_provenance_mut(va as usize);
            }
            // `Err(alias)` drops outside the lock, unmapping and freeing `buffer`.
            return core::ptr::null_mut();
        }
        // SAFETY: contiguous allocation is no longer referenced or used by DMA.
        unsafe { contig::free(buffer) };
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract.
    unsafe { logical_address.write(pa.raw() as i64) };
    buffer.cast()
}

/// `AllocateCommonBuffer`: memory both the driver and the device use.
///
/// # Safety
/// Called by a driver through its adapter's table, with this
/// operation's arguments.
unsafe extern "C" fn AllocateCommonBuffer(
    adapter: *mut DMA_ADAPTER,
    length: u32,
    logical_address: *mut i64,
    cache_enabled: u8,
) -> *mut c_void {
    // SAFETY: as the driver's call.
    unsafe {
        common_buffer(
            adapter,
            0,
            u64::MAX,
            length,
            logical_address,
            cache_enabled != 0,
        )
    }
}

/// `AllocateCommonBufferEx`: the same, below `maximum_address` too.
///
/// # Safety
/// Called by a driver through its adapter's table, with this
/// operation's arguments.
unsafe extern "C" fn AllocateCommonBufferEx(
    adapter: *mut DMA_ADAPTER,
    maximum_address: *const i64,
    length: u32,
    logical_address: *mut i64,
    cache_enabled: u8,
    _preferred_node: u32,
) -> *mut c_void {
    // SAFETY: as the driver's call; the bound is optional and read by value
    // without forming a shared reference into driver-writable memory.
    unsafe {
        let highest = if maximum_address.is_null() {
            u64::MAX
        } else {
            maximum_address.read_unaligned() as u64
        };
        common_buffer(
            adapter,
            0,
            highest,
            length,
            logical_address,
            cache_enabled != 0,
        )
    }
}

/// `AllocateCommonBufferWithBounds`: the same, between two addresses.
///
/// # Safety
/// Called by a driver through its adapter's table, with this
/// operation's arguments.
#[allow(clippy::too_many_arguments, reason = "the operation's signature")]
unsafe extern "C" fn AllocateCommonBufferWithBounds(
    adapter: *mut DMA_ADAPTER,
    minimum_address: *const i64,
    maximum_address: *const i64,
    length: u32,
    _flags: u32,
    cache_type: *const u32,
    _preferred_node: u32,
    logical_address: *mut i64,
) -> *mut c_void {
    // SAFETY: as the driver's call; the bounds and cache_type are optional and
    // read by value without forming shared references into driver-writable memory.
    unsafe {
        let lowest = if minimum_address.is_null() {
            0
        } else {
            minimum_address.read_unaligned() as u64
        };
        let highest = if maximum_address.is_null() {
            u64::MAX
        } else {
            maximum_address.read_unaligned() as u64
        };
        // `MmNonCached == 0` disables caching; null or `MmCached == 1` caches.
        let cache_enabled = cache_type.is_null() || cache_type.read_unaligned() != 0;
        common_buffer(
            adapter,
            lowest,
            highest,
            length,
            logical_address,
            cache_enabled,
        )
    }
}

/// `FreeCommonBuffer`.
///
/// # Safety
/// Called by a driver through its adapter's table, with this
/// operation's arguments.
unsafe extern "C" fn FreeCommonBuffer(
    adapter: *mut DMA_ADAPTER,
    _length: u32,
    _logical_address: i64,
    virtual_address: *mut c_void,
    _cache_enabled: u8,
) {
    if crate::arch::DMA_NEEDS_UNCACHED_COMMON && !adapter.is_null() {
        let addr = virtual_address.addr() as u64;
        let uncached = {
            // SAFETY: per the contract, `adapter` is a live `DMA_ADAPTER`.
            let mut list = unsafe { own(adapter) }.uncached_common.lock();
            list.iter()
                .position(|entry| entry.mapping.va() == addr)
                .map(|pos| list.swap_remove(pos))
        };
        if let Some(alias) = uncached {
            drop(alias);
            return;
        }
    }
    // SAFETY: contiguous allocation is no longer referenced or used by DMA.
    unsafe { contig::free(virtual_address.cast()) };
}

/// `GetDmaAlignment`: minimum DMA buffer alignment (1 on coherent x86-64,
/// data cache line size from `CTR_EL0` on non-coherent arm64).
///
/// # Safety
/// Called by a driver through its adapter's table, with this
/// operation's arguments.
unsafe extern "C" fn GetDmaAlignment(_adapter: *mut DMA_ADAPTER) -> u32 {
    crate::arch::dma_alignment()
}

/// `FlushDmaBuffer`: make memory and what the device sees of it agree.
///
/// # Safety
/// Called by a driver through its adapter's table, with this
/// operation's arguments.
unsafe extern "C" fn FlushDmaBuffer(
    _adapter: *mut DMA_ADAPTER,
    mdl: *mut MDL,
    read_operation: u8,
) -> NTSTATUS {
    if !mdl.is_null() {
        // SAFETY: `mdl` is a live MDL per driver contract.
        unsafe {
            let start = ((*mdl).StartVa as usize).wrapping_add((*mdl).ByteOffset as usize);
            let total = (*mdl).ByteCount;
            walk(mdl, start as *mut c_void, total, |pa, len| {
                // `read_operation != 0` means device-to-memory read -> invalidate;
                // `read_operation == 0` means memory-to-device write -> clean.
                dma_cache_sync(pa, len, read_operation == 0);
                true
            });
        }
    }
    STATUS_SUCCESS
}

/// `GetDmaAdapterInfo`, version 1.
///
/// # Safety
/// Called by a driver through its adapter's table, with this
/// operation's arguments.
unsafe extern "C" fn GetDmaAdapterInfo(
    adapter: *mut DMA_ADAPTER,
    info: *mut DMA_ADAPTER_INFO,
) -> NTSTATUS {
    // SAFETY: as the driver's call.
    unsafe {
        if (&raw const (*info).Version).read() != DMA_ADAPTER_INFO_VERSION1 {
            return STATUS_NOT_SUPPORTED;
        }
        let limits = own(adapter).limits;
        let bypass = if may_bounce(&limits) {
            0
        } else {
            ADAPTER_INFO_API_BYPASS
        };
        info.write(DMA_ADAPTER_INFO {
            Version: DMA_ADAPTER_INFO_VERSION1,
            ReadDmaCounterAvailable: 0,
            ScatterGatherLimit: limits.map_registers,
            DmaAddressWidth: u32::from(limits.width),
            Flags: ADAPTER_INFO_SYNCHRONOUS_CALLBACK | bypass,
            MinimumTransferUnit: 1,
        });
    }
    STATUS_SUCCESS
}

// ---- walking a buffer ------------------------------------------------------

/// The frame numbers after an MDL's header.
///
/// # Safety
/// `mdl` is a live MDL whose pages are filled in.
unsafe fn frame(mdl: *mut MDL, page: usize) -> u64 {
    // SAFETY: per the contract.
    unsafe { mdl.add(1).cast::<u64>().add(page).read() }
}

/// Translate a virtual address `current_va` inside the first MDL of `mdl`
/// into a byte offset from the start of the chain, or `None` if `mdl` is null
/// or `current_va` lies outside the first MDL's byte span.
///
/// # Safety
/// `mdl`, when non-null, points to a live `MDL`.
unsafe fn va_to_mdl_offset(mdl: *mut MDL, current_va: *mut c_void) -> Option<u64> {
    if mdl.is_null() {
        return None;
    }
    // SAFETY: per the contract.
    let (start, offset, count) =
        unsafe { ((*mdl).StartVa as usize, (*mdl).ByteOffset, (*mdl).ByteCount) };
    let skip = (current_va as usize).wrapping_sub(start.wrapping_add(offset as usize));
    u32::try_from(skip)
        .ok()
        .filter(|&s| s <= count)
        .map(u64::from)
}

/// Call `piece(physical address, length)` for each part of the buffer
/// that lies in one page: `length` bytes from `current_va`, which is in
/// the buffer of `mdl`, running on through the MDLs chained to it.
/// `false` if the chain describes less than that.
///
/// # Safety
/// `mdl` is a chain of live MDLs whose pages are filled in.
unsafe fn walk(
    mdl: *mut MDL,
    current_va: *mut c_void,
    length: u32,
    piece: impl FnMut(u64, u32) -> bool,
) -> bool {
    if length == 0 {
        return true;
    }
    // SAFETY: per the contract.
    let Some(offset) = (unsafe { va_to_mdl_offset(mdl, current_va) }) else {
        return false;
    };
    // SAFETY: per the contract.
    unsafe { walk_offset(mdl, offset, length, piece) }
}

/// Walk `length` bytes starting at byte `offset` from the beginning of the
/// `mdl` chain (for DMA v3 routines that take `(mdl, offset: u64, length)`).
///
/// # Safety
/// `mdl` is a chain of live MDLs whose pages are filled in.
unsafe fn walk_offset(
    mut mdl: *mut MDL,
    mut offset: u64,
    length: u32,
    mut piece: impl FnMut(u64, u32) -> bool,
) -> bool {
    let mut left = length;
    while left != 0 {
        if mdl.is_null() {
            return false;
        }
        // SAFETY: per the contract.
        let (byte_offset, count, next) =
            unsafe { ((*mdl).ByteOffset, (*mdl).ByteCount, (*mdl).Next) };
        if offset >= u64::from(count) {
            offset -= u64::from(count);
            mdl = next;
            continue;
        }
        let skip = offset as u32;
        offset = 0;
        let take = (count - skip).min(left);
        for p in dma::pieces(byte_offset + skip, take) {
            // SAFETY: the page is one of the MDL's.
            let pa = unsafe { frame(mdl, p.page) } * PAGE + u64::from(p.offset);
            if !piece(pa, p.length) {
                return false;
            }
        }
        left -= take;
        mdl = next;
    }
    true
}

/// Number of pages spanned by `length` bytes starting at `offset` into `mdl`.
///
/// # Safety
/// As [`walk_offset`].
unsafe fn pages_of_offset(mdl: *mut MDL, offset: u64, length: u32) -> Option<u32> {
    let mut pages = 0;
    // SAFETY: per the contract.
    unsafe { walk_offset(mdl, offset, length, |_, _| (pages += 1, true).1) }.then_some(pages)
}

/// Copy `length` bytes between memory at physical address `pa` and the
/// bounce page at `bounce`: to the bounce page, or back from it.
///
/// # Safety
/// Both are RAM NK may touch: a locked buffer's page, a bounce frame.
unsafe fn copy(pa: u64, bounce: u64, length: u32, to_bounce: bool) {
    let (memory, page) = (
        memory::phys_to_virt(memory::Pa::new(pa)),
        memory::phys_to_virt(memory::Pa::new(bounce)),
    );
    // SAFETY: per the contract; the two never overlap.
    unsafe {
        if to_bounce {
            page.copy_from_nonoverlapping(memory, length as usize);
        } else {
            memory.copy_from_nonoverlapping(page, length as usize);
        }
    }
}

// ---- scatter/gather lists --------------------------------------------------

/// One piece of a transfer that goes through a bounce page.
#[derive(Clone, Copy)]
struct Bounce {
    /// Where the data is, physically.
    memory: u64,
    /// Where the device finds it: in a bounce frame, at the same offset
    /// in its page.
    bounce: u64,
    length: u32,
}

/// NK's part of a scatter/gather buffer, after the list's elements; the
/// list's `Reserved` word holds its address.
#[repr(C)]
struct Record {
    magic: u32,
    bounces: u32,
    /// The buffer's address if NK allocated it, else null.
    allocated: *mut u8,
    // `Bounce` entries follow.
}

/// Bytes of a scatter/gather buffer for a transfer that spans `pages`
/// pages: a list with an element a page, and NK's record with a bounce
/// a page.
const fn list_bytes(pages: u32) -> usize {
    size_of::<SCATTER_GATHER_LIST>()
        + size_of::<Record>()
        + pages as usize * (size_of::<SCATTER_GATHER_ELEMENT>() + size_of::<Bounce>())
}

/// The pages a transfer spans, or `None` if the MDLs describe less.
///
/// # Safety
/// As [`walk`].
unsafe fn pages_of(mdl: *mut MDL, current_va: *mut c_void, length: u32) -> Option<u32> {
    if length == 0 {
        return Some(0);
    }
    // SAFETY: per the contract.
    let offset = unsafe { va_to_mdl_offset(mdl, current_va) }?;
    // SAFETY: per the contract.
    unsafe { pages_of_offset(mdl, offset, length) }
}

/// Give back the bounce frames of a record, copying each back to memory
/// first if the device wrote them.
///
/// # Safety
/// `record` is a live record with `count` bounces filled in.
unsafe fn unbounce(record: *mut Record, count: u32, copy_back: bool) {
    // SAFETY: per the contract.
    unsafe {
        let bounces = record.add(1).cast::<Bounce>();
        for i in 0..count as usize {
            let b = bounces.add(i).read();
            if copy_back {
                copy(b.memory, b.bounce, b.length, false);
            }
            memory::free_frames(memory::Pa::new(b.bounce & !(PAGE - 1)), 1);
        }
    }
}

/// Build the scatter/gather list of a transfer in `buffer`, which holds
/// `buffer_bytes` bytes: the runs of bus addresses the device is to use,
/// with a bounce page in place of each piece it cannot reach.
///
/// # Safety
/// As [`own`] and [`walk`]; `buffer` is valid for `buffer_bytes` bytes
/// and aligned for a list.
#[allow(clippy::too_many_arguments, reason = "a transfer is this many facts")]
unsafe fn build(
    adapter: *mut DMA_ADAPTER,
    mdl: *mut MDL,
    current_va: *mut c_void,
    length: u32,
    write_to_device: bool,
    buffer: *mut u8,
    buffer_bytes: usize,
    allocated: bool,
) -> Result<*mut SCATTER_GATHER_LIST, NTSTATUS> {
    let offset = if length == 0 {
        0
    } else {
        // SAFETY: per the contract.
        unsafe { va_to_mdl_offset(mdl, current_va) }.ok_or(STATUS_BUFFER_TOO_SMALL)?
    };
    // SAFETY: per the contract.
    unsafe {
        build_offset(
            adapter,
            mdl,
            offset,
            length,
            write_to_device,
            buffer,
            buffer_bytes,
            allocated,
        )
    }
}

/// Build the scatter/gather list of a transfer starting at byte `offset` into
/// `mdl` (used by both legacy and DMA v3 `*Ex` scatter/gather operations).
///
/// # Safety
/// As [`own`] and [`walk_offset`]; `buffer` is valid for `buffer_bytes` bytes
/// and aligned for a list.
#[allow(clippy::too_many_arguments, reason = "a transfer is this many facts")]
unsafe fn build_offset(
    adapter: *mut DMA_ADAPTER,
    mdl: *mut MDL,
    offset: u64,
    length: u32,
    write_to_device: bool,
    buffer: *mut u8,
    buffer_bytes: usize,
    allocated: bool,
) -> Result<*mut SCATTER_GATHER_LIST, NTSTATUS> {
    // SAFETY: per the contract.
    unsafe {
        let limits = own(adapter).limits;
        let pages = pages_of_offset(mdl, offset, length).ok_or(STATUS_BUFFER_TOO_SMALL)?;
        if buffer_bytes < list_bytes(pages) {
            return Err(STATUS_BUFFER_TOO_SMALL);
        }
        let list = buffer.cast::<SCATTER_GATHER_LIST>();
        let elements = (&raw mut (*list).Elements).cast::<SCATTER_GATHER_ELEMENT>();
        let record = elements.add(pages as usize).cast::<Record>();
        let bounces = record.add(1).cast::<Bounce>();
        let (mut count, mut bounced) = (0u32, 0u32);
        let mut emit = |run: dma::Run| {
            elements.add(count as usize).write(SCATTER_GATHER_ELEMENT {
                Address: run.address as i64,
                Length: run.length,
                Reserved: 0,
            });
            count += 1;
        };
        let mut runs = Runs::new();
        let within = reach(&limits);
        let whole = walk_offset(mdl, offset, length, |pa, len| {
            if dma::reachable(pa, len, limits.highest()) {
                // Clean before device reads, or clean+invalidate before device
                // writes so dirty lines cannot evict over incoming DMA.
                dma_cache_sync(pa, len, write_to_device);
                runs.add(pa, len, false).map(&mut emit);
                return true;
            }
            let Some(page) = memory::alloc_frames_within(1, &within) else {
                return false;
            };
            let bounce = page.raw() + pa % PAGE;
            if write_to_device {
                copy(pa, bounce, len, true);
            }
            dma_cache_sync(bounce, len, write_to_device);
            bounces.add(bounced as usize).write(Bounce {
                memory: pa,
                bounce,
                length: len,
            });
            bounced += 1;
            runs.add(bounce, len, true).map(&mut emit);
            true
        });
        if !whole {
            unbounce(record, bounced, false);
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        runs.finish().map(&mut emit);
        record.write(Record {
            magic: RECORD_MAGIC,
            bounces: bounced,
            allocated: if allocated {
                buffer
            } else {
                core::ptr::null_mut()
            },
        });
        (*list).NumberOfElements = count;
        (*list).Reserved = record as usize;
        Ok(list)
    }
}

/// Call a driver's execution routine at `DISPATCH_LEVEL`, where the
/// operations that take one are documented to be called and to call it.
///
/// # Safety
/// `routine` may be called with these arguments.
unsafe fn execute(routine: usize, arguments: [usize; 4]) -> usize {
    let raised =
        (irql::current() < irql::DISPATCH_LEVEL).then(|| irql::raise_to(irql::DISPATCH_LEVEL));
    seh::drop_on_unwind(raised, |_| {
        // SAFETY: caller guarantees `routine` may be called with `arguments` at `DISPATCH_LEVEL`.
        unsafe { seh::call(routine, arguments, &seh::Guard::Nothing) }
    })
}

/// The request a device object is working on, which execution routines
/// are passed.
///
/// # Safety
/// `device` is null or a live device object.
unsafe fn current_irp(device: *mut DEVICE_OBJECT) -> usize {
    if device.is_null() {
        0
    } else {
        // SAFETY: per the contract.
        unsafe { (&raw const (*device).CurrentIrp).read() as usize }
    }
}

/// `CalculateScatterGatherList`: the bytes `BuildScatterGatherList`
/// needs for a transfer, and the pages it spans.
///
/// # Safety
/// Called by a driver through its adapter's table, with this
/// operation's arguments.
unsafe extern "C" fn CalculateScatterGatherList(
    _adapter: *mut DMA_ADAPTER,
    mdl: *mut MDL,
    current_va: *mut c_void,
    length: u32,
    list_size: *mut u32,
    map_registers: *mut u32,
) -> NTSTATUS {
    // SAFETY: as the driver's call; without an MDL the buffer is the
    // `length` bytes at `current_va`.
    unsafe {
        let pages = if mdl.is_null() {
            Some(dma::span(current_va as usize as u32 & 0xFFF, length))
        } else {
            pages_of(mdl, current_va, length)
        };
        let Some(pages) = pages else {
            return STATUS_BUFFER_TOO_SMALL;
        };
        let Ok(bytes) = u32::try_from(list_bytes(pages)) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        list_size.write(bytes);
        if !map_registers.is_null() {
            map_registers.write(pages);
        }
    }
    STATUS_SUCCESS
}

/// `BuildScatterGatherList`: build a transfer's list in the driver's
/// buffer and call the execution routine with it.
///
/// # Safety
/// Called by a driver through its adapter's table, with this
/// operation's arguments.
#[allow(clippy::too_many_arguments, reason = "the operation's signature")]
unsafe extern "C" fn BuildScatterGatherList(
    adapter: *mut DMA_ADAPTER,
    device: *mut DEVICE_OBJECT,
    mdl: *mut MDL,
    current_va: *mut c_void,
    length: u32,
    routine: Option<DRIVER_LIST_CONTROL>,
    context: *mut c_void,
    write_to_device: u8,
    buffer: *mut c_void,
    buffer_length: u32,
) -> NTSTATUS {
    let Some(routine) = routine else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: as the driver's call.
    unsafe {
        let built = build(
            adapter,
            mdl,
            current_va,
            length,
            write_to_device != 0,
            buffer.cast(),
            buffer_length as usize,
            false,
        );
        match built {
            Ok(list) => {
                execute(
                    routine as *const () as usize,
                    [
                        device as usize,
                        current_irp(device),
                        list as usize,
                        context as usize,
                    ],
                );
                STATUS_SUCCESS
            }
            Err(status) => status,
        }
    }
}

/// `GetScatterGatherList`: the same, in a buffer NK allocates and
/// `PutScatterGatherList` frees.
///
/// # Safety
/// Called by a driver through its adapter's table, with this
/// operation's arguments.
#[allow(clippy::too_many_arguments, reason = "the operation's signature")]
unsafe extern "C" fn GetScatterGatherList(
    adapter: *mut DMA_ADAPTER,
    device: *mut DEVICE_OBJECT,
    mdl: *mut MDL,
    current_va: *mut c_void,
    length: u32,
    routine: Option<DRIVER_LIST_CONTROL>,
    context: *mut c_void,
    write_to_device: u8,
) -> NTSTATUS {
    let Some(routine) = routine else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: as the driver's call.
    unsafe {
        let Some(pages) = pages_of(mdl, current_va, length) else {
            return STATUS_BUFFER_TOO_SMALL;
        };
        let bytes = list_bytes(pages);
        let buffer = pool::alloc(bytes, TAG_LIST);
        if buffer.is_null() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        let built = build(
            adapter,
            mdl,
            current_va,
            length,
            write_to_device != 0,
            buffer,
            bytes,
            true,
        );
        match built {
            Ok(list) => {
                execute(
                    routine as *const () as usize,
                    [
                        device as usize,
                        current_irp(device),
                        list as usize,
                        context as usize,
                    ],
                );
                STATUS_SUCCESS
            }
            Err(status) => {
                pool::free(buffer).ok();
                status
            }
        }
    }
}

/// NK's record of a list a driver passed back.
///
/// # Safety
/// `list` came from `build`.
unsafe fn record_of(list: *mut SCATTER_GATHER_LIST) -> *mut Record {
    // SAFETY: per the contract.
    let record = unsafe { (&raw const (*list).Reserved).read() } as *mut Record;
    // SAFETY: a record NK wrote, in NK's or the driver's buffer.
    if record.is_null() || unsafe { (&raw const (*record).magic).read() } != RECORD_MAGIC {
        crate::debug::bugcheck(format_args!(
            "{list:p} is not a scatter/gather list of NK's"
        ));
    }
    record
}

/// `PutScatterGatherList`: the transfer is over. What the device wrote
/// to bounce pages is copied to the memory they stood for, the pages
/// are freed, and a list NK allocated is freed.
///
/// # Safety
/// Called by a driver through its adapter's table, with this
/// operation's arguments.
unsafe extern "C" fn PutScatterGatherList(
    _adapter: *mut DMA_ADAPTER,
    list: *mut SCATTER_GATHER_LIST,
    write_to_device: u8,
) {
    // SAFETY: as the driver's call.
    unsafe {
        let record = record_of(list);
        if write_to_device == 0 {
            // Invalidate caches for every run (both direct and bounced) before
            // copying bounce pages back to caller memory.
            let count = (*list).NumberOfElements as usize;
            let elements = (&raw const (*list).Elements).cast::<SCATTER_GATHER_ELEMENT>();
            for i in 0..count {
                let elem = elements.add(i).read();
                dma_cache_sync(elem.Address as u64, elem.Length, false);
            }
        }
        let (bounces, allocated) = ((*record).bounces, (*record).allocated);
        unbounce(record, bounces, write_to_device == 0);
        (*record).magic = 0;
        if !allocated.is_null() && pool::free(allocated).is_err() {
            crate::debug::bugcheck(format_args!(
                "PutScatterGatherList: {list:p} was freed already"
            ));
        }
    }
}

/// `BuildMdlFromScatterGatherList`: an MDL for the memory the device is
/// really using. With nothing bounced that is the original MDL, which
/// is what the documentation says is returned then. For a bounced
/// transfer, allocates a non-paged MDL whose PFN array describes the
/// bounce (and any direct) pages referenced by `list` so the caller can
/// map or free it via `IoFreeMdl`.
///
/// # Safety
/// Called by a driver through its adapter's table, with this
/// operation's arguments.
unsafe extern "C" fn BuildMdlFromScatterGatherList(
    _adapter: *mut DMA_ADAPTER,
    list: *mut SCATTER_GATHER_LIST,
    original: *mut MDL,
    target: *mut *mut MDL,
) -> NTSTATUS {
    if list.is_null() || target.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: as the driver's call.
    unsafe {
        if (*record_of(list)).bounces == 0 {
            target.write(original);
            return STATUS_SUCCESS;
        }
        let count = (*list).NumberOfElements as usize;
        let elements = (&raw const (*list).Elements).cast::<SCATTER_GATHER_ELEMENT>();
        let mut total_bytes: u32 = 0;
        let mut total_pages: usize = 0;
        for i in 0..count {
            let elem = elements.add(i).read();
            let Some(next_total) = total_bytes.checked_add(elem.Length) else {
                return STATUS_INSUFFICIENT_RESOURCES;
            };
            total_bytes = next_total;
            if elem.Length != 0 {
                let off = (elem.Address as u64 & (PAGE - 1)) as u32;
                total_pages += dma::span(off, elem.Length) as usize;
            }
        }
        let Some(mdl_bytes) = total_pages
            .checked_mul(size_of::<u64>())
            .and_then(|pfns| size_of::<MDL>().checked_add(pfns))
        else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        let Ok(mdl_size) = i16::try_from(mdl_bytes) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        let raw = pool::alloc_zeroed(mdl_bytes, TAG_LIST);
        if raw.is_null() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        let new_mdl = raw.cast::<MDL>();
        let (first_off, start_va) = if count > 0 {
            let first_pa = elements.read().Address as u64;
            (
                (first_pa & (PAGE - 1)) as u32,
                memory::phys_to_virt(memory::Pa::new(first_pa & !(PAGE - 1))).cast::<c_void>(),
            )
        } else {
            (0, core::ptr::null_mut())
        };
        (*new_mdl).Size = mdl_size;
        // Leave `MappedSystemVa` unset and mark `MDL_PARTIAL` (not
        // `MDL_SOURCE_IS_NONPAGED_POOL` or `MDL_MAPPED_TO_SYSTEM_VA`, since
        // non-adjacent bounce frames are not contiguous in the direct map, and
        // not `MDL_PAGES_LOCKED`, since bounce frames are owned by `list` and
        // drivers free `target` via `IoFreeMdl` without `MmUnlockPages`).
        // Callers map all PFNs contiguously via `MmMapLockedPagesSpecifyCache`
        // (including `MmGetSystemAddressForMdlSafe`), and `IoFreeMdl` unmaps
        // any `MDL_PARTIAL_HAS_BEEN_MAPPED` system VA on free.
        (*new_mdl).MdlFlags = MDL_PARTIAL;
        (*new_mdl).StartVa = start_va;
        (*new_mdl).MappedSystemVa = core::ptr::null_mut();
        (*new_mdl).ByteOffset = first_off;
        (*new_mdl).ByteCount = total_bytes;
        let pfns = new_mdl.add(1).cast::<u64>();
        let mut pfn_idx = 0usize;
        for i in 0..count {
            let elem = elements.add(i).read();
            if elem.Length == 0 {
                continue;
            }
            let base_pfn = (elem.Address as u64) / PAGE;
            let off = (elem.Address as u64 & (PAGE - 1)) as u32;
            let n = dma::span(off, elem.Length) as usize;
            for j in 0..n {
                pfns.add(pfn_idx).write(base_pfn + j as u64);
                pfn_idx += 1;
            }
        }
        target.write(new_mdl);
    }
    STATUS_SUCCESS
}

// ---- map registers ---------------------------------------------------------

/// One map register slot: its pre-allocated bounce frame (owned RAII frame)
/// and the page-aligned original physical address currently bounced in it (for
/// transfer-relative `MapTransfer`/`FlushAdapterBuffers` on offset or chained
/// MDLs).
struct RegSlot {
    bounce: memory::OwnedFrame,
    mapped_pa: u64,
}

/// The map registers of one adapter-channel allocation: a bounce frame
/// for each page of a transfer, where the device cannot reach all of
/// memory, else none.
struct Registers {
    magic: u32,
    bounce: bool,
    slots: pool::PoolVec<RegSlot>,
}

impl Drop for Registers {
    fn drop(&mut self) {
        self.magic = 0;
        self.slots.clear();
        REGISTER_RELEASE_EPOCH.fetch_add(1, Ordering::Release);
    }
}

/// Uniquely owned DMA map-register set backed by [`pool::PoolBox`].
///
/// Automatically frees all bounce [`mm::OwnedFrame`]s and increments
/// [`REGISTER_RELEASE_EPOCH`] on [`Drop`], or explicitly transfers ownership
/// to a driver opaque `MapRegisterBase` handle via [`Self::into_raw`].
///
/// # Invariants
/// - The inner `PoolBox<Registers>` is uniquely owned with `magic == REGISTERS_MAGIC`
///   until dropped or transferred via [`Self::into_raw`].
/// - Every `RegSlot::bounce` holds a live `OwnedFrame` within the owning
///   adapter's DMA address limits.
struct MapRegisters(pool::PoolBox<Registers>);

impl MapRegisters {
    /// Fallibly allocate `count` map registers for an adapter with `limits`.
    fn alloc(limits: &Limits, count: u32) -> Option<Self> {
        let bounce = may_bounce(limits);
        let mut slots = if bounce {
            pool::PoolVec::try_with_capacity(count as usize).ok()?
        } else {
            pool::PoolVec::new()
        };
        if bounce {
            let within = reach(limits);
            for _ in 0..count as usize {
                let frame = memory::OwnedFrame::alloc_within(&within)?;
                slots
                    .try_push(RegSlot {
                        bounce: frame,
                        mapped_pa: 0,
                    })
                    .ok()?;
            }
        }
        let boxed = pool::PoolBox::try_new(
            TAG_REGISTERS,
            Registers {
                magic: REGISTERS_MAGIC,
                bounce,
                slots,
            },
        )
        .ok()?;
        Some(Self(boxed))
    }

    /// Opaque `MapRegisterBase` pointer for driver callbacks while NK retains ownership.
    #[inline]
    fn as_raw(&self) -> *mut c_void {
        self.0.as_ptr().cast_mut().cast()
    }

    /// Transfer ownership to the driver opaque `MapRegisterBase` pointer (reclaimed
    /// later by [`Self::from_raw`] in `FreeMapRegisters`).
    #[inline]
    fn into_raw(self) -> *mut c_void {
        self.0.into_raw().cast()
    }

    /// Reclaim ownership of a `MapRegisterBase` pointer handed out via [`Self::into_raw`].
    ///
    /// # Safety
    /// `base` must be an unfreed pointer returned by [`Self::into_raw`].
    unsafe fn from_raw(base: *mut c_void) -> Self {
        let block = base.cast::<Registers>();
        // SAFETY: per caller contract, `base` is a live `Registers` allocation.
        if block.is_null() || unsafe { (*block).magic } != REGISTERS_MAGIC {
            crate::debug::bugcheck(format_args!("{base:p} is not a map register base"));
        }
        // SAFETY: verified live `PoolBox<Registers>` returned by `into_raw`.
        Self(unsafe { pool::PoolBox::from_raw(block) })
    }
}

/// The bounce frame at explicit index `page` (used by DMA v3 `MapTransferEx` /
/// `FlushAdapterBuffersEx` which already index transfers 0..pages).
///
/// # Safety
/// `base` is a live map-register pointer from [`MapRegisters`].
unsafe fn register(base: *mut c_void, page: usize) -> u64 {
    let block = base.cast::<Registers>();
    // SAFETY: per the contract, `base` is an opaque NK-private `Registers` block.
    unsafe {
        if block.is_null() {
            crate::debug::bugcheck(format_args!(
                "a transfer needs map register {page}, which {base:p} does not have"
            ));
        }
        let regs = &*block;
        if regs.magic != REGISTERS_MAGIC || !regs.bounce || page >= regs.slots.len() {
            crate::debug::bugcheck(format_args!(
                "a transfer needs map register {page}, which {base:p} does not have"
            ));
        }
        regs.slots[page].bounce.pa().raw()
    }
}

/// Assign (or reuse) a bounce frame in `base` for original page `pa_page`
/// (`MapTransfer` on offset or chained MDLs).
///
/// # Safety
/// `base` is a live map-register pointer from [`MapRegisters`].
unsafe fn register_for_pa(base: *mut c_void, pa_page: u64) -> u64 {
    let block = base.cast::<Registers>();
    // SAFETY: per the contract, `base` is an opaque NK-private `Registers` block
    // exclusively owned by the current transfer.
    unsafe {
        if block.is_null() {
            crate::debug::bugcheck(format_args!(
                "MapTransfer: {base:p} has no bounce map registers"
            ));
        }
        let regs = &mut *block;
        if regs.magic != REGISTERS_MAGIC || !regs.bounce {
            crate::debug::bugcheck(format_args!(
                "MapTransfer: {base:p} has no bounce map registers"
            ));
        }
        let mut free_idx: Option<usize> = None;
        for (i, slot) in regs.slots.iter().enumerate() {
            if slot.mapped_pa == pa_page {
                return slot.bounce.pa().raw();
            }
            if slot.mapped_pa == 0 && free_idx.is_none() {
                free_idx = Some(i);
            }
        }
        let Some(i) = free_idx else {
            let count = regs.slots.len();
            crate::debug::bugcheck(format_args!(
                "MapTransfer: exhausted {count} map registers in {base:p}"
            ));
        };
        regs.slots[i].mapped_pa = pa_page;
        regs.slots[i].bounce.pa().raw()
    }
}

/// Look up and release the bounce frame assigned to `pa_page` in `base`
/// (`FlushAdapterBuffers`).
///
/// # Safety
/// `base` is a live map-register pointer from [`MapRegisters`].
unsafe fn take_register_for_pa(base: *mut c_void, pa_page: u64) -> Option<u64> {
    let block = base.cast::<Registers>();
    // SAFETY: per the contract, `base` is an opaque NK-private `Registers` block
    // exclusively owned by the current transfer.
    unsafe {
        if block.is_null() {
            return None;
        }
        let regs = &mut *block;
        if regs.magic != REGISTERS_MAGIC || !regs.bounce {
            return None;
        }
        for slot in regs.slots.iter_mut() {
            if slot.mapped_pa == pa_page {
                let bounce = slot.bounce.pa().raw();
                slot.mapped_pa = 0;
                return Some(bounce);
            }
        }
        None
    }
}

/// Release channel ownership for `lease`, popping the next queued waiter if any.
fn release_channel_lease(own: &Own, lease: ChannelLease) -> Option<(ChannelWaiter, ChannelLease)> {
    let mut st = own.channel.lock();
    let next = st.queue.release_lease(lease.id);
    if next.is_none() && !st.queue.is_busy() {
        let stale = st.kept.take();
        drop(st);
        drop(stale);
    }
    next
}

/// Run an adapter channel execution callback and then settle channel ownership
/// (including draining any waiters queued while the channel was busy).
///
/// # Safety
/// `adapter` is live and `own(adapter).channel` has `busy == true` owned by
/// `lease`.
unsafe fn run_channel_waiter(
    adapter: *mut DMA_ADAPTER,
    mut current: ChannelWaiter,
    mut lease: ChannelLease,
    mut preallocated: Option<MapRegisters>,
) {
    // SAFETY: per the contract.
    unsafe {
        let own = own(adapter);
        loop {
            let global_epoch = REGISTER_RELEASE_EPOCH.load(Ordering::Acquire);
            let regs = match preallocated.take() {
                Some(r) => Some(r),
                None => MapRegisters::alloc(&own.limits, current.map_registers),
            };
            let Some(regs) = regs else {
                // Queued waiter hit transient map-register exhaustion: if any
                // release raced with `MapRegisters::alloc`, retry immediately; else
                // park at the head of an idle channel so the next
                // `FreeAdapterChannel` / `FreeMapRegisters` wakes it.
                let mut st = own.channel.lock();
                let external_released =
                    REGISTER_RELEASE_EPOCH.load(Ordering::Acquire) != global_epoch;
                match st.queue.on_alloc_failed(lease, current, external_released) {
                    AllocFailDisposition::Retry(refreshed, waiter) => {
                        lease = refreshed;
                        current = waiter;
                        continue;
                    }
                    AllocFailDisposition::Parked => {
                        let stale = (!st.queue.is_busy()).then(|| st.kept.take()).flatten();
                        drop(st);
                        drop(stale);
                        return;
                    }
                }
            };
            let base = regs.as_raw();
            let action = execute(
                current.routine as *const () as usize,
                [current.device, current.irp, base as usize, current.context],
            ) as u32;
            let release_channel = match action {
                KEEP_OBJECT => {
                    let mut st = own.channel.lock();
                    if st.queue.is_busy() && st.queue.lease_id() == lease.id && st.kept.is_none() {
                        st.kept = Some(regs);
                        false
                    } else {
                        // Callback already released the channel via
                        // `FreeAdapterChannel` (and another waiter may now
                        // hold a newer lease).
                        drop(st);
                        drop(regs);
                        false
                    }
                }
                DEALLOCATE_OBJECT_KEEP_REGISTERS => {
                    let _ = regs.into_raw();
                    true
                }
                _ => {
                    drop(regs);
                    true
                }
            };
            if !release_channel {
                return;
            }
            match release_channel_lease(own, lease) {
                Some((w, next_lease)) => {
                    current = w;
                    lease = next_lease;
                }
                None => return,
            }
        }
    }
}

/// `AllocateAdapterChannel`: claim the adapter channel under `Own::channel`,
/// queuing concurrent callers when busy, allocate map registers, and invoke
/// `routine` at `DISPATCH_LEVEL`.
///
/// # Safety
/// Called by a driver through its adapter's table, with this
/// operation's arguments.
unsafe extern "C" fn AllocateAdapterChannel(
    adapter: *mut DMA_ADAPTER,
    device: *mut DEVICE_OBJECT,
    number_of_map_registers: u32,
    routine: Option<DRIVER_CONTROL>,
    context: *mut c_void,
) -> NTSTATUS {
    let Some(routine) = routine else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: as the driver's call.
    unsafe {
        let own = own(adapter);
        if number_of_map_registers > own.limits.map_registers {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        let waiter = ChannelWaiter {
            device: device.addr(),
            irp: current_irp(device),
            map_registers: number_of_map_registers,
            routine,
            context: context.addr(),
        };
        let lease = {
            let mut st = own.channel.lock();
            if !st.queue.is_busy() && st.queue.is_empty() {
                st.queue.claim_lease()
            } else {
                if st.queue.try_push_waiter(waiter).is_err() {
                    return STATUS_INSUFFICIENT_RESOURCES;
                }
                if !st.queue.is_busy() {
                    // Drain any previously deferred waiter head now.
                    let head = st.queue.waiters_mut().pop_front();
                    if let Some(w) = head {
                        let next_lease = st.queue.claim_lease();
                        drop(st);
                        run_channel_waiter(adapter, w, next_lease, None);
                    }
                }
                return STATUS_SUCCESS;
            }
        };
        let Some(regs) = MapRegisters::alloc(&own.limits, number_of_map_registers) else {
            if let Some((w, next_lease)) = release_channel_lease(own, lease) {
                run_channel_waiter(adapter, w, next_lease, None);
            }
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        run_channel_waiter(adapter, waiter, lease, Some(regs));
    }
    STATUS_SUCCESS
}

/// `FreeAdapterChannel`: free the map registers of an allocation whose
/// execution routine kept the adapter, and start the next queued waiter if any.
///
/// # Safety
/// Called by a driver through its adapter's table, with this
/// operation's arguments.
unsafe extern "C" fn FreeAdapterChannel(adapter: *mut DMA_ADAPTER) {
    // SAFETY: as the driver's call.
    unsafe {
        let (kept, next) = {
            let mut st = own(adapter).channel.lock();
            let kept = st.kept.take();
            let next = st.queue.free_channel();
            (kept, next)
        };
        let had_kept = kept.is_some();
        drop(kept);
        if let Some((waiter, lease)) = next {
            run_channel_waiter(adapter, waiter, lease, None);
        } else if had_kept {
            // If a waiter arrived and parked while dropping `kept` was
            // releasing bounce frames, wake it now.
            let retry = own(adapter).channel.lock().queue.on_resources_released();
            if let Some((waiter, lease)) = retry {
                run_channel_waiter(adapter, waiter, lease, None);
            }
        }
    }
}

/// `FreeMapRegisters`: free map registers whose execution routine kept
/// them and not the adapter.
///
/// # Safety
/// Called by a driver through its adapter's table, with this
/// operation's arguments.
unsafe extern "C" fn FreeMapRegisters(
    adapter: *mut DMA_ADAPTER,
    base: *mut c_void,
    _number_of_map_registers: u32,
) {
    // SAFETY: as the driver's call.
    unsafe {
        drop(MapRegisters::from_raw(base));
        if !adapter.is_null() {
            let next = own(adapter).channel.lock().queue.on_resources_released();
            if let Some((waiter, lease)) = next {
                run_channel_waiter(adapter, waiter, lease, None);
            }
        }
    }
}

/// `MapTransfer`: the bus address for the start of a transfer, and in
/// `length` how much of it lies there in one run. Memory the device
/// reaches is used where it is, as far as it is contiguous; a page it
/// cannot reach is stood in for by that page's map register, to which
/// the data is copied first if the device is to read it.
///
/// # Safety
/// Called by a driver through its adapter's table, with this
/// operation's arguments.
unsafe extern "C" fn MapTransfer(
    adapter: *mut DMA_ADAPTER,
    mdl: *mut MDL,
    base: *mut c_void,
    current_va: *mut c_void,
    length: *mut u32,
    write_to_device: u8,
) -> i64 {
    // SAFETY: as the driver's call.
    unsafe {
        let highest = own(adapter).limits.highest();
        // The first piece, and how far memory the device reaches runs
        // on from it: the walk stops at the first piece that does not
        // continue the run.
        let mut first = None;
        let (mut run, mut next) = (0u32, 0u64);
        walk(mdl, current_va, length.read(), |pa, len| {
            let reachable = dma::reachable(pa, len, highest);
            if first.is_none() {
                first = Some((pa, len, reachable));
            } else if !reachable || pa != next {
                return false;
            }
            (run, next) = (run + len, pa + u64::from(len));
            reachable
        });
        let Some((pa, len, reachable)) = first else {
            return 0;
        };
        if reachable {
            dma_cache_sync(pa, run, write_to_device != 0);
            length.write(run);
            return pa as i64;
        }
        let bounce = register_for_pa(base, pa & !(PAGE - 1)) + pa % PAGE;
        if write_to_device != 0 {
            copy(pa, bounce, len, true);
        }
        dma_cache_sync(bounce, len, write_to_device != 0);
        length.write(len);
        bounce as i64
    }
}

/// `FlushAdapterBuffers`: a transfer, or part of one, is over: what the
/// device wrote to map registers is copied to the memory they stood for.
///
/// # Safety
/// Called by a driver through its adapter's table, with this
/// operation's arguments.
unsafe extern "C" fn FlushAdapterBuffers(
    adapter: *mut DMA_ADAPTER,
    mdl: *mut MDL,
    base: *mut c_void,
    current_va: *mut c_void,
    length: u32,
    write_to_device: u8,
) -> u8 {
    // SAFETY: as the driver's call.
    unsafe {
        let highest = own(adapter).limits.highest();
        walk(mdl, current_va, length, |pa, len| {
            if !dma::reachable(pa, len, highest) {
                if let Some(bounce_page) = take_register_for_pa(base, pa & !(PAGE - 1))
                    && write_to_device == 0
                {
                    let bounce = bounce_page + pa % PAGE;
                    dma_cache_sync(bounce, len, false);
                    copy(pa, bounce, len, false);
                }
            } else if write_to_device == 0 {
                dma_cache_sync(pa, len, false);
            }
            true
        });
    }
    1
}

// ---- DMA v3 operations -----------------------------------------------------

/// `GetDmaTransferInfo`: compute map registers, scatter/gather element count,
/// and SGL buffer bytes for a DMA v3 transfer described by `(mdl, offset, length)`.
///
/// # Safety
/// Called by a driver through its adapter's table.
unsafe extern "C" fn GetDmaTransferInfo(
    _adapter: *mut DMA_ADAPTER,
    mdl: *mut MDL,
    offset: u64,
    length: u32,
    _write_only: u8,
    transfer_info: *mut DMA_TRANSFER_INFO,
) -> NTSTATUS {
    if transfer_info.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per caller contract.
    unsafe {
        let version = (&raw const (*transfer_info).Version).read();
        if !matches!(
            version,
            DMA_TRANSFER_INFO_VERSION1 | DMA_TRANSFER_INFO_VERSION2
        ) {
            return STATUS_NOT_SUPPORTED;
        }
        let pages = if mdl.is_null() {
            Some(dma::span((offset & (PAGE - 1)) as u32, length))
        } else {
            pages_of_offset(mdl, offset, length)
        };
        let Some(pages) = pages else {
            return STATUS_BUFFER_TOO_SMALL;
        };
        let Ok(bytes) = u32::try_from(list_bytes(pages)) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        (&raw mut (*transfer_info).MapRegisterCount).write(pages);
        (&raw mut (*transfer_info).ScatterGatherElementCount).write(pages);
        (&raw mut (*transfer_info).ScatterGatherListSize).write(bytes);
        if version == DMA_TRANSFER_INFO_VERSION2 {
            (&raw mut (*transfer_info).LogicalPageCount).write(pages);
        }
    }
    STATUS_SUCCESS
}

/// `InitializeDmaTransferContext`: initialize a caller-allocated 128-byte
/// `DMA_TRANSFER_CONTEXT` buffer.
///
/// # Safety
/// `dma_transfer_context` points to at least `DMA_TRANSFER_CONTEXT_SIZE_V1`
/// (128) writable bytes.
unsafe extern "C" fn InitializeDmaTransferContext(
    _adapter: *mut DMA_ADAPTER,
    dma_transfer_context: *mut c_void,
) -> NTSTATUS {
    if dma_transfer_context.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per caller contract.
    unsafe {
        dma_transfer_context
            .cast::<u8>()
            .write_bytes(0, TRANSFER_CTX_BYTES);
        dma_transfer_context.cast::<u32>().write(TRANSFER_CTX_MAGIC);
    }
    STATUS_SUCCESS
}

/// `AllocateAdapterChannelEx`: DMA v3 adapter channel allocation (supports both
/// callback mode and synchronous `execution_routine == None` mode returning
/// `*map_register_base`).
///
/// # Safety
/// Called by a driver through its adapter's table.
#[allow(clippy::too_many_arguments, reason = "the operation's signature")]
unsafe extern "C" fn AllocateAdapterChannelEx(
    adapter: *mut DMA_ADAPTER,
    device: *mut DEVICE_OBJECT,
    _dma_transfer_context: *mut c_void,
    number_of_map_registers: u32,
    _flags: u32,
    execution_routine: Option<DRIVER_CONTROL>,
    execution_context: *mut c_void,
    map_register_base: *mut *mut c_void,
) -> NTSTATUS {
    if let Some(routine) = execution_routine {
        // SAFETY: per caller contract.
        return unsafe {
            AllocateAdapterChannel(
                adapter,
                device,
                number_of_map_registers,
                Some(routine),
                execution_context,
            )
        };
    }
    if map_register_base.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: as the driver's call.
    unsafe {
        let own = own(adapter);
        if number_of_map_registers > own.limits.map_registers {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        let lease = {
            let mut st = own.channel.lock();
            if st.queue.is_busy() || !st.queue.is_empty() {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            st.queue.claim_lease()
        };
        let Some(regs) = MapRegisters::alloc(&own.limits, number_of_map_registers) else {
            if let Some((w, next_lease)) = release_channel_lease(own, lease) {
                run_channel_waiter(adapter, w, next_lease, None);
            }
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        let raw = regs.as_raw();
        {
            let mut st = own.channel.lock();
            st.kept = Some(regs);
        }
        map_register_base.write(raw);
    }
    STATUS_SUCCESS
}

/// `CancelAdapterChannel`: remove a queued `AllocateAdapterChannel` waiter if
/// it has not yet started executing.
///
/// # Safety
/// Called by a driver through its adapter's table.
unsafe extern "C" fn CancelAdapterChannel(
    adapter: *mut DMA_ADAPTER,
    device: *mut DEVICE_OBJECT,
    dma_transfer_context: *mut c_void,
) -> u8 {
    // SAFETY: as the driver's call.
    let mut st = unsafe { own(adapter) }.channel.lock();
    let dev = device.addr();
    let ctx = dma_transfer_context.addr();
    let pos = if ctx != 0 {
        st.queue
            .waiters_mut()
            .iter()
            .position(|w| w.device == dev && w.context == ctx)
            .or_else(|| st.queue.waiters_mut().iter().position(|w| w.device == dev))
    } else {
        st.queue.waiters_mut().iter().position(|w| w.device == dev)
    };
    if let Some(pos) = pos {
        st.queue.waiters_mut().remove(pos);
        1
    } else {
        0
    }
}

/// `MapTransferEx`: DMA v3 scatter/gather transfer mapping into caller's `sgl`.
/// Reachable runs are emitted directly; unreachable pages bounce through the
/// pre-allocated map registers in `map_register_base` (indexed 0..pages of this
/// transfer, matching [`FlushAdapterBuffersEx`]) so no extra bounce frames are
/// allocated or leaked.
///
/// # Safety
/// Called by a driver through its adapter's table.
#[allow(clippy::too_many_arguments, reason = "the operation's signature")]
unsafe extern "C" fn MapTransferEx(
    adapter: *mut DMA_ADAPTER,
    mdl: *mut MDL,
    map_register_base: *mut c_void,
    offset: u64,
    _device_offset: u32,
    length: *mut u32,
    write_to_device: u8,
    sgl: *mut SCATTER_GATHER_LIST,
    sgl_length: u32,
    _completion_routine: *const c_void,
    _completion_context: *mut c_void,
) -> NTSTATUS {
    if mdl.is_null() || length.is_null() || sgl.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per caller contract.
    unsafe {
        let req_len = length.read();
        let Some(pages) = pages_of_offset(mdl, offset, req_len) else {
            return STATUS_BUFFER_TOO_SMALL;
        };
        let min_bytes =
            size_of::<SCATTER_GATHER_LIST>() + pages as usize * size_of::<SCATTER_GATHER_ELEMENT>();
        if (sgl_length as usize) < min_bytes {
            return STATUS_BUFFER_TOO_SMALL;
        }
        let highest = own(adapter).limits.highest();
        let elements = (&raw mut (*sgl).Elements).cast::<SCATTER_GATHER_ELEMENT>();
        let mut count = 0u32;
        let mut emit = |run: dma::Run| {
            elements.add(count as usize).write(SCATTER_GATHER_ELEMENT {
                Address: run.address as i64,
                Length: run.length,
                Reserved: 0,
            });
            count += 1;
        };
        let mut runs = Runs::new();
        let mut page_idx = 0usize;
        let mut err = STATUS_SUCCESS;
        let whole = walk_offset(mdl, offset, req_len, |pa, len| {
            let idx = page_idx;
            page_idx += 1;
            if dma::reachable(pa, len, highest) {
                dma_cache_sync(pa, len, write_to_device != 0);
                runs.add(pa, len, false).map(&mut emit);
                return true;
            }
            if map_register_base.is_null() {
                err = STATUS_INVALID_PARAMETER;
                return false;
            }
            let bounce = register(map_register_base, idx) + pa % PAGE;
            if write_to_device != 0 {
                copy(pa, bounce, len, true);
            }
            dma_cache_sync(bounce, len, write_to_device != 0);
            runs.add(bounce, len, true).map(&mut emit);
            true
        });
        if !whole {
            return if err != STATUS_SUCCESS {
                err
            } else {
                STATUS_BUFFER_TOO_SMALL
            };
        }
        runs.finish().map(&mut emit);
        (*sgl).NumberOfElements = count;
        (*sgl).Reserved = 0;
        length.write(req_len);
    }
    STATUS_SUCCESS
}

/// `GetScatterGatherListEx`: DMA v3 pool-allocated scatter/gather list builder.
///
/// # Safety
/// Called by a driver through its adapter's table.
#[allow(clippy::too_many_arguments, reason = "the operation's signature")]
unsafe extern "C" fn GetScatterGatherListEx(
    adapter: *mut DMA_ADAPTER,
    device: *mut DEVICE_OBJECT,
    _dma_transfer_context: *mut c_void,
    mdl: *mut MDL,
    offset: u64,
    length: u32,
    _flags: u32,
    execution_routine: Option<DRIVER_LIST_CONTROL>,
    context: *mut c_void,
    write_to_device: u8,
    _completion_routine: *const c_void,
    _completion_context: *mut c_void,
    sgl_out: *mut *mut SCATTER_GATHER_LIST,
) -> NTSTATUS {
    if execution_routine.is_none() && sgl_out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: as the driver's call.
    unsafe {
        let Some(pages) = pages_of_offset(mdl, offset, length) else {
            return STATUS_BUFFER_TOO_SMALL;
        };
        let bytes = list_bytes(pages);
        let buffer = pool::alloc(bytes, TAG_LIST);
        if buffer.is_null() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        match build_offset(
            adapter,
            mdl,
            offset,
            length,
            write_to_device != 0,
            buffer,
            bytes,
            true,
        ) {
            Ok(list) => {
                if !sgl_out.is_null() {
                    sgl_out.write(list);
                }
                if let Some(routine) = execution_routine {
                    execute(
                        routine as *const () as usize,
                        [
                            device as usize,
                            current_irp(device),
                            list as usize,
                            context as usize,
                        ],
                    );
                }
                STATUS_SUCCESS
            }
            Err(status) => {
                pool::free(buffer).ok();
                status
            }
        }
    }
}

/// `BuildScatterGatherListEx`: DMA v3 caller-buffered scatter/gather list builder.
///
/// # Safety
/// Called by a driver through its adapter's table.
#[allow(clippy::too_many_arguments, reason = "the operation's signature")]
unsafe extern "C" fn BuildScatterGatherListEx(
    adapter: *mut DMA_ADAPTER,
    device: *mut DEVICE_OBJECT,
    _dma_transfer_context: *mut c_void,
    mdl: *mut MDL,
    offset: u64,
    length: u32,
    _flags: u32,
    execution_routine: Option<DRIVER_LIST_CONTROL>,
    context: *mut c_void,
    write_to_device: u8,
    buffer: *mut c_void,
    buffer_length: u32,
    _completion_routine: *const c_void,
    _completion_context: *mut c_void,
    sgl_out: *mut *mut SCATTER_GATHER_LIST,
) -> NTSTATUS {
    if buffer.is_null() || (execution_routine.is_none() && sgl_out.is_null()) {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: as the driver's call.
    unsafe {
        match build_offset(
            adapter,
            mdl,
            offset,
            length,
            write_to_device != 0,
            buffer.cast(),
            buffer_length as usize,
            false,
        ) {
            Ok(list) => {
                if !sgl_out.is_null() {
                    sgl_out.write(list);
                }
                if let Some(routine) = execution_routine {
                    execute(
                        routine as *const () as usize,
                        [
                            device as usize,
                            current_irp(device),
                            list as usize,
                            context as usize,
                        ],
                    );
                }
                STATUS_SUCCESS
            }
            Err(status) => status,
        }
    }
}

/// `FlushAdapterBuffersEx`: DMA v3 buffer flush at byte `offset` into `mdl`.
///
/// # Safety
/// Called by a driver through its adapter's table.
unsafe extern "C" fn FlushAdapterBuffersEx(
    adapter: *mut DMA_ADAPTER,
    mdl: *mut MDL,
    base: *mut c_void,
    offset: u64,
    length: u32,
    write_to_device: u8,
) -> NTSTATUS {
    if mdl.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: as the driver's call.
    unsafe {
        let highest = own(adapter).limits.highest();
        if write_to_device == 0 {
            let mut page_idx = 0usize;
            walk_offset(mdl, offset, length, |pa, len| {
                let idx = page_idx;
                page_idx += 1;
                if !dma::reachable(pa, len, highest) {
                    if !base.is_null() {
                        let bounce = register(base, idx) + pa % PAGE;
                        dma_cache_sync(bounce, len, false);
                        copy(pa, bounce, len, false);
                    }
                } else {
                    dma_cache_sync(pa, len, false);
                }
                true
            });
        }
    }
    STATUS_SUCCESS
}

/// `FreeAdapterObject`: DMA v3 release of a kept adapter channel.
///
/// # Safety
/// Called by a driver through its adapter's table.
unsafe extern "C" fn FreeAdapterObject(adapter: *mut DMA_ADAPTER, allocation_action: u32) {
    // SAFETY: as the driver's call.
    unsafe {
        match allocation_action {
            DEALLOCATE_OBJECT => FreeAdapterChannel(adapter),
            DEALLOCATE_OBJECT_KEEP_REGISTERS => {
                let next = {
                    let mut st = own(adapter).channel.lock();
                    if let Some(regs) = st.kept.take() {
                        let _ = regs.into_raw();
                    }
                    st.queue.free_channel()
                };
                if let Some((waiter, lease)) = next {
                    run_channel_waiter(adapter, waiter, lease, None);
                }
            }
            _ => {}
        }
    }
}

/// `CancelMappedTransfer`: synchronous bus-master transfers are never queued.
///
/// # Safety
/// Called by a driver through its adapter's table.
unsafe extern "C" fn CancelMappedTransfer(
    _adapter: *mut DMA_ADAPTER,
    _dma_transfer_context: *mut c_void,
) -> NTSTATUS {
    STATUS_SUCCESS
}

// ---- the table ---------------------------------------------------------------

/// The operations NK has no routine for: each stops the system, naming
/// itself.
mod absent {
    macro_rules! absent {
        ($($name:ident),* $(,)?) => {
            $(
                pub(super) extern "C" fn $name() -> ! {
                    crate::debug::bugcheck(format_args!(concat!(
                        "DMA_OPERATIONS.",
                        stringify!($name),
                        ": NK does not implement this routine"
                    )))
                }
            )*
        };
    }
    absent!(
        ReadDmaCounter,
        ConfigureAdapterChannel,
        AllocateDomainCommonBuffer,
        JoinDmaDomain,
        LeaveDmaDomain,
        GetDmaDomain,
        AllocateCommonBufferVector,
        GetCommonBufferFromVectorByIndex,
        FreeCommonBufferFromVector,
        FreeCommonBufferVector,
    );
}

/// The table, which is never written.
struct Operations(DMA_OPERATIONS);

// SAFETY: immutable, and its pointers name functions.
unsafe impl Sync for Operations {}

static OPERATIONS: Operations = Operations(DMA_OPERATIONS {
    Size: size_of::<DMA_OPERATIONS>() as u32,
    PutDmaAdapter: PutDmaAdapter as *const (),
    AllocateCommonBuffer: AllocateCommonBuffer as *const (),
    FreeCommonBuffer: FreeCommonBuffer as *const (),
    AllocateAdapterChannel: AllocateAdapterChannel as *const (),
    FlushAdapterBuffers: FlushAdapterBuffers as *const (),
    FreeAdapterChannel: FreeAdapterChannel as *const (),
    FreeMapRegisters: FreeMapRegisters as *const (),
    MapTransfer: MapTransfer as *const (),
    GetDmaAlignment: GetDmaAlignment as *const (),
    ReadDmaCounter: absent::ReadDmaCounter as *const (),
    GetScatterGatherList: GetScatterGatherList as *const (),
    PutScatterGatherList: PutScatterGatherList as *const (),
    CalculateScatterGatherList: CalculateScatterGatherList as *const (),
    BuildScatterGatherList: BuildScatterGatherList as *const (),
    BuildMdlFromScatterGatherList: BuildMdlFromScatterGatherList as *const (),
    GetDmaAdapterInfo: GetDmaAdapterInfo as *const (),
    GetDmaTransferInfo: GetDmaTransferInfo as *const (),
    InitializeDmaTransferContext: InitializeDmaTransferContext as *const (),
    AllocateCommonBufferEx: AllocateCommonBufferEx as *const (),
    AllocateAdapterChannelEx: AllocateAdapterChannelEx as *const (),
    ConfigureAdapterChannel: absent::ConfigureAdapterChannel as *const (),
    CancelAdapterChannel: CancelAdapterChannel as *const (),
    MapTransferEx: MapTransferEx as *const (),
    GetScatterGatherListEx: GetScatterGatherListEx as *const (),
    BuildScatterGatherListEx: BuildScatterGatherListEx as *const (),
    FlushAdapterBuffersEx: FlushAdapterBuffersEx as *const (),
    FreeAdapterObject: FreeAdapterObject as *const (),
    CancelMappedTransfer: CancelMappedTransfer as *const (),
    AllocateDomainCommonBuffer: absent::AllocateDomainCommonBuffer as *const (),
    FlushDmaBuffer: FlushDmaBuffer as *const (),
    JoinDmaDomain: absent::JoinDmaDomain as *const (),
    LeaveDmaDomain: absent::LeaveDmaDomain as *const (),
    GetDmaDomain: absent::GetDmaDomain as *const (),
    AllocateCommonBufferWithBounds: AllocateCommonBufferWithBounds as *const (),
    AllocateCommonBufferVector: absent::AllocateCommonBufferVector as *const (),
    GetCommonBufferFromVectorByIndex: absent::GetCommonBufferFromVectorByIndex as *const (),
    FreeCommonBufferFromVector: absent::FreeCommonBufferFromVector as *const (),
    FreeCommonBufferVector: absent::FreeCommonBufferVector as *const (),
});

/// [`HalTranslateBusAddress`](https://learn.microsoft.com/en-us/previous-versions/windows/hardware/drivers/ff546644(v=vs.85)):
/// the system's address for a bus's. Memory addresses are the same on
/// every bus of these machines. An I/O port address is the same too
/// where the processor has I/O ports; where it has none (arm64) NK has
/// no translation to give, and says so.
///
/// # Safety
/// `address_space` and `translated_address` are valid for reads and
/// writes.
pub(crate) unsafe extern "C" fn HalTranslateBusAddress(
    _interface_type: u32,
    _bus_number: u32,
    bus_address: i64,
    address_space: *mut u32,
    translated_address: *mut i64,
) -> u8 {
    // SAFETY: per the contract. Address space 0 is memory, 1 I/O ports.
    unsafe {
        match address_space.read() {
            0 => {}
            1 if crate::arch::PciPorts::SUPPORTED => {}
            _ => return 0,
        }
        translated_address.write(bus_address);
    }
    1
}

/// [`IoGetIommuInterface`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetiommuinterface):
/// NK runs without a hardware IOMMU; honestly reports `STATUS_NOT_SUPPORTED`.
pub(crate) extern "C" fn IoGetIommuInterface(
    _version: u32,
    _interface_out: *mut c_void,
) -> NTSTATUS {
    STATUS_NOT_SUPPORTED
}
