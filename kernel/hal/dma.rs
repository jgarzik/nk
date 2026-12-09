//! DMA: the adapter a bus-master device's driver gets from
//! [`IoGetDmaAdapter`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdmaadapter),
//! the operations it calls through `DMA_OPERATIONS`, and the v1
//! [`IoGetIommuInterface`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetiommuinterface)
//! IOMMU interface.
//!
//! When firmware advertises a hardware IOMMU (Intel VT-d `DMAR` on x86-64 or
//! ARM SMMUv3 `IORT` on arm64, unless disabled via `iommu=off`), each PCI
//! device receives an isolated non-identity IOVA domain (`kernel/hal/iommu.rs`)
//! and all common buffers, scatter/gather lists, and map-register transfers are
//! mapped into that domain and unmapped with synchronous IOTLB invalidation on
//! release. Without an IOMMU, bus addresses equal physical addresses and
//! out-of-reach pages bounce through reachable map-register frames:
//!
//! - **common buffers** are contiguous memory (`memory::contig`) mapped into
//!   the active IOMMU domain (or allocated within device reach directly);
//! - **transfers** map locked MDL pages into the active IOMMU domain (or bounce
//!   out-of-reach pages when direct physical DMA is used), preserving exact
//!   sub-page offsets across chained MDLs.
//!
//! A driver calls the operations through the table in its adapter. The table is
//! the pinned build's, every slot filled: with the routine, or with a named
//! trap for absent legacy ISA system-DMA and common-buffer-vector operations.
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

impl ContigBuffer {
    fn into_raw(self) -> usize {
        let this = core::mem::ManuallyDrop::new(self);
        this.0
    }
}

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

/// Tracked IOMMU mapping for a common buffer allocated on an adapter.
#[derive(Clone, Copy)]
struct IommuCommonMap {
    va: u64,
    iova: u64,
    pages: usize,
    domain: super::iommu::DomainId,
}

/// Tracked IOMMU mapping for an active `MapTransfer` / `MapTransferEx` transfer.
#[derive(Clone, Copy)]
struct IommuTransferMap {
    base: u64,
    mdl: u64,
    offset: u64,
    length: u32,
    iova: u64,
    pages: usize,
    domain: super::iommu::DomainId,
}

/// Per-adapter IOMMU domain binding and active IOVA mappings.
struct AdapterIommu {
    /// Active IOMMU domain governing this adapter (default or joined).
    current: Option<super::iommu::DomainId>,
    /// Shared refcounted per-BDF default domain acquired by `IoGetDmaAdapter`.
    default_owned: Option<super::iommu::DomainId>,
    common_maps: pool::PoolVec<IommuCommonMap>,
    transfer_maps: pool::PoolVec<IommuTransferMap>,
}

impl AdapterIommu {
    fn take_transfer(
        &mut self,
        base: u64,
        mdl: u64,
        offset: u64,
        length: u32,
    ) -> Option<IommuTransferMap> {
        let pos = self
            .transfer_maps
            .iter()
            .position(|m| {
                m.base == base && m.mdl == mdl && m.offset == offset && m.length == length
            })
            .or_else(|| {
                self.transfer_maps
                    .iter()
                    .position(|m| m.base == base && m.mdl == mdl && m.offset == offset)
            })
            .or_else(|| {
                self.transfer_maps
                    .iter()
                    .position(|m| m.base == base && m.mdl == mdl)
            })
            .or_else(|| self.transfer_maps.iter().position(|m| m.base == base))?;
        Some(self.transfer_maps.swap_remove(pos))
    }
}

/// NK's state of an adapter.
struct Own {
    magic: u32,
    limits: Limits,
    /// Governing PCI `(segment, bus, device, function)` resolved from the PDO, if any.
    bdf: Option<nk_hal::iommu::PciBdf>,
    /// Active IOMMU domain binding and tracked IOVA mappings.
    iommu: SpinLock<AdapterIommu>,
    /// Synchronized adapter channel state and pending waiter queue.
    channel: SpinLock<ChannelState>,
    /// Non-cached common buffer aliases owned by this adapter on architectures
    /// where `CacheEnabled == FALSE` requires a non-cached alias.
    uncached_common: SpinLock<pool::PoolVec<UncachedCommon>>,
}

impl Own {
    fn active_domain(&self) -> Option<super::iommu::DomainId> {
        self.iommu.lock().current
    }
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
    let own_ptr = adapter
        .wrapping_byte_sub(core::mem::offset_of!(Block, adapter))
        .cast::<Own>();
    // SAFETY: `adapter` came from `get_adapter` and has not been put back, so it lies
    // inside a live `Block` whose `own` field is owned by NK.
    let own = unsafe { &*own_ptr };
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

/// Make an adapter for the device a description describes, optionally bound to
/// a PCI `(segment, bus, dev, func)` for hardware IOMMU isolation, and say how
/// many map registers it has: the pages a transfer may span, plus one.
/// `None` for a description NK makes no adapter for (`nk_hal::dma`) or
/// when there is no memory.
pub(crate) fn get_adapter(description: &Description) -> Option<(*mut DMA_ADAPTER, u32)> {
    get_adapter_for_bdf(description, None)
}

pub(crate) fn get_adapter_for_bdf(
    description: &Description,
    bdf: Option<nk_hal::iommu::PciBdf>,
) -> Option<(*mut DMA_ADAPTER, u32)> {
    let limits = dma::limits(description)?;
    let version = u16::try_from(description.version).ok()?;
    let adapter_size = u16::try_from(size_of::<DMA_ADAPTER>()).ok()?;
    let mut default_dom = None;
    if let Some(dev_bdf) = bdf
        && super::iommu::is_active()
        && super::iommu::covers_bdf(dev_bdf)
    {
        default_dom = Some(super::iommu::acquire_default_domain(
            dev_bdf,
            limits.highest(),
        )?);
    }
    let Ok(block_box) = pool::PoolBox::try_new(
        TAG_ADAPTER,
        Block {
            own: Own {
                magic: ADAPTER_MAGIC,
                limits,
                bdf,
                iommu: SpinLock::new(
                    Rank::TableLeaf,
                    AdapterIommu {
                        current: default_dom,
                        default_owned: default_dom,
                        common_maps: pool::PoolVec::new(),
                        transfer_maps: pool::PoolVec::new(),
                    },
                ),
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
                Version: version,
                Size: adapter_size,
                DmaOperations: &raw const OPERATIONS.0,
            },
        },
    ) else {
        if let (Some(dev_bdf), Some(dom)) = (bdf, default_dom) {
            super::iommu::release_default_domain(dev_bdf, dom);
        }
        return None;
    };
    let block = block_box.into_raw();
    let adapter_ptr = block
        .wrapping_byte_add(core::mem::offset_of!(Block, adapter))
        .cast::<DMA_ADAPTER>();
    Some((adapter_ptr, limits.map_registers))
}

/// `IoGetDmaAdapter`: an adapter for a device. When a hardware IOMMU (Intel
/// VT-d or ARM SMMUv3) is active and the PDO resolves to a PCI device, NK
/// creates an isolated per-device IOVA domain and attaches the device to it.
/// Null for a device that is not a bus master, a description version above 3,
/// or no memory.
///
/// # Safety
/// `description` points to a `DEVICE_DESCRIPTION` of the version it
/// states; `number_of_map_registers` is valid for a write.
pub(crate) unsafe extern "C" fn IoGetDmaAdapter(
    physical_device_object: *mut DEVICE_OBJECT,
    description: *const DEVICE_DESCRIPTION,
    number_of_map_registers: *mut u32,
) -> *mut DMA_ADAPTER {
    let read_u32 = |offset: usize| {
        let slot = description.wrapping_byte_add(offset).cast::<u32>();
        // SAFETY: `offset` is a `u32` field within the caller's `DEVICE_DESCRIPTION` version.
        unsafe { slot.read() }
    };
    let read_u8 = |offset: usize| {
        let slot = description.wrapping_byte_add(offset).cast::<u8>();
        // SAFETY: `offset` is a `u8` field within the caller's `DEVICE_DESCRIPTION`.
        unsafe { slot.read() }
    };
    let version = read_u32(core::mem::offset_of!(DEVICE_DESCRIPTION, Version));
    let described = Description {
        version,
        master: read_u8(core::mem::offset_of!(DEVICE_DESCRIPTION, Master)) != 0,
        scatter_gather: read_u8(core::mem::offset_of!(DEVICE_DESCRIPTION, ScatterGather)) != 0,
        dma32: read_u8(core::mem::offset_of!(DEVICE_DESCRIPTION, Dma32BitAddresses)) != 0,
        dma64: read_u8(core::mem::offset_of!(DEVICE_DESCRIPTION, Dma64BitAddresses)) != 0,
        maximum_length: read_u32(core::mem::offset_of!(DEVICE_DESCRIPTION, MaximumLength)),
        address_width: if version == DEVICE_DESCRIPTION_VERSION3 {
            read_u32(core::mem::offset_of!(DEVICE_DESCRIPTION, DmaAddressWidth))
        } else {
            0
        },
    };
    let bdf = if physical_device_object.is_null() {
        None
    } else {
        crate::pnp::node::pci_bdf_for_pdo(physical_device_object.addr())
    };
    let result = match bdf {
        Some(dev_bdf) => get_adapter_for_bdf(&described, Some(dev_bdf)),
        None => get_adapter(&described),
    };
    match result {
        Some((adapter, registers)) => {
            // SAFETY: `number_of_map_registers` is writable per `IoGetDmaAdapter`'s contract.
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
    // Release any kept map registers, unmap any remaining IOMMU bindings, and
    // drop queued waiters without invoking driver callbacks on a freed adapter.
    // SAFETY: `adapter` is a live `DMA_ADAPTER` returned by `get_adapter`.
    let adapter_own = unsafe { own(adapter) };
    let kept = {
        let mut st = adapter_own.channel.lock();
        st.queue.reset();
        st.kept.take()
    };
    drop(kept);
    {
        let mut st = adapter_own.iommu.lock();
        for m in st.common_maps.iter() {
            super::iommu::unmap_range(m.domain, m.iova, m.pages, false);
        }
        st.common_maps.clear();
        for m in st.transfer_maps.iter() {
            super::iommu::unmap_range(m.domain, m.iova, m.pages, false);
        }
        st.transfer_maps.clear();
        let cur = st.current.take();
        let def = st.default_owned.take();
        if let Some(bdf) = adapter_own.bdf {
            if let (Some(c), Some(d)) = (cur, def)
                && c != d
            {
                let _ = super::iommu::detach_bdf_from(c, bdf);
            } else if let (Some(c), None) = (cur, def) {
                let _ = super::iommu::detach_bdf_from(c, bdf);
            }
            if let Some(dom) = def {
                super::iommu::release_default_domain(bdf, dom);
            }
        }
    }
    let block = adapter.wrapping_byte_sub(core::mem::offset_of!(Block, adapter));
    let magic_slot = block
        .wrapping_byte_add(core::mem::offset_of!(Own, magic))
        .cast::<u32>();
    // SAFETY: `block` is uniquely owned by `PutDmaAdapter`; clearing `magic` marks it freed.
    unsafe { magic_slot.write(0) };
    // SAFETY: `block` points to an initialized `PoolBox<Block>` allocated by `get_adapter`.
    drop(unsafe { pool::PoolBox::<Block>::from_raw(block.cast()) });
}

/// Contiguous memory the adapter's device reaches, between `lowest` and
/// `highest` besides; its bus address goes to `logical_address`. When an IOMMU
/// domain is active on `adapter`, maps the contiguous RAM into a non-identity
/// IOVA within `[lowest, highest.min(limits.highest())]`. On ARM64, honors
/// `cache_enabled == false` by returning a non-cached mapping alias.
///
/// # Safety
/// As [`own`]; `logical_address` is valid for a write.
#[allow(clippy::too_many_arguments, reason = "mirrors WDM signature")]
unsafe fn common_buffer(
    adapter: *mut DMA_ADAPTER,
    minimum_address: *const i64,
    maximum_address: *const i64,
    length: u32,
    cache_type: *const u32,
    logical_address: *mut i64,
    override_domain: Option<super::iommu::DomainId>,
) -> *mut c_void {
    let lowest = if minimum_address.is_null() {
        0
    } else {
        // SAFETY: non-null `minimum_address` points to a readable `i64` per the WDM contract.
        unsafe { minimum_address.read_unaligned() }.cast_unsigned()
    };
    let highest = if maximum_address.is_null() {
        u64::MAX
    } else {
        // SAFETY: non-null `maximum_address` points to a readable `i64` per the WDM contract.
        unsafe { maximum_address.read_unaligned() }.cast_unsigned()
    };
    // `MmNonCached == 0` disables caching; null or `MmCached == 1` caches.
    let cache_enabled = if cache_type.is_null() {
        true
    } else {
        // SAFETY: non-null `cache_type` points to a readable `u32` per the WDM contract.
        unsafe { cache_type.read_unaligned() != 0 }
    };
    // SAFETY: per the contract.
    let adapter_own = unsafe { own(adapter) };
    let limits = adapter_own.limits;
    let domain = override_domain.or_else(|| adapter_own.active_domain());
    let max_bus = highest.min(limits.highest());
    let (phys_lo, phys_hi) = if domain.is_some() {
        (0, u64::MAX)
    } else {
        (lowest, max_bus)
    };
    let buffer = contig::alloc(length as usize, phys_lo, phys_hi, 0);
    if buffer.is_null() {
        return core::ptr::null_mut();
    }
    let pa = memory::direct_to_phys(buffer);
    let pages = (length as usize).div_ceil(PAGE_SIZE).max(1);
    let backing = ContigBuffer(buffer.addr());
    let mut iommu_entry = if let Some(dom) = domain {
        let Some(iova) =
            super::iommu::map_contiguous_in_range(dom, pa, pages, lowest, max_bus, true, true)
        else {
            return core::ptr::null_mut();
        };
        Some(IommuCommonMap {
            va: buffer.addr() as u64,
            iova,
            pages,
            domain: dom,
        })
    } else {
        None
    };

    let (result_ptr, bus_addr) = if crate::arch::DMA_NEEDS_UNCACHED_COMMON && !cache_enabled {
        dma_cache_sync(
            pa.raw(),
            u32::try_from(pages * PAGE_SIZE).unwrap_or(u32::MAX),
            false,
        );
        let prot = nk_memory::pt::Prot {
            write: true,
            exec: false,
            user: false,
            // On aarch64, `Cache::WriteCombine` maps to MAIR Normal Non-Cacheable (0x44).
            cache: nk_memory::pt::Cache::WriteCombine,
        };
        let Some(mapping) = memory::map::KernelMapping::map_contiguous(pa, pages, prot) else {
            if let Some(m) = iommu_entry {
                super::iommu::unmap_range(m.domain, m.iova, m.pages, false);
            }
            return core::ptr::null_mut();
        };
        let va = mapping.va();
        if let Some(ref mut m) = iommu_entry {
            m.va = va;
        }
        let alias = UncachedCommon {
            mapping,
            _backing: backing,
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
        if pushed.is_err() {
            if let Some(m) = iommu_entry {
                super::iommu::unmap_range(m.domain, m.iova, m.pages, false);
            }
            return core::ptr::null_mut();
        }
        let bus = iommu_entry.as_ref().map_or(pa.raw(), |m| m.iova);
        if let Some(entry) = iommu_entry {
            let mut st = adapter_own.iommu.lock();
            if st.common_maps.try_reserve(1).is_err() || st.common_maps.try_push(entry).is_err() {
                drop(st);
                super::iommu::unmap_range(entry.domain, entry.iova, entry.pages, false);
                let removed = {
                    let mut list = adapter_own.uncached_common.lock();
                    list.iter()
                        .position(|e| e.mapping.va() == va)
                        .map(|pos| list.swap_remove(pos))
                };
                drop(removed);
                return core::ptr::null_mut();
            }
        }
        (
            core::ptr::with_exposed_provenance_mut(crate::rt::usize_from_u64(va)),
            bus,
        )
    } else {
        let bus = iommu_entry.as_ref().map_or(pa.raw(), |m| m.iova);
        if let Some(entry) = iommu_entry {
            let mut st = adapter_own.iommu.lock();
            if st.common_maps.try_reserve(1).is_err() || st.common_maps.try_push(entry).is_err() {
                drop(st);
                super::iommu::unmap_range(entry.domain, entry.iova, entry.pages, false);
                return core::ptr::null_mut();
            }
        }
        let _ = backing.into_raw();
        (buffer.cast(), bus)
    };
    // SAFETY: per the contract.
    unsafe { logical_address.write(bus_addr as i64) };
    result_ptr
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
    let cache_type = u32::from(cache_enabled != 0);
    // SAFETY: as the driver's call.
    unsafe {
        common_buffer(
            adapter,
            core::ptr::null(),
            core::ptr::null(),
            length,
            &raw const cache_type,
            logical_address,
            None,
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
    let cache_type: u32 = u32::from(cache_enabled != 0);
    // SAFETY: arguments satisfy `common_buffer`'s contract per the driver call.
    unsafe {
        common_buffer(
            adapter,
            core::ptr::null(),
            maximum_address,
            length,
            &raw const cache_type,
            logical_address,
            None,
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
    // SAFETY: arguments satisfy `common_buffer`'s contract per the driver call.
    unsafe {
        common_buffer(
            adapter,
            minimum_address,
            maximum_address,
            length,
            cache_type,
            logical_address,
            None,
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
    logical_address: i64,
    virtual_address: *mut c_void,
    _cache_enabled: u8,
) {
    if !adapter.is_null() {
        let va = virtual_address.addr() as u64;
        let iova = logical_address.cast_unsigned();
        // SAFETY: per the contract, `adapter` is a live `DMA_ADAPTER`.
        let adapter_own = unsafe { own(adapter) };
        let mapped = {
            let mut st = adapter_own.iommu.lock();
            let pos = if va != 0 {
                st.common_maps.iter().position(|m| m.va == va)
            } else {
                st.common_maps
                    .iter()
                    .position(|m| iova != 0 && m.iova == iova)
            };
            pos.map(|p| st.common_maps.swap_remove(p))
        };
        if let Some(m) = mapped {
            // Unmap IOVA and synchronously flush IOTLB BEFORE freeing backing RAM.
            super::iommu::unmap_range(m.domain, m.iova, m.pages, false);
        }
        if crate::arch::DMA_NEEDS_UNCACHED_COMMON {
            let uncached = {
                let mut list = adapter_own.uncached_common.lock();
                list.iter()
                    .position(|entry| entry.mapping.va() == va)
                    .map(|pos| list.swap_remove(pos))
            };
            if let Some(alias) = uncached {
                drop(alias);
                return;
            }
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
        // SAFETY: `mdl` is a non-null live `MDL` per `FlushDmaBuffer`'s contract.
        let hdr = unsafe { mdl.read() };
        let start = (hdr.StartVa as usize).wrapping_add(hdr.ByteOffset as usize);
        let total = hdr.ByteCount;
        let mut sync_piece = |pa: u64, len: u32| {
            // `read_operation != 0` means device-to-memory read -> invalidate;
            // `read_operation == 0` means memory-to-device write -> clean.
            dma_cache_sync(pa, len, read_operation == 0);
            true
        };
        // SAFETY: `mdl` is a live MDL chain whose pages are populated per `FlushDmaBuffer`'s contract.
        unsafe { walk(mdl, start as *mut c_void, total, &mut sync_piece) };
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
    let version_slot = info
        .wrapping_byte_add(core::mem::offset_of!(DMA_ADAPTER_INFO, Version))
        .cast::<u32>();
    // SAFETY: `info` points to a readable `DMA_ADAPTER_INFO` header per the WDM contract.
    if unsafe { version_slot.read() } != DMA_ADAPTER_INFO_VERSION1 {
        return STATUS_NOT_SUPPORTED;
    }
    // SAFETY: `adapter` is a live `DMA_ADAPTER` returned by `get_adapter`.
    let adapter_own = unsafe { own(adapter) };
    let limits = adapter_own.limits;
    let bypass = if adapter_own.active_domain().is_some() || may_bounce(&limits) {
        0
    } else {
        ADAPTER_INFO_API_BYPASS
    };
    // SAFETY: `info` is writable for a full version-1 `DMA_ADAPTER_INFO` per the WDM contract.
    unsafe {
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
    let slot = mdl.wrapping_add(1).cast::<u64>().wrapping_add(page);
    // SAFETY: `mdl` is a live MDL with its PFN array populated through index `page`.
    unsafe { slot.read() }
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
    // SAFETY: `mdl` is a non-null live `MDL` per `va_to_mdl_offset`'s contract.
    let hdr = unsafe { mdl.read() };
    let skip = (current_va as usize)
        .wrapping_sub((hdr.StartVa as usize).wrapping_add(hdr.ByteOffset as usize));
    u32::try_from(skip)
        .ok()
        .filter(|&s| s <= hdr.ByteCount)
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
        // SAFETY: `mdl` is a non-null live `MDL` in the chain per `walk_offset`'s contract.
        let hdr = unsafe { mdl.read() };
        let (byte_offset, count, next) = (hdr.ByteOffset, hdr.ByteCount, hdr.Next);
        if offset >= u64::from(count) {
            offset -= u64::from(count);
            mdl = next;
            continue;
        }
        let Ok(skip) = u32::try_from(offset) else {
            return false;
        };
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
    let (src, dst) = if to_bounce {
        (memory.cast_const(), page)
    } else {
        (page.cast_const(), memory)
    };
    // SAFETY: `src` and `dst` are distinct locked RAM and bounce frames valid for `length` bytes.
    unsafe { dst.copy_from_nonoverlapping(src, length as usize) };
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
    /// Active IOMMU domain id (0 when direct physical DMA is used).
    iommu_domain: u32,
    /// Number of contiguous 4 KiB IOVA pages mapped for this transfer.
    iommu_pages: u32,
    /// Base IOVA mapped for this transfer.
    iommu_iova: u64,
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
    let bounces = record.wrapping_add(1).cast::<Bounce>();
    for i in 0..count as usize {
        let slot = bounces.wrapping_add(i);
        // SAFETY: `record` holds `count` initialized `Bounce` entries immediately after its header.
        let b = unsafe { slot.read() };
        if copy_back {
            // SAFETY: `b.memory` and `b.bounce` are distinct locked RAM and bounce frames valid for `b.length` bytes.
            unsafe { copy(b.memory, b.bounce, b.length, false) };
        }
        // SAFETY: `b.bounce` lies in a bounce frame exclusively allocated by `build_offset` and no longer used by DMA.
        drop(unsafe { memory::OwnedFrames::adopt(memory::Pa::new(b.bounce & !(PAGE - 1)), 1) });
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
    // SAFETY: `adapter` is a live `DMA_ADAPTER` per `build_offset`'s contract.
    let adapter_own = unsafe { own(adapter) };
    let limits = adapter_own.limits;
    let domain = adapter_own.active_domain();
    // SAFETY: `mdl` is a live MDL chain per `build_offset`'s contract.
    let pages = unsafe { pages_of_offset(mdl, offset, length) }.ok_or(STATUS_BUFFER_TOO_SMALL)?;
    if buffer_bytes < list_bytes(pages) {
        return Err(STATUS_BUFFER_TOO_SMALL);
    }
    let list = buffer.cast::<SCATTER_GATHER_LIST>();
    let elements = list
        .wrapping_byte_add(core::mem::offset_of!(SCATTER_GATHER_LIST, Elements))
        .cast::<SCATTER_GATHER_ELEMENT>();
    let record = elements.wrapping_add(pages as usize).cast::<Record>();
    let bounces = record.wrapping_add(1).cast::<Bounce>();
    let (mut count, mut bounced) = (0u32, 0u32);
    let mut emit = |run: dma::Run| {
        let elem_slot = elements.wrapping_add(count as usize);
        // SAFETY: `count < pages` and `buffer_bytes >= list_bytes(pages)`, so `elem_slot` lies in `buffer`.
        unsafe {
            elem_slot.write(SCATTER_GATHER_ELEMENT {
                Address: run.address as i64,
                Length: run.length,
                Reserved: 0,
            });
        }
        count += 1;
    };
    let (iommu_domain, iommu_pages, iommu_iova) = {
        let mut phys_pages: alloc::vec::Vec<memory::Pa> = alloc::vec::Vec::new();
        let mut iommu_pieces: alloc::vec::Vec<(u64, u32)> = alloc::vec::Vec::new();
        if domain.is_some()
            && (phys_pages.try_reserve(pages as usize).is_err()
                || iommu_pieces.try_reserve(pages as usize).is_err())
        {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        let mut runs = Runs::new();
        let within = reach(&limits);
        let mut visitor = |pa: u64, len: u32| {
            if domain.is_some() {
                dma_cache_sync(pa, len, write_to_device);
                phys_pages.push(memory::Pa::new(pa & !(PAGE - 1)));
                iommu_pieces.push((pa & (PAGE - 1), len));
                return true;
            }
            if dma::reachable(pa, len, limits.highest()) {
                // Clean before device reads, or clean+invalidate before device
                // writes so dirty lines cannot evict over incoming DMA.
                dma_cache_sync(pa, len, write_to_device);
                runs.add(pa, len, false).map(&mut emit);
                return true;
            }
            let Some(page) = memory::OwnedFrame::alloc_within(&within) else {
                return false;
            };
            let bounce = page.pa().raw() + pa % PAGE;
            if write_to_device {
                // SAFETY: `pa` is a locked MDL page and `bounce` is a freshly allocated bounce frame, valid for `len` bytes.
                unsafe { copy(pa, bounce, len, true) };
            }
            dma_cache_sync(bounce, len, write_to_device);
            let bounce_slot = bounces.wrapping_add(bounced as usize);
            // SAFETY: `bounced < pages` and `buffer_bytes >= list_bytes(pages)`, so `bounce_slot` lies in `buffer`.
            unsafe {
                bounce_slot.write(Bounce {
                    memory: pa,
                    bounce,
                    length: len,
                });
            }
            let _ = page.into_pa();
            bounced += 1;
            runs.add(bounce, len, true).map(&mut emit);
            true
        };
        // SAFETY: `mdl` is a live MDL chain per `build_offset`'s contract.
        let whole = unsafe { walk_offset(mdl, offset, length, &mut visitor) };
        if !whole {
            if domain.is_none() {
                // SAFETY: `bounced` bounce entries were written at `record + 1` above.
                unsafe { unbounce(record, bounced, false) };
            }
            return Err(if domain.is_some() {
                STATUS_BUFFER_TOO_SMALL
            } else {
                STATUS_INSUFFICIENT_RESOURCES
            });
        }
        if let Some(dom) = domain {
            if phys_pages.is_empty() {
                (0, 0, 0)
            } else {
                let Some(base_iova) = super::iommu::map_pages(
                    dom,
                    &phys_pages,
                    limits.highest(),
                    true,
                    !write_to_device,
                ) else {
                    return Err(STATUS_INSUFFICIENT_RESOURCES);
                };
                // Feed each mapped piece through `Runs` so page-contiguous
                // pieces coalesce while mid-page chained-MDL breaks emit
                // exact separate scatter/gather elements.
                let mut iommu_runs = Runs::new();
                for (idx, &(page_off, seg_len)) in iommu_pieces.iter().enumerate() {
                    let seg_iova = base_iova + (idx as u64) * PAGE + page_off;
                    iommu_runs.add(seg_iova, seg_len, false).map(&mut emit);
                }
                iommu_runs.finish().map(&mut emit);
                let mapped_pages = u32::try_from(phys_pages.len()).unwrap_or(pages);
                (dom.0, mapped_pages, base_iova)
            }
        } else {
            runs.finish().map(&mut emit);
            (0, 0, 0)
        }
    };
    // SAFETY: `record` lies within `buffer` (`buffer_bytes >= list_bytes(pages)`).
    unsafe {
        record.write(Record {
            magic: RECORD_MAGIC,
            bounces: bounced,
            allocated: if allocated {
                buffer
            } else {
                core::ptr::null_mut()
            },
            iommu_domain,
            iommu_pages,
            iommu_iova,
        });
    }
    // SAFETY: `list` is the aligned start of `buffer`, and `Elements` is zero-sized so writing the header does not overwrite elements.
    unsafe {
        list.write(SCATTER_GATHER_LIST {
            NumberOfElements: count,
            Reserved: record as usize,
            Elements: [],
        });
    }
    Ok(list)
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
        // SAFETY: `device` is non-null and points to a live `DEVICE_OBJECT` per `current_irp`'s contract.
        unsafe { (*device).CurrentIrp as usize }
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
    let pages = if mdl.is_null() {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "masked with 0xFFF (12-bit page offset <= 4095, fits in u32)"
        )]
        let page_off = ((current_va as usize) & 0xFFF) as u32;
        Some(dma::span(page_off, length))
    } else {
        // SAFETY: `mdl` is a non-null live MDL chain per `CalculateScatterGatherList`'s contract.
        unsafe { pages_of(mdl, current_va, length) }
    };
    let Some(pages) = pages else {
        return STATUS_BUFFER_TOO_SMALL;
    };
    let Ok(bytes) = u32::try_from(list_bytes(pages)) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: `list_size` is a writable `u32` pointer per `CalculateScatterGatherList`'s contract.
    unsafe { list_size.write(bytes) };
    if !map_registers.is_null() {
        // SAFETY: non-null `map_registers` is a writable `u32` pointer per `CalculateScatterGatherList`'s contract.
        unsafe { map_registers.write(pages) };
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
    let offset = if length == 0 {
        0
    } else {
        // SAFETY: `mdl` is a live MDL chain per `BuildScatterGatherList`'s contract.
        let Some(off) = (unsafe { va_to_mdl_offset(mdl, current_va) }) else {
            return STATUS_BUFFER_TOO_SMALL;
        };
        off
    };
    // SAFETY: all arguments satisfy `BuildScatterGatherListEx`'s contract per the driver call.
    unsafe {
        BuildScatterGatherListEx(
            adapter,
            device,
            core::ptr::null_mut(),
            mdl,
            offset,
            length,
            0,
            Some(routine),
            context,
            write_to_device,
            buffer,
            buffer_length,
            core::ptr::null(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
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
    let offset = if length == 0 {
        0
    } else {
        // SAFETY: `mdl` is a live MDL chain per `GetScatterGatherList`'s contract.
        let Some(off) = (unsafe { va_to_mdl_offset(mdl, current_va) }) else {
            return STATUS_BUFFER_TOO_SMALL;
        };
        off
    };
    // SAFETY: all arguments satisfy `GetScatterGatherListEx`'s contract per the driver call.
    unsafe {
        GetScatterGatherListEx(
            adapter,
            device,
            core::ptr::null_mut(),
            mdl,
            offset,
            length,
            0,
            Some(routine),
            context,
            write_to_device,
            core::ptr::null(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    }
}

/// NK's record of a list a driver passed back.
///
/// # Safety
/// `list` came from `build`.
unsafe fn record_of(list: *mut SCATTER_GATHER_LIST) -> *mut Record {
    // SAFETY: `list` is a `SCATTER_GATHER_LIST` built by `build`, whose `Reserved` holds NK's `Record` pointer.
    let record = unsafe { (*list).Reserved } as *mut Record;
    // SAFETY: non-null `record` points to NK's `Record` written by `build`.
    if record.is_null() || unsafe { (*record).magic } != RECORD_MAGIC {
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
    // SAFETY: `list` came from `build` per `PutScatterGatherList`'s contract.
    let record = unsafe { record_of(list) };
    // SAFETY: `record` is a live NK `Record` validated by `record_of`.
    let rec = unsafe { record.read() };
    if rec.iommu_domain != 0 && rec.iommu_pages != 0 {
        // Unmap IOVA, synchronously flush IOTLB, and sync underlying physical
        // pages if the device wrote to RAM (`write_to_device == 0`).
        let _ = super::iommu::unmap_range(
            super::iommu::DomainId(rec.iommu_domain),
            rec.iommu_iova,
            rec.iommu_pages as usize,
            write_to_device == 0,
        );
    } else if write_to_device == 0 {
        // Invalidate caches for every run (both direct and bounced) before
        // copying bounce pages back to caller memory.
        // SAFETY: `list` is a live `SCATTER_GATHER_LIST` built by `build`.
        let count = unsafe { (*list).NumberOfElements } as usize;
        let elements = list
            .wrapping_byte_add(core::mem::offset_of!(SCATTER_GATHER_LIST, Elements))
            .cast::<SCATTER_GATHER_ELEMENT>();
        for i in 0..count {
            let elem_slot = elements.wrapping_add(i);
            // SAFETY: `i < count`, so `elem_slot` is an initialized element of `list`.
            let elem = unsafe { elem_slot.read() };
            dma_cache_sync(elem.Address.cast_unsigned(), elem.Length, false);
        }
    }
    // SAFETY: `record` holds `rec.bounces` bounce entries written by `build`.
    unsafe { unbounce(record, rec.bounces, write_to_device == 0) };
    // SAFETY: `record` is exclusively owned by `PutScatterGatherList`; clearing `magic` prevents double free.
    unsafe { (*record).magic = 0 };
    // SAFETY: `rec.allocated` is null or was allocated in `GetScatterGatherList`/`GetScatterGatherListEx`.
    drop(unsafe { pool::PoolBlock::adopt(rec.allocated) });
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
    // SAFETY: `list` came from `build` per `BuildMdlFromScatterGatherList`'s contract.
    let record = unsafe { record_of(list) };
    // SAFETY: `record` is a live NK `Record` validated by `record_of`.
    if unsafe { (*record).bounces } == 0 {
        // SAFETY: `target` is a non-null writable `*mut MDL` slot per the driver call.
        unsafe { target.write(original) };
        return STATUS_SUCCESS;
    }
    // SAFETY: `list` is a live `SCATTER_GATHER_LIST` built by `build`.
    let count = unsafe { (*list).NumberOfElements } as usize;
    let elements = list
        .wrapping_byte_add(core::mem::offset_of!(SCATTER_GATHER_LIST, Elements))
        .cast::<SCATTER_GATHER_ELEMENT>();
    let mut total_bytes: u32 = 0;
    let mut total_pages: usize = 0;
    for i in 0..count {
        let elem_slot = elements.wrapping_add(i);
        // SAFETY: `i < count`, so `elem_slot` is an initialized element of `list`.
        let elem = unsafe { elem_slot.read() };
        let Some(next_total) = total_bytes.checked_add(elem.Length) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        total_bytes = next_total;
        if elem.Length != 0 {
            let off = (elem.Address.cast_unsigned() & (PAGE - 1)) as u32;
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
    let Ok(raw_block) = pool::PoolBlock::try_alloc_zeroed(mdl_bytes, TAG_LIST) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let raw = raw_block.into_raw();
    let new_mdl = raw.cast::<MDL>();
    let (first_off, start_va) = if count > 0 {
        // SAFETY: `count > 0`, so element 0 of `list` is initialized.
        let first_pa = unsafe { elements.read() }.Address.cast_unsigned();
        (
            (first_pa & (PAGE - 1)) as u32,
            memory::phys_to_virt(memory::Pa::new(first_pa & !(PAGE - 1))).cast::<c_void>(),
        )
    } else {
        (0, core::ptr::null_mut())
    };
    // Leave `MappedSystemVa` unset and mark `MDL_PARTIAL` (not
    // `MDL_SOURCE_IS_NONPAGED_POOL` or `MDL_MAPPED_TO_SYSTEM_VA`, since
    // non-adjacent bounce frames are not contiguous in the direct map, and
    // not `MDL_PAGES_LOCKED`, since bounce frames are owned by `list` and
    // drivers free `target` via `IoFreeMdl` without `MmUnlockPages`).
    // Callers map all PFNs contiguously via `MmMapLockedPagesSpecifyCache`
    // (including `MmGetSystemAddressForMdlSafe`), and `IoFreeMdl` unmaps
    // any `MDL_PARTIAL_HAS_BEEN_MAPPED` system VA on free.
    // SAFETY: `new_mdl` is a freshly allocated `mdl_bytes`-byte pool block sized for `MDL` plus PFNs.
    unsafe {
        new_mdl.write(MDL {
            Next: core::ptr::null_mut(),
            Size: mdl_size,
            MdlFlags: MDL_PARTIAL,
            AllocationProcessorNumber: 0,
            Reserved: 0,
            Process: core::ptr::null_mut(),
            MappedSystemVa: core::ptr::null_mut(),
            StartVa: start_va,
            ByteCount: total_bytes,
            ByteOffset: first_off,
        });
    }
    let pfns = new_mdl.wrapping_add(1).cast::<u64>();
    let mut pfn_idx = 0usize;
    for i in 0..count {
        let elem_slot = elements.wrapping_add(i);
        // SAFETY: `i < count`, so `elem_slot` is an initialized element of `list`.
        let elem = unsafe { elem_slot.read() };
        if elem.Length == 0 {
            continue;
        }
        let base_pfn = elem.Address.cast_unsigned() / PAGE;
        let off = (elem.Address.cast_unsigned() & (PAGE - 1)) as u32;
        let n = dma::span(off, elem.Length) as usize;
        for j in 0..n {
            let pfn_slot = pfns.wrapping_add(pfn_idx);
            // SAFETY: `pfn_idx < total_pages`, so `pfn_slot` lies within the `new_mdl` PFN array.
            unsafe { pfn_slot.write(base_pfn + j as u64) };
            pfn_idx += 1;
        }
    }
    // SAFETY: `target` is a non-null writable `*mut MDL` slot per the driver call.
    unsafe { target.write(new_mdl) };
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
    if block.is_null() {
        crate::debug::bugcheck(format_args!(
            "a transfer needs map register {page}, which {base:p} does not have"
        ));
    }
    // SAFETY: `base` is a live opaque NK-private `Registers` block per `register`'s contract.
    let regs = unsafe { &*block };
    if regs.magic != REGISTERS_MAGIC || !regs.bounce || page >= regs.slots.len() {
        crate::debug::bugcheck(format_args!(
            "a transfer needs map register {page}, which {base:p} does not have"
        ));
    }
    regs.slots[page].bounce.pa().raw()
}

/// Assign (or reuse) a bounce frame in `base` for original page `pa_page`
/// (`MapTransfer` on offset or chained MDLs).
///
/// # Safety
/// `base` is a live map-register pointer from [`MapRegisters`].
unsafe fn register_for_pa(base: *mut c_void, pa_page: u64) -> u64 {
    let block = base.cast::<Registers>();
    if block.is_null() {
        crate::debug::bugcheck(format_args!(
            "MapTransfer: {base:p} has no bounce map registers"
        ));
    }
    // SAFETY: `base` is a live opaque NK-private `Registers` block exclusively owned by the current transfer.
    let regs = unsafe { &mut *block };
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

/// Look up and release the bounce frame assigned to `pa_page` in `base`
/// (`FlushAdapterBuffers`).
///
/// # Safety
/// `base` is a live map-register pointer from [`MapRegisters`].
unsafe fn take_register_for_pa(base: *mut c_void, pa_page: u64) -> Option<u64> {
    let block = base.cast::<Registers>();
    if block.is_null() {
        return None;
    }
    // SAFETY: `base` is a live opaque NK-private `Registers` block exclusively owned by the current transfer.
    let regs = unsafe { &mut *block };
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
    // SAFETY: `adapter` is a live `DMA_ADAPTER` per `run_channel_waiter`'s contract.
    let own = unsafe { own(adapter) };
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
            let external_released = REGISTER_RELEASE_EPOCH.load(Ordering::Acquire) != global_epoch;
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
        // SAFETY: `current.routine` is a valid driver `DRIVER_CONTROL` callback taking these 4 arguments.
        let raw_action = unsafe {
            execute(
                current.routine as *const () as usize,
                [current.device, current.irp, base as usize, current.context],
            )
        };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "IO_ALLOCATION_ACTION is returned in the low 32 bits of the ABI return register"
        )]
        let action = raw_action as u32;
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
    // SAFETY: `adapter` is a live `DMA_ADAPTER` per the driver call.
    let own = unsafe { own(adapter) };
    if number_of_map_registers > own.limits.map_registers {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    // SAFETY: `device` is null or a live `DEVICE_OBJECT` per the driver call.
    let irp = unsafe { current_irp(device) };
    let waiter = ChannelWaiter {
        device: device.addr(),
        irp,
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
                    // SAFETY: `adapter` is live and `next_lease` owns the busy channel.
                    unsafe { run_channel_waiter(adapter, w, next_lease, None) };
                }
            }
            return STATUS_SUCCESS;
        }
    };
    let Some(regs) = MapRegisters::alloc(&own.limits, number_of_map_registers) else {
        if let Some((w, next_lease)) = release_channel_lease(own, lease) {
            // SAFETY: `adapter` is live and `next_lease` owns the busy channel.
            unsafe { run_channel_waiter(adapter, w, next_lease, None) };
        }
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: `adapter` is live and `lease` owns the busy channel.
    unsafe { run_channel_waiter(adapter, waiter, lease, Some(regs)) };
    STATUS_SUCCESS
}

/// `FreeAdapterChannel`: free the map registers of an allocation whose
/// execution routine kept the adapter, and start the next queued waiter if any.
///
/// # Safety
/// Called by a driver through its adapter's table, with this
/// operation's arguments.
unsafe extern "C" fn FreeAdapterChannel(adapter: *mut DMA_ADAPTER) {
    // SAFETY: `adapter` is a live `DMA_ADAPTER` per the driver call.
    let adapter_own = unsafe { own(adapter) };
    let (kept, next) = {
        let mut st = adapter_own.channel.lock();
        let kept = st.kept.take();
        let next = st.queue.free_channel();
        (kept, next)
    };
    let had_kept = kept.is_some();
    drop(kept);
    if let Some((waiter, lease)) = next {
        // SAFETY: `adapter` is live and `lease` owns the busy channel.
        unsafe { run_channel_waiter(adapter, waiter, lease, None) };
    } else if had_kept {
        // If a waiter arrived and parked while dropping `kept` was
        // releasing bounce frames, wake it now.
        let retry = adapter_own.channel.lock().queue.on_resources_released();
        if let Some((waiter, lease)) = retry {
            // SAFETY: `adapter` is live and `lease` owns the busy channel.
            unsafe { run_channel_waiter(adapter, waiter, lease, None) };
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
    // SAFETY: `base` is an unfreed `MapRegisterBase` handed out by `MapRegisters::into_raw`.
    drop(unsafe { MapRegisters::from_raw(base) });
    if !adapter.is_null() {
        // SAFETY: non-null `adapter` is a live `DMA_ADAPTER` per the driver call.
        let next = unsafe { own(adapter) }
            .channel
            .lock()
            .queue
            .on_resources_released();
        if let Some((waiter, lease)) = next {
            // SAFETY: `adapter` is live and `lease` owns the busy channel.
            unsafe { run_channel_waiter(adapter, waiter, lease, None) };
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
    // SAFETY: `adapter` is a live `DMA_ADAPTER` per the driver call.
    let adapter_own = unsafe { own(adapter) };
    let highest = adapter_own.limits.highest();
    // SAFETY: `length` is readable/writable per `MapTransfer`'s contract.
    let req_len = unsafe { length.read() };
    let domain = adapter_own.active_domain();
    let mut phys_pages: alloc::vec::Vec<memory::Pa> = alloc::vec::Vec::new();
    let mut first_off: Option<u64> = None;
    let mut prev_ended_at_page = true;
    let mut iommu_total = 0u32;
    let mut iommu_oom = false;
    let mut first = None;
    let (mut run, mut next) = (0u32, 0u64);
    let mut scan = |pa: u64, len: u32| {
        if domain.is_some() {
            let page_off = pa & (PAGE - 1);
            // `MapTransfer` returns a single contiguous run: stop at the first
            // chained-MDL break that does not abut a page boundary.
            if first_off.is_some() && (!prev_ended_at_page || page_off != 0) {
                return false;
            }
            if phys_pages.try_reserve(1).is_err() {
                iommu_oom = true;
                return false;
            }
            dma_cache_sync(pa, len, write_to_device != 0);
            if first_off.is_none() {
                first_off = Some(page_off);
            }
            prev_ended_at_page = page_off + u64::from(len) == PAGE;
            phys_pages.push(memory::Pa::new(pa & !(PAGE - 1)));
            iommu_total = iommu_total.saturating_add(len);
            return true;
        }
        let reachable = dma::reachable(pa, len, highest);
        if first.is_none() {
            first = Some((pa, len, reachable));
        } else if !reachable || pa != next {
            return false;
        }
        (run, next) = (run + len, pa + u64::from(len));
        reachable
    };
    // SAFETY: `mdl` is a live MDL chain per `MapTransfer`'s contract.
    let _ = unsafe { walk(mdl, current_va, req_len, &mut scan) };
    let (bus_addr, mapped_len) = if let Some(dom) = domain {
        if iommu_oom || phys_pages.is_empty() {
            (0, 0)
        } else if let Some(base_iova) =
            super::iommu::map_pages(dom, &phys_pages, highest, true, write_to_device == 0)
        {
            let entry = IommuTransferMap {
                base: base.addr() as u64,
                mdl: mdl.addr() as u64,
                offset: current_va.addr() as u64,
                length: iommu_total,
                iova: base_iova,
                pages: phys_pages.len(),
                domain: dom,
            };
            let pushed = {
                let mut st = adapter_own.iommu.lock();
                st.transfer_maps.try_reserve(1).is_ok() && st.transfer_maps.try_push(entry).is_ok()
            };
            if !pushed {
                super::iommu::unmap_range(dom, base_iova, phys_pages.len(), false);
                (0, 0)
            } else {
                (base_iova + first_off.unwrap_or(0), iommu_total)
            }
        } else {
            (0, 0)
        }
    } else {
        let Some((pa, len, reachable)) = first else {
            return 0;
        };
        if reachable {
            dma_cache_sync(pa, run, write_to_device != 0);
            (pa, run)
        } else {
            // SAFETY: `base` is a live `MapRegisterBase` per `MapTransfer`'s contract.
            let bounce = unsafe { register_for_pa(base, pa & !(PAGE - 1)) } + pa % PAGE;
            if write_to_device != 0 {
                // SAFETY: `pa` is a locked MDL page and `bounce` is a bounce frame, valid for `len` bytes.
                unsafe { copy(pa, bounce, len, true) };
            }
            dma_cache_sync(bounce, len, write_to_device != 0);
            (bounce, len)
        }
    };
    // SAFETY: `length` is writable per `MapTransfer`'s contract.
    unsafe { length.write(mapped_len) };
    bus_addr as i64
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
    // SAFETY: `adapter` is a live `DMA_ADAPTER` per the driver call.
    let adapter_own = unsafe { own(adapter) };
    let mapped = adapter_own.iommu.lock().take_transfer(
        base.addr() as u64,
        mdl.addr() as u64,
        current_va.addr() as u64,
        length,
    );
    if let Some(m) = mapped {
        let _ = super::iommu::unmap_range(m.domain, m.iova, m.pages, write_to_device == 0);
        return 1;
    }
    let highest = adapter_own.limits.highest();
    let mut visitor = |pa: u64, len: u32| {
        if !dma::reachable(pa, len, highest) {
            // SAFETY: `base` is a live `MapRegisterBase` per `FlushAdapterBuffers`'s contract.
            if let Some(bounce_page) = unsafe { take_register_for_pa(base, pa & !(PAGE - 1)) }
                && write_to_device == 0
            {
                let bounce = bounce_page + pa % PAGE;
                dma_cache_sync(bounce, len, false);
                // SAFETY: `pa` is a locked MDL page and `bounce` is its bounce frame, valid for `len` bytes.
                unsafe { copy(pa, bounce, len, false) };
            }
        } else if write_to_device == 0 {
            dma_cache_sync(pa, len, false);
        }
        true
    };
    // SAFETY: `mdl` is a live MDL chain per `FlushAdapterBuffers`'s contract.
    unsafe { walk(mdl, current_va, length, &mut visitor) };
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
    let version_slot = transfer_info
        .wrapping_byte_add(core::mem::offset_of!(DMA_TRANSFER_INFO, Version))
        .cast::<u32>();
    // SAFETY: `transfer_info` is non-null and its `Version` field is readable per the WDM contract.
    let version = unsafe { version_slot.read() };
    if !matches!(
        version,
        DMA_TRANSFER_INFO_VERSION1 | DMA_TRANSFER_INFO_VERSION2
    ) {
        return STATUS_NOT_SUPPORTED;
    }
    let pages = if mdl.is_null() {
        Some(dma::span((offset & (PAGE - 1)) as u32, length))
    } else {
        // SAFETY: non-null `mdl` is a live MDL chain per `GetDmaTransferInfo`'s contract.
        unsafe { pages_of_offset(mdl, offset, length) }
    };
    let Some(pages) = pages else {
        return STATUS_BUFFER_TOO_SMALL;
    };
    let Ok(bytes) = u32::try_from(list_bytes(pages)) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let write_u32 = |field_offset: usize, value: u32| {
        let slot = transfer_info.wrapping_byte_add(field_offset).cast::<u32>();
        // SAFETY: `field_offset` is a `u32` field within `transfer_info`'s validated version layout.
        unsafe { slot.write(value) };
    };
    write_u32(
        core::mem::offset_of!(DMA_TRANSFER_INFO, MapRegisterCount),
        pages,
    );
    write_u32(
        core::mem::offset_of!(DMA_TRANSFER_INFO, ScatterGatherElementCount),
        pages,
    );
    write_u32(
        core::mem::offset_of!(DMA_TRANSFER_INFO, ScatterGatherListSize),
        bytes,
    );
    if version == DMA_TRANSFER_INFO_VERSION2 {
        write_u32(
            core::mem::offset_of!(DMA_TRANSFER_INFO, LogicalPageCount),
            pages,
        );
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
    // SAFETY: `dma_transfer_context` points to at least `TRANSFER_CTX_BYTES` writable bytes per contract.
    unsafe {
        dma_transfer_context
            .cast::<u8>()
            .write_bytes(0, TRANSFER_CTX_BYTES);
    }
    // SAFETY: `dma_transfer_context` has at least 4 writable bytes for the context magic word.
    unsafe { dma_transfer_context.cast::<u32>().write(TRANSFER_CTX_MAGIC) };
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
        // SAFETY: arguments satisfy `AllocateAdapterChannel`'s WDM contract.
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
    // SAFETY: `adapter` is a live `DMA_ADAPTER` per the driver call.
    let own = unsafe { own(adapter) };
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
            // SAFETY: `adapter` is live and `next_lease` owns the busy channel.
            unsafe { run_channel_waiter(adapter, w, next_lease, None) };
        }
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let raw = regs.as_raw();
    {
        let mut st = own.channel.lock();
        st.kept = Some(regs);
    }
    // SAFETY: `map_register_base` is non-null and writable per `AllocateAdapterChannelEx`'s contract.
    unsafe { map_register_base.write(raw) };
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
    // SAFETY: `length` is non-null and readable per `MapTransferEx`'s contract.
    let req_len = unsafe { length.read() };
    // SAFETY: `mdl` is a non-null live MDL chain per `MapTransferEx`'s contract.
    let Some(pages) = (unsafe { pages_of_offset(mdl, offset, req_len) }) else {
        return STATUS_BUFFER_TOO_SMALL;
    };
    let min_bytes =
        size_of::<SCATTER_GATHER_LIST>() + pages as usize * size_of::<SCATTER_GATHER_ELEMENT>();
    if (sgl_length as usize) < min_bytes {
        return STATUS_BUFFER_TOO_SMALL;
    }
    // SAFETY: `adapter` is a live `DMA_ADAPTER` per the driver call.
    let adapter_own = unsafe { own(adapter) };
    let highest = adapter_own.limits.highest();
    let elements = sgl
        .wrapping_byte_add(core::mem::offset_of!(SCATTER_GATHER_LIST, Elements))
        .cast::<SCATTER_GATHER_ELEMENT>();
    let mut count = 0u32;
    let mut emit = |run: dma::Run| {
        let elem_slot = elements.wrapping_add(count as usize);
        // SAFETY: `count < pages` and `sgl_length >= min_bytes`, so `elem_slot` lies in `sgl`.
        unsafe {
            elem_slot.write(SCATTER_GATHER_ELEMENT {
                Address: run.address as i64,
                Length: run.length,
                Reserved: 0,
            });
        }
        count += 1;
    };
    let domain = adapter_own.active_domain();
    let mut phys_pages: alloc::vec::Vec<memory::Pa> = alloc::vec::Vec::new();
    let mut iommu_pieces: alloc::vec::Vec<(u64, u32)> = alloc::vec::Vec::new();
    if domain.is_some()
        && (phys_pages.try_reserve(pages as usize).is_err()
            || iommu_pieces.try_reserve(pages as usize).is_err())
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let mut runs = Runs::new();
    let mut page_idx = 0usize;
    let mut err = STATUS_SUCCESS;
    let mut visitor = |pa: u64, len: u32| {
        if domain.is_some() {
            dma_cache_sync(pa, len, write_to_device != 0);
            phys_pages.push(memory::Pa::new(pa & !(PAGE - 1)));
            iommu_pieces.push((pa & (PAGE - 1), len));
            return true;
        }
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
        // SAFETY: `map_register_base` is a non-null live `MapRegisterBase` per `MapTransferEx`'s contract.
        let bounce = unsafe { register(map_register_base, idx) } + pa % PAGE;
        if write_to_device != 0 {
            // SAFETY: `pa` is a locked MDL page and `bounce` is its bounce frame, valid for `len` bytes.
            unsafe { copy(pa, bounce, len, true) };
        }
        dma_cache_sync(bounce, len, write_to_device != 0);
        runs.add(bounce, len, true).map(&mut emit);
        true
    };
    // SAFETY: `mdl` is a live MDL chain per `MapTransferEx`'s contract.
    let whole = unsafe { walk_offset(mdl, offset, req_len, &mut visitor) };
    if !whole {
        return if err != STATUS_SUCCESS {
            err
        } else {
            STATUS_BUFFER_TOO_SMALL
        };
    }
    if let Some(dom) = domain {
        if !phys_pages.is_empty() {
            let Some(base_iova) =
                super::iommu::map_pages(dom, &phys_pages, highest, true, write_to_device == 0)
            else {
                return STATUS_INSUFFICIENT_RESOURCES;
            };
            let entry = IommuTransferMap {
                base: map_register_base.addr() as u64,
                mdl: mdl.addr() as u64,
                offset,
                length: req_len,
                iova: base_iova,
                pages: phys_pages.len(),
                domain: dom,
            };
            let pushed = {
                let mut st = adapter_own.iommu.lock();
                st.transfer_maps.try_reserve(1).is_ok() && st.transfer_maps.try_push(entry).is_ok()
            };
            if !pushed {
                super::iommu::unmap_range(dom, base_iova, phys_pages.len(), false);
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            let mut iommu_runs = Runs::new();
            for (idx, &(page_off, seg_len)) in iommu_pieces.iter().enumerate() {
                let seg_iova = base_iova + (idx as u64) * PAGE + page_off;
                iommu_runs.add(seg_iova, seg_len, false).map(&mut emit);
            }
            iommu_runs.finish().map(&mut emit);
        }
    } else {
        runs.finish().map(&mut emit);
    }
    // SAFETY: `sgl` is non-null and writable for `min_bytes`; `Elements` is zero-sized so writing the header preserves elements.
    unsafe {
        sgl.write(SCATTER_GATHER_LIST {
            NumberOfElements: count,
            Reserved: 0,
            Elements: [],
        });
    }
    // SAFETY: `length` is non-null and writable per `MapTransferEx`'s contract.
    unsafe { length.write(req_len) };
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
    // SAFETY: `mdl` is a live MDL chain per `GetScatterGatherListEx`'s contract.
    let Some(pages) = (unsafe { pages_of_offset(mdl, offset, length) }) else {
        return STATUS_BUFFER_TOO_SMALL;
    };
    let bytes = list_bytes(pages);
    let Ok(mut buffer_owner) = pool::PoolBlock::try_alloc(bytes, TAG_LIST) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let buffer = buffer_owner.as_mut_ptr();
    // SAFETY: `adapter` and `mdl` are live per the driver call, and `buffer` is a freshly allocated `bytes`-byte pool block.
    let built = unsafe {
        build_offset(
            adapter,
            mdl,
            offset,
            length,
            write_to_device != 0,
            buffer,
            bytes,
            true,
        )
    };
    match built {
        Ok(list) => {
            let _ = buffer_owner.into_raw();
            if !sgl_out.is_null() {
                // SAFETY: non-null `sgl_out` is writable per `GetScatterGatherListEx`'s contract.
                unsafe { sgl_out.write(list) };
            }
            if let Some(routine) = execution_routine {
                // SAFETY: `device` is null or a live `DEVICE_OBJECT` per the driver call.
                let irp = unsafe { current_irp(device) };
                // SAFETY: `routine` is the driver's `DRIVER_LIST_CONTROL` callback taking these 4 arguments.
                unsafe {
                    execute(
                        routine as *const () as usize,
                        [device as usize, irp, list as usize, context as usize],
                    );
                }
            }
            STATUS_SUCCESS
        }
        Err(status) => {
            drop(buffer_owner);
            status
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
    // SAFETY: `adapter`, `mdl`, and `buffer` satisfy `build_offset`'s contract per the driver call.
    let built = unsafe {
        build_offset(
            adapter,
            mdl,
            offset,
            length,
            write_to_device != 0,
            buffer.cast(),
            buffer_length as usize,
            false,
        )
    };
    match built {
        Ok(list) => {
            if !sgl_out.is_null() {
                // SAFETY: non-null `sgl_out` is writable per `BuildScatterGatherListEx`'s contract.
                unsafe { sgl_out.write(list) };
            }
            if let Some(routine) = execution_routine {
                // SAFETY: `device` is null or a live `DEVICE_OBJECT` per the driver call.
                let irp = unsafe { current_irp(device) };
                // SAFETY: `routine` is the driver's `DRIVER_LIST_CONTROL` callback taking these 4 arguments.
                unsafe {
                    execute(
                        routine as *const () as usize,
                        [device as usize, irp, list as usize, context as usize],
                    );
                }
            }
            STATUS_SUCCESS
        }
        Err(status) => status,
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
    // SAFETY: `adapter` is a live `DMA_ADAPTER` per the driver call.
    let adapter_own = unsafe { own(adapter) };
    let mapped = adapter_own.iommu.lock().take_transfer(
        base.addr() as u64,
        mdl.addr() as u64,
        offset,
        length,
    );
    if let Some(m) = mapped {
        let _ = super::iommu::unmap_range(m.domain, m.iova, m.pages, write_to_device == 0);
        return STATUS_SUCCESS;
    }
    let highest = adapter_own.limits.highest();
    if write_to_device == 0 {
        let mut page_idx = 0usize;
        let mut visitor = |pa: u64, len: u32| {
            let idx = page_idx;
            page_idx += 1;
            if !dma::reachable(pa, len, highest) {
                if !base.is_null() {
                    // SAFETY: `base` is a non-null live `MapRegisterBase` per `FlushAdapterBuffersEx`'s contract.
                    let bounce = unsafe { register(base, idx) } + pa % PAGE;
                    dma_cache_sync(bounce, len, false);
                    // SAFETY: `pa` is a locked MDL page and `bounce` is its bounce frame, valid for `len` bytes.
                    unsafe { copy(pa, bounce, len, false) };
                }
            } else {
                dma_cache_sync(pa, len, false);
            }
            true
        };
        // SAFETY: `mdl` is a non-null live MDL chain per `FlushAdapterBuffersEx`'s contract.
        unsafe { walk_offset(mdl, offset, length, &mut visitor) };
    }
    STATUS_SUCCESS
}

/// `FreeAdapterObject`: DMA v3 release of a kept adapter channel.
///
/// # Safety
/// Called by a driver through its adapter's table.
unsafe extern "C" fn FreeAdapterObject(adapter: *mut DMA_ADAPTER, allocation_action: u32) {
    match allocation_action {
        DEALLOCATE_OBJECT => {
            // SAFETY: `adapter` is a live `DMA_ADAPTER` per `FreeAdapterObject`'s contract.
            unsafe { FreeAdapterChannel(adapter) };
        }
        DEALLOCATE_OBJECT_KEEP_REGISTERS => {
            let next = {
                // SAFETY: `adapter` is a live `DMA_ADAPTER` per `FreeAdapterObject`'s contract.
                let mut st = unsafe { own(adapter) }.channel.lock();
                if let Some(regs) = st.kept.take() {
                    let _ = regs.into_raw();
                }
                st.queue.free_channel()
            };
            if let Some((waiter, lease)) = next {
                // SAFETY: `adapter` is live and `lease` owns the busy channel.
                unsafe { run_channel_waiter(adapter, waiter, lease, None) };
            }
        }
        _ => {}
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

/// `GetDmaDomain`: return an opaque handle to `adapter`'s current IOMMU domain
/// (or null if no IOMMU domain is active on `adapter`).
///
/// # Safety
/// Called by a driver through its adapter's table.
unsafe extern "C" fn GetDmaDomain(adapter: *mut DMA_ADAPTER) -> PIOMMU_DMA_DOMAIN {
    if adapter.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `adapter` is a live `DMA_ADAPTER` per the driver call.
    let Some(dom) = unsafe { own(adapter) }.active_domain() else {
        return core::ptr::null_mut();
    };
    dom.to_handle_addr() as PIOMMU_DMA_DOMAIN
}

/// `JoinDmaDomain`: attach `adapter`'s PCI device to `domain_handle` and make
/// it the active domain for subsequent DMA operations on `adapter`.
///
/// # Safety
/// Called by a driver through its adapter's table.
unsafe extern "C" fn JoinDmaDomain(
    adapter: *mut DMA_ADAPTER,
    domain_handle: PIOMMU_DMA_DOMAIN,
) -> NTSTATUS {
    if adapter.is_null() || domain_handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(new_dom) = super::iommu::lookup_handle(domain_handle.addr()) else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: `adapter` is a live `DMA_ADAPTER` per the driver call.
    let adapter_own = unsafe { own(adapter) };
    let mut st = adapter_own.iommu.lock();
    if let Some(bdf) = adapter_own.bdf
        && !super::iommu::attach_bdf(new_dom, bdf)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    st.current = Some(new_dom);
    STATUS_SUCCESS
}

/// `LeaveDmaDomain`: leave any externally joined domain and restore `adapter`
/// to its default per-device domain (or detach if it has none).
///
/// # Safety
/// Called by a driver through its adapter's table.
unsafe extern "C" fn LeaveDmaDomain(adapter: *mut DMA_ADAPTER) -> NTSTATUS {
    if adapter.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `adapter` is a live `DMA_ADAPTER` per the driver call.
    let adapter_own = unsafe { own(adapter) };
    let mut st = adapter_own.iommu.lock();
    let default_dom = st.default_owned;
    let cur_dom = st.current;
    if let Some(bdf) = adapter_own.bdf {
        match default_dom {
            Some(dom) => {
                if !super::iommu::attach_bdf(dom, bdf) {
                    return STATUS_INSUFFICIENT_RESOURCES;
                }
            }
            None => {
                if let Some(cur) = cur_dom {
                    let _ = super::iommu::detach_bdf_from(cur, bdf);
                }
            }
        }
    }
    st.current = default_dom;
    STATUS_SUCCESS
}

/// `AllocateDomainCommonBuffer`: allocate contiguous DMA memory mapped into an
/// explicit `domain_handle` (WDK 9-parameter `PALLOCATE_DOMAIN_COMMON_BUFFER`
/// returning `NTSTATUS` and writing `*virtual_address`).
///
/// # Safety
/// Called by a driver through its adapter's table.
#[allow(clippy::too_many_arguments, reason = "the operation's signature")]
unsafe extern "C" fn AllocateDomainCommonBuffer(
    adapter: *mut DMA_ADAPTER,
    domain_handle: PIOMMU_DMA_DOMAIN,
    maximum_address: *const i64,
    length: u32,
    _flags: u32,
    cache_type: *const u32,
    _preferred_node: u32,
    logical_address: *mut i64,
    virtual_address: *mut *mut c_void,
) -> NTSTATUS {
    if adapter.is_null()
        || domain_handle.is_null()
        || logical_address.is_null()
        || virtual_address.is_null()
    {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(dom) = super::iommu::lookup_handle(domain_handle.addr()) else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: arguments satisfy `common_buffer`'s contract per the driver call.
    let va = unsafe {
        common_buffer(
            adapter,
            core::ptr::null(),
            maximum_address,
            length,
            cache_type,
            logical_address,
            Some(dom),
        )
    };
    if va.is_null() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    // SAFETY: `virtual_address` is non-null and writable per `PALLOCATE_DOMAIN_COMMON_BUFFER` contract.
    unsafe { virtual_address.write(va) };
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

const _: () = assert!(size_of::<DMA_OPERATIONS>() <= u32::MAX as usize);
#[expect(
    clippy::cast_possible_truncation,
    reason = "size_of::<DMA_OPERATIONS>() is a small compile-time struct size (asserted <= u32::MAX)"
)]
const OPERATIONS_SIZE: u32 = size_of::<DMA_OPERATIONS>() as u32;

static OPERATIONS: Operations = Operations(DMA_OPERATIONS {
    Size: OPERATIONS_SIZE,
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
    AllocateDomainCommonBuffer: AllocateDomainCommonBuffer as *const (),
    FlushDmaBuffer: FlushDmaBuffer as *const (),
    JoinDmaDomain: JoinDmaDomain as *const (),
    LeaveDmaDomain: LeaveDmaDomain as *const (),
    GetDmaDomain: GetDmaDomain as *const (),
    AllocateCommonBufferWithBounds: AllocateCommonBufferWithBounds as *const (),
    AllocateCommonBufferVector: absent::AllocateCommonBufferVector as *const (),
    GetCommonBufferFromVectorByIndex: absent::GetCommonBufferFromVectorByIndex as *const (),
    FreeCommonBufferFromVector: absent::FreeCommonBufferFromVector as *const (),
    FreeCommonBufferVector: absent::FreeCommonBufferVector as *const (),
});

// ---- DMA_IOMMU_INTERFACE v1 (`IoGetIommuInterface`) -------------------------

enum MdlDomainOp {
    MapLogical {
        logical_address: u64,
        permissions: u32,
    },
    MapIdentity {
        permissions: u32,
    },
    UnmapIdentity,
}

/// Shared MDL walk & domain operation for `MapLogicalRange`,
/// `MapIdentityRange`, and `UnmapIdentityRange`.
///
/// # Safety
/// Non-null `mdl` points to a live MDL chain with populated PFNs.
unsafe fn iommu_mdl_op(domain: PIOMMU_DMA_DOMAIN, mdl: *mut MDL, op: MdlDomainOp) -> NTSTATUS {
    let Some(dom) = super::iommu::lookup_handle(domain.addr()) else {
        return STATUS_INVALID_PARAMETER;
    };
    if mdl.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // Sum byte length across the full chained MDL and require page-aligned whole pages.
    let mut total_bytes = 0u32;
    let mut cur = mdl;
    while !cur.is_null() {
        // SAFETY: `cur` is a live MDL link in the caller's MDL chain.
        let hdr = unsafe { cur.read() };
        if hdr.ByteOffset != 0 || (hdr.ByteCount as usize) % PAGE_SIZE != 0 {
            return STATUS_INVALID_PARAMETER;
        }
        let Some(next_total) = total_bytes.checked_add(hdr.ByteCount) else {
            return STATUS_INVALID_PARAMETER;
        };
        total_bytes = next_total;
        cur = hdr.Next;
    }
    if total_bytes == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let mut pages = alloc::vec::Vec::new();
    let mut collect = |pa: u64, _len: u32| {
        if pages.try_reserve(1).is_err() {
            return false;
        }
        pages.push(memory::Pa::new(pa & !(PAGE - 1)));
        true
    };
    // SAFETY: `mdl` is a live MDL chain per caller contract.
    if !unsafe { walk_offset(mdl, 0, total_bytes, &mut collect) } {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    match op {
        MdlDomainOp::MapLogical {
            logical_address,
            permissions,
        } => {
            let read = (permissions & 1) != 0;
            let write = (permissions & 2) != 0;
            if !read && !write {
                return STATUS_INVALID_PARAMETER;
            }
            match super::iommu::map_explicit_pages(dom, logical_address, &pages, read, write) {
                Ok(()) => STATUS_SUCCESS,
                Err(nk_hal::iommu::IommuMapError::OutOfMemory) => STATUS_INSUFFICIENT_RESOURCES,
                Err(_) => STATUS_INVALID_PARAMETER,
            }
        }
        MdlDomainOp::MapIdentity { permissions } => {
            let read = (permissions & 1) != 0;
            let write = (permissions & 2) != 0;
            if !read && !write {
                return STATUS_INVALID_PARAMETER;
            }
            for (i, &pa) in pages.iter().enumerate() {
                if let Err(e) = super::iommu::map_explicit_pages(dom, pa.raw(), &[pa], read, write)
                {
                    for &prev in &pages[..i] {
                        let _ = super::iommu::unmap_explicit_range(dom, prev.raw(), 1);
                    }
                    return match e {
                        nk_hal::iommu::IommuMapError::OutOfMemory => STATUS_INSUFFICIENT_RESOURCES,
                        _ => STATUS_INVALID_PARAMETER,
                    };
                }
            }
            STATUS_SUCCESS
        }
        MdlDomainOp::UnmapIdentity => {
            for &pa in &pages {
                let _ = super::iommu::unmap_explicit_range(dom, pa.raw(), 1);
            }
            STATUS_SUCCESS
        }
    }
}

/// # Safety
/// `domain_out` points to writable `PIOMMU_DMA_DOMAIN` storage per WDK contract.
unsafe extern "C" fn iommu_create_domain(
    _domain_type_ex: u8,
    domain_out: *mut PIOMMU_DMA_DOMAIN,
) -> NTSTATUS {
    if domain_out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(dom) = super::iommu::create_domain(u64::MAX) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: `domain_out` is non-null and writable per `IOMMU_DOMAIN_CREATE` contract.
    unsafe { domain_out.write(dom.to_handle_addr() as PIOMMU_DMA_DOMAIN) };
    STATUS_SUCCESS
}

/// # Safety
/// Called through `DMA_IOMMU_INTERFACE.DeleteDomain` per WDK contract.
unsafe extern "C" fn iommu_delete_domain(domain: PIOMMU_DMA_DOMAIN) -> NTSTATUS {
    let Some(dom) = super::iommu::lookup_handle(domain.addr()) else {
        return STATUS_INVALID_PARAMETER;
    };
    if super::iommu::destroy_domain(dom) {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_PARAMETER
    }
}

/// # Safety
/// Called through `DMA_IOMMU_INTERFACE.AttachDevice` per WDK contract.
unsafe extern "C" fn iommu_attach_device(
    domain: PIOMMU_DMA_DOMAIN,
    pdo: *mut DEVICE_OBJECT,
    _input_mapping_id_base: u32,
    _mapping_count: u32,
) -> NTSTATUS {
    let Some(dom) = super::iommu::lookup_handle(domain.addr()) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Some(bdf) = (!pdo.is_null())
        .then(|| crate::pnp::node::pci_bdf_for_pdo(pdo.addr()))
        .flatten()
    else {
        return STATUS_NOT_SUPPORTED;
    };
    if super::iommu::attach_bdf(dom, bdf) {
        STATUS_SUCCESS
    } else {
        STATUS_INSUFFICIENT_RESOURCES
    }
}

/// # Safety
/// Called through `DMA_IOMMU_INTERFACE.DetachDevice` per WDK contract.
unsafe extern "C" fn iommu_detach_device(
    domain: PIOMMU_DMA_DOMAIN,
    pdo: *mut DEVICE_OBJECT,
    _input_mapping_id: u32,
) -> NTSTATUS {
    let Some(dom) = super::iommu::lookup_handle(domain.addr()) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Some(bdf) = (!pdo.is_null())
        .then(|| crate::pnp::node::pci_bdf_for_pdo(pdo.addr()))
        .flatten()
    else {
        return STATUS_NOT_SUPPORTED;
    };
    if super::iommu::detach_bdf_from(dom, bdf) {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_PARAMETER
    }
}

/// # Safety
/// Called through `DMA_IOMMU_INTERFACE.FlushDomain` per WDK contract.
unsafe extern "C" fn iommu_flush_domain(domain: PIOMMU_DMA_DOMAIN) -> NTSTATUS {
    let Some(dom) = super::iommu::lookup_handle(domain.addr()) else {
        return STATUS_INVALID_PARAMETER;
    };
    if super::iommu::flush_domain(dom) {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_PARAMETER
    }
}

/// # Safety
/// Called through `DMA_IOMMU_INTERFACE.FlushDomainByVaList` per WDK contract.
unsafe extern "C" fn iommu_flush_domain_by_va_list(
    domain: PIOMMU_DMA_DOMAIN,
    _last_level: u8,
    _input_count: u32,
    _input_va_list: *mut c_void,
) -> NTSTATUS {
    match super::iommu::lookup_handle(domain.addr()) {
        Some(dom) if super::iommu::flush_domain(dom) => STATUS_SUCCESS,
        _ => STATUS_INVALID_PARAMETER,
    }
}

/// # Safety
/// `buffer` has room for `buffer_length` bytes when non-null; `return_length`
/// is null or writable per WDK `IOMMU_QUERY_INPUT_MAPPINGS` contract.
unsafe extern "C" fn iommu_query_input_mappings(
    pdo: *mut DEVICE_OBJECT,
    buffer: *mut u32,
    buffer_length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    if pdo.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(bdf) = crate::pnp::node::pci_bdf_for_pdo(pdo.addr()) else {
        return STATUS_NOT_SUPPORTED;
    };
    let Some(rid) = super::iommu::query_input_mapping(bdf) else {
        return STATUS_NOT_SUPPORTED;
    };
    const NEEDED: u32 = 4;
    if !return_length.is_null() {
        // SAFETY: non-null `return_length` is writable per `IOMMU_QUERY_INPUT_MAPPINGS` contract.
        unsafe { return_length.write(NEEDED) };
    }
    if buffer_length < NEEDED || buffer.is_null() {
        return STATUS_BUFFER_TOO_SMALL;
    }
    // SAFETY: `buffer` is non-null with at least `NEEDED` (4) writable bytes.
    unsafe { buffer.write(rid) };
    STATUS_SUCCESS
}

/// # Safety
/// `mdl` is a live MDL per `IOMMU_MAP_LOGICAL_RANGE` contract.
unsafe extern "C" fn iommu_map_logical_range(
    domain: PIOMMU_DMA_DOMAIN,
    permissions: u32,
    mdl: *mut MDL,
    logical_address: u64,
) -> NTSTATUS {
    // SAFETY: caller contract matches `iommu_mdl_op`.
    unsafe {
        iommu_mdl_op(
            domain,
            mdl,
            MdlDomainOp::MapLogical {
                logical_address,
                permissions,
            },
        )
    }
}

/// # Safety
/// Called through `DMA_IOMMU_INTERFACE.UnmapLogicalRange` per WDK contract.
unsafe extern "C" fn iommu_unmap_logical_range(
    domain: PIOMMU_DMA_DOMAIN,
    logical_address: u64,
    page_count: u64,
) -> NTSTATUS {
    let Some(dom) = super::iommu::lookup_handle(domain.addr()) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok(pages) = usize::try_from(page_count) else {
        return STATUS_INVALID_PARAMETER;
    };
    if super::iommu::unmap_explicit_range(dom, logical_address, pages) {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_PARAMETER
    }
}

/// # Safety
/// `mdl` is a live MDL per `IOMMU_MAP_IDENTITY_RANGE` contract.
unsafe extern "C" fn iommu_map_identity_range(
    domain: PIOMMU_DMA_DOMAIN,
    permissions: u32,
    mdl: *mut MDL,
) -> NTSTATUS {
    // SAFETY: caller contract matches `iommu_mdl_op`.
    unsafe { iommu_mdl_op(domain, mdl, MdlDomainOp::MapIdentity { permissions }) }
}

/// # Safety
/// `mdl` is a live MDL per `IOMMU_UNMAP_IDENTITY_RANGE` contract.
unsafe extern "C" fn iommu_unmap_identity_range(
    domain: PIOMMU_DMA_DOMAIN,
    mdl: *mut MDL,
) -> NTSTATUS {
    // SAFETY: caller contract matches `iommu_mdl_op`.
    unsafe { iommu_mdl_op(domain, mdl, MdlDomainOp::UnmapIdentity) }
}

/// # Safety
/// Called through `DMA_IOMMU_INTERFACE.SetDeviceFaultReporting` per WDK contract.
unsafe extern "C" fn iommu_set_device_fault_reporting(
    pdo: *mut DEVICE_OBJECT,
    _input_mapping_id_base: u32,
    enable: u8,
    _fault_config: *const c_void,
) -> NTSTATUS {
    let Some(bdf) = (!pdo.is_null())
        .then(|| crate::pnp::node::pci_bdf_for_pdo(pdo.addr()))
        .flatten()
    else {
        return STATUS_NOT_SUPPORTED;
    };
    if super::iommu::set_fault_reporting_for_bdf(bdf, enable != 0) {
        STATUS_SUCCESS
    } else {
        STATUS_NOT_SUPPORTED
    }
}

/// # Safety
/// Called through `DMA_IOMMU_INTERFACE.ConfigureDomain` per WDK contract.
unsafe extern "C" fn iommu_configure_domain(
    domain: PIOMMU_DMA_DOMAIN,
    config: *const DOMAIN_CONFIGURATION,
) -> NTSTATUS {
    if super::iommu::lookup_handle(domain.addr()).is_none() || config.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // NK manages page tables directly per domain; acknowledge configuration cleanly.
    STATUS_SUCCESS
}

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
    // SAFETY: `address_space` is readable per `HalTranslateBusAddress`'s contract.
    // Address space 0 is memory, 1 is I/O ports.
    match unsafe { address_space.read() } {
        0 => {}
        1 if crate::arch::PciPorts::SUPPORTED => {}
        _ => return 0,
    }
    // SAFETY: `translated_address` is writable per `HalTranslateBusAddress`'s contract.
    unsafe { translated_address.write(bus_address) };
    1
}

/// [`IoGetIommuInterface`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetiommuinterface):
/// populate a v1 [`DMA_IOMMU_INTERFACE`] when a hardware IOMMU (Intel VT-d or
/// ARM SMMUv3) is active, or honestly report `STATUS_NOT_SUPPORTED` when none
/// is present.
///
/// # Safety
/// When `version == DMA_IOMMU_INTERFACE_VERSION`, `interface_out` must point to
/// writable storage for a [`DMA_IOMMU_INTERFACE`].
pub(crate) unsafe extern "C" fn IoGetIommuInterface(
    version: u32,
    interface_out: *mut c_void,
) -> NTSTATUS {
    if !super::iommu::is_active() {
        return STATUS_NOT_SUPPORTED;
    }
    if version != DMA_IOMMU_INTERFACE_VERSION {
        return STATUS_NOT_SUPPORTED;
    }
    if interface_out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller provides writable `DMA_IOMMU_INTERFACE` storage per `IoGetIommuInterface` contract.
    unsafe {
        interface_out
            .cast::<DMA_IOMMU_INTERFACE>()
            .write(DMA_IOMMU_INTERFACE {
                Version: DMA_IOMMU_INTERFACE_VERSION,
                _pad: 0,
                CreateDomain: iommu_create_domain as *const (),
                DeleteDomain: iommu_delete_domain as *const (),
                AttachDevice: iommu_attach_device as *const (),
                DetachDevice: iommu_detach_device as *const (),
                FlushDomain: iommu_flush_domain as *const (),
                FlushDomainByVaList: iommu_flush_domain_by_va_list as *const (),
                QueryInputMappings: iommu_query_input_mappings as *const (),
                MapLogicalRange: iommu_map_logical_range as *const (),
                UnmapLogicalRange: iommu_unmap_logical_range as *const (),
                MapIdentityRange: iommu_map_identity_range as *const (),
                UnmapIdentityRange: iommu_unmap_identity_range as *const (),
                SetDeviceFaultReporting: iommu_set_device_fault_reporting as *const (),
                ConfigureDomain: iommu_configure_domain as *const (),
            });
    }
    STATUS_SUCCESS
}
