//! Device nodes: what the Plug and Play manager knows of each device,
//! and how the devices hang together.
//!
//! A node is NK's own structure. Windows keeps a `DEVICE_NODE` that a
//! physical device object's `DeviceObjectExtension->DeviceNode` points
//! to, and Microsoft's drivers read the front of it (`partmgr.sys`
//! follows `Parent` to the parent's device). Each node has one, a pool
//! block of Windows' size (`nk_ntabi::pnp::DEVICE_NODE`) whose tree
//! links and device NK keeps as the tree changes, under the tree's
//! lock; the rest of it is zero. NK never reads it back: a node is
//! found by its device's address in the tree.
//!
//! The tree is one list under one lock, [`TREE`]. Nodes change only in
//! the hands of the thread that holds the engine's mutex
//! (`super::engine`); the lock is what lets every other thread read a
//! node while that goes on. It is held for a copy in or out, never
//! across a call.

use crate::kcore::{Rank, SpinLock};
use crate::object::object::ObRef;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::mem::size_of;
use core::sync::atomic::{AtomicUsize, Ordering};
use nk_ntabi::io::DEVICE_OBJECT;
use nk_ntabi::pnp::DEVICE_NODE;
pub(crate) use nk_pnp::lifecycle::{Event, Machine, Refused, State, Transition};

/// Owned reference to a physical device object (`DEVICE_OBJECT`) tracked by
/// the Plug and Play manager.
///
/// Replaces raw `usize` PDO handles so every PnP node, queued action, query,
/// and device-relations builder carries a live OB reference by type.
#[derive(Clone)]
pub(crate) struct Pdo(ObRef<DEVICE_OBJECT>);

impl Pdo {
    /// Take ownership of an existing OB reference on `ptr`.
    ///
    /// # Safety
    /// `ptr` is a live `DEVICE_OBJECT` whose caller owns one OB reference to
    /// transfer into `Self`.
    #[inline]
    pub(crate) unsafe fn adopt(ptr: *mut DEVICE_OBJECT) -> Self {
        // SAFETY: caller transfers one live `DEVICE_OBJECT` reference.
        Self(unsafe { ObRef::adopt_typed(ptr) })
    }

    /// Take a new OB reference on `ptr`.
    ///
    /// # Safety
    /// `ptr` is a live `DEVICE_OBJECT` with non-zero reference count.
    #[inline]
    pub(crate) unsafe fn reference(ptr: *mut DEVICE_OBJECT) -> Self {
        // SAFETY: caller proves `ptr` is a live `DEVICE_OBJECT`.
        Self(unsafe { ObRef::new_typed(ptr) })
    }

    /// Raw typed pointer to the referenced `DEVICE_OBJECT`.
    #[inline]
    pub(crate) fn as_ptr(&self) -> *mut DEVICE_OBJECT {
        self.0.as_ptr()
    }

    /// Numeric address of the `DEVICE_OBJECT` (opaque key for tree/dependency tables).
    #[inline]
    pub(crate) fn addr(&self) -> usize {
        self.0.as_ptr().addr()
    }

    /// Consume `self` and return the raw `DEVICE_OBJECT` pointer, transferring
    /// ownership of its OB reference to the caller.
    #[inline]
    pub(crate) fn into_raw(self) -> *mut DEVICE_OBJECT {
        self.0.into_typed_raw()
    }

    /// Borrow the underlying typed OB reference.
    #[inline]
    pub(crate) fn as_ob_ref(&self) -> &ObRef<DEVICE_OBJECT> {
        &self.0
    }
}

impl PartialEq for Pdo {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.addr() == other.addr()
    }
}

impl Eq for Pdo {}

impl core::fmt::Debug for Pdo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Pdo({:#x})", self.addr())
    }
}

/// Count of device nodes currently in a deferred-removal state
/// (`State::SurpriseRemoved` or `State::RemovePending`), maintained exclusively
/// from [`nk_pnp::lifecycle::Machine`] transition deltas inside [`TREE`].
// ATOMIC(stat): count of deferred-removal devnodes awaiting handle close
static DEFERRED_REMOVALS: AtomicUsize = AtomicUsize::new(0);

/// True when any device node is awaiting deferred `IRP_MN_REMOVE_DEVICE`
/// completion (callable at `<= DISPATCH_LEVEL` without acquiring `TREE`).
#[inline]
pub(crate) fn has_deferred_removals() -> bool {
    DEFERRED_REMOVALS.load(Ordering::Acquire) != 0
}

fn apply_pending_delta(delta: i8) {
    match delta {
        1 => {
            DEFERRED_REMOVALS.fetch_add(1, Ordering::AcqRel);
        }
        -1 => {
            let prev = DEFERRED_REMOVALS.fetch_sub(1, Ordering::AcqRel);
            debug_assert!(prev > 0, "pnp deferred removal counter underflow");
        }
        _ => {}
    }
}

/// Windows' problem codes
/// ([`CM_PROB_*`](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/device-manager-error-messages)),
/// those NK gives.
pub(crate) const PROBLEM_NONE: u32 = 0;
pub(crate) const CM_PROB_OUT_OF_MEMORY: u32 = 3;
pub(crate) const CM_PROB_INVALID_DATA: u32 = 9;
pub(crate) const CM_PROB_FAILED_START: u32 = 10;
pub(crate) const CM_PROB_NORMAL_CONFLICT: u32 = 12;
pub(crate) const CM_PROB_WILL_BE_REMOVED: u32 = 21;
pub(crate) const CM_PROB_FAILED_INSTALL: u32 = 28;
pub(crate) const CM_PROB_FAILED_ADD: u32 = 31;
pub(crate) const CM_PROB_DISABLED_SERVICE: u32 = 32;
pub(crate) const CM_PROB_NEED_CLASS_CONFIG: u32 = 56;
pub(crate) const CM_PROB_FAILED_DRIVER_ENTRY: u32 = 37;
pub(crate) const CM_PROB_DRIVER_FAILED_LOAD: u32 = 39;
pub(crate) const CM_PROB_DUPLICATE_DEVICE: u32 = 42;
pub(crate) const CM_PROB_FAILED_POST_START: u32 = 43;
pub(crate) const CM_PROB_WAITING_ON_DEPENDENCY: u32 = 51;

/// What a bus driver answered `IRP_MN_QUERY_BUS_INFORMATION` with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BusInformation {
    pub bus_type: [u8; 16],
    pub legacy_bus_type: u32,
    pub bus_number: u32,
}

/// One device.
#[derive(Debug, Clone)]
pub(crate) struct Node {
    /// Owned reference to this node's physical device object.
    pdo: Pdo,
    /// The parent's device, or zero for the root.
    pub parent: usize,
    /// The children's devices, in the order they were first reported.
    pub children: Vec<usize>,
    /// How deep in the tree: the root is 0.
    pub level: u32,
    /// The instance path: the name of the device's key under `Enum`.
    pub instance: String,
    lifecycle: Machine,
    /// Why the device is not started, if it is not: a `CM_PROB_*`.
    pub problem: u32,
    /// The device was reported by the driver that serves it
    /// (`report_detected_device`): that driver's device is on the stack
    /// already, and nothing is added or started by the manager.
    pub reported: bool,
    /// `root::remove_reported_device` was called while removal of this
    /// reported device was deferred behind a child; delete its PDO once the
    /// deferred removal completes.
    pub delete_reported: bool,
    /// The log has said that the device waits for a device it depends
    /// on.
    pub held_back: bool,
    /// The device has been asked for its children.
    pub enumerated: bool,
    pub device_id: String,
    pub hardware_ids: Vec<String>,
    pub compatible_ids: Vec<String>,
    pub description: Option<String>,
    pub location: Option<String>,
    /// `DEVICE_CAPABILITIES`: the flags, `Address` and `UINumber`.
    pub capabilities: u32,
    pub address: u32,
    pub ui_number: u32,
    pub bus: Option<BusInformation>,
    /// The function driver's service, once one is found.
    pub service: Option<String>,
    /// The device class, as the registry spells a GUID.
    pub class: Option<String>,
    /// The drivers whose `AddDevice` was called for the device, bottom
    /// of the stack first.
    pub drivers: Vec<String>,
    /// What firmware configured (`IRP_MN_QUERY_RESOURCES`), as a
    /// `CM_RESOURCE_LIST`'s bytes; empty for none.
    pub boot: Vec<u8>,
    /// What the device could use (`IRP_MN_QUERY_RESOURCE_REQUIREMENTS`),
    /// as an `IO_RESOURCE_REQUIREMENTS_LIST`'s bytes; empty for none.
    pub requirements: Vec<u8>,
    /// Filtered resource requirements (`IRP_MN_FILTER_RESOURCE_REQUIREMENTS`)
    /// cached at start so dynamic resource rebalancing can plan without
    /// perturbing unrelated started stacks.
    pub filtered_requirements: Vec<u8>,
    /// What the device was given, raw and translated, as
    /// `CM_RESOURCE_LIST`s' bytes; empty for none.
    pub raw: Vec<u8>,
    pub translated: Vec<u8>,
    /// The interrupt vectors the hardware layer gave out for the
    /// device, to be given back.
    pub vectors: Vec<u32>,
    /// The prefix this device's children carry in their instance
    /// identifiers, once one of them needed it.
    pub child_prefix: Option<String>,
    /// The address of the node's `DEVICE_NODE`, which the tree owns.
    visible: usize,
}

impl Node {
    /// Numeric address of this node's physical device object (read-only key).
    #[inline]
    pub(crate) fn pdo(&self) -> usize {
        self.pdo.addr()
    }

    /// Borrow the owned reference to this node's physical device object.
    #[inline]
    pub(crate) fn pdo_ref(&self) -> &Pdo {
        &self.pdo
    }

    /// Address of this node's driver-visible `DEVICE_NODE` block (read-only).
    #[inline]
    #[allow(dead_code)]
    pub(crate) fn visible(&self) -> usize {
        self.visible
    }

    /// Current PnP lifecycle state of this device node.
    #[inline]
    pub(crate) fn state(&self) -> State {
        self.lifecycle.state()
    }

    /// Apply a pure lifecycle transition to this node, updating the
    /// deferred-removal pending count from the machine's derived delta.
    pub(crate) fn transition(&mut self, event: Event) -> Result<Transition, Refused> {
        let tr = self.lifecycle.on(event)?;
        apply_pending_delta(tr.pending_delta);
        Ok(tr)
    }

    /// Create the root device node, which starts in [`State::Started`].
    pub(crate) fn new_root(pdo: Pdo) -> Self {
        let mut node = Self::new(pdo, 0, 0);
        node.lifecycle = Machine::started();
        node
    }

    pub(crate) fn new(pdo: Pdo, parent: usize, level: u32) -> Self {
        Self {
            pdo,
            parent,
            children: Vec::new(),
            level,
            instance: String::new(),
            lifecycle: Machine::new(),
            problem: PROBLEM_NONE,
            reported: false,
            delete_reported: false,
            held_back: false,
            enumerated: false,
            device_id: String::new(),
            hardware_ids: Vec::new(),
            compatible_ids: Vec::new(),
            description: None,
            location: None,
            capabilities: 0,
            address: u32::MAX,
            ui_number: u32::MAX,
            bus: None,
            service: None,
            class: None,
            drivers: Vec::new(),
            boot: Vec::new(),
            requirements: Vec::new(),
            filtered_requirements: Vec::new(),
            raw: Vec::new(),
            translated: Vec::new(),
            vectors: Vec::new(),
            child_prefix: None,
            visible: 0,
        }
    }
}

/// Every node. Boxed, so that the address a device's `DeviceNode`
/// field holds stays the node's while the list grows.
#[expect(
    clippy::vec_box,
    reason = "a node's address is handed out and must not move when the list grows"
)]
static TREE: SpinLock<Vec<Box<Node>>> = SpinLock::new(Rank::TableLeaf, Vec::new());

/// Pool tag of the `DEVICE_NODE` blocks.
const TAG: u32 = u32::from_le_bytes(*b"PpDn");

/// Enter `node` in the tree, as a child of its parent if it has one,
/// and return the address its device's `DeviceNode` field is to hold:
/// its `DEVICE_NODE`, linked in as its parent's last child. `None` if
/// there is no memory or the device has a node already (dropping `node`
/// outside `TREE.lock()`).
pub(crate) fn insert(mut node: Node) -> Option<usize> {
    let pdo_addr = node.pdo.addr();
    let pdo_ptr = node.pdo.as_ptr();
    let parent = node.parent;
    let visible = {
        let mut tree = TREE.lock();
        if tree.iter().any(|known| known.pdo.addr() == pdo_addr)
            || tree.try_reserve_exact(1).is_err()
        {
            return None;
        }
        let above = tree.iter().position(|known| known.pdo.addr() == parent);
        if let Some(at) = above
            && tree[at].children.try_reserve_exact(1).is_err()
        {
            return None;
        }
        let visible =
            crate::memory::pool::PoolBlock::try_alloc_zeroed(size_of::<DEVICE_NODE>(), TAG)
                .ok()?
                .into_raw()
                .cast::<DEVICE_NODE>();
        {
            // SAFETY: `visible` is a fresh zeroed `DEVICE_NODE` uniquely owned here.
            let vis = unsafe { &mut *visible };
            vis.PhysicalDeviceObject = pdo_ptr;
            if let Some(at) = above {
                vis.Parent = tree[at].visible as *mut DEVICE_NODE;
            }
        }
        if let Some(at) = above {
            let up_ptr = tree[at].visible as *mut DEVICE_NODE;
            // SAFETY: `up_ptr` is the parent's `DEVICE_NODE` owned by `TREE` under its lock.
            let prev_last = unsafe { (*up_ptr).LastChild };
            if prev_last.is_null() {
                // SAFETY: `up_ptr` is the parent's `DEVICE_NODE` owned by `TREE` under its lock.
                unsafe { (*up_ptr).Child = visible };
            } else {
                // SAFETY: `prev_last` is a sibling `DEVICE_NODE` owned by `TREE` under its lock.
                unsafe { (*prev_last).Sibling = visible };
            }
            // SAFETY: `up_ptr` is the parent's `DEVICE_NODE` owned by `TREE` under its lock.
            unsafe { (*up_ptr).LastChild = visible };
        }
        if let Some(at) = above {
            tree[at].children.push(pdo_addr);
        }
        node.visible = visible as usize;
        tree.push(Box::new(node));
        visible as usize
    };
    Some(visible)
}

/// Take the node of the device `pdo` out of the tree, and out of its
/// parent's children, and free its `DEVICE_NODE`. Its own children are
/// the caller's to have taken out first, and the device's `DeviceNode`
/// field the caller's to have cleared.
pub(crate) fn remove(pdo: usize) -> Option<Node> {
    let mut tree = TREE.lock();
    let at = tree.iter().position(|node| node.pdo.addr() == pdo)?;
    let mut node = tree.swap_remove(at);
    // Derive deferred-removal counter decrement directly from `Machine`.
    node.transition(Event::FinishRemove).ok();
    let visible = node.visible as *mut DEVICE_NODE;
    if let Some(parent_idx) = tree
        .iter()
        .position(|known| known.pdo.addr() == node.parent)
    {
        let up = tree[parent_idx].visible as *mut DEVICE_NODE;
        // Recompute sibling linkage from NK's own `children` vector rather than
        // trusting driver-visible `DEVICE_NODE.Sibling` pointers.
        let child_pos = tree[parent_idx].children.iter().position(|&c| c == pdo);
        if let Some(pos) = child_pos {
            let prev_pdo = pos.checked_sub(1).map(|i| tree[parent_idx].children[i]);
            let next_pdo = tree[parent_idx].children.get(pos + 1).copied();
            let before = prev_pdo
                .and_then(|p| tree.iter().find(|n| n.pdo.addr() == p))
                .map_or(core::ptr::null_mut(), |n| n.visible as *mut DEVICE_NODE);
            let after = next_pdo
                .and_then(|p| tree.iter().find(|n| n.pdo.addr() == p))
                .map_or(core::ptr::null_mut(), |n| n.visible as *mut DEVICE_NODE);
            tree[parent_idx].children.remove(pos);
            tree[parent_idx].children.shrink_to_fit();
            if before.is_null() {
                // SAFETY: `up` is the parent's `DEVICE_NODE` owned by `TREE` under its lock.
                unsafe { (*up).Child = after };
            } else {
                // SAFETY: `before` is the preceding sibling's `DEVICE_NODE` owned by `TREE` under its lock.
                unsafe { (*before).Sibling = after };
            }
            if after.is_null() {
                // SAFETY: `up` is the parent's `DEVICE_NODE` owned by `TREE` under its lock.
                unsafe { (*up).LastChild = before };
            }
        }
    }
    tree.shrink_to_fit();
    drop(tree);
    // The block was the node's alone and is now unlinked; the device's
    // field was cleared by the caller.
    // SAFETY: pool block is uniquely owned and no longer referenced.
    drop(unsafe { crate::memory::pool::PoolBlock::adopt(visible.cast()) });
    Some(*node)
}

/// Run `f` on the node of the device `pdo`. `None` if it has none.
pub(crate) fn with<R>(pdo: usize, f: impl FnOnce(&mut Node) -> R) -> Option<R> {
    let mut tree = TREE.lock();
    tree.iter_mut()
        .find(|node| node.pdo.addr() == pdo)
        .map(|node| f(node))
}

/// A copy of the node of the device `pdo`.
pub(crate) fn get(pdo: usize) -> Option<Node> {
    with(pdo, |node| node.clone())
}

/// Clone the owned [`Pdo`] reference for `pdo_addr` if present in the tree.
pub(crate) fn find_pdo(pdo_addr: usize) -> Option<Pdo> {
    let tree = TREE.lock();
    tree.iter()
        .find(|node| node.pdo.addr() == pdo_addr)
        .map(|node| node.pdo.clone())
}

/// Clone owned [`Pdo`] references for every child currently listed under `parent`.
pub(crate) fn children_pdos(parent: usize) -> Vec<Pdo> {
    let tree = TREE.lock();
    let Some(node) = tree.iter().find(|n| n.pdo.addr() == parent) else {
        return Vec::new();
    };
    node.children
        .iter()
        .filter_map(|&c| {
            tree.iter()
                .find(|n| n.pdo.addr() == c)
                .map(|n| n.pdo.clone())
        })
        .collect()
}

/// The device whose instance path is `instance`, letter case aside.
pub(crate) fn by_instance(instance: &str) -> Option<usize> {
    let tree = TREE.lock();
    tree.iter()
        .find(|node| node.instance.eq_ignore_ascii_case(instance))
        .map(|node| node.pdo.addr())
}

/// The devices of every node, parents before their children.
pub(crate) fn all() -> Vec<usize> {
    let tree = TREE.lock();
    let mut order = Vec::new();
    let mut next: Vec<usize> = tree
        .iter()
        .filter(|node| node.parent == 0)
        .map(|node| node.pdo.addr())
        .collect();
    while let Some(pdo) = next.pop() {
        order.push(pdo);
        if let Some(node) = tree.iter().find(|node| node.pdo.addr() == pdo) {
            next.extend(node.children.iter().rev());
        }
    }
    order
}

/// Owned [`Pdo`] handles for every node, parents before their children.
pub(crate) fn all_pdos() -> Vec<Pdo> {
    let tree = TREE.lock();
    let mut order = Vec::new();
    let mut next: Vec<usize> = tree
        .iter()
        .filter(|node| node.parent == 0)
        .map(|node| node.pdo.addr())
        .collect();
    while let Some(pdo_addr) = next.pop() {
        if let Some(node) = tree.iter().find(|node| node.pdo.addr() == pdo_addr) {
            order.push(node.pdo.clone());
            next.extend(node.children.iter().rev());
        }
    }
    order
}

/// Whether `ancestor` is the device `pdo` or one above it in the tree.
pub(crate) fn is_at_or_above(ancestor: usize, pdo: usize) -> bool {
    let tree = TREE.lock();
    let mut at = pdo;
    while at != 0 {
        if at == ancestor {
            return true;
        }
        at = tree
            .iter()
            .find(|node| node.pdo.addr() == at)
            .map_or(0, |node| node.parent);
    }
    false
}

/// Resolve the governing PCI `(segment, bus, device, function)` for `pdo` (or
/// its nearest PCI ancestor in the PnP device tree), if the device lives on a
/// PCI bus (`INTERFACE_TYPE::PCIBus = 5`).
pub(crate) fn pci_bdf_for_pdo(pdo: usize) -> Option<nk_hal::iommu::PciBdf> {
    const PCI_BUS_TYPE: u32 = 5;
    let tree = TREE.lock();
    let mut at = pdo;
    while at != 0 {
        let node = tree.iter().find(|n| n.pdo.addr() == at)?;
        if let Some(bus) = node.bus
            && bus.legacy_bus_type == PCI_BUS_TYPE
        {
            let segment = u16::try_from(bus.bus_number >> 8).ok()?;
            let bus_num = bus.bus_number & 0xFF;
            if let Some(bdf) = nk_hal::iommu::PciBdf::from_pnp(segment, bus_num, node.address) {
                return Some(bdf);
            }
        }
        at = node.parent;
    }
    None
}
