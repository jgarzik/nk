//! Runtime-library structures a driver can see.

use crate::DriverFn;
use core::mem::{offset_of, size_of};
use core::sync::atomic::AtomicUsize;

/// `RTL_RUN_ONCE`: one atomic pointer-sized word the caller owns, zero when
/// uninitialised (`RtlRunOnceInitialize` / `RtlRunOnceExecuteOnce`).
pub type RTL_RUN_ONCE = AtomicUsize;

/// [`STRING`](https://learn.microsoft.com/en-us/windows/win32/api/ntdef/ns-ntdef-string),
/// under its other names `ANSI_STRING` and `OEM_STRING`: a counted
/// string of bytes. Lengths are in bytes; a terminator is not required.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct STRING {
    pub Length: u16,
    pub MaximumLength: u16,
    pub Buffer: *mut u8,
}

pub type ANSI_STRING = STRING;

/// [`GUID`](https://learn.microsoft.com/en-us/windows/win32/api/guiddef/ns-guiddef-guid).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct GUID {
    pub Data1: u32,
    pub Data2: u16,
    pub Data3: u16,
    pub Data4: [u8; 8],
}

/// [`TIME_FIELDS`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_time_fields).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TIME_FIELDS {
    pub Year: i16,
    pub Month: i16,
    pub Day: i16,
    pub Hour: i16,
    pub Minute: i16,
    pub Second: i16,
    pub Milliseconds: i16,
    pub Weekday: i16,
}

/// [`GENERATE_NAME_CONTEXT`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgenerate8dot3name):
/// what `RtlGenerate8dot3Name` keeps between the calls that make one long
/// name's short names. The caller zeroes it before the first call.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct GENERATE_NAME_CONTEXT {
    pub Checksum: u16,
    pub ChecksumInserted: u8,
    pub NameLength: u8,
    pub NameBuffer: [u16; 8],
    pub ExtensionLength: u32,
    pub ExtensionBuffer: [u16; 4],
    pub LastIndexValue: u32,
}

const _: () = {
    assert!(size_of::<GENERATE_NAME_CONTEXT>() == 0x24);
    assert!(offset_of!(GENERATE_NAME_CONTEXT, NameLength) == 0x03);
    assert!(offset_of!(GENERATE_NAME_CONTEXT, NameBuffer) == 0x04);
    assert!(offset_of!(GENERATE_NAME_CONTEXT, ExtensionLength) == 0x14);
    assert!(offset_of!(GENERATE_NAME_CONTEXT, ExtensionBuffer) == 0x18);
    assert!(offset_of!(GENERATE_NAME_CONTEXT, LastIndexValue) == 0x20);
};

/// [`RTL_BITMAP`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlinitializebitmap):
/// the header of a bitmap. The buffer is the caller's, a whole number
/// of `ULONG`s.
#[repr(C)]
pub struct RTL_BITMAP {
    /// In bits.
    pub SizeOfBitMap: u32,
    pub Buffer: *mut u32,
}

/// [`RTL_BITMAP_EX`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_rtl_bitmap_ex):
/// 64-bit bitmap header.
#[repr(C)]
pub struct RTL_BITMAP_EX {
    /// In bits.
    pub SizeOfBitMap: u64,
    pub Buffer: *mut u64,
}

/// `RTL_RANGE_LIST` (`ntddk.h` of the Windows 2000 DDK): the header of
/// a range list. The entries its list holds are the kernel's.
#[repr(C)]
pub struct RTL_RANGE_LIST {
    pub ListHead: crate::ke::LIST_ENTRY,
    pub Flags: u32,
    /// How many ranges the list holds.
    pub Count: u32,
    /// Changes whenever the list does; an iterator is good for one
    /// value of it.
    pub Stamp: u32,
}

/// `RTL_RANGE`: one range of a list, as the iterator hands it out.
#[repr(C)]
pub struct RTL_RANGE {
    pub Start: u64,
    /// The last address of the range.
    pub End: u64,
    pub UserData: *mut core::ffi::c_void,
    pub Owner: *mut core::ffi::c_void,
    pub Attributes: u8,
    /// `RTL_RANGE_SHARED`, `RTL_RANGE_CONFLICT`.
    pub Flags: u8,
}

/// `RTL_RANGE_LIST_ITERATOR`: a place in a range list.
#[repr(C)]
pub struct RTL_RANGE_LIST_ITERATOR {
    pub RangeListHead: *mut crate::ke::LIST_ENTRY,
    pub MergedHead: *mut crate::ke::LIST_ENTRY,
    pub Current: *mut core::ffi::c_void,
    pub Stamp: u32,
}

/// [`RTL_SPLAY_LINKS`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_rtl_splay_links):
/// a node's place in a binary tree. A root is its own parent.
#[repr(C)]
pub struct RTL_SPLAY_LINKS {
    pub Parent: *mut RTL_SPLAY_LINKS,
    pub LeftChild: *mut RTL_SPLAY_LINKS,
    pub RightChild: *mut RTL_SPLAY_LINKS,
}

/// `RTL_BALANCED_LINKS` (`ntddk.h`): a node's place in an
/// [AVL table](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlinitializegenerictableavl).
/// The caller's element follows it in the same allocation.
#[repr(C)]
pub struct RTL_BALANCED_LINKS {
    pub Parent: *mut RTL_BALANCED_LINKS,
    pub LeftChild: *mut RTL_BALANCED_LINKS,
    pub RightChild: *mut RTL_BALANCED_LINKS,
    /// The height of the right subtree less that of the left: -1, 0, 1.
    pub Balance: i8,
    pub Reserved: [u8; 3],
}

/// `RTL_AVL_TABLE` (`ntddk.h`): the header of an AVL table, which the
/// driver owns. `BalancedRoot` is the tree's sentinel: its own parent,
/// with the root as its right child.
#[repr(C)]
pub struct RTL_AVL_TABLE {
    pub BalancedRoot: RTL_BALANCED_LINKS,
    pub OrderedPointer: *mut core::ffi::c_void,
    pub WhichOrderedElement: u32,
    pub NumberGenericTableElements: u32,
    pub DepthOfTree: u32,
    pub RestartKey: *mut RTL_BALANCED_LINKS,
    pub DeleteCount: u32,
    pub CompareRoutine: DriverFn<AvlCompare>,
    pub AllocateRoutine: DriverFn<AvlAllocate>,
    pub FreeRoutine: DriverFn<AvlFree>,
    pub TableContext: *mut core::ffi::c_void,
}

/// `RTL_AVL_COMPARE_ROUTINE`: `GenericLessThan` (0), `GenericGreaterThan`
/// (1) or `GenericEqual` (2), of the first element against the second.
pub type AvlCompare = unsafe extern "system" fn(
    *mut RTL_AVL_TABLE,
    *mut core::ffi::c_void,
    *mut core::ffi::c_void,
) -> u32;
/// `RTL_AVL_ALLOCATE_ROUTINE`.
pub type AvlAllocate = unsafe extern "system" fn(*mut RTL_AVL_TABLE, u32) -> *mut core::ffi::c_void;
/// `RTL_AVL_FREE_ROUTINE`.
pub type AvlFree = unsafe extern "system" fn(*mut RTL_AVL_TABLE, *mut core::ffi::c_void);

/// `RTL_GENERIC_COMPARE_RESULTS`.
pub const GENERIC_LESS_THAN: u32 = 0;
pub const GENERIC_GREATER_THAN: u32 = 1;
pub const GENERIC_EQUAL: u32 = 2;

/// `UNICODE_PREFIX_TABLE_ENTRY` (`ntifs.h`): one name of a
/// [prefix table](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlinsertunicodeprefix).
/// The driver allocates it; the prefix routines fill it in.
#[repr(C)]
pub struct UNICODE_PREFIX_TABLE_ENTRY {
    pub NodeTypeCode: i16,
    /// The number of components in the name.
    pub NameLength: i16,
    pub NextPrefixTree: *mut UNICODE_PREFIX_TABLE_ENTRY,
    pub CaseMatch: *mut UNICODE_PREFIX_TABLE_ENTRY,
    pub Links: RTL_SPLAY_LINKS,
    /// The caller's name: pointed to, not copied.
    pub Prefix: *mut crate::io::UNICODE_STRING,
}

/// `UNICODE_PREFIX_TABLE` (`ntifs.h`). Its first three fields are an
/// entry's: the list of trees ends at the table.
#[repr(C)]
pub struct UNICODE_PREFIX_TABLE {
    pub NodeTypeCode: i16,
    pub NameLength: i16,
    pub NextPrefixTree: *mut UNICODE_PREFIX_TABLE_ENTRY,
    pub LastNextEntry: *mut UNICODE_PREFIX_TABLE_ENTRY,
}

/// `RTL_HASH_ALLOCATED_HEADER`: `Flags` bit set when `RtlCreateHashTable*`
/// allocated the `RTL_DYNAMIC_HASH_TABLE` header from pool.
pub const RTL_HASH_ALLOCATED_HEADER: u32 = 0x0000_0001;
/// `RTL_HASH_RESERVED_SIGNATURE`: reserved for enumerator sentinel nodes.
pub const RTL_HASH_RESERVED_SIGNATURE: usize = 0;

/// [`RTL_DYNAMIC_HASH_TABLE_ENTRY`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_rtl_dynamic_hash_table_entry).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RTL_DYNAMIC_HASH_TABLE_ENTRY {
    pub Linkage: crate::ke::LIST_ENTRY,
    pub Signature: usize,
}

/// [`RTL_DYNAMIC_HASH_TABLE_CONTEXT`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_rtl_dynamic_hash_table_context).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RTL_DYNAMIC_HASH_TABLE_CONTEXT {
    pub ChainHead: *mut crate::ke::LIST_ENTRY,
    pub PrevLinkage: *mut crate::ke::LIST_ENTRY,
    pub Signature: usize,
}

/// Union at offset 0 of `RTL_DYNAMIC_HASH_TABLE_ENUMERATOR`: weak
/// enumerators link `HashEntry` (signature 0) into the bucket chain, while
/// strong enumerators store a read-only `CurEntry` pointer.
#[repr(C)]
#[derive(Clone, Copy)]
pub union RTL_DYNAMIC_HASH_TABLE_ENUMERATOR_ENTRY {
    pub HashEntry: RTL_DYNAMIC_HASH_TABLE_ENTRY,
    pub CurEntry: *mut RTL_DYNAMIC_HASH_TABLE_ENTRY,
}

/// [`RTL_DYNAMIC_HASH_TABLE_ENUMERATOR`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_rtl_dynamic_hash_table_enumerator).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RTL_DYNAMIC_HASH_TABLE_ENUMERATOR {
    pub Entry: RTL_DYNAMIC_HASH_TABLE_ENUMERATOR_ENTRY,
    pub ChainHead: *mut crate::ke::LIST_ENTRY,
    pub BucketIndex: u32,
}

/// [`RTL_DYNAMIC_HASH_TABLE`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_rtl_dynamic_hash_table).
#[repr(C)]
pub struct RTL_DYNAMIC_HASH_TABLE {
    pub Flags: u32,
    pub Shift: u32,
    pub TableSize: u32,
    pub Pivot: u32,
    pub DivisorMask: u32,
    pub NumEntries: u32,
    pub NonEmptyBuckets: u32,
    pub NumEnumerators: u32,
    pub Directory: *mut core::ffi::c_void,
}

const _: () = {
    assert!(size_of::<TIME_FIELDS>() == 0x10);
    assert!(offset_of!(TIME_FIELDS, Weekday) == 0xE);
    assert!(size_of::<RTL_RANGE_LIST>() == 0x20);
    assert!(offset_of!(RTL_RANGE_LIST, Flags) == 0x10);
    assert!(offset_of!(RTL_RANGE_LIST, Count) == 0x14);
    assert!(offset_of!(RTL_RANGE_LIST, Stamp) == 0x18);
    assert!(size_of::<RTL_RANGE>() == 0x28);
    assert!(offset_of!(RTL_RANGE, End) == 8);
    assert!(offset_of!(RTL_RANGE, UserData) == 0x10);
    assert!(offset_of!(RTL_RANGE, Owner) == 0x18);
    assert!(offset_of!(RTL_RANGE, Attributes) == 0x20);
    assert!(offset_of!(RTL_RANGE, Flags) == 0x21);
    assert!(size_of::<RTL_RANGE_LIST_ITERATOR>() == 0x20);
    assert!(offset_of!(RTL_RANGE_LIST_ITERATOR, MergedHead) == 8);
    assert!(offset_of!(RTL_RANGE_LIST_ITERATOR, Current) == 0x10);
    assert!(offset_of!(RTL_RANGE_LIST_ITERATOR, Stamp) == 0x18);
    assert!(size_of::<RTL_BITMAP>() == 0x10);
    assert!(offset_of!(RTL_BITMAP, Buffer) == 8);
    assert!(size_of::<RTL_BITMAP_EX>() == 0x10);
    assert!(offset_of!(RTL_BITMAP_EX, SizeOfBitMap) == 0);
    assert!(offset_of!(RTL_BITMAP_EX, Buffer) == 8);
    assert!(size_of::<RTL_SPLAY_LINKS>() == 0x18);
    assert!(size_of::<RTL_BALANCED_LINKS>() == 0x20);
    assert!(offset_of!(RTL_BALANCED_LINKS, Balance) == 0x18);
    assert!(size_of::<RTL_AVL_TABLE>() == 0x68);
    assert!(offset_of!(RTL_AVL_TABLE, OrderedPointer) == 0x20);
    assert!(offset_of!(RTL_AVL_TABLE, WhichOrderedElement) == 0x28);
    assert!(offset_of!(RTL_AVL_TABLE, NumberGenericTableElements) == 0x2C);
    assert!(offset_of!(RTL_AVL_TABLE, DepthOfTree) == 0x30);
    assert!(offset_of!(RTL_AVL_TABLE, RestartKey) == 0x38);
    assert!(offset_of!(RTL_AVL_TABLE, DeleteCount) == 0x40);
    assert!(offset_of!(RTL_AVL_TABLE, CompareRoutine) == 0x48);
    assert!(offset_of!(RTL_AVL_TABLE, AllocateRoutine) == 0x50);
    assert!(offset_of!(RTL_AVL_TABLE, FreeRoutine) == 0x58);
    assert!(offset_of!(RTL_AVL_TABLE, TableContext) == 0x60);
    assert!(offset_of!(RTL_SPLAY_LINKS, LeftChild) == 8);
    assert!(offset_of!(RTL_SPLAY_LINKS, RightChild) == 0x10);
    assert!(size_of::<UNICODE_PREFIX_TABLE_ENTRY>() == 0x38);
    assert!(offset_of!(UNICODE_PREFIX_TABLE_ENTRY, NameLength) == 2);
    assert!(offset_of!(UNICODE_PREFIX_TABLE_ENTRY, NextPrefixTree) == 8);
    assert!(offset_of!(UNICODE_PREFIX_TABLE_ENTRY, CaseMatch) == 0x10);
    assert!(offset_of!(UNICODE_PREFIX_TABLE_ENTRY, Links) == 0x18);
    assert!(offset_of!(UNICODE_PREFIX_TABLE_ENTRY, Prefix) == 0x30);
    assert!(size_of::<UNICODE_PREFIX_TABLE>() == 0x18);
    // The table doubles as the entry that ends the list of trees.
    assert!(
        offset_of!(UNICODE_PREFIX_TABLE, NodeTypeCode)
            == offset_of!(UNICODE_PREFIX_TABLE_ENTRY, NodeTypeCode)
    );
    assert!(
        offset_of!(UNICODE_PREFIX_TABLE, NameLength)
            == offset_of!(UNICODE_PREFIX_TABLE_ENTRY, NameLength)
    );
    assert!(
        offset_of!(UNICODE_PREFIX_TABLE, NextPrefixTree)
            == offset_of!(UNICODE_PREFIX_TABLE_ENTRY, NextPrefixTree)
    );
    assert!(offset_of!(UNICODE_PREFIX_TABLE, LastNextEntry) == 0x10);
    assert!(size_of::<GUID>() == 0x10);
    assert!(offset_of!(GUID, Data2) == 4);
    assert!(offset_of!(GUID, Data3) == 6);
    assert!(offset_of!(GUID, Data4) == 8);
    assert!(size_of::<STRING>() == 0x10);
    assert!(offset_of!(STRING, MaximumLength) == 2);
    assert!(offset_of!(STRING, Buffer) == 8);
    assert!(size_of::<RTL_DYNAMIC_HASH_TABLE_ENTRY>() == 0x18);
    assert!(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENTRY, Linkage) == 0);
    assert!(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENTRY, Signature) == 0x10);
    assert!(size_of::<RTL_DYNAMIC_HASH_TABLE_CONTEXT>() == 0x18);
    assert!(offset_of!(RTL_DYNAMIC_HASH_TABLE_CONTEXT, ChainHead) == 0);
    assert!(offset_of!(RTL_DYNAMIC_HASH_TABLE_CONTEXT, PrevLinkage) == 8);
    assert!(offset_of!(RTL_DYNAMIC_HASH_TABLE_CONTEXT, Signature) == 0x10);
    assert!(size_of::<RTL_DYNAMIC_HASH_TABLE_ENUMERATOR>() == 0x28);
    assert!(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENUMERATOR, Entry) == 0);
    assert!(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENUMERATOR, ChainHead) == 0x18);
    assert!(offset_of!(RTL_DYNAMIC_HASH_TABLE_ENUMERATOR, BucketIndex) == 0x20);
    assert!(size_of::<RTL_DYNAMIC_HASH_TABLE>() == 0x28);
    assert!(offset_of!(RTL_DYNAMIC_HASH_TABLE, Shift) == 4);
    assert!(offset_of!(RTL_DYNAMIC_HASH_TABLE, TableSize) == 8);
    assert!(offset_of!(RTL_DYNAMIC_HASH_TABLE, Pivot) == 12);
    assert!(offset_of!(RTL_DYNAMIC_HASH_TABLE, DivisorMask) == 16);
    assert!(offset_of!(RTL_DYNAMIC_HASH_TABLE, NumEntries) == 20);
    assert!(offset_of!(RTL_DYNAMIC_HASH_TABLE, NonEmptyBuckets) == 24);
    assert!(offset_of!(RTL_DYNAMIC_HASH_TABLE, NumEnumerators) == 28);
    assert!(offset_of!(RTL_DYNAMIC_HASH_TABLE, Directory) == 32);
};

/// [`RTL_BALANCED_NODE`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_rtl_balanced_node):
/// intrusive AVL/RB tree node used by `RtlAvlInsertNodeEx` / `RtlAvlRemoveNode`.
/// The low 2 bits of `ParentValue` hold the signed 2-bit balance factor (`0`, `1`, `3` = `-1`).
#[repr(C)]
pub struct RTL_BALANCED_NODE {
    pub Left: *mut RTL_BALANCED_NODE,
    pub Right: *mut RTL_BALANCED_NODE,
    pub ParentValue: usize,
}

/// `RTL_AVL_TREE`: root pointer for `RtlAvlInsertNodeEx` / `RtlAvlRemoveNode`.
#[repr(C)]
pub struct RTL_AVL_TREE {
    pub Root: *mut RTL_BALANCED_NODE,
}

/// [`RTL_RB_TREE`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/):
/// intrusive Red-Black tree header (`RtlRbInsertNodeEx` / `RtlRbRemoveNode`).
/// Bit 0 of `Min` is the `Encoded` flag; when set, links are XOR-encoded with
/// their container address.
#[repr(C)]
pub struct RTL_RB_TREE {
    pub Root: *mut RTL_BALANCED_NODE,
    pub Min: *mut RTL_BALANCED_NODE,
}

/// [`CORRELATION_VECTOR`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-correlation_vector).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CORRELATION_VECTOR {
    pub Version: u8,
    pub Vector: [u8; 129],
}
const _: () = assert!(size_of::<CORRELATION_VECTOR>() == 130);

/// [`RTL_GENERIC_TABLE`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_rtl_generic_table):
/// splay-tree generic table header (Windows 10 x64 layout, 72 bytes).
#[repr(C)]
pub struct RTL_GENERIC_TABLE {
    pub TableRoot: *mut RTL_SPLAY_LINKS,
    pub InsertOrderList: crate::ke::LIST_ENTRY,
    pub OrderedPointer: *mut crate::ke::LIST_ENTRY,
    pub WhichOrderedElement: u32,
    pub NumberGenericTableElements: u32,
    pub CompareRoutine: DriverFn<
        unsafe extern "C" fn(
            *mut RTL_GENERIC_TABLE,
            *mut core::ffi::c_void,
            *mut core::ffi::c_void,
        ) -> u32,
    >,
    pub AllocateRoutine:
        DriverFn<unsafe extern "C" fn(*mut RTL_GENERIC_TABLE, u32) -> *mut core::ffi::c_void>,
    pub FreeRoutine: DriverFn<unsafe extern "C" fn(*mut RTL_GENERIC_TABLE, *mut core::ffi::c_void)>,
    pub TableContext: *mut core::ffi::c_void,
}

const _: () = {
    assert!(size_of::<RTL_RUN_ONCE>() == 8);
    assert!(size_of::<RTL_BALANCED_NODE>() == 24);
    assert!(offset_of!(RTL_BALANCED_NODE, Left) == 0);
    assert!(offset_of!(RTL_BALANCED_NODE, Right) == 8);
    assert!(offset_of!(RTL_BALANCED_NODE, ParentValue) == 16);
    assert!(size_of::<RTL_AVL_TREE>() == 8);
    assert!(offset_of!(RTL_AVL_TREE, Root) == 0);
    assert!(size_of::<RTL_RB_TREE>() == 16);
    assert!(offset_of!(RTL_RB_TREE, Root) == 0);
    assert!(offset_of!(RTL_RB_TREE, Min) == 8);
    assert!(size_of::<RTL_GENERIC_TABLE>() == 0x48);
    assert!(offset_of!(RTL_GENERIC_TABLE, TableRoot) == 0x00);
    assert!(offset_of!(RTL_GENERIC_TABLE, InsertOrderList) == 0x08);
    assert!(offset_of!(RTL_GENERIC_TABLE, OrderedPointer) == 0x18);
    assert!(offset_of!(RTL_GENERIC_TABLE, WhichOrderedElement) == 0x20);
    assert!(offset_of!(RTL_GENERIC_TABLE, NumberGenericTableElements) == 0x24);
    assert!(offset_of!(RTL_GENERIC_TABLE, CompareRoutine) == 0x28);
    assert!(offset_of!(RTL_GENERIC_TABLE, AllocateRoutine) == 0x30);
    assert!(offset_of!(RTL_GENERIC_TABLE, FreeRoutine) == 0x38);
    assert!(offset_of!(RTL_GENERIC_TABLE, TableContext) == 0x40);
};
