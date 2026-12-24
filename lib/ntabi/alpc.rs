//! Advanced Local Procedure Call (ALPC) and legacy LPC structures and constants
//! for Windows 10 (10.0.19041 x64/arm64).
//!
//! Verified against `ntkrnlmp.x64.pdb` (`_PORT_MESSAGE`, `_ALPC_PORT_ATTRIBUTES`,
//! `_ALPC_MESSAGE_ATTRIBUTES`, `_REMOTE_PORT_VIEW`) and `ntdll.x64.dll`
//! (`AlpcGetHeaderSize`).

use crate::ob::Handle;
use crate::se::SECURITY_QUALITY_OF_SERVICE;
use crate::user::{CLIENT_ID, UserVa};
use core::ffi::c_void;
use core::mem::{offset_of, size_of};

/// Legacy/ALPC message header (`_PORT_MESSAGE`, 40 bytes on 64-bit).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PORT_MESSAGE {
    /// Length of payload bytes following this 40-byte header.
    pub DataLength: u16,
    /// Total length (`size_of::<PORT_MESSAGE>() + DataLength`).
    pub TotalLength: u16,
    /// Low byte: message type (`LPC_*`); high byte: flags (`LPC_CONTINUATION_REQUIRED`, etc.).
    pub Type: u16,
    /// Offset to optional `PORT_DATA_INFORMATION` (0 if none).
    pub DataInfoOffset: u16,
    pub ClientId: CLIENT_ID,
    pub MessageId: u32,
    pub _pad: u32,
    /// `ClientViewSize` (on connection request) or `CallbackId` (otherwise).
    pub ClientViewSizeOrCallbackId: usize,
}

const _: () = {
    assert!(size_of::<PORT_MESSAGE>() == 40);
    assert!(offset_of!(PORT_MESSAGE, Type) == 4);
    assert!(offset_of!(PORT_MESSAGE, ClientId) == 8);
    assert!(offset_of!(PORT_MESSAGE, MessageId) == 24);
    assert!(offset_of!(PORT_MESSAGE, ClientViewSizeOrCallbackId) == 32);
};

// LPC/ALPC message types (low byte of `PORT_MESSAGE.Type`).
pub const LPC_REQUEST: u16 = 1;
pub const LPC_REPLY: u16 = 2;
pub const LPC_DATAGRAM: u16 = 3;
pub const LPC_LOST_REPLY: u16 = 4;
pub const LPC_PORT_CLOSED: u16 = 5;
pub const LPC_CLIENT_DIED: u16 = 6;
pub const LPC_EXCEPTION: u16 = 7;
pub const LPC_DEBUG_EVENT: u16 = 8;
pub const LPC_ERROR_EVENT: u16 = 9;
pub const LPC_CONNECTION_REQUEST: u16 = 10;
pub const LPC_CONNECTION_REPLY: u16 = 11;
pub const LPC_CANCELED: u16 = 12;
/// To a port that was a process's exception port and no longer is, with the
/// process's id.
pub const LPC_UNREGISTER_PROCESS: u16 = 13;

// High-byte flags of `PORT_MESSAGE.Type`.
pub const LPC_CONTINUATION_REQUIRED: u16 = 0x2000;
pub const LPC_NO_IMPERSONATE: u16 = 0x4000;
pub const LPC_KERNELMODE_MESSAGE: u16 = 0x8000;

/// `_ALPC_PORT_ATTRIBUTES` (72 bytes on 64-bit).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ALPC_PORT_ATTRIBUTES {
    pub Flags: u32,
    pub SecurityQos: SECURITY_QUALITY_OF_SERVICE,
    pub MaxMessageLength: usize,
    pub MemoryBandwidth: usize,
    pub MaxPoolUsage: usize,
    pub MaxSectionSize: usize,
    pub MaxViewSize: usize,
    pub MaxTotalSectionSize: usize,
    pub DupObjectTypes: u32,
    pub Reserved: u32,
}

const _: () = {
    assert!(size_of::<ALPC_PORT_ATTRIBUTES>() == 72);
    assert!(offset_of!(ALPC_PORT_ATTRIBUTES, Flags) == 0);
    assert!(offset_of!(ALPC_PORT_ATTRIBUTES, SecurityQos) == 4);
    assert!(offset_of!(ALPC_PORT_ATTRIBUTES, MaxMessageLength) == 16);
    assert!(offset_of!(ALPC_PORT_ATTRIBUTES, MemoryBandwidth) == 24);
    assert!(offset_of!(ALPC_PORT_ATTRIBUTES, MaxPoolUsage) == 32);
    assert!(offset_of!(ALPC_PORT_ATTRIBUTES, MaxSectionSize) == 40);
    assert!(offset_of!(ALPC_PORT_ATTRIBUTES, MaxViewSize) == 48);
    assert!(offset_of!(ALPC_PORT_ATTRIBUTES, MaxTotalSectionSize) == 56);
    assert!(offset_of!(ALPC_PORT_ATTRIBUTES, DupObjectTypes) == 64);
    assert!(offset_of!(ALPC_PORT_ATTRIBUTES, Reserved) == 68);
};

/// `_ALPC_MESSAGE_ATTRIBUTES` (8 bytes).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ALPC_MESSAGE_ATTRIBUTES {
    pub AllocatedAttributes: u32,
    pub ValidAttributes: u32,
}

const _: () = {
    assert!(size_of::<ALPC_MESSAGE_ATTRIBUTES>() == 8);
    assert!(offset_of!(ALPC_MESSAGE_ATTRIBUTES, AllocatedAttributes) == 0);
    assert!(offset_of!(ALPC_MESSAGE_ATTRIBUTES, ValidAttributes) == 4);
};

// Message attribute bitmasks. `AlpcGetHeaderSize` of Windows 10 19045.2006's
// `ntdll.dll`, asked for each bit alone and for all of them, gives these a
// size and no other bit one.
pub const ALPC_MESSAGE_SECURITY_ATTRIBUTE: u32 = 0x8000_0000;
pub const ALPC_MESSAGE_VIEW_ATTRIBUTE: u32 = 0x4000_0000;
pub const ALPC_MESSAGE_CONTEXT_ATTRIBUTE: u32 = 0x2000_0000;
pub const ALPC_MESSAGE_HANDLE_ATTRIBUTE: u32 = 0x1000_0000;
pub const ALPC_MESSAGE_TOKEN_ATTRIBUTE: u32 = 0x0800_0000;
pub const ALPC_MESSAGE_DIRECT_ATTRIBUTE: u32 = 0x0400_0000;
pub const ALPC_MESSAGE_WORK_ON_BEHALF_ATTRIBUTE: u32 = 0x0200_0000;

/// `ALPC_SECURITY_ATTR` (24 bytes, bit 31).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ALPC_SECURITY_ATTR {
    pub Flags: u32,
    pub _pad: u32,
    pub QoS: UserVa,
    pub ContextHandle: usize,
}

/// `ALPC_DATA_VIEW_ATTR` (32 bytes, bit 30).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ALPC_DATA_VIEW_ATTR {
    pub Flags: u32,
    pub _pad: u32,
    pub SectionHandle: Handle,
    pub ViewBase: UserVa,
    pub ViewSize: usize,
}

/// `ALPC_CONTEXT_ATTR` (32 bytes, bit 29).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ALPC_CONTEXT_ATTR {
    pub PortContext: UserVa,
    pub MessageContext: UserVa,
    pub Sequence: u32,
    pub MessageId: u32,
    pub CallbackId: u32,
    pub _pad: u32,
}

/// `ALPC_HANDLE_ATTR` (24 bytes, bit 28).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ALPC_HANDLE_ATTR {
    pub Flags: u32,
    pub _pad: u32,
    pub Handle: Handle,
    pub ObjectType: u32,
    pub DesiredAccess: u32,
}

/// `ALPC_HANDLE_ATTR32` (16 bytes): element of an indirect handle array
/// (`ALPC_HANDLEFLG_DUPLICATE_INDIRECT`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ALPC_HANDLE_ATTR32 {
    pub Flags: u32,
    pub Handle: u32,
    pub ObjectType: u32,
    pub DesiredAccess: u32,
}

/// `ALPC_MESSAGE_HANDLE_INFORMATION` (20 bytes): payload of
/// `NtAlpcQueryInformationMessage(..., AlpcMessageHandleInformation, ...)`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ALPC_MESSAGE_HANDLE_INFO {
    pub Index: u32,
    pub Flags: u32,
    pub Handle: u32,
    pub ObjectType: u32,
    pub GrantedAccess: u32,
}

pub const ALPC_HANDLEFLG_DUPLICATE_SAME_ACCESS: u32 = 0x0001_0000;
pub const ALPC_HANDLEFLG_DUPLICATE_SAME_ATTRIBUTES: u32 = 0x0002_0000;
pub const ALPC_HANDLEFLG_DUPLICATE_INDIRECT: u32 = 0x0004_0000;
pub const ALPC_HANDLEFLG_DUPLICATE_INHERIT: u32 = 0x0008_0000;

/// `ALPC_TOKEN_ATTR` (24 bytes, bit 27).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ALPC_TOKEN_ATTR {
    pub TokenId: i64,
    pub AuthenticationId: i64,
    pub ModifiedId: i64,
}

/// `ALPC_PORT_ASSOCIATE_COMPLETION_PORT` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ALPC_PORT_ASSOCIATE_COMPLETION_PORT {
    pub CompletionKey: *mut c_void,
    pub CompletionPort: *mut c_void,
}

/// `ALPC_REGISTER_CALLBACK` (16 bytes, kernel-mode only): payload for
/// `AlpcRegisterCallbackInformation` (class 9).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ALPC_REGISTER_CALLBACK {
    pub CallbackObject: *mut c_void,
    pub CallbackContext: *mut c_void,
}

/// `ALPC_BASIC_INFORMATION` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ALPC_BASIC_INFORMATION {
    pub Flags: u32,
    pub SequenceNo: u32,
    pub PortContext: UserVa,
}

/// `ALPC_SERVER_SESSION_INFORMATION` (8 bytes, class 12).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ALPC_SERVER_SESSION_INFO {
    pub SessionId: u32,
    pub ProcessId: u32,
}

/// `ALPC_PORT_COMPLETION_LIST_INFORMATION` (24 bytes, class 6).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ALPC_PORT_COMPLETION_LIST_INFORMATION {
    pub Buffer: UserVa,
    pub Size: u32,
    pub ConcurrencyCount: u32,
    pub AttributeFlags: u32,
    pub _pad: u32,
}

/// `_ALPC_COMPLETION_LIST_HEADER` (384 bytes on 64-bit, verified against
/// `ntkrnlmp.x64.pdb`). Shared between kernel and user mode for ALPC
/// completion-list delivery (`ntdll!AlpcGetMessageFromCompletionList` /
/// `AlpcFreeCompletionListMessage`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ALPC_COMPLETION_LIST_HEADER {
    pub StartMagic: u64,
    pub TotalSize: u32,
    pub ListOffset: u32,
    pub ListSize: u32,
    pub BitmapOffset: u32,
    pub BitmapSize: u32,
    pub DataOffset: u32,
    pub DataSize: u32,
    pub AttributeFlags: u32,
    pub AttributeSize: u32,
    pub _pad0: [u8; 20],
    pub State: u64,
    pub LastMessageId: u32,
    pub LastCallbackId: u32,
    pub _pad1: [u8; 48],
    pub PostCount: u32,
    pub _pad2: [u8; 60],
    pub ReturnCount: u32,
    pub _pad3: [u8; 60],
    pub LogSequenceNumber: u32,
    pub _pad4: [u8; 60],
    pub UserLock: u64,
    pub EndMagic: u64,
    pub _pad5: [u8; 48],
}

/// Magic values written to `_ALPC_COMPLETION_LIST_HEADER.{StartMagic,EndMagic}`.
pub const ALPC_COMPLETION_LIST_START_MAGIC: u64 = 0xDEAD_BEEF_BAAD_F00D;
pub const ALPC_COMPLETION_LIST_END_MAGIC: u64 = 0xBAAD_F00D_DEAD_BEEF;
/// Empty `State` word (`Head = 0xFFFFFF, Tail = 0xFFFFFF, Active = 0`).
pub const ALPC_COMPLETION_LIST_EMPTY_STATE: u64 = 0x0000_FFFF_FFFF_FFFF;
/// `ApcContext` value posted to IOCP to wake a completion-list consumer (`-1`).
pub const ALPC_COMPLETION_LIST_PACKET: usize = usize::MAX;

/// `_REMOTE_PORT_VIEW` (24 bytes on 64-bit).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct REMOTE_PORT_VIEW {
    pub Length: u32,
    pub _pad: u32,
    pub ViewSize: usize,
    pub ViewBase: UserVa,
}

/// `PORT_VIEW` (48 bytes on 64-bit).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PORT_VIEW {
    pub Length: u32,
    pub _pad: u32,
    pub SectionHandle: Handle,
    pub SectionOffset: u32,
    pub _pad2: u32,
    pub ViewSize: usize,
    pub ViewBase: UserVa,
    pub ViewRemoteBase: UserVa,
}

const _: () = {
    assert!(size_of::<ALPC_SECURITY_ATTR>() == 24);
    assert!(size_of::<ALPC_DATA_VIEW_ATTR>() == 32);
    assert!(size_of::<ALPC_CONTEXT_ATTR>() == 32);
    assert!(size_of::<ALPC_HANDLE_ATTR>() == 24);
    assert!(size_of::<ALPC_HANDLE_ATTR32>() == 16);
    assert!(size_of::<ALPC_MESSAGE_HANDLE_INFO>() == 20);
    assert!(size_of::<ALPC_TOKEN_ATTR>() == 24);
    assert!(size_of::<ALPC_PORT_ASSOCIATE_COMPLETION_PORT>() == 16);
    assert!(size_of::<ALPC_REGISTER_CALLBACK>() == 16);
    assert!(size_of::<ALPC_BASIC_INFORMATION>() == 16);
    assert!(size_of::<ALPC_SERVER_SESSION_INFO>() == 8);
    assert!(size_of::<ALPC_PORT_COMPLETION_LIST_INFORMATION>() == 24);
    assert!(size_of::<ALPC_COMPLETION_LIST_HEADER>() == 384);
    assert!(offset_of!(ALPC_COMPLETION_LIST_HEADER, StartMagic) == 0);
    assert!(offset_of!(ALPC_COMPLETION_LIST_HEADER, TotalSize) == 8);
    assert!(offset_of!(ALPC_COMPLETION_LIST_HEADER, ListOffset) == 12);
    assert!(offset_of!(ALPC_COMPLETION_LIST_HEADER, ListSize) == 16);
    assert!(offset_of!(ALPC_COMPLETION_LIST_HEADER, BitmapOffset) == 20);
    assert!(offset_of!(ALPC_COMPLETION_LIST_HEADER, BitmapSize) == 24);
    assert!(offset_of!(ALPC_COMPLETION_LIST_HEADER, DataOffset) == 28);
    assert!(offset_of!(ALPC_COMPLETION_LIST_HEADER, DataSize) == 32);
    assert!(offset_of!(ALPC_COMPLETION_LIST_HEADER, AttributeFlags) == 36);
    assert!(offset_of!(ALPC_COMPLETION_LIST_HEADER, AttributeSize) == 40);
    assert!(offset_of!(ALPC_COMPLETION_LIST_HEADER, State) == 64);
    assert!(offset_of!(ALPC_COMPLETION_LIST_HEADER, LastMessageId) == 72);
    assert!(offset_of!(ALPC_COMPLETION_LIST_HEADER, LastCallbackId) == 76);
    assert!(offset_of!(ALPC_COMPLETION_LIST_HEADER, PostCount) == 128);
    assert!(offset_of!(ALPC_COMPLETION_LIST_HEADER, ReturnCount) == 192);
    assert!(offset_of!(ALPC_COMPLETION_LIST_HEADER, LogSequenceNumber) == 256);
    assert!(offset_of!(ALPC_COMPLETION_LIST_HEADER, UserLock) == 320);
    assert!(offset_of!(ALPC_COMPLETION_LIST_HEADER, EndMagic) == 328);
    assert!(size_of::<REMOTE_PORT_VIEW>() == 24);
    assert!(offset_of!(REMOTE_PORT_VIEW, ViewSize) == 8);
    assert!(offset_of!(REMOTE_PORT_VIEW, ViewBase) == 16);
    assert!(size_of::<PORT_VIEW>() == 48);
};

// `NtAlpcSendWaitReceivePort` flags.
pub const ALPC_MSGFLG_REPLY_MESSAGE: u32 = 0x0000_0001;
pub const ALPC_MSGFLG_LPC_MODE: u32 = 0x0000_0002;
pub const ALPC_MSGFLG_RELEASE_MESSAGE: u32 = 0x0001_0000;
pub const ALPC_MSGFLG_SYNC_REQUEST: u32 = 0x0002_0000;
pub const ALPC_MSGFLG_WAIT_USER_MODE: u32 = 0x0010_0000;
pub const ALPC_MSGFLG_WAIT_ALERTABLE: u32 = 0x0020_0000;
pub const ALPC_MSGFLG_WOW64_CALL: u32 = 0x8000_0000;

// `NtAlpcDisconnectPort` flags.
pub const ALPC_DISCONNECT_PORT_NO_FLUSH_ON_CLOSE: u32 = 0x0000_0001;
pub const ALPC_DISCONNECT_PORT_VALID_FLAGS: u32 = ALPC_DISCONNECT_PORT_NO_FLUSH_ON_CLOSE;

// `NtAlpcCancelMessage` flags (measured on Windows 10 19045.2006).
pub const ALPC_CANCELFLG_TRY_CANCEL: u32 = 0x0000_0001;
pub const ALPC_CANCELFLG_NO_CONTEXT_CHECK: u32 = 0x0000_0008;
pub const ALPC_CANCELFLG_VALID_MASK: u32 = 0x0000_000F;

// `NtAlpcCreatePortSection` flags.
pub const ALPC_CREATE_PORT_SECTION_VALID_MASK: u32 = 0x0004_0000;

// `ALPC_PORT_ATTRIBUTES.Flags` & message length bounds (measured on Windows 10 19045.2006).
pub const ALPC_PORFLG_LPC_MODE: u32 = 0x0000_1000;
pub const ALPC_PORFLG_ALLOW_IMPERSONATION: u32 = 0x0001_0000;
pub const ALPC_PORFLG_ALLOW_LPC_REQUESTS: u32 = 0x0002_0000;
pub const ALPC_PORFLG_WAITABLE_PORT: u32 = 0x0004_0000;
pub const ALPC_PORFLG_ALLOW_DUP_OBJECT: u32 = 0x0008_0000;
pub const ALPC_PORFLG_SYSTEM_PROCESS: u32 = 0x0010_0000;
/// Bitmask of `ALPC_PORT_ATTRIBUTES.Flags` permitted from UserMode (bit 20
/// `ALPC_PORFLG_SYSTEM_PROCESS` is kernel-only).
pub const ALPC_PORFLG_USER_VALID_MASK: u32 = !ALPC_PORFLG_SYSTEM_PROCESS;
/// Maximum `MaxMessageLength` accepted in `ALPC_PORT_ATTRIBUTES`.
pub const ALPC_MAX_MESSAGE_LENGTH: usize = 0xFFFF;

// `ALPC_PORT_INFORMATION_CLASS`.
pub const ALPC_BASIC_INFORMATION_CLASS: u32 = 0;
pub const ALPC_PORT_INFORMATION_CLASS_ATTR: u32 = 1;
pub const ALPC_ASSOCIATE_COMPLETION_PORT_INFORMATION: u32 = 2;
pub const ALPC_CONNECTED_SID_INFORMATION: u32 = 3;
pub const ALPC_SERVER_INFORMATION_CLASS: u32 = 4;
pub const ALPC_MESSAGE_ZONE_INFORMATION: u32 = 5;
pub const ALPC_REGISTER_COMPLETION_LIST_INFORMATION: u32 = 6;
pub const ALPC_UNREGISTER_COMPLETION_LIST_INFORMATION: u32 = 7;
pub const ALPC_ADJUST_COMPLETION_LIST_CONCURRENCY_COUNT: u32 = 8;
pub const ALPC_REGISTER_CALLBACK_INFORMATION: u32 = 9;
pub const ALPC_COMPLETION_LIST_RUNDOWN_INFORMATION: u32 = 10;
pub const ALPC_WAIT_FOR_PORT_REFERENCES: u32 = 11;
pub const ALPC_MAX_ALLOWED_MESSAGE_LENGTH_INFORMATION: u32 = 11;
pub const ALPC_SERVER_SESSION_INFORMATION: u32 = 12;

// `ALPC_MESSAGE_INFORMATION_CLASS`.
pub const ALPC_MESSAGE_SID_INFORMATION: u32 = 0;
pub const ALPC_MESSAGE_TOKEN_MODIFIED_ID_INFORMATION: u32 = 1;
pub const ALPC_MESSAGE_DIRECT_STATUS_INFORMATION: u32 = 2;
pub const ALPC_MESSAGE_HANDLE_INFORMATION: u32 = 3;

/// The attributes in the order they lie in a buffer, and the size
/// `AlpcGetHeaderSize` gives each: `(bit, size)`.
const ATTR_TABLE: [(u32, usize); 7] = [
    (ALPC_MESSAGE_SECURITY_ATTRIBUTE, 0x18),
    (ALPC_MESSAGE_VIEW_ATTRIBUTE, 0x20),
    (ALPC_MESSAGE_CONTEXT_ATTRIBUTE, 0x20),
    (ALPC_MESSAGE_HANDLE_ATTRIBUTE, 0x18),
    (ALPC_MESSAGE_TOKEN_ATTRIBUTE, 0x18),
    (ALPC_MESSAGE_DIRECT_ATTRIBUTE, 0x08),
    (ALPC_MESSAGE_WORK_ON_BEHALF_ATTRIBUTE, 0x08),
];

/// Total byte size of an `ALPC_MESSAGE_ATTRIBUTES` buffer for `allocated` mask
/// (`ntdll.dll`'s `AlpcGetHeaderSize`).
pub const fn alpc_header_size(allocated: u32) -> usize {
    let mut size = size_of::<ALPC_MESSAGE_ATTRIBUTES>();
    let mut i = 0;
    while i < ATTR_TABLE.len() {
        if (allocated & ATTR_TABLE[i].0) != 0 {
            size += ATTR_TABLE[i].1;
        }
        i += 1;
    }
    size
}

/// Byte offset of attribute `attr` within an `ALPC_MESSAGE_ATTRIBUTES` buffer
/// whose `AllocatedAttributes` is `allocated`, or `None` if `attr` is not
/// allocated.
pub const fn alpc_attr_offset(allocated: u32, attr: u32) -> Option<usize> {
    if (allocated & attr) == 0 {
        return None;
    }
    let mut off = size_of::<ALPC_MESSAGE_ATTRIBUTES>();
    let mut i = 0;
    while i < ATTR_TABLE.len() {
        let (bit, sz) = ATTR_TABLE[i];
        if bit == attr {
            return Some(off);
        }
        if (allocated & bit) != 0 {
            off += sz;
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_size_sums_selected_attributes() {
        assert_eq!(alpc_header_size(0), 8);
        assert_eq!(alpc_header_size(ALPC_MESSAGE_SECURITY_ATTRIBUTE), 8 + 0x18);
        assert_eq!(alpc_header_size(ALPC_MESSAGE_VIEW_ATTRIBUTE), 8 + 0x20);
        assert_eq!(alpc_header_size(ALPC_MESSAGE_CONTEXT_ATTRIBUTE), 8 + 0x20);
        assert_eq!(alpc_header_size(ALPC_MESSAGE_HANDLE_ATTRIBUTE), 8 + 0x18);
        assert_eq!(alpc_header_size(ALPC_MESSAGE_TOKEN_ATTRIBUTE), 8 + 0x18);
        assert_eq!(alpc_header_size(ALPC_MESSAGE_DIRECT_ATTRIBUTE), 8 + 0x08);
        assert_eq!(
            alpc_header_size(ALPC_MESSAGE_WORK_ON_BEHALF_ATTRIBUTE),
            8 + 0x08
        );
        let all = ALPC_MESSAGE_SECURITY_ATTRIBUTE
            | ALPC_MESSAGE_VIEW_ATTRIBUTE
            | ALPC_MESSAGE_CONTEXT_ATTRIBUTE
            | ALPC_MESSAGE_HANDLE_ATTRIBUTE
            | ALPC_MESSAGE_TOKEN_ATTRIBUTE
            | ALPC_MESSAGE_DIRECT_ATTRIBUTE
            | ALPC_MESSAGE_WORK_ON_BEHALF_ATTRIBUTE;
        assert_eq!(
            alpc_header_size(all),
            8 + 0x18 + 0x20 + 0x20 + 0x18 + 0x18 + 0x08 + 0x08
        );
        // Unknown attribute bits contribute nothing.
        assert_eq!(alpc_header_size(0x0000_0001), 8);
    }

    #[test]
    fn attr_offset_follows_ntdll_attribute_order() {
        let mask = ALPC_MESSAGE_SECURITY_ATTRIBUTE
            | ALPC_MESSAGE_CONTEXT_ATTRIBUTE
            | ALPC_MESSAGE_HANDLE_ATTRIBUTE
            | ALPC_MESSAGE_WORK_ON_BEHALF_ATTRIBUTE;
        assert_eq!(
            alpc_attr_offset(mask, ALPC_MESSAGE_SECURITY_ATTRIBUTE),
            Some(8)
        );
        assert_eq!(
            alpc_attr_offset(mask, ALPC_MESSAGE_CONTEXT_ATTRIBUTE),
            Some(8 + 0x18)
        );
        assert_eq!(
            alpc_attr_offset(mask, ALPC_MESSAGE_HANDLE_ATTRIBUTE),
            Some(8 + 0x18 + 0x20)
        );
        assert_eq!(
            alpc_attr_offset(mask, ALPC_MESSAGE_WORK_ON_BEHALF_ATTRIBUTE),
            Some(8 + 0x18 + 0x20 + 0x18)
        );
        // Unallocated attribute returns None.
        assert_eq!(alpc_attr_offset(mask, ALPC_MESSAGE_VIEW_ATTRIBUTE), None);
        assert_eq!(alpc_attr_offset(0, ALPC_MESSAGE_SECURITY_ATTRIBUTE), None);
        // Unknown bit even if set in allocated returns None.
        assert_eq!(alpc_attr_offset(0x0000_0001, 0x0000_0001), None);
    }
}
