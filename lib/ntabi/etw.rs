//! What a trace provider hands the kernel: event descriptors, and the
//! WMI structures of `wmistr.h`. Layouts are the WDK's (`evntprov.h`,
//! `wmistr.h`).

use crate::io::UNICODE_STRING64;
use core::ffi::c_void;

/// `GUID`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GUID {
    pub Data1: u32,
    pub Data2: u16,
    pub Data3: u16,
    pub Data4: [u8; 8],
}

/// `REGHANDLE`: what `EtwRegister` gives a provider to write with.
pub type REGHANDLE = u64;

/// [`EVENT_DESCRIPTOR`](https://learn.microsoft.com/en-us/windows/win32/api/evntprov/ns-evntprov-event_descriptor).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EVENT_DESCRIPTOR {
    pub Id: u16,
    pub Version: u8,
    pub Channel: u8,
    pub Level: u8,
    pub Opcode: u8,
    pub Task: u16,
    pub Keyword: u64,
}

/// [`EVENT_DATA_DESCRIPTOR`](https://learn.microsoft.com/en-us/windows/win32/api/evntprov/ns-evntprov-event_data_descriptor):
/// one piece of an event's data.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EVENT_DATA_DESCRIPTOR {
    pub Ptr: u64,
    pub Size: u32,
    pub Reserved: u32,
}

/// `PETWENABLECALLBACK`: source, control code, level, the two keyword
/// masks, filter data, the provider's context.
pub type ETW_ENABLE_CALLBACK =
    unsafe extern "C" fn(*const GUID, u32, u8, u64, u64, *mut c_void, *mut c_void);

/// The enable callback of a classic provider
/// (`EtwRegisterClassicProvider`): the provider's GUID, a control code,
/// the enabling session's handle with level and flags, the provider's
/// context.
pub type ETW_CLASSIC_CALLBACK = unsafe extern "C" fn(*const GUID, u8, *mut c_void, *mut c_void);

/// `EVENT_INFO_CLASS`: what `EtwSetInformation` sets. The two a
/// kernel-mode provider may set.
pub const EVENT_PROVIDER_SET_TRAITS: u32 = 2;
pub const EVENT_PROVIDER_USE_DESCRIPTOR_TYPE: u32 = 3;

/// [`WNODE_HEADER`](https://learn.microsoft.com/en-us/windows/win32/etw/wnode-header):
/// what every block of WMI data begins with, an event a driver fires
/// included.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WNODE_HEADER {
    pub BufferSize: u32,
    pub ProviderId: u32,
    /// For a trace: the handle of the session, with level and flags.
    pub HistoricalContext: u64,
    pub TimeStamp: i64,
    pub Guid: GUID,
    pub ClientContext: u32,
    pub Flags: u32,
}

/// `WNODE_HEADER.Flags`: the block is a trace event for a session; it
/// is to be logged as well as delivered.
pub const WNODE_FLAG_TRACED_GUID: u32 = 0x0002_0000;
pub const WNODE_FLAG_LOG_WNODE: u32 = 0x0004_0000;

/// [`WMIREGGUIDW`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wmistr/ns-wmistr-wmiregguidw):
/// one data block of a driver's registration. The last field is a
/// union: here the physical device object the block's instances are
/// named after.
#[repr(C)]
pub struct WMIREGGUIDW {
    pub Guid: GUID,
    pub Flags: u32,
    pub InstanceCount: u32,
    pub Pdo: *mut c_void,
}

/// [`WMIREGINFOW`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wmistr/ns-wmistr-wmireginfow):
/// a driver's answer to a registration request. `GuidCount` entries
/// begin at `WmiRegGuid`.
#[repr(C)]
pub struct WMIREGINFOW {
    pub BufferSize: u32,
    pub NextWmiRegInfo: u32,
    pub RegistryPath: u32,
    pub MofResourceName: u32,
    pub GuidCount: u32,
    pub WmiRegGuid: [WMIREGGUIDW; 0],
}

/// Fixed header of `WMI_LOGGER_INFORMATION` for `NtTraceControl` operations `1..=5`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WMI_LOGGER_INFORMATION {
    pub Wnode: WNODE_HEADER,
    pub BufferSize: u32,
    pub MinimumBuffers: u32,
    pub MaximumBuffers: u32,
    pub MaximumFileSize: u32,
    pub LogFileMode: u32,
    pub FlushTimer: u32,
    pub EnableFlags: u32,
    pub AgeLimit: i32,
    pub Wow: u32,
    pub _pad54: u32,
    pub LogFileHandle: u64,
    pub NumberOfBuffers: u32,
    pub FreeBuffers: u32,
    pub EventsLost: u32,
    pub BuffersWritten: u32,
    pub LogBuffersLost: u32,
    pub RealTimeBuffersLost: u32,
    pub LoggerThreadId: u64,
    pub LogFileName: UNICODE_STRING64,
    pub LoggerName: UNICODE_STRING64,
    pub Checksum: u64,
    pub LoggerExtension: u64,
}

/// `ETW_REALTIME_CONNECT_CONTEXT` for `NtTraceControl(EtwRealtimeConnectCode = 11)`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ETW_REALTIME_CONNECT_CONTEXT {
    pub LoggerId: u32,
    pub ReserveBufferSpaceSize: u32,
    pub ReserveBufferSpace: u64,
    pub BitMapBuffer: u64,
    pub DisconnectEvent: u64,
    pub DataAvailableEvent: u64,
    pub BufferListHead: u64,
    pub BufferCount: u64,
    pub Reserved38: [u64; 2],
    pub RealTimeConnectHandle: u64,
    pub SystemTime: u64,
    pub PerfCounter: u64,
}

/// `TRACE_ENABLE_INFO` (`0x20` bytes) carried in ETW enable notifications and
/// registration responses.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ETW_TRACE_ENABLE_INFO {
    pub IsEnabled: u32,
    pub Level: u8,
    pub Reserved1: u8,
    pub LoggerId: u16,
    pub EnableProperty: u32,
    pub Reserved2: u32,
    pub MatchAnyKeyword: u64,
    pub MatchAllKeyword: u64,
}

/// `ETW_LAST_ENABLE_INFO` (`0x10` bytes) trailing `ETW_TRACE_ENABLE_INFO`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ETW_LAST_ENABLE_INFO {
    pub LoggerId: u16,
    pub Level: u8,
    pub Reserved1: u8,
    pub MatchAnyLow: u32,
    pub IsEnabled: u32,
    pub Reserved2: u32,
}

/// Minimum 24-byte input prefix for `NtTraceControl(EtwRegisterUmGuid = 15)`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ETW_REGISTER_GUID_INPUT {
    pub Guid: [u8; 16],
    pub Reserved10: u32,
    pub RegIndex: u32,
}

/// Full 160-byte (`0xA0`) `ETW_REGISTER_GUID` output block for `NtTraceControl(15)`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ETW_REGISTER_GUID {
    pub Guid: [u8; 16],
    pub Reserved10: u32,
    pub RegIndex: u32,
    pub RegHandle: u64,
    pub Reserved20: [u32; 3],
    pub Size: u32,
    pub Reserved30: [u8; 0x40],
    pub EnableInfo: ETW_TRACE_ENABLE_INFO,
    pub LastEnable: ETW_LAST_ENABLE_INFO,
}

/// Fixed 72-byte (`0x48`) `ETW_NOTIFICATION_HEADER` for `NtTraceControl(16/17)`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ETW_NOTIFICATION_HEADER {
    pub NotificationType: u32,
    pub NotificationSize: u32,
    pub Offset: u32,
    pub Checksum: u32,
    pub ReplyRequested: u32,
    pub ReplyObjectOrCount: u32,
    pub RegHandle: u64,
    pub Reserved20: u32,
    pub SourceProcessId: u32,
    pub DestinationGuid: [u8; 16],
    pub SourceGuid: [u8; 16],
}

/// Complete 120-byte (`0x78`) `EtwNotificationTypeEnable` packet.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ETW_ENABLE_NOTIFICATION_PACKET {
    pub Header: ETW_NOTIFICATION_HEADER,
    pub EnableInfo: ETW_TRACE_ENABLE_INFO,
    pub LastEnable: ETW_LAST_ENABLE_INFO,
}

/// 72-byte (`0x48`) `WMI_BUFFER_HEADER` delivered into a real-time consumer's reserve buffer.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WMI_BUFFER_HEADER {
    pub BufferSize: u32,
    pub SavedOffset: u32,
    pub CurrentOffset: u32,
    pub ReferenceCount: u32,
    pub TimeStamp: u64,
    pub SequenceNumber: u64,
    pub BufferListEntry: u64,
    pub ProcessorIndex: u16,
    pub LoggerId: u16,
    pub State: u32,
    pub Offset: u32,
    pub BufferFlag: u16,
    pub BufferType: u16,
    pub Reserved38: [u64; 2],
}

/// 96-byte (`0x60`) input header prefix for `NtTraceEvent` (`ETW_NT_FLAGS_TRACE_EVENT`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ETW_TRACE_EVENT_INPUT {
    pub Reserved00: [u8; 0x28],
    pub EventDescriptor: [u8; 16],
    pub Reserved38: [u8; 8],
    pub ActivityId: [u8; 16],
    pub Reserved50: u32,
    pub UserDataCount: u32,
    pub UserData: u64,
}

/// 80-byte (`0x50`) `EVENT_HEADER` emitted into real-time ETW trace buffers.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ETW_EVENT_HEADER {
    pub Size: u16,
    pub HeaderType: u8,
    pub MarkerFlags: u8,
    pub FlagsAndProperty: u32,
    pub ThreadId: u32,
    pub ProcessId: u32,
    pub TimeStamp: u64,
    pub ProviderId: [u8; 16],
    pub EventDescriptor: [u8; 16],
    pub ProcessorTime: u64,
    pub ActivityId: [u8; 16],
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<WNODE_HEADER>() == 0x30);
    assert!(offset_of!(WNODE_HEADER, HistoricalContext) == 0x08);
    assert!(offset_of!(WNODE_HEADER, Guid) == 0x18);
    assert!(offset_of!(WNODE_HEADER, Flags) == 0x2C);
    assert!(size_of::<WMIREGGUIDW>() == 0x20);
    assert!(offset_of!(WMIREGGUIDW, Flags) == 0x10);
    assert!(offset_of!(WMIREGGUIDW, Pdo) == 0x18);
    assert!(offset_of!(WMIREGINFOW, GuidCount) == 0x10);
    assert!(offset_of!(WMIREGINFOW, WmiRegGuid) == 0x18);
    assert!(size_of::<GUID>() == 16);
    assert!(size_of::<EVENT_DESCRIPTOR>() == 16);
    assert!(offset_of!(EVENT_DESCRIPTOR, Task) == 6);
    assert!(offset_of!(EVENT_DESCRIPTOR, Keyword) == 8);
    assert!(size_of::<EVENT_DATA_DESCRIPTOR>() == 16);
    assert!(offset_of!(EVENT_DATA_DESCRIPTOR, Size) == 8);
    assert!(size_of::<WMI_LOGGER_INFORMATION>() == 0xB0);
    assert!(offset_of!(WMI_LOGGER_INFORMATION, BufferSize) == 0x30);
    assert!(offset_of!(WMI_LOGGER_INFORMATION, LogFileMode) == 0x40);
    assert!(offset_of!(WMI_LOGGER_INFORMATION, AgeLimit) == 0x4C);
    assert!(offset_of!(WMI_LOGGER_INFORMATION, NumberOfBuffers) == 0x60);
    assert!(offset_of!(WMI_LOGGER_INFORMATION, BuffersWritten) == 0x6C);
    assert!(offset_of!(WMI_LOGGER_INFORMATION, LogFileName) == 0x80);
    assert!(offset_of!(WMI_LOGGER_INFORMATION, LoggerName) == 0x90);
    assert!(size_of::<ETW_REALTIME_CONNECT_CONTEXT>() == 0x60);
    assert!(offset_of!(ETW_REALTIME_CONNECT_CONTEXT, ReserveBufferSpace) == 0x08);
    assert!(offset_of!(ETW_REALTIME_CONNECT_CONTEXT, DisconnectEvent) == 0x18);
    assert!(offset_of!(ETW_REALTIME_CONNECT_CONTEXT, BufferCount) == 0x30);
    assert!(offset_of!(ETW_REALTIME_CONNECT_CONTEXT, RealTimeConnectHandle) == 0x48);
    assert!(offset_of!(ETW_REALTIME_CONNECT_CONTEXT, PerfCounter) == 0x58);
    assert!(size_of::<ETW_TRACE_ENABLE_INFO>() == 0x20);
    assert!(offset_of!(ETW_TRACE_ENABLE_INFO, LoggerId) == 0x06);
    assert!(offset_of!(ETW_TRACE_ENABLE_INFO, EnableProperty) == 0x08);
    assert!(offset_of!(ETW_TRACE_ENABLE_INFO, MatchAnyKeyword) == 0x10);
    assert!(offset_of!(ETW_TRACE_ENABLE_INFO, MatchAllKeyword) == 0x18);
    assert!(size_of::<ETW_LAST_ENABLE_INFO>() == 0x10);
    assert!(offset_of!(ETW_LAST_ENABLE_INFO, MatchAnyLow) == 0x04);
    assert!(offset_of!(ETW_LAST_ENABLE_INFO, IsEnabled) == 0x08);
    assert!(size_of::<ETW_REGISTER_GUID_INPUT>() == 24);
    assert!(offset_of!(ETW_REGISTER_GUID_INPUT, RegIndex) == 20);
    assert!(size_of::<ETW_REGISTER_GUID>() == 0xA0);
    assert!(offset_of!(ETW_REGISTER_GUID, RegHandle) == 0x18);
    assert!(offset_of!(ETW_REGISTER_GUID, Size) == 0x2C);
    assert!(offset_of!(ETW_REGISTER_GUID, EnableInfo) == 0x70);
    assert!(offset_of!(ETW_REGISTER_GUID, LastEnable) == 0x90);
    assert!(size_of::<ETW_NOTIFICATION_HEADER>() == 0x48);
    assert!(offset_of!(ETW_NOTIFICATION_HEADER, ReplyObjectOrCount) == 0x14);
    assert!(offset_of!(ETW_NOTIFICATION_HEADER, RegHandle) == 0x18);
    assert!(offset_of!(ETW_NOTIFICATION_HEADER, SourceProcessId) == 0x24);
    assert!(offset_of!(ETW_NOTIFICATION_HEADER, DestinationGuid) == 0x28);
    assert!(offset_of!(ETW_NOTIFICATION_HEADER, SourceGuid) == 0x38);
    assert!(size_of::<ETW_ENABLE_NOTIFICATION_PACKET>() == 0x78);
    assert!(offset_of!(ETW_ENABLE_NOTIFICATION_PACKET, EnableInfo) == 0x48);
    assert!(offset_of!(ETW_ENABLE_NOTIFICATION_PACKET, LastEnable) == 0x68);
    assert!(size_of::<WMI_BUFFER_HEADER>() == 0x48);
    assert!(offset_of!(WMI_BUFFER_HEADER, TimeStamp) == 0x10);
    assert!(offset_of!(WMI_BUFFER_HEADER, BufferListEntry) == 0x20);
    assert!(offset_of!(WMI_BUFFER_HEADER, ProcessorIndex) == 0x28);
    assert!(offset_of!(WMI_BUFFER_HEADER, LoggerId) == 0x2A);
    assert!(offset_of!(WMI_BUFFER_HEADER, State) == 0x2C);
    assert!(offset_of!(WMI_BUFFER_HEADER, BufferFlag) == 0x34);
    assert!(size_of::<ETW_TRACE_EVENT_INPUT>() == 0x60);
    assert!(offset_of!(ETW_TRACE_EVENT_INPUT, EventDescriptor) == 0x28);
    assert!(offset_of!(ETW_TRACE_EVENT_INPUT, ActivityId) == 0x40);
    assert!(offset_of!(ETW_TRACE_EVENT_INPUT, UserDataCount) == 0x54);
    assert!(offset_of!(ETW_TRACE_EVENT_INPUT, UserData) == 0x58);
    assert!(size_of::<ETW_EVENT_HEADER>() == 0x50);
    assert!(offset_of!(ETW_EVENT_HEADER, ThreadId) == 0x08);
    assert!(offset_of!(ETW_EVENT_HEADER, ProcessId) == 0x0C);
    assert!(offset_of!(ETW_EVENT_HEADER, TimeStamp) == 0x10);
    assert!(offset_of!(ETW_EVENT_HEADER, ProviderId) == 0x18);
    assert!(offset_of!(ETW_EVENT_HEADER, EventDescriptor) == 0x28);
    assert!(offset_of!(ETW_EVENT_HEADER, ActivityId) == 0x40);
};
