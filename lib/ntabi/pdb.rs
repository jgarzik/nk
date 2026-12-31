//! Check the private layouts against Microsoft's public symbols.
//!
//! Structures the WDK does not declare (the processor block, the thread
//! object) are still read in line by Microsoft's own drivers, so NK gives
//! them Windows' layout. The authority is the type information in the
//! public PDB of the pinned kernel build, a fixture:
//! `target/fixtures/ntkrnlmp.x64.pdb`. As with the WDK tables, an absent
//! fixture is reported on stderr and never counted as agreement.
//!
//! There is no arm64 counterpart: no Windows 10 arm64 kernel or symbol
//! file is available to NK. See `doc/ABI.md`.

use crate::pcr;
use nk_pdb::{Layout, Pdb, Types};
use std::path::PathBuf;

fn x64_fixtures_required() -> bool {
    std::env::var_os("NK_REQUIRE_FIXTURES").is_some()
        && std::env::var("NK_FIXTURES_ARCH").as_deref() != Ok("aarch64")
}

/// The kernel's type records, or `None` (with a note) without the fixture.
/// Panics when `NK_REQUIRE_FIXTURES=1` (unless `NK_FIXTURES_ARCH=aarch64`).
fn kernel_types() -> Option<Types> {
    let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "..", "..", "target", "fixtures"]
        .iter()
        .collect();
    let Ok(file) = std::fs::read(path.join("ntkrnlmp.x64.pdb")) else {
        if x64_fixtures_required() {
            panic!("NK_REQUIRE_FIXTURES=1: missing target/fixtures/ntkrnlmp.x64.pdb");
        }
        eprintln!("SKIP: no kernel symbols (target/fixtures/ntkrnlmp.x64.pdb)");
        return None;
    };
    let pdb = Pdb::parse(&file).expect("the kernel PDB");
    Some(pdb.types().expect("the kernel PDB's types"))
}

/// `ntdll.dll`'s type records, or `None` (with a note) without the fixture.
/// Panics when `NK_REQUIRE_FIXTURES=1` (unless `NK_FIXTURES_ARCH=aarch64`).
fn ntdll_types() -> Option<Types> {
    let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "..", "..", "target", "fixtures"]
        .iter()
        .collect();
    let Ok(file) = std::fs::read(path.join("ntdll.x64.pdb")) else {
        if x64_fixtures_required() {
            panic!("NK_REQUIRE_FIXTURES=1: missing target/fixtures/ntdll.x64.pdb");
        }
        eprintln!("SKIP: no ntdll symbols (target/fixtures/ntdll.x64.pdb)");
        return None;
    };
    let pdb = Pdb::parse(&file).expect("the ntdll PDB");
    Some(pdb.types().expect("the ntdll PDB's types"))
}

#[test]
fn ntdll_pdb_exposes_user_structures() {
    use crate::user::{
        ACTIVATION_CONTEXT_STACK, CLIENT_ID, CURDIR, NT_TIB, PEB, RTL_DRIVE_LETTER_CURDIR,
        RTL_USER_PROCESS_PARAMETERS, TEB,
    };
    use core::mem::{offset_of, size_of};
    let Some(types) = ntdll_types() else { return };
    for name in ["_PEB_LDR_DATA", "_LDR_DATA_TABLE_ENTRY"] {
        let layout = types
            .layout(name)
            .unwrap_or_else(|e| panic!("ntdll.pdb missing {name}: {e:?}"));
        assert!(layout.size > 0, "{name} has zero size");
    }
    let tib = types.layout("_NT_TIB").expect("_NT_TIB");
    assert_eq!(size_of::<NT_TIB>(), tib.size as usize);
    assert_eq!(
        offset_of!(NT_TIB, ExceptionList),
        offset(&tib, "_NT_TIB", "ExceptionList")
    );
    assert_eq!(
        offset_of!(NT_TIB, StackBase),
        offset(&tib, "_NT_TIB", "StackBase")
    );
    assert_eq!(
        offset_of!(NT_TIB, StackLimit),
        offset(&tib, "_NT_TIB", "StackLimit")
    );
    assert_eq!(offset_of!(NT_TIB, SelfPtr), offset(&tib, "_NT_TIB", "Self"));

    let cid = types.layout("_CLIENT_ID").expect("_CLIENT_ID");
    assert_eq!(size_of::<CLIENT_ID>(), cid.size as usize);
    assert_eq!(
        offset_of!(CLIENT_ID, UniqueProcess),
        offset(&cid, "_CLIENT_ID", "UniqueProcess")
    );
    assert_eq!(
        offset_of!(CLIENT_ID, UniqueThread),
        offset(&cid, "_CLIENT_ID", "UniqueThread")
    );

    let cur = types.layout("_CURDIR").expect("_CURDIR");
    assert_eq!(size_of::<CURDIR>(), cur.size as usize);
    assert_eq!(
        offset_of!(CURDIR, DosPath),
        offset(&cur, "_CURDIR", "DosPath")
    );
    assert_eq!(
        offset_of!(CURDIR, Handle),
        offset(&cur, "_CURDIR", "Handle")
    );

    let drv = types
        .layout("_RTL_DRIVE_LETTER_CURDIR")
        .expect("_RTL_DRIVE_LETTER_CURDIR");
    assert_eq!(size_of::<RTL_DRIVE_LETTER_CURDIR>(), drv.size as usize);
    assert_eq!(
        offset_of!(RTL_DRIVE_LETTER_CURDIR, DosPath),
        offset(&drv, "_RTL_DRIVE_LETTER_CURDIR", "DosPath")
    );

    let act = types
        .layout("_ACTIVATION_CONTEXT_STACK")
        .expect("_ACTIVATION_CONTEXT_STACK");
    assert_eq!(size_of::<ACTIVATION_CONTEXT_STACK>(), act.size as usize);
    assert_eq!(
        offset_of!(ACTIVATION_CONTEXT_STACK, ActiveFrame),
        offset(&act, "_ACTIVATION_CONTEXT_STACK", "ActiveFrame")
    );
    assert_eq!(
        offset_of!(ACTIVATION_CONTEXT_STACK, StackId),
        offset(&act, "_ACTIVATION_CONTEXT_STACK", "StackId")
    );

    let pp = types
        .layout("_RTL_USER_PROCESS_PARAMETERS")
        .expect("_RTL_USER_PROCESS_PARAMETERS");
    assert_eq!(size_of::<RTL_USER_PROCESS_PARAMETERS>(), pp.size as usize);
    for (actual, field_name) in [
        (
            offset_of!(RTL_USER_PROCESS_PARAMETERS, MaximumLength),
            "MaximumLength",
        ),
        (offset_of!(RTL_USER_PROCESS_PARAMETERS, Length), "Length"),
        (offset_of!(RTL_USER_PROCESS_PARAMETERS, Flags), "Flags"),
        (
            offset_of!(RTL_USER_PROCESS_PARAMETERS, ConsoleHandle),
            "ConsoleHandle",
        ),
        (
            offset_of!(RTL_USER_PROCESS_PARAMETERS, StandardInput),
            "StandardInput",
        ),
        (
            offset_of!(RTL_USER_PROCESS_PARAMETERS, StandardOutput),
            "StandardOutput",
        ),
        (
            offset_of!(RTL_USER_PROCESS_PARAMETERS, StandardError),
            "StandardError",
        ),
        (
            offset_of!(RTL_USER_PROCESS_PARAMETERS, CurrentDirectory),
            "CurrentDirectory",
        ),
        (offset_of!(RTL_USER_PROCESS_PARAMETERS, DllPath), "DllPath"),
        (
            offset_of!(RTL_USER_PROCESS_PARAMETERS, ImagePathName),
            "ImagePathName",
        ),
        (
            offset_of!(RTL_USER_PROCESS_PARAMETERS, CommandLine),
            "CommandLine",
        ),
        (
            offset_of!(RTL_USER_PROCESS_PARAMETERS, Environment),
            "Environment",
        ),
        (
            offset_of!(RTL_USER_PROCESS_PARAMETERS, WindowTitle),
            "WindowTitle",
        ),
        (
            offset_of!(RTL_USER_PROCESS_PARAMETERS, CurrentDirectores),
            "CurrentDirectores",
        ),
        (
            offset_of!(RTL_USER_PROCESS_PARAMETERS, EnvironmentSize),
            "EnvironmentSize",
        ),
        (
            offset_of!(RTL_USER_PROCESS_PARAMETERS, DefaultThreadpoolThreadMaximum),
            "DefaultThreadpoolThreadMaximum",
        ),
    ] {
        assert_eq!(
            actual,
            offset(&pp, "_RTL_USER_PROCESS_PARAMETERS", field_name),
            "{field_name}"
        );
    }

    let peb = types.layout("_PEB").expect("_PEB");
    assert_eq!(size_of::<PEB>(), peb.size as usize);
    for (actual, field_name) in [
        (
            offset_of!(PEB, InheritedAddressSpace),
            "InheritedAddressSpace",
        ),
        (offset_of!(PEB, BeingDebugged), "BeingDebugged"),
        (offset_of!(PEB, Mutant), "Mutant"),
        (offset_of!(PEB, ImageBaseAddress), "ImageBaseAddress"),
        (offset_of!(PEB, Ldr), "Ldr"),
        (offset_of!(PEB, ProcessParameters), "ProcessParameters"),
        (offset_of!(PEB, ProcessHeap), "ProcessHeap"),
        (offset_of!(PEB, FastPebLock), "FastPebLock"),
        (offset_of!(PEB, CrossProcessFlags), "CrossProcessFlags"),
        (offset_of!(PEB, KernelCallbackTable), "KernelCallbackTable"),
        (offset_of!(PEB, ApiSetMap), "ApiSetMap"),
        (offset_of!(PEB, TlsBitmap), "TlsBitmap"),
        (offset_of!(PEB, AnsiCodePageData), "AnsiCodePageData"),
        (offset_of!(PEB, OemCodePageData), "OemCodePageData"),
        (
            offset_of!(PEB, UnicodeCaseTableData),
            "UnicodeCaseTableData",
        ),
        (offset_of!(PEB, NumberOfProcessors), "NumberOfProcessors"),
        (offset_of!(PEB, NtGlobalFlag), "NtGlobalFlag"),
        (
            offset_of!(PEB, CriticalSectionTimeout),
            "CriticalSectionTimeout",
        ),
        (offset_of!(PEB, HeapSegmentReserve), "HeapSegmentReserve"),
        (offset_of!(PEB, ProcessHeaps), "ProcessHeaps"),
        (offset_of!(PEB, LoaderLock), "LoaderLock"),
        (offset_of!(PEB, OSMajorVersion), "OSMajorVersion"),
        (offset_of!(PEB, OSMinorVersion), "OSMinorVersion"),
        (offset_of!(PEB, OSBuildNumber), "OSBuildNumber"),
        (offset_of!(PEB, OSPlatformId), "OSPlatformId"),
        (offset_of!(PEB, ImageSubsystem), "ImageSubsystem"),
        (
            offset_of!(PEB, ActiveProcessAffinityMask),
            "ActiveProcessAffinityMask",
        ),
        (offset_of!(PEB, SessionId), "SessionId"),
        (offset_of!(PEB, MinimumStackCommit), "MinimumStackCommit"),
    ] {
        assert_eq!(
            actual,
            offset(&peb, "_PEB", field_name),
            "_PEB.{field_name}"
        );
    }

    let teb = types.layout("_TEB").expect("_TEB");
    assert_eq!(size_of::<TEB>(), teb.size as usize);
    for (actual, field_name) in [
        (offset_of!(TEB, NtTib), "NtTib"),
        (offset_of!(TEB, ClientId), "ClientId"),
        (
            offset_of!(TEB, ProcessEnvironmentBlock),
            "ProcessEnvironmentBlock",
        ),
        (offset_of!(TEB, LastErrorValue), "LastErrorValue"),
        (offset_of!(TEB, CurrentLocale), "CurrentLocale"),
        (offset_of!(TEB, ActivationStack), "_ActivationStack"),
        (
            offset_of!(TEB, ActivationContextStackPointer),
            "ActivationContextStackPointer",
        ),
        (offset_of!(TEB, RealClientId), "RealClientId"),
        (offset_of!(TEB, LastStatusValue), "LastStatusValue"),
        (offset_of!(TEB, StaticUnicodeString), "StaticUnicodeString"),
        (offset_of!(TEB, StaticUnicodeBuffer), "StaticUnicodeBuffer"),
        (offset_of!(TEB, DeallocationStack), "DeallocationStack"),
        (offset_of!(TEB, TlsSlots), "TlsSlots"),
        (offset_of!(TEB, TlsLinks), "TlsLinks"),
        (offset_of!(TEB, HardErrorMode), "HardErrorMode"),
        (offset_of!(TEB, IdealProcessorValue), "IdealProcessorValue"),
        (
            offset_of!(TEB, GuaranteedStackBytes),
            "GuaranteedStackBytes",
        ),
        (offset_of!(TEB, TlsExpansionSlots), "TlsExpansionSlots"),
        (offset_of!(TEB, CrossTebFlags), "CrossTebFlags"),
        (offset_of!(TEB, SameTebFlags), "SameTebFlags"),
    ] {
        assert_eq!(
            actual,
            offset(&teb, "_TEB", field_name),
            "_TEB.{field_name}"
        );
    }
}

fn offset(layout: &Layout, ty: &str, field: &str) -> usize {
    let member = layout
        .member(field)
        .unwrap_or_else(|| panic!("{ty} has no field {field}"));
    assert_eq!(member.bits, None, "{ty}.{field} is a bit field");
    member.offset as usize
}

#[test]
fn processor_block_matches_the_kernel() {
    let Some(types) = kernel_types() else { return };
    let kpcr = types.layout("_KPCR").expect("_KPCR");
    let kprcb = types.layout("_KPRCB").expect("_KPRCB");
    let l = pcr::X86_64;
    assert_eq!(l.self_ptr, offset(&kpcr, "_KPCR", "Self"));
    assert_eq!(l.current_prcb, offset(&kpcr, "_KPCR", "CurrentPrcb"));
    assert_eq!(l.used_self, Some(offset(&kpcr, "_KPCR", "Used_Self")));
    assert_eq!(l.prcb, offset(&kpcr, "_KPCR", "Prcb"));
    assert_eq!(
        l.current_thread,
        l.prcb + offset(&kprcb, "_KPRCB", "CurrentThread"),
        "what the WDK's inlined KeGetCurrentThread reads"
    );
    assert_eq!(l.number, l.prcb + offset(&kprcb, "_KPRCB", "Number"));
    assert_eq!(
        l.legacy_number,
        Some(l.prcb + offset(&kprcb, "_KPRCB", "LegacyNumber"))
    );
    assert_eq!(
        l.group_set_member,
        l.prcb + offset(&kprcb, "_KPRCB", "GroupSetMember")
    );
    assert_eq!(l.group, l.prcb + offset(&kprcb, "_KPRCB", "Group"));
    assert_eq!(
        l.group_index,
        l.prcb + offset(&kprcb, "_KPRCB", "GroupIndex")
    );
    let aff_ex = types.layout("_KAFFINITY_EX").expect("_KAFFINITY_EX");
    assert_eq!(
        core::mem::size_of::<crate::ke::KAFFINITY_EX>(),
        aff_ex.size as usize
    );
    assert_eq!(
        core::mem::offset_of!(crate::ke::KAFFINITY_EX, Count),
        offset(&aff_ex, "_KAFFINITY_EX", "Count")
    );
    assert_eq!(
        core::mem::offset_of!(crate::ke::KAFFINITY_EX, Size),
        offset(&aff_ex, "_KAFFINITY_EX", "Size")
    );
    assert_eq!(
        core::mem::offset_of!(crate::ke::KAFFINITY_EX, Bitmap),
        offset(&aff_ex, "_KAFFINITY_EX", "Bitmap")
    );
    // The control region ends with the processor block.
    assert_eq!(l.size, kpcr.size as usize);
    assert_eq!(kpcr.size as usize, l.prcb + kprcb.size as usize);
    eprintln!(
        "x64: processor block matches the kernel symbols (KPCR {:#x} bytes)",
        kpcr.size
    );
}

#[test]
fn queued_lock_handle_matches_the_kernel() {
    use crate::ke::{KLOCK_QUEUE_HANDLE, KSPIN_LOCK_QUEUE};
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let handle = types
        .layout("_KLOCK_QUEUE_HANDLE")
        .expect("_KLOCK_QUEUE_HANDLE");
    let queue = types
        .layout("_KSPIN_LOCK_QUEUE")
        .expect("_KSPIN_LOCK_QUEUE");
    assert_eq!(size_of::<KLOCK_QUEUE_HANDLE>(), handle.size as usize);
    assert_eq!(
        offset_of!(KLOCK_QUEUE_HANDLE, OldIrql),
        offset(&handle, "_KLOCK_QUEUE_HANDLE", "OldIrql")
    );
    assert_eq!(size_of::<KSPIN_LOCK_QUEUE>(), queue.size as usize);
    assert_eq!(
        offset_of!(KSPIN_LOCK_QUEUE, Lock),
        offset(&queue, "_KSPIN_LOCK_QUEUE", "Lock")
    );
}

#[test]
fn shared_data_page_matches_the_kernel() {
    use crate::ke::*;
    let Some(types) = kernel_types() else { return };
    let page = types
        .layout("_KUSER_SHARED_DATA")
        .expect("_KUSER_SHARED_DATA");
    let field = |name| offset(&page, "_KUSER_SHARED_DATA", name);
    assert_eq!(SHARED_TICK_MULTIPLIER, field("TickCountMultiplier"));
    assert_eq!(SHARED_INTERRUPT_TIME, field("InterruptTime"));
    assert_eq!(SHARED_SYSTEM_TIME, field("SystemTime"));
    assert_eq!(SHARED_TIME_ZONE_BIAS, field("TimeZoneBias"));
    assert_eq!(SHARED_IMAGE_NUMBER_LOW, field("ImageNumberLow"));
    assert_eq!(SHARED_IMAGE_NUMBER_HIGH, field("ImageNumberHigh"));
    assert_eq!(SHARED_NT_SYSTEM_ROOT, field("NtSystemRoot"));
    assert_eq!(SHARED_LARGE_PAGE_MINIMUM, field("LargePageMinimum"));
    assert_eq!(SHARED_NT_BUILD_NUMBER, field("NtBuildNumber"));
    assert_eq!(SHARED_NT_PRODUCT_TYPE, field("NtProductType"));
    assert_eq!(SHARED_PRODUCT_TYPE_IS_VALID, field("ProductTypeIsValid"));
    assert_eq!(
        SHARED_NATIVE_PROCESSOR_ARCHITECTURE,
        field("NativeProcessorArchitecture")
    );
    assert_eq!(SHARED_NT_MAJOR_VERSION, field("NtMajorVersion"));
    assert_eq!(SHARED_NT_MINOR_VERSION, field("NtMinorVersion"));
    assert_eq!(SHARED_PROCESSOR_FEATURES, field("ProcessorFeatures"));
    assert_eq!(SHARED_MITIGATION_POLICIES, field("MitigationPolicies"));
    assert_eq!(SHARED_CYCLES_PER_YIELD, field("CyclesPerYield"));
    assert_eq!(
        SHARED_NUMBER_OF_PHYSICAL_PAGES,
        field("NumberOfPhysicalPages")
    );
    assert_eq!(SHARED_DATA_FLAGS, field("SharedDataFlags"));
    assert_eq!(SHARED_TEST_RET_INSTRUCTION, field("TestRetInstruction"));
    assert_eq!(SHARED_QPC_FREQUENCY, field("QpcFrequency"));
    assert_eq!(SHARED_SYSTEM_CALL, field("SystemCall"));
    assert_eq!(SHARED_TICK_COUNT, field("TickCount"));
    assert_eq!(SHARED_COOKIE, field("Cookie"));
    assert_eq!(
        SHARED_UNPARKED_PROCESSOR_COUNT,
        field("UnparkedProcessorCount")
    );
    assert_eq!(
        SHARED_IMAGE_FILE_EXECUTION_OPTIONS,
        field("ImageFileExecutionOptions")
    );
    assert_eq!(SHARED_ACTIVE_PROCESSOR_COUNT, field("ActiveProcessorCount"));
    assert_eq!(SHARED_ACTIVE_GROUP_COUNT, field("ActiveGroupCount"));
    assert_eq!(SHARED_QPC_DATA, field("QpcData"));
    assert_eq!(SHARED_XSTATE, field("XState"));
    let xstate = types
        .layout("_XSTATE_CONFIGURATION")
        .expect("_XSTATE_CONFIGURATION");
    let config = |name| field("XState") + offset(&xstate, "_XSTATE_CONFIGURATION", name);
    assert_eq!(SHARED_XSTATE_ENABLED, config("EnabledFeatures"));
    assert_eq!(
        SHARED_XSTATE_SUPERVISOR,
        config("EnabledUserVisibleSupervisorFeatures")
    );
    assert!(page.size <= 4096, "it must fit the one page NK maps");
    // Each time is low word, high word, high word again.
    let time = types.layout("_KSYSTEM_TIME").expect("_KSYSTEM_TIME");
    assert_eq!(
        (time.size, offset(&time, "_KSYSTEM_TIME", "High2Time")),
        (12, 8)
    );
}

#[test]
fn dpc_matches_the_kernel() {
    use crate::ke::KDPC;
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let dpc = types.layout("_KDPC").expect("_KDPC");
    let field = |name| offset(&dpc, "_KDPC", name);
    assert_eq!(size_of::<KDPC>(), dpc.size as usize);
    assert_eq!(offset_of!(KDPC, Type), field("Type"));
    assert_eq!(offset_of!(KDPC, Importance), field("Importance"));
    assert_eq!(offset_of!(KDPC, Number), field("Number"));
    assert_eq!(offset_of!(KDPC, DpcListEntry), field("DpcListEntry"));
    assert_eq!(
        offset_of!(KDPC, ProcessorHistory),
        field("ProcessorHistory")
    );
    assert_eq!(offset_of!(KDPC, DeferredRoutine), field("DeferredRoutine"));
    assert_eq!(offset_of!(KDPC, DeferredContext), field("DeferredContext"));
    assert_eq!(offset_of!(KDPC, SystemArgument1), field("SystemArgument1"));
    assert_eq!(offset_of!(KDPC, SystemArgument2), field("SystemArgument2"));
    assert_eq!(offset_of!(KDPC, DpcData), field("DpcData"));
}

#[test]
fn interrupt_object_matches_the_kernel() {
    use crate::interrupt::KINTERRUPT;
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let interrupt = types.layout("_KINTERRUPT").expect("_KINTERRUPT");
    let field = |name| offset(&interrupt, "_KINTERRUPT", name);
    assert_eq!(size_of::<KINTERRUPT>(), interrupt.size as usize);
    macro_rules! same {
        ($($name:ident),*) => {
            $(assert_eq!(offset_of!(KINTERRUPT, $name), field(stringify!($name)));)*
        };
    }
    same!(
        Type,
        Size,
        InterruptListEntry,
        ServiceRoutine,
        MessageServiceRoutine,
        MessageIndex,
        ServiceContext,
        SpinLock,
        TickCount,
        ActualLock,
        DispatchAddress,
        Vector,
        Irql,
        SynchronizeIrql,
        FloatingSave,
        Connected,
        Number,
        ShareVector,
        EmulateActiveBoth,
        ActiveCount,
        InternalState,
        Mode,
        Polarity,
        ServiceCount,
        DispatchCount,
        PassiveEvent,
        TrapFrame,
        DisconnectData,
        ServiceThread,
        ConnectionData,
        IntTrackEntry,
        IsrDpcStats,
        RedirectObject,
        PhysicalDeviceObject
    );
}

#[test]
fn dma_structures_match_the_kernel() {
    use crate::dma::*;
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    // Every field of a structure, by name.
    macro_rules! same {
        ($ty:ident, $name:literal: $($field:ident),* $(,)?) => {{
            let layout = types.layout($name).expect($name);
            assert_eq!(size_of::<$ty>(), layout.size as usize, $name);
            $(assert_eq!(
                offset_of!($ty, $field),
                offset(&layout, $name, stringify!($field)),
                concat!($name, ".", stringify!($field))
            );)*
        }};
    }
    same!(DEVICE_DESCRIPTION, "_DEVICE_DESCRIPTION":
        Version, Master, ScatterGather, DemandMode, AutoInitialize, Dma32BitAddresses,
        IgnoreCount, Reserved1, Dma64BitAddresses, BusNumber, DmaChannel, InterfaceType,
        DmaWidth, DmaSpeed, MaximumLength, DmaPort, DmaAddressWidth, DmaControllerInstance,
        DmaRequestLine, DeviceAddress);
    same!(DMA_ADAPTER, "_DMA_ADAPTER": Version, Size, DmaOperations);
    same!(DMA_OPERATIONS, "_DMA_OPERATIONS":
        Size, PutDmaAdapter, AllocateCommonBuffer, FreeCommonBuffer, AllocateAdapterChannel,
        FlushAdapterBuffers, FreeAdapterChannel, FreeMapRegisters, MapTransfer,
        GetDmaAlignment, ReadDmaCounter, GetScatterGatherList, PutScatterGatherList,
        CalculateScatterGatherList, BuildScatterGatherList, BuildMdlFromScatterGatherList,
        GetDmaAdapterInfo, GetDmaTransferInfo, InitializeDmaTransferContext,
        AllocateCommonBufferEx, AllocateAdapterChannelEx, ConfigureAdapterChannel,
        CancelAdapterChannel, MapTransferEx, GetScatterGatherListEx,
        BuildScatterGatherListEx, FlushAdapterBuffersEx, FreeAdapterObject,
        CancelMappedTransfer, AllocateDomainCommonBuffer, FlushDmaBuffer, JoinDmaDomain,
        LeaveDmaDomain, GetDmaDomain, AllocateCommonBufferWithBounds,
        AllocateCommonBufferVector, GetCommonBufferFromVectorByIndex,
        FreeCommonBufferFromVector, FreeCommonBufferVector);
    same!(SCATTER_GATHER_LIST, "_SCATTER_GATHER_LIST": NumberOfElements, Reserved, Elements);
    same!(SCATTER_GATHER_ELEMENT, "_SCATTER_GATHER_ELEMENT": Address, Length, Reserved);
    same!(DMA_IOMMU_INTERFACE, "_DMA_IOMMU_INTERFACE":
        Version, CreateDomain, DeleteDomain, AttachDevice, DetachDevice, FlushDomain,
        FlushDomainByVaList, QueryInputMappings, MapLogicalRange, UnmapLogicalRange,
        MapIdentityRange, UnmapIdentityRange, SetDeviceFaultReporting, ConfigureDomain);
    same!(DOMAIN_CONFIGURATION, "_DOMAIN_CONFIGURATION": Type, Arm64);
    // The two info structures are a version and a union; NK declares
    // the union's largest member in line.
    let info = types
        .layout("_DMA_ADAPTER_INFO")
        .expect("_DMA_ADAPTER_INFO");
    let v1 = types
        .layout("_DMA_ADAPTER_INFO_V1")
        .expect("_DMA_ADAPTER_INFO_V1");
    let at = offset(&info, "_DMA_ADAPTER_INFO", "V1");
    assert_eq!(size_of::<DMA_ADAPTER_INFO>(), info.size as usize);
    for (field, mine) in [
        (
            "ReadDmaCounterAvailable",
            offset_of!(DMA_ADAPTER_INFO, ReadDmaCounterAvailable),
        ),
        (
            "ScatterGatherLimit",
            offset_of!(DMA_ADAPTER_INFO, ScatterGatherLimit),
        ),
        (
            "DmaAddressWidth",
            offset_of!(DMA_ADAPTER_INFO, DmaAddressWidth),
        ),
        ("Flags", offset_of!(DMA_ADAPTER_INFO, Flags)),
        (
            "MinimumTransferUnit",
            offset_of!(DMA_ADAPTER_INFO, MinimumTransferUnit),
        ),
    ] {
        assert_eq!(
            mine,
            at + offset(&v1, "_DMA_ADAPTER_INFO_V1", field),
            "{field}"
        );
    }
    let transfer = types
        .layout("_DMA_TRANSFER_INFO")
        .expect("_DMA_TRANSFER_INFO");
    let v2 = types
        .layout("_DMA_TRANSFER_INFO_V2")
        .expect("_DMA_TRANSFER_INFO_V2");
    let at = offset(&transfer, "_DMA_TRANSFER_INFO", "V2");
    assert_eq!(size_of::<DMA_TRANSFER_INFO>(), transfer.size as usize);
    assert_eq!(
        offset_of!(DMA_TRANSFER_INFO, LogicalPageCount),
        at + offset(&v2, "_DMA_TRANSFER_INFO_V2", "LogicalPageCount")
    );
}

#[test]
fn timer_matches_the_kernel() {
    use crate::ke::{DISPATCHER_HEADER, KTIMER, TIMER_INSERTED};
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let header = types
        .layout("_DISPATCHER_HEADER")
        .expect("_DISPATCHER_HEADER");
    let field = |name| offset(&header, "_DISPATCHER_HEADER", name);
    assert_eq!(size_of::<DISPATCHER_HEADER>(), header.size as usize);
    assert_eq!(offset_of!(DISPATCHER_HEADER, Type), field("Type"));
    assert_eq!(
        offset_of!(DISPATCHER_HEADER, TimerControlFlags),
        field("TimerControlFlags")
    );
    assert_eq!(offset_of!(DISPATCHER_HEADER, Hand), field("Hand"));
    assert_eq!(
        offset_of!(DISPATCHER_HEADER, TimerMiscFlags),
        field("TimerMiscFlags")
    );
    assert_eq!(
        offset_of!(DISPATCHER_HEADER, SignalState),
        field("SignalState")
    );
    assert_eq!(
        offset_of!(DISPATCHER_HEADER, WaitListHead),
        field("WaitListHead")
    );
    let inserted = header.member("Inserted").expect("Inserted");
    assert_eq!(
        (inserted.offset as usize, inserted.bits),
        (
            offset_of!(DISPATCHER_HEADER, TimerMiscFlags),
            Some((TIMER_INSERTED.trailing_zeros() as u8, 1))
        )
    );

    let timer = types.layout("_KTIMER").expect("_KTIMER");
    let field = |name| offset(&timer, "_KTIMER", name);
    assert_eq!(size_of::<KTIMER>(), timer.size as usize);
    assert_eq!(offset_of!(KTIMER, Header), field("Header"));
    assert_eq!(offset_of!(KTIMER, DueTime), field("DueTime"));
    assert_eq!(offset_of!(KTIMER, TimerListEntry), field("TimerListEntry"));
    assert_eq!(offset_of!(KTIMER, Dpc), field("Dpc"));
    assert_eq!(offset_of!(KTIMER, Processor), field("Processor"));
    assert_eq!(offset_of!(KTIMER, TimerType), field("TimerType"));
    assert_eq!(offset_of!(KTIMER, Period), field("Period"));
}

#[test]
fn thread_matches_the_kernel() {
    use crate::field::Field;
    use crate::thread::*;
    let Some(types) = kernel_types() else { return };
    let kthread = types.layout("_KTHREAD").expect("_KTHREAD");
    let ethread = types.layout("_ETHREAD").expect("_ETHREAD");
    let check = |layout: &Layout, ty: &str, name: &str, tok: (usize, usize)| {
        let m = layout
            .member(name)
            .unwrap_or_else(|| panic!("{ty} has no member {name}"));
        assert_eq!(tok.0, m.offset as usize, "{ty}.{name} offset");
        assert_eq!(
            Some(tok.1 as u64),
            types.member_size(m).expect("member size"),
            "{ty}.{name} size"
        );
    };
    fn pair<T>(f: Field<ETHREAD, T>) -> (usize, usize) {
        (f.offset(), f.size())
    }
    let kfield = |name| offset(&kthread, "_KTHREAD", name);
    assert_eq!(KTHREAD_SIZE, kthread.size as usize);
    assert_eq!(ETHREAD_SIZE, ethread.size as usize);
    assert_eq!(offset(&ethread, "_ETHREAD", "Tcb"), 0);
    check(&kthread, "_KTHREAD", "Header", pair(field::HEADER));
    check(
        &kthread,
        "_KTHREAD",
        "InitialStack",
        pair(field::INITIAL_STACK),
    );
    check(&kthread, "_KTHREAD", "StackLimit", pair(field::STACK_LIMIT));
    check(&kthread, "_KTHREAD", "StackBase", pair(field::STACK_BASE));
    check(
        &kthread,
        "_KTHREAD",
        "KernelStack",
        pair(field::KERNEL_STACK),
    );
    check(
        &kthread,
        "_KTHREAD",
        "StateSaveArea",
        pair(field::STATE_SAVE_AREA),
    );
    check(
        &kthread,
        "_KTHREAD",
        "SchedulingGroup",
        pair(field::SCHEDULING_GROUP),
    );
    check(&kthread, "_KTHREAD", "Running", pair(field::RUNNING));
    check(&kthread, "_KTHREAD", "Alerted", pair(field::ALERTED));
    check(&kthread, "_KTHREAD", "MiscFlags", pair(field::MISC_FLAGS));
    check(
        &kthread,
        "_KTHREAD",
        "SystemCallNumber",
        pair(field::SYSTEM_CALL_NUMBER),
    );
    check(
        &kthread,
        "_KTHREAD",
        "FirstArgument",
        pair(field::FIRST_ARGUMENT),
    );
    check(&kthread, "_KTHREAD", "TrapFrame", pair(field::TRAP_FRAME));
    check(&kthread, "_KTHREAD", "ApcState", pair(field::APC_STATE));
    check(&kthread, "_KTHREAD", "Priority", pair(field::PRIORITY));
    check(
        &kthread,
        "_KTHREAD",
        "UserIdealProcessor",
        pair(field::USER_IDEAL_PROCESSOR),
    );
    check(&kthread, "_KTHREAD", "WaitStatus", pair(field::WAIT_STATUS));
    check(
        &kthread,
        "_KTHREAD",
        "WaitListEntry",
        pair(field::WAIT_LIST_ENTRY),
    );
    check(&kthread, "_KTHREAD", "Teb", pair(field::TEB));
    check(&kthread, "_KTHREAD", "Timer", pair(field::TIMER));
    check(&kthread, "_KTHREAD", "WaitBlock", pair(field::WAIT_BLOCK));
    check(&kthread, "_KTHREAD", "State", pair(field::STATE));
    check(&kthread, "_KTHREAD", "WaitIrql", pair(field::WAIT_IRQL));
    check(&kthread, "_KTHREAD", "WaitMode", pair(field::WAIT_MODE));
    check(
        &kthread,
        "_KTHREAD",
        "Win32Thread",
        pair(field::WIN32_THREAD),
    );
    check(
        &kthread,
        "_KTHREAD",
        "KernelApcDisable",
        pair(field::KERNEL_APC_DISABLE),
    );
    check(
        &kthread,
        "_KTHREAD",
        "SpecialApcDisable",
        pair(field::SPECIAL_APC_DISABLE),
    );
    assert_eq!(KERNEL_APC_DISABLE, kfield("CombinedApcDisable"));
    assert_eq!(KERNEL_APC_DISABLE + 2, SPECIAL_APC_DISABLE);
    check(
        &kthread,
        "_KTHREAD",
        "NextProcessor",
        pair(field::NEXT_PROCESSOR),
    );
    check(&kthread, "_KTHREAD", "Process", pair(field::PROCESS));
    check(
        &kthread,
        "_KTHREAD",
        "PreviousMode",
        pair(field::PREVIOUS_MODE),
    );
    check(
        &kthread,
        "_KTHREAD",
        "BasePriority",
        pair(field::BASE_PRIORITY),
    );
    check(
        &kthread,
        "_KTHREAD",
        "PriorityDecrement",
        pair(field::PRIORITY_DECREMENT),
    );
    check(
        &kthread,
        "_KTHREAD",
        "ApcStateIndex",
        pair(field::APC_STATE_INDEX),
    );
    check(
        &kthread,
        "_KTHREAD",
        "IdealProcessor",
        pair(field::IDEAL_PROCESSOR),
    );
    check(
        &kthread,
        "_KTHREAD",
        "SavedApcState",
        pair(field::SAVED_APC_STATE),
    );
    check(&kthread, "_KTHREAD", "Saturation", pair(field::SATURATION));
    check(
        &kthread,
        "_KTHREAD",
        "QueueListEntry",
        pair(field::QUEUE_LIST_ENTRY),
    );
    check(
        &kthread,
        "_KTHREAD",
        "SchedulerApc",
        pair(field::SCHEDULER_APC),
    );
    check(
        &kthread,
        "_KTHREAD",
        "SuspendEvent",
        pair(field::SUSPEND_EVENT),
    );
    check(
        &kthread,
        "_KTHREAD",
        "CallbackNestingLevel",
        pair(field::CALLBACK_NESTING_LEVEL),
    );
    check(
        &kthread,
        "_KTHREAD",
        "MutantListHead",
        pair(field::MUTANT_LIST_HEAD),
    );

    // `Affinity` / `UserAffinity` are `_GROUP_AFFINITY` whose `Mask` sits at
    // offset 0 and `Group` (`u16`) at offset 8 (within the 10-byte union fill).
    let affinity = types.layout("_GROUP_AFFINITY").expect("_GROUP_AFFINITY");
    let mask_m = affinity.member("Mask").expect("_GROUP_AFFINITY.Mask");
    let group_m = affinity.member("Group").expect("_GROUP_AFFINITY.Group");
    assert_eq!(mask_m.offset, 0);
    assert_eq!(group_m.offset, 8);
    assert_eq!(
        Some(field::AFFINITY.size() as u64),
        types.member_size(mask_m).expect("Mask size")
    );
    assert_eq!(
        Some(field::USER_AFFINITY.size() as u64),
        types.member_size(mask_m).expect("Mask size")
    );
    assert_eq!(
        Some(field::AFFINITY_GROUP.size() as u64),
        types.member_size(group_m).expect("Group size")
    );
    assert_eq!(
        Some(field::USER_AFFINITY_GROUP.size() as u64),
        types.member_size(group_m).expect("Group size")
    );
    assert_eq!(AFFINITY, kfield("Affinity"));
    assert_eq!(USER_AFFINITY, kfield("UserAffinity"));
    assert_eq!(field::AFFINITY_GROUP.offset(), kfield("Affinity") + 8);
    assert_eq!(
        field::USER_AFFINITY_GROUP.offset(),
        kfield("UserAffinity") + 8
    );

    let alertable = kthread.member("Alertable").expect("_KTHREAD.Alertable");
    assert_eq!(alertable.offset as usize, MISC_FLAGS);
    assert_eq!(
        alertable.bits,
        Some((MISC_FLAG_ALERTABLE.trailing_zeros() as u8, 1))
    );
    check(&ethread, "_ETHREAD", "CreateTime", pair(field::CREATE_TIME));
    check(
        &ethread,
        "_ETHREAD",
        "StartAddress",
        pair(field::START_ADDRESS),
    );
    check(&ethread, "_ETHREAD", "Cid", pair(field::CID));
    check(
        &ethread,
        "_ETHREAD",
        "ClientSecurity",
        pair(field::CLIENT_SECURITY),
    );
    check(
        &ethread,
        "_ETHREAD",
        "TopLevelIrp",
        pair(field::TOP_LEVEL_IRP),
    );
    check(
        &ethread,
        "_ETHREAD",
        "DeviceToVerify",
        pair(field::DEVICE_TO_VERIFY),
    );
    check(
        &ethread,
        "_ETHREAD",
        "CrossThreadFlags",
        pair(field::CROSS_THREAD_FLAGS),
    );
    check(
        &ethread,
        "_ETHREAD",
        "CacheManagerActive",
        pair(field::CACHE_MANAGER_ACTIVE),
    );
    check(
        &ethread,
        "_ETHREAD",
        "DisablePageFaultClustering",
        pair(field::DISABLE_PAGE_FAULT_CLUSTERING),
    );
    check(
        &ethread,
        "_ETHREAD",
        "IoBoostCount",
        pair(field::IO_BOOST_COUNT),
    );
    check(
        &ethread,
        "_ETHREAD",
        "IoQoSBoostCount",
        pair(field::IO_QOS_BOOST_COUNT),
    );
    check(&ethread, "_ETHREAD", "ActivityId", pair(field::ACTIVITY_ID));
    check(&ethread, "_ETHREAD", "Silo", pair(field::SILO));
    let impersonating = ethread
        .member("ActiveImpersonationInfo")
        .expect("_ETHREAD.ActiveImpersonationInfo");
    assert_eq!(impersonating.offset as usize, CROSS_THREAD_FLAGS);
    assert_eq!(
        impersonating.bits,
        Some((ACTIVE_IMPERSONATION_INFO.trailing_zeros() as u8, 1))
    );
    let hard_errors = ethread
        .member("HardErrorsAreDisabled")
        .expect("_ETHREAD.HardErrorsAreDisabled");
    assert_eq!(hard_errors.offset as usize, CROSS_THREAD_FLAGS);
    assert_eq!(
        hard_errors.bits,
        Some((HARD_ERRORS_ARE_DISABLED.trailing_zeros() as u8, 1))
    );
    for (name, shift) in [
        ("ThreadIoPriority", THREAD_IO_PRIORITY_SHIFT),
        ("ThreadPagePriority", THREAD_PAGE_PRIORITY_SHIFT),
    ] {
        let member = ethread.member(name).expect(name);
        assert_eq!(member.offset as usize, CROSS_THREAD_FLAGS);
        assert_eq!(member.bits, Some((shift as u8, 3)));
    }
    // The fields NK keeps inside the wait blocks' spare room are where
    // the blocks' used fields are not.
    let block = core::mem::size_of::<crate::ke::KWAIT_BLOCK>();
    for inside in [STATE, kfield("WaitIrql")] {
        let at = (inside - WAIT_BLOCK) % block;
        assert!(
            (20..24).contains(&at) || at >= 40,
            "{inside:#x} overlaps a wait block field"
        );
    }
    let system_affinity = kthread
        .member("SystemAffinityActive")
        .expect("_KTHREAD.SystemAffinityActive");
    assert_eq!(system_affinity.offset as usize, MISC_FLAGS);
    assert_eq!(
        system_affinity.bits,
        Some((MISC_FLAG_SYSTEM_AFFINITY_ACTIVE.trailing_zeros() as u8, 1))
    );
    let apc_state = types.layout("_KAPC_STATE").expect("_KAPC_STATE");
    {
        use crate::ke::KAPC_STATE;
        use core::mem::{offset_of, size_of};
        let saved = |name| offset(&apc_state, "_KAPC_STATE", name);
        assert_eq!(size_of::<KAPC_STATE>(), apc_state.size as usize);
        assert_eq!(offset_of!(KAPC_STATE, ApcListHead), saved("ApcListHead"));
        assert_eq!(offset_of!(KAPC_STATE, Process), saved("Process"));
        assert_eq!(
            offset_of!(KAPC_STATE, InProgressFlags),
            saved("InProgressFlags")
        );
        assert_eq!(
            offset_of!(KAPC_STATE, KernelApcPending),
            saved("KernelApcPending")
        );
        assert_eq!(
            offset_of!(KAPC_STATE, UserApcPendingAll),
            saved("UserApcPendingAll")
        );
    }
    let apc_proc_m = apc_state.member("Process").expect("_KAPC_STATE.Process");
    assert_eq!(
        APC_STATE_PROCESS,
        kfield("ApcState") + apc_proc_m.offset as usize
    );
    assert_eq!(
        Some(field::APC_STATE_PROCESS.size() as u64),
        types
            .member_size(apc_proc_m)
            .expect("ApcState.Process size")
    );
    let queueable = kthread
        .member("ApcQueueable")
        .expect("_KTHREAD.ApcQueueable");
    assert_eq!(queueable.offset as usize, MISC_FLAGS);
    assert_eq!(
        queueable.bits,
        Some((MISC_FLAG_APC_QUEUEABLE.trailing_zeros() as u8, 1))
    );
    for (flag, name) in [
        (crate::ke::KERNEL_APC_IN_PROGRESS, "KernelApcInProgress"),
        (crate::ke::SPECIAL_APC_IN_PROGRESS, "SpecialApcInProgress"),
    ] {
        let member = apc_state.member(name).expect(name);
        assert_eq!(
            member.offset as usize,
            core::mem::offset_of!(crate::ke::KAPC_STATE, InProgressFlags)
        );
        assert_eq!(member.bits, Some((flag.trailing_zeros() as u8, 1)));
    }
    {
        use crate::ke::KAPC;
        use core::mem::{offset_of, size_of};
        let apc = types.layout("_KAPC").expect("_KAPC");
        let field = |name| offset(&apc, "_KAPC", name);
        assert_eq!(size_of::<KAPC>(), apc.size as usize);
        assert_eq!(offset_of!(KAPC, Type), field("Type"));
        assert_eq!(offset_of!(KAPC, Size), field("Size"));
        assert_eq!(offset_of!(KAPC, Thread), field("Thread"));
        assert_eq!(offset_of!(KAPC, ApcListEntry), field("ApcListEntry"));
        // The public symbols name the three routines `Reserved[3]`; the
        // order is KeInitializeApc's.
        assert_eq!(offset_of!(KAPC, KernelRoutine), field("Reserved"));
        assert_eq!(offset_of!(KAPC, NormalContext), field("Reserved") + 0x18);
        assert_eq!(offset_of!(KAPC, NormalContext), field("NormalContext"));
        assert_eq!(offset_of!(KAPC, SystemArgument1), field("SystemArgument1"));
        assert_eq!(offset_of!(KAPC, SystemArgument2), field("SystemArgument2"));
        assert_eq!(offset_of!(KAPC, ApcStateIndex), field("ApcStateIndex"));
        assert_eq!(offset_of!(KAPC, ApcMode), field("ApcMode"));
        assert_eq!(offset_of!(KAPC, Inserted), field("Inserted"));
    }
    let system = kthread
        .member("SystemThread")
        .expect("_KTHREAD.SystemThread");
    assert_eq!(system.offset as usize, MISC_FLAGS);
    assert_eq!(
        system.bits,
        Some((MISC_FLAG_SYSTEM_THREAD.trailing_zeros() as u8, 1))
    );
    let cid = types.layout("_CLIENT_ID").expect("_CLIENT_ID");
    assert_eq!(offset(&cid, "_CLIENT_ID", "UniqueProcess"), 0);
    assert_eq!(offset(&cid, "_CLIENT_ID", "UniqueThread"), 8);
}

#[test]
fn process_matches_the_kernel() {
    use crate::field::Field;
    use crate::process::*;
    let Some(types) = kernel_types() else { return };
    let eprocess = types.layout("_EPROCESS").expect("_EPROCESS");
    let kprocess = types.layout("_KPROCESS").expect("_KPROCESS");
    let check = |layout: &Layout, ty: &str, name: &str, tok: (usize, usize)| {
        let m = layout
            .member(name)
            .unwrap_or_else(|| panic!("{ty} has no member {name}"));
        assert_eq!(tok.0, m.offset as usize, "{ty}.{name} offset");
        assert_eq!(
            Some(tok.1 as u64),
            types.member_size(m).expect("member size"),
            "{ty}.{name} size"
        );
    };
    fn pair<T>(f: Field<EPROCESS, T>) -> (usize, usize) {
        (f.offset(), f.size())
    }
    assert_eq!(EPROCESS_SIZE, eprocess.size as usize);
    assert_eq!(offset(&eprocess, "_EPROCESS", "Pcb"), 0);
    assert_eq!(offset(&kprocess, "_KPROCESS", "Header"), 0);
    check(
        &kprocess,
        "_KPROCESS",
        "DirectoryTableBase",
        pair(field::DIRECTORY_TABLE_BASE),
    );
    check(
        &kprocess,
        "_KPROCESS",
        "BasePriority",
        pair(field::BASE_PRIORITY),
    );
    check(
        &eprocess,
        "_EPROCESS",
        "UniqueProcessId",
        pair(field::UNIQUE_PROCESS_ID),
    );
    check(
        &eprocess,
        "_EPROCESS",
        "ActiveProcessLinks",
        pair(field::ACTIVE_PROCESS_LINKS),
    );
    check(&eprocess, "_EPROCESS", "Flags2", pair(field::FLAGS2));
    check(&eprocess, "_EPROCESS", "Flags", pair(field::FLAGS));
    check(
        &eprocess,
        "_EPROCESS",
        "CreateTime",
        pair(field::CREATE_TIME),
    );
    check(&eprocess, "_EPROCESS", "Token", pair(field::TOKEN));
    check(
        &eprocess,
        "_EPROCESS",
        "Win32Process",
        pair(field::WIN32_PROCESS),
    );
    check(&eprocess, "_EPROCESS", "Job", pair(field::JOB));
    check(
        &eprocess,
        "_EPROCESS",
        "SectionObject",
        pair(field::SECTION_OBJECT),
    );
    check(
        &eprocess,
        "_EPROCESS",
        "SectionBaseAddress",
        pair(field::SECTION_BASE_ADDRESS),
    );
    check(
        &eprocess,
        "_EPROCESS",
        "Win32WindowStation",
        pair(field::WIN32_WINDOW_STATION),
    );
    check(
        &eprocess,
        "_EPROCESS",
        "InheritedFromUniqueProcessId",
        pair(field::INHERITED_FROM_UNIQUE_PROCESS_ID),
    );
    check(&eprocess, "_EPROCESS", "Peb", pair(field::PEB));
    check(&eprocess, "_EPROCESS", "Session", pair(field::SESSION));
    check(
        &eprocess,
        "_EPROCESS",
        "QuotaBlock",
        pair(field::QUOTA_BLOCK),
    );
    check(
        &eprocess,
        "_EPROCESS",
        "ObjectTable",
        pair(field::OBJECT_TABLE),
    );
    check(
        &eprocess,
        "_EPROCESS",
        "ImageFileName",
        pair(field::IMAGE_FILE_NAME),
    );
    check(
        &eprocess,
        "_EPROCESS",
        "ActiveThreads",
        pair(field::ACTIVE_THREADS),
    );
    check(
        &eprocess,
        "_EPROCESS",
        "ExitStatus",
        pair(field::EXIT_STATUS),
    );
    check(&eprocess, "_EPROCESS", "VadRoot", pair(field::VAD_ROOT));
    check(&eprocess, "_EPROCESS", "ExitTime", pair(field::EXIT_TIME));
    check(
        &eprocess,
        "_EPROCESS",
        "ServerSilo",
        pair(field::SERVER_SILO),
    );
    check(
        &eprocess,
        "_EPROCESS",
        "Protection",
        pair(field::PROTECTION),
    );
    check(
        &eprocess,
        "_EPROCESS",
        "DiskCounters",
        pair(field::DISK_COUNTERS),
    );
    check(
        &eprocess,
        "_EPROCESS",
        "DxgProcess",
        pair(field::DXG_PROCESS),
    );
    check(
        &eprocess,
        "_EPROCESS",
        "Win32KFilterSet",
        pair(field::WIN32K_FILTER_SET),
    );
    let bits = |name| eprocess.member(name).and_then(|m| m.bits);
    assert_eq!(
        bits("DefaultPagePriority"),
        Some((DEFAULT_PAGE_PRIORITY_SHIFT as u8, 3))
    );
    assert_eq!(
        bits("DefaultIoPriority"),
        Some((DEFAULT_IO_PRIORITY_SHIFT as u8, 3))
    );
    assert_eq!(
        bits("Background"),
        Some((BACKGROUND.trailing_zeros() as u8, 1))
    );
    // The token pointer is a fast reference: one pointer-sized word
    // whose low four bits are a count.
    let fast = types.layout("_EX_FAST_REF").expect("_EX_FAST_REF");
    let count = fast.member("RefCnt").expect("_EX_FAST_REF.RefCnt");
    assert_eq!((fast.size, count.offset), (8, 0));
    assert_eq!(
        count.bits,
        Some((0, FAST_REF_COUNT_MASK.count_ones() as u8))
    );
}

#[test]
fn wait_objects_match_the_kernel() {
    use crate::ke::*;
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let block = types.layout("_KWAIT_BLOCK").expect("_KWAIT_BLOCK");
    let field = |name| offset(&block, "_KWAIT_BLOCK", name);
    assert_eq!(size_of::<KWAIT_BLOCK>(), block.size as usize);
    assert_eq!(
        offset_of!(KWAIT_BLOCK, WaitListEntry),
        field("WaitListEntry")
    );
    assert_eq!(offset_of!(KWAIT_BLOCK, WaitType), field("WaitType"));
    assert_eq!(offset_of!(KWAIT_BLOCK, BlockState), field("BlockState"));
    assert_eq!(offset_of!(KWAIT_BLOCK, WaitKey), field("WaitKey"));
    assert_eq!(offset_of!(KWAIT_BLOCK, SpareLong), field("SpareLong"));
    assert_eq!(offset_of!(KWAIT_BLOCK, Thread), field("Thread"));
    assert_eq!(offset_of!(KWAIT_BLOCK, Object), field("Object"));
    assert_eq!(offset_of!(KWAIT_BLOCK, SparePtr), field("SparePtr"));
    let semaphore = types.layout("_KSEMAPHORE").expect("_KSEMAPHORE");
    assert_eq!(size_of::<KSEMAPHORE>(), semaphore.size as usize);
    assert_eq!(
        offset_of!(KSEMAPHORE, Limit),
        offset(&semaphore, "_KSEMAPHORE", "Limit")
    );
    let event = types.layout("_KEVENT").expect("_KEVENT");
    assert_eq!(size_of::<KEVENT>(), event.size as usize);
    let header = types
        .layout("_DISPATCHER_HEADER")
        .expect("_DISPATCHER_HEADER");
    let expired = header.member("Expired").expect("Expired");
    assert_eq!(
        expired.bits,
        Some((TIMER_EXPIRED.trailing_zeros() as u8, 1))
    );
}

#[test]
fn object_header_matches_the_kernel() {
    use crate::ob::*;
    use core::mem::offset_of;
    let Some(types) = kernel_types() else { return };
    let header = types.layout("_OBJECT_HEADER").expect("_OBJECT_HEADER");
    let field = |name| offset(&header, "_OBJECT_HEADER", name);
    assert_eq!(OBJECT_BODY, field("Body"));
    assert_eq!(
        offset_of!(OBJECT_HEADER, PointerCount),
        field("PointerCount")
    );
    assert_eq!(offset_of!(OBJECT_HEADER, HandleCount), field("HandleCount"));
    assert_eq!(offset_of!(OBJECT_HEADER, Lock), field("Lock"));
    assert_eq!(offset_of!(OBJECT_HEADER, TypeIndex), field("TypeIndex"));
    assert_eq!(offset_of!(OBJECT_HEADER, Flags), field("Flags"));
    assert_eq!(
        offset_of!(OBJECT_HEADER, ObjectCreateInfo),
        field("ObjectCreateInfo")
    );
    assert_eq!(
        offset_of!(OBJECT_HEADER, SecurityDescriptor),
        field("SecurityDescriptor")
    );
    assert_eq!(offset_of!(OBJECT_HEADER, InfoMask), field("InfoMask"));
}

#[test]
fn named_objects_match_the_kernel() {
    use crate::ob::*;
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let info = types
        .layout("_OBJECT_HEADER_NAME_INFO")
        .expect("_OBJECT_HEADER_NAME_INFO");
    let field = |name| offset(&info, "_OBJECT_HEADER_NAME_INFO", name);
    assert_eq!(size_of::<OBJECT_HEADER_NAME_INFO>(), info.size as usize);
    assert_eq!(
        offset_of!(OBJECT_HEADER_NAME_INFO, Directory),
        field("Directory")
    );
    assert_eq!(offset_of!(OBJECT_HEADER_NAME_INFO, Name), field("Name"));
    assert_eq!(
        offset_of!(OBJECT_HEADER_NAME_INFO, ReferenceCount),
        field("ReferenceCount")
    );

    let directory = types
        .layout("_OBJECT_DIRECTORY")
        .expect("_OBJECT_DIRECTORY");
    assert_eq!(OBJECT_DIRECTORY_SIZE, directory.size as usize);

    let link = types
        .layout("_OBJECT_SYMBOLIC_LINK")
        .expect("_OBJECT_SYMBOLIC_LINK");
    let field = |name| offset(&link, "_OBJECT_SYMBOLIC_LINK", name);
    assert_eq!(size_of::<OBJECT_SYMBOLIC_LINK>(), link.size as usize);
    macro_rules! same {
        ($($name:ident),*) => {$(
            assert_eq!(offset_of!(OBJECT_SYMBOLIC_LINK, $name), field(stringify!($name)));
        )*};
    }
    same!(
        CreationTime,
        LinkTarget,
        DosDeviceDriveIndex,
        Flags,
        AccessMask
    );
}

#[test]
fn object_types_match_the_kernel() {
    use crate::ob::*;
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let ty = types.layout("_OBJECT_TYPE").expect("_OBJECT_TYPE");
    let field = |name| offset(&ty, "_OBJECT_TYPE", name);
    assert_eq!(size_of::<OBJECT_TYPE>(), ty.size as usize);
    assert_eq!(offset_of!(OBJECT_TYPE, TypeList), field("TypeList"));
    assert_eq!(offset_of!(OBJECT_TYPE, Name), field("Name"));
    assert_eq!(
        offset_of!(OBJECT_TYPE, DefaultObject),
        field("DefaultObject")
    );
    assert_eq!(offset_of!(OBJECT_TYPE, Index), field("Index"));
    assert_eq!(
        offset_of!(OBJECT_TYPE, TotalNumberOfObjects),
        field("TotalNumberOfObjects")
    );
    assert_eq!(
        offset_of!(OBJECT_TYPE, HighWaterNumberOfHandles),
        field("HighWaterNumberOfHandles")
    );
    assert_eq!(offset_of!(OBJECT_TYPE, TypeInfo), field("TypeInfo"));
    assert_eq!(offset_of!(OBJECT_TYPE, TypeLock), field("TypeLock"));
    assert_eq!(offset_of!(OBJECT_TYPE, Key), field("Key"));
    assert_eq!(offset_of!(OBJECT_TYPE, CallbackList), field("CallbackList"));

    let init = types
        .layout("_OBJECT_TYPE_INITIALIZER")
        .expect("_OBJECT_TYPE_INITIALIZER");
    let field = |name| offset(&init, "_OBJECT_TYPE_INITIALIZER", name);
    assert_eq!(size_of::<OBJECT_TYPE_INITIALIZER>(), init.size as usize);
    macro_rules! same {
        ($($name:ident),*) => {$(
            assert_eq!(offset_of!(OBJECT_TYPE_INITIALIZER, $name), field(stringify!($name)));
        )*};
    }
    same!(
        Length,
        ObjectTypeFlags,
        ObjectTypeCode,
        InvalidAttributes,
        GenericMapping,
        ValidAccessMask,
        RetainAccess,
        PoolType,
        DefaultPagedPoolCharge,
        DefaultNonPagedPoolCharge,
        DumpProcedure,
        OpenProcedure,
        CloseProcedure,
        DeleteProcedure,
        ParseProcedure,
        SecurityProcedure,
        QueryNameProcedure,
        OkayToCloseProcedure,
        WaitObjectFlagMask,
        WaitObjectFlagOffset,
        WaitObjectPointerOffset
    );
    for (name, flag) in [
        ("CaseInsensitive", OB_TYPE_CASE_INSENSITIVE),
        ("SecurityRequired", OB_TYPE_SECURITY_REQUIRED),
        ("MaintainHandleCount", OB_TYPE_MAINTAIN_HANDLE_COUNT),
    ] {
        let member = init.member(name).expect(name);
        assert_eq!(
            member.offset as usize,
            offset_of!(OBJECT_TYPE_INITIALIZER, ObjectTypeFlags),
            "{name}"
        );
        assert_eq!(
            member.bits,
            Some((flag.trailing_zeros() as u8, 1)),
            "{name}"
        );
    }
    assert_eq!(
        size_of::<GENERIC_MAPPING>(),
        types
            .layout("_GENERIC_MAPPING")
            .expect("_GENERIC_MAPPING")
            .size as usize
    );
}

#[test]
fn exception_structures_match_the_kernel() {
    use crate::seh::x64::{CONTEXT, RUNTIME_FUNCTION, XSAVE_FORMAT};
    use crate::seh::*;
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let ktrap = types.layout("_KTRAP_FRAME").expect("_KTRAP_FRAME");
    {
        use crate::seh::x64::KTRAP_FRAME;
        assert_eq!(size_of::<KTRAP_FRAME>(), ktrap.size as usize);
        let f = |n| offset(&ktrap, "_KTRAP_FRAME", n);
        assert_eq!(offset_of!(KTRAP_FRAME, PreviousMode), f("PreviousMode"));
        assert_eq!(offset_of!(KTRAP_FRAME, Rax), f("Rax"));
        assert_eq!(offset_of!(KTRAP_FRAME, Xmm0), f("Xmm0"));
        assert_eq!(offset_of!(KTRAP_FRAME, FaultAddress), f("FaultAddress"));
        assert_eq!(offset_of!(KTRAP_FRAME, TrapFrame), f("TrapFrame"));
        assert_eq!(offset_of!(KTRAP_FRAME, ErrorCode), f("ErrorCode"));
        assert_eq!(offset_of!(KTRAP_FRAME, Rip), f("Rip"));
        assert_eq!(offset_of!(KTRAP_FRAME, SegCs), f("SegCs"));
        assert_eq!(offset_of!(KTRAP_FRAME, EFlags), f("EFlags"));
        assert_eq!(offset_of!(KTRAP_FRAME, Rsp), f("Rsp"));
        assert_eq!(offset_of!(KTRAP_FRAME, SegSs), f("SegSs"));
    }
    let kexc = types
        .layout("_KEXCEPTION_FRAME")
        .expect("_KEXCEPTION_FRAME");
    {
        use crate::seh::x64::KEXCEPTION_FRAME;
        assert_eq!(size_of::<KEXCEPTION_FRAME>(), kexc.size as usize);
        let f = |n| offset(&kexc, "_KEXCEPTION_FRAME", n);
        assert_eq!(offset_of!(KEXCEPTION_FRAME, Xmm6), f("Xmm6"));
        assert_eq!(offset_of!(KEXCEPTION_FRAME, TrapFrame), f("TrapFrame"));
        assert_eq!(offset_of!(KEXCEPTION_FRAME, MxCsr), f("MxCsr"));
        assert_eq!(offset_of!(KEXCEPTION_FRAME, R12), f("R12"));
        assert_eq!(offset_of!(KEXCEPTION_FRAME, Return), f("Return"));
    }
    {
        use crate::seh::x64::{XSTATE_CONFIGURATION, XSTATE_CONTEXT, XSTATE_SAVE};
        let xc = types
            .layout("_XSTATE_CONFIGURATION")
            .expect("_XSTATE_CONFIGURATION");
        assert_eq!(size_of::<XSTATE_CONFIGURATION>(), xc.size as usize);
        let xctx = types.layout("_XSTATE_CONTEXT").expect("_XSTATE_CONTEXT");
        assert_eq!(size_of::<XSTATE_CONTEXT>(), xctx.size as usize);
        assert_eq!(
            offset_of!(XSTATE_CONTEXT, Area),
            offset(&xctx, "_XSTATE_CONTEXT", "Area")
        );
        assert_eq!(
            offset_of!(XSTATE_CONTEXT, Buffer),
            offset(&xctx, "_XSTATE_CONTEXT", "Buffer")
        );
        let xs = types.layout("_XSTATE_SAVE").expect("_XSTATE_SAVE");
        assert_eq!(size_of::<XSTATE_SAVE>(), xs.size as usize);
        assert_eq!(
            offset_of!(XSTATE_SAVE, XStateContext),
            offset(&xs, "_XSTATE_SAVE", "XStateContext")
        );
    }
    let context = types.layout("_CONTEXT").expect("_CONTEXT");
    let field = |name| offset(&context, "_CONTEXT", name);
    assert_eq!(size_of::<CONTEXT>(), context.size as usize);
    assert_eq!(offset_of!(CONTEXT, PHome), field("P1Home"));
    macro_rules! same {
        ($($name:ident),*) => {$(
            assert_eq!(offset_of!(CONTEXT, $name), field(stringify!($name)));
        )*};
    }
    same!(
        ContextFlags,
        MxCsr,
        SegCs,
        SegDs,
        SegEs,
        SegFs,
        SegGs,
        SegSs,
        EFlags,
        Dr0,
        Dr1,
        Dr2,
        Dr3,
        Dr6,
        Dr7,
        Rax,
        Rcx,
        Rdx,
        Rbx,
        Rsp,
        Rbp,
        Rsi,
        Rdi,
        R8,
        R9,
        R10,
        R11,
        R12,
        R13,
        R14,
        R15,
        Rip,
        FltSave,
        VectorRegister,
        VectorControl,
        DebugControl,
        LastBranchToRip,
        LastBranchFromRip,
        LastExceptionToRip,
        LastExceptionFromRip
    );
    // The SSE registers by name are the legacy save area's by number.
    for (n, name) in ["Xmm0", "Xmm6", "Xmm15"].into_iter().zip([0, 6, 15]) {
        assert_eq!(
            field(n),
            offset_of!(CONTEXT, FltSave) + offset_of!(XSAVE_FORMAT, XmmRegisters) + 16 * name
        );
    }
    let save = types.layout("_XSAVE_FORMAT").expect("_XSAVE_FORMAT");
    assert_eq!(size_of::<XSAVE_FORMAT>(), save.size as usize);
    assert_eq!(
        offset_of!(XSAVE_FORMAT, MxCsr),
        offset(&save, "_XSAVE_FORMAT", "MxCsr")
    );
    assert_eq!(
        offset_of!(XSAVE_FORMAT, XmmRegisters),
        offset(&save, "_XSAVE_FORMAT", "XmmRegisters")
    );

    let record = types
        .layout("_EXCEPTION_RECORD")
        .expect("_EXCEPTION_RECORD");
    let field = |name| offset(&record, "_EXCEPTION_RECORD", name);
    assert_eq!(size_of::<EXCEPTION_RECORD>(), record.size as usize);
    assert_eq!(
        offset_of!(EXCEPTION_RECORD, ExceptionFlags),
        field("ExceptionFlags")
    );
    assert_eq!(
        offset_of!(EXCEPTION_RECORD, ExceptionRecord),
        field("ExceptionRecord")
    );
    assert_eq!(
        offset_of!(EXCEPTION_RECORD, ExceptionAddress),
        field("ExceptionAddress")
    );
    assert_eq!(
        offset_of!(EXCEPTION_RECORD, NumberParameters),
        field("NumberParameters")
    );
    assert_eq!(
        offset_of!(EXCEPTION_RECORD, ExceptionInformation),
        field("ExceptionInformation")
    );
    assert_eq!(
        size_of::<EXCEPTION_POINTERS>(),
        types
            .layout("_EXCEPTION_POINTERS")
            .expect("_EXCEPTION_POINTERS")
            .size as usize
    );
    assert_eq!(
        size_of::<M128A>(),
        types.layout("_M128A").expect("_M128A").size as usize
    );
    assert_eq!(
        size_of::<RUNTIME_FUNCTION>(),
        types
            .layout("_IMAGE_RUNTIME_FUNCTION_ENTRY")
            .expect("_IMAGE_RUNTIME_FUNCTION_ENTRY")
            .size as usize
    );
}

#[test]
fn mutexes_match_the_kernel() {
    use crate::ke::{FAST_MUTEX, KMUTANT};
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let mutant = types.layout("_KMUTANT").expect("_KMUTANT");
    let field = |name| offset(&mutant, "_KMUTANT", name);
    assert_eq!(size_of::<KMUTANT>(), mutant.size as usize);
    assert_eq!(
        offset_of!(KMUTANT, MutantListEntry),
        field("MutantListEntry")
    );
    assert_eq!(offset_of!(KMUTANT, OwnerThread), field("OwnerThread"));
    assert_eq!(offset_of!(KMUTANT, MutantFlags), field("MutantFlags"));
    assert_eq!(offset_of!(KMUTANT, ApcDisable), field("ApcDisable"));
    let fast = types.layout("_FAST_MUTEX").expect("_FAST_MUTEX");
    let field = |name| offset(&fast, "_FAST_MUTEX", name);
    assert_eq!(size_of::<FAST_MUTEX>(), fast.size as usize);
    assert_eq!(offset_of!(FAST_MUTEX, Count), field("Count"));
    assert_eq!(offset_of!(FAST_MUTEX, Owner), field("Owner"));
    assert_eq!(offset_of!(FAST_MUTEX, Contention), field("Contention"));
    assert_eq!(offset_of!(FAST_MUTEX, Event), field("Event"));
    assert_eq!(offset_of!(FAST_MUTEX, OldIrql), field("OldIrql"));
}

#[test]
fn work_items_match_the_kernel() {
    use crate::ex::{IO_WORKITEM, WORK_QUEUE_ITEM};
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let item = types.layout("_WORK_QUEUE_ITEM").expect("_WORK_QUEUE_ITEM");
    let field = |name| offset(&item, "_WORK_QUEUE_ITEM", name);
    assert_eq!(size_of::<WORK_QUEUE_ITEM>(), item.size as usize);
    assert_eq!(offset_of!(WORK_QUEUE_ITEM, List), field("List"));
    assert_eq!(
        offset_of!(WORK_QUEUE_ITEM, WorkerRoutine),
        field("WorkerRoutine")
    );
    assert_eq!(offset_of!(WORK_QUEUE_ITEM, Parameter), field("Parameter"));
    let io = types.layout("_IO_WORKITEM").expect("_IO_WORKITEM");
    let field = |name| offset(&io, "_IO_WORKITEM", name);
    assert_eq!(size_of::<IO_WORKITEM>(), io.size as usize);
    assert_eq!(offset_of!(IO_WORKITEM, WorkItem), field("WorkItem"));
    assert_eq!(offset_of!(IO_WORKITEM, Routine), field("Routine"));
    assert_eq!(offset_of!(IO_WORKITEM, IoObject), field("IoObject"));
    assert_eq!(offset_of!(IO_WORKITEM, Context), field("Context"));
    assert_eq!(offset_of!(IO_WORKITEM, Type), field("Type"));
    assert_eq!(offset_of!(IO_WORKITEM, ActivityId), field("ActivityId"));
}

#[test]
fn irp_extension_matches_the_kernel() {
    use crate::io::IOP_IRP_EXTENSION;
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let extension = types
        .layout("_IOP_IRP_EXTENSION")
        .expect("_IOP_IRP_EXTENSION");
    let field = |name| offset(&extension, "_IOP_IRP_EXTENSION", name);
    assert_eq!(size_of::<IOP_IRP_EXTENSION>(), extension.size as usize);
    assert_eq!(
        offset_of!(IOP_IRP_EXTENSION, TypesAllocated),
        field("TypesAllocated")
    );
    assert_eq!(
        offset_of!(IOP_IRP_EXTENSION, GenericExtension),
        field("GenericExtension")
    );
    assert_eq!(
        offset_of!(IOP_IRP_EXTENSION, DiskIoAttributionHandle),
        field("DiskIoAttributionHandle")
    );
    assert_eq!(
        offset_of!(IOP_IRP_EXTENSION, ActivityId),
        field("ActivityId")
    );
    for name in ["Timestamp", "FsTrackOffsetBlob", "AdapterCryptoParameters"] {
        assert_eq!(offset_of!(IOP_IRP_EXTENSION, Parameters), field(name));
    }
    assert_eq!(
        offset_of!(IOP_IRP_EXTENSION, DriverFlags),
        field("DriverFlags")
    );
}

#[test]
fn push_lock_matches_the_kernel() {
    use nk_lib::executive::pushlock::{LOCKED, MULTIPLE_SHARED, SHARE_SHIFT, WAITING, WAKING};
    let Some(types) = kernel_types() else { return };
    let lock = types.layout("_EX_PUSH_LOCK").expect("_EX_PUSH_LOCK");
    assert_eq!(size_of::<crate::ex::EX_PUSH_LOCK>(), lock.size as usize);
    let bits = |name: &str| {
        let member = lock.member(name).expect(name);
        assert_eq!(member.offset, 0, "{name}");
        member.bits.expect(name)
    };
    for (name, mask) in [
        ("Locked", LOCKED),
        ("Waiting", WAITING),
        ("Waking", WAKING),
        ("MultipleShared", MULTIPLE_SHARED),
    ] {
        assert_eq!(bits(name), (mask.trailing_zeros() as u8, 1), "{name}");
    }
    assert_eq!(bits("Shared"), (SHARE_SHIFT as u8, 60));
}

#[test]
fn guid_matches_the_kernel() {
    use crate::ex::GUID;
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let guid = types.layout("_GUID").expect("_GUID");
    let field = |name| offset(&guid, "_GUID", name);
    assert_eq!(size_of::<GUID>(), guid.size as usize);
    assert_eq!(offset_of!(GUID, Data1), field("Data1"));
    assert_eq!(offset_of!(GUID, Data2), field("Data2"));
    assert_eq!(offset_of!(GUID, Data3), field("Data3"));
    assert_eq!(offset_of!(GUID, Data4), field("Data4"));
}

#[test]
fn timer_delete_parameters_match_the_kernel() {
    use crate::ex::EXT_DELETE_PARAMETERS;
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let parameters = types
        .layout("_EXT_DELETE_PARAMETERS")
        .expect("_EXT_DELETE_PARAMETERS");
    let field = |name| offset(&parameters, "_EXT_DELETE_PARAMETERS", name);
    assert_eq!(size_of::<EXT_DELETE_PARAMETERS>(), parameters.size as usize);
    assert_eq!(offset_of!(EXT_DELETE_PARAMETERS, Version), field("Version"));
    assert_eq!(
        offset_of!(EXT_DELETE_PARAMETERS, DeleteCallback),
        field("DeleteCallback")
    );
    assert_eq!(
        offset_of!(EXT_DELETE_PARAMETERS, DeleteContext),
        field("DeleteContext")
    );
}

#[test]
fn section_object_pointers_match_the_kernel() {
    use crate::io::SECTION_OBJECT_POINTERS;
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let sop = types
        .layout("_SECTION_OBJECT_POINTERS")
        .expect("_SECTION_OBJECT_POINTERS");
    let field = |name| offset(&sop, "_SECTION_OBJECT_POINTERS", name);
    assert_eq!(size_of::<SECTION_OBJECT_POINTERS>(), sop.size as usize);
    assert_eq!(
        offset_of!(SECTION_OBJECT_POINTERS, DataSectionObject),
        field("DataSectionObject")
    );
    assert_eq!(
        offset_of!(SECTION_OBJECT_POINTERS, SharedCacheMap),
        field("SharedCacheMap")
    );
    assert_eq!(
        offset_of!(SECTION_OBJECT_POINTERS, ImageSectionObject),
        field("ImageSectionObject")
    );
}

#[test]
fn cache_manager_structures_match_the_kernel() {
    use crate::cc::{CACHE_MANAGER_CALLBACKS, CACHE_UNINITIALIZE_EVENT};
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let callbacks = types
        .layout("_CACHE_MANAGER_CALLBACKS")
        .expect("_CACHE_MANAGER_CALLBACKS");
    let field = |name| offset(&callbacks, "_CACHE_MANAGER_CALLBACKS", name);
    assert_eq!(
        size_of::<CACHE_MANAGER_CALLBACKS>(),
        callbacks.size as usize
    );
    assert_eq!(
        offset_of!(CACHE_MANAGER_CALLBACKS, ReleaseFromLazyWrite),
        field("ReleaseFromLazyWrite")
    );
    assert_eq!(
        offset_of!(CACHE_MANAGER_CALLBACKS, AcquireForReadAhead),
        field("AcquireForReadAhead")
    );
    assert_eq!(
        offset_of!(CACHE_MANAGER_CALLBACKS, ReleaseFromReadAhead),
        field("ReleaseFromReadAhead")
    );
    let event = types
        .layout("_CACHE_UNINITIALIZE_EVENT")
        .expect("_CACHE_UNINITIALIZE_EVENT");
    assert_eq!(size_of::<CACHE_UNINITIALIZE_EVENT>(), event.size as usize);
    assert_eq!(
        offset_of!(CACHE_UNINITIALIZE_EVENT, Event),
        offset(&event, "_CACHE_UNINITIALIZE_EVENT", "Event")
    );
    let scm = types
        .layout("_SHARED_CACHE_MAP")
        .expect("_SHARED_CACHE_MAP");
    assert_eq!(
        crate::cc::SHARED_CACHE_MAP_OPEN_COUNT_OFFSET,
        offset(&scm, "_SHARED_CACHE_MAP", "OpenCount")
    );
    assert_eq!(
        crate::cc::SHARED_CACHE_MAP_FILE_SIZE_OFFSET,
        offset(&scm, "_SHARED_CACHE_MAP", "FileSize")
    );
    assert_eq!(
        crate::cc::SHARED_CACHE_MAP_SECTION_SIZE_OFFSET,
        offset(&scm, "_SHARED_CACHE_MAP", "SectionSize")
    );
    assert_eq!(
        crate::cc::SHARED_CACHE_MAP_VALID_DATA_LENGTH_OFFSET,
        offset(&scm, "_SHARED_CACHE_MAP", "ValidDataLength")
    );
    assert_eq!(
        crate::cc::SHARED_CACHE_MAP_VALID_DATA_GOAL_OFFSET,
        offset(&scm, "_SHARED_CACHE_MAP", "ValidDataGoal")
    );
    let pcm = types
        .layout("_PRIVATE_CACHE_MAP")
        .expect("_PRIVATE_CACHE_MAP");
    assert_eq!(crate::cc::PRIVATE_CACHE_MAP_ABI_SIZE, pcm.size as usize);
    assert_eq!(
        crate::cc::PRIVATE_CACHE_MAP_READ_AHEAD_MASK_OFFSET,
        offset(&pcm, "_PRIVATE_CACHE_MAP", "ReadAheadMask")
    );
    assert_eq!(
        crate::cc::PRIVATE_CACHE_MAP_FILE_OBJECT_OFFSET,
        offset(&pcm, "_PRIVATE_CACHE_MAP", "FileObject")
    );
}

#[test]
fn filter_callbacks_match_the_kernel() {
    use crate::fsrtl::*;
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let callbacks = types
        .layout("_FS_FILTER_CALLBACKS")
        .expect("_FS_FILTER_CALLBACKS");
    let field = |name| offset(&callbacks, "_FS_FILTER_CALLBACKS", name);
    assert_eq!(size_of::<FS_FILTER_CALLBACKS>(), callbacks.size as usize);
    assert_eq!(
        PRE_ACQUIRE_FOR_SECTION_SYNCHRONIZATION,
        field("PreAcquireForSectionSynchronization")
    );
    assert_eq!(
        PRE_RELEASE_FOR_SECTION_SYNCHRONIZATION,
        field("PreReleaseForSectionSynchronization")
    );
    assert_eq!(PRE_ACQUIRE_FOR_CC_FLUSH, field("PreAcquireForCcFlush"));
    assert_eq!(PRE_RELEASE_FOR_CC_FLUSH, field("PreReleaseForCcFlush"));
    assert_eq!(
        PRE_ACQUIRE_FOR_MODIFIED_PAGE_WRITER,
        field("PreAcquireForModifiedPageWriter")
    );
    assert_eq!(
        PRE_RELEASE_FOR_MODIFIED_PAGE_WRITER,
        field("PreReleaseForModifiedPageWriter")
    );
    let data = types
        .layout("_FS_FILTER_CALLBACK_DATA")
        .expect("_FS_FILTER_CALLBACK_DATA");
    let field = |name| offset(&data, "_FS_FILTER_CALLBACK_DATA", name);
    assert_eq!(size_of::<FS_FILTER_CALLBACK_DATA>(), data.size as usize);
    assert_eq!(
        offset_of!(FS_FILTER_CALLBACK_DATA, Operation),
        field("Operation")
    );
    assert_eq!(
        offset_of!(FS_FILTER_CALLBACK_DATA, DeviceObject),
        field("DeviceObject")
    );
    assert_eq!(
        offset_of!(FS_FILTER_CALLBACK_DATA, FileObject),
        field("FileObject")
    );
    assert_eq!(
        offset_of!(FS_FILTER_CALLBACK_DATA, Parameters),
        field("Parameters")
    );
}

#[test]
fn lists_match_the_kernel() {
    use crate::ex::{
        GENERAL_LOOKASIDE, LOOKASIDE_LIST_EX, NPAGED_LOOKASIDE_LIST, PAGED_LOOKASIDE_LIST,
        SLIST_HEADER,
    };
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let header = types.layout("_SLIST_HEADER").expect("_SLIST_HEADER");
    let field = |name| offset(&header, "_SLIST_HEADER", name);
    assert_eq!(size_of::<SLIST_HEADER>(), header.size as usize);
    assert_eq!(offset_of!(SLIST_HEADER, Alignment), field("Alignment"));
    assert_eq!(offset_of!(SLIST_HEADER, Region), field("Region"));

    let list = types
        .layout("_GENERAL_LOOKASIDE")
        .expect("_GENERAL_LOOKASIDE");
    let field = |name| offset(&list, "_GENERAL_LOOKASIDE", name);
    assert_eq!(size_of::<GENERAL_LOOKASIDE>(), list.size as usize);
    macro_rules! same {
        ($($f:ident),*) => {
            $(assert_eq!(offset_of!(GENERAL_LOOKASIDE, $f), field(stringify!($f)));)*
        };
    }
    same!(
        ListHead,
        Depth,
        MaximumDepth,
        TotalAllocates,
        AllocateMisses,
        TotalFrees,
        FreeMisses,
        Type,
        Tag,
        Size,
        Allocate,
        Free,
        ListEntry,
        LastTotalAllocates,
        LastAllocateMisses,
        Future
    );
    for (name, size, l) in [
        (
            "_PAGED_LOOKASIDE_LIST",
            size_of::<PAGED_LOOKASIDE_LIST>(),
            offset_of!(PAGED_LOOKASIDE_LIST, L),
        ),
        (
            "_NPAGED_LOOKASIDE_LIST",
            size_of::<NPAGED_LOOKASIDE_LIST>(),
            offset_of!(NPAGED_LOOKASIDE_LIST, L),
        ),
    ] {
        let layout = types.layout(name).expect(name);
        assert_eq!(size, layout.size as usize, "{name}");
        assert_eq!(l, offset(&layout, name, "L"));
    }
    let ex_layout = types
        .layout("_LOOKASIDE_LIST_EX")
        .expect("_LOOKASIDE_LIST_EX");
    assert_eq!(
        size_of::<LOOKASIDE_LIST_EX>(),
        ex_layout.size as usize,
        "_LOOKASIDE_LIST_EX"
    );
}

#[test]
fn resource_matches_the_kernel() {
    use crate::ex::{ERESOURCE, OWNER_ENTRY};
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let entry = types.layout("_OWNER_ENTRY").expect("_OWNER_ENTRY");
    assert_eq!(size_of::<OWNER_ENTRY>(), entry.size as usize);
    assert_eq!(
        offset_of!(OWNER_ENTRY, OwnerThread),
        offset(&entry, "_OWNER_ENTRY", "OwnerThread")
    );
    assert_eq!(
        offset_of!(OWNER_ENTRY, Bits),
        offset(&entry, "_OWNER_ENTRY", "TableSize")
    );
    let count = entry.member("OwnerCount").expect("OwnerCount");
    assert_eq!(count.offset as usize, offset_of!(OWNER_ENTRY, Bits));
    assert_eq!(
        count.bits,
        Some((nk_lib::executive::resource::OWNER_COUNT_SHIFT as u8, 29))
    );
    // The logic's entry is this one, field for field.
    assert_eq!(
        size_of::<nk_lib::executive::resource::OwnerEntry>(),
        size_of::<OWNER_ENTRY>()
    );
    assert_eq!(
        offset_of!(nk_lib::executive::resource::OwnerEntry, thread),
        offset_of!(OWNER_ENTRY, OwnerThread)
    );

    let resource = types.layout("_ERESOURCE").expect("_ERESOURCE");
    let field = |name| offset(&resource, "_ERESOURCE", name);
    assert_eq!(size_of::<ERESOURCE>(), resource.size as usize);
    macro_rules! same {
        ($($f:ident),*) => {
            $(assert_eq!(offset_of!(ERESOURCE, $f), field(stringify!($f)));)*
        };
    }
    same!(
        SystemResourcesList,
        OwnerTable,
        ActiveCount,
        Flag,
        SharedWaiters,
        ExclusiveWaiters,
        OwnerEntry,
        ActiveEntries,
        ContentionCount,
        NumberOfSharedWaiters,
        NumberOfExclusiveWaiters,
        Reserved2,
        Address,
        SpinLock
    );
}

#[test]
fn remove_lock_matches_the_kernel() {
    use crate::io::IO_REMOVE_LOCK;
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let lock = types
        .layout("_IO_REMOVE_LOCK_COMMON_BLOCK")
        .expect("_IO_REMOVE_LOCK_COMMON_BLOCK");
    let field = |name| offset(&lock, "_IO_REMOVE_LOCK_COMMON_BLOCK", name);
    assert_eq!(size_of::<IO_REMOVE_LOCK>(), lock.size as usize);
    assert_eq!(offset_of!(IO_REMOVE_LOCK, Removed), field("Removed"));
    assert_eq!(offset_of!(IO_REMOVE_LOCK, IoCount), field("IoCount"));
    assert_eq!(
        offset_of!(IO_REMOVE_LOCK, RemoveEvent),
        field("RemoveEvent")
    );
}

#[test]
fn security_structures_match_the_kernel() {
    use crate::se::{LUID, SECURITY_DESCRIPTOR};
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let sd = types
        .layout("_SECURITY_DESCRIPTOR")
        .expect("_SECURITY_DESCRIPTOR");
    let field = |name| offset(&sd, "_SECURITY_DESCRIPTOR", name);
    assert_eq!(size_of::<SECURITY_DESCRIPTOR>(), sd.size as usize);
    assert_eq!(offset_of!(SECURITY_DESCRIPTOR, Control), field("Control"));
    assert_eq!(offset_of!(SECURITY_DESCRIPTOR, Owner), field("Owner"));
    assert_eq!(offset_of!(SECURITY_DESCRIPTOR, Group), field("Group"));
    assert_eq!(offset_of!(SECURITY_DESCRIPTOR, Sacl), field("Sacl"));
    assert_eq!(offset_of!(SECURITY_DESCRIPTOR, Dacl), field("Dacl"));
    assert_eq!(
        size_of::<LUID>(),
        types.layout("_LUID").expect("_LUID").size as usize
    );

    // The byte layouts `nk_lib::security` works with.
    assert_eq!(
        nk_lib::security::ABSOLUTE_SIZE,
        size_of::<crate::se::SECURITY_DESCRIPTOR>()
    );
    let relative = types
        .layout("_SECURITY_DESCRIPTOR_RELATIVE")
        .expect("_SECURITY_DESCRIPTOR_RELATIVE");
    let field = |name| offset(&relative, "_SECURITY_DESCRIPTOR_RELATIVE", name);
    assert_eq!(nk_lib::security::RELATIVE_HEADER, relative.size as usize);
    assert_eq!(
        (
            field("Control"),
            field("Owner"),
            field("Group"),
            field("Sacl"),
            field("Dacl")
        ),
        (2, 4, 8, 12, 16)
    );
    let acl = types.layout("_ACL").expect("_ACL");
    assert_eq!(nk_lib::security::ACL_HEADER, acl.size as usize);
    assert_eq!(
        (
            offset(&acl, "_ACL", "AclSize"),
            offset(&acl, "_ACL", "AceCount")
        ),
        (2, 4)
    );
    let sid = types.layout("_SID").expect("_SID");
    assert_eq!(
        (
            offset(&sid, "_SID", "SubAuthorityCount"),
            offset(&sid, "_SID", "IdentifierAuthority"),
            offset(&sid, "_SID", "SubAuthority")
        ),
        (1, 2, 8)
    );
    // One sub-authority is declared; the size is that of such a SID.
    assert_eq!(nk_lib::security::sid_length(1), sid.size as usize);
}

#[test]
fn access_state_matches_the_kernel() {
    use crate::se::{ACCESS_STATE, SECURITY_SUBJECT_CONTEXT};
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let subject = types
        .layout("_SECURITY_SUBJECT_CONTEXT")
        .expect("_SECURITY_SUBJECT_CONTEXT");
    let field = |name| offset(&subject, "_SECURITY_SUBJECT_CONTEXT", name);
    assert_eq!(size_of::<SECURITY_SUBJECT_CONTEXT>(), subject.size as usize);
    macro_rules! same_subject {
        ($($name:ident),*) => {$(
            assert_eq!(offset_of!(SECURITY_SUBJECT_CONTEXT, $name), field(stringify!($name)));
        )*};
    }
    same_subject!(
        ClientToken,
        ImpersonationLevel,
        PrimaryToken,
        ProcessAuditId
    );

    let state = types.layout("_ACCESS_STATE").expect("_ACCESS_STATE");
    let field = |name| offset(&state, "_ACCESS_STATE", name);
    assert_eq!(size_of::<ACCESS_STATE>(), state.size as usize);
    macro_rules! same_state {
        ($($name:ident),*) => {$(
            assert_eq!(offset_of!(ACCESS_STATE, $name), field(stringify!($name)));
        )*};
    }
    same_state!(
        OperationID,
        SecurityEvaluated,
        GenerateAudit,
        GenerateOnClose,
        PrivilegesAllocated,
        Flags,
        RemainingDesiredAccess,
        PreviouslyGrantedAccess,
        OriginalDesiredAccess,
        SubjectSecurityContext,
        SecurityDescriptor,
        AuxData,
        Privileges,
        AuditPrivileges,
        ObjectName,
        ObjectTypeName
    );
    // The privileges kept in line: a count, a control word and three
    // privileges of twelve bytes each.
    let initial = types
        .layout("_INITIAL_PRIVILEGE_SET")
        .expect("_INITIAL_PRIVILEGE_SET");
    assert_eq!(
        initial.size as usize,
        field("AuditPrivileges") - field("Privileges")
    );
}

/// Hold a structure of this crate to the Windows 10 19041/19045 public PDB
/// layout of the same name: its size and the offset of each field named.
macro_rules! same_layout {
    ($types:expr, $ty:path, $name:literal, [$($field:ident),* $(,)?]) => {{
        let layout = $types.layout($name).expect($name);
        assert_eq!(core::mem::size_of::<$ty>(), layout.size as usize, $name);
        $(
            assert_eq!(
                core::mem::offset_of!($ty, $field),
                offset(&layout, $name, stringify!($field)),
                concat!($name, ".", stringify!($field))
            );
        )*
    }};
}

#[test]
fn section_image_information_matches_the_kernel() {
    use crate::mm::SECTION_IMAGE_INFORMATION;
    let Some(types) = kernel_types() else { return };
    same_layout!(
        types,
        SECTION_IMAGE_INFORMATION,
        "_SECTION_IMAGE_INFORMATION",
        [
            TransferAddress,
            ZeroBits,
            MaximumStackSize,
            CommittedStackSize,
            SubSystemType,
            SubSystemMinorVersion,
            SubSystemMajorVersion,
            MajorOperatingSystemVersion,
            MinorOperatingSystemVersion,
            ImageCharacteristics,
            DllCharacteristics,
            Machine,
            ImageContainsCode,
            ImageFlags,
            LoaderFlags,
            ImageFileSize,
            CheckSum,
        ]
    );
}

#[test]
fn privilege_sets_match_the_kernel() {
    use crate::se::{
        AUX_ACCESS_DATA, LUID_AND_ATTRIBUTES, PRIVILEGE_SET, SECURITY_CLIENT_CONTEXT,
        SECURITY_QUALITY_OF_SERVICE,
    };
    let Some(types) = kernel_types() else { return };
    same_layout!(
        types,
        SECURITY_CLIENT_CONTEXT,
        "_SECURITY_CLIENT_CONTEXT",
        [
            SecurityQos,
            ClientToken,
            DirectlyAccessClientToken,
            DirectAccessEffectiveOnly,
            ServerIsRemote,
            ClientTokenControl,
        ]
    );
    same_layout!(
        types,
        SECURITY_QUALITY_OF_SERVICE,
        "_SECURITY_QUALITY_OF_SERVICE",
        [
            Length,
            ImpersonationLevel,
            ContextTrackingMode,
            EffectiveOnly
        ]
    );
    same_layout!(
        types,
        LUID_AND_ATTRIBUTES,
        "_LUID_AND_ATTRIBUTES",
        [Luid, Attributes]
    );
    same_layout!(
        types,
        PRIVILEGE_SET,
        "_PRIVILEGE_SET",
        [PrivilegeCount, Control, Privilege]
    );
    same_layout!(
        types,
        AUX_ACCESS_DATA,
        "_AUX_ACCESS_DATA",
        [
            PrivilegesUsed,
            GenericMapping,
            AccessesToAudit,
            MaximumAuditMask,
            TransactionId,
            NewSecurityDescriptor,
            ExistingSecurityDescriptor,
            ParentSecurityDescriptor,
            DeRefSecurityDescriptor,
            SDLock,
            AccessReasons,
            GenerateStagingEvents,
        ]
    );
}

#[test]
fn create_requests_match_the_kernel() {
    use crate::io::{
        IO_SECURITY_CONTEXT, MAILSLOT_CREATE_PARAMETERS, NAMED_PIPE_CREATE_PARAMETERS,
    };
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let context = types
        .layout("_IO_SECURITY_CONTEXT")
        .expect("_IO_SECURITY_CONTEXT");
    let field = |name| offset(&context, "_IO_SECURITY_CONTEXT", name);
    assert_eq!(size_of::<IO_SECURITY_CONTEXT>(), context.size as usize);
    macro_rules! same_context {
        ($($name:ident),*) => {$(
            assert_eq!(offset_of!(IO_SECURITY_CONTEXT, $name), field(stringify!($name)));
        )*};
    }
    same_context!(SecurityQos, AccessState, DesiredAccess, FullCreateOptions);

    let pipe = types
        .layout("_NAMED_PIPE_CREATE_PARAMETERS")
        .expect("_NAMED_PIPE_CREATE_PARAMETERS");
    let field = |name| offset(&pipe, "_NAMED_PIPE_CREATE_PARAMETERS", name);
    assert_eq!(
        size_of::<NAMED_PIPE_CREATE_PARAMETERS>(),
        pipe.size as usize
    );
    macro_rules! same_pipe {
        ($($name:ident),*) => {$(
            assert_eq!(
                offset_of!(NAMED_PIPE_CREATE_PARAMETERS, $name),
                field(stringify!($name))
            );
        )*};
    }
    same_pipe!(
        NamedPipeType,
        ReadMode,
        CompletionMode,
        MaximumInstances,
        InboundQuota,
        OutboundQuota,
        DefaultTimeout,
        TimeoutSpecified
    );

    let mailslot = types
        .layout("_MAILSLOT_CREATE_PARAMETERS")
        .expect("_MAILSLOT_CREATE_PARAMETERS");
    let field = |name| offset(&mailslot, "_MAILSLOT_CREATE_PARAMETERS", name);
    assert_eq!(
        size_of::<MAILSLOT_CREATE_PARAMETERS>(),
        mailslot.size as usize
    );
    macro_rules! same_mailslot {
        ($($name:ident),*) => {$(
            assert_eq!(
                offset_of!(MAILSLOT_CREATE_PARAMETERS, $name),
                field(stringify!($name))
            );
        )*};
    }
    same_mailslot!(
        MailslotQuota,
        MaximumMessageSize,
        ReadTimeout,
        TimeoutSpecified
    );
}

#[test]
fn device_object_extension_matches_the_kernel() {
    use crate::io::DEVOBJ_EXTENSION;
    let Some(types) = kernel_types() else { return };
    same_layout!(
        types,
        DEVOBJ_EXTENSION,
        "_DEVOBJ_EXTENSION",
        [
            Type,
            Size,
            DeviceObject,
            PowerFlags,
            Dope,
            ExtensionFlags,
            DeviceNode,
            AttachedTo,
            StartIoCount,
            StartIoKey,
            StartIoFlags,
            Vpb,
            DependencyNode,
            InterruptContext,
            InterruptCount,
            VerifierContext,
        ]
    );
}

#[test]
fn driver_extension_matches_the_kernel() {
    use crate::io::{DRIVER_EXTENSION, IO_CLIENT_EXTENSION};
    let Some(types) = kernel_types() else { return };
    same_layout!(
        types,
        DRIVER_EXTENSION,
        "_DRIVER_EXTENSION",
        [
            DriverObject,
            AddDevice,
            Count,
            ServiceKeyName,
            ClientDriverExtension,
            FsFilterCallbacks,
            KseCallbacks,
            DvCallbacks,
            VerifierContext,
        ]
    );
    same_layout!(
        types,
        IO_CLIENT_EXTENSION,
        "_IO_CLIENT_EXTENSION",
        [NextExtension, ClientIdentificationAddress]
    );
}

#[test]
fn device_queue_matches_the_kernel() {
    use crate::io::{IRP_DEVICE_QUEUE_ENTRY, KDEVICE_QUEUE, KDEVICE_QUEUE_ENTRY};
    let Some(types) = kernel_types() else { return };
    same_layout!(
        types,
        KDEVICE_QUEUE,
        "_KDEVICE_QUEUE",
        [Type, Size, DeviceListHead, Lock, Busy]
    );
    same_layout!(
        types,
        KDEVICE_QUEUE_ENTRY,
        "_KDEVICE_QUEUE_ENTRY",
        [DeviceListEntry, SortKey, Inserted]
    );
    // The entry in an IRP: `Tail.Overlay.DeviceQueueEntry`.
    let irp = types.layout("_IRP").expect("_IRP");
    assert_eq!(IRP_DEVICE_QUEUE_ENTRY, offset(&irp, "_IRP", "Tail"));
}

#[test]
fn plug_and_play_structures_match_the_kernel() {
    use crate::pnp::*;
    let Some(types) = kernel_types() else { return };
    same_layout!(
        types,
        DEVICE_RELATIONS,
        "_DEVICE_RELATIONS",
        [Count, Objects]
    );
    same_layout!(
        types,
        DEVICE_NODE,
        "_DEVICE_NODE",
        [Sibling, Child, Parent, LastChild, PhysicalDeviceObject]
    );
    same_layout!(
        types,
        DEVICE_CAPABILITIES,
        "_DEVICE_CAPABILITIES",
        [
            Size,
            Version,
            Address,
            UINumber,
            DeviceState,
            SystemWake,
            DeviceWake,
            D1Latency,
            D2Latency,
            D3Latency,
        ]
    );
    // The capability bits share the word after `Version`.
    let capabilities = types
        .layout("_DEVICE_CAPABILITIES")
        .expect("_DEVICE_CAPABILITIES");
    for (name, bit) in [
        ("DeviceD1", DEVICE_CAPABILITY_DEVICE_D1),
        ("Removable", DEVICE_CAPABILITY_REMOVABLE),
        ("UniqueID", DEVICE_CAPABILITY_UNIQUE_ID),
        ("RawDeviceOK", DEVICE_CAPABILITY_RAW_DEVICE_OK),
        ("SurpriseRemovalOK", DEVICE_CAPABILITY_SURPRISE_REMOVAL_OK),
        ("WakeFromD3", DEVICE_CAPABILITY_WAKE_FROM_D3),
        ("HardwareDisabled", DEVICE_CAPABILITY_HARDWARE_DISABLED),
        ("NoDisplayInUI", DEVICE_CAPABILITY_NO_DISPLAY_IN_UI),
    ] {
        let member = capabilities.member(name).expect(name);
        assert_eq!(
            member.offset as usize,
            core::mem::offset_of!(DEVICE_CAPABILITIES, Flags),
            "{name}"
        );
        assert_eq!(member.bits, Some((bit.trailing_zeros() as u8, 1)), "{name}");
    }
    same_layout!(
        types,
        POWER_STATE,
        "_POWER_STATE",
        [SystemState, DeviceState]
    );
    same_layout!(
        types,
        POWER_SEQUENCE,
        "_POWER_SEQUENCE",
        [SequenceD1, SequenceD2, SequenceD3]
    );
    same_layout!(
        types,
        INTERFACE,
        "_INTERFACE",
        [
            Size,
            Version,
            Context,
            InterfaceReference,
            InterfaceDereference
        ]
    );
    same_layout!(
        types,
        CM_PARTIAL_RESOURCE_DESCRIPTOR,
        "_CM_PARTIAL_RESOURCE_DESCRIPTOR",
        [Type, ShareDisposition, Flags, u]
    );
    same_layout!(
        types,
        CM_PARTIAL_RESOURCE_LIST,
        "_CM_PARTIAL_RESOURCE_LIST",
        [Version, Revision, Count, PartialDescriptors]
    );
    same_layout!(
        types,
        CM_FULL_RESOURCE_DESCRIPTOR,
        "_CM_FULL_RESOURCE_DESCRIPTOR",
        [InterfaceType, BusNumber, PartialResourceList]
    );
    same_layout!(types, CM_RESOURCE_LIST, "_CM_RESOURCE_LIST", [Count, List]);
    same_layout!(
        types,
        IO_RESOURCE_DESCRIPTOR,
        "_IO_RESOURCE_DESCRIPTOR",
        [Option, Type, ShareDisposition, Spare1, Flags, Spare2, u]
    );
    same_layout!(
        types,
        IO_RESOURCE_LIST,
        "_IO_RESOURCE_LIST",
        [Version, Revision, Count, Descriptors]
    );
    same_layout!(
        types,
        IO_RESOURCE_REQUIREMENTS_LIST,
        "_IO_RESOURCE_REQUIREMENTS_LIST",
        [
            ListSize,
            InterfaceType,
            BusNumber,
            SlotNumber,
            Reserved,
            AlternativeLists,
            List,
        ]
    );
}

#[test]
fn fast_io_dispatch_matches_the_kernel() {
    use crate::io::{
        FAST_IO_ACQUIRE_FILE_FOR_NT_CREATE_SECTION, FAST_IO_ACQUIRE_FOR_CC_FLUSH,
        FAST_IO_ACQUIRE_FOR_MOD_WRITE, FAST_IO_DETACH_DEVICE, FAST_IO_DEVICE_CONTROL,
        FAST_IO_DISPATCH, FAST_IO_MDL_READ_COMPLETE, FAST_IO_MDL_WRITE_COMPLETE,
        FAST_IO_RELEASE_FILE_FOR_NT_CREATE_SECTION, FAST_IO_RELEASE_FOR_CC_FLUSH,
        FAST_IO_RELEASE_FOR_MOD_WRITE, FAST_IO_ROUTINES, fast_io_offset,
    };
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let table = types
        .layout("_FAST_IO_DISPATCH")
        .expect("_FAST_IO_DISPATCH");
    let field = |name| offset(&table, "_FAST_IO_DISPATCH", name);
    assert_eq!(size_of::<FAST_IO_DISPATCH>(), table.size as usize);
    assert_eq!(
        offset_of!(FAST_IO_DISPATCH, SizeOfFastIoDispatch),
        field("SizeOfFastIoDispatch")
    );
    assert_eq!(fast_io_offset(0), field("FastIoCheckIfPossible"));
    assert_eq!(
        fast_io_offset(FAST_IO_DEVICE_CONTROL),
        field("FastIoDeviceControl")
    );
    assert_eq!(
        fast_io_offset(FAST_IO_ACQUIRE_FILE_FOR_NT_CREATE_SECTION),
        field("AcquireFileForNtCreateSection")
    );
    assert_eq!(
        fast_io_offset(FAST_IO_RELEASE_FILE_FOR_NT_CREATE_SECTION),
        field("ReleaseFileForNtCreateSection")
    );
    assert_eq!(
        fast_io_offset(FAST_IO_DETACH_DEVICE),
        field("FastIoDetachDevice")
    );
    assert_eq!(
        fast_io_offset(FAST_IO_ACQUIRE_FOR_MOD_WRITE),
        field("AcquireForModWrite")
    );
    assert_eq!(
        fast_io_offset(FAST_IO_MDL_READ_COMPLETE),
        field("MdlReadComplete")
    );
    assert_eq!(
        fast_io_offset(FAST_IO_MDL_WRITE_COMPLETE),
        field("MdlWriteComplete")
    );
    assert_eq!(
        fast_io_offset(FAST_IO_RELEASE_FOR_MOD_WRITE),
        field("ReleaseForModWrite")
    );
    assert_eq!(
        fast_io_offset(FAST_IO_ACQUIRE_FOR_CC_FLUSH),
        field("AcquireForCcFlush")
    );
    assert_eq!(
        fast_io_offset(FAST_IO_RELEASE_FOR_CC_FLUSH),
        field("ReleaseForCcFlush")
    );
    assert_eq!(
        fast_io_offset(FAST_IO_ROUTINES - 1),
        field("ReleaseForCcFlush"),
        "the last routine"
    );
}

#[test]
fn object_attributes_match_the_kernel() {
    use crate::ob::OBJECT_ATTRIBUTES;
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let oa = types
        .layout("_OBJECT_ATTRIBUTES")
        .expect("_OBJECT_ATTRIBUTES");
    let field = |name| offset(&oa, "_OBJECT_ATTRIBUTES", name);
    assert_eq!(size_of::<OBJECT_ATTRIBUTES>(), oa.size as usize);
    assert_eq!(
        offset_of!(OBJECT_ATTRIBUTES, RootDirectory),
        field("RootDirectory")
    );
    assert_eq!(
        offset_of!(OBJECT_ATTRIBUTES, ObjectName),
        field("ObjectName")
    );
    assert_eq!(
        offset_of!(OBJECT_ATTRIBUTES, Attributes),
        field("Attributes")
    );
    assert_eq!(
        offset_of!(OBJECT_ATTRIBUTES, SecurityDescriptor),
        field("SecurityDescriptor")
    );
    assert_eq!(
        offset_of!(OBJECT_ATTRIBUTES, SecurityQualityOfService),
        field("SecurityQualityOfService")
    );
}

#[test]
fn runtime_library_structures_match_the_kernel() {
    use crate::rtl::*;
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let string = types.layout("_STRING").expect("_STRING");
    let field = |name| offset(&string, "_STRING", name);
    assert_eq!(size_of::<STRING>(), string.size as usize);
    assert_eq!(offset_of!(STRING, Length), field("Length"));
    assert_eq!(offset_of!(STRING, MaximumLength), field("MaximumLength"));
    assert_eq!(offset_of!(STRING, Buffer), field("Buffer"));
    // The prefix table's own structures are not in the public symbols.
    let links = types.layout("_RTL_SPLAY_LINKS").expect("_RTL_SPLAY_LINKS");
    let field = |name| offset(&links, "_RTL_SPLAY_LINKS", name);
    assert_eq!(size_of::<RTL_SPLAY_LINKS>(), links.size as usize);
    assert_eq!(offset_of!(RTL_SPLAY_LINKS, Parent), field("Parent"));
    assert_eq!(offset_of!(RTL_SPLAY_LINKS, LeftChild), field("LeftChild"));
    assert_eq!(offset_of!(RTL_SPLAY_LINKS, RightChild), field("RightChild"));
    let links = types
        .layout("_RTL_BALANCED_LINKS")
        .expect("_RTL_BALANCED_LINKS");
    let field = |name| offset(&links, "_RTL_BALANCED_LINKS", name);
    assert_eq!(size_of::<RTL_BALANCED_LINKS>(), links.size as usize);
    assert_eq!(offset_of!(RTL_BALANCED_LINKS, Parent), field("Parent"));
    assert_eq!(
        offset_of!(RTL_BALANCED_LINKS, LeftChild),
        field("LeftChild")
    );
    assert_eq!(
        offset_of!(RTL_BALANCED_LINKS, RightChild),
        field("RightChild")
    );
    assert_eq!(offset_of!(RTL_BALANCED_LINKS, Balance), field("Balance"));
    let table = types.layout("_RTL_AVL_TABLE").expect("_RTL_AVL_TABLE");
    let field = |name| offset(&table, "_RTL_AVL_TABLE", name);
    assert_eq!(size_of::<RTL_AVL_TABLE>(), table.size as usize);
    assert_eq!(
        offset_of!(RTL_AVL_TABLE, OrderedPointer),
        field("OrderedPointer")
    );
    assert_eq!(
        offset_of!(RTL_AVL_TABLE, WhichOrderedElement),
        field("WhichOrderedElement")
    );
    assert_eq!(
        offset_of!(RTL_AVL_TABLE, NumberGenericTableElements),
        field("NumberGenericTableElements")
    );
    assert_eq!(offset_of!(RTL_AVL_TABLE, DepthOfTree), field("DepthOfTree"));
    assert_eq!(offset_of!(RTL_AVL_TABLE, RestartKey), field("RestartKey"));
    assert_eq!(offset_of!(RTL_AVL_TABLE, DeleteCount), field("DeleteCount"));
    assert_eq!(
        offset_of!(RTL_AVL_TABLE, CompareRoutine),
        field("CompareRoutine")
    );
    assert_eq!(
        offset_of!(RTL_AVL_TABLE, AllocateRoutine),
        field("AllocateRoutine")
    );
    assert_eq!(offset_of!(RTL_AVL_TABLE, FreeRoutine), field("FreeRoutine"));
    assert_eq!(
        offset_of!(RTL_AVL_TABLE, TableContext),
        field("TableContext")
    );
    let guid = types.layout("_GUID").expect("_GUID");
    let field = |name| offset(&guid, "_GUID", name);
    assert_eq!(size_of::<GUID>(), guid.size as usize);
    assert_eq!(offset_of!(GUID, Data1), field("Data1"));
    assert_eq!(offset_of!(GUID, Data2), field("Data2"));
    assert_eq!(offset_of!(GUID, Data3), field("Data3"));
    assert_eq!(offset_of!(GUID, Data4), field("Data4"));
}

#[test]
fn fcb_header_matches_the_kernel() {
    use crate::fsrtl::*;
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    // The symbols have the advanced header as one flat structure, the
    // common header's fields at its front; they have neither the common
    // header nor the per-stream context by name.
    let header = types
        .layout("_FSRTL_ADVANCED_FCB_HEADER")
        .expect("_FSRTL_ADVANCED_FCB_HEADER");
    let field = |name| offset(&header, "_FSRTL_ADVANCED_FCB_HEADER", name);
    assert_eq!(size_of::<FSRTL_ADVANCED_FCB_HEADER>(), header.size as usize);
    macro_rules! common {
        ($($name:ident),*) => {$(
            assert_eq!(offset_of!(FSRTL_COMMON_FCB_HEADER, $name), field(stringify!($name)));
        )*};
    }
    common!(
        NodeTypeCode,
        NodeByteSize,
        Flags,
        IsFastIoPossible,
        Flags2,
        Resource,
        PagingIoResource,
        AllocationSize,
        FileSize,
        ValidDataLength
    );
    macro_rules! advanced {
        ($($name:ident),*) => {$(
            assert_eq!(offset_of!(FSRTL_ADVANCED_FCB_HEADER, $name), field(stringify!($name)));
        )*};
    }
    advanced!(
        FastMutex,
        FilterContexts,
        PushLock,
        FileContextSupportPointer,
        Oplock,
        ReservedContext
    );
    assert_eq!(
        offset_of!(FSRTL_ADVANCED_FCB_HEADER, Oplock),
        field("ReservedForRemote")
    );
    // `Reserved` and `Version` share the byte after `Flags2`, four bits
    // each, the version above.
    let at = offset_of!(FSRTL_COMMON_FCB_HEADER, ReservedAndVersion) as u64;
    let bits = |name: &str| {
        let member = header.member(name).expect(name);
        assert_eq!(member.offset, at, "{name}");
        member.bits.expect(name)
    };
    assert_eq!(bits("Reserved"), (0, 4));
    assert_eq!(bits("Version"), (4, 4));
    assert_eq!(with_fcb_header_version(0, 0xF), 0xF0);
}

#[test]
fn hal_private_dispatch_table_matches_the_kernel() {
    use crate::hal::{FIRST_SLOT, HAL_PRIVATE_DISPATCH_SLOTS};
    let Some(types) = kernel_types() else { return };
    let table = types
        .layout("HAL_PRIVATE_DISPATCH")
        .expect("HAL_PRIVATE_DISPATCH");
    assert_eq!(
        FIRST_SLOT + HAL_PRIVATE_DISPATCH_SLOTS.len() * 8,
        table.size as usize
    );
    assert_eq!(offset(&table, "HAL_PRIVATE_DISPATCH", "Version"), 0);
    for (i, name) in HAL_PRIVATE_DISPATCH_SLOTS.iter().enumerate() {
        assert_eq!(
            offset(&table, "HAL_PRIVATE_DISPATCH", name),
            FIRST_SLOT + i * 8,
            "{name}"
        );
    }
}

#[test]
fn cache_aware_rundown_matches_the_kernel() {
    use crate::ex::EX_RUNDOWN_REF_CACHE_AWARE;
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let ty = "_EX_RUNDOWN_REF_CACHE_AWARE";
    let layout = types.layout(ty).expect(ty);
    let field = |name| offset(&layout, ty, name);
    assert_eq!(
        size_of::<EX_RUNDOWN_REF_CACHE_AWARE>(),
        layout.size as usize
    );
    assert_eq!(
        offset_of!(EX_RUNDOWN_REF_CACHE_AWARE, RunRefs),
        field("RunRefs")
    );
    assert_eq!(
        offset_of!(EX_RUNDOWN_REF_CACHE_AWARE, PoolToFree),
        field("PoolToFree")
    );
    assert_eq!(
        offset_of!(EX_RUNDOWN_REF_CACHE_AWARE, RunRefSize),
        field("RunRefSize")
    );
    assert_eq!(
        offset_of!(EX_RUNDOWN_REF_CACHE_AWARE, Number),
        field("Number")
    );
}

#[test]
fn timer2_matches_the_kernel() {
    use crate::ke::KTIMER2;
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let layout = types.layout("_KTIMER2").expect("_KTIMER2");
    let field = |name| offset(&layout, "_KTIMER2", name);
    assert_eq!(size_of::<KTIMER2>(), layout.size as usize);
    macro_rules! same {
        ($($f:ident),*) => {
            $(assert_eq!(offset_of!(KTIMER2, $f), field(stringify!($f)));)*
        };
    }
    same!(
        Header,
        RbNodes,
        DueTime,
        Period,
        Callback,
        CallbackContext,
        DisableCallback,
        DisableContext,
        AbsoluteSystemTime,
        TypeFlags,
        CollectionIndex
    );
}

#[test]
fn boot_entropy_result_matches_the_kernel() {
    use crate::sysinfo::*;
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let result = types
        .layout("_BOOT_ENTROPY_LDR_RESULT")
        .expect("_BOOT_ENTROPY_LDR_RESULT");
    let field = |name| offset(&result, "_BOOT_ENTROPY_LDR_RESULT", name);
    assert_eq!(size_of::<BOOT_ENTROPY_LDR_RESULT>(), result.size as usize);
    macro_rules! same {
        ($ty:ident, $field:ident, $($f:ident),*) => {
            $(assert_eq!(offset_of!($ty, $f), $field(stringify!($f)));)*
        };
    }
    same!(
        BOOT_ENTROPY_LDR_RESULT,
        field,
        maxEntropySources,
        EntropySourceResult,
        SeedBytesForCng,
        RngBytesForNtoskrnl,
        KdEntropy
    );
    let source = types
        .layout("_BOOT_ENTROPY_SOURCE_LDR_RESULT")
        .expect("_BOOT_ENTROPY_SOURCE_LDR_RESULT");
    let at = |name| offset(&source, "_BOOT_ENTROPY_SOURCE_LDR_RESULT", name);
    assert_eq!(
        size_of::<BOOT_ENTROPY_SOURCE_LDR_RESULT>(),
        source.size as usize
    );
    same!(
        BOOT_ENTROPY_SOURCE_LDR_RESULT,
        at,
        SourceId,
        Policy,
        ResultCode,
        ResultStatus,
        Time,
        EntropyLength,
        EntropyData
    );
    let values = |name: &str| -> Vec<(String, u64)> {
        types
            .enumerators(name)
            .unwrap_or_else(|e| panic!("{name}: {e:?}"))
    };
    let named = |v: &[(&str, u32)]| -> Vec<(String, u64)> {
        v.iter()
            .map(|&(n, v)| (String::from(n), u64::from(v)))
            .collect()
    };
    assert_eq!(
        values("_BOOT_ENTROPY_SOURCE_ID"),
        named(&[
            ("BootEntropySourceNone", BOOT_ENTROPY_SOURCE_NONE),
            ("BootEntropySourceSeedfile", BOOT_ENTROPY_SOURCE_SEEDFILE),
            ("BootEntropySourceExternal", BOOT_ENTROPY_SOURCE_EXTERNAL),
            ("BootEntropySourceTpm", BOOT_ENTROPY_SOURCE_TPM),
            ("BootEntropySourceRdrand", BOOT_ENTROPY_SOURCE_RDRAND),
            ("BootEntropySourceTime", BOOT_ENTROPY_SOURCE_TIME),
            ("BootEntropySourceAcpiOem0", BOOT_ENTROPY_SOURCE_ACPI_OEM0),
            ("BootEntropySourceUefi", BOOT_ENTROPY_SOURCE_UEFI),
            ("BootEntropySourceCng", BOOT_ENTROPY_SOURCE_CNG),
            ("BootEntropySourceTcbTpm", BOOT_ENTROPY_SOURCE_TCB_TPM),
            ("BootEntropySourceTcbRdrand", BOOT_ENTROPY_SOURCE_TCB_RDRAND),
            ("BootMaxEntropySources", BOOT_MAX_ENTROPY_SOURCES as u32),
        ])
    );
    assert_eq!(
        values("_BOOT_ENTROPY_SOURCE_RESULT_CODE"),
        named(&[
            (
                "BootEntropySourceStructureUninitialized",
                BOOT_ENTROPY_SOURCE_STRUCTURE_UNINITIALIZED
            ),
            (
                "BootEntropySourceDisabledByPolicy",
                BOOT_ENTROPY_SOURCE_DISABLED_BY_POLICY
            ),
            (
                "BootEntropySourceNotPresent",
                BOOT_ENTROPY_SOURCE_NOT_PRESENT
            ),
            ("BootEntropySourceError", BOOT_ENTROPY_SOURCE_ERROR),
            ("BootEntropySourceSuccess", BOOT_ENTROPY_SOURCE_SUCCESS),
        ])
    );
}

#[test]
fn entropy_timing_state_matches_the_kernel() {
    use crate::ke::KENTROPY_TIMING_STATE;
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };
    let layout = types
        .layout("_KENTROPY_TIMING_STATE")
        .expect("_KENTROPY_TIMING_STATE");
    let field = |name| offset(&layout, "_KENTROPY_TIMING_STATE", name);
    assert_eq!(size_of::<KENTROPY_TIMING_STATE>(), layout.size as usize);
    assert_eq!(
        offset_of!(KENTROPY_TIMING_STATE, EntropyCount),
        field("EntropyCount")
    );
    assert_eq!(offset_of!(KENTROPY_TIMING_STATE, Buffer), field("Buffer"));
    assert_eq!(offset_of!(KENTROPY_TIMING_STATE, Dpc), field("Dpc"));
    assert_eq!(
        offset_of!(KENTROPY_TIMING_STATE, LastDeliveredBuffer),
        field("LastDeliveredBuffer")
    );
}

#[test]
fn dynamic_hash_table_matches_the_kernel() {
    use crate::rtl::{
        RTL_DYNAMIC_HASH_TABLE, RTL_DYNAMIC_HASH_TABLE_CONTEXT, RTL_DYNAMIC_HASH_TABLE_ENTRY,
        RTL_DYNAMIC_HASH_TABLE_ENUMERATOR,
    };
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };

    let ht = types
        .layout("_RTL_DYNAMIC_HASH_TABLE")
        .expect("_RTL_DYNAMIC_HASH_TABLE");
    assert_eq!(size_of::<RTL_DYNAMIC_HASH_TABLE>(), ht.size as usize);
    assert_eq!(
        offset_of!(RTL_DYNAMIC_HASH_TABLE, Flags),
        offset(&ht, "_RTL_DYNAMIC_HASH_TABLE", "Flags")
    );
    assert_eq!(
        offset_of!(RTL_DYNAMIC_HASH_TABLE, Shift),
        offset(&ht, "_RTL_DYNAMIC_HASH_TABLE", "Shift")
    );
    assert_eq!(
        offset_of!(RTL_DYNAMIC_HASH_TABLE, TableSize),
        offset(&ht, "_RTL_DYNAMIC_HASH_TABLE", "TableSize")
    );
    assert_eq!(
        offset_of!(RTL_DYNAMIC_HASH_TABLE, Pivot),
        offset(&ht, "_RTL_DYNAMIC_HASH_TABLE", "Pivot")
    );
    assert_eq!(
        offset_of!(RTL_DYNAMIC_HASH_TABLE, DivisorMask),
        offset(&ht, "_RTL_DYNAMIC_HASH_TABLE", "DivisorMask")
    );
    assert_eq!(
        offset_of!(RTL_DYNAMIC_HASH_TABLE, NumEntries),
        offset(&ht, "_RTL_DYNAMIC_HASH_TABLE", "NumEntries")
    );
    assert_eq!(
        offset_of!(RTL_DYNAMIC_HASH_TABLE, NonEmptyBuckets),
        offset(&ht, "_RTL_DYNAMIC_HASH_TABLE", "NonEmptyBuckets")
    );
    assert_eq!(
        offset_of!(RTL_DYNAMIC_HASH_TABLE, NumEnumerators),
        offset(&ht, "_RTL_DYNAMIC_HASH_TABLE", "NumEnumerators")
    );
    assert_eq!(
        offset_of!(RTL_DYNAMIC_HASH_TABLE, Directory),
        offset(&ht, "_RTL_DYNAMIC_HASH_TABLE", "Directory")
    );

    let entry = types
        .layout("_RTL_DYNAMIC_HASH_TABLE_ENTRY")
        .expect("_RTL_DYNAMIC_HASH_TABLE_ENTRY");
    assert_eq!(
        size_of::<RTL_DYNAMIC_HASH_TABLE_ENTRY>(),
        entry.size as usize
    );
    assert_eq!(
        offset_of!(RTL_DYNAMIC_HASH_TABLE_ENTRY, Linkage),
        offset(&entry, "_RTL_DYNAMIC_HASH_TABLE_ENTRY", "Linkage")
    );
    assert_eq!(
        offset_of!(RTL_DYNAMIC_HASH_TABLE_ENTRY, Signature),
        offset(&entry, "_RTL_DYNAMIC_HASH_TABLE_ENTRY", "Signature")
    );

    let ctx = types
        .layout("_RTL_DYNAMIC_HASH_TABLE_CONTEXT")
        .expect("_RTL_DYNAMIC_HASH_TABLE_CONTEXT");
    assert_eq!(
        size_of::<RTL_DYNAMIC_HASH_TABLE_CONTEXT>(),
        ctx.size as usize
    );
    assert_eq!(
        offset_of!(RTL_DYNAMIC_HASH_TABLE_CONTEXT, ChainHead),
        offset(&ctx, "_RTL_DYNAMIC_HASH_TABLE_CONTEXT", "ChainHead")
    );
    assert_eq!(
        offset_of!(RTL_DYNAMIC_HASH_TABLE_CONTEXT, PrevLinkage),
        offset(&ctx, "_RTL_DYNAMIC_HASH_TABLE_CONTEXT", "PrevLinkage")
    );
    assert_eq!(
        offset_of!(RTL_DYNAMIC_HASH_TABLE_CONTEXT, Signature),
        offset(&ctx, "_RTL_DYNAMIC_HASH_TABLE_CONTEXT", "Signature")
    );

    let en = types
        .layout("_RTL_DYNAMIC_HASH_TABLE_ENUMERATOR")
        .expect("_RTL_DYNAMIC_HASH_TABLE_ENUMERATOR");
    assert_eq!(
        size_of::<RTL_DYNAMIC_HASH_TABLE_ENUMERATOR>(),
        en.size as usize
    );
    assert_eq!(
        offset_of!(RTL_DYNAMIC_HASH_TABLE_ENUMERATOR, Entry),
        offset(&en, "_RTL_DYNAMIC_HASH_TABLE_ENUMERATOR", "HashEntry")
    );
    assert_eq!(
        offset_of!(RTL_DYNAMIC_HASH_TABLE_ENUMERATOR, ChainHead),
        offset(&en, "_RTL_DYNAMIC_HASH_TABLE_ENUMERATOR", "ChainHead")
    );
    assert_eq!(
        offset_of!(RTL_DYNAMIC_HASH_TABLE_ENUMERATOR, BucketIndex),
        offset(&en, "_RTL_DYNAMIC_HASH_TABLE_ENUMERATOR", "BucketIndex")
    );

    let bm = types.layout("_RTL_BITMAP_EX").expect("_RTL_BITMAP_EX");
    assert_eq!(size_of::<crate::rtl::RTL_BITMAP_EX>(), bm.size as usize);
    assert_eq!(
        offset_of!(crate::rtl::RTL_BITMAP_EX, SizeOfBitMap),
        offset(&bm, "_RTL_BITMAP_EX", "SizeOfBitMap")
    );
    assert_eq!(
        offset_of!(crate::rtl::RTL_BITMAP_EX, Buffer),
        offset(&bm, "_RTL_BITMAP_EX", "Buffer")
    );
}

#[test]
fn token_access_information_matches_pdb() {
    use crate::se::{
        SID_AND_ATTRIBUTES, SID_AND_ATTRIBUTES_HASH, TOKEN_ACCESS_INFORMATION, TOKEN_PRIVILEGES,
    };
    use core::mem::{offset_of, size_of};
    let Some(types) = kernel_types() else { return };

    let sa = types
        .layout("_SID_AND_ATTRIBUTES")
        .expect("_SID_AND_ATTRIBUTES");
    assert_eq!(size_of::<SID_AND_ATTRIBUTES>(), sa.size as usize);
    assert_eq!(
        offset_of!(SID_AND_ATTRIBUTES, Attributes),
        offset(&sa, "_SID_AND_ATTRIBUTES", "Attributes")
    );

    let sh = types
        .layout("_SID_AND_ATTRIBUTES_HASH")
        .expect("_SID_AND_ATTRIBUTES_HASH");
    assert_eq!(size_of::<SID_AND_ATTRIBUTES_HASH>(), sh.size as usize);
    assert_eq!(
        offset_of!(SID_AND_ATTRIBUTES_HASH, SidAttr),
        offset(&sh, "_SID_AND_ATTRIBUTES_HASH", "SidAttr")
    );
    assert_eq!(
        offset_of!(SID_AND_ATTRIBUTES_HASH, Hash),
        offset(&sh, "_SID_AND_ATTRIBUTES_HASH", "Hash")
    );

    let tp = types
        .layout("_TOKEN_PRIVILEGES")
        .expect("_TOKEN_PRIVILEGES");
    assert_eq!(size_of::<TOKEN_PRIVILEGES>(), tp.size as usize);
    assert_eq!(
        offset_of!(TOKEN_PRIVILEGES, Privileges),
        offset(&tp, "_TOKEN_PRIVILEGES", "Privileges")
    );

    let tai = types
        .layout("_TOKEN_ACCESS_INFORMATION")
        .expect("_TOKEN_ACCESS_INFORMATION");
    assert_eq!(size_of::<TOKEN_ACCESS_INFORMATION>(), tai.size as usize);
    assert_eq!(
        offset_of!(TOKEN_ACCESS_INFORMATION, RestrictedSidHash),
        offset(&tai, "_TOKEN_ACCESS_INFORMATION", "RestrictedSidHash")
    );
    assert_eq!(
        offset_of!(TOKEN_ACCESS_INFORMATION, Privileges),
        offset(&tai, "_TOKEN_ACCESS_INFORMATION", "Privileges")
    );
    assert_eq!(
        offset_of!(TOKEN_ACCESS_INFORMATION, AuthenticationId),
        offset(&tai, "_TOKEN_ACCESS_INFORMATION", "AuthenticationId")
    );
    assert_eq!(
        offset_of!(TOKEN_ACCESS_INFORMATION, TokenType),
        offset(&tai, "_TOKEN_ACCESS_INFORMATION", "TokenType")
    );
    assert_eq!(
        offset_of!(TOKEN_ACCESS_INFORMATION, ImpersonationLevel),
        offset(&tai, "_TOKEN_ACCESS_INFORMATION", "ImpersonationLevel")
    );
    assert_eq!(
        offset_of!(TOKEN_ACCESS_INFORMATION, SecurityAttributes),
        offset(&tai, "_TOKEN_ACCESS_INFORMATION", "SecurityAttributes")
    );

    let ecp = types.layout("_ECP_LIST").expect("_ECP_LIST");
    assert_eq!(size_of::<crate::fsrtl::ECP_LIST>(), ecp.size as usize);
    assert_eq!(
        offset_of!(crate::fsrtl::ECP_LIST, Signature),
        offset(&ecp, "_ECP_LIST", "Signature")
    );
    assert_eq!(
        offset_of!(crate::fsrtl::ECP_LIST, Flags),
        offset(&ecp, "_ECP_LIST", "Flags")
    );
    assert_eq!(
        offset_of!(crate::fsrtl::ECP_LIST, EcpList),
        offset(&ecp, "_ECP_LIST", "EcpList")
    );

    let pm = types.layout("_PORT_MESSAGE").expect("_PORT_MESSAGE");
    assert_eq!(size_of::<crate::alpc::PORT_MESSAGE>(), pm.size as usize);
    assert_eq!(
        offset_of!(crate::alpc::PORT_MESSAGE, ClientId),
        offset(&pm, "_PORT_MESSAGE", "ClientId")
    );
    assert_eq!(
        offset_of!(crate::alpc::PORT_MESSAGE, MessageId),
        offset(&pm, "_PORT_MESSAGE", "MessageId")
    );
    assert_eq!(
        offset_of!(crate::alpc::PORT_MESSAGE, ClientViewSizeOrCallbackId),
        offset(&pm, "_PORT_MESSAGE", "ClientViewSize")
    );

    let pa = types
        .layout("_ALPC_PORT_ATTRIBUTES")
        .expect("_ALPC_PORT_ATTRIBUTES");
    assert_eq!(
        size_of::<crate::alpc::ALPC_PORT_ATTRIBUTES>(),
        pa.size as usize
    );
    assert_eq!(
        offset_of!(crate::alpc::ALPC_PORT_ATTRIBUTES, SecurityQos),
        offset(&pa, "_ALPC_PORT_ATTRIBUTES", "SecurityQos")
    );
    assert_eq!(
        offset_of!(crate::alpc::ALPC_PORT_ATTRIBUTES, MaxMessageLength),
        offset(&pa, "_ALPC_PORT_ATTRIBUTES", "MaxMessageLength")
    );
    assert_eq!(
        offset_of!(crate::alpc::ALPC_PORT_ATTRIBUTES, DupObjectTypes),
        offset(&pa, "_ALPC_PORT_ATTRIBUTES", "DupObjectTypes")
    );

    let ma = types
        .layout("_ALPC_MESSAGE_ATTRIBUTES")
        .expect("_ALPC_MESSAGE_ATTRIBUTES");
    assert_eq!(
        size_of::<crate::alpc::ALPC_MESSAGE_ATTRIBUTES>(),
        ma.size as usize
    );
    assert_eq!(
        offset_of!(crate::alpc::ALPC_MESSAGE_ATTRIBUTES, ValidAttributes),
        offset(&ma, "_ALPC_MESSAGE_ATTRIBUTES", "ValidAttributes")
    );

    let rv = types
        .layout("_REMOTE_PORT_VIEW")
        .expect("_REMOTE_PORT_VIEW");
    assert_eq!(size_of::<crate::alpc::REMOTE_PORT_VIEW>(), rv.size as usize);
    assert_eq!(
        offset_of!(crate::alpc::REMOTE_PORT_VIEW, ViewSize),
        offset(&rv, "_REMOTE_PORT_VIEW", "ViewSize")
    );
    assert_eq!(
        offset_of!(crate::alpc::REMOTE_PORT_VIEW, ViewBase),
        offset(&rv, "_REMOTE_PORT_VIEW", "ViewBase")
    );

    let clh = types
        .layout("_ALPC_COMPLETION_LIST_HEADER")
        .expect("_ALPC_COMPLETION_LIST_HEADER");
    assert_eq!(
        size_of::<crate::alpc::ALPC_COMPLETION_LIST_HEADER>(),
        clh.size as usize
    );
    for (field, off) in [
        (
            "StartMagic",
            offset_of!(crate::alpc::ALPC_COMPLETION_LIST_HEADER, StartMagic),
        ),
        (
            "TotalSize",
            offset_of!(crate::alpc::ALPC_COMPLETION_LIST_HEADER, TotalSize),
        ),
        (
            "ListOffset",
            offset_of!(crate::alpc::ALPC_COMPLETION_LIST_HEADER, ListOffset),
        ),
        (
            "ListSize",
            offset_of!(crate::alpc::ALPC_COMPLETION_LIST_HEADER, ListSize),
        ),
        (
            "BitmapOffset",
            offset_of!(crate::alpc::ALPC_COMPLETION_LIST_HEADER, BitmapOffset),
        ),
        (
            "BitmapSize",
            offset_of!(crate::alpc::ALPC_COMPLETION_LIST_HEADER, BitmapSize),
        ),
        (
            "DataOffset",
            offset_of!(crate::alpc::ALPC_COMPLETION_LIST_HEADER, DataOffset),
        ),
        (
            "DataSize",
            offset_of!(crate::alpc::ALPC_COMPLETION_LIST_HEADER, DataSize),
        ),
        (
            "AttributeFlags",
            offset_of!(crate::alpc::ALPC_COMPLETION_LIST_HEADER, AttributeFlags),
        ),
        (
            "AttributeSize",
            offset_of!(crate::alpc::ALPC_COMPLETION_LIST_HEADER, AttributeSize),
        ),
        (
            "State",
            offset_of!(crate::alpc::ALPC_COMPLETION_LIST_HEADER, State),
        ),
        (
            "LastMessageId",
            offset_of!(crate::alpc::ALPC_COMPLETION_LIST_HEADER, LastMessageId),
        ),
        (
            "LastCallbackId",
            offset_of!(crate::alpc::ALPC_COMPLETION_LIST_HEADER, LastCallbackId),
        ),
        (
            "PostCount",
            offset_of!(crate::alpc::ALPC_COMPLETION_LIST_HEADER, PostCount),
        ),
        (
            "ReturnCount",
            offset_of!(crate::alpc::ALPC_COMPLETION_LIST_HEADER, ReturnCount),
        ),
        (
            "LogSequenceNumber",
            offset_of!(crate::alpc::ALPC_COMPLETION_LIST_HEADER, LogSequenceNumber),
        ),
        (
            "UserLock",
            offset_of!(crate::alpc::ALPC_COMPLETION_LIST_HEADER, UserLock),
        ),
        (
            "EndMagic",
            offset_of!(crate::alpc::ALPC_COMPLETION_LIST_HEADER, EndMagic),
        ),
    ] {
        assert_eq!(off, offset(&clh, "_ALPC_COMPLETION_LIST_HEADER", field));
    }

    let icc = types
        .layout("_IO_COMPLETION_CONTEXT")
        .expect("_IO_COMPLETION_CONTEXT");
    assert_eq!(
        size_of::<crate::io::IO_COMPLETION_CONTEXT>(),
        icc.size as usize
    );
    assert_eq!(
        offset_of!(crate::io::IO_COMPLETION_CONTEXT, Port),
        offset(&icc, "_IO_COMPLETION_CONTEXT", "Port")
    );
    assert_eq!(
        offset_of!(crate::io::IO_COMPLETION_CONTEXT, Key),
        offset(&icc, "_IO_COMPLETION_CONTEXT", "Key")
    );
    assert_eq!(
        offset_of!(crate::io::IO_COMPLETION_CONTEXT, UsageCount),
        offset(&icc, "_IO_COMPLETION_CONTEXT", "UsageCount")
    );

    let mcp = types
        .layout("_IO_MINI_COMPLETION_PACKET_USER")
        .expect("_IO_MINI_COMPLETION_PACKET_USER");
    assert_eq!(
        size_of::<crate::io::IO_MINI_COMPLETION_PACKET_USER>(),
        mcp.size as usize
    );
    assert_eq!(
        offset_of!(crate::io::IO_MINI_COMPLETION_PACKET_USER, PacketType),
        offset(&mcp, "_IO_MINI_COMPLETION_PACKET_USER", "PacketType")
    );
    assert_eq!(
        offset_of!(
            crate::io::IO_MINI_COMPLETION_PACKET_USER,
            MiniPacketCallback
        ),
        offset(
            &mcp,
            "_IO_MINI_COMPLETION_PACKET_USER",
            "MiniPacketCallback"
        )
    );
    assert_eq!(
        offset_of!(crate::io::IO_MINI_COMPLETION_PACKET_USER, Allocated),
        offset(&mcp, "_IO_MINI_COMPLETION_PACKET_USER", "Allocated")
    );
}
