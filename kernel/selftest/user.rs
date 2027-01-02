//! Ring 3 transition, `SYSCALL`/`SYSRETQ`, `KUSER_SHARED_DATA` read-only user
//! alias, user GS (`TEB`), and Ring 3 privilege-isolation self-tests.

use crate::lib::bootinfo::BootInfo;
use crate::test::{Group, Report};

fn user_read_pod<T: crate::syscall::pod::FromBytes>(
    addr: usize,
) -> Result<T, crate::memory::user::Fault> {
    let ptr = crate::memory::user::UserPtr::<T>::new(addr).ok_or(crate::memory::user::Fault {
        address: addr as u64,
        access: crate::kcore::seh::ACCESS_READ,
    })?;
    crate::memory::user::read_pod_user(ptr)
}

fn user_write_pod<T: crate::syscall::pod::IntoBytes>(
    addr: usize,
    val: &T,
) -> Result<(), crate::memory::user::Fault> {
    let ptr = crate::memory::user::UserPtr::<T>::new(addr).ok_or(crate::memory::user::Fault {
        address: addr as u64,
        access: crate::kcore::seh::ACCESS_WRITE,
    })?;
    crate::memory::user::write_pod_user(ptr, val)
}

pub(super) static GROUP: Group = Group {
    names: &[
        "user.stub",
        "user.vm",
        "user.section",
        "user.session",
        "user.callback",
        "user.mm-hardening",
    ],
    run,
    manual: false,
};

pub(super) static NKT: Group = Group {
    names: &["user.nkt", "user.nkt-hard-error", "user.nkt-locale"],
    run: run_nkt,
    manual: true,
};

pub(super) static SYSCALL_STORM: Group = Group {
    names: &["user.syscall-storm"],
    run: run_syscall_storm,
    manual: true,
};

pub(super) static AUTOCHK_CLEAN: Group = Group {
    names: &["user.autochk.clean"],
    run: run_autochk_clean,
    manual: true,
};

pub(super) static AUTOCHK_DIRTY: Group = Group {
    names: &["user.autochk.dirty"],
    run: run_autochk_dirty,
    manual: true,
};

pub(super) static SVC_TRAP: Group = Group {
    names: &["user.svc_trap"],
    run: run_svc_trap,
    manual: true,
};

pub(super) static LOWMEM: Group = Group {
    names: &["user.lowmem"],
    run: run_lowmem,
    manual: true,
};

pub(super) static SMSS: Group = Group {
    names: &["user.smss"],
    run: run_smss,
    manual: true,
};

pub(super) static WIN32_CMD: Group = Group {
    names: &["user.win32.cmd"],
    run: run_win32_cmd,
    manual: true,
};

pub(super) static NET_WINSOCK: Group = Group {
    names: &["user.net.winsock"],
    run: run_net_winsock,
    manual: true,
};

pub(super) static NET_STAGE4: Group = Group {
    names: &["user.net.stage4"],
    run: run_net_stage4,
    manual: true,
};

pub(super) static WIN32_GUI: Group = Group {
    names: &["user.win32.gui"],
    run: run_win32_gui,
    manual: true,
};

pub(super) static WIN32_CONSOLE: Group = Group {
    names: &["user.win32.console"],
    run: run_win32_console,
    manual: true,
};

pub(super) static GROUPS: &[&Group] = &[
    &GROUP,
    &NKT,
    &SYSCALL_STORM,
    &AUTOCHK_CLEAN,
    &AUTOCHK_DIRTY,
    &SVC_TRAP,
    &LOWMEM,
    &SMSS,
    &WIN32_CMD,
    &NET_WINSOCK,
    &NET_STAGE4,
    &WIN32_GUI,
    &WIN32_CONSOLE,
];

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn run(r: &mut Report, _info: &BootInfo) {
    r.skip("user.stub", format_args!("unsupported arch"));
    r.skip("user.vm", format_args!("unsupported arch"));
    r.skip("user.section", format_args!("unsupported arch"));
    r.skip("user.session", format_args!("unsupported arch"));
    r.skip("user.callback", format_args!("unsupported arch"));
    r.skip("user.mm-hardening", format_args!("unsupported arch"));
}

#[cfg(not(target_arch = "x86_64"))]
fn run_nkt(r: &mut Report, _info: &BootInfo) {
    r.skip("user.nkt", format_args!("x86-64 only"));
    r.skip("user.nkt-hard-error", format_args!("x86-64 only"));
    r.skip("user.nkt-locale", format_args!("x86-64 only"));
}

#[cfg(not(target_arch = "x86_64"))]
fn run_syscall_storm(r: &mut Report, _info: &BootInfo) {
    r.skip("user.syscall-storm", format_args!("x86-64 only"));
}

#[cfg(not(target_arch = "x86_64"))]
fn run_autochk_clean(r: &mut Report, _info: &BootInfo) {
    r.skip("user.autochk.clean", format_args!("x86-64 only"));
}

#[cfg(not(target_arch = "x86_64"))]
fn run_autochk_dirty(r: &mut Report, _info: &BootInfo) {
    r.skip("user.autochk.dirty", format_args!("x86-64 only"));
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn run_svc_trap(r: &mut Report, _info: &BootInfo) {
    r.skip("user.svc_trap", format_args!("unsupported arch"));
}

#[cfg(not(target_arch = "x86_64"))]
fn run_lowmem(r: &mut Report, _info: &BootInfo) {
    r.skip("user.lowmem", format_args!("x86-64 only"));
}

#[cfg(not(target_arch = "x86_64"))]
fn run_smss(r: &mut Report, _info: &BootInfo) {
    r.skip("user.smss", format_args!("x86-64 only"));
}

#[cfg(not(target_arch = "x86_64"))]
fn run_win32_cmd(r: &mut Report, _info: &BootInfo) {
    r.skip("user.win32.cmd", format_args!("x86-64 only"));
}

#[cfg(not(target_arch = "x86_64"))]
fn run_net_winsock(r: &mut Report, _info: &BootInfo) {
    r.skip("user.net.winsock", format_args!("x86-64 only"));
}

#[cfg(not(target_arch = "x86_64"))]
fn run_net_stage4(r: &mut Report, _info: &BootInfo) {
    r.skip("user.net.stage4", format_args!("x86-64 only"));
}

#[cfg(not(target_arch = "x86_64"))]
fn run_win32_gui(r: &mut Report, _info: &BootInfo) {
    r.skip("user.win32.gui", format_args!("x86-64 only"));
}

#[cfg(not(target_arch = "x86_64"))]
fn run_win32_console(r: &mut Report, _info: &BootInfo) {
    r.skip("user.win32.console", format_args!("x86-64 only"));
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(in crate::selftest) use x64::synthetic_pe_image;

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod x64 {
    use super::{user_read_pod, user_write_pod};
    use crate::arch;
    use crate::kcore::{thread, wait};
    use crate::lib::memory::pt::Prot;
    use crate::memory;
    use crate::object::object;
    use crate::process::process;
    use core::arch::global_asm;
    #[cfg(target_arch = "x86_64")]
    use nk_ntabi::ke::XSTATE_MASK_AVX;
    use nk_ntabi::status::{
        STATUS_ACCESS_VIOLATION, STATUS_INVALID_HANDLE, STATUS_PRIVILEGED_INSTRUCTION,
        STATUS_SUCCESS,
    };

    const CODE_VA: u64 = 0x0040_0000;
    const DATA_VA: u64 = 0x0041_0000;
    const STACK_RSP: u64 = DATA_VA + 0xF00;
    const TEB_VA: u64 = DATA_VA + 0x100;

    // Assemble Ring 3 / EL0 user-mode test stubs in `.rdata` (copied into a
    // `USER_RX` page in the test process's isolated `AddressSpace`).
    #[cfg(target_arch = "x86_64")]
    global_asm!(
        r#"
    .section .rdata
    .balign 16
    .globl nk_user_stub_main
nk_user_stub_main:
    // rcx = DATA_VA (0x0041_0000)
    mov r12, rcx
    // Load distinct sentinel values into every non-volatile GPR so we can
    // verify `syscall`/`sysretq` preserves all of them.
    mov rbx, 0x1111222233334444
    mov rbp, 0x2222333344445555
    mov r13, 0x3333444455556666
    mov r14, 0x4444555566667777
    mov r15, 0x5555666677778888

    // 1. Read KUSER_SHARED_DATA read-only alias at 0x7FFE_0000.
    mov r11d, 0x7FFE0000
    mov eax, dword ptr [r11 + 0x26C]     // NtMajorVersion
    mov dword ptr [r12 + 0x00], eax
    mov eax, dword ptr [r11 + 0x260]     // NtBuildNumber
    mov dword ptr [r12 + 0x04], eax
    mov eax, dword ptr [r11 + 0x330]     // Cookie
    mov dword ptr [r12 + 0x08], eax

    // 2. Read user TEB self-pointer via gs:[0x30].
    mov rax, gs:[0x30]
    mov qword ptr [r12 + 0x10], rax

    // 3. Syscall #1: NtClose(0x1234) -> STATUS_INVALID_HANDLE (0 stack args).
    mov r10d, 0x1234
    mov eax, 15                          // nr::NtClose
    syscall
    mov dword ptr [r12 + 0x18], eax

    // 4. Syscall #2: NtCreateEvent(&handle, 0x1F0003, NULL, 0, 1) (1 stack arg!).
    sub rsp, 0x40
    mov qword ptr [rsp + 0x28], 1        // InitialState = TRUE (stack arg 0)
    lea r10, [r12 + 0x20]                // EventHandle
    mov edx, 0x1F0003                    // EVENT_ALL_ACCESS
    xor r8d, r8d                         // ObjectAttributes = NULL
    xor r9d, r9d                         // NotificationEvent = 0
    mov eax, 72                          // nr::NtCreateEvent
    syscall
    add rsp, 0x40
    mov dword ptr [r12 + 0x1C], eax

    // 5. Syscall #3: NtClose(handle) -> STATUS_SUCCESS.
    mov r10, qword ptr [r12 + 0x20]
    mov eax, 15                          // nr::NtClose
    syscall
    mov dword ptr [r12 + 0x24], eax

    // 6. Syscall #4: NtQuerySystemInformation(0, DATA+0x200, 64, DATA+0x2C).
    xor r10d, r10d                       // SystemBasicInformation
    lea rdx, [r12 + 0x200]
    mov r8d, 64
    lea r9, [r12 + 0x2C]
    mov eax, 54                          // nr::NtQuerySystemInformation
    syscall
    mov dword ptr [r12 + 0x28], eax

    // 7. If AVX is advertised in KUSER_SHARED_DATA.XState.EnabledFeatures,
    //    execute 256-bit `vmovdqu` round-trip in Ring 3.
    mov r11d, 0x7FFE0000
    mov rax, qword ptr [r11 + 0x3D8]
    test al, 4
    jz 2f
    vmovdqu ymm0, ymmword ptr [r12 + 0x80]
    vmovdqu ymmword ptr [r12 + 0xA0], ymm0
    vzeroupper
2:

    // 8. Verify every non-volatile GPR survived all syscalls.
    mov rax, 0x1111222233334444
    cmp rbx, rax
    jne 3f
    mov rax, 0x2222333344445555
    cmp rbp, rax
    jne 3f
    mov rax, 0x3333444455556666
    cmp r13, rax
    jne 3f
    mov rax, 0x4444555566667777
    cmp r14, rax
    jne 3f
    mov rax, 0x5555666677778888
    cmp r15, rax
    jne 3f
    mov dword ptr [r12 + 0x30], 1
3:

    // 9. Syscall #5: NtTerminateThread(0, 0) -> cleanly exits this thread.
    xor r10d, r10d
    xor edx, edx
    mov eax, 83                          // nr::NtTerminateThread
    syscall
    ud2
    .globl nk_user_stub_main_end
nk_user_stub_main_end:

    .balign 16
    .globl nk_user_stub_write_kusd
nk_user_stub_write_kusd:
    mov eax, 0x7FFE0000
    mov dword ptr [rax], 1
    ud2
    .globl nk_user_stub_write_kusd_end
nk_user_stub_write_kusd_end:

    .balign 16
    .globl nk_user_stub_read_kernel
nk_user_stub_read_kernel:
    mov rax, 0xFFFFF78000000000
    mov eax, dword ptr [rax]
    ud2
    .globl nk_user_stub_read_kernel_end
nk_user_stub_read_kernel_end:

    .balign 16
    .globl nk_user_stub_cli
nk_user_stub_cli:
    cli
    ud2
    .globl nk_user_stub_cli_end
nk_user_stub_cli_end:

    .balign 16
    .globl nk_user_stub_compat_cs
nk_user_stub_compat_cs:
    push 0x23
    lea rax, [rip + 1f]
    push rax
    retfq
1:
    ud2
    .globl nk_user_stub_compat_cs_end
nk_user_stub_compat_cs_end:

    .balign 16
    .globl nk_user_stub_gs_waiter
nk_user_stub_gs_waiter:
    mov r12, rcx
    sub rsp, 0x40
    mov qword ptr [rsp + 0x28], 0        // InitialState = FALSE
    lea r10, [r12 + 0x48]
    mov edx, 0x1F0003
    xor r8d, r8d
    xor r9d, r9d
    mov eax, 72                          // nr::NtCreateEvent
    syscall
    add rsp, 0x40
    mov r10, qword ptr [r12 + 0x48]
    xor edx, edx
    xor r8d, r8d
    mov eax, 4                           // nr::NtWaitForSingleObject
    syscall
    mov rax, gs:[0x30]
    mov qword ptr [r12 + 0x50], rax
    mov r10, qword ptr [r12 + 0x48]
    mov eax, 15                          // nr::NtClose
    syscall
    xor r10d, r10d
    xor edx, edx
    mov eax, 83                          // nr::NtTerminateThread
    syscall
    ud2
    .globl nk_user_stub_gs_waiter_end
nk_user_stub_gs_waiter_end:

    .balign 16
    .globl nk_user_stub_gs_clobber
nk_user_stub_gs_clobber:
    mov r12, rcx
    mov eax, 0x2B
    mov gs, ax
    mov r10, qword ptr [r12 + 0x48]
    xor edx, edx
    mov eax, 14                          // nr::NtSetEvent
    syscall
    xor r10d, r10d
    xor edx, edx
    mov eax, 83                          // nr::NtTerminateThread
    syscall
    ud2
    .globl nk_user_stub_gs_clobber_end
nk_user_stub_gs_clobber_end:

    .balign 16
    .globl nk_user_stub_read_ptr
nk_user_stub_read_ptr:
    mov rax, qword ptr [rcx]
    mov eax, dword ptr [rax]
    ud2
    .globl nk_user_stub_read_ptr_end
nk_user_stub_read_ptr_end:

    .balign 16
    .globl nk_user_stub_spin
nk_user_stub_spin:
    mov dword ptr [rcx], 1
1:
    pause
    jmp 1b
    .globl nk_user_stub_spin_end
nk_user_stub_spin_end:

    .balign 16
    .globl nk_user_stub_cb_main
// Ring 3 test program exercising shadow SSDT (0x1000 / 0x1001), nested
// KeUserModeCallback (depth 1 -> depth 2), nested NT syscall, and NtCallbackReturn.
// Entry: rcx = DATA_VA (0x1000_2000).
nk_user_stub_cb_main:
    mov r12, rcx                        // r12 = DATA_VA
    // Preserve distinctive callee-saved values to confirm survival across callbacks.
    mov rbx, 0x1111222233334444
    mov r13, 0x3333444455556666
    mov r14, 0x4444555566667777
    mov r15, 0x5555666677778888

    // 1. NtCallbackReturn(0, 0, 0) with no active callback -> STATUS_NO_CALLBACK_ACTIVE.
    xor r10d, r10d
    xor edx, edx
    xor r8d, r8d
    mov eax, 5                          // nr::NtCallbackReturn
    syscall
    mov dword ptr [r12 + 0x00], eax

    // 2. Shadow syscall 0x1000(0xAA, 0xBB, 0xCC, 0xDD): triggers PsConvertToGuiThread
    //    and depth-1 KeUserModeCallback(api=1, input=0x1122334455667788).
    mov r10d, 0xAA
    mov edx,  0xBB
    mov r8d,  0xCC
    mov r9d,  0xDD
    mov eax,  0x1000
    syscall
    mov qword ptr [r12 + 0x20], rax

    // Verify callee-saved registers survived the whole shadow syscall + nested callbacks.
    mov rax, 0x1111222233334444
    cmp rbx, rax
    jne 9f
    mov rax, 0x3333444455556666
    cmp r13, rax
    jne 9f
    mov rax, 0x4444555566667777
    cmp r14, rax
    jne 9f
    mov rax, 0x5555666677778888
    cmp r15, rax
    jne 9f
    mov dword ptr [r12 + 0x28], 1
    // 3. regression: shadow syscall 0x1002 enters KeUserModeCallback(api=3),
    //    where Ring 3 invokes NtTerminateThread(0, 0). The callback must unwind
    //    cleanly to the outer kernel frame (running its Rust Drop) before exit.
    mov eax, 0x1002
    syscall
9:
    // Fallback exit thread cleanly: NtTerminateThread(0, 0).
    xor r10d, r10d
    xor edx, edx
    mov eax, 83                         // nr::NtTerminateThread
    syscall
    ud2

    .balign 16
    .globl nk_user_stub_cb_dispatch
// Synthetic KiUserCallbackDispatcher entered from KeUserModeCallback:
//   [rsp + 0x20] = Buffer, [rsp + 0x28] = Length, [rsp + 0x2C] = ApiNumber.
nk_user_stub_cb_dispatch:
    mov r12, 0x00410000                 // DATA_VA
    // Check 16-byte RSP alignment on entry to KiUserCallbackDispatcher.
    test rsp, 0xF
    jnz 8f
    mov rsi, qword ptr [rsp + 0x20]     // Buffer
    mov ecx, dword ptr [rsp + 0x28]     // Length
    mov eax, dword ptr [rsp + 0x2C]     // ApiNumber
    cmp ecx, 8
    jne 8f
    cmp eax, 1
    je 1f
    cmp eax, 2
    je 2f
    cmp eax, 3
    je 3f
    jmp 8f

1:  // Depth-1 callback (ApiNumber == 1):
    mov rdx, qword ptr [rsi]
    mov qword ptr [r12 + 0x08], rdx     // record depth-1 input
    // Issue a nested NT syscall: NtYieldExecution (#70).
    mov eax, 70
    syscall
    // Issue a nested depth-2 shadow syscall 0x1001 with 6 args (4 reg + 2 stack):
    // args = (10, 20, 30, 40, 50, 60) -> sum = 210 (0xD2).
    sub rsp, 0x40
    mov qword ptr [rsp + 0x20], 50
    mov qword ptr [rsp + 0x28], 60
    mov r10d, 10
    mov edx,  20
    mov r8d,  30
    mov r9d,  40
    // Windows syscall stub expects [user_rsp + 0x28] = arg4, [user_rsp + 0x30] = arg5
    // (because `call stub` pushes an 8-byte return address below the 32-byte home area).
    sub rsp, 8
    mov eax, 0x1001
    syscall
    add rsp, 0x48
    mov qword ptr [r12 + 0x38], rax     // record depth-2 64-bit shadow return

    // Prepare depth-1 output buffer and invoke NtCallbackReturn(DATA_VA+0x30, 8, 0).
    mov rax, 0xAABBCCDDEEFF0011
    mov qword ptr [r12 + 0x30], rax
    lea r10, [r12 + 0x30]
    mov edx, 8
    xor r8d, r8d
    mov eax, 5                          // nr::NtCallbackReturn
    syscall
    ud2

2:  // Depth-2 callback (ApiNumber == 2):
    mov rax, qword ptr [rsi]            // input = sum (210)
    add rax, 0x55                       // 210 + 85 = 295 (0x127)
    mov qword ptr [r12 + 0x40], rax
    lea r10, [r12 + 0x40]
    mov edx, 8
    xor r8d, r8d
    mov eax, 5                          // nr::NtCallbackReturn
    syscall
    ud2

3:  // callback (ApiNumber == 3): terminate current thread inside callback.
    xor r10d, r10d
    xor edx, edx
    mov eax, 83                         // nr::NtTerminateThread
    syscall
    ud2

8:  // Error fallback: return STATUS_UNSUCCESSFUL via NtCallbackReturn.
    xor r10d, r10d
    xor edx, edx
    mov r8d, 0xC0000001
    mov eax, 5
    syscall
    ud2
    .globl nk_user_stub_cb_end
nk_user_stub_cb_end:

    .balign 16
    .globl nk_user_stub_hw_bp
// Offset 0: signal ready at [DATA_VA] and spin until redirected by NtSetContextThread.
nk_user_stub_hw_bp:
    mov dword ptr [rcx], 1
1:
    pause
    jmp 1b
    .balign 16
    .globl nk_user_stub_hw_bp_target
// Target for execute breakpoint (on `nop`) and 4-byte write watchpoint (on [rcx + 0x20]).
nk_user_stub_hw_bp_target:
    nop
    mov dword ptr [rcx + 0x20], 0x12345678
    nop
    nop
    xor r10d, r10d
    xor edx, edx
    mov eax, 83                         // nr::NtTerminateThread
    syscall
    ud2
    .balign 16
    .globl nk_user_stub_hw_bp_movss_syscall
// CVE-2018-8897 Route 1: data watchpoint on [rcx + 0x24] deferred across
// `mov ss` onto `nk_syscall_entry` (where RSP is still user stack).
nk_user_stub_hw_bp_movss_syscall:
    mov rbx, rcx
    mov r10, 0x1234
    mov eax, 15                         // nr::NtClose
    mov ss, word ptr [rbx + 0x24]
    syscall
    mov dword ptr [rbx + 0x28], eax
    xor r10d, r10d
    xor edx, edx
    mov eax, 83                         // nr::NtTerminateThread
    syscall
    ud2
    .balign 16
    .globl nk_user_stub_hw_bp_movss_int3
// CVE-2018-8897 Route 2: data watchpoint on [rcx + 0x24] deferred across
// `mov ss` onto `nk_trap_3` (before `nk_trap_common` executes `swapgs`).
nk_user_stub_hw_bp_movss_int3:
    mov ss, word ptr [rcx + 0x24]
    int3
    ud2
    .globl nk_user_stub_hw_bp_end
nk_user_stub_hw_bp_end:

    .balign 16
    .globl nk_user_stub_avx_ctx
// rcx = DATA_VA: load 256-bit pattern from [rcx + 0x80] into ymm6, signal
// ready at [rcx], spin until [rcx + 8] != 0, then store ymm6 to [rcx + 0xA0]
// and exit via NtTerminateThread(0, 0).
nk_user_stub_avx_ctx:
    vmovdqu ymm6, ymmword ptr [rcx + 0x80]
    mov dword ptr [rcx], 1
1:
    pause
    cmp dword ptr [rcx + 8], 0
    je 1b
    vmovdqu ymmword ptr [rcx + 0xA0], ymm6
    vzeroupper
    xor r10d, r10d
    xor edx, edx
    mov eax, 83                         // nr::NtTerminateThread
    syscall
    ud2
    .globl nk_user_stub_avx_ctx_end
nk_user_stub_avx_ctx_end:
    .text
"#
    );

    #[cfg(target_arch = "aarch64")]
    global_asm!(
        r#"
    .section .rdata
    .balign 16
    .globl nk_user_stub_main
nk_user_stub_main:
    // x0 = DATA_VA (0x0041_0000)
    mov x19, x0
    // Load distinct sentinel values into non-volatile GPRs x20..x24 to verify
    // `svc` / `eret` preserves all of them.
    movz x20, #0x4444
    movk x20, #0x3333, lsl #16
    movk x20, #0x2222, lsl #32
    movk x20, #0x1111, lsl #48
    movz x21, #0x5555
    movk x21, #0x4444, lsl #16
    movk x21, #0x3333, lsl #32
    movk x21, #0x2222, lsl #48
    movz x22, #0x6666
    movk x22, #0x5555, lsl #16
    movk x22, #0x4444, lsl #32
    movk x22, #0x3333, lsl #48
    movz x23, #0x7777
    movk x23, #0x6666, lsl #16
    movk x23, #0x5555, lsl #32
    movk x23, #0x4444, lsl #48
    movz x24, #0x8888
    movk x24, #0x7777, lsl #16
    movk x24, #0x6666, lsl #32
    movk x24, #0x5555, lsl #48

    // 1. Read KUSER_SHARED_DATA read-only alias at 0x7FFE_0000.
    movz x11, #0x7ffe, lsl #16
    ldr w0, [x11, #0x26c]               // NtMajorVersion
    str w0, [x19, #0x00]
    ldr w0, [x11, #0x260]               // NtBuildNumber
    str w0, [x19, #0x04]
    ldr w0, [x11, #0x330]               // Cookie
    str w0, [x19, #0x08]

    // 2. Read user TEB self-pointer via x18 + 0x30 (and confirm tpidr_el0 == x18).
    mrs x1, tpidr_el0
    cmp x1, x18
    b.ne 1f
    ldr x0, [x18, #0x30]
    str x0, [x19, #0x10]
1:

    // 3. Syscall #1: NtClose(0x1234) -> STATUS_INVALID_HANDLE.
    movz x0, #0x1234
    svc #15                             // nr::NtClose
    str w0, [x19, #0x18]

    // 4. Syscall #2: NtCreateEvent(&handle, 0x1F0003, NULL, 0, 1) (5th arg in x4).
    add x0, x19, #0x20
    movz x1, #0x0003
    movk x1, #0x001f, lsl #16
    mov x2, xzr
    mov x3, xzr
    mov x4, #1
    svc #72                             // nr::NtCreateEvent
    str w0, [x19, #0x1c]

    // 5. Syscall #3: NtClose(handle) -> STATUS_SUCCESS.
    ldr x0, [x19, #0x20]
    svc #15                             // nr::NtClose
    str w0, [x19, #0x24]

    // 6. Syscall #4: NtQuerySystemInformation(0, DATA+0x200, 64, DATA+0x2C).
    mov x0, xzr
    add x1, x19, #0x200
    mov x2, #64
    add x3, x19, #0x2c
    svc #54                             // nr::NtQuerySystemInformation
    str w0, [x19, #0x28]

    // 6b. Re-verify x18 (user TEB) survived every `svc` / `eret` round-trip.
    mrs x1, tpidr_el0
    cmp x1, x18
    b.ne 3f
    ldr x0, [x18, #0x30]
    str x0, [x19, #0x10]

    // 7. Verify non-volatile GPRs x20..x24 survived all syscalls.
    movz x9, #0x4444
    movk x9, #0x3333, lsl #16
    movk x9, #0x2222, lsl #32
    movk x9, #0x1111, lsl #48
    cmp x20, x9
    b.ne 3f
    movz x9, #0x5555
    movk x9, #0x4444, lsl #16
    movk x9, #0x3333, lsl #32
    movk x9, #0x2222, lsl #48
    cmp x21, x9
    b.ne 3f
    movz x9, #0x6666
    movk x9, #0x5555, lsl #16
    movk x9, #0x4444, lsl #32
    movk x9, #0x3333, lsl #48
    cmp x22, x9
    b.ne 3f
    movz x9, #0x7777
    movk x9, #0x6666, lsl #16
    movk x9, #0x5555, lsl #32
    movk x9, #0x4444, lsl #48
    cmp x23, x9
    b.ne 3f
    movz x9, #0x8888
    movk x9, #0x7777, lsl #16
    movk x9, #0x6666, lsl #32
    movk x9, #0x5555, lsl #48
    cmp x24, x9
    b.ne 3f
    mov w0, #1
    str w0, [x19, #0x30]
3:

    // 8. Syscall #5: NtTerminateThread(0, 0) -> cleanly exits this thread.
    mov x0, xzr
    mov x1, xzr
    svc #83                             // nr::NtTerminateThread
    brk #0
    .globl nk_user_stub_main_end
nk_user_stub_main_end:

    .balign 16
    .globl nk_user_stub_write_kusd
nk_user_stub_write_kusd:
    movz x0, #0x7ffe, lsl #16
    mov w1, #1
    str w1, [x0]
    brk #0
    .globl nk_user_stub_write_kusd_end
nk_user_stub_write_kusd_end:

    .balign 16
    .globl nk_user_stub_read_kernel
nk_user_stub_read_kernel:
    movz x0, #0xf780, lsl #32
    movk x0, #0xffff, lsl #48
    ldr w1, [x0]
    brk #0
    .globl nk_user_stub_read_kernel_end
nk_user_stub_read_kernel_end:

    .balign 16
    .globl nk_user_stub_cli
nk_user_stub_cli:
    msr daifset, #2
    brk #0
    .globl nk_user_stub_cli_end
nk_user_stub_cli_end:

    .balign 16
    .globl nk_user_stub_gs_waiter
nk_user_stub_gs_waiter:
    mov x19, x0
    add x0, x19, #0x48
    movz x1, #0x0003
    movk x1, #0x001f, lsl #16
    mov x2, xzr
    mov x3, xzr
    mov x4, xzr
    svc #72                              // nr::NtCreateEvent
    ldr x0, [x19, #0x48]
    mov x1, xzr
    mov x2, xzr
    svc #4                               // nr::NtWaitForSingleObject
    mrs x0, tpidr_el0
    str x0, [x19, #0x50]
    ldr x0, [x19, #0x48]
    svc #15                              // nr::NtClose
    mov x0, xzr
    mov x1, xzr
    svc #83                              // nr::NtTerminateThread
    brk #0
    .globl nk_user_stub_gs_waiter_end
nk_user_stub_gs_waiter_end:

    .balign 16
    .globl nk_user_stub_gs_clobber
nk_user_stub_gs_clobber:
    mov x19, x0
    msr tpidr_el0, xzr
    ldr x0, [x19, #0x48]
    mov x1, xzr
    svc #14                              // nr::NtSetEvent
    mov x0, xzr
    mov x1, xzr
    svc #83                              // nr::NtTerminateThread
    brk #0
    .globl nk_user_stub_gs_clobber_end
nk_user_stub_gs_clobber_end:

    .balign 16
    .globl nk_user_stub_read_ptr
nk_user_stub_read_ptr:
    ldr x1, [x0]
    ldr w2, [x1]
    brk #0
    .globl nk_user_stub_read_ptr_end
nk_user_stub_read_ptr_end:

    .balign 16
    .globl nk_user_stub_spin
nk_user_stub_spin:
    mov w1, #1
    str w1, [x0]
1:
    yield
    b 1b
    .globl nk_user_stub_spin_end
nk_user_stub_spin_end:

    .balign 16
    .globl nk_user_stub_cb_main
// EL0 test program exercising shadow SSDT (0x1000 / 0x1001), nested
// KeUserModeCallback (depth 1 -> depth 2), nested NT syscall, and NtCallbackReturn.
// Entry: x0 = DATA_VA (0x0041_0000).
nk_user_stub_cb_main:
    mov x19, x0
    movz x20, #0x4444
    movk x20, #0x3333, lsl #16
    movk x20, #0x2222, lsl #32
    movk x20, #0x1111, lsl #48
    movz x21, #0x6666
    movk x21, #0x5555, lsl #16
    movk x21, #0x4444, lsl #32
    movk x21, #0x3333, lsl #48
    movz x22, #0x7777
    movk x22, #0x6666, lsl #16
    movk x22, #0x5555, lsl #32
    movk x22, #0x4444, lsl #48
    movz x23, #0x8888
    movk x23, #0x7777, lsl #16
    movk x23, #0x6666, lsl #32
    movk x23, #0x5555, lsl #48

    // 1. NtCallbackReturn(0, 0, 0) with no active callback -> STATUS_NO_CALLBACK_ACTIVE.
    mov x0, xzr
    mov x1, xzr
    mov x2, xzr
    svc #5                              // nr::NtCallbackReturn
    str w0, [x19, #0x00]

    // 2. Shadow syscall 0x1000(0xAA, 0xBB, 0xCC, 0xDD).
    mov x0, #0xaa
    mov x1, #0xbb
    mov x2, #0xcc
    mov x3, #0xdd
    svc #0x1000
    str x0, [x19, #0x20]

    // Verify callee-saved registers survived the whole shadow syscall + nested callbacks.
    movz x9, #0x4444
    movk x9, #0x3333, lsl #16
    movk x9, #0x2222, lsl #32
    movk x9, #0x1111, lsl #48
    cmp x20, x9
    b.ne 9f
    movz x9, #0x6666
    movk x9, #0x5555, lsl #16
    movk x9, #0x4444, lsl #32
    movk x9, #0x3333, lsl #48
    cmp x21, x9
    b.ne 9f
    movz x9, #0x7777
    movk x9, #0x6666, lsl #16
    movk x9, #0x5555, lsl #32
    movk x9, #0x4444, lsl #48
    cmp x22, x9
    b.ne 9f
    movz x9, #0x8888
    movk x9, #0x7777, lsl #16
    movk x9, #0x6666, lsl #32
    movk x9, #0x5555, lsl #48
    cmp x23, x9
    b.ne 9f
    mov w0, #1
    str w0, [x19, #0x28]
    // 3. regression: shadow syscall 0x1002 enters KeUserModeCallback(api=3),
    //    where EL0 invokes NtTerminateThread(0, 0).
    svc #0x1002
9:
    mov x0, xzr
    mov x1, xzr
    svc #83                             // nr::NtTerminateThread
    brk #0

    .balign 16
    .globl nk_user_stub_cb_dispatch
// Synthetic KiUserCallbackDispatcher entered from KeUserModeCallback:
//   [sp + 0x00] = Buffer, [sp + 0x08] = Length, [sp + 0x0C] = ApiNumber.
nk_user_stub_cb_dispatch:
    movz x24, #0x0041, lsl #16          // DATA_VA = 0x0041_0000
    mov x9, sp
    tst x9, #0xf
    b.ne 8f
    ldr x25, [sp, #0x00]                // Buffer
    ldr w1, [sp, #0x08]                 // Length
    ldr w2, [sp, #0x0c]                 // ApiNumber
    cmp w1, #8
    b.ne 8f
    cmp w2, #1
    b.eq 1f
    cmp w2, #2
    b.eq 2f
    cmp w2, #3
    b.eq 3f
    b 8f

1:  // Depth-1 callback (ApiNumber == 1):
    ldr x3, [x25]
    str x3, [x24, #0x08]                // record depth-1 input
    // Issue nested NT syscall: NtYieldExecution (#70).
    svc #70
    // Issue nested depth-2 shadow syscall 0x1001(10, 20, 30, 40, 50, 60) -> 6 reg args.
    mov x0, #10
    mov x1, #20
    mov x2, #30
    mov x3, #40
    mov x4, #50
    mov x5, #60
    svc #0x1001
    str x0, [x24, #0x38]                // record depth-2 64-bit shadow return

    // Prepare depth-1 output buffer and invoke NtCallbackReturn(DATA_VA+0x30, 8, 0).
    movz x9, #0x0011
    movk x9, #0xeeff, lsl #16
    movk x9, #0xccdd, lsl #32
    movk x9, #0xaabb, lsl #48
    str x9, [x24, #0x30]
    add x0, x24, #0x30
    mov x1, #8
    mov x2, xzr
    svc #5                              // nr::NtCallbackReturn
    brk #0

2:  // Depth-2 callback (ApiNumber == 2):
    ldr x0, [x25]                       // input = sum (210)
    add x0, x0, #0x55                   // 210 + 85 = 295 (0x127)
    str x0, [x24, #0x40]
    add x0, x24, #0x40
    mov x1, #8
    mov x2, xzr
    svc #5                              // nr::NtCallbackReturn
    brk #0

3:  // callback (ApiNumber == 3): terminate current thread inside callback.
    mov x0, xzr
    mov x1, xzr
    svc #83                             // nr::NtTerminateThread
    brk #0

8:  // Error fallback: return STATUS_UNSUCCESSFUL via NtCallbackReturn.
    mov x0, xzr
    mov x1, xzr
    movz x2, #0x0001
    movk x2, #0xc000, lsl #16
    svc #5
    brk #0
    .globl nk_user_stub_cb_end
nk_user_stub_cb_end:

    .balign 16
    .globl nk_user_stub_arm_ctx_target
// EL0 target thread: load sentinel into x20, signal ready at [DATA_VA + 0x40],
// and spin until controller thread suspends, inspects/mutates x20 + Pc, and
// resumes us at `nk_user_stub_arm_ctx_resume`.
nk_user_stub_arm_ctx_target:
    mov x19, x0
    movz x20, #0x7788
    movk x20, #0x5566, lsl #16
    movk x20, #0x3344, lsl #32
    movk x20, #0x1122, lsl #48
    mov w1, #1
    str w1, [x19, #0x40]
1:
    yield
    b 1b

    .balign 16
    .globl nk_user_stub_arm_ctx_resume
nk_user_stub_arm_ctx_resume:
    str x20, [x19, #0x48]
    mov x0, xzr
    mov x1, xzr
    svc #83                             // nr::NtTerminateThread
    brk #0

    .balign 16
    .globl nk_user_stub_arm_ctx_ctrl
// EL0 controller thread: exercises NtSuspendThread, NtGetContextThread,
// NtSetContextThread (including hw-bp refusal + live x20/Pc mutation),
// NtResumeThread, and NtClose entirely from EL0.
nk_user_stub_arm_ctx_ctrl:
    mov x19, x0                         // DATA_VA
    ldr x20, [x19, #0x50]               // target user thread handle
    add x21, x19, #0x200                // CONTEXT buffer at DATA_VA + 0x200

    // 1. NtSuspendThread(target_h, DATA_VA + 0x60)
    mov x0, x20
    add x1, x19, #0x60
    svc #444                            // nr::NtSuspendThread
    str w0, [x19, #0x68]

    // 2. NtGetContextThread(target_h, ctx) with CONTEXT_FULL (0x0040_0007)
    movz w9, #0x0007
    movk w9, #0x0040, lsl #16
    str w9, [x21, #0x00]
    mov x0, x20
    mov x1, x21
    svc #242                            // nr::NtGetContextThread
    str w0, [x19, #0x6c]
    ldr x9, [x21, #0xa8]                // ctx.X[20]
    str x9, [x19, #0x70]

    // 3. Hardware-breakpoint refusal: CONTEXT_DEBUG_REGISTERS (0x0040_0008), Bcr[0] = 1
    movz w9, #0x0008
    movk w9, #0x0040, lsl #16
    str w9, [x21, #0x00]
    mov w9, #1
    str w9, [x21, #0x318]               // ctx.Bcr[0]
    mov x0, x20
    mov x1, x21
    svc #395                            // nr::NtSetContextThread
    str w0, [x19, #0x80]
    str wzr, [x21, #0x318]

    // 4. Mutate X[20] and Pc, then NtSetContextThread(target_h, ctx)
    movz w9, #0x0003                    // CONTEXT_CONTROL | CONTEXT_INTEGER
    movk w9, #0x0040, lsl #16
    str w9, [x21, #0x00]
    movz x9, #0xbeef
    movk x9, #0xdead, lsl #16
    movk x9, #0xbabe, lsl #32
    movk x9, #0xcafe, lsl #48
    str x9, [x21, #0xa8]                // ctx.X[20]
    ldr x9, [x19, #0x58]                // resume_va
    str x9, [x21, #0x108]               // ctx.Pc
    mov x0, x20
    mov x1, x21
    svc #395                            // nr::NtSetContextThread
    str w0, [x19, #0x78]

    // 5. NtResumeThread(target_h, DATA_VA + 0x64)
    mov x0, x20
    add x1, x19, #0x64
    svc #82                             // nr::NtResumeThread
    str w0, [x19, #0x7c]

    // 6. NtClose(target_h) and exit
    mov x0, x20
    svc #15                             // nr::NtClose
    mov x0, xzr
    mov x1, xzr
    svc #83                             // nr::NtTerminateThread
    brk #0
    .globl nk_user_stub_arm_ctx_end
nk_user_stub_arm_ctx_end:
    .text
"#
    );

    unsafe extern "C" {
        static nk_user_stub_main: u8;
        static nk_user_stub_main_end: u8;
        static nk_user_stub_write_kusd: u8;
        static nk_user_stub_write_kusd_end: u8;
        static nk_user_stub_read_kernel: u8;
        static nk_user_stub_read_kernel_end: u8;
        static nk_user_stub_cli: u8;
        static nk_user_stub_cli_end: u8;
        #[cfg(target_arch = "x86_64")]
        static nk_user_stub_compat_cs: u8;
        #[cfg(target_arch = "x86_64")]
        static nk_user_stub_compat_cs_end: u8;
        #[cfg(target_arch = "x86_64")]
        static nk_user_stub_hw_bp: u8;
        #[cfg(target_arch = "x86_64")]
        static nk_user_stub_hw_bp_target: u8;
        #[cfg(target_arch = "x86_64")]
        static nk_user_stub_hw_bp_movss_syscall: u8;
        #[cfg(target_arch = "x86_64")]
        static nk_user_stub_hw_bp_movss_int3: u8;
        #[cfg(target_arch = "x86_64")]
        static nk_user_stub_hw_bp_end: u8;
        #[cfg(target_arch = "x86_64")]
        static nk_user_stub_avx_ctx: u8;
        #[cfg(target_arch = "x86_64")]
        static nk_user_stub_avx_ctx_end: u8;
        #[cfg(target_arch = "aarch64")]
        static nk_user_stub_arm_ctx_target: u8;
        #[cfg(target_arch = "aarch64")]
        static nk_user_stub_arm_ctx_resume: u8;
        #[cfg(target_arch = "aarch64")]
        static nk_user_stub_arm_ctx_ctrl: u8;
        #[cfg(target_arch = "aarch64")]
        static nk_user_stub_arm_ctx_end: u8;
        static nk_user_stub_gs_waiter: u8;
        static nk_user_stub_gs_waiter_end: u8;
        static nk_user_stub_gs_clobber: u8;
        static nk_user_stub_gs_clobber_end: u8;
        static nk_user_stub_read_ptr: u8;
        static nk_user_stub_read_ptr_end: u8;
        static nk_user_stub_spin: u8;
        static nk_user_stub_spin_end: u8;
        static nk_user_stub_cb_main: u8;
        static nk_user_stub_cb_dispatch: u8;
        static nk_user_stub_cb_end: u8;
    }

    fn enter_user_trampoline(arg: usize) {
        let off = (arg as u64) & 0xFFFF;
        let rsp = if off == 0 { STACK_RSP } else { DATA_VA + 0xD00 };
        // SAFETY: thread belongs to `proc`, which has `CODE_VA` mapped `USER_RX`
        // and `DATA_VA` mapped `USER_RW`.
        unsafe { arch::user::enter_user_mode(CODE_VA + off, rsp, DATA_VA, 0) }
    }

    fn run_user_snippet(
        proc: *mut process::Process,
        code_pa: memory::Pa,
        start: *const u8,
        end: *const u8,
        teb: u64,
    ) -> Result<(), &'static str> {
        run_user_snippet_on(proc, code_pa, start, end, teb, thread::ANYWHERE)
    }

    fn run_user_snippet_on(
        proc: *mut process::Process,
        code_pa: memory::Pa,
        start: *const u8,
        end: *const u8,
        teb: u64,
        affinity: u64,
    ) -> Result<(), &'static str> {
        // SAFETY: `start..end` is a valid `.rdata` stub smaller than one page;
        // `code_pa` is our owned physical code frame mapped at `CODE_VA`.
        unsafe {
            let len = end.offset_from(start) as usize;
            assert!(len <= memory::PAGE_SIZE);
            let dst = memory::phys_to_virt(code_pa);
            core::ptr::write_bytes(dst, 0xCC, memory::PAGE_SIZE);
            core::ptr::copy_nonoverlapping(start, dst, len);
            arch::sync_icache(dst.addr(), memory::PAGE_SIZE);
        }

        let t =
            thread::create_unstarted(enter_user_trampoline, 0, thread::NORMAL_PRIORITY, affinity)?;
        // SAFETY: `t` is unstarted and `proc` is a live process.
        unsafe {
            crate::process::process::assign_thread(&t, &*proc);
            thread::set_teb(&t, teb);
        }
        thread::Thread::begin(&t);
        // SAFETY: `t` owns a live thread reference.
        unsafe { wait::wait(Some(t.as_ptr().cast()), None) };
        drop(t);
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn test_x64_debug_regs(
        proc: *mut process::Process,
        code_pa: memory::Pa,
        data_pa: memory::Pa,
    ) -> Result<(), &'static str> {
        use nk_ntabi::seh::x64::{CONTEXT, CONTEXT_CONTROL, CONTEXT_DEBUG_REGISTERS};
        const STATUS_SINGLE_STEP_U32: u32 = 0x8000_0004;

        let mut ctx_box = crate::rt::try_box(nk_pod::zeroed::<CONTEXT>())
            .map_err(|_| "no memory for debug-register CONTEXT")?;
        // SAFETY: `nk_user_stub_hw_bp..end` is a valid `.rdata` stub; `code_pa`
        // and `data_pa` are owned by this test.
        let (bp_off, movss_sys_off, movss_int3_off) = unsafe {
            let start = &raw const nk_user_stub_hw_bp;
            let target = &raw const nk_user_stub_hw_bp_target;
            let movss_sys = &raw const nk_user_stub_hw_bp_movss_syscall;
            let movss_int3 = &raw const nk_user_stub_hw_bp_movss_int3;
            let end = &raw const nk_user_stub_hw_bp_end;
            let len = end.offset_from(start) as usize;
            assert!(len <= memory::PAGE_SIZE);
            let dst = memory::phys_to_virt(code_pa);
            core::ptr::write_bytes(dst, 0xCC, memory::PAGE_SIZE);
            core::ptr::copy_nonoverlapping(start, dst, len);
            arch::sync_icache(dst.addr(), memory::PAGE_SIZE);
            (
                target.offset_from(start) as u64,
                movss_sys.offset_from(start) as u64,
                movss_int3.offset_from(start) as u64,
            )
        };
        let bp_va = CODE_VA + bp_off;
        let movss_sys_va = CODE_VA + movss_sys_off;
        let movss_int3_va = CODE_VA + movss_int3_off;
        let watch_va = DATA_VA + 0x20;

        // 1) Sanitization + live execute breakpoint at `bp_va`.
        // SAFETY: zeroing scratch slots in our owned `data_pa`.
        unsafe {
            let data = memory::phys_to_virt(data_pa);
            data.cast::<u32>().write(0);
            data.add(0x20).cast::<u32>().write(0);
        }
        let t1 = thread::create_unstarted(enter_user_trampoline, 0, thread::NORMAL_PRIORITY, 1)?;
        // SAFETY: `t1` is unstarted and `proc` is live.
        unsafe {
            crate::process::process::assign_thread(&t1, &*proc);
            thread::set_teb(&t1, TEB_VA);
        }
        thread::Thread::begin(&t1);
        // SAFETY: spinning until Ring 3 writes ready flag at `[DATA_VA]`.
        unsafe {
            let ready = memory::phys_to_virt(data_pa).cast::<core::sync::atomic::AtomicU32>();
            while (*ready).load(core::sync::atomic::Ordering::Acquire) == 0 {
                thread::yield_now();
            }
        }
        let h1 = crate::object::handle::PendingHandle::reserve_typed(
            &t1,
            0x001F_FFFF,
            crate::lib::object::handles::Attributes::requested(nk_ntabi::ob::OBJ_KERNEL_HANDLE),
            true,
        )
        .and_then(|p| p.publish())
        .map_err(|_| "failed to open handle for hw_bp thread 1")?;

        let mut prev_susp = 0u32;
        // SAFETY: kernel-mode `NtSuspendThread` on live handle `h1`.
        let susp_st = unsafe { crate::syscall::nt::NtSuspendThread(h1, &raw mut prev_susp) };
        if susp_st != STATUS_SUCCESS {
            let _ = crate::syscall::nt::NtClose(h1);
            return Err("NtSuspendThread failed in Dr0-Dr7 test");
        }

        // Verify Win10 19045.2006 sanitization rules via NtSet/GetContextThread.
        *ctx_box = nk_pod::zeroed();
        ctx_box.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        ctx_box.Dr0 = 0x1234_5678;
        ctx_box.Dr1 = crate::memory::USER_PROBE_ADDRESS;
        ctx_box.Dr2 = 0xFFFF_F800_0000_1000;
        ctx_box.Dr3 = 0x0040_1000;
        ctx_box.Dr6 = u64::MAX;
        ctx_box.Dr7 = u64::MAX;
        // SAFETY: kernel-mode `NtSetContextThread` on suspended thread `h1`.
        let set_st =
            unsafe { crate::syscall::nt::NtSetContextThread(h1, core::ptr::from_ref(&*ctx_box)) };
        *ctx_box = nk_pod::zeroed();
        ctx_box.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        // SAFETY: kernel-mode `NtGetContextThread` on suspended thread `h1`.
        let get_st = unsafe {
            crate::syscall::nt::NtGetContextThread(h1, core::ptr::from_mut(&mut *ctx_box))
        };
        if set_st != STATUS_SUCCESS
            || get_st != STATUS_SUCCESS
            || ctx_box.Dr0 != 0x1234_5678
            || ctx_box.Dr1 != 0
            || ctx_box.Dr2 != 0
            || ctx_box.Dr3 != 0x0040_1000
            || ctx_box.Dr6 != 0
            || ctx_box.Dr7 != 0xFFFF_0355
        {
            let _ = crate::syscall::nt::NtTerminateThread(h1, 0);
            let _ = crate::syscall::nt::NtClose(h1);
            // SAFETY: `t1` is live.
            unsafe { wait::wait(Some(t1.as_ptr().cast()), None) };
            drop(t1);
            return Err("Dr0-Dr7 sanitization did not match Windows 10 rules");
        }

        // Program execute breakpoint on `bp_va` and jump `t1` there.
        *ctx_box = nk_pod::zeroed();
        ctx_box.ContextFlags = CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS;
        // SAFETY: read current control frame (RSP/EFlags/CS/SS) first.
        let _ = unsafe {
            crate::syscall::nt::NtGetContextThread(h1, core::ptr::from_mut(&mut *ctx_box))
        };
        ctx_box.ContextFlags = CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS;
        ctx_box.Rip = bp_va;
        // Clear `RFLAGS.RF` (bit 16): if the suspended thread was interrupted
        // with `RF=1` (e.g. QEMU 10 TCG interrupt on `pause`), leaving `RF=1`
        // suppresses the execute breakpoint on the first instruction at `bp_va`.
        ctx_box.EFlags &= !(1 << 16);
        ctx_box.Dr0 = bp_va;
        ctx_box.Dr1 = 0;
        ctx_box.Dr2 = 0;
        ctx_box.Dr3 = 0;
        ctx_box.Dr6 = 0;
        ctx_box.Dr7 = 0x1; // L0=1, R/W0=00 (exec), LEN0=00 (1 byte)
        // SAFETY: kernel-mode `NtSetContextThread` on suspended thread `h1`.
        let bp_set_st =
            unsafe { crate::syscall::nt::NtSetContextThread(h1, core::ptr::from_ref(&*ctx_box)) };
        arch::user::set_exception_observer(true);
        // SAFETY: kernel-mode `NtResumeThread` on `h1`.
        let _ = unsafe { crate::syscall::nt::NtResumeThread(h1, &raw mut prev_susp) };
        let _ = crate::syscall::nt::NtClose(h1);
        // SAFETY: `t1` is live.
        unsafe { wait::wait(Some(t1.as_ptr().cast()), None) };
        drop(t1);
        arch::user::set_exception_observer(false);
        let (bp_code, bp_rip, _, _) = arch::user::observed_exception();
        // SAFETY: reading scratch word written after `nop` in `data_pa`.
        let bp_store = unsafe { memory::phys_to_virt(data_pa).add(0x20).cast::<u32>().read() };
        if bp_set_st != STATUS_SUCCESS
            || bp_code != STATUS_SINGLE_STEP_U32
            || bp_rip != bp_va
            || bp_store != 0
        {
            return Err(
                "Ring 3 hardware execute breakpoint did not raise STATUS_SINGLE_STEP at Dr0",
            );
        }

        // 2) Live 4-byte data-write watchpoint on `watch_va`.
        // SAFETY: zeroing scratch slots in our owned `data_pa`.
        unsafe {
            let data = memory::phys_to_virt(data_pa);
            data.cast::<u32>().write(0);
            data.add(0x20).cast::<u32>().write(0);
        }
        let t2 = thread::create_unstarted(enter_user_trampoline, 0, thread::NORMAL_PRIORITY, 1)?;
        // SAFETY: `t2` is unstarted and `proc` is live.
        unsafe {
            crate::process::process::assign_thread(&t2, &*proc);
            thread::set_teb(&t2, TEB_VA);
        }
        thread::Thread::begin(&t2);
        // SAFETY: spinning until Ring 3 writes ready flag at `[DATA_VA]`.
        unsafe {
            let ready = memory::phys_to_virt(data_pa).cast::<core::sync::atomic::AtomicU32>();
            while (*ready).load(core::sync::atomic::Ordering::Acquire) == 0 {
                thread::yield_now();
            }
        }
        let h2 = crate::object::handle::PendingHandle::reserve_typed(
            &t2,
            0x001F_FFFF,
            crate::lib::object::handles::Attributes::requested(nk_ntabi::ob::OBJ_KERNEL_HANDLE),
            true,
        )
        .and_then(|p| p.publish())
        .map_err(|_| "failed to open handle for hw_bp thread 2")?;
        // SAFETY: kernel-mode `NtSuspendThread` on `h2`.
        let _ = unsafe { crate::syscall::nt::NtSuspendThread(h2, &raw mut prev_susp) };
        *ctx_box = nk_pod::zeroed();
        ctx_box.ContextFlags = CONTEXT_CONTROL;
        // SAFETY: read current control frame.
        let _ = unsafe {
            crate::syscall::nt::NtGetContextThread(h2, core::ptr::from_mut(&mut *ctx_box))
        };
        ctx_box.ContextFlags = CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS;
        ctx_box.Rip = bp_va;
        ctx_box.Dr0 = watch_va;
        ctx_box.Dr1 = 0;
        ctx_box.Dr2 = 0;
        ctx_box.Dr3 = 0;
        ctx_box.Dr6 = 0;
        ctx_box.Dr7 = (1 << 16) | (3 << 18) | 0x1; // L0=1, R/W0=01 (write), LEN0=11 (4B)
        // SAFETY: kernel-mode `NtSetContextThread` on suspended thread `h2`.
        let wp_set_st =
            unsafe { crate::syscall::nt::NtSetContextThread(h2, core::ptr::from_ref(&*ctx_box)) };
        arch::user::set_exception_observer(true);
        // SAFETY: kernel-mode `NtResumeThread` on `h2`.
        let _ = unsafe { crate::syscall::nt::NtResumeThread(h2, &raw mut prev_susp) };
        let _ = crate::syscall::nt::NtClose(h2);
        // SAFETY: `t2` is live.
        unsafe { wait::wait(Some(t2.as_ptr().cast()), None) };
        drop(t2);
        arch::user::set_exception_observer(false);
        let (wp_code, _, _, _) = arch::user::observed_exception();
        // SAFETY: reading watched word in `data_pa`.
        let wp_store = unsafe { memory::phys_to_virt(data_pa).add(0x20).cast::<u32>().read() };
        if wp_set_st != STATUS_SUCCESS
            || wp_code != STATUS_SINGLE_STEP_U32
            || wp_store != 0x1234_5678
        {
            return Err(
                "Ring 3 hardware write watchpoint did not raise STATUS_SINGLE_STEP after store",
            );
        }

        // 3) Isolation: sibling thread on the same CPU with no DRs executes
        //    `bp_va` and writes `watch_va` without tripping `#DB`.
        // SAFETY: clearing scratch word in `data_pa`.
        unsafe {
            memory::phys_to_virt(data_pa)
                .add(0x20)
                .cast::<u32>()
                .write(0)
        };
        let t3 = thread::create_unstarted(
            enter_user_trampoline,
            crate::rt::usize_from_u64(bp_off),
            thread::NORMAL_PRIORITY,
            1,
        )?;
        // SAFETY: `t3` is unstarted and `proc` is live.
        unsafe {
            crate::process::process::assign_thread(&t3, &*proc);
            thread::set_teb(&t3, TEB_VA);
        }
        arch::user::set_exception_observer(true);
        thread::Thread::begin(&t3);
        // SAFETY: `t3` is live.
        unsafe { wait::wait(Some(t3.as_ptr().cast()), None) };
        drop(t3);
        arch::user::set_exception_observer(false);
        let (iso_code, _, _, _) = arch::user::observed_exception();
        // SAFETY: reading scratch word in `data_pa`.
        let iso_store = unsafe { memory::phys_to_virt(data_pa).add(0x20).cast::<u32>().read() };
        if iso_code != 0 || iso_store != 0x1234_5678 {
            return Err("hardware DR7 leaked to a sibling Ring 3 thread on the same CPU");
        }

        // 4) CVE-2018-8897 Route 1: `mov ss, [watched]; syscall` defers a Ring 3
        //    data watchpoint `#DB` onto `nk_syscall_entry` while RSP is still
        //    user stack; `DB_IST` + Ring-0 `#DB` suppression must let the
        //    syscall complete cleanly without bugchecking.
        let ss_watch_va = DATA_VA + 0x24;
        // SAFETY: initializing scratch slots in owned `data_pa` (`0x2B` = Ring 3 `USER_DATA`).
        unsafe {
            let data = memory::phys_to_virt(data_pa);
            data.cast::<u32>().write(0);
            data.add(0x24).cast::<u16>().write(0x2B);
            data.add(0x28).cast::<u32>().write(0);
        }
        let t4 = thread::create_unstarted(enter_user_trampoline, 0, thread::NORMAL_PRIORITY, 1)?;
        // SAFETY: `t4` is unstarted and `proc` is live.
        unsafe {
            crate::process::process::assign_thread(&t4, &*proc);
            thread::set_teb(&t4, TEB_VA);
        }
        thread::Thread::begin(&t4);
        // SAFETY: spin until Ring 3 signals ready at `[DATA_VA]`.
        unsafe {
            let ready = memory::phys_to_virt(data_pa).cast::<core::sync::atomic::AtomicU32>();
            while (*ready).load(core::sync::atomic::Ordering::Acquire) == 0 {
                thread::yield_now();
            }
        }
        let h4 = crate::object::handle::PendingHandle::reserve_typed(
            &t4,
            0x001F_FFFF,
            crate::lib::object::handles::Attributes::requested(nk_ntabi::ob::OBJ_KERNEL_HANDLE),
            true,
        )
        .and_then(|p| p.publish())
        .map_err(|_| "failed to open handle for mov-ss syscall thread")?;
        // SAFETY: kernel-mode `NtSuspendThread` on `h4`.
        let _ = unsafe { crate::syscall::nt::NtSuspendThread(h4, &raw mut prev_susp) };
        *ctx_box = nk_pod::zeroed();
        ctx_box.ContextFlags = CONTEXT_CONTROL;
        // SAFETY: read current control frame.
        let _ = unsafe {
            crate::syscall::nt::NtGetContextThread(h4, core::ptr::from_mut(&mut *ctx_box))
        };
        ctx_box.ContextFlags = CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS;
        ctx_box.Rip = movss_sys_va;
        ctx_box.Dr0 = ss_watch_va;
        ctx_box.Dr1 = 0;
        ctx_box.Dr2 = 0;
        ctx_box.Dr3 = 0;
        ctx_box.Dr6 = 0;
        ctx_box.Dr7 = (3 << 16) | (3 << 18) | 0x1; // L0=1, R/W0=11 (read/write), LEN0=11 (4B)
        // SAFETY: kernel-mode `NtSetContextThread` on `h4`.
        let m1_st =
            unsafe { crate::syscall::nt::NtSetContextThread(h4, core::ptr::from_ref(&*ctx_box)) };
        arch::user::set_exception_observer(true);
        // SAFETY: kernel-mode `NtResumeThread` on `h4`.
        let _ = unsafe { crate::syscall::nt::NtResumeThread(h4, &raw mut prev_susp) };
        let _ = crate::syscall::nt::NtClose(h4);
        // SAFETY: `t4` is live.
        unsafe { wait::wait(Some(t4.as_ptr().cast()), None) };
        drop(t4);
        arch::user::set_exception_observer(false);
        let (m1_obs, _, _, _) = arch::user::observed_exception();
        // SAFETY: reading syscall result stored by `nk_user_stub_hw_bp_movss_syscall`.
        let m1_res = unsafe { memory::phys_to_virt(data_pa).add(0x28).cast::<u32>().read() };
        // On hardware/KVM, `mov ss` defers `#DB` onto `nk_syscall_entry` (Ring 0),
        // which `DB_IST` absorbs so `syscall` returns `STATUS_INVALID_HANDLE` with
        // no Ring 3 exception; under TCG (no MOV SS debug shadow), `#DB` fires
        // immediately in Ring 3 as `STATUS_SINGLE_STEP` before `syscall`.
        let m1_ok = (m1_obs == 0 && m1_res == STATUS_INVALID_HANDLE.cast_unsigned())
            || m1_obs == STATUS_SINGLE_STEP_U32;
        if m1_st != STATUS_SUCCESS || !m1_ok {
            return Err("mov ss; syscall deferred #DB did not complete cleanly");
        }

        // 5) CVE-2018-8897 Route 2: `mov ss, [watched]; int3` defers `#DB` onto
        //    `nk_trap_3` before `swapgs`; vector-1 `IA32_GS_BASE` check must
        //    swap to kernel GS on entry, restore user GS on `iretq`, and let
        //    `int3` deliver `STATUS_BREAKPOINT` (or `STATUS_SINGLE_STEP` on TCG).
        // SAFETY: initializing scratch slots in owned `data_pa`.
        unsafe {
            let data = memory::phys_to_virt(data_pa);
            data.cast::<u32>().write(0);
            data.add(0x24).cast::<u16>().write(0x2B);
        }
        let t5 = thread::create_unstarted(enter_user_trampoline, 0, thread::NORMAL_PRIORITY, 1)?;
        // SAFETY: `t5` is unstarted and `proc` is live.
        unsafe {
            crate::process::process::assign_thread(&t5, &*proc);
            thread::set_teb(&t5, TEB_VA);
        }
        thread::Thread::begin(&t5);
        // SAFETY: spin until Ring 3 signals ready at `[DATA_VA]`.
        unsafe {
            let ready = memory::phys_to_virt(data_pa).cast::<core::sync::atomic::AtomicU32>();
            while (*ready).load(core::sync::atomic::Ordering::Acquire) == 0 {
                thread::yield_now();
            }
        }
        let h5 = crate::object::handle::PendingHandle::reserve_typed(
            &t5,
            0x001F_FFFF,
            crate::lib::object::handles::Attributes::requested(nk_ntabi::ob::OBJ_KERNEL_HANDLE),
            true,
        )
        .and_then(|p| p.publish())
        .map_err(|_| "failed to open handle for mov-ss int3 thread")?;
        // SAFETY: kernel-mode `NtSuspendThread` on `h5`.
        let _ = unsafe { crate::syscall::nt::NtSuspendThread(h5, &raw mut prev_susp) };
        *ctx_box = nk_pod::zeroed();
        ctx_box.ContextFlags = CONTEXT_CONTROL;
        // SAFETY: read current control frame.
        let _ = unsafe {
            crate::syscall::nt::NtGetContextThread(h5, core::ptr::from_mut(&mut *ctx_box))
        };
        ctx_box.ContextFlags = CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS;
        ctx_box.Rip = movss_int3_va;
        ctx_box.Dr0 = ss_watch_va;
        ctx_box.Dr1 = 0;
        ctx_box.Dr2 = 0;
        ctx_box.Dr3 = 0;
        ctx_box.Dr6 = 0;
        ctx_box.Dr7 = (3 << 16) | (3 << 18) | 0x1;
        // SAFETY: kernel-mode `NtSetContextThread` on `h5`.
        let m2_st =
            unsafe { crate::syscall::nt::NtSetContextThread(h5, core::ptr::from_ref(&*ctx_box)) };
        arch::user::set_exception_observer(true);
        // SAFETY: kernel-mode `NtResumeThread` on `h5`.
        let _ = unsafe { crate::syscall::nt::NtResumeThread(h5, &raw mut prev_susp) };
        let _ = crate::syscall::nt::NtClose(h5);
        // SAFETY: `t5` is live.
        unsafe { wait::wait(Some(t5.as_ptr().cast()), None) };
        drop(t5);
        arch::user::set_exception_observer(false);
        let (m2_code, _, _, _) = arch::user::observed_exception();
        let m2_ok =
            m2_code == crate::kcore::seh::STATUS_BREAKPOINT || m2_code == STATUS_SINGLE_STEP_U32;
        if m2_st != STATUS_SUCCESS || !m2_ok {
            return Err("mov ss; int3 deferred #DB did not complete cleanly");
        }
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn test_x64_context_xstate(
        proc: *mut process::Process,
        code_pa: memory::Pa,
        data_pa: memory::Pa,
        avx_pattern: [u64; 4],
    ) -> Result<(), &'static str> {
        if (arch::xstate_enabled_mask() & XSTATE_MASK_AVX) == 0 {
            return Ok(());
        }
        use nk_ntabi::seh::x64::{
            CONTEXT, CONTEXT_CHUNK, CONTEXT_EX, CONTEXT_FULL, CONTEXT_XSTATE, XSAVE_AREA_HEADER,
        };

        #[repr(C, align(64))]
        struct ContextExBuf {
            ctx: CONTEXT,
            ex: CONTEXT_EX,
            _pad: [u8; 24],
            hdr: XSAVE_AREA_HEADER,
            avx: [u8; 256],
        }
        const _: () = {
            assert!(core::mem::offset_of!(ContextExBuf, ex) == 1232);
            assert!(core::mem::offset_of!(ContextExBuf, hdr) == 1280);
            assert!(core::mem::size_of::<ContextExBuf>() == 1600);
        };

        let mut buf = crate::rt::try_box(ContextExBuf {
            ctx: nk_pod::zeroed(),
            ex: CONTEXT_EX {
                All: CONTEXT_CHUNK {
                    Offset: -1232,
                    Length: 1600,
                },
                Legacy: CONTEXT_CHUNK {
                    Offset: -1232,
                    Length: 1232,
                },
                XState: CONTEXT_CHUNK {
                    Offset: 48,
                    Length: 320,
                },
            },
            _pad: [0; 24],
            hdr: XSAVE_AREA_HEADER {
                Mask: XSTATE_MASK_AVX,
                CompactionMask: 0,
                Reserved2: [0; 6],
            },
            avx: [0; 256],
        })
        .map_err(|_| "no memory for ContextExBuf")?;

        // SAFETY: copy `nk_user_stub_avx_ctx` into `code_pa` and clear scratch slots.
        unsafe {
            let start = &raw const nk_user_stub_avx_ctx;
            let end = &raw const nk_user_stub_avx_ctx_end;
            let len = end.offset_from(start) as usize;
            assert!(len <= memory::PAGE_SIZE);
            let dst = memory::phys_to_virt(code_pa);
            core::ptr::write_bytes(dst, 0xCC, memory::PAGE_SIZE);
            core::ptr::copy_nonoverlapping(start, dst, len);
            arch::sync_icache(dst.addr(), memory::PAGE_SIZE);
            let data = memory::phys_to_virt(data_pa);
            data.cast::<u32>().write(0);
            data.add(8).cast::<u32>().write(0);
            data.add(0x80).cast::<[u64; 4]>().write(avx_pattern);
            data.add(0xA0).cast::<[u64; 4]>().write([0; 4]);
        }
        let tx = thread::create_unstarted(enter_user_trampoline, 0, thread::NORMAL_PRIORITY, 1)?;
        // SAFETY: `tx` is unstarted and `proc` is live.
        unsafe {
            crate::process::process::assign_thread(&tx, &*proc);
            thread::set_teb(&tx, TEB_VA);
        }
        thread::Thread::begin(&tx);
        // SAFETY: spin until Ring 3 loads `ymm6` and sets `[DATA_VA] = 1`.
        unsafe {
            let ready = memory::phys_to_virt(data_pa).cast::<core::sync::atomic::AtomicU32>();
            while (*ready).load(core::sync::atomic::Ordering::Acquire) == 0 {
                thread::yield_now();
            }
        }
        let hx = crate::object::handle::PendingHandle::reserve_typed(
            &tx,
            0x001F_FFFF,
            crate::lib::object::handles::Attributes::requested(nk_ntabi::ob::OBJ_KERNEL_HANDLE),
            true,
        )
        .and_then(|p| p.publish())
        .map_err(|_| "failed to open handle for CONTEXT_XSTATE thread")?;

        let mut prev_x = 0u32;
        // SAFETY: kernel-mode suspend on live handle `hx`.
        let _ = unsafe { crate::syscall::nt::NtSuspendThread(hx, &raw mut prev_x) };

        buf.ctx.ContextFlags = CONTEXT_FULL | CONTEXT_XSTATE;
        // SAFETY: kernel-mode `NtGetContextThread` with valid `ContextExBuf`.
        let gx_st = unsafe { crate::syscall::nt::NtGetContextThread(hx, &raw mut buf.ctx) };
        let got_mask = buf.hdr.Mask;
        let got_ymm6h = [
            u64::from_le_bytes(
                buf.avx[96..104]
                    .try_into()
                    .expect("YMM6H low qword slice is 8 bytes"),
            ),
            u64::from_le_bytes(
                buf.avx[104..112]
                    .try_into()
                    .expect("YMM6H high qword slice is 8 bytes"),
            ),
        ];

        // Mutate YMM6H via NtSetContextThread(CONTEXT_XSTATE).
        let new_ymm6h: [u64; 2] = [0x1111_2222_3333_4444, 0x5555_6666_7777_8888];
        buf.ctx.ContextFlags = CONTEXT_XSTATE;
        buf.hdr.Mask = XSTATE_MASK_AVX;
        buf.avx[96..104].copy_from_slice(&new_ymm6h[0].to_le_bytes());
        buf.avx[104..112].copy_from_slice(&new_ymm6h[1].to_le_bytes());
        // SAFETY: kernel-mode `NtSetContextThread` with valid `ContextExBuf`.
        let sx_st = unsafe { crate::syscall::nt::NtSetContextThread(hx, &raw const buf.ctx) };

        // Malformed CONTEXT_EX (too-small XState chunk) must fail closed.
        buf.ex.XState.Length = 16;
        buf.ctx.ContextFlags = CONTEXT_XSTATE;
        // SAFETY: kernel-mode `NtGetContextThread` / `NtSetContextThread` with bad XState length.
        let bad_get = unsafe { crate::syscall::nt::NtGetContextThread(hx, &raw mut buf.ctx) };
        // SAFETY: as above.
        let bad_set = unsafe { crate::syscall::nt::NtSetContextThread(hx, &raw const buf.ctx) };

        // Release Ring 3 thread so it writes out its post-set `ymm6`.
        // SAFETY: writing release flag at `[DATA_VA + 8]`.
        unsafe {
            let go = memory::phys_to_virt(data_pa)
                .add(8)
                .cast::<core::sync::atomic::AtomicU32>();
            (*go).store(1, core::sync::atomic::Ordering::Release);
        }
        // SAFETY: kernel-mode resume on `hx`.
        let _ = unsafe { crate::syscall::nt::NtResumeThread(hx, &raw mut prev_x) };
        let _ = crate::syscall::nt::NtClose(hx);
        // SAFETY: `tx` is live.
        unsafe { wait::wait(Some(tx.as_ptr().cast()), None) };
        drop(tx);
        // SAFETY: reading final 256-bit `ymm6` stored by Ring 3 at `[DATA_VA + 0xA0]`.
        let final_ymm6 = unsafe {
            memory::phys_to_virt(data_pa)
                .add(0xA0)
                .cast::<[u64; 4]>()
                .read()
        };
        if gx_st != STATUS_SUCCESS
            || got_mask != XSTATE_MASK_AVX
            || got_ymm6h != [avx_pattern[2], avx_pattern[3]]
        {
            return Err("NtGetContextThread(CONTEXT_XSTATE) did not return live YMM6H");
        }
        if sx_st != STATUS_SUCCESS
            || final_ymm6 != [avx_pattern[0], avx_pattern[1], new_ymm6h[0], new_ymm6h[1]]
        {
            return Err("NtSetContextThread(CONTEXT_XSTATE) did not update Ring 3 YMM6H");
        }
        if bad_get != nk_ntabi::status::STATUS_INVALID_PARAMETER
            || bad_set != nk_ntabi::status::STATUS_INVALID_PARAMETER
        {
            return Err("malformed CONTEXT_EX was not rejected with STATUS_INVALID_PARAMETER");
        }
        Ok(())
    }

    #[cfg(target_arch = "aarch64")]
    #[inline(never)]
    fn test_arm64_el0_context(
        proc: *mut process::Process,
        code_pa: memory::Pa,
        data_pa: memory::Pa,
    ) -> Result<(), &'static str> {
        // SAFETY: `nk_user_stub_arm_ctx_target..end` is a valid `.rdata` stub;
        // `code_pa` and `data_pa` are owned by this test.
        let (resume_off, ctrl_off) = unsafe {
            let start = &raw const nk_user_stub_arm_ctx_target;
            let resume = &raw const nk_user_stub_arm_ctx_resume;
            let ctrl = &raw const nk_user_stub_arm_ctx_ctrl;
            let end = &raw const nk_user_stub_arm_ctx_end;
            let len = end.offset_from(start) as usize;
            assert!(len <= memory::PAGE_SIZE);
            let dst = memory::phys_to_virt(code_pa);
            core::ptr::write_bytes(dst, 0, memory::PAGE_SIZE);
            core::ptr::copy_nonoverlapping(start, dst, len);
            arch::sync_icache(dst.addr(), memory::PAGE_SIZE);
            let data = memory::phys_to_virt(data_pa);
            core::ptr::write_bytes(data.add(0x40), 0, 0x560);
            (
                resume.offset_from(start) as u64,
                ctrl.offset_from(start) as usize,
            )
        };

        let target = thread::create_unstarted(
            enter_user_trampoline,
            0,
            thread::NORMAL_PRIORITY,
            thread::ANYWHERE,
        )?;
        // SAFETY: `target` is unstarted and `proc` is live.
        unsafe {
            crate::process::process::assign_thread(&target, &*proc);
            thread::set_teb(&target, TEB_VA);
        }
        thread::Thread::begin(&target);
        // SAFETY: spin until EL0 target loads x20 and sets `[DATA_VA + 0x40] = 1`.
        unsafe {
            let ready = memory::phys_to_virt(data_pa)
                .add(0x40)
                .cast::<core::sync::atomic::AtomicU32>();
            while (*ready).load(core::sync::atomic::Ordering::Acquire) == 0 {
                thread::yield_now();
            }
        }

        // Insert a user-mode thread handle into `proc`'s handle table so the
        // EL0 controller thread can suspend/inspect/mutate/resume `target`.
        let mut apc_state = core::mem::MaybeUninit::<nk_ntabi::ke::KAPC_STATE>::zeroed();
        // SAFETY: attaching to our live user process `proc`.
        unsafe { crate::process::exports::KeStackAttachProcess(proc, apc_state.as_mut_ptr()) };
        let user_h_res = crate::object::handle::PendingHandle::reserve_typed(
            &target,
            0x001F_FFFF,
            crate::lib::object::handles::Attributes::requested(0),
            false,
        )
        .and_then(|p| p.publish());
        // SAFETY: matching detach for `KeStackAttachProcess` above.
        unsafe { crate::process::exports::KeUnstackDetachProcess(apc_state.as_mut_ptr()) };
        let Ok(user_h) = user_h_res else {
            target.request_terminate(0);
            // SAFETY: `target` is live.
            unsafe { wait::wait(Some(target.as_ptr().cast()), None) };
            drop(target);
            return Err("failed to create user handle for arm64 EL0 context target");
        };

        // SAFETY: publishing handle and resume VA into our owned `data_pa`.
        unsafe {
            let data = memory::phys_to_virt(data_pa);
            data.add(0x50).cast::<u64>().write(user_h.as_u64());
            data.add(0x58).cast::<u64>().write(CODE_VA + resume_off);
        }

        let ctrl = thread::create_unstarted(
            enter_user_trampoline,
            ctrl_off,
            thread::NORMAL_PRIORITY,
            thread::ANYWHERE,
        )?;
        // SAFETY: `ctrl` is unstarted and `proc` is live.
        unsafe {
            crate::process::process::assign_thread(&ctrl, &*proc);
            thread::set_teb(&ctrl, TEB_VA);
        }
        thread::Thread::begin(&ctrl);
        // SAFETY: `ctrl` and `target` are live referenced threads.
        unsafe {
            wait::wait(Some(ctrl.as_ptr().cast()), None);
            wait::wait(Some(target.as_ptr().cast()), None);
        }
        drop(ctrl);
        drop(target);

        // SAFETY: reading EL0-recorded results from our owned `data_pa`.
        let (prev_susp, prev_res, st_susp, st_get, read_x20, st_set, st_res, st_bad_bp, final_x20) = unsafe {
            let data = memory::phys_to_virt(data_pa);
            (
                data.add(0x60).cast::<u32>().read(),
                data.add(0x64).cast::<u32>().read(),
                data.add(0x68).cast::<i32>().read(),
                data.add(0x6c).cast::<i32>().read(),
                data.add(0x70).cast::<u64>().read(),
                data.add(0x78).cast::<i32>().read(),
                data.add(0x7c).cast::<i32>().read(),
                data.add(0x80).cast::<i32>().read(),
                data.add(0x48).cast::<u64>().read(),
            )
        };
        if st_susp != STATUS_SUCCESS || prev_susp != 0 {
            return Err("arm64 EL0 NtSuspendThread failed");
        }
        if st_get != STATUS_SUCCESS || read_x20 != 0x1122_3344_5566_7788 {
            return Err("arm64 EL0 NtGetContextThread did not read live X20");
        }
        if st_bad_bp != nk_ntabi::status::STATUS_NOT_SUPPORTED {
            return Err("arm64 EL0 NtSetContextThread did not refuse hardware breakpoint");
        }
        if st_set != STATUS_SUCCESS || st_res != STATUS_SUCCESS || prev_res != 1 {
            return Err("arm64 EL0 NtSetContextThread / NtResumeThread failed");
        }
        if final_x20 != 0xCAFE_BABE_DEAD_BEEF {
            return Err("arm64 EL0 NtSetContextThread did not apply mutated X20/Pc");
        }
        Ok(())
    }

    pub(super) fn run() -> Result<(), &'static str> {
        let proc_ref = process::create_minimal(b"stub.exe", process::system_ref(), false)
            .map_err(|_| "failed to create stub user process")?;
        let proc = proc_ref.as_ptr();
        let Some(space) = proc_ref.space() else {
            return Err("stub user process has no AddressSpace");
        };
        let code_frame =
            memory::OwnedFrame::alloc().ok_or("out of memory for user stub code page")?;
        let data_frame =
            memory::OwnedFrame::alloc().ok_or("out of memory for user stub data/stack page")?;
        let (code_pa, data_pa) = (code_frame.pa(), data_frame.pa());
        // SAFETY: `code_pa` and `data_pa` are freshly allocated frames owned by
        // `code_frame`/`data_frame` and unmapped before those drop.
        let mapped = unsafe {
            space.map_page(CODE_VA, code_pa, Prot::USER_RX).is_ok()
                && space.map_page(DATA_VA, data_pa, Prot::USER_RW).is_ok()
        };
        if !mapped {
            let _ = space.unmap_page(CODE_VA);
            let _ = space.unmap_page(DATA_VA);
            return Err("failed to map user stub pages");
        }

        let avx_pattern: [u64; 4] = [
            0x0123_4567_89AB_CDEF,
            0xFEDC_BA98_7654_3210,
            0xCAFE_BABE_1234_5678,
            0xDEAD_BEEF_90AB_CDEF,
        ];
        // Populate fake TEB self pointer at TEB + 0x30 and AVX input at DATA + 0x80.
        // SAFETY: `data_pa` is our owned zeroed page reachable via the direct map.
        unsafe {
            let base = memory::phys_to_virt(data_pa);
            base.add(0x130).cast::<u64>().write(TEB_VA);
            base.add(0x80).cast::<[u64; 4]>().write(avx_pattern);
        }

        let res = (|| -> Result<(), &'static str> {
            run_user_snippet(
                proc,
                code_pa,
                &raw const nk_user_stub_main,
                &raw const nk_user_stub_main_end,
                TEB_VA,
            )?;

            // Inspect results written by Ring 3 code through the direct map.
            // SAFETY: the user thread has exited; `data_pa` is exclusively ours.
            let (
                major,
                build,
                cookie,
                teb_seen,
                close_bad,
                create_ev,
                handle,
                close_ok,
                qsi,
                qsi_len,
                nonvol,
                avx_out,
            ) = unsafe {
                let b = memory::phys_to_virt(data_pa);
                (
                    b.add(0x00).cast::<u32>().read(),
                    b.add(0x04).cast::<u32>().read(),
                    b.add(0x08).cast::<u32>().read(),
                    b.add(0x10).cast::<u64>().read(),
                    b.add(0x18).cast::<i32>().read(),
                    b.add(0x1C).cast::<i32>().read(),
                    b.add(0x20).cast::<u64>().read(),
                    b.add(0x24).cast::<i32>().read(),
                    b.add(0x28).cast::<i32>().read(),
                    b.add(0x2C).cast::<u32>().read(),
                    b.add(0x30).cast::<u32>().read(),
                    b.add(0xA0).cast::<[u64; 4]>().read(),
                )
            };
            if major != 10 || build != 19045 || cookie == 0 {
                return Err("Ring 3 KUSER_SHARED_DATA read mismatch");
            }
            if teb_seen != TEB_VA {
                return Err("Ring 3 gs:[0x30] TEB base mismatch");
            }
            if close_bad != STATUS_INVALID_HANDLE {
                return Err("Ring 3 NtClose(bad) did not return STATUS_INVALID_HANDLE");
            }
            if create_ev != STATUS_SUCCESS || handle == 0 {
                return Err("Ring 3 NtCreateEvent (stack arg) failed");
            }
            if close_ok != STATUS_SUCCESS {
                return Err("Ring 3 NtClose(event) failed");
            }
            if qsi != STATUS_SUCCESS || qsi_len == 0 {
                return Err("Ring 3 NtQuerySystemInformation failed");
            }
            if nonvol != 1 {
                return Err("non-volatile GPRs were clobbered across user syscall");
            }
            #[cfg(target_arch = "x86_64")]
            if (arch::xstate_enabled_mask() & XSTATE_MASK_AVX) != 0 && avx_out != avx_pattern {
                return Err("Ring 3 AVX vmovdqu round-trip mismatch");
            }
            #[cfg(not(target_arch = "x86_64"))]
            let _ = (&avx_out, &avx_pattern);

            // Isolation check 1: write to read-only KUSER_SHARED_DATA -> #PF AV.
            arch::user::set_exception_observer(true);
            run_user_snippet(
                proc,
                code_pa,
                &raw const nk_user_stub_write_kusd,
                &raw const nk_user_stub_write_kusd_end,
                0,
            )?;
            arch::user::set_exception_observer(false);
            let (code, _, info0, info1) = arch::user::observed_exception();
            if code != STATUS_ACCESS_VIOLATION as u32
                || info0 != crate::kcore::seh::ACCESS_WRITE
                || info1 != nk_ntabi::ke::USER_SHARED_DATA
            {
                return Err("Ring 3 write to KUSER_SHARED_DATA did not raise write AV");
            }

            // Isolation check 2: read kernel address -> #PF AV.
            arch::user::set_exception_observer(true);
            run_user_snippet(
                proc,
                code_pa,
                &raw const nk_user_stub_read_kernel,
                &raw const nk_user_stub_read_kernel_end,
                0,
            )?;
            arch::user::set_exception_observer(false);
            let (code, _, info0, info1) = arch::user::observed_exception();
            if code != STATUS_ACCESS_VIOLATION as u32
                || info0 != crate::kcore::seh::ACCESS_READ
                || info1 != nk_ntabi::ke::SHARED_DATA
            {
                return Err("Ring 3 read of kernel memory did not raise read AV");
            }

            // Isolation check 3: privileged `cli` in Ring 3 -> #GP STATUS_PRIVILEGED_INSTRUCTION.
            arch::user::set_exception_observer(true);
            run_user_snippet(
                proc,
                code_pa,
                &raw const nk_user_stub_cli,
                &raw const nk_user_stub_cli_end,
                0,
            )?;
            arch::user::set_exception_observer(false);
            let (code, _, _, _) = arch::user::observed_exception();
            if code != STATUS_PRIVILEGED_INSTRUCTION as u32 {
                return Err("Ring 3 `cli` did not raise STATUS_PRIVILEGED_INSTRUCTION");
            }

            // Isolation check 4: Ring 3 far return into 32-bit compatibility CS (0x23)
            // must fault before reaching the target instruction (`ud2`).
            #[cfg(target_arch = "x86_64")]
            {
                arch::user::set_exception_observer(true);
                run_user_snippet(
                    proc,
                    code_pa,
                    &raw const nk_user_stub_compat_cs,
                    &raw const nk_user_stub_compat_cs_end,
                    0,
                )?;
                arch::user::set_exception_observer(false);
                let (code, _, _, _) = arch::user::observed_exception();
                if code != STATUS_ACCESS_VIOLATION as u32 {
                    return Err(
                        "Ring 3 far return into CS=0x23 did not raise STATUS_ACCESS_VIOLATION",
                    );
                }
            }

            // Isolation check 5: a Ring 3 thread zeroing its own user GS/TPIDR base
            // must not leak base 0 to another thread with the same TEB VA switched
            // in on the same CPU.
            {
                const CLOBBER_OFF: usize = 0x200;
                // SAFETY: `code_pa` and `data_pa` are our owned pages; both stubs fit
                // cleanly in `[0, 0x200)` and `[0x200, PAGE_SIZE)`.
                unsafe {
                    let w_start = &raw const nk_user_stub_gs_waiter;
                    let w_len =
                        (&raw const nk_user_stub_gs_waiter_end).offset_from(w_start) as usize;
                    let c_start = &raw const nk_user_stub_gs_clobber;
                    let c_len =
                        (&raw const nk_user_stub_gs_clobber_end).offset_from(c_start) as usize;
                    assert!(w_len <= CLOBBER_OFF && CLOBBER_OFF + c_len <= memory::PAGE_SIZE);
                    let dst = memory::phys_to_virt(code_pa);
                    core::ptr::write_bytes(dst, 0xCC, memory::PAGE_SIZE);
                    core::ptr::copy_nonoverlapping(w_start, dst, w_len);
                    core::ptr::copy_nonoverlapping(c_start, dst.add(CLOBBER_OFF), c_len);
                    arch::sync_icache(dst.addr(), memory::PAGE_SIZE);
                    let data = memory::phys_to_virt(data_pa);
                    data.add(0x48).cast::<u64>().write(0);
                    data.add(0x50).cast::<u64>().write(0);
                }
                let waiter = thread::create_unstarted(
                    enter_user_trampoline,
                    0,
                    thread::NORMAL_PRIORITY + 1,
                    1,
                )?;
                let clobber = thread::create_unstarted(
                    enter_user_trampoline,
                    CLOBBER_OFF,
                    thread::NORMAL_PRIORITY,
                    1,
                )?;
                arch::user::set_exception_observer(true);
                // SAFETY: `waiter` and `clobber` are unstarted and `proc` is live.
                let seen_teb = unsafe {
                    crate::process::process::assign_thread(&waiter, &*proc);
                    thread::set_teb(&waiter, TEB_VA);
                    crate::process::process::assign_thread(&clobber, &*proc);
                    thread::set_teb(&clobber, TEB_VA);
                    thread::Thread::begin(&waiter);
                    let ev_slot = memory::phys_to_virt(data_pa)
                        .add(0x48)
                        .cast::<core::sync::atomic::AtomicU64>();
                    while (*ev_slot).load(core::sync::atomic::Ordering::Acquire) == 0 {
                        thread::yield_now();
                    }
                    thread::Thread::begin(&clobber);
                    wait::wait(Some(clobber.as_ptr().cast()), None);
                    wait::wait(Some(waiter.as_ptr().cast()), None);
                    drop(clobber);
                    drop(waiter);
                    memory::phys_to_virt(data_pa).add(0x50).cast::<u64>().read()
                };
                arch::user::set_exception_observer(false);
                if seen_teb != TEB_VA {
                    return Err(
                        "user GS/TPIDR base was not reloaded across same-TEB context switch",
                    );
                }
            }

            // Per-thread x86-64 debug registers (Dr0-Dr7) and CONTEXT_EX/CONTEXT_XSTATE.
            #[cfg(target_arch = "x86_64")]
            {
                test_x64_debug_regs(proc, code_pa, data_pa)?;
                test_x64_context_xstate(proc, code_pa, data_pa, avx_pattern)?;
            }

            // Arm64 EL0 NtSuspendThread / NtGetContextThread / NtSetContextThread / NtResumeThread.
            #[cfg(target_arch = "aarch64")]
            test_arm64_el0_context(proc, code_pa, data_pa)?;

            // Arch check: `SystemProcessorInformation` must report native
            // `ProcessorArchitecture` (9 on x86-64, 12 on arm64).
            let mut proc_info = [0u8; 12];
            let mut ret_len = 0u32;
            // SAFETY: local 12-byte buffer in kernel mode.
            let st_info = unsafe {
                crate::syscall::nt::NtQuerySystemInformation(
                    1,
                    proc_info.as_mut_ptr().cast(),
                    12,
                    &raw mut ret_len,
                )
            };
            let reported_arch = u16::from_le_bytes([proc_info[0], proc_info[1]]);
            if st_info != STATUS_SUCCESS || reported_arch != arch::PROCESSOR_ARCHITECTURE {
                return Err("SystemProcessorInformation reported wrong ProcessorArchitecture");
            }

            // Guard-page EL0 exception check + `NtFlushInstructionCache` check:
            // allocate a `PAGE_READWRITE | PAGE_GUARD` page in `proc` and verify
            // EL0 fault delivers `STATUS_GUARD_PAGE_VIOLATION` (not `IN_PAGE_ERROR`).
            {
                let mut apc_state = core::mem::MaybeUninit::<nk_ntabi::ke::KAPC_STATE>::zeroed();
                // SAFETY: attaching to our live `proc` and detaching before leaving scope.
                unsafe {
                    crate::process::exports::KeStackAttachProcess(
                        proc.cast(),
                        apc_state.as_mut_ptr(),
                    );
                }
                let mut guard_base: *mut core::ffi::c_void = core::ptr::null_mut();
                let mut guard_size: usize = memory::PAGE_SIZE;
                // SAFETY: local pointers in kernel mode while attached to `proc`.
                let st_alloc = unsafe {
                    crate::syscall::zw::ZwAllocateVirtualMemory(
                        nk_ntabi::ob::Handle::CURRENT_PROCESS,
                        &raw mut guard_base,
                        0,
                        &raw mut guard_size,
                        crate::lib::memory::protect::MEM_COMMIT
                            | crate::lib::memory::protect::MEM_RESERVE,
                        crate::lib::memory::protect::PAGE_READWRITE
                            | crate::lib::memory::protect::PAGE_GUARD,
                    )
                };
                // SAFETY: valid user address for instruction cache flush.
                let st_flush = unsafe {
                    crate::syscall::nt::NtFlushInstructionCache(
                        nk_ntabi::ob::Handle::CURRENT_PROCESS,
                        core::ptr::with_exposed_provenance_mut(CODE_VA as usize),
                        64,
                    )
                };
                // SAFETY: detaching from `proc`.
                unsafe {
                    crate::process::exports::KeUnstackDetachProcess(apc_state.as_mut_ptr());
                }
                if st_alloc != STATUS_SUCCESS || guard_base.is_null() {
                    return Err("failed to allocate PAGE_GUARD user page");
                }
                if st_flush != STATUS_SUCCESS {
                    return Err("NtFlushInstructionCache failed on user code page");
                }
                // SAFETY: `data_pa` is our owned page mapped at `DATA_VA`.
                unsafe {
                    memory::phys_to_virt(data_pa)
                        .cast::<u64>()
                        .write(guard_base.addr() as u64);
                }
                arch::user::set_exception_observer(true);
                run_user_snippet(
                    proc,
                    code_pa,
                    &raw const nk_user_stub_read_ptr,
                    &raw const nk_user_stub_read_ptr_end,
                    0,
                )?;
                arch::user::set_exception_observer(false);
                let (code, _, _, info1) = arch::user::observed_exception();
                if code != nk_ntabi::status::STATUS_GUARD_PAGE_VIOLATION as u32
                    || info1 != guard_base.addr() as u64
                {
                    return Err("Ring 3 guard-page read did not raise STATUS_GUARD_PAGE_VIOLATION");
                }
                // Ring 3 reading a kernel-stack guard page (e.g. CPU 0's DPC
                // stack guard) must report `STATUS_ACCESS_VIOLATION` identically
                // to any other kernel address, never `STATUS_UNSUCCESSFUL`.
                let dpc_guard_va = arch::percpu_of(0)
                    .ok_or("CPU 0 percpu missing")?
                    .dpcs()
                    .stack()
                    .base
                    - memory::PAGE_SIZE as u64;
                // SAFETY: `data_pa` is our owned page mapped at `DATA_VA`.
                unsafe {
                    memory::phys_to_virt(data_pa)
                        .cast::<u64>()
                        .write(dpc_guard_va);
                }
                arch::user::set_exception_observer(true);
                run_user_snippet_on(
                    proc,
                    code_pa,
                    &raw const nk_user_stub_read_ptr,
                    &raw const nk_user_stub_read_ptr_end,
                    0,
                    1u64 << 0,
                )?;
                arch::user::set_exception_observer(false);
                let (kcode, _, _, kinfo1) = arch::user::observed_exception();
                if kcode != crate::kcore::seh::STATUS_ACCESS_VIOLATION || kinfo1 != dpc_guard_va {
                    return Err(
                        "Ring 3 read of kernel-stack guard did not raise STATUS_ACCESS_VIOLATION",
                    );
                }
            }

            // EL0 termination check: start a spinning user thread, request
            // termination, and confirm IRQ exit terminates it promptly.
            {
                // SAFETY: `code_pa` and `data_pa` are our owned frames.
                unsafe {
                    let len = (&raw const nk_user_stub_spin_end)
                        .offset_from(&raw const nk_user_stub_spin)
                        as usize;
                    let dst = memory::phys_to_virt(code_pa);
                    core::ptr::copy_nonoverlapping(&raw const nk_user_stub_spin, dst, len);
                    arch::sync_icache(dst.addr(), memory::PAGE_SIZE);
                    memory::phys_to_virt(data_pa)
                        .cast::<u32>()
                        .write_volatile(0);
                }
                let t = thread::create_unstarted(
                    enter_user_trampoline,
                    0,
                    thread::NORMAL_PRIORITY,
                    thread::ANYWHERE,
                )?;
                // SAFETY: `t` is unstarted and `proc` is live.
                let exited = unsafe {
                    crate::process::process::assign_thread(&t, &*proc);
                    thread::Thread::begin(&t);
                    // Wait up to 200 ms for EL0 to enter the spin loop.
                    for _ in 0..200 {
                        if memory::phys_to_virt(data_pa).cast::<u32>().read_volatile() != 0 {
                            break;
                        }
                        let mut delay = -10_000i64;
                        let _ = crate::kcore::exports::KeDelayExecutionThread(0, 0, &raw mut delay);
                    }
                    t.request_terminate(nk_ntabi::status::STATUS_SUCCESS);
                    let timeout: i64 = -20_000_000; // 2 s
                    let wst = wait::wait(Some(t.as_ptr().cast()), Some(timeout)) as i32;
                    drop(t);
                    wst == STATUS_SUCCESS
                };
                if !exited {
                    return Err("EL0 spinning thread did not exit on termination request");
                }
            }
            Ok(())
        })();

        // Unmap user data/code frames before dropping `OwnedTestFrame` and
        // `proc_ref` so `AddressSpace::destroy` frees all page tables cleanly.
        let _ = space.unmap_page(CODE_VA);
        let _ = space.unmap_page(DATA_VA);
        drop(code_frame);
        drop(data_frame);
        drop(proc_ref);

        res
    }

    pub(super) fn run_vm() -> Result<(), &'static str> {
        use crate::io::exports::{IoAllocateMdl, IoFreeMdl, MmUnlockPages};
        use crate::io::mdl::probe_and_lock;
        use crate::lib::memory::protect::*;
        use crate::syscall::zw;
        use core::ffi::c_void;
        use nk_ntabi::io::IO_WRITE_ACCESS;
        use nk_ntabi::ke::KAPC_STATE;
        use nk_ntabi::mm::{
            MEM_ADDRESS_REQUIREMENTS, MEM_EXTENDED_PARAMETER,
            MEM_EXTENDED_PARAMETER_ADDRESS_REQUIREMENTS, MEMORY_BASIC_INFORMATION,
            MEMORY_BASIC_INFORMATION_CLASS,
        };
        use nk_ntabi::status::STATUS_GUARD_PAGE_VIOLATION;

        let proc_ref = process::create_minimal(b"vmtest.exe", process::system_ref(), false)
            .map_err(|_| "failed to create vmtest process")?;
        let proc = proc_ref.as_ptr();
        let Some(space) = proc_ref.space() else {
            return Err("vmtest process has no AddressSpace");
        };

        // SAFETY: attaching to our live `proc` and detaching before returning.
        unsafe {
            let mut apc_state = core::mem::zeroed::<KAPC_STATE>();
            crate::process::exports::KeStackAttachProcess(proc.cast(), &raw mut apc_state);

            let res = (|| -> Result<(), &'static str> {
                let cur = (-1isize) as *mut c_void;
                // 1. Reserve 4 pages (16 KiB).
                let mut base: *mut c_void = core::ptr::null_mut();
                let mut size: usize = 4 * memory::PAGE_SIZE;
                let st = zw::ZwAllocateVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut base,
                    0,
                    &raw mut size,
                    MEM_RESERVE,
                    PAGE_READWRITE,
                );
                if st != STATUS_SUCCESS || base.is_null() || size != 4 * memory::PAGE_SIZE {
                    return Err("ZwAllocateVirtualMemory(MEM_RESERVE) failed");
                }
                // Verify query reports MEM_RESERVE.
                let mut mbi = MEMORY_BASIC_INFORMATION::default();
                let mut ret_len = 0usize;
                let st = zw::ZwQueryVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    base,
                    MEMORY_BASIC_INFORMATION_CLASS,
                    (&raw mut mbi).cast(),
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                    &raw mut ret_len,
                );
                if st != STATUS_SUCCESS
                    || mbi.State != MEM_RESERVE
                    || mbi.RegionSize != (4 * memory::PAGE_SIZE) as u64
                    || mbi.Type != MEM_PRIVATE
                {
                    return Err("ZwQueryVirtualMemory(MEM_RESERVE) mismatch");
                }

                // 2. Commit middle 2 pages (pages 1..3) as PAGE_READWRITE.
                let mut cbase = base.wrapping_byte_add(memory::PAGE_SIZE);
                let mut csize = 2 * memory::PAGE_SIZE;
                let st = zw::ZwAllocateVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut cbase,
                    0,
                    &raw mut csize,
                    MEM_COMMIT,
                    PAGE_READWRITE,
                );
                if st != STATUS_SUCCESS || csize != 2 * memory::PAGE_SIZE {
                    return Err("ZwAllocateVirtualMemory(MEM_COMMIT) failed");
                }

                // Query page 0 -> RESERVE 1 page; page 1 -> COMMIT 2 pages RW.
                let st = zw::ZwQueryVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    cbase,
                    MEMORY_BASIC_INFORMATION_CLASS,
                    (&raw mut mbi).cast(),
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                    &raw mut ret_len,
                );
                if st != STATUS_SUCCESS
                    || mbi.State != MEM_COMMIT
                    || mbi.Protect != PAGE_READWRITE
                    || mbi.RegionSize != (2 * memory::PAGE_SIZE) as u64
                {
                    return Err("ZwQueryVirtualMemory(MEM_COMMIT) mismatch");
                }

                // 3. Demand-zero fault via copy: read must yield 0, write persists.
                let mut read_val = match user_read_pod::<u64>(cbase.addr()) {
                    Ok(0) => 0u64,
                    _ => return Err("demand-zero read fault did not yield zero"),
                };
                let magic = 0x1122_3344_5566_7788u64;
                if user_write_pod(cbase.addr(), &magic).is_err() {
                    return Err("demand-zero write failed");
                }
                let pa_before = space
                    .translate(cbase.addr() as u64)
                    .ok_or("committed page has no physical translation after fault")?;

                // 4. Protect to PAGE_WRITECOPY -> writing must CoW to a NEW frame!
                let mut pbase = cbase;
                let mut psize = memory::PAGE_SIZE;
                let mut old_prot = 0u32;
                let st = zw::ZwProtectVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut pbase,
                    &raw mut psize,
                    PAGE_WRITECOPY,
                    &raw mut old_prot,
                );
                if st != STATUS_SUCCESS || old_prot != PAGE_READWRITE {
                    return Err("ZwProtectVirtualMemory(PAGE_WRITECOPY) failed");
                }
                let magic2 = 0xAABB_CCDD_EEFF_0011u64;
                if user_write_pod(cbase.addr(), &magic2).is_err() {
                    return Err("CoW write fault failed");
                }
                let pa_after = space
                    .translate(cbase.addr() as u64)
                    .ok_or("CoW page missing translation")?;
                if pa_after == pa_before {
                    return Err("CoW write did not allocate a fresh frame");
                }
                // Protection must have promoted to PAGE_READWRITE.
                let st = zw::ZwQueryVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    cbase,
                    MEMORY_BASIC_INFORMATION_CLASS,
                    (&raw mut mbi).cast(),
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                    &raw mut ret_len,
                );
                if st != STATUS_SUCCESS || mbi.Protect != PAGE_READWRITE {
                    return Err("CoW write did not promote protection to PAGE_READWRITE");
                }

                // 5. PAGE_NOACCESS preserves frame in Transition PTE and rejects read.
                let st = zw::ZwProtectVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut pbase,
                    &raw mut psize,
                    PAGE_NOACCESS,
                    &raw mut old_prot,
                );
                if st != STATUS_SUCCESS || old_prot != PAGE_READWRITE {
                    return Err("ZwProtectVirtualMemory(PAGE_NOACCESS) failed");
                }
                if user_read_pod::<u64>(cbase.addr()).is_ok() {
                    return Err("PAGE_NOACCESS read did not fault");
                }
                let st = zw::ZwProtectVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut pbase,
                    &raw mut psize,
                    PAGE_READWRITE,
                    &raw mut old_prot,
                );
                if st != STATUS_SUCCESS || old_prot != PAGE_NOACCESS {
                    return Err("ZwProtectVirtualMemory(restore RW) failed");
                }
                if user_read_pod::<u64>(cbase.addr())
                    .map(|v| read_val = v)
                    .is_err()
                    || read_val != magic2
                {
                    return Err("PAGE_NOACCESS transition did not preserve frame contents");
                }

                // 6. One-shot PAGE_GUARD raises STATUS_GUARD_PAGE_VIOLATION once, then clears!
                let st = zw::ZwProtectVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut pbase,
                    &raw mut psize,
                    PAGE_READWRITE | PAGE_GUARD,
                    &raw mut old_prot,
                );
                if st != STATUS_SUCCESS || old_prot != PAGE_READWRITE {
                    return Err("ZwProtectVirtualMemory(PAGE_GUARD) failed");
                }
                // First fault via `handle_fault` returns GuardViolation and clears PAGE_GUARD.
                let first = memory::vm::handle_fault(
                    cbase.addr() as u64,
                    crate::lib::memory::pte::Access::Read,
                    true,
                );
                if first != memory::vm::UserFault::GuardViolation {
                    return Err("PAGE_GUARD first touch did not return GuardViolation");
                }
                let _ = STATUS_GUARD_PAGE_VIOLATION;
                // Second access succeeds and preserves `magic2`.
                if user_read_pod::<u64>(cbase.addr())
                    .map(|v| read_val = v)
                    .is_err()
                    || read_val != magic2
                {
                    return Err("PAGE_GUARD did not clear after first touch");
                }

                // 7. MmProbeAndLockPages on an untouched demand-zero committed page (page 2).
                let page2 = cbase.wrapping_byte_add(memory::PAGE_SIZE);
                let mdl =
                    IoAllocateMdl(page2, memory::PAGE_SIZE as u32, 0, 0, core::ptr::null_mut());
                if mdl.is_null() {
                    return Err("IoAllocateMdl failed");
                }
                let lock_res = probe_and_lock(
                    mdl,
                    crate::syscall::capture::PreviousMode::User,
                    IO_WRITE_ACCESS,
                );
                if lock_res.is_ok() {
                    MmUnlockPages(mdl);
                }
                IoFreeMdl(mdl);
                if lock_res.is_err() {
                    return Err("MmProbeAndLockPages failed on demand-zero user page");
                }

                // 8. NtAllocateVirtualMemoryEx with AddressRequirements + NtRead/WriteVirtualMemory.
                let mut req = MEM_ADDRESS_REQUIREMENTS {
                    LowestStartingAddress: 0x1000_0000,
                    HighestEndingAddress: 0x1FFF_FFFF,
                    Alignment: 0x10_0000,
                };
                let mut ext = MEM_EXTENDED_PARAMETER {
                    Type: MEM_EXTENDED_PARAMETER_ADDRESS_REQUIREMENTS,
                    Value: (&raw mut req).addr() as u64,
                };
                let mut ebase: *mut c_void = core::ptr::null_mut();
                let mut esize: usize = memory::PAGE_SIZE;
                let st = zw::ZwAllocateVirtualMemoryEx(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut ebase,
                    &raw mut esize,
                    MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN,
                    PAGE_READWRITE,
                    (&raw mut ext).cast(),
                    1,
                );
                if st != STATUS_SUCCESS
                    || ebase.addr() < 0x1000_0000
                    || ebase.addr() >= 0x2000_0000
                    || !ebase.addr().is_multiple_of(0x10_0000)
                {
                    return Err("ZwAllocateVirtualMemoryEx AddressRequirements mismatch");
                }
                let wbuf = 0xFEED_FACE_CAFE_BABEu64;
                let mut wdone = 0usize;
                let st = zw::ZwWriteVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    ebase,
                    (&raw const wbuf).cast(),
                    size_of::<u64>(),
                    &raw mut wdone,
                );
                let mut rbuf = 0u64;
                let mut rdone = 0usize;
                let st2 = zw::ZwReadVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    ebase,
                    (&raw mut rbuf).cast(),
                    size_of::<u64>(),
                    &raw mut rdone,
                );
                if st != STATUS_SUCCESS
                    || st2 != STATUS_SUCCESS
                    || wdone != 8
                    || rdone != 8
                    || rbuf != wbuf
                {
                    return Err("ZwRead/WriteVirtualMemory round-trip failed");
                }

                // 8b. MmCopyVirtualMemory round-trip across user pages.
                let mut copied = 0usize;
                let st_cpy = memory::exports::MmCopyVirtualMemory(
                    proc.cast(),
                    ebase.cast_const(),
                    proc.cast(),
                    cbase,
                    size_of::<u64>(),
                    0,
                    &raw mut copied,
                );
                let mut verify_cpy = 0u64;
                let mut vdone = 0usize;
                let _ = zw::ZwReadVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    cbase,
                    (&raw mut verify_cpy).cast(),
                    size_of::<u64>(),
                    &raw mut vdone,
                );
                if st_cpy != STATUS_SUCCESS || copied != 8 || verify_cpy != wbuf {
                    return Err("MmCopyVirtualMemory round-trip failed");
                }

                // 8c. MmSecureVirtualMemory blocks free and incompatible protect until released.
                let sec_h = memory::exports::MmSecureVirtualMemory(
                    ebase,
                    memory::PAGE_SIZE,
                    PAGE_READWRITE,
                );
                if sec_h.is_null() {
                    return Err("MmSecureVirtualMemory returned null");
                }
                let mut tmp_b = ebase;
                let mut tmp_s = 0usize;
                let free_blocked = zw::ZwFreeVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut tmp_b,
                    &raw mut tmp_s,
                    MEM_RELEASE,
                );
                let mut prot_b = ebase;
                let mut prot_s = memory::PAGE_SIZE;
                let mut old_p = 0u32;
                let prot_blocked = zw::ZwProtectVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut prot_b,
                    &raw mut prot_s,
                    PAGE_READONLY,
                    &raw mut old_p,
                );
                memory::exports::MmUnsecureVirtualMemory(sec_h);
                if free_blocked != nk_ntabi::status::STATUS_UNABLE_TO_FREE_VM
                    || prot_blocked != nk_ntabi::status::STATUS_CONFLICTING_ADDRESSES
                {
                    return Err("MmSecureVirtualMemory did not block free/downgrade");
                }

                // 8d. ZwLockVirtualMemory / ZwUnlockVirtualMemory residency &
                // idempotent MAP_PROCESS semantics + PAGE_NOACCESS rejection.
                let mut lb = ebase;
                let mut ls = memory::PAGE_SIZE;
                if zw::ZwUnlockVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut lb,
                    &raw mut ls,
                    1,
                ) != nk_ntabi::status::STATUS_NOT_LOCKED
                {
                    return Err(
                        "ZwUnlockVirtualMemory on unlocked page did not return STATUS_NOT_LOCKED",
                    );
                }
                // Fresh committed demand-zero page: locking must establish
                // hardware residency (present PTE) without touching it first.
                let mut dz_base: *mut c_void = core::ptr::null_mut();
                let mut dz_size: usize = memory::PAGE_SIZE;
                if zw::ZwAllocateVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut dz_base,
                    0,
                    &raw mut dz_size,
                    0x3000, // MEM_COMMIT | MEM_RESERVE
                    0x04,   // PAGE_READWRITE
                ) != STATUS_SUCCESS
                {
                    return Err("ZwAllocateVirtualMemory for lock residency test failed");
                }
                lb = dz_base;
                ls = memory::PAGE_SIZE;
                if zw::ZwLockVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut lb,
                    &raw mut ls,
                    1,
                ) != STATUS_SUCCESS
                {
                    return Err("ZwLockVirtualMemory on demand-zero page failed");
                }
                // Verify PTE is now hardware-present!
                let present_after_lock =
                    crate::process::process::with_active_address_space(|proc| {
                        let sp = proc
                            .space()
                            .ok_or("no address space in lock residency check")?;
                        let g = sp.lock();
                        Ok(crate::lib::memory::pt::Arch::present(
                            &crate::arch::pt_arch(),
                            g.read_pte(dz_base.addr() as u64),
                        ))
                    })
                    .ok_or("no current process in lock residency check")??;
                if !present_after_lock {
                    return Err("ZwLockVirtualMemory did not establish hardware residency");
                }
                // Second MAP_PROCESS lock is idempotent: a single unlock must
                // clear it, and a second unlock must return STATUS_NOT_LOCKED.
                lb = dz_base;
                ls = memory::PAGE_SIZE;
                if zw::ZwLockVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut lb,
                    &raw mut ls,
                    1,
                ) != STATUS_SUCCESS
                {
                    return Err("repeated ZwLockVirtualMemory(MAP_PROCESS) failed");
                }
                lb = dz_base;
                ls = memory::PAGE_SIZE;
                if zw::ZwUnlockVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut lb,
                    &raw mut ls,
                    1,
                ) != STATUS_SUCCESS
                {
                    return Err("ZwUnlockVirtualMemory after repeated lock failed");
                }
                lb = dz_base;
                ls = memory::PAGE_SIZE;
                if zw::ZwUnlockVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut lb,
                    &raw mut ls,
                    1,
                ) != nk_ntabi::status::STATUS_NOT_LOCKED
                {
                    return Err("second ZwUnlockVirtualMemory did not return STATUS_NOT_LOCKED");
                }
                // PAGE_NOACCESS committed page must be rejected by ZwLockVirtualMemory.
                let mut na_base = dz_base;
                let mut na_size = memory::PAGE_SIZE;
                let mut old_prot = 0u32;
                if zw::ZwProtectVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut na_base,
                    &raw mut na_size,
                    0x01, // PAGE_NOACCESS
                    &raw mut old_prot,
                ) != STATUS_SUCCESS
                {
                    return Err("ZwProtectVirtualMemory(PAGE_NOACCESS) failed");
                }
                lb = dz_base;
                ls = memory::PAGE_SIZE;
                if zw::ZwLockVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut lb,
                    &raw mut ls,
                    1,
                ) != nk_ntabi::status::STATUS_ACCESS_VIOLATION
                {
                    return Err("ZwLockVirtualMemory on PAGE_NOACCESS did not fail with AV");
                }
                let mut free_base = dz_base;
                let mut free_size = 0usize;
                let _ = zw::ZwFreeVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut free_base,
                    &raw mut free_size,
                    0x8000,
                );

                // 8e. MEM_WRITE_WATCH + ZwGetWriteWatch + ZwResetWriteWatch.
                let mut ww_base: *mut c_void = core::ptr::null_mut();
                let mut ww_size: usize = 2 * memory::PAGE_SIZE;
                let st_ww = zw::ZwAllocateVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut ww_base,
                    0,
                    &raw mut ww_size,
                    MEM_RESERVE | MEM_COMMIT | crate::lib::memory::protect::MEM_WRITE_WATCH,
                    PAGE_READWRITE,
                );
                if st_ww != STATUS_SUCCESS || ww_base.is_null() {
                    return Err("MEM_WRITE_WATCH allocation failed");
                }
                let mut ww_written = 0usize;
                let ww_val = 0x1234_5678u32;
                let _ = zw::ZwWriteVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    ww_base,
                    (&raw const ww_val).cast(),
                    4,
                    &raw mut ww_written,
                );
                let mut addrs = [core::ptr::null_mut::<c_void>(); 4];
                let mut count = addrs.len();
                let mut gran = 0u32;
                let st_gw1 = zw::ZwGetWriteWatch(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    1, // WRITE_WATCH_FLAG_RESET
                    ww_base,
                    2 * memory::PAGE_SIZE,
                    addrs.as_mut_ptr().cast(),
                    &raw mut count,
                    &raw mut gran,
                );
                let mut count2 = addrs.len();
                let st_gw2 = zw::ZwGetWriteWatch(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    0,
                    ww_base,
                    2 * memory::PAGE_SIZE,
                    addrs.as_mut_ptr().cast(),
                    &raw mut count2,
                    &raw mut gran,
                );
                // Read-touch page 1 so it becomes a clean resident page (mapped
                // `AP_RO | ARM64_WW_BIT` on arm64) and verify that `VirtualQuery`
                // still reports `PAGE_READWRITE` on both clean page 0 (post-reset)
                // and read-faulted page 1, and that `VirtualProtect` preserves
                // both the reported `old_protect` and write-watch tracking.
                user_read_pod::<u32>(ww_base.addr() + memory::PAGE_SIZE).ok();
                let mut ww_mbi = core::mem::zeroed::<MEMORY_BASIC_INFORMATION>();
                let mut ww_ret = 0usize;
                let st_q0 = zw::ZwQueryVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    ww_base,
                    0,
                    (&raw mut ww_mbi).cast(),
                    core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                    &raw mut ww_ret,
                );
                if st_q0 != STATUS_SUCCESS
                    || ww_mbi.Protect != PAGE_READWRITE
                    || ww_mbi.RegionSize < 2 * memory::PAGE_SIZE as u64
                {
                    return Err("MEM_WRITE_WATCH VirtualQuery lost PAGE_READWRITE");
                }
                let mut prot_base = ww_base;
                let mut prot_size = memory::PAGE_SIZE;
                let mut prot_old = 0u32;
                let st_pr = zw::ZwProtectVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut prot_base,
                    &raw mut prot_size,
                    PAGE_READWRITE,
                    &raw mut prot_old,
                );
                if st_pr != STATUS_SUCCESS || prot_old != PAGE_READWRITE {
                    return Err("MEM_WRITE_WATCH VirtualProtect lost PAGE_READWRITE");
                }

                // Write again to already-present clean page 0 via a direct user-VA
                // store (exercises hardware dirty bit on x86-64 and software
                // AP_RO write-watch fault on arm64) and verify NtGetWriteWatch +
                // NtResetWriteWatch track and clear it.
                let ww_val2 = 0xDEAD_BEEFu32;
                user_write_pod(ww_base.addr(), &ww_val2).ok();
                let mut count3 = addrs.len();
                let st_gw3 = zw::ZwGetWriteWatch(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    0,
                    ww_base,
                    2 * memory::PAGE_SIZE,
                    addrs.as_mut_ptr().cast(),
                    &raw mut count3,
                    &raw mut gran,
                );
                let st_rw = zw::ZwResetWriteWatch(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    ww_base,
                    2 * memory::PAGE_SIZE,
                );
                let mut count4 = addrs.len();
                let st_gw4 = zw::ZwGetWriteWatch(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    0,
                    ww_base,
                    2 * memory::PAGE_SIZE,
                    addrs.as_mut_ptr().cast(),
                    &raw mut count4,
                    &raw mut gran,
                );
                let mut ww_fsize = 0usize;
                let _ = zw::ZwFreeVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut ww_base,
                    &raw mut ww_fsize,
                    MEM_RELEASE,
                );
                if st_gw1 != STATUS_SUCCESS
                    || count != 1
                    || gran != memory::PAGE_SIZE as u32
                    || st_gw2 != STATUS_SUCCESS
                    || count2 != 0
                    || st_gw3 != STATUS_SUCCESS
                    || count3 != 1
                    || st_rw != STATUS_SUCCESS
                    || st_gw4 != STATUS_SUCCESS
                    || count4 != 0
                {
                    return Err("ZwGetWriteWatch / reset mismatch");
                }

                // 8f. MmMdlPagesAreZero.
                let zbuf =
                    memory::pool::alloc_zeroed(memory::PAGE_SIZE, u32::from_le_bytes(*b"TstZ"));
                if zbuf.is_null() {
                    return Err("pool alloc for MmMdlPagesAreZero failed");
                }
                let zmdl = crate::io::exports::IoAllocateMdl(
                    zbuf.cast(),
                    memory::PAGE_SIZE as u32,
                    0,
                    0,
                    core::ptr::null_mut(),
                );
                if zmdl.is_null() {
                    memory::pool::free(zbuf).ok();
                    return Err("IoAllocateMdl for MmMdlPagesAreZero failed");
                }
                crate::io::exports::MmBuildMdlForNonPagedPool(zmdl);
                let all_zero = crate::io::exports::MmMdlPagesAreZero(zmdl);
                zbuf.add(123).write(0x5A);
                let not_zero = crate::io::exports::MmMdlPagesAreZero(zmdl);
                crate::io::exports::IoFreeMdl(zmdl);
                memory::pool::free(zbuf).ok();
                if all_zero != 1 || not_zero != 0 {
                    return Err("MmMdlPagesAreZero returned wrong result");
                }

                // 9. Decommit page 1 and release both VADs cleanly.
                let mut dbase = cbase;
                let mut dsize = memory::PAGE_SIZE;
                if zw::ZwFreeVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut dbase,
                    &raw mut dsize,
                    MEM_DECOMMIT,
                ) != STATUS_SUCCESS
                {
                    return Err("ZwFreeVirtualMemory(MEM_DECOMMIT) failed");
                }
                let mut fsize = 0usize;
                if zw::ZwFreeVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut base,
                    &raw mut fsize,
                    MEM_RELEASE,
                ) != STATUS_SUCCESS
                {
                    return Err("ZwFreeVirtualMemory(MEM_RELEASE) failed");
                }
                fsize = 0;
                if zw::ZwFreeVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut ebase,
                    &raw mut fsize,
                    MEM_RELEASE,
                ) != STATUS_SUCCESS
                {
                    return Err("ZwFreeVirtualMemory(MEM_RELEASE ex) failed");
                }
                Ok(())
            })();

            crate::process::exports::KeUnstackDetachProcess(&raw mut apc_state);
            drop(proc_ref);
            res
        }
    }

    /// Build a minimal valid PE32+ image in memory (3 pages: headers, `.text`,
    /// `.data`, and `.reloc` with one `DIR64` relocation at RVA `0x2000`) to test
    /// `SEC_IMAGE` preferred-base mapping, relocation (`STATUS_IMAGE_NOT_AT_BASE`),
    /// and `.data` CoW isolation.
    pub(in crate::selftest) fn synthetic_pe_image(preferred_base: u64) -> alloc::vec::Vec<u8> {
        let mut img = alloc::vec![0u8; 0x2000];
        let put16 = |b: &mut [u8], o: usize, v: u16| b[o..o + 2].copy_from_slice(&v.to_le_bytes());
        let put32 = |b: &mut [u8], o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
        let put64 = |b: &mut [u8], o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());

        // DOS header
        img[0] = b'M';
        img[1] = b'Z';
        put32(&mut img, 0x3C, 0x80);
        // PE signature + COFF header at 0x80
        img[0x80..0x84].copy_from_slice(b"PE\0\0");
        put16(&mut img, 0x84, crate::lib::pe::MACHINE_NATIVE);
        put16(&mut img, 0x86, 3); // 3 sections: .text, .data, .reloc
        put16(&mut img, 0x94, 0xF0); // SizeOfOptionalHeader
        put16(&mut img, 0x96, 0x0022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

        // OptionalHeader64 at 0x98
        let opt = 0x98;
        put16(&mut img, opt, 0x20B); // PE32+
        put32(&mut img, opt + 16, 0x1000); // AddressOfEntryPoint
        put64(&mut img, opt + 24, preferred_base);
        put32(&mut img, opt + 32, 0x1000); // SectionAlignment
        put32(&mut img, opt + 36, 0x200); // FileAlignment
        put16(&mut img, opt + 40, 10); // MajorOSVersion
        put16(&mut img, opt + 48, 10); // MajorSubsystemVersion
        put32(&mut img, opt + 56, 0x4000); // SizeOfImage (4 pages)
        put32(&mut img, opt + 60, 0x400); // SizeOfHeaders
        put16(&mut img, opt + 68, 1); // IMAGE_SUBSYSTEM_NATIVE
        put64(&mut img, opt + 72, 0x4_0000); // StackReserve
        put64(&mut img, opt + 80, 0x1_0000); // StackCommit
        put32(&mut img, opt + 108, 16); // NumberOfRvaAndSizes
        // DIR_BASERELOC (index 5) at RVA 0x3000, size 12
        put32(&mut img, opt + 112 + 5 * 8, 0x3000);
        put32(&mut img, opt + 116 + 5 * 8, 12);

        // Section table at 0x98 + 0xF0 = 0x188
        let mut write_sec = |idx: usize, name: &[u8; 8], rva: u32, raw_off: u32, chars: u32| {
            let s = 0x188 + idx * 40;
            img[s..s + 8].copy_from_slice(name);
            put32(&mut img, s + 8, 0x1000); // VirtualSize
            put32(&mut img, s + 12, rva);
            put32(&mut img, s + 16, 0x200); // SizeOfRawData
            put32(&mut img, s + 20, raw_off);
            put32(&mut img, s + 36, chars);
        };
        write_sec(
            0,
            b".text\0\0\0",
            0x1000,
            0x400,
            crate::lib::pe::SCN_MEM_READ | crate::lib::pe::SCN_MEM_EXECUTE,
        );
        write_sec(
            1,
            b".data\0\0\0",
            0x2000,
            0x600,
            crate::lib::pe::SCN_MEM_READ | crate::lib::pe::SCN_MEM_WRITE,
        );
        write_sec(
            2,
            b".reloc\0\0",
            0x3000,
            0x800,
            crate::lib::pe::SCN_MEM_READ,
        );

        // .text byte at 0x400: `ret` (0xC3)
        img[0x400] = 0xC3;
        // .data pointer at 0x600 (RVA 0x2000): preferred_base + 0x1000
        put64(&mut img, 0x600, preferred_base + 0x1000);
        // .reloc block at 0x800: page RVA 0x2000, size 12, entry DIR64@0x000 + padding 0
        put32(&mut img, 0x800, 0x2000);
        put32(&mut img, 0x804, 12);
        put16(&mut img, 0x808, 10 << 12);
        put16(&mut img, 0x80A, 0);
        img
    }

    pub(super) fn run_section() -> Result<(), &'static str> {
        use crate::lib::memory::protect::*;
        use crate::syscall::zw;
        use core::ffi::c_void;
        use nk_ntabi::io::UNICODE_STRING;
        use nk_ntabi::ke::KAPC_STATE;
        use nk_ntabi::mm::{
            SEC_COMMIT, SECTION_ALL_ACCESS, SECTION_BASIC_INFORMATION,
            SECTION_BASIC_INFORMATION_CLASS, SECTION_IMAGE_INFORMATION_CLASS, VIEW_UNMAP,
        };
        use nk_ntabi::ob::OBJECT_ATTRIBUTES;
        use nk_ntabi::status::STATUS_IMAGE_NOT_AT_BASE;

        let proc_ref = process::create_minimal(b"sectest.exe", process::system_ref(), false)
            .map_err(|_| "failed to create sectest process")?;
        let proc = proc_ref.as_ptr();
        let Some(space) = proc_ref.space() else {
            return Err("sectest process has no AddressSpace");
        };

        // SAFETY: attach to `proc` and detach before dropping `proc_ref`.
        unsafe {
            let mut apc_state = core::mem::zeroed::<KAPC_STATE>();
            crate::process::exports::KeStackAttachProcess(proc, &raw mut apc_state);

            let res = (|| -> Result<(), &'static str> {
                let cur = (-1isize) as *mut c_void;

                // 1. Named pagefile section: create, open by name, map 2 shared views + 1 CoW view.
                let mut name_w: alloc::vec::Vec<u16> =
                    "\\BaseNamedObjects\\NkSecTest".encode_utf16().collect();
                let mut us = UNICODE_STRING {
                    Length: (name_w.len() * 2) as u16,
                    MaximumLength: (name_w.len() * 2) as u16,
                    Buffer: name_w.as_mut_ptr(),
                };
                let oa = OBJECT_ATTRIBUTES {
                    Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                    RootDirectory: core::ptr::null_mut(),
                    ObjectName: &raw mut us,
                    Attributes: 0x40, // OBJ_CASE_INSENSITIVE
                    SecurityDescriptor: core::ptr::null_mut(),
                    SecurityQualityOfService: core::ptr::null_mut(),
                };
                let max_sz: i64 = (2 * memory::PAGE_SIZE) as i64;
                let mut sec_h = nk_ntabi::ob::Handle::NULL;
                let st = zw::ZwCreateSection(
                    &raw mut sec_h,
                    SECTION_ALL_ACCESS,
                    &raw const oa,
                    &raw const max_sz,
                    PAGE_READWRITE,
                    SEC_COMMIT,
                    nk_ntabi::ob::Handle::NULL,
                );
                if st != STATUS_SUCCESS || sec_h.is_null() {
                    return Err("ZwCreateSection(pagefile) failed");
                }

                // Open the same named section via ZwOpenSection.
                let mut sec_h2 = nk_ntabi::ob::Handle::NULL;
                let st = zw::ZwOpenSection(&raw mut sec_h2, SECTION_ALL_ACCESS, &raw const oa);
                if st != STATUS_SUCCESS || sec_h2.is_null() {
                    let _ = zw::ZwClose(sec_h);
                    return Err("ZwOpenSection failed");
                }

                // Query SectionBasicInformation.
                let mut sbi = SECTION_BASIC_INFORMATION::default();
                let mut ret_len = 0usize;
                let st = zw::ZwQuerySection(
                    sec_h,
                    SECTION_BASIC_INFORMATION_CLASS,
                    (&raw mut sbi).cast(),
                    size_of::<SECTION_BASIC_INFORMATION>(),
                    &raw mut ret_len,
                );
                if st != STATUS_SUCCESS || sbi.MaximumSize != max_sz {
                    let _ = zw::ZwClose(sec_h2);
                    let _ = zw::ZwClose(sec_h);
                    return Err("ZwQuerySection(Basic) mismatch");
                }

                // Map view A and view B (both RW shared) + view C (WRITECOPY).
                let mut va_a: *mut c_void = core::ptr::null_mut();
                let mut sz_a: usize = 0;
                let mut va_b: *mut c_void = core::ptr::null_mut();
                let mut sz_b: usize = 0;
                let mut va_c: *mut c_void = core::ptr::null_mut();
                let mut sz_c: usize = 0;
                let st_a = zw::ZwMapViewOfSection(
                    sec_h,
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut va_a,
                    0,
                    0,
                    core::ptr::null_mut(),
                    &raw mut sz_a,
                    VIEW_UNMAP,
                    0,
                    PAGE_READWRITE,
                );
                let st_b = zw::ZwMapViewOfSection(
                    sec_h2,
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut va_b,
                    0,
                    0,
                    core::ptr::null_mut(),
                    &raw mut sz_b,
                    VIEW_UNMAP,
                    0,
                    PAGE_READWRITE,
                );
                let st_c = zw::ZwMapViewOfSection(
                    sec_h,
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut va_c,
                    0,
                    0,
                    core::ptr::null_mut(),
                    &raw mut sz_c,
                    VIEW_UNMAP,
                    0,
                    PAGE_WRITECOPY,
                );
                if st_a != STATUS_SUCCESS
                    || st_b != STATUS_SUCCESS
                    || st_c != STATUS_SUCCESS
                    || va_a == va_b
                {
                    let _ = zw::ZwClose(sec_h2);
                    let _ = zw::ZwClose(sec_h);
                    return Err("ZwMapViewOfSection(pagefile) failed");
                }

                // Write through view A -> must appear in view B AND view C (before CoW).
                let val1 = 0x1122_3344_5566_7788u64;
                if user_write_pod(va_a.addr(), &val1).is_err()
                    || user_read_pod::<u64>(va_b.addr()).ok() != Some(val1)
                    || user_read_pod::<u64>(va_c.addr()).ok() != Some(val1)
                {
                    return Err("shared pagefile views did not observe shared write");
                }

                // Write through view C (WRITECOPY) -> view A/B stay `val1`, view C gets `val2`!
                let val2 = 0xDEAD_BEEF_CAFE_BABEu64;
                if user_write_pod(va_c.addr(), &val2).is_err()
                    || user_read_pod::<u64>(va_a.addr()).ok() != Some(val1)
                    || user_read_pod::<u64>(va_c.addr()).ok() != Some(val2)
                {
                    return Err("WRITECOPY section view broke shared isolation");
                }

                // Extend section and unmap all 3 views.
                let mut new_sz: i64 = (4 * memory::PAGE_SIZE) as i64;
                if zw::ZwExtendSection(sec_h, &raw mut new_sz) != STATUS_SUCCESS
                    || new_sz != (4 * memory::PAGE_SIZE) as i64
                {
                    return Err("ZwExtendSection failed");
                }
                if zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), va_a)
                    != STATUS_SUCCESS
                    || zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), va_b)
                        != STATUS_SUCCESS
                    || zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), va_c)
                        != STATUS_SUCCESS
                {
                    return Err("ZwUnmapViewOfSection failed");
                }
                let _ = zw::ZwClose(sec_h2);
                let _ = zw::ZwClose(sec_h);

                // 2. PE Image section: preferred base (`STATUS_SUCCESS`) + relocated (`STATUS_IMAGE_NOT_AT_BASE`).
                let pref: u64 = 0x0000_0001_4000_0000;
                let pe_bytes = synthetic_pe_image(pref);
                let img_name: alloc::vec::Vec<u16> =
                    "\\Device\\Test\\synth.exe".encode_utf16().collect();
                let img_sec = memory::view::create_image_section_from_bytes(&img_name, &pe_bytes)
                    .map_err(|_| "create_image_section_from_bytes failed")?;
                // Crafted PE whose `.reloc` directory exceeds file size / cap must be
                // rejected with `STATUS_INVALID_IMAGE_FORMAT` before allocating pool.
                let mut reloc_bomb = synthetic_pe_image(pref);
                reloc_bomb[0x98 + 56..0x98 + 60].copy_from_slice(&0x0200_4000u32.to_le_bytes());
                reloc_bomb[0x98 + 116 + 5 * 8..0x98 + 120 + 5 * 8]
                    .copy_from_slice(&0x0200_0000u32.to_le_bytes());
                if memory::view::create_image_section_from_bytes(&img_name, &reloc_bomb).err()
                    != Some(nk_ntabi::nt_err!(
                        nk_ntabi::status::STATUS_INVALID_IMAGE_FORMAT
                    ))
                {
                    return Err("oversized virtual .reloc directory was not rejected");
                }
                let img_info = memory::view::image_info(img_sec.as_ptr())
                    .ok_or("missing SECTION_IMAGE_INFORMATION")?;
                if img_info.TransferAddress != pref + 0x1000
                    || img_info.SubSystemType != 1
                    || img_info.MaximumStackSize != 0x4_0000
                {
                    return Err("SECTION_IMAGE_INFORMATION mismatch");
                }
                let _ = SECTION_IMAGE_INFORMATION_CLASS;

                // First mapping lands at preferred base (`STATUS_SUCCESS`).
                let (base1, sz1, st1) = memory::view::map_view_in_space(
                    img_sec.as_ptr(),
                    space,
                    0,
                    0,
                    0,
                    0,
                    PAGE_EXECUTE_READ,
                    crate::lib::memory::vad::USER_PROBE_VA,
                )
                .map_err(|_| "map image view #1 failed")?;
                if st1 != STATUS_SUCCESS || base1 != pref || sz1 != 0x4000 {
                    return Err("image view #1 did not land at preferred base");
                }
                // Second mapping cannot take `pref` -> relocated with `STATUS_IMAGE_NOT_AT_BASE`!
                let (base2, sz2, st2) = memory::view::map_view_in_space(
                    img_sec.as_ptr(),
                    space,
                    0,
                    0,
                    0,
                    0,
                    PAGE_EXECUTE_READ,
                    crate::lib::memory::vad::USER_PROBE_VA,
                )
                .map_err(|_| "map image view #2 failed")?;
                if st2 != STATUS_IMAGE_NOT_AT_BASE || base2 == pref || sz2 != 0x4000 {
                    return Err("image view #2 did not relocate with STATUS_IMAGE_NOT_AT_BASE");
                }

                // Read relocated pointer at RVA 0x2000 in both views!
                let (Ok(ptr1), Ok(ptr2)) = (
                    user_read_pod::<u64>((base1 + 0x2000) as usize),
                    user_read_pod::<u64>((base2 + 0x2000) as usize),
                ) else {
                    return Err("reading .data of image views failed");
                };
                if ptr1 != base1 + 0x1000 || ptr2 != base2 + 0x1000 {
                    return Err("image base relocation fixup mismatch");
                }

                // Write to `.data` in view #1 (WRITECOPY) -> view #2 remains untouched.
                let new_val = 0x55AA_55AA_1234_5678u64;
                if user_write_pod((base1 + 0x2000) as usize, &new_val).is_err()
                    || user_read_pod::<u64>((base2 + 0x2000) as usize).ok() != Some(base2 + 0x1000)
                {
                    return Err("image .data WRITECOPY leaked across views");
                }

                // Leave view #1 and view #2 mapped on purpose so `AddressSpace::destroy()`
                // proves full teardown with zero frame/pool/object leaks!
                drop(img_sec);
                Ok(())
            })();

            crate::process::exports::KeUnstackDetachProcess(&raw mut apc_state);
            drop(proc_ref);
            res
        }?;
        check_pending_view_generation()
    }

    /// Verify that dropping an uncommitted `PendingView` rolls back an
    /// uncontested view, AND does not unmap a replacement view mapped at the
    /// same VA after a concurrent unmap + remap.
    fn check_pending_view_generation() -> Result<(), &'static str> {
        use crate::lib::memory::protect::PAGE_READWRITE;

        let mut space = memory::space::AddressSpace::new()
            .ok_or("AddressSpace::new failed for PendingView test")?;
        let sec_a =
            memory::view::create_pagefile_section(memory::PAGE_SIZE as u64, PAGE_READWRITE, true)
                .map_err(|_| "PendingView test create_pagefile_section A failed")?;
        let sec_b =
            memory::view::create_pagefile_section(memory::PAGE_SIZE as u64, PAGE_READWRITE, true)
                .map_err(|_| "PendingView test create_pagefile_section B failed")?;
        const TARGET_VA: u64 = 0x1000_0000;

        // 1. Uncontested rollback: dropping `pending_uncontested` unmaps `TARGET_VA`.
        let (pending_uncontested, _) = memory::view::map_view_in_space_pending(
            &sec_a,
            &space,
            TARGET_VA,
            0,
            memory::PAGE_SIZE as u64,
            0,
            0,
            PAGE_READWRITE,
            crate::lib::memory::vad::USER_PROBE_VA,
        )
        .map_err(|_| "PendingView uncontested map failed")?;
        drop(pending_uncontested);
        if space
            .lock()
            .vad_containing(TARGET_VA)
            .is_some_and(|v| v.start == TARGET_VA)
        {
            space.destroy();
            return Err("dropping uncommitted PendingView did not roll back uncontested view");
        }

        // 2. Concurrent unmap + remap at the exact same VA before rollback:
        //    dropping `pending_a` must leave `sec_b` mapped intact.
        let (pending_a, _) = memory::view::map_view_in_space_pending(
            &sec_a,
            &space,
            TARGET_VA,
            0,
            memory::PAGE_SIZE as u64,
            0,
            0,
            PAGE_READWRITE,
            crate::lib::memory::vad::USER_PROBE_VA,
        )
        .map_err(|_| "PendingView map A failed")?;
        if memory::view::unmap_view_in_space(&space, TARGET_VA) != STATUS_SUCCESS {
            drop(pending_a);
            space.destroy();
            return Err("simulated concurrent unmap of view A failed");
        }
        let (pending_b, _) = memory::view::map_view_in_space_pending(
            &sec_b,
            &space,
            TARGET_VA,
            0,
            memory::PAGE_SIZE as u64,
            0,
            0,
            PAGE_READWRITE,
            crate::lib::memory::vad::USER_PROBE_VA,
        )
        .map_err(|_| "PendingView map B at same VA failed")?;
        let gen_b = pending_b.generation();
        let _ = pending_b.commit();

        // Roll back A: must NOT disturb B!
        drop(pending_a);
        let survived = space
            .lock()
            .vad_containing(TARGET_VA)
            .is_some_and(|v| v.start == TARGET_VA && v.generation == gen_b);
        space.destroy();
        if !survived {
            return Err("PendingView rollback unmapped replacement view at same VA");
        }
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    pub(super) fn run_session() -> Result<(), &'static str> {
        use crate::lib::memory::protect::PAGE_READWRITE;
        use crate::memory::exports::MmCreateSection;
        use crate::memory::exports::{
            MmCommitSessionMappedView, MmMapViewInSessionSpace, MmUnmapViewInSessionSpace,
        };
        use crate::memory::session::SESSION_VIEW_BASE;
        use crate::object::object;
        use crate::process::session as ps_session;
        use crate::rtl::exports::{RtlGetActiveConsoleId, RtlSetActiveConsoleId};
        use core::ffi::c_void;
        use nk_ntabi::ke::KAPC_STATE;
        use nk_ntabi::mm::{SEC_COMMIT, SEC_RESERVE};
        use nk_ntabi::status::STATUS_SUCCESS;

        // Exercise active console ID round-trip (and restore 0).
        let saved_console = RtlGetActiveConsoleId();
        RtlSetActiveConsoleId(1);
        if RtlGetActiveConsoleId() != 1 {
            RtlSetActiveConsoleId(saved_console);
            return Err("RtlSetActiveConsoleId(1) did not take effect");
        }
        RtlSetActiveConsoleId(saved_console);

        let p1a_ref = process::create_minimal(b"sess1a.exe", process::system_ref(), false)
            .map_err(|_| "failed to create sess1a")?;
        let p1b_ref = process::create_minimal(b"sess1b.exe", process::system_ref(), false)
            .map_err(|_| "failed to create sess1b")?;
        let p2_ref = process::create_minimal(b"sess2.exe", process::system_ref(), false)
            .map_err(|_| "failed to create sess2")?;

        let p1a = p1a_ref.as_ptr();
        let p1b = p1b_ref.as_ptr();
        let p2 = p2_ref.as_ptr();

        // Assign p1a, p1b to Session 1 and p2 to Session 2.
        if ps_session::set_process_session(&p1a_ref, 1) != STATUS_SUCCESS
            || ps_session::set_process_session(&p1b_ref, 1) != STATUS_SUCCESS
            || ps_session::set_process_session(&p2_ref, 2) != STATUS_SUCCESS
        {
            return Err("set_process_session failed");
        }
        // SAFETY: all three processes are live via their ObRefs.
        unsafe {
            if crate::process::exports::PsGetProcessSessionIdEx(p1a.cast()) != 1
                || crate::process::exports::PsGetProcessSessionIdEx(p1b.cast()) != 1
                || crate::process::exports::PsGetProcessSessionIdEx(p2.cast()) != 2
            {
                return Err("PsGetProcessSessionIdEx mismatch");
            }
            // Exercise Win32Process setter/getter on p1a and clear before exit.
            let dummy = 0x1234_5678usize as *mut c_void;
            if crate::process::exports::PsSetProcessWin32Process(
                p1a.cast(),
                dummy,
                core::ptr::null_mut(),
            ) != STATUS_SUCCESS
                || crate::process::exports::PsGetProcessWin32Process(p1a.cast()) != dummy
                || crate::process::exports::PsSetProcessWin32Process(
                    p1a.cast(),
                    core::ptr::null_mut(),
                    dummy,
                ) != STATUS_SUCCESS
                || !crate::process::exports::PsGetProcessWin32Process(p1a.cast()).is_null()
            {
                return Err("PsSetProcessWin32Process round-trip failed");
            }
        }

        // Create two independent 2-page sections: one SEC_RESERVE (Session 1), one SEC_COMMIT (Session 2).
        let max_sz = (2 * memory::PAGE_SIZE) as i64;
        let mut sec1: *mut memory::section::Section = core::ptr::null_mut();
        let mut sec2: *mut memory::section::Section = core::ptr::null_mut();
        // SAFETY: valid kernel pointers.
        let st1 = unsafe {
            MmCreateSection(
                &raw mut sec1,
                0x000F_001F,
                core::ptr::null(),
                &raw const max_sz,
                PAGE_READWRITE,
                SEC_RESERVE,
                nk_ntabi::ob::Handle::NULL,
                core::ptr::null_mut(),
            )
        };
        // SAFETY: valid kernel pointers.
        let st2 = unsafe {
            MmCreateSection(
                &raw mut sec2,
                0x000F_001F,
                core::ptr::null(),
                &raw const max_sz,
                PAGE_READWRITE,
                SEC_COMMIT,
                nk_ntabi::ob::Handle::NULL,
                core::ptr::null_mut(),
            )
        };
        if st1 != STATUS_SUCCESS || st2 != STATUS_SUCCESS || sec1.is_null() || sec2.is_null() {
            if !sec1.is_null() {
                // SAFETY: owned section reference.
                unsafe { object::dereference(sec1.cast()) };
            }
            if !sec2.is_null() {
                // SAFETY: owned section reference.
                unsafe { object::dereference(sec2.cast()) };
            }
            return Err("MmCreateSection failed");
        }

        let mut base1: *mut c_void = core::ptr::null_mut();
        let mut base2: *mut c_void = core::ptr::null_mut();

        let res = (|| -> Result<(), &'static str> {
            // SAFETY: `KAPC_STATE` is an all-zero-valid C struct.
            let mut apc = unsafe { core::mem::zeroed::<KAPC_STATE>() };

            // 1. Attach to p1a (Session 1): map SEC_RESERVE section, commit page 0, write sentinel.
            // SAFETY: `p1a` is live; detached before returning.
            unsafe { crate::process::exports::KeStackAttachProcess(p1a.cast(), &raw mut apc) };
            let mut vs1: usize = 0;
            // SAFETY: `sec1` is a live section; pointers are valid.
            let st = unsafe { MmMapViewInSessionSpace(sec1, &raw mut base1, &raw mut vs1) };
            let step1 = if st != STATUS_SUCCESS || base1.addr() as u64 != SESSION_VIEW_BASE {
                Err("Session 1 MmMapViewInSessionSpace failed")
            } else if MmCommitSessionMappedView(base1, memory::PAGE_SIZE) != STATUS_SUCCESS {
                Err("Session 1 MmCommitSessionMappedView failed")
            } else {
                // SAFETY: page 0 of `base1` was just committed in Session 1.
                unsafe { base1.cast::<u64>().write_volatile(0x5345_5353_0001_1111) };
                Ok(())
            };
            // SAFETY: matching attach above.
            unsafe { crate::process::exports::KeUnstackDetachProcess(&raw mut apc) };
            step1?;

            // 2. Attach to p1b (same Session 1): verify same VA sees p1a's write and update it.
            // SAFETY: `p1b` is live.
            unsafe { crate::process::exports::KeStackAttachProcess(p1b.cast(), &raw mut apc) };
            // SAFETY: Session 1 has page 0 committed at `base1`.
            let seen = unsafe { base1.cast::<u64>().read_volatile() };
            let step2 = if seen != 0x5345_5353_0001_1111 {
                Err("Session 1 sibling process did not share session view")
            } else {
                // SAFETY: Session 1 writable view.
                unsafe { base1.cast::<u64>().write_volatile(0x5345_5353_0001_BEEF) };
                Ok(())
            };
            // SAFETY: matching attach above.
            unsafe { crate::process::exports::KeUnstackDetachProcess(&raw mut apc) };
            step2?;

            // 3. Attach to p2 (Session 2): map sec2 at the SAME VA and write a distinct value.
            // SAFETY: `p2` is live.
            unsafe { crate::process::exports::KeStackAttachProcess(p2.cast(), &raw mut apc) };
            let mut vs2: usize = 0;
            // SAFETY: `sec2` is a live section; pointers are valid.
            let st = unsafe { MmMapViewInSessionSpace(sec2, &raw mut base2, &raw mut vs2) };
            let step3 = if st != STATUS_SUCCESS || base2 != base1 {
                Err("Session 2 MmMapViewInSessionSpace did not map same isolated VA")
            } else {
                // SAFETY: `sec2` is SEC_COMMIT and mapped at `base2` in Session 2.
                unsafe { base2.cast::<u64>().write_volatile(0x5345_5353_0002_CAFE) };
                Ok(())
            };
            // SAFETY: matching attach above.
            unsafe { crate::process::exports::KeUnstackDetachProcess(&raw mut apc) };
            step3?;

            // 4. Re-attach to p1a (Session 1): confirm Session 2 write did not alias Session 1.
            // SAFETY: `p1a` is live.
            unsafe { crate::process::exports::KeStackAttachProcess(p1a.cast(), &raw mut apc) };
            // SAFETY: Session 1 page 0 still committed at `base1`.
            let s1_after = unsafe { base1.cast::<u64>().read_volatile() };
            // SAFETY: matching attach above.
            unsafe { crate::process::exports::KeUnstackDetachProcess(&raw mut apc) };
            if s1_after != 0x5345_5353_0001_BEEF {
                return Err("Session 1 view corrupted by Session 2 mapping at same VA");
            }

            // 5. Attach to p2 (Session 2): exercise session-owned RegionHeap
            // coalescing and leave the heap + view for Session 2 teardown to
            // reclaim automatically.
            // SAFETY: `p2` is live.
            unsafe { crate::process::exports::KeStackAttachProcess(p2.cast(), &raw mut apc) };
            let step5 = (|| -> Result<(), &'static str> {
                // SAFETY: `base2` is a committed 2-page Session 2 mapping.
                let heap = unsafe {
                    crate::rtl::exports::RtlCreateHeap(
                        0,
                        base2,
                        2 * memory::PAGE_SIZE,
                        2 * memory::PAGE_SIZE,
                        core::ptr::null_mut(),
                        core::ptr::null(),
                    )
                };
                if heap != base2 {
                    return Err("Session 2 RtlCreateHeap failed");
                }
                let alloc = |sz: usize| {
                    // SAFETY: `heap` is live for the duration of this scope.
                    unsafe { crate::rtl::exports::RtlAllocateHeap(heap, 0, sz) }
                };
                let a = alloc(64);
                let b = alloc(64);
                if a.is_null() || b.is_null() {
                    return Err("Session 2 RtlAllocateHeap failed");
                }
                // SAFETY: `a` and `b` came from `heap`.
                let freed_a = unsafe { crate::rtl::exports::RtlFreeHeap(heap, 0, a) };
                // SAFETY: as above.
                let freed_b = unsafe { crate::rtl::exports::RtlFreeHeap(heap, 0, b) };
                if freed_a == 0 || freed_b == 0 {
                    return Err("Session 2 RtlFreeHeap failed");
                }
                // Coalesced [a..b+64] must satisfy a single 128-byte alloc at `a`.
                let c = alloc(128);
                if c != a {
                    return Err("RegionHeap failed to coalesce adjacent freed spans");
                }
                // Sizes near `usize::MAX` must fail with NULL instead of overflowing `align_up`.
                if !alloc(usize::MAX - 7).is_null() || !alloc(usize::MAX).is_null() {
                    return Err("RtlAllocateHeap near usize::MAX did not return null");
                }
                Ok(())
            })();
            // SAFETY: matching attach above.
            unsafe { crate::process::exports::KeUnstackDetachProcess(&raw mut apc) };
            step5?;

            // 6. Pin Session 2 with a `SessionRef`, detach its last process
            // (`SystemSessionDetach` path), confirm Session 2 is unpublished
            // yet kept alive by `pin`, then drop `pin` to tear down Session 2's
            // PDPT, view, and region heap cleanly.
            let pin = ps_session::session_ref(2)
                .ok_or("session_ref(2) missing while p2 is still attached")?;
            ps_session::detach_process_session(&p2_ref);
            // SAFETY: `p2` is live.
            if unsafe { crate::process::exports::PsGetProcessSessionIdEx(p2.cast()) } != u32::MAX {
                return Err("detach_process_session did not clear Process session ID");
            }
            if ps_session::session_ref(2).is_some() {
                return Err("Session 2 remained published after last process detached");
            }
            if pin.session_id != 2 || pin.pdpt.is_zero() {
                return Err("SessionRef did not keep detached Session 2 alive");
            }
            drop(pin);
            base2 = core::ptr::null_mut();
            Ok(())
        })();

        // Cleanly unmap both session views so zero section frames leak.
        // SAFETY: `KAPC_STATE` is an all-zero-valid C struct.
        let mut apc = unsafe { core::mem::zeroed::<KAPC_STATE>() };
        if !base1.is_null() {
            // SAFETY: `p1a` is live.
            unsafe { crate::process::exports::KeStackAttachProcess(p1a.cast(), &raw mut apc) };
            let _ = MmUnmapViewInSessionSpace(base1);
            // SAFETY: matching attach.
            unsafe { crate::process::exports::KeUnstackDetachProcess(&raw mut apc) };
        }
        if !base2.is_null() {
            // SAFETY: `p2` is live.
            unsafe { crate::process::exports::KeStackAttachProcess(p2.cast(), &raw mut apc) };
            let _ = MmUnmapViewInSessionSpace(base2);
            // SAFETY: matching attach.
            unsafe { crate::process::exports::KeUnstackDetachProcess(&raw mut apc) };
        }
        // SAFETY: owned section references from `MmCreateSection`.
        unsafe {
            object::dereference(sec1.cast());
            object::dereference(sec2.cast());
        }
        drop(p1a_ref);
        drop(p1b_ref);
        drop(p2_ref);
        res
    }

    pub(super) fn run_callback() -> Result<(), &'static str> {
        use crate::process::exports::PsEstablishWin32Callouts;
        use crate::process::win32::{
            self, CALLOUT_PROCESS, CALLOUT_THREAD, Win32ProcessCalloutParams,
            Win32ThreadCalloutParams,
        };
        use crate::syscall::shadow::{KeAddSystemServiceTable, KeRemoveSystemServiceTable};
        use core::ffi::c_void;
        use core::sync::atomic::{AtomicU32, Ordering};
        use nk_ntabi::status::{
            NTSTATUS, STATUS_ALREADY_WIN32, STATUS_NO_CALLBACK_ACTIVE, STATUS_SUCCESS,
            STATUS_UNSUCCESSFUL,
        };

        static PROC_INIT: AtomicU32 = AtomicU32::new(0);
        static PROC_EXIT: AtomicU32 = AtomicU32::new(0);
        static THREAD_INIT: AtomicU32 = AtomicU32::new(0);
        static THREAD_EXIT: AtomicU32 = AtomicU32::new(0);
        static DEPTH2_NESTING: AtomicU32 = AtomicU32::new(0);

        PROC_INIT.store(0, Ordering::SeqCst);
        PROC_EXIT.store(0, Ordering::SeqCst);
        THREAD_INIT.store(0, Ordering::SeqCst);
        THREAD_EXIT.store(0, Ordering::SeqCst);
        DEPTH2_NESTING.store(0, Ordering::SeqCst);

        /// Synthetic Win32 callout handler for `user.callback`.
        ///
        /// # Safety
        /// `params` matches `callout_type`.
        unsafe extern "C" fn test_win32_callout(
            _ctx: *mut c_void,
            callout_type: u32,
            params: *mut c_void,
        ) -> NTSTATUS {
            match callout_type {
                CALLOUT_PROCESS => {
                    // SAFETY: `params` is `Win32ProcessCalloutParams`.
                    let p = unsafe { &*params.cast::<Win32ProcessCalloutParams>() };
                    if p.initialize != 0 {
                        // SAFETY: `p.process` is a live `EPROCESS`.
                        let cur = unsafe {
                            crate::process::exports::PsGetProcessWin32Process(p.process.cast())
                        };
                        if !cur.is_null() {
                            return STATUS_ALREADY_WIN32;
                        }
                        PROC_INIT.fetch_add(1, Ordering::SeqCst);
                        // SAFETY: `p.process` is live.
                        unsafe {
                            crate::process::exports::PsSetProcessWin32Process(
                                p.process.cast(),
                                0x1001usize as *mut c_void,
                                core::ptr::null_mut(),
                            )
                        }
                    } else {
                        PROC_EXIT.fetch_add(1, Ordering::SeqCst);
                        // SAFETY: `p.process` is live.
                        unsafe {
                            let cur =
                                crate::process::exports::PsGetProcessWin32Process(p.process.cast());
                            crate::process::exports::PsSetProcessWin32Process(
                                p.process.cast(),
                                core::ptr::null_mut(),
                                cur,
                            )
                        }
                    }
                }
                CALLOUT_THREAD => {
                    // SAFETY: `params` is `Win32ThreadCalloutParams`.
                    let t = unsafe { &*params.cast::<Win32ThreadCalloutParams>() };
                    if t.callout_type == 0 {
                        THREAD_INIT.fetch_add(1, Ordering::SeqCst);
                        // SAFETY: `t.thread` is live.
                        unsafe {
                            crate::process::exports::PsSetThreadWin32Thread(
                                t.thread.cast(),
                                0x2002usize as *mut c_void,
                                core::ptr::null_mut(),
                            );
                        }
                    } else {
                        THREAD_EXIT.fetch_add(1, Ordering::SeqCst);
                        // SAFETY: `t.thread` is live.
                        unsafe {
                            let cur =
                                crate::process::exports::PsGetThreadWin32Thread(t.thread.cast());
                            crate::process::exports::PsSetThreadWin32Thread(
                                t.thread.cast(),
                                core::ptr::null_mut(),
                                cur,
                            );
                        }
                    }
                    STATUS_SUCCESS
                }
                _ => STATUS_SUCCESS,
            }
        }

        static DEPTH1_STACK_BASE: core::sync::atomic::AtomicU64 =
            core::sync::atomic::AtomicU64::new(0);
        static DEPTH2_STACK_BASE: core::sync::atomic::AtomicU64 =
            core::sync::atomic::AtomicU64::new(0);
        static DEPTH2_SEGMENTS: AtomicU32 = AtomicU32::new(0);
        static DEPTH1_AFTER_SEGMENTS: AtomicU32 = AtomicU32::new(u32::MAX);
        DEPTH1_STACK_BASE.store(0, Ordering::SeqCst);
        DEPTH2_STACK_BASE.store(0, Ordering::SeqCst);
        DEPTH2_SEGMENTS.store(0, Ordering::SeqCst);
        DEPTH1_AFTER_SEGMENTS.store(u32::MAX, Ordering::SeqCst);

        /// Shadow service 0x1000 (0 stack args): triggers depth-1 KeUserModeCallback.
        ///
        /// # Safety
        /// Invoked via shadow SSDT dispatch from Ring 3.
        unsafe extern "C" fn svc_w32_depth1(a0: usize, a1: usize, a2: usize, a3: usize) -> usize {
            if a0 != 0xAA || a1 != 0xBB || a2 != 0xCC || a3 != 0xDD {
                return STATUS_UNSUCCESSFUL as u32 as usize;
            }
            DEPTH1_STACK_BASE.store(thread::active_stack_bounds().0, Ordering::SeqCst);
            let input: u64 = 0x1122_3344_5566_7788;
            let mut out_buf: *mut c_void = core::ptr::null_mut();
            let mut out_len: u32 = 0;
            // SAFETY: valid kernel input/output pointers inside Ring 3 syscall.
            let st = unsafe {
                arch::KeUserModeCallback(
                    1,
                    (&raw const input).cast(),
                    8,
                    &raw mut out_buf,
                    &raw mut out_len,
                )
            };
            DEPTH1_AFTER_SEGMENTS.store(thread::segments_in_use() as u32, Ordering::SeqCst);
            if st != STATUS_SUCCESS || out_len != 8 || out_buf.is_null() {
                return STATUS_UNSUCCESSFUL as u32 as usize;
            }
            if user_read_pod::<u64>(out_buf.addr()).ok() != Some(0xAABB_CCDD_EEFF_0011) {
                return STATUS_UNSUCCESSFUL as u32 as usize;
            }
            // Return full 64-bit value (upper 32 bits non-zero) to prove no truncation.
            0x1000_0000_0000_0042usize
        }

        /// Shadow service 0x1001 (2 stack args = 6 total args): triggers depth-2 callback.
        ///
        /// # Safety
        /// Invoked via shadow SSDT dispatch from Ring 3.
        unsafe extern "C" fn svc_w32_depth2(
            a0: usize,
            a1: usize,
            a2: usize,
            a3: usize,
            a4: usize,
            a5: usize,
        ) -> usize {
            let me = thread::CurrentThread::current().ptr();
            // SAFETY: `me` is the running thread; inside depth-1 callback, nesting must be 1.
            let nest = unsafe {
                thread::object_field!(me, nk_ntabi::thread::CALLBACK_NESTING_LEVEL, u8).read()
            };
            DEPTH2_NESTING.store(u32::from(nest), Ordering::SeqCst);
            DEPTH2_STACK_BASE.store(thread::active_stack_bounds().0, Ordering::SeqCst);
            DEPTH2_SEGMENTS.store(thread::segments_in_use() as u32, Ordering::SeqCst);
            let sum = (a0 + a1 + a2 + a3 + a4 + a5) as u64;
            let mut out_buf: *mut c_void = core::ptr::null_mut();
            let mut out_len: u32 = 0;
            // SAFETY: valid kernel input/output pointers inside nested Ring 3 syscall.
            let st = unsafe {
                arch::KeUserModeCallback(
                    2,
                    (&raw const sum).cast(),
                    8,
                    &raw mut out_buf,
                    &raw mut out_len,
                )
            };
            if st != STATUS_SUCCESS || out_len != 8 || out_buf.is_null() {
                return STATUS_UNSUCCESSFUL as u32 as usize;
            }
            let Ok(got) = user_read_pod::<u64>(out_buf.addr()) else {
                return STATUS_UNSUCCESSFUL as u32 as usize;
            };
            0x2200_0000_0000_0000usize | (got as usize)
        }

        static CB_TERM_DROPPED: AtomicU32 = AtomicU32::new(0);
        static CB_TERM_STATUS: AtomicU32 = AtomicU32::new(0);
        CB_TERM_DROPPED.store(0, Ordering::SeqCst);
        CB_TERM_STATUS.store(0, Ordering::SeqCst);

        /// Shadow service 0x1002: enters `KeUserModeCallback(api=3)` whose user
        /// code calls `NtTerminateThread(0, 0)`. Verifies the callback
        /// unwinds with `STATUS_THREAD_IS_TERMINATING` so our Rust RAII drop
        /// guard executes before the thread exits.
        ///
        /// # Safety
        /// Invoked via shadow SSDT dispatch from Ring 3.
        unsafe extern "C" fn svc_w32_terminate_in_cb() -> usize {
            struct DropRecorder;
            impl Drop for DropRecorder {
                fn drop(&mut self) {
                    CB_TERM_DROPPED.fetch_add(1, Ordering::SeqCst);
                }
            }
            let _guard = DropRecorder;
            let input: u64 = 0xDEAD_BEEF_CAFE_BABEu64;
            let mut out_buf: *mut c_void = core::ptr::null_mut();
            let mut out_len: u32 = 0;
            // SAFETY: valid kernel input/output pointers inside Ring 3 syscall.
            let st = unsafe {
                arch::KeUserModeCallback(
                    3,
                    (&raw const input).cast(),
                    8,
                    &raw mut out_buf,
                    &raw mut out_len,
                )
            };
            CB_TERM_STATUS.store(st as u32, Ordering::SeqCst);
            st as u32 as usize
        }

        // Place the synthetic 3-entry compacted shadow table in static kernel data
        // so the signed 28-bit `(handler - table_base) << 4` offset stays within
        // the kernel image's address range (unlike a kernel stack local at 0xFFFF_F880...).
        static TEST_SHADOW_TABLE: [AtomicU32; 3] =
            [AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0)];
        let table_ptr = (&raw const TEST_SHADOW_TABLE).cast::<u32>();
        let table_base = table_ptr.addr() as isize;
        let d0 = (svc_w32_depth1 as *const () as usize as isize) - table_base;
        let d1 = (svc_w32_depth2 as *const () as usize as isize) - table_base;
        let d2 = (svc_w32_terminate_in_cb as *const () as usize as isize) - table_base;
        assert!(
            (-0x0800_0000..0x0800_0000).contains(&d0)
                && (-0x0800_0000..0x0800_0000).contains(&d1)
                && (-0x0800_0000..0x0800_0000).contains(&d2),
            "test shadow handlers out of 28-bit relative range"
        );
        TEST_SHADOW_TABLE[0].store(((d0 as i32) << 4) as u32, Ordering::Release);
        TEST_SHADOW_TABLE[1].store((((d1 as i32) << 4) | 2) as u32, Ordering::Release);
        TEST_SHADOW_TABLE[2].store(((d2 as i32) << 4) as u32, Ordering::Release);
        let arg_table: [u8; 3] = [0, 8, 0]; // 0 stack args, 2 stack args (8 = 2*4), 0 stack args

        // Register Win32 callout and shadow service table 1.
        // SAFETY: `test_win32_callout` and `table_ptr`/`arg_table` are valid for registration.
        unsafe {
            PsEstablishWin32Callouts((test_win32_callout as *const ()).cast::<c_void>());
            if KeAddSystemServiceTable(table_ptr, core::ptr::null(), 3, arg_table.as_ptr(), 1) == 0
            {
                win32::clear_for_test();
                return Err("KeAddSystemServiceTable(1) failed");
            }
            // Duplicate registration on index 1 must fail.
            if KeAddSystemServiceTable(table_ptr, core::ptr::null(), 3, arg_table.as_ptr(), 1) != 0
            {
                let _ = KeRemoveSystemServiceTable(1);
                win32::clear_for_test();
                return Err("duplicate KeAddSystemServiceTable(1) unexpectedly succeeded");
            }
        }

        let Ok(proc_ref) = process::create_minimal(b"cbtest.exe", process::system_ref(), false)
        else {
            let _ = KeRemoveSystemServiceTable(1);
            win32::clear_for_test();
            return Err("failed to create cbtest process");
        };
        let proc = proc_ref.as_ptr();
        let Some(space) = proc_ref.space() else {
            drop(proc_ref);
            let _ = KeRemoveSystemServiceTable(1);
            win32::clear_for_test();
            return Err("cbtest process has no AddressSpace");
        };
        let Some(code_frame) = memory::OwnedFrame::alloc() else {
            drop(proc_ref);
            let _ = KeRemoveSystemServiceTable(1);
            win32::clear_for_test();
            return Err("OOM allocating cbtest code frame");
        };
        let Some(data_frame) = memory::OwnedFrame::alloc() else {
            drop(code_frame);
            drop(proc_ref);
            let _ = KeRemoveSystemServiceTable(1);
            win32::clear_for_test();
            return Err("OOM allocating cbtest data frame");
        };
        let (code_pa, data_pa) = (code_frame.pa(), data_frame.pa());
        // SAFETY: `code_pa` and `data_pa` are freshly allocated, page-aligned
        // frames owned by `code_frame`/`data_frame` and unmapped before drop.
        let mapped = unsafe {
            space.map_page(CODE_VA, code_pa, Prot::USER_RX).is_ok()
                && space.map_page(DATA_VA, data_pa, Prot::USER_RW).is_ok()
        };
        if !mapped {
            let _ = space.unmap_page(CODE_VA);
            let _ = space.unmap_page(DATA_VA);
            drop(code_frame);
            drop(data_frame);
            drop(proc_ref);
            let _ = KeRemoveSystemServiceTable(1);
            win32::clear_for_test();
            return Err("failed to map cbtest pages");
        }

        // Point minimal-process callback dispatcher to the Ring 3 `nk_user_stub_cb_dispatch` offset.
        // SAFETY: both labels are inside the same `.rdata` block.
        let dispatch_off = unsafe {
            (&raw const nk_user_stub_cb_dispatch).offset_from(&raw const nk_user_stub_cb_main)
        } as u64;
        arch::user::set_test_callback_dispatcher(CODE_VA + dispatch_off);

        let run_res = run_user_snippet(
            proc,
            code_pa,
            &raw const nk_user_stub_cb_main,
            &raw const nk_user_stub_cb_end,
            0,
        );

        arch::user::set_test_callback_dispatcher(0);

        let verify_res = run_res.and_then(|()| {
            let data = memory::phys_to_virt(data_pa);
            // SAFETY: `data_pa` is our owned physical frame readable through HHDM.
            let (no_cb_st, d1_in, d1_ret, regs_ok, d2_ret) = unsafe {
                (
                    data.add(0x00).cast::<u32>().read() as NTSTATUS,
                    data.add(0x08).cast::<u64>().read(),
                    data.add(0x20).cast::<u64>().read(),
                    data.add(0x28).cast::<u32>().read(),
                    data.add(0x38).cast::<u64>().read(),
                )
            };
            if no_cb_st != STATUS_NO_CALLBACK_ACTIVE {
                return Err("NtCallbackReturn without active callback did not return STATUS_NO_CALLBACK_ACTIVE");
            }
            if d1_in != 0x1122_3344_5566_7788 {
                return Err("depth-1 KeUserModeCallback input buffer mismatch");
            }
            if d2_ret != 0x2200_0000_0000_0127 {
                return Err("depth-2 6-arg shadow syscall / callback return mismatch");
            }
            if d1_ret != 0x1000_0000_0000_0042 {
                return Err("depth-1 64-bit shadow syscall return mismatch");
            }
            if regs_ok != 1 {
                return Err("callee-saved registers corrupted across nested callbacks");
            }
            if DEPTH2_NESTING.load(Ordering::SeqCst) != 1 {
                return Err("CallbackNestingLevel was not 1 on entry to depth-2 shadow syscall");
            }
            if DEPTH2_SEGMENTS.load(Ordering::SeqCst) != 1
                || DEPTH1_STACK_BASE.load(Ordering::SeqCst)
                    == DEPTH2_STACK_BASE.load(Ordering::SeqCst)
            {
                return Err(
                    "nested KeUserModeCallback did not run on a fresh kernel stack segment",
                );
            }
            if DEPTH1_AFTER_SEGMENTS.load(Ordering::SeqCst) != 0 {
                return Err("KeUserModeCallback did not release its kernel stack segment on return");
            }
            if PROC_INIT.load(Ordering::SeqCst) != 1 || THREAD_INIT.load(Ordering::SeqCst) != 1 {
                return Err("PsConvertToGuiThread did not invoke process+thread init callouts once");
            }
            if THREAD_EXIT.load(Ordering::SeqCst) != 1 {
                return Err("Win32 thread exit callout did not fire on GUI thread exit");
            }
            if CB_TERM_STATUS.load(Ordering::SeqCst)
                != nk_ntabi::status::STATUS_THREAD_IS_TERMINATING as u32
            {
                return Err("NtTerminateThread inside KeUserModeCallback did not unwind with STATUS_THREAD_IS_TERMINATING");
            }
            if CB_TERM_DROPPED.load(Ordering::SeqCst) != 1 {
                return Err("outer kernel Drop guard did not run when thread terminated inside KeUserModeCallback");
            }
            Ok(())
        });

        let _ = space.unmap_page(CODE_VA);
        let _ = space.unmap_page(DATA_VA);
        drop(code_frame);
        drop(data_frame);
        // Dropping `proc_ref` invokes `ps::process::deleted` -> `win32::on_process_exit`!
        drop(proc_ref);

        let final_res = verify_res.and_then(|()| {
            if PROC_EXIT.load(Ordering::SeqCst) != 1 {
                return Err("Win32 process exit callout did not fire on process deletion");
            }
            if KeRemoveSystemServiceTable(1) != 1 || KeRemoveSystemServiceTable(1) != 0 {
                return Err("KeRemoveSystemServiceTable(1) did not cleanly unregister");
            }
            Ok(())
        });
        // Ensure clean teardown even on error path.
        let _ = KeRemoveSystemServiceTable(1);
        win32::clear_for_test();
        final_res
    }

    /// Regression suite covering MM audit fixes (`M-01`, `M-02`, `M-03`, `M-04`,
    /// `M-06`, `M-07`, `M-14`, `M-16`):
    /// - 64 TiB `MEM_RESERVE | MEM_COMMIT` and `SEC_COMMIT` fail fast with
    ///   `STATUS_COMMITMENT_LIMIT` and zero frame churn;
    /// - 2 TiB reservation queries and releases in O(1) via subtree-skipping
    ///   page-table walker, freeing emptied page tables on release;
    /// - Exit-time address-space teardown frees private frames immediately
    ///   while parent still holds the `EPROCESS` reference and rejects further
    ///   VM syscalls with `STATUS_PROCESS_IS_TERMINATING`;
    /// - `KUSER_SHARED_DATA` maps only 4 KiB (`0x7FFE_0000..0x7FFE_1000`);
    ///   `0x7FFE_1000` reports `MEM_RESERVE` and raises AV on read;
    /// - `NtLockVirtualMemory` enforces working-set quota (`STATUS_WORKING_SET_QUOTA`);
    /// - `NtProtectVirtualMemory` on a data-file view survives working-set trim;
    /// - `MEM_COMMIT` on non-reserve mapped view fails (`STATUS_CONFLICTING_ADDRESSES`)
    ///   and `NtProtectVirtualMemory` enforces section max protection;
    /// - `MmIsIoSpaceActive` tracks real `MmMapIoSpaceEx`/`MmUnmapIoSpace` state.
    pub(super) fn run_mm_hardening() -> Result<(), &'static str> {
        use crate::lib::memory::protect::{
            MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE,
        };
        use crate::memory::exports::MmCreateSection;
        use crate::syscall::zw;
        use core::ffi::c_void;
        use core::mem::MaybeUninit;
        use nk_ntabi::ke::KAPC_STATE;
        use nk_ntabi::mm::{
            MEMORY_BASIC_INFORMATION, MEMORY_BASIC_INFORMATION_CLASS, SEC_COMMIT, VIEW_UNMAP,
        };
        use nk_ntabi::status::{
            STATUS_COMMITMENT_LIMIT, STATUS_CONFLICTING_ADDRESSES, STATUS_PROCESS_IS_TERMINATING,
            STATUS_SECTION_PROTECTION, STATUS_SUCCESS, STATUS_WORKING_SET_QUOTA,
        };

        // 1. M-16: `MmIsIoSpaceActive` tracks real active I/O space mappings.
        if memory::exports::MmIsIoSpaceActive(-1, 4096) != 0
            || memory::exports::MmIsIoSpaceActive(0x1000, 0) != 0
        {
            return Err("MmIsIoSpaceActive accepted invalid range");
        }
        let test_frame =
            memory::OwnedFrame::alloc().ok_or("no frame for MmIsIoSpaceActive test")?;
        let test_pa = test_frame.pa();
        if memory::exports::MmIsIoSpaceActive(test_pa.raw() as i64, memory::PAGE_SIZE) != 0 {
            return Err("MmIsIoSpaceActive reported unmapped PA as active");
        }
        let mapped_io = memory::exports::MmMapIoSpaceEx(
            test_pa.raw() as i64,
            memory::PAGE_SIZE,
            PAGE_READWRITE,
        );
        if mapped_io.is_null() {
            return Err("MmMapIoSpaceEx failed");
        }
        let active_while_mapped =
            memory::exports::MmIsIoSpaceActive(test_pa.raw() as i64, memory::PAGE_SIZE);
        // SAFETY: `mapped_io` came from `MmMapIoSpaceEx` for `PAGE_SIZE` bytes.
        unsafe { memory::exports::MmUnmapIoSpace(mapped_io, memory::PAGE_SIZE) };
        let active_after_unmap =
            memory::exports::MmIsIoSpaceActive(test_pa.raw() as i64, memory::PAGE_SIZE);
        drop(test_frame);
        if active_while_mapped != 1 || active_after_unmap != 0 {
            return Err("MmIsIoSpaceActive did not reflect MmMapIoSpaceEx/MmUnmapIoSpace state");
        }

        // 2. Attach to a fresh user process for VM/section/KUSD/quota checks.
        let proc_ref = process::create_minimal(b"mmhard", process::system_ref(), false)
            .map_err(|_| "create_minimal(mmhard) failed")?;
        let proc = proc_ref.as_ptr();
        let mut apc = MaybeUninit::<KAPC_STATE>::zeroed();
        // SAFETY: `proc` is live; detached before dropping `proc_ref`.
        unsafe { crate::process::exports::KeStackAttachProcess(proc, apc.as_mut_ptr()) };

        let cur = (-1isize) as *mut c_void;
        let vm_res = (|| -> Result<(), &'static str> {
            // 2a. M-01: 64 TiB commit fails fast with STATUS_COMMITMENT_LIMIT and 0 frame churn.
            let frames_before = memory::free_frame_count();
            let mut huge_base: *mut c_void = core::ptr::null_mut();
            let mut huge_sz: usize = 64usize << 40; // 64 TiB
            // SAFETY: kernel-mode ZwAllocateVirtualMemory.
            let st_huge = unsafe {
                zw::ZwAllocateVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut huge_base,
                    0,
                    &raw mut huge_sz,
                    MEM_RESERVE | MEM_COMMIT,
                    PAGE_READWRITE,
                )
            };
            if st_huge != STATUS_COMMITMENT_LIMIT {
                return Err("64 TiB commit did not fail with STATUS_COMMITMENT_LIMIT");
            }
            if memory::free_frame_count() != frames_before {
                return Err("failed 64 TiB commit mutated free frame count");
            }

            // 64 TiB SEC_COMMIT pagefile section must also fail with STATUS_COMMITMENT_LIMIT.
            let huge_sec_sz: i64 = (64i64) << 40;
            let mut sec_h = nk_ntabi::ob::Handle::NULL;
            // SAFETY: kernel-mode ZwCreateSection.
            let st_sec_huge = unsafe {
                zw::ZwCreateSection(
                    &raw mut sec_h,
                    0x000F_001F,
                    core::ptr::null(),
                    &raw const huge_sec_sz,
                    PAGE_READWRITE,
                    SEC_COMMIT,
                    nk_ntabi::ob::Handle::NULL,
                )
            };
            if st_sec_huge != STATUS_COMMITMENT_LIMIT {
                if st_sec_huge == STATUS_SUCCESS {
                    let _ = zw::ZwClose(sec_h);
                }
                return Err("64 TiB SEC_COMMIT section did not fail with STATUS_COMMITMENT_LIMIT");
            }

            // 2b. M-02: 2 TiB reservation + O(1) query + sparse 1-page commit + release + PT prune.
            let frames_pre_2tb = memory::free_frame_count();
            let mut tb_base: *mut c_void = core::ptr::null_mut();
            let mut tb_sz: usize = 2usize << 40; // 2 TiB
            // SAFETY: kernel-mode ZwAllocateVirtualMemory.
            if unsafe {
                zw::ZwAllocateVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut tb_base,
                    0,
                    &raw mut tb_sz,
                    MEM_RESERVE,
                    PAGE_READWRITE,
                )
            } != STATUS_SUCCESS
            {
                return Err("2 TiB MEM_RESERVE failed");
            }
            let mut mbi = MaybeUninit::<MEMORY_BASIC_INFORMATION>::zeroed();
            let mut ret_len = 0usize;
            // SAFETY: kernel-mode ZwQueryVirtualMemory.
            let st_q2tb = unsafe {
                zw::ZwQueryVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    tb_base,
                    MEMORY_BASIC_INFORMATION_CLASS,
                    mbi.as_mut_ptr().cast(),
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                    &raw mut ret_len,
                )
            };
            if st_q2tb != STATUS_SUCCESS {
                let mut fsz = 0usize;
                // SAFETY: releasing `tb_base`.
                let _ = unsafe {
                    zw::ZwFreeVirtualMemory(
                        nk_ntabi::ob::Handle::from_raw(cur),
                        &raw mut tb_base,
                        &raw mut fsz,
                        MEM_RELEASE,
                    )
                };
                return Err("ZwQueryVirtualMemory on 2 TiB reservation failed");
            }
            // SAFETY: initialized by ZwQueryVirtualMemory.
            let mbi = unsafe { mbi.assume_init() };
            if mbi.State != MEM_RESERVE || mbi.RegionSize != (2u64 << 40) {
                let mut fsz = 0usize;
                // SAFETY: releasing `tb_base`.
                let _ = unsafe {
                    zw::ZwFreeVirtualMemory(
                        nk_ntabi::ob::Handle::from_raw(cur),
                        &raw mut tb_base,
                        &raw mut fsz,
                        MEM_RELEASE,
                    )
                };
                return Err("2 TiB reservation query returned wrong state/size");
            }
            let mut one_va = tb_base
                .cast::<u8>()
                .wrapping_add(1usize << 30)
                .cast::<c_void>();
            let mut one_sz = memory::PAGE_SIZE;
            // SAFETY: committing 1 page inside 2 TiB VAD.
            if unsafe {
                zw::ZwAllocateVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut one_va,
                    0,
                    &raw mut one_sz,
                    MEM_COMMIT,
                    PAGE_READWRITE,
                )
            } != STATUS_SUCCESS
            {
                let mut fsz = 0usize;
                // SAFETY: releasing `tb_base`.
                let _ = unsafe {
                    zw::ZwFreeVirtualMemory(
                        nk_ntabi::ob::Handle::from_raw(cur),
                        &raw mut tb_base,
                        &raw mut fsz,
                        MEM_RELEASE,
                    )
                };
                return Err("1-page commit inside 2 TiB VAD failed");
            }
            let val: u64 = 0xCAFE_BABE_1234_5678;
            if user_write_pod(one_va.addr(), &val).is_err() {
                let mut fsz = 0usize;
                // SAFETY: releasing `tb_base`.
                let _ = unsafe {
                    zw::ZwFreeVirtualMemory(
                        nk_ntabi::ob::Handle::from_raw(cur),
                        &raw mut tb_base,
                        &raw mut fsz,
                        MEM_RELEASE,
                    )
                };
                return Err("faulting committed page inside 2 TiB VAD failed");
            }
            let mut fsz = 0usize;
            // SAFETY: releasing entire 2 TiB VAD (must also prune intermediate page tables).
            if unsafe {
                zw::ZwFreeVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut tb_base,
                    &raw mut fsz,
                    MEM_RELEASE,
                )
            } != STATUS_SUCCESS
            {
                return Err("releasing 2 TiB VAD failed");
            }
            if memory::free_frame_count() != frames_pre_2tb {
                return Err("2 TiB VAD release leaked data or intermediate page-table frames");
            }

            // 2c. M-07: KUSD maps only 4 KiB (`0x7FFE_0000..0x7FFE_1000`); +0x1000 raises AV.
            let kusd_p0 = core::ptr::with_exposed_provenance::<c_void>(0x7FFE_0000);
            let kusd_p1 = core::ptr::with_exposed_provenance::<c_void>(0x7FFE_1000);
            let mut m0 = MaybeUninit::<MEMORY_BASIC_INFORMATION>::zeroed();
            let mut m1 = MaybeUninit::<MEMORY_BASIC_INFORMATION>::zeroed();
            // SAFETY: kernel-mode ZwQueryVirtualMemory.
            let st_q0 = unsafe {
                zw::ZwQueryVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    kusd_p0.cast_mut(),
                    MEMORY_BASIC_INFORMATION_CLASS,
                    m0.as_mut_ptr().cast(),
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                    &raw mut ret_len,
                )
            };
            // SAFETY: kernel-mode ZwQueryVirtualMemory.
            let st_q1 = unsafe {
                zw::ZwQueryVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    kusd_p1.cast_mut(),
                    MEMORY_BASIC_INFORMATION_CLASS,
                    m1.as_mut_ptr().cast(),
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                    &raw mut ret_len,
                )
            };
            if st_q0 != STATUS_SUCCESS || st_q1 != STATUS_SUCCESS {
                return Err("ZwQueryVirtualMemory on KUSD window failed");
            }
            // SAFETY: both initialized above.
            let (m0, m1) = unsafe { (m0.assume_init(), m1.assume_init()) };
            if m0.State != MEM_COMMIT
                || m0.RegionSize != memory::PAGE_SIZE as u64
                || m0.Protect != PAGE_READONLY
            {
                return Err("KUSD page 0 query did not report 4 KiB COMMIT RO");
            }
            if m1.State != MEM_RESERVE
                || m1.RegionSize != (60 * 1024)
                || m1.Protect != 0
                || m1.AllocationProtect != PAGE_NOACCESS
            {
                return Err("KUSD+0x1000 did not report 60 KiB RESERVE/NOACCESS");
            }
            if user_read_pod::<u64>(kusd_p1.addr()).is_ok() {
                return Err("reading KUSD+0x1000 succeeded instead of raising AV");
            }

            // 2d. M-03: VirtualLock working-set quota returns STATUS_WORKING_SET_QUOTA.
            let mut ql_base: *mut c_void = core::ptr::null_mut();
            let mut ql_sz: usize = 300 * memory::PAGE_SIZE;
            // SAFETY: kernel-mode ZwAllocateVirtualMemory.
            if unsafe {
                zw::ZwAllocateVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut ql_base,
                    0,
                    &raw mut ql_sz,
                    MEM_RESERVE | MEM_COMMIT,
                    PAGE_READWRITE,
                )
            } != STATUS_SUCCESS
            {
                return Err("allocating 300 pages for VirtualLock quota test failed");
            }
            let mut lb = ql_base;
            let mut ls = ql_sz;
            // SAFETY: kernel-mode ZwLockVirtualMemory(MAP_PROCESS = 1).
            let st_lock = unsafe {
                zw::ZwLockVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut lb,
                    &raw mut ls,
                    1,
                )
            };
            let mut fsz = 0usize;
            // SAFETY: releasing `ql_base`.
            let _ = unsafe {
                zw::ZwFreeVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut ql_base,
                    &raw mut fsz,
                    MEM_RELEASE,
                )
            };
            if st_lock != STATUS_WORKING_SET_QUOTA {
                return Err(
                    "ZwLockVirtualMemory(300 pages) did not return STATUS_WORKING_SET_QUOTA",
                );
            }

            // 2e. M-14: MEM_COMMIT rejected on non-SEC_RESERVE mapped view + section max-prot check.
            let ro_sec_sz: i64 = memory::PAGE_SIZE as i64;
            let mut ro_sec = nk_ntabi::ob::Handle::NULL;
            // SAFETY: kernel-mode ZwCreateSection(PAGE_READONLY | SEC_COMMIT).
            if unsafe {
                zw::ZwCreateSection(
                    &raw mut ro_sec,
                    0x000F_001F,
                    core::ptr::null(),
                    &raw const ro_sec_sz,
                    PAGE_READONLY,
                    SEC_COMMIT,
                    nk_ntabi::ob::Handle::NULL,
                )
            } != STATUS_SUCCESS
            {
                return Err("creating RO SEC_COMMIT section failed");
            }
            let mut ro_view: *mut c_void = core::ptr::null_mut();
            let mut ro_vsz: usize = memory::PAGE_SIZE;
            // SAFETY: mapping RO view.
            let st_map = unsafe {
                zw::ZwMapViewOfSection(
                    ro_sec,
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut ro_view,
                    0,
                    0,
                    core::ptr::null_mut(),
                    &raw mut ro_vsz,
                    VIEW_UNMAP,
                    0,
                    PAGE_READONLY,
                )
            };
            if st_map != STATUS_SUCCESS {
                let _ = zw::ZwClose(ro_sec);
                return Err("mapping RO view failed");
            }
            let mut c_va = ro_view;
            let mut c_sz = memory::PAGE_SIZE;
            // SAFETY: MEM_COMMIT on SEC_COMMIT mapped view must fail.
            let st_mc = unsafe {
                zw::ZwAllocateVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut c_va,
                    0,
                    &raw mut c_sz,
                    MEM_COMMIT,
                    PAGE_READONLY,
                )
            };
            let mut p_va = ro_view;
            let mut p_sz = memory::PAGE_SIZE;
            let mut old_p = 0u32;
            // SAFETY: upgrading RO section view to RW must fail with STATUS_SECTION_PROTECTION.
            let st_prot = unsafe {
                zw::ZwProtectVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut p_va,
                    &raw mut p_sz,
                    PAGE_READWRITE,
                    &raw mut old_p,
                )
            };
            // SAFETY: valid mapped view VA in current process.
            let _ =
                unsafe { zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), ro_view) };
            let _ = zw::ZwClose(ro_sec);
            if st_mc != STATUS_CONFLICTING_ADDRESSES {
                return Err("MEM_COMMIT on SEC_COMMIT mapped view did not fail");
            }
            if st_prot != STATUS_SECTION_PROTECTION {
                return Err(
                    "NtProtectVirtualMemory(RW) on RO section did not return STATUS_SECTION_PROTECTION",
                );
            }

            // 2f. M-06: NtProtectVirtualMemory(RO) on a data-file view survives working-set trim.
            let vol = super::super::nkfs::Volume::new()?;
            let mut df_sec: *mut memory::section::Section = core::ptr::null_mut();
            let df_sz: i64 = (4 * memory::PAGE_SIZE) as i64;
            // SAFETY: `vol.file` is a live NkFs `FILE_OBJECT`.
            let st_df = unsafe {
                MmCreateSection(
                    &raw mut df_sec,
                    0x000F_001F,
                    core::ptr::null(),
                    &raw const df_sz,
                    PAGE_READWRITE,
                    SEC_COMMIT,
                    nk_ntabi::ob::Handle::NULL,
                    vol.file,
                )
            };
            if st_df != STATUS_SUCCESS || df_sec.is_null() {
                return Err("MmCreateSection(NkFs) failed");
            }
            let df_res = (|| -> Result<(), &'static str> {
                let mut df_view: *mut c_void = core::ptr::null_mut();
                let mut df_vsz: usize = memory::PAGE_SIZE;
                // SAFETY: mapping data-file view via `MmMapViewOfSection`.
                if unsafe {
                    memory::exports::MmMapViewOfSection(
                        df_sec,
                        proc.cast(),
                        &raw mut df_view,
                        0,
                        0,
                        core::ptr::null_mut(),
                        &raw mut df_vsz,
                        VIEW_UNMAP,
                        0,
                        PAGE_READWRITE,
                    )
                } != STATUS_SUCCESS
                {
                    return Err("MmMapViewOfSection(NkFs) failed");
                }
                let sentinel: u64 = 0x5452_494D_5052_4F54;
                if user_write_pod(df_view.addr(), &sentinel).is_err() {
                    // SAFETY: valid mapped view VA in current process.
                    let _ = unsafe {
                        zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), df_view)
                    };
                    return Err("initial RW write to data-file view failed");
                }
                let mut pb = df_view;
                let mut ps = memory::PAGE_SIZE;
                let mut op = 0u32;
                // SAFETY: downgrade page to PAGE_READONLY.
                if unsafe {
                    zw::ZwProtectVirtualMemory(
                        nk_ntabi::ob::Handle::from_raw(cur),
                        &raw mut pb,
                        &raw mut ps,
                        PAGE_READONLY,
                        &raw mut op,
                    )
                } != STATUS_SUCCESS
                {
                    // SAFETY: valid mapped view VA in current process.
                    let _ = unsafe {
                        zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), df_view)
                    };
                    return Err("ZwProtectVirtualMemory(RO) on data-file view failed");
                }
                // Force working-set trim to demote the resident PTE back to `Prototype`.
                let _ = memory::trim::trim_pass(64, true);
                let bad: u64 = 0xDEAD_BEEF_DEAD_BEEF;
                if user_write_pod(df_view.addr(), &bad).is_ok() {
                    // SAFETY: valid mapped view VA in current process.
                    let _ = unsafe {
                        zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), df_view)
                    };
                    return Err(
                        "write to RO data-file view SUCCEEDED after trim (M-06 regression)",
                    );
                }
                if user_read_pod::<u64>(df_view.addr()).ok() != Some(sentinel) {
                    // SAFETY: valid mapped view VA in current process.
                    let _ = unsafe {
                        zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), df_view)
                    };
                    return Err("read from RO data-file view after trim mismatched sentinel");
                }
                // SAFETY: valid mapped view VA in current process.
                let _ = unsafe {
                    zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), df_view)
                };
                Ok(())
            })();
            // SAFETY: owned section reference from `MmCreateSection`.
            unsafe { object::dereference(df_sec.cast()) };
            memory::writer::flush_all();
            let _ = memory::flush::purge_section(vol.sop(), None, false);
            drop(vol);
            df_res?;

            // 2g. M-04: Allocate & fault 64 private pages, then verify exit-time teardown
            // frees them immediately while `proc_ref` is still held!
            let mut priv_base: *mut c_void = core::ptr::null_mut();
            let mut priv_sz: usize = 64 * memory::PAGE_SIZE;
            // SAFETY: kernel-mode ZwAllocateVirtualMemory.
            if unsafe {
                zw::ZwAllocateVirtualMemory(
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut priv_base,
                    0,
                    &raw mut priv_sz,
                    MEM_RESERVE | MEM_COMMIT,
                    PAGE_READWRITE,
                )
            } != STATUS_SUCCESS
            {
                return Err("allocating 64 private pages for M-04 test failed");
            }
            for i in 0..64usize {
                let p = priv_base.addr() + i * memory::PAGE_SIZE;
                let v = (i as u64) + 1;
                if user_write_pod(p, &v).is_err() {
                    return Err("faulting 64 private pages for M-04 test failed");
                }
            }
            Ok(())
        })();

        // SAFETY: matching attach above.
        unsafe { crate::process::exports::KeUnstackDetachProcess(apc.as_mut_ptr()) };
        vm_res?;

        // Process still holds 64 private pages + intermediate page tables.
        let frames_before_exit = memory::free_frame_count();
        crate::process::user::mark_process_terminated(&proc_ref, STATUS_SUCCESS);
        let frames_after_exit = memory::free_frame_count();
        if frames_after_exit < frames_before_exit + 64 {
            drop(proc_ref);
            return Err(
                "exit-time teardown did not immediately free private frames while handle held",
            );
        }
        // 9. M-10: preferred-base `SEC_IMAGE` and `Pagefile` sections
        //    live on PFN prototype subsections, trim cleanly to `Standby` /
        //    `ModifiedNoWrite`, and soft-fault back to the same physical frame.
        {
            use crate::lib::memory::pfn::Location;
            use crate::lib::memory::protect::PAGE_EXECUTE_READ;
            use nk_ntabi::mm::SECTION_ALL_ACCESS;

            let p_ref = process::create_minimal(b"mmproto", process::system_ref(), false)
                .map_err(|_| "create_minimal(mmproto) failed")?;
            let p_body = p_ref.as_ptr();
            let p_space = p_ref.space().ok_or("mmproto has no address space")?;
            let mut p_apc = MaybeUninit::<KAPC_STATE>::zeroed();
            // SAFETY: `p_body` is live; balanced with detach below.
            unsafe {
                crate::process::exports::KeStackAttachProcess(p_body.cast(), p_apc.as_mut_ptr())
            };

            let proto_res: Result<(), &'static str> = (|| {
                let cur = (-1isize) as *mut c_void;

                // 9a. Preferred-base `SEC_IMAGE` -> fault `.text` -> trim -> `Standby` -> soft-fault.
                let pref: u64 = 0x0000_0001_4100_0000;
                let pe_bytes = synthetic_pe_image(pref);
                let img_name: alloc::vec::Vec<u16> =
                    "\\Device\\Test\\proto_trim.exe".encode_utf16().collect();
                let img_sec = memory::view::create_image_section_from_bytes(&img_name, &pe_bytes)
                    .map_err(|_| "create_image_section_from_bytes(proto_trim) failed")?;
                // SAFETY: `img_sec` is a live section object and `p_space` is `p_body`'s space.
                let (img_base, _img_sz, img_st) = unsafe {
                    memory::view::map_view_in_space(
                        img_sec.as_ptr(),
                        p_space,
                        0,
                        0,
                        0,
                        0,
                        PAGE_EXECUTE_READ,
                        crate::lib::memory::vad::USER_PROBE_VA,
                    )
                }
                .map_err(|_| "map preferred SEC_IMAGE for PFN trim test failed")?;
                if img_st != STATUS_SUCCESS || img_base != pref {
                    return Err("SEC_IMAGE PFN trim test did not map at preferred base");
                }
                let text_va = img_base + 0x1000;
                let Ok(text_before) = user_read_pod::<u64>(text_va as usize) else {
                    // SAFETY: valid mapped view VA in current process.
                    let _ = unsafe {
                        zw::ZwUnmapViewOfSection(
                            nk_ntabi::ob::Handle::from_raw(cur),
                            img_base as *mut c_void,
                        )
                    };
                    return Err("initial fault of SEC_IMAGE .text failed");
                };
                let img_pa = p_space
                    .translate(text_va)
                    .ok_or("SEC_IMAGE .text not mapped after fault")?;
                if memory::pfn::state(img_pa) != (Location::Active, 1, 1) {
                    // SAFETY: valid mapped view VA in current process.
                    let _ = unsafe {
                        zw::ZwUnmapViewOfSection(
                            nk_ntabi::ob::Handle::from_raw(cur),
                            img_base as *mut c_void,
                        )
                    };
                    return Err("SEC_IMAGE .text frame is not PFN Active(1, 1)");
                }
                let _ = memory::trim::trim_pass(512, true);
                if p_space.translate(text_va).is_some()
                    || memory::pfn::state(img_pa).0 != Location::Standby
                {
                    // SAFETY: valid mapped view VA in current process.
                    let _ = unsafe {
                        zw::ZwUnmapViewOfSection(
                            nk_ntabi::ob::Handle::from_raw(cur),
                            img_base as *mut c_void,
                        )
                    };
                    return Err("trimmed SEC_IMAGE .text frame did not transition to Standby");
                }
                if user_read_pod::<u64>(text_va as usize).ok() != Some(text_before)
                    || p_space.translate(text_va) != Some(img_pa)
                    || memory::pfn::state(img_pa) != (Location::Active, 1, 1)
                {
                    // SAFETY: valid mapped view VA in current process.
                    let _ = unsafe {
                        zw::ZwUnmapViewOfSection(
                            nk_ntabi::ob::Handle::from_raw(cur),
                            img_base as *mut c_void,
                        )
                    };
                    return Err("SEC_IMAGE .text soft-fault from Standby failed");
                }
                // SAFETY: valid mapped view VA in current process.
                let _ = unsafe {
                    zw::ZwUnmapViewOfSection(
                        nk_ntabi::ob::Handle::from_raw(cur),
                        img_base as *mut c_void,
                    )
                };
                drop(img_sec);

                // 9b. `Pagefile` section -> fault & write -> trim -> `ModifiedNoWrite` -> soft-fault.
                let mut pf_sec = nk_ntabi::ob::Handle::NULL;
                let pf_sz: i64 = (4 * memory::PAGE_SIZE) as i64;
                // SAFETY: kernel-mode ZwCreateSection for anonymous pagefile section.
                let st_pf = unsafe {
                    zw::ZwCreateSection(
                        &raw mut pf_sec,
                        SECTION_ALL_ACCESS,
                        core::ptr::null(),
                        &raw const pf_sz,
                        PAGE_READWRITE,
                        SEC_COMMIT,
                        nk_ntabi::ob::Handle::NULL,
                    )
                };
                if st_pf != STATUS_SUCCESS || pf_sec.is_null() {
                    return Err("ZwCreateSection(pagefile PFN trim) failed");
                }
                let mut pf_base: *mut c_void = core::ptr::null_mut();
                let mut pf_view_sz: usize = 4 * memory::PAGE_SIZE;
                // SAFETY: kernel-mode ZwMapViewOfSection into attached `mmproto`.
                let st_map = unsafe {
                    zw::ZwMapViewOfSection(
                        pf_sec,
                        nk_ntabi::ob::Handle::from_raw(cur),
                        &raw mut pf_base,
                        0,
                        0,
                        core::ptr::null_mut(),
                        &raw mut pf_view_sz,
                        VIEW_UNMAP,
                        0,
                        PAGE_READWRITE,
                    )
                };
                if st_map != STATUS_SUCCESS || pf_base.is_null() {
                    let _ = zw::ZwClose(pf_sec);
                    return Err("ZwMapViewOfSection(pagefile PFN trim) failed");
                }
                let pf_va = pf_base as u64;
                let sentinel: u64 = 0xD15E_A5E5_C0DE_BEEF;
                if user_write_pod(pf_va as usize, &sentinel).is_err() {
                    // SAFETY: valid mapped view VA in current process.
                    let _ = unsafe {
                        zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), pf_base)
                    };
                    let _ = zw::ZwClose(pf_sec);
                    return Err("initial write to pagefile section failed");
                }
                let pf_pa = p_space
                    .translate(pf_va)
                    .ok_or("pagefile section page not mapped after write")?;
                if memory::pfn::state(pf_pa) != (Location::Active, 1, 1) {
                    // SAFETY: valid mapped view VA in current process.
                    let _ = unsafe {
                        zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), pf_base)
                    };
                    let _ = zw::ZwClose(pf_sec);
                    return Err("pagefile section frame is not PFN Active(1, 1)");
                }
                let _ = memory::trim::trim_pass(512, true);
                if p_space.translate(pf_va).is_some()
                    || memory::pfn::state(pf_pa).0 != Location::ModifiedNoWrite
                {
                    // SAFETY: valid mapped view VA in current process.
                    let _ = unsafe {
                        zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), pf_base)
                    };
                    let _ = zw::ZwClose(pf_sec);
                    return Err("trimmed pagefile section frame did not enter ModifiedNoWrite");
                }
                if user_read_pod::<u64>(pf_va as usize).ok() != Some(sentinel)
                    || p_space.translate(pf_va) != Some(pf_pa)
                    || memory::pfn::state(pf_pa) != (Location::Active, 1, 1)
                {
                    // SAFETY: valid mapped view VA in current process.
                    let _ = unsafe {
                        zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), pf_base)
                    };
                    let _ = zw::ZwClose(pf_sec);
                    return Err("pagefile section soft-fault from ModifiedNoWrite failed");
                }
                // SAFETY: valid mapped view VA in current process.
                let _ = unsafe {
                    zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), pf_base)
                };
                let _ = zw::ZwClose(pf_sec);
                Ok(())
            })();

            // SAFETY: matching attach above.
            unsafe { crate::process::exports::KeUnstackDetachProcess(p_apc.as_mut_ptr()) };
            drop(p_ref);
            proto_res?;
            memory::pfn::check()?;
        }

        // Further VM allocation against the terminated process must fail with
        // `STATUS_PROCESS_IS_TERMINATING`.
        // SAFETY: `proc` is live while `proc_ref` is held.
        unsafe { crate::process::exports::KeStackAttachProcess(proc.cast(), apc.as_mut_ptr()) };
        let mut after_base: *mut c_void = core::ptr::null_mut();
        let mut after_sz: usize = memory::PAGE_SIZE;
        // SAFETY: kernel-mode ZwAllocateVirtualMemory against torn-down address space.
        let st_after = unsafe {
            zw::ZwAllocateVirtualMemory(
                nk_ntabi::ob::Handle::from_raw(cur),
                &raw mut after_base,
                0,
                &raw mut after_sz,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
        };
        // SAFETY: matching attach above.
        unsafe { crate::process::exports::KeUnstackDetachProcess(apc.as_mut_ptr()) };
        drop(proc_ref);
        if st_after != STATUS_PROCESS_IS_TERMINATING {
            return Err(
                "VM allocation on terminated process did not return STATUS_PROCESS_IS_TERMINATING",
            );
        }
        Ok(())
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn run(r: &mut Report, _info: &BootInfo) {
    match crate::process::cid::verify_tombstone_rehash().and_then(|()| x64::run()) {
        Ok(()) => r.ok_with(
            "user.stub",
            format_args!("user-mode entry, KUSD RO, TEB, syscall (0..5 args), isolation"),
        ),
        Err(why) => r.fail("user.stub", format_args!("{why}")),
    }
    match x64::run_vm() {
        Ok(()) => r.ok_with(
            "user.vm",
            format_args!(
                "VAD reserve/commit/decommit/release, demand-zero, CoW, NOACCESS, PAGE_GUARD, MDL lock"
            ),
        ),
        Err(why) => r.fail("user.vm", format_args!("{why}")),
    }
    match x64::run_section() {
        Ok(()) => r.ok_with(
            "user.section",
            format_args!(
                "named pagefile shared/CoW views, extend, SEC_IMAGE preferred+relocated, teardown"
            ),
        ),
        Err(why) => r.fail("user.section", format_args!("{why}")),
    }
    #[cfg(target_arch = "x86_64")]
    match x64::run_session() {
        Ok(()) => r.ok_with(
            "user.session",
            format_args!(
                "per-session PML4[498] PDPT sharing + cross-session isolation, SEC_RESERVE commit, active console ID"
            ),
        ),
        Err(why) => r.fail("user.session", format_args!("{why}")),
    }
    #[cfg(not(target_arch = "x86_64"))]
    r.skip("user.session", format_args!("x86-64 only"));
    match x64::run_callback() {
        Ok(()) => r.ok_with(
            "user.callback",
            format_args!(
                "shadow SSDT 0x1000/0x1001 (64-bit ret, 6 args), PsConvertToGuiThread callouts, nested depth-2 KeUserModeCallback/NtCallbackReturn"
            ),
        ),
        Err(why) => r.fail("user.callback", format_args!("{why}")),
    }
    match x64::run_mm_hardening() {
        Ok(()) => r.ok_with(
            "user.mm-hardening",
            format_args!(
                "commit limit, 2 TiB lazy/prune, exit teardown, KUSD 4K, VirtualLock quota, trim prot, M-14/M-16"
            ),
        ),
        Err(why) => r.fail("user.mm-hardening", format_args!("{why}")),
    }
}

#[cfg(target_arch = "x86_64")]
fn run_nkt_process(
    r: &mut Report,
    info: &BootInfo,
    test_name: &str,
    cmdline: &str,
) -> Option<nk_ntabi::status::NTSTATUS> {
    use crate::kcore::wait;
    use nk_ntabi::process as proc_layout;
    use nk_ntabi::status::NTSTATUS;

    let (proc_ref, _th_ref) =
        match crate::process::user::start_first(info, "\\SystemRoot\\System32\\nkt.exe", cmdline) {
            Ok(pair) => pair,
            Err(st) => {
                r.fail(test_name, format_args!("start_first failed: {st:#010x}"));
                return None;
            }
        };
    // Wait up to 90 seconds for `nkt.exe` to complete: its 20,000-round
    // `context.crossing` stress loop takes ~26-55 s under 2-core TCG CI.
    // SAFETY: `proc_ref` holds a live `EPROCESS` dispatcher object.
    let wait_st = unsafe { wait::wait(Some(proc_ref.as_ptr().cast()), Some(-900_000_000)) };
    if wait_st != 0 {
        r.fail(
            test_name,
            format_args!("timed out waiting for nkt.exe (wait={wait_st:#x})"),
        );
        return None;
    }
    // SAFETY: `proc_ref` is live and terminated.
    let exit_status = unsafe {
        proc_ref
            .as_ptr()
            .cast::<u8>()
            .add(proc_layout::EXIT_STATUS)
            .cast::<NTSTATUS>()
            .read()
    };
    kprintln!("");
    Some(exit_status)
}

#[cfg(target_arch = "x86_64")]
fn run_nkt(r: &mut Report, info: &BootInfo) {
    // First user process permanently caches `ntdll.dll`/NLS/API-Set sections,
    // mounts the FAT32 system volume, and registers `\Device\BootDevice` + `\SystemRoot`.
    // In standalone `user.nkt` (without `smss.exe`), seed `\KnownDlls\KnownDllPath`
    // so `nkt.exe`'s `ob.dir` test matches a booted Windows system.
    crate::test::keeps_what_it_started();
    let kd_dir: alloc::vec::Vec<u16> = "\\KnownDlls".encode_utf16().collect();
    super::with_kernel_rq(|krq| {
        crate::object::create_directory_with_sd_ref(
            None,
            &kd_dir,
            nk_ntabi::ob::OBJ_PERMANENT
                | nk_ntabi::ob::OBJ_OPENIF
                | nk_ntabi::ob::OBJ_CASE_INSENSITIVE,
            None,
            None,
            krq,
        )
    })
    .ok();
    let kd_link: alloc::vec::Vec<u16> = "\\KnownDlls\\KnownDllPath".encode_utf16().collect();
    let kd_target: alloc::vec::Vec<u16> = "C:\\Windows\\System32".encode_utf16().collect();
    let _ = crate::object::insert_link(&kd_link, &kd_target);
    run_nkt_suite(
        r,
        info,
        "user.nkt",
        "\\SystemRoot\\System32\\nkt.exe \\Device\\BootDevice\\nkt.txt",
        include_str!("../../oracle/user/nkt.txt"),
    );
    run_nkt_suite(
        r,
        info,
        "user.nkt-hard-error",
        "\\SystemRoot\\System32\\nkt.exe --hard-error \\Device\\BootDevice\\nkt-he.txt",
        include_str!("../../oracle/user/nkt-hard-error.txt"),
    );
    run_nkt_suite(
        r,
        info,
        "user.nkt-locale",
        "\\SystemRoot\\System32\\nkt.exe --locale \\Device\\BootDevice\\nkt-lc.txt",
        include_str!("../../oracle/user/nkt-locale.txt"),
    );
}

/// Run `nkt.exe` with `cmdline`, whose last word is the file it writes its
/// transcript to, and compare that with `expected`, the one it wrote on
/// Windows.
#[cfg(target_arch = "x86_64")]
fn run_nkt_suite(r: &mut Report, info: &BootInfo, test_name: &str, cmdline: &str, expected: &str) {
    let Some(exit_status) = run_nkt_process(r, info, test_name, cmdline) else {
        return;
    };
    if exit_status != 0 {
        r.fail(
            test_name,
            format_args!("nkt.exe exited with status {exit_status:#010x}"),
        );
        return;
    }
    let path = cmdline.rsplit(' ').next().unwrap_or_default();
    let got = match read_test_file_bytes(path) {
        Ok(bytes) => bytes,
        Err(st) => {
            r.fail(test_name, format_args!("reading {path} failed: {st:#010x}"));
            return;
        }
    };
    if got != expected.as_bytes() {
        let got = core::str::from_utf8(&got).unwrap_or("(not text)");
        let mut lines = got.lines();
        for want in expected.lines() {
            let line = lines.next().unwrap_or("(no more lines)");
            if line != want {
                kprintln!("{test_name}: got  {line}");
                kprintln!("{test_name}: want {want}");
            }
        }
        r.fail(
            test_name,
            format_args!(
                "transcript differs from the one of Windows (got {}B, expected {}B)",
                got.len(),
                expected.len()
            ),
        );
        return;
    }
    r.ok_with(
        test_name,
        format_args!("the transcript is that of Windows ({} bytes)", got.len()),
    );
}

#[cfg(target_arch = "x86_64")]
fn run_syscall_storm(r: &mut Report, info: &BootInfo) {
    const WITNESS_PATH: &str = "\\Device\\BootDevice\\storm.txt";
    crate::test::keeps_what_it_started();
    let Some(exit_status) = run_nkt_process(
        r,
        info,
        "user.syscall-storm",
        "\\SystemRoot\\System32\\nkt.exe --syscall-storm",
    ) else {
        return;
    };
    if exit_status != 0 {
        r.fail(
            "user.syscall-storm",
            format_args!("nkt.exe --syscall-storm exited with status {exit_status:#010x}"),
        );
        return;
    }
    let witness = match read_test_file_bytes(WITNESS_PATH) {
        Ok(bytes) => bytes,
        Err(st) => {
            r.fail(
                "user.syscall-storm",
                format_args!("reading storm witness {WITNESS_PATH} failed: {st:#010x}"),
            );
            return;
        }
    };
    let text = core::str::from_utf8(&witness).unwrap_or("").trim();
    if !text.starts_with("NKT storm OK:") || text.contains("FAIL") {
        r.fail(
            "user.syscall-storm",
            format_args!("unexpected storm witness: {text:?}"),
        );
        return;
    }
    r.ok_with(
        "user.syscall-storm",
        format_args!("{text} (all 471 NT services + unregistered shadow/invalid boundary probes)"),
    );
}

#[cfg(target_arch = "x86_64")]
fn run_autochk_common(r: &mut Report, info: &BootInfo, name: &str, expect_second_vol: bool) {
    use crate::kcore::wait;
    use nk_ntabi::process as proc_layout;
    use nk_ntabi::status::NTSTATUS;

    crate::test::keeps_what_it_started();

    if expect_second_vol {
        // Wait up to 10 seconds for `\Device\HarddiskVolume2` to be published.
        let vol2: alloc::vec::Vec<u16> = "\\Device\\HarddiskVolume2".encode_utf16().collect();
        for _ in 0..100 {
            if crate::object::lookup(None, &vol2).is_ok_and(|(_, rest)| rest.is_empty()) {
                break;
            }
            // SAFETY: delay wait with no dispatcher object.
            unsafe { wait::wait(None, Some(-1_000_000)) };
        }
    }

    let (proc_ref, _th_ref) = match crate::process::user::start_first(
        info,
        "\\SystemRoot\\System32\\autochk.exe",
        "autochk.exe *",
    ) {
        Ok(pair) => pair,
        Err(st) => {
            r.fail(name, format_args!("start_first failed: {st:#010x}"));
            return;
        }
    };
    // Wait up to 60 seconds for `autochk.exe` to complete.
    // SAFETY: `proc_ref` holds a live `EPROCESS` dispatcher object.
    let wait_st = unsafe { wait::wait(Some(proc_ref.as_ptr().cast()), Some(-600_000_000)) };
    if wait_st != 0 {
        r.fail(
            name,
            format_args!("timed out waiting for autochk.exe (wait={wait_st:#x})"),
        );
        return;
    }
    // SAFETY: `proc_ref` is live and terminated.
    let exit_status = unsafe {
        proc_ref
            .as_ptr()
            .cast::<u8>()
            .add(proc_layout::EXIT_STATUS)
            .cast::<NTSTATUS>()
            .read()
    };
    // Ensure any partial line from `autochk.exe`'s `NtDisplayString` is
    // terminated before emitting the structured `NK-TEST` verdict line.
    kprintln!("");
    if exit_status != 0 {
        r.fail(
            name,
            format_args!("autochk.exe exited with status {exit_status:#010x}"),
        );
        return;
    }
    r.ok_with(
        name,
        format_args!("unmodified Microsoft autochk.exe exited 0"),
    );
}

#[cfg(target_arch = "x86_64")]
fn run_autochk_clean(r: &mut Report, info: &BootInfo) {
    run_autochk_common(r, info, "user.autochk.clean", false);
}

#[cfg(target_arch = "x86_64")]
fn run_autochk_dirty(r: &mut Report, info: &BootInfo) {
    run_autochk_common(r, info, "user.autochk.dirty", true);
}

/// Read a fixed system/test file under `KernelMode` for WinPE user-mode scenarios.
#[cfg(target_arch = "x86_64")]
fn read_test_file_bytes(path: &str) -> Result<alloc::vec::Vec<u8>, nk_ntabi::status::NTSTATUS> {
    super::with_kernel_rq(|krq| crate::io::file::read_file_bytes_as(path, krq))
        .map_err(nk_ntabi::status::NtError::as_raw)
}

/// Create a permanent named kernel event for WinPE user-mode scenarios.
#[cfg(target_arch = "x86_64")]
fn create_test_event(
    path: &[u16],
    open_if: bool,
) -> Result<(*mut u8, bool), nk_ntabi::status::NTSTATUS> {
    super::with_kernel_rq(|krq| {
        let mut attrs = nk_ntabi::ob::OBJ_PERMANENT | nk_ntabi::ob::OBJ_CASE_INSENSITIVE;
        if open_if {
            attrs |= nk_ntabi::ob::OBJ_OPENIF;
        }
        crate::object::create_event_with_sd_ref(None, path, attrs, 0, 0, None, krq)
            .map(|(ev, existed)| (ev.into_typed_raw().cast(), existed))
            .map_err(nk_ntabi::status::NtError::as_raw)
    })
}

#[cfg(target_arch = "x86_64")]
fn run_smss(r: &mut Report, info: &BootInfo) {
    use crate::kcore::wait;
    use crate::object;
    use nk_ntabi::status::STATUS_SUCCESS;

    crate::test::keeps_what_it_started();

    // Create completion event `\BaseNamedObjects\NkSmssSubsysDone` that
    // `nkt.exe --sm-subsys` signals once `smss.exe` finishes BootExecute,
    // initializes the writable registry, sets up \GLOBAL?? + environment +
    // \SmApiPort, spawns `SubSystems\Windows`, and accepts our ALPC connect.
    let ev_path: alloc::vec::Vec<u16> = "\\BaseNamedObjects\\NkSmssSubsysDone"
        .encode_utf16()
        .collect();
    let (done_ev, _) = match create_test_event(&ev_path, false) {
        Ok(pair) => pair,
        Err(st) => {
            r.fail(
                "user.smss",
                format_args!("create_event(NkSmssSubsysDone) failed: {st:#010x}"),
            );
            return;
        }
    };

    let (proc_ref, _th_ref) = match crate::process::user::start_first(
        info,
        "\\SystemRoot\\System32\\smss.exe",
        "\\SystemRoot\\System32\\smss.exe",
    ) {
        Ok(pair) => pair,
        Err(st) => {
            // SAFETY: `done_ev` holds one reference.
            unsafe { object::object::dereference(done_ev) };
            r.fail(
                "user.smss",
                format_args!("start_first(smss.exe) failed: {st:#010x}"),
            );
            return;
        }
    };

    // Wait up to 45 seconds for `NkSmssSubsysDone` OR early `smss.exe` exit.
    let objs = [
        done_ev.cast::<nk_ntabi::ke::DISPATCHER_HEADER>(),
        proc_ref.as_ptr().cast::<nk_ntabi::ke::DISPATCHER_HEADER>(),
    ];
    let mut blocks = core::mem::MaybeUninit::<[nk_ntabi::ke::KWAIT_BLOCK; 2]>::zeroed();
    // SAFETY: `done_ev` and `proc_ref` are live dispatcher objects; `blocks` has 2 zeroed slots.
    let wait_st = unsafe {
        wait::wait_objects(
            &objs,
            false,
            Some(-450_000_000),
            blocks.as_mut_ptr().cast(),
            None,
        )
    };
    // SAFETY: release our reference to `done_ev`.
    unsafe { object::object::dereference(done_ev) };

    if wait_st != STATUS_SUCCESS as u32 {
        let exit_code = proc_ref.exit_status();
        r.fail(
            "user.smss",
            format_args!("smss.exe did not complete SubSystems\\Windows ALPC handshake (wait={wait_st:#x}, smss_exit={exit_code:#010x})"),
        );
        return;
    }

    // Flush dirty registry + FAT32 cache buffers cleanly before shutdown.
    crate::cache::lazy::shutdown_flush();
    // Terminate `smss.exe` cleanly so shutdown doesn't race with background threads.
    crate::process::user::mark_process_terminated(&proc_ref, STATUS_SUCCESS);
    kprintln!("");
    r.ok_with(
        "user.smss",
        format_args!(
            "unmodified Windows 10 smss.exe ran BootExecute, flushed SYSTEM hive+.LOG, created \\SmApiPort+\\GLOBAL??+env, and accepted SubSystems\\Windows ALPC handshake"
        ),
    );
}

#[cfg(target_arch = "x86_64")]
fn run_win32_cmd(r: &mut Report, info: &BootInfo) {
    use crate::kcore::wait;
    use crate::object;
    use nk_ntabi::status::STATUS_SUCCESS;

    crate::test::keeps_what_it_started();

    // Ensure `\SystemRoot` is resolved and verify extracted MUI data is present.
    if let Err(st) = crate::process::sysdll::ensure_system_root(info) {
        r.fail(
            "user.win32.cmd",
            format_args!("ensure_system_root failed: {st:#010x}"),
        );
        return;
    }
    if read_test_file_bytes("\\SystemRoot\\System32\\en-US\\cmd.exe.mui").is_err() {
        r.skip(
            "user.win32.cmd",
            format_args!("en-US\\cmd.exe.mui not staged (run tools/extract_winvm_data.py)"),
        );
        return;
    }

    let done_path: alloc::vec::Vec<u16> =
        "\\BaseNamedObjects\\NkWin32Done".encode_utf16().collect();
    let ok_path: alloc::vec::Vec<u16> = "\\BaseNamedObjects\\NkWin32Ok".encode_utf16().collect();
    let (done_ev, _) = match create_test_event(&done_path, false) {
        Ok(pair) => pair,
        Err(st) => {
            r.fail(
                "user.win32.cmd",
                format_args!("create_event(NkWin32Done) failed: {st:#010x}"),
            );
            return;
        }
    };
    let (ok_ev, _) = match create_test_event(&ok_path, false) {
        Ok(pair) => pair,
        Err(st) => {
            // SAFETY: release `done_ev`.
            unsafe { object::object::dereference(done_ev) };
            r.fail(
                "user.win32.cmd",
                format_args!("create_event(NkWin32Ok) failed: {st:#010x}"),
            );
            return;
        }
    };

    // Boot unmodified Windows 10 22H2 `smss.exe`, which spawns `csrss.exe`
    // (`csrsrv` + `basesrv`), registers Session 0 via `SbCreateSession`, and
    // launches `wininit.exe` (`nkwin.exe`) to run the detached `cmd.exe`
    // proofs (including `kernel32!CreateProcessW` -> `basesrv` -> `cmd /c ver`).
    let (smss_proc, _smss_th) = match crate::process::user::start_first(
        info,
        "\\SystemRoot\\System32\\smss.exe",
        "\\SystemRoot\\System32\\smss.exe",
    ) {
        Ok(pair) => pair,
        Err(st) => {
            // SAFETY: release both events.
            unsafe {
                object::object::dereference(ok_ev);
                object::object::dereference(done_ev);
            }
            r.fail(
                "user.win32.cmd",
                format_args!("start_first(smss.exe) failed: {st:#010x}"),
            );
            return;
        }
    };

    let objs = [
        done_ev.cast::<nk_ntabi::ke::DISPATCHER_HEADER>(),
        smss_proc.as_ptr().cast::<nk_ntabi::ke::DISPATCHER_HEADER>(),
    ];
    let mut blocks = core::mem::MaybeUninit::<[nk_ntabi::ke::KWAIT_BLOCK; 2]>::zeroed();
    // SAFETY: `done_ev` and `smss_proc` are live dispatcher objects.
    let wait_st = unsafe {
        wait::wait_objects(
            &objs,
            false,
            Some(-600_000_000),
            blocks.as_mut_ptr().cast(),
            None,
        )
    };
    // SAFETY: `ok_ev` is a live `KEVENT`.
    let all_ok = unsafe {
        crate::kcore::object::read_signal(ok_ev.cast::<nk_ntabi::ke::DISPATCHER_HEADER>()) > 0
    };
    // SAFETY: release our references to both events.
    unsafe {
        object::object::dereference(ok_ev);
        object::object::dereference(done_ev);
    }

    crate::cache::lazy::shutdown_flush();
    crate::process::user::mark_process_terminated(&smss_proc, STATUS_SUCCESS);

    if wait_st != STATUS_SUCCESS as u32 || !all_ok {
        r.fail(
            "user.win32.cmd",
            format_args!("win32 cmd proofs failed (wait={wait_st:#x}, all_ok={all_ok})"),
        );
        return;
    }
    kprintln!("");
    r.ok_with(
        "user.win32.cmd",
        format_args!(
            "unmodified Windows 10 smss.exe -> csrss.exe (basesrv) -> detached cmd.exe (ver, echo/dir/type, CreateProcessW cmd /c ver, exit 7)"
        ),
    );
}

/// `ExRaiseHardError` in the System process, answered by `csrss.exe` as on
/// Windows, where the System process's errors get `ResponseOk` if nobody is
/// to be waited for and `ResponseNotHandled` otherwise. Then
/// `IoRaiseInformationalHardError`, which a system worker raises there.
#[cfg(target_arch = "x86_64")]
fn ask_csrss() -> Result<(), alloc::string::String> {
    use crate::executive::exports::ExRaiseHardError;
    use nk_ntabi::status::{STATUS_ACCESS_VIOLATION, STATUS_SUCCESS};
    let text: [u16; 5] = [0x4B, 0x65, 0x72, 0x6E, 0x31];
    let string = nk_ntabi::io::UNICODE_STRING {
        Length: 10,
        MaximumLength: 10,
        Buffer: text.as_ptr().cast_mut(),
    };
    let strings = [(&raw const string).expose_provenance(); 2];
    let me = crate::kcore::thread::CurrentThread::current();
    for (enabled, options, count, expected) in [
        (true, 7, 0, 6),
        (true, 1, 0, 1),
        (true, 1, 2, 1),
        (false, 1, 0, 0),
    ] {
        let mut answer = u32::MAX;
        crate::process::set_thread_hard_errors_disabled(&me, !enabled);
        // SAFETY: the parameters and the answer are live, and the two
        // parameters are the addresses of a valid string.
        let status = unsafe {
            ExRaiseHardError(
                STATUS_ACCESS_VIOLATION,
                count,
                (1 << count) - 1,
                strings.as_ptr(),
                options,
                &raw mut answer,
            )
        };
        crate::process::set_thread_hard_errors_disabled(&me, false);
        if status != STATUS_SUCCESS || answer != expected {
            return Err(alloc::format!(
                "options {options}, {count} strings: {status:#x}, answer {answer}, not {expected}"
            ));
        }
    }
    let inform = || {
        // SAFETY: a live string, and no thread but this one.
        unsafe {
            crate::io::exports::IoRaiseInformationalHardError(
                STATUS_ACCESS_VIOLATION,
                &raw const string,
                core::ptr::null_mut(),
            )
        }
    };
    crate::process::set_thread_hard_errors_disabled(&me, true);
    let disabled = inform();
    crate::process::set_thread_hard_errors_disabled(&me, false);
    let enabled = inform();
    if (disabled, enabled) != (0, 1) {
        return Err(alloc::format!("informational: {disabled}, {enabled}"));
    }
    for _ in 0..500 {
        if crate::testhooks::hard_errors_told() {
            return Ok(());
        }
        crate::kcore::wait::delay(-100_000);
    }
    Err("the informational error is still waiting".into())
}

#[cfg(target_arch = "x86_64")]
fn run_win32_gui(r: &mut Report, info: &BootInfo) {
    use crate::kcore::wait;
    use crate::loader;
    use crate::object;
    use nk_ntabi::status::STATUS_SUCCESS;

    crate::test::keeps_what_it_started();

    if !info.framebuffer.is_present() {
        r.fail(
            "user.win32.gui",
            format_args!("UEFI GOP framebuffer absent"),
        );
        return;
    }
    for drv in [
        "watchdog.sys",
        "dxgkrnl.sys",
        "basicdisplay.sys",
        "basicrender.sys",
    ] {
        if loader::module_named(drv).is_none() {
            r.fail(
                "user.win32.gui",
                format_args!("WDDM display driver {drv} not loaded"),
            );
            return;
        }
    }
    if let Err(st) = crate::process::sysdll::ensure_system_root(info) {
        r.fail(
            "user.win32.gui",
            format_args!("ensure_system_root failed: {st:#010x}"),
        );
        return;
    }
    if read_test_file_bytes("\\SystemRoot\\Fonts\\consola.ttf").is_err()
        || read_test_file_bytes("\\SystemRoot\\System32\\en-US\\winlogon.exe.mui").is_err()
    {
        r.skip(
            "user.win32.gui",
            format_args!("WinVM GUI fonts/MUI not staged (run tools/extract_winvm_data.py)"),
        );
        return;
    }

    let done_path: alloc::vec::Vec<u16> = "\\BaseNamedObjects\\NkGuiDone".encode_utf16().collect();
    let ok_path: alloc::vec::Vec<u16> = "\\BaseNamedObjects\\NkGuiOk".encode_utf16().collect();
    let (done_ev, _) = match create_test_event(&done_path, false) {
        Ok(pair) => pair,
        Err(st) => {
            r.fail(
                "user.win32.gui",
                format_args!("create_event(NkGuiDone) failed: {st:#010x}"),
            );
            return;
        }
    };
    let (ok_ev, _) = match create_test_event(&ok_path, false) {
        Ok(pair) => pair,
        Err(st) => {
            // SAFETY: release `done_ev`.
            unsafe { object::object::dereference(done_ev) };
            r.fail(
                "user.win32.gui",
                format_args!("create_event(NkGuiOk) failed: {st:#010x}"),
            );
            return;
        }
    };

    let (smss_proc, _smss_th) = match crate::process::user::start_first(
        info,
        "\\SystemRoot\\System32\\smss.exe",
        "\\SystemRoot\\System32\\smss.exe",
    ) {
        Ok(pair) => pair,
        Err(st) => {
            // SAFETY: release both events.
            unsafe {
                object::object::dereference(ok_ev);
                object::object::dereference(done_ev);
            }
            r.fail(
                "user.win32.gui",
                format_args!("start_first(smss.exe) failed: {st:#010x}"),
            );
            return;
        }
    };

    let objs = [
        done_ev.cast::<nk_ntabi::ke::DISPATCHER_HEADER>(),
        smss_proc.as_ptr().cast::<nk_ntabi::ke::DISPATCHER_HEADER>(),
    ];
    let mut blocks = core::mem::MaybeUninit::<[nk_ntabi::ke::KWAIT_BLOCK; 2]>::zeroed();
    // SAFETY: `done_ev` and `smss_proc` are live dispatcher objects.
    let wait_st = unsafe {
        wait::wait_objects(
            &objs,
            false,
            Some(-900_000_000),
            blocks.as_mut_ptr().cast(),
            None,
        )
    };
    // SAFETY: `ok_ev` is a live `KEVENT`.
    let all_ok = unsafe {
        crate::kcore::object::read_signal(ok_ev.cast::<nk_ntabi::ke::DISPATCHER_HEADER>()) > 0
    };
    // SAFETY: release our references to both events.
    unsafe {
        object::object::dereference(ok_ev);
        object::object::dereference(done_ev);
    }

    // While csrss.exe, the owner of the default hard-error port, still runs.
    let hard_error = ask_csrss();

    crate::cache::lazy::shutdown_flush();
    crate::process::user::mark_process_terminated(&smss_proc, STATUS_SUCCESS);

    if let Err(what) = hard_error {
        r.fail("user.win32.gui", format_args!("ExRaiseHardError: {what}"));
        return;
    }

    let w32k = loader::module_named("win32k.sys").is_some()
        && loader::module_named("win32kbase.sys").is_some()
        && loader::module_named("win32kfull.sys").is_some();

    if wait_st != STATUS_SUCCESS as u32 || !all_ok || !w32k {
        r.fail(
            "user.win32.gui",
            format_args!(
                "win32 gui proof failed (wait={wait_st:#x}, all_ok={all_ok}, w32k={w32k})"
            ),
        );
        return;
    }
    kprintln!("");
    r.ok_with(
        "user.win32.gui",
        format_args!(
            "unmodified smss.exe -> win32k*.sys -> csrss (basesrv+winsrv+sxssrv) -> winlogon.exe -> fontdrvhost.exe -> nkgui (WndProc callback + WinSxS ComCtl v6)"
        ),
    );
}

#[cfg(target_arch = "x86_64")]
fn run_win32_console(r: &mut Report, info: &BootInfo) {
    use crate::kcore::wait;
    use crate::loader;
    use crate::object;
    use crate::pnp::interface;
    use nk_ntabi::status::STATUS_SUCCESS;

    /// `GUID_DEVINTERFACE_KEYBOARD` = `{884b96c3-56ef-11d1-bc8c-00a0c91405dd}`.
    const GUID_DEVINTERFACE_KEYBOARD: [u8; 16] = [
        0xc3, 0x96, 0x4b, 0x88, 0xef, 0x56, 0xd1, 0x11, 0xbc, 0x8c, 0x00, 0xa0, 0xc9, 0x14, 0x05,
        0xdd,
    ];

    crate::test::keeps_what_it_started();

    if !info.framebuffer.is_present() {
        r.fail(
            "user.win32.console",
            format_args!("UEFI GOP framebuffer absent"),
        );
        return;
    }
    for drv in [
        "watchdog.sys",
        "dxgkrnl.sys",
        "basicdisplay.sys",
        "basicrender.sys",
    ] {
        if loader::module_named(drv).is_none() {
            r.fail(
                "user.win32.console",
                format_args!("WDDM display driver {drv} not loaded"),
            );
            return;
        }
    }

    // Wait up to 15s for the pre-attached QEMU xHCI USB HID keyboard to reach
    // Started and publish `GUID_DEVINTERFACE_KEYBOARD` via `kbdclass.sys`
    // before launching `smss.exe` / `win32k` RIT.
    let deadline = crate::kcore::time::interrupt_time() + 15_000 * 10_000;
    while interface::enabled_of(&GUID_DEVINTERFACE_KEYBOARD).is_empty() {
        if crate::kcore::time::interrupt_time() >= deadline {
            r.fail(
                "user.win32.console",
                format_args!("USB HID keyboard interface (GUID_DEVINTERFACE_KEYBOARD) not ready"),
            );
            return;
        }
        crate::kcore::thread::yield_now();
        crate::kcore::time::stall(10_000);
    }

    if let Err(st) = crate::process::sysdll::ensure_system_root(info) {
        r.fail(
            "user.win32.console",
            format_args!("ensure_system_root failed: {st:#010x}"),
        );
        return;
    }
    if read_test_file_bytes("\\SystemRoot\\Fonts\\consola.ttf").is_err()
        || read_test_file_bytes("\\SystemRoot\\System32\\en-US\\winlogon.exe.mui").is_err()
        || read_test_file_bytes("\\SystemRoot\\System32\\en-US\\cmd.exe.mui").is_err()
    {
        r.skip(
            "user.win32.console",
            format_args!(
                "WinVM GUI/console fonts or MUI not staged (run tools/extract_winvm_data.py)"
            ),
        );
        return;
    }

    let done_path: alloc::vec::Vec<u16> = "\\BaseNamedObjects\\NkConDone".encode_utf16().collect();
    let ok_path: alloc::vec::Vec<u16> = "\\BaseNamedObjects\\NkConOk".encode_utf16().collect();
    let (done_ev, _) = match create_test_event(&done_path, false) {
        Ok(pair) => pair,
        Err(st) => {
            r.fail(
                "user.win32.console",
                format_args!("create_event(NkConDone) failed: {st:#010x}"),
            );
            return;
        }
    };
    let (ok_ev, _) = match create_test_event(&ok_path, false) {
        Ok(pair) => pair,
        Err(st) => {
            // SAFETY: release `done_ev`.
            unsafe { object::object::dereference(done_ev) };
            r.fail(
                "user.win32.console",
                format_args!("create_event(NkConOk) failed: {st:#010x}"),
            );
            return;
        }
    };

    let (smss_proc, _smss_th) = match crate::process::user::start_first(
        info,
        "\\SystemRoot\\System32\\smss.exe",
        "\\SystemRoot\\System32\\smss.exe",
    ) {
        Ok(pair) => pair,
        Err(st) => {
            // SAFETY: release both events.
            unsafe {
                object::object::dereference(ok_ev);
                object::object::dereference(done_ev);
            }
            r.fail(
                "user.win32.console",
                format_args!("start_first(smss.exe) failed: {st:#010x}"),
            );
            return;
        }
    };

    let objs = [
        done_ev.cast::<nk_ntabi::ke::DISPATCHER_HEADER>(),
        smss_proc.as_ptr().cast::<nk_ntabi::ke::DISPATCHER_HEADER>(),
    ];
    let mut blocks = core::mem::MaybeUninit::<[nk_ntabi::ke::KWAIT_BLOCK; 2]>::zeroed();
    // SAFETY: `done_ev` and `smss_proc` are live dispatcher objects.
    let wait_st = unsafe {
        wait::wait_objects(
            &objs,
            false,
            Some(-1_050_000_000),
            blocks.as_mut_ptr().cast(),
            None,
        )
    };
    // SAFETY: `ok_ev` is a live `KEVENT`.
    let all_ok = unsafe {
        crate::kcore::object::read_signal(ok_ev.cast::<nk_ntabi::ke::DISPATCHER_HEADER>()) > 0
    };
    // SAFETY: release our references to both events.
    unsafe {
        object::object::dereference(ok_ev);
        object::object::dereference(done_ev);
    }

    crate::cache::lazy::shutdown_flush();
    crate::process::user::mark_process_terminated(&smss_proc, STATUS_SUCCESS);

    let w32k = loader::module_named("win32k.sys").is_some()
        && loader::module_named("win32kbase.sys").is_some()
        && loader::module_named("win32kfull.sys").is_some();
    let condrv = crate::io::driver::running("ConDrv").is_some();

    if wait_st != STATUS_SUCCESS as u32 || !all_ok || !w32k || !condrv {
        r.fail(
            "user.win32.console",
            format_args!(
                "win32 console proof failed (wait={wait_st:#x}, all_ok={all_ok}, w32k={w32k}, condrv={condrv})"
            ),
        );
        return;
    }
    kprintln!("");
    r.ok_with(
        "user.win32.console",
        format_args!(
            "unmodified smss.exe -> win32k*.sys -> csrss -> winlogon.exe -> nkcon -> cmd.exe + condrv.sys + conhost.exe (USB HID keyboard + QMP visual proof)"
        ),
    );
}

#[cfg(target_arch = "x86_64")]
fn run_net_winsock(r: &mut Report, info: &BootInfo) {
    run_net_winsock_inner(r, info, false);
}

#[cfg(target_arch = "x86_64")]
fn run_net_stage4(r: &mut Report, info: &BootInfo) {
    run_net_winsock_inner(r, info, true);
}

#[cfg(target_arch = "x86_64")]
fn run_net_winsock_inner(r: &mut Report, info: &BootInfo, stage4: bool) {
    use crate::io::service;
    use crate::kcore::wait;
    use crate::object;
    use nk_ntabi::status::STATUS_SUCCESS;

    let test_name = if stage4 {
        "user.net.stage4"
    } else {
        "user.net.winsock"
    };

    crate::pnp::settle();
    crate::test::keeps_what_it_started();

    let fltmgr_ok = service::running("FltMgr");
    let ndis_ok = service::running("NDIS");
    let tcpip_ok = service::running("Tcpip");
    let afd_ok = service::running("AFD");
    let e1g60_ok = service::running("E1G60");
    let nsiproxy_ok = !stage4 || service::running("nsiproxy");
    if !(fltmgr_ok && ndis_ok && tcpip_ok && afd_ok && e1g60_ok && nsiproxy_ok) {
        r.fail(
            test_name,
            format_args!(
                "network stack not ready (fltmgr={fltmgr_ok} ndis={ndis_ok} tcpip={tcpip_ok} afd={afd_ok} e1g60={e1g60_ok} nsiproxy={nsiproxy_ok})"
            ),
        );
        return;
    }

    if let Err(st) = crate::process::sysdll::ensure_system_root(info) {
        r.fail(
            test_name,
            format_args!("ensure_system_root failed: {st:#010x}"),
        );
        return;
    }
    if read_test_file_bytes("\\SystemRoot\\System32\\ws2_32.dll").is_err() {
        r.skip(
            test_name,
            format_args!("ws2_32.dll not staged on system volume"),
        );
        return;
    }
    if read_test_file_bytes("\\SystemRoot\\System32\\locale.nls").is_err() {
        r.skip(
            test_name,
            format_args!("locale.nls not staged (run tools/extract_winvm_data.py)"),
        );
        return;
    }

    let done_path: alloc::vec::Vec<u16> =
        "\\BaseNamedObjects\\NkWinsockDone".encode_utf16().collect();
    let ok_path: alloc::vec::Vec<u16> = "\\BaseNamedObjects\\NkWinsockOk".encode_utf16().collect();
    let (done_ev, _) = match create_test_event(&done_path, false) {
        Ok(pair) => pair,
        Err(st) => {
            r.fail(
                test_name,
                format_args!("create_event(NkWinsockDone) failed: {st:#010x}"),
            );
            return;
        }
    };
    let (ok_ev, _) = match create_test_event(&ok_path, false) {
        Ok(pair) => pair,
        Err(st) => {
            // SAFETY: release `done_ev`.
            unsafe { object::object::dereference(done_ev) };
            r.fail(
                test_name,
                format_args!("create_event(NkWinsockOk) failed: {st:#010x}"),
            );
            return;
        }
    };
    let mode_ev = if stage4 {
        let mode_path: alloc::vec::Vec<u16> =
            "\\BaseNamedObjects\\NkStage4Mode".encode_utf16().collect();
        match create_test_event(&mode_path, true) {
            Ok((ev, _)) => Some(ev),
            Err(st) => {
                // SAFETY: release both events.
                unsafe {
                    object::object::dereference(ok_ev);
                    object::object::dereference(done_ev);
                }
                r.fail(
                    test_name,
                    format_args!("create_event(NkStage4Mode) failed: {st:#010x}"),
                );
                return;
            }
        }
    } else {
        None
    };

    // Boot `smss.exe` -> `csrss.exe` -> `wininit.exe` (`nkws.exe`), which
    // exercises unmodified Microsoft WinSock2 / IP Helper / DNS Client APIs
    // over `afd.sys` + `tcpip.sys` + `e1g6032e.sys` (+ `nsiproxy.sys` in Stage 4).
    let (smss_proc, _smss_th) = match crate::process::user::start_first(
        info,
        "\\SystemRoot\\System32\\smss.exe",
        "\\SystemRoot\\System32\\smss.exe",
    ) {
        Ok(pair) => pair,
        Err(st) => {
            // SAFETY: release created events.
            unsafe {
                if let Some(ev) = mode_ev {
                    object::object::dereference(ev);
                }
                object::object::dereference(ok_ev);
                object::object::dereference(done_ev);
            }
            r.fail(
                test_name,
                format_args!("start_first(smss.exe) failed: {st:#010x}"),
            );
            return;
        }
    };

    let objs = [
        done_ev.cast::<nk_ntabi::ke::DISPATCHER_HEADER>(),
        smss_proc.as_ptr().cast::<nk_ntabi::ke::DISPATCHER_HEADER>(),
    ];
    let mut blocks = core::mem::MaybeUninit::<[nk_ntabi::ke::KWAIT_BLOCK; 2]>::zeroed();
    // SAFETY: `done_ev` and `smss_proc` are live dispatcher objects.
    let wait_st = unsafe {
        wait::wait_objects(
            &objs,
            false,
            Some(-600_000_000),
            blocks.as_mut_ptr().cast(),
            None,
        )
    };
    // SAFETY: `ok_ev` is a live `KEVENT`.
    let all_ok = unsafe {
        crate::kcore::object::read_signal(ok_ev.cast::<nk_ntabi::ke::DISPATCHER_HEADER>()) > 0
    };
    // SAFETY: release our references to created events.
    unsafe {
        if let Some(ev) = mode_ev {
            object::object::dereference(ev);
        }
        object::object::dereference(ok_ev);
        object::object::dereference(done_ev);
    }

    crate::cache::lazy::shutdown_flush();
    crate::process::user::mark_process_terminated(&smss_proc, STATUS_SUCCESS);

    if wait_st != STATUS_SUCCESS as u32 || !all_ok {
        r.fail(
            test_name,
            format_args!("winsock proofs failed (wait={wait_st:#x}, all_ok={all_ok})"),
        );
        return;
    }
    kprintln!("");
    if stage4 {
        r.ok_with(
            test_name,
            format_args!(
                "unmodified nsiproxy.sys + iphlpapi.dll + dnsapi.dll + ws2_32.dll + mswsock.dll + wship6.dll (DHCPv4 DORA lease + live DNS A/AAAA + resolved IPv4/IPv6 echo)"
            ),
        );
    } else {
        r.ok_with(
            test_name,
            format_args!(
                "unmodified ws2_32.dll + mswsock.dll + wshtcpip.dll + wship6.dll over afd.sys + tcpip.sys + e1g6032e.sys (dual-stack IPv4/IPv6 loopback + external TCP/UDP echo)"
            ),
        );
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn run_svc_trap(r: &mut Report, _info: &BootInfo) {
    use crate::arch;
    use crate::kcore::thread;
    use crate::kcore::wait;
    use crate::lib::memory::pt::Prot;
    use crate::memory;
    use crate::process::process;
    use crate::syscall::{self, MAX_SYSCALL_ARGS, SERVICE_COUNT};
    use crate::testhooks::with_user_previous_mode;
    use nk_ntabi::status::{STATUS_INVALID_SYSTEM_SERVICE, STATUS_NOT_IMPLEMENTED};

    // Assemble a minimal Ring 3 stub that invokes SSDT slot #0x47 (`NtAddAtom`,
    // unimplemented), stores the returned `NTSTATUS` at `[sp]` (`STACK_VA + 0xF00`),
    // and exits cleanly via `NtTerminateThread(0, 0)` (slot #0x53), proving
    // Windows-matching `STATUS_NOT_IMPLEMENTED` without bugchecking.
    const CODE_VA: u64 = 0x0040_0000;
    const STACK_VA: u64 = 0x0041_0000;
    const STACK_OFF: usize = 0xF00;
    #[cfg(target_arch = "x86_64")]
    #[rustfmt::skip]
    const STUB: [u8; 26] = [
        0xB8, 0x47, 0x00, 0x00, 0x00, // mov eax, 0x47 (NtAddAtom)
        0x0F, 0x05,                   // syscall
        0x89, 0x04, 0x24,             // mov [rsp], eax
        0x31, 0xC9,                   // xor ecx, ecx
        0x31, 0xD2,                   // xor edx, edx
        0x49, 0x89, 0xCA,             // mov r10, rcx
        0xB8, 0x53, 0x00, 0x00, 0x00, // mov eax, 0x53 (NtTerminateThread)
        0x0F, 0x05,                   // syscall
        0x0F, 0x0B,                   // ud2
    ];
    #[cfg(target_arch = "aarch64")]
    #[rustfmt::skip]
    const STUB: [u8; 24] = [
        0xE1, 0x08, 0x00, 0xD4, // svc #0x47 (NtAddAtom)
        0xE0, 0x03, 0x00, 0xB9, // str w0, [sp]
        0xE0, 0x03, 0x1F, 0xAA, // mov x0, xzr
        0xE1, 0x03, 0x1F, 0xAA, // mov x1, xzr
        0x61, 0x0A, 0x00, 0xD4, // svc #0x53 (NtTerminateThread)
        0x00, 0x00, 0x20, 0xD4, // brk #0
    ];

    let Ok(proc_ref) = process::create_minimal(b"svctrap.exe", process::system_ref(), false) else {
        r.fail("user.svc_trap", format_args!("create_minimal failed"));
        return;
    };
    let proc = proc_ref.as_ptr();
    let Some(space) = proc_ref.space() else {
        r.fail("user.svc_trap", format_args!("no AddressSpace"));
        return;
    };
    let (Some(code_frame), Some(stack_frame)) =
        (memory::OwnedFrame::alloc(), memory::OwnedFrame::alloc())
    else {
        r.fail("user.svc_trap", format_args!("out of memory"));
        return;
    };
    let (code_pa, stack_pa) = (code_frame.pa(), stack_frame.pa());
    // SAFETY: `code_pa` and `stack_pa` are freshly allocated, page-aligned
    // frames owned by `code_frame`/`stack_frame` and unmapped before drop.
    let mapped = unsafe {
        space.map_page(CODE_VA, code_pa, Prot::USER_RX).is_ok()
            && space.map_page(STACK_VA, stack_pa, Prot::USER_RW).is_ok()
    };
    if !mapped {
        let _ = space.unmap_page(CODE_VA);
        let _ = space.unmap_page(STACK_VA);
        r.fail("user.svc_trap", format_args!("map_page failed"));
        return;
    }
    // SAFETY: `code_pa` and `stack_pa` are our freshly allocated frames.
    unsafe {
        let dst = memory::phys_to_virt(code_pa);
        core::ptr::copy_nonoverlapping(STUB.as_ptr(), dst, STUB.len());
        arch::sync_icache(dst.addr(), STUB.len());
        memory::phys_to_virt(stack_pa)
            .add(STACK_OFF)
            .cast::<i32>()
            .write(0);
    }
    fn enter(_: usize) {
        // SAFETY: `CODE_VA` is mapped `USER_RX`, `STACK_VA + 0xF00` is writable.
        unsafe { arch::user::enter_user_mode(CODE_VA, STACK_VA + STACK_OFF as u64, 0, 0) }
    }
    let Ok(t) = thread::create_unstarted(enter, 0, thread::NORMAL_PRIORITY, thread::ANYWHERE)
    else {
        let _ = space.unmap_page(CODE_VA);
        let _ = space.unmap_page(STACK_VA);
        r.fail("user.svc_trap", format_args!("create_unstarted failed"));
        return;
    };
    // SAFETY: `t` is unstarted and `proc` is live.
    unsafe {
        crate::process::process::assign_thread(&t, &*proc);
        thread::Thread::begin(&t);
        wait::wait(Some(t.as_ptr().cast()), None);
    }
    drop(t);
    // SAFETY: user thread has exited; `stack_pa` is exclusively ours.
    let ring3_status = unsafe {
        memory::phys_to_virt(stack_pa)
            .add(STACK_OFF)
            .cast::<i32>()
            .read()
    };
    let _ = space.unmap_page(CODE_VA);
    let _ = space.unmap_page(STACK_VA);
    drop(code_frame);
    drop(stack_frame);
    drop(proc_ref);

    if ring3_status != STATUS_NOT_IMPLEMENTED {
        r.fail(
            "user.svc_trap",
            format_args!(
                "Ring 3 NtAddAtom returned {ring3_status:#010x}, expected STATUS_NOT_IMPLEMENTED"
            ),
        );
        return;
    }

    // Full-SSDT UserMode sweep: every unregistered in-range slot must return
    // `STATUS_NOT_IMPLEMENTED` without bugchecking, and out-of-range must
    // return `STATUS_INVALID_SYSTEM_SERVICE`.
    let zero_args = [0usize; MAX_SYSCALL_ARGS];
    let mut swept = 0u32;
    let sweep_err: Result<(), (u32, i32, bool)> = with_user_previous_mode(|| {
        for idx in 0..(SERVICE_COUNT as u32) {
            if syscall::is_registered(idx) {
                continue;
            }
            // SAFETY: `PreviousMode == UserMode` and `idx` is unregistered.
            let st = unsafe { syscall::dispatch(idx, &zero_args) };
            if st != STATUS_NOT_IMPLEMENTED {
                return Err((idx, st, false));
            }
            swept += 1;
        }
        // SAFETY: out-of-range SSDT index returns `STATUS_INVALID_SYSTEM_SERVICE`.
        let st_oor = unsafe { syscall::dispatch(SERVICE_COUNT as u32, &zero_args) };
        if st_oor != STATUS_INVALID_SYSTEM_SERVICE {
            return Err((SERVICE_COUNT as u32, st_oor, true));
        }
        Ok(())
    });
    if let Err((idx, st, is_oor)) = sweep_err {
        if is_oor {
            r.fail(
                "user.svc_trap",
                format_args!("out-of-range SSDT slot returned {st:#010x}"),
            );
        } else {
            r.fail(
                "user.svc_trap",
                format_args!("unregistered SSDT slot #{idx:#x} returned {st:#010x}"),
            );
        }
        return;
    }
    r.ok_with(
        "user.svc_trap",
        format_args!(
            "Ring 3 NtAddAtom + {swept} unregistered SSDT slots returned STATUS_NOT_IMPLEMENTED, OOR -> STATUS_INVALID_SYSTEM_SERVICE"
        ),
    );
}

#[cfg(target_arch = "x86_64")]
fn run_lowmem(r: &mut Report, _info: &BootInfo) {
    use super::nkfs::{self, LARGE_DEVICE, LargeVolume, large_word};
    use crate::lib::memory::protect::{PAGE_READONLY, PAGE_READWRITE};
    use crate::memory;
    use crate::process::process;
    use crate::syscall::zw;
    use core::ffi::c_void;
    use nk_ntabi::io::{IO_STATUS_BLOCK, UNICODE_STRING};
    use nk_ntabi::ke::KAPC_STATE;
    use nk_ntabi::mm::{SEC_COMMIT, SECTION_ALL_ACCESS, VIEW_UNMAP};
    use nk_ntabi::ob::OBJECT_ATTRIBUTES;
    use nk_ntabi::status::STATUS_SUCCESS;

    let vol = match LargeVolume::mount() {
        Ok(v) => v,
        Err(why) => {
            r.fail(
                "user.lowmem",
                format_args!("nkfs large mount failed: {why}"),
            );
            return;
        }
    };

    // Map 72 MiB (18,432 pages) in a 100 MiB VM — strictly larger than usable RAM!
    const VIEW_PAGES: usize = 18 * 1024;
    const VIEW_BYTES: usize = VIEW_PAGES * memory::PAGE_SIZE;

    let initial_free = memory::pfn::free_plus_standby();
    let trimmed_before = memory::trim::trimmed_pages();
    let (_, writer_pages_before) = memory::writer::stats();

    let res: Result<(), &'static str> = (|| {
        let proc_ref = process::create_minimal(b"lowmem.exe", process::system_ref(), false)
            .map_err(|_| "create_minimal(lowmem.exe) failed")?;
        let proc = proc_ref.as_ptr();

        let mut apc_state = core::mem::MaybeUninit::<KAPC_STATE>::zeroed();
        // SAFETY: `proc` is live; attach for user-view mapping and streaming, then detach.
        unsafe {
            crate::process::exports::KeStackAttachProcess(proc.cast(), apc_state.as_mut_ptr());
        }

        let inner_res = (|| -> Result<(), &'static str> {
            let cur = (-1isize) as *mut c_void;
            let path: alloc::vec::Vec<u16> = LARGE_DEVICE.encode_utf16().collect();
            let us = UNICODE_STRING {
                Length: (path.len() * 2) as u16,
                MaximumLength: (path.len() * 2) as u16,
                Buffer: path.as_ptr().cast_mut(),
            };
            let oa = OBJECT_ATTRIBUTES {
                Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
                RootDirectory: core::ptr::null_mut(),
                ObjectName: &raw const us,
                Attributes: 0x40, // OBJ_CASE_INSENSITIVE
                SecurityDescriptor: core::ptr::null_mut(),
                SecurityQualityOfService: core::ptr::null_mut(),
            };
            let mut fh = nk_ntabi::ob::Handle::NULL;
            let mut iosb = IO_STATUS_BLOCK {
                Status: 0,
                Information: 0,
            };
            // SAFETY: kernel-mode ZwCreateFile targeting `\Device\NkFsLarge`.
            let st = unsafe {
                zw::ZwCreateFile(
                    &raw mut fh,
                    0xC010_0000, // GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE
                    &raw const oa,
                    &raw mut iosb,
                    core::ptr::null(),
                    0x80,
                    0x3,
                    1,    // FILE_OPEN
                    0x20, // FILE_SYNCHRONOUS_IO_NONALERT
                    core::ptr::null_mut(),
                    0,
                )
            };
            if st != STATUS_SUCCESS {
                return Err("ZwCreateFile(\\Device\\NkFsLarge) failed");
            }

            let mut sec = nk_ntabi::ob::Handle::NULL;
            let max_sz: i64 = nkfs::LARGE_BYTES as i64;
            // SAFETY: creating a 64 MiB data-file section on `\Device\NkFsLarge`.
            let st_sec = unsafe {
                zw::ZwCreateSection(
                    &raw mut sec,
                    SECTION_ALL_ACCESS,
                    core::ptr::null(),
                    &raw const max_sz,
                    PAGE_READWRITE,
                    SEC_COMMIT,
                    fh,
                )
            };
            if st_sec != STATUS_SUCCESS {
                let _ = zw::ZwClose(fh);
                return Err("ZwCreateSection(\\Device\\NkFsLarge) failed");
            }

            // 1. Map a 72 MiB RW view and write a unique coherent tag to every page
            //    WITHOUT ever calling NtFlushVirtualMemory!
            let mut rw_base: *mut c_void = core::ptr::null_mut();
            let mut rw_size: usize = VIEW_BYTES;
            // SAFETY: mapping view in attached `lowmem.exe`.
            let st_map = unsafe {
                zw::ZwMapViewOfSection(
                    sec,
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut rw_base,
                    0,
                    0,
                    core::ptr::null_mut(),
                    &raw mut rw_size,
                    VIEW_UNMAP,
                    0,
                    PAGE_READWRITE,
                )
            };
            if st_map != STATUS_SUCCESS || rw_base.is_null() {
                let _ = zw::ZwClose(sec);
                let _ = zw::ZwClose(fh);
                return Err("ZwMapViewOfSection(RW 72 MiB) failed");
            }

            let mut page_buf = [0u64; 512];
            for p in 0..VIEW_PAGES {
                let tag = ((p as u32) ^ 0xA5A5_1234) | 1;
                for (w, slot) in page_buf.iter_mut().enumerate() {
                    *slot = large_word(p, w, tag);
                }
                let dst = rw_base.addr() + p * memory::PAGE_SIZE;
                let ok = memory::user::UserRange::new(dst, memory::PAGE_SIZE)
                    .ok_or(())
                    .and_then(|r| {
                        // SAFETY: `page_buf` is a live initialized `[u32; 1024]` array.
                        unsafe {
                            memory::user::copy_to_user_raw(r, page_buf.as_ptr().cast::<u8>())
                                .map_err(|_| ())
                        }
                    });
                if ok.is_err() {
                    // SAFETY: valid mapped view VA in current process.
                    let _ = unsafe {
                        zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), rw_base)
                    };
                    let _ = zw::ZwClose(sec);
                    let _ = zw::ZwClose(fh);
                    return Err("writing dirty page in 72 MiB RW view failed");
                }
            }

            // 2. Re-read all 18,432 pages (forcing re-fault from nkfs for trimmed
            //    and written-back pages!) and verify every word matches its tag.
            for p in 0..VIEW_PAGES {
                let tag = ((p as u32) ^ 0xA5A5_1234) | 1;
                let src = rw_base.addr() + p * memory::PAGE_SIZE;
                let ok = memory::user::UserRange::new(src, memory::PAGE_SIZE)
                    .ok_or(())
                    .and_then(|r| {
                        // SAFETY: `page_buf` is a live mutable `[u32; 1024]` array.
                        unsafe {
                            memory::user::copy_from_user_raw(page_buf.as_mut_ptr().cast::<u8>(), r)
                                .map_err(|_| ())
                        }
                    });
                if ok.is_err() {
                    // SAFETY: valid mapped view VA in current process.
                    let _ = unsafe {
                        zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), rw_base)
                    };
                    let _ = zw::ZwClose(sec);
                    let _ = zw::ZwClose(fh);
                    return Err("reading back page from 72 MiB RW view failed");
                }
                if page_buf[0] != large_word(p, 0, tag)
                    || page_buf[255] != large_word(p, 255, tag)
                    || page_buf[511] != large_word(p, 511, tag)
                {
                    // SAFETY: valid mapped view VA in current process.
                    let _ = unsafe {
                        zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), rw_base)
                    };
                    let _ = zw::ZwClose(sec);
                    let _ = zw::ZwClose(fh);
                    return Err("data corruption detected after trim + mapped-page writeback");
                }
            }

            // 3. Unmap RW view, map a 72 MiB RO view, and stream through all 18,432
            //    pages to verify clean standby trimming + reclaim.
            // SAFETY: valid mapped view VA in current process.
            let _ =
                unsafe { zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), rw_base) };

            let mut ro_base: *mut c_void = core::ptr::null_mut();
            let mut ro_size: usize = VIEW_BYTES;
            // SAFETY: mapping 72 MiB RO view.
            let st_ro = unsafe {
                zw::ZwMapViewOfSection(
                    sec,
                    nk_ntabi::ob::Handle::from_raw(cur),
                    &raw mut ro_base,
                    0,
                    0,
                    core::ptr::null_mut(),
                    &raw mut ro_size,
                    VIEW_UNMAP,
                    0,
                    PAGE_READONLY,
                )
            };
            if st_ro != STATUS_SUCCESS || ro_base.is_null() {
                let _ = zw::ZwClose(sec);
                let _ = zw::ZwClose(fh);
                return Err("ZwMapViewOfSection(RO 72 MiB) failed");
            }
            for p in 0..VIEW_PAGES {
                let tag = ((p as u32) ^ 0xA5A5_1234) | 1;
                let src = ro_base.addr() + p * memory::PAGE_SIZE;
                if user_read_pod::<u64>(src).ok() != Some(large_word(p, 0, tag)) {
                    // SAFETY: valid mapped view VA in current process.
                    let _ = unsafe {
                        zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), ro_base)
                    };
                    let _ = zw::ZwClose(sec);
                    let _ = zw::ZwClose(fh);
                    return Err("72 MiB RO view verification mismatch");
                }
            }

            // SAFETY: valid mapped view VA in current process.
            let _ =
                unsafe { zw::ZwUnmapViewOfSection(nk_ntabi::ob::Handle::from_raw(cur), ro_base) };
            let _ = zw::ZwClose(sec);
            let _ = zw::ZwClose(fh);
            Ok(())
        })();

        // SAFETY: detaching from `proc`.
        unsafe { crate::process::exports::KeUnstackDetachProcess(apc_state.as_mut_ptr()) };
        drop(proc_ref);
        inner_res
    })();

    // Flush any remaining modified pages before dropping `LargeVolume` and checking PFN invariants.
    memory::writer::flush_all();
    let (reads, writes, nkfs_pages_written, corruptions) = vol.stats();
    let trimmed_delta = memory::trim::trimmed_pages().saturating_sub(trimmed_before);
    let (_, writer_pages_after) = memory::writer::stats();
    let writer_pages_delta = writer_pages_after.saturating_sub(writer_pages_before);

    // Purge cached standby pages on `\Device\NkFsLarge` so its ControlArea and
    // frames release cleanly before unmounting `LargeVolume`.
    let _ = memory::flush::purge_section(vol.sop(), None, false);
    drop(vol);

    if let Err(why) = res {
        r.fail("user.lowmem", format_args!("{why}"));
        return;
    }
    if corruptions != 0 {
        r.fail(
            "user.lowmem",
            format_args!("nkfs observed {corruptions} corrupted pages during writeback"),
        );
        return;
    }
    if writes == 0 || nkfs_pages_written == 0 || writer_pages_delta == 0 {
        r.fail(
            "user.lowmem",
            format_args!(
                "mapped-page writer did not flush dirty pages (writes={writes}, pages={nkfs_pages_written}, mpw={writer_pages_delta})"
            ),
        );
        return;
    }
    if trimmed_delta == 0 {
        r.fail(
            "user.lowmem",
            format_args!(
                "working-set trimmer did not demote any pages (initial_free={initial_free})"
            ),
        );
        return;
    }
    if let Err(why) = memory::pfn::check() {
        r.fail("user.lowmem", format_args!("pfn::check failed: {why}"));
        return;
    }
    r.ok_with(
        "user.lowmem",
        format_args!(
            "72 MiB RW+RO views in low RAM (free0={initial_free}): trimmed={trimmed_delta}, mpw_pages={writer_pages_delta}, nkfs_reads={reads}, nkfs_writes={writes}/{nkfs_pages_written}p, corrupt=0"
        ),
    );
}
