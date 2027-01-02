#!/usr/bin/env python3
"""Boot NK under QEMU and judge the result from the serial log.

Usage:
  boot_test.py <scenario>            run one scenario from tools/scenarios.toml
  boot_test.py --tier <tier>         run every scenario of a tier, in parallel
  boot_test.py --gate fast|batch|arm|full
                                     run the gate tier's scenarios that this
                                     gate selects (below), in parallel
  boot_test.py <scenario> --run      serial console on this terminal, no verdict
  boot_test.py <scenario> --image <esp.img>
                                     boot an existing image (e.g. from `make
                                     dist`) instead of building one
  boot_test.py --tier <tier> --repeat <n>
                                     every scenario of the tier n times, on
                                     an overloaded host (`make soak`)
  boot_test.py <scenario> --bless    rewrite the scenario's golden list from
                                     this run
  boot_test.py --failures <log>      from the saved output of a tier, print
                                     what the boots that failed said, and
                                     the tier's last line; status 1 if the
                                     log names no failed boot

What passing means is the scenario's `expect` (see tools/judge.py). A hung
boot is killed at the timeout, after every CPU's registers are saved.

The three gates (`make gate-fast`, `gate`, `gate-full`) each boot a
selection of the gate tier (`select`):

  fast   the scenario `x86_64`, and the x86-64 scenarios whose `paths`
         name a file changed since the merge base with the branch
         `updates` ($GATE_BASE names another commit to compare with)
  batch  every x86-64 scenario that must pass (`expect = "ok"`); those
         that must end in a bugcheck or a failed test only when their
         `paths` name a file changed since the commit the batch gate last
         passed at (target/gate-passed, written by tools/gate.sh)
  full   every scenario of the tier, on both architectures

A file is changed if it differs between that commit and the working tree,
or is not yet tracked. Where the commit is not known (no branch `updates`,
no target/gate-passed, as in CI) every file counts as changed.

Each scenario works in target/qemu/<scenario>/. QEMU runs in its own
session, is killed on every exit path (success, failure, timeout, Ctrl-C,
SIGTERM), and dies with this process even if this process is killed
outright. A passing run deletes its directory; a failing run keeps the
logs and says where. The logs of the scenarios marked `canonical` are also
kept as target/qemu/serial-<arch>.log and exports-<arch>.txt.

A scenario with `disk` gets a data disk, data.img in its directory, made
before the boot and compared after it with what the scenario's
`disk_expect` allows (tools/datadisk.py).

Environment: BOOT_TEST_TIMEOUT (seconds, default 120), QEMU_SMP, QEMU_MEM,
NO_KVM=1 (emulate x86-64 too), REQUIRE_KVM=1 (fail instead of falling back
to TCG), JOBS (parallel boots in a tier), KEEP=1 (keep every scenario
directory), QEMU_LOG_DIR (default target/qemu), GATE_BASE (above).
"""

import concurrent.futures
import ctypes
import functools
import json
import re
import os
import platform
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import datadisk  # noqa: E402
import fatdisk  # noqa: E402
import ntfsdisk  # noqa: E402
import judge  # noqa: E402
import mkesp  # noqa: E402
import screendump  # noqa: E402
import win10  # noqa: E402
import winpe  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "tools"
OUT = Path(os.environ.get("QEMU_LOG_DIR", ROOT / "target" / "qemu")).resolve()
TIMEOUT = int(os.environ.get("BOOT_TEST_TIMEOUT", "120"))
SMP = os.environ.get("QEMU_SMP", "4")
MEM = os.environ.get("QEMU_MEM", "512M")
KEEP = bool(os.environ.get("KEEP"))
# The commit the batch gate last passed at (tools/gate.sh writes it).
GATE_PASSED = ROOT / "target" / "gate-passed"

FIRMWARE = {
    "x86_64": ("/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd"),
    "aarch64": ("/usr/share/AAVMF/AAVMF_CODE.fd", "/usr/share/AAVMF/AAVMF_VARS.fd"),
}

_LIBC = ctypes.CDLL(None, use_errno=True)
PR_SET_PDEATHSIG = 1


def die_with_parent():
    """Run in a child before exec: be killed when the parent dies, however
    it dies. Without this a SIGKILLed harness would leave QEMU running."""
    _LIBC.prctl(PR_SET_PDEATHSIG, signal.SIGKILL)


def load_scenarios():
    return tomllib.loads((TOOLS / "scenarios.toml").read_text())


def golden_dir(name):
    return TOOLS / "golden" / name


def golden_file(test):
    """The file of a golden list a test is in: the first word of its name."""
    return test.split(".")[0] + ".txt"


def load_golden(name):
    """{test name: "ok"|"skip"} from the files of tools/golden/<name>/."""
    golden = {}
    lines = [line for path in sorted(golden_dir(name).glob("*.txt"))
             for line in path.read_text().splitlines()]
    for line in lines:
        if line and not line.startswith("#"):
            test, verdict = line.split()
            golden[test] = verdict
    return golden


def host_arch():
    """Normalize `platform.machine()` to the scenario architecture name."""
    m = platform.machine().lower()
    if m in ("x86_64", "amd64"):
        return "x86_64"
    if m in ("aarch64", "arm64"):
        return "aarch64"
    return m


def kvm_usable(arch=None):
    if not os.access("/dev/kvm", os.R_OK | os.W_OK) or os.environ.get("NO_KVM"):
        return False
    return arch is None or host_arch() == arch


MAX_KVM_OVERSUBSCRIBE = 8


def scenario_uses_tcg(sc, host_cpus=None):
    """True if `sc` must run under TCG rather than KVM.

    Honors explicit `accel = "tcg"` and also falls back to TCG when a guest's
    vCPU count exceeds `MAX_KVM_OVERSUBSCRIBE * host_cpus` (e.g. `x86_64-smp68`
    on a 4-vCPU nested-KVM runner, where 17:1 vCPU oversubscription livelocks
    OVMF MP-init).
    """
    if sc.get("accel") == "tcg":
        return True
    cpus = host_cpus if host_cpus is not None else (os.cpu_count() or 1)
    return smp_of(sc) > MAX_KVM_OVERSUBSCRIBE * cpus


def check_require_kvm(arch, force_tcg=False):
    """Fail fast when `REQUIRE_KVM=1` is set and KVM cannot be used."""
    if not os.environ.get("REQUIRE_KVM") or force_tcg:
        return
    if not kvm_usable(arch):
        sys.exit(
            f"boot_test: REQUIRE_KVM=1 set for {arch} on host {host_arch()}, "
            f"but /dev/kvm is not readable+writable (or NO_KVM is set)"
        )


def accel_summary(names, scenarios, host_cpus=None):
    """Short accelerator summary for tier output: `kvm`, `tcg`, or `kvm+tcg`."""
    used = set()
    for n in names:
        sc = scenarios[n]
        if scenario_uses_tcg(sc, host_cpus=host_cpus):
            used.add("tcg")
        else:
            used.add("kvm" if kvm_usable(sc.get("arch", "x86_64")) else "tcg")
    if used == {"kvm", "tcg"}:
        return "kvm+tcg"
    return next(iter(used), "tcg")


def smp_of(sc):
    """Guest CPUs: the scenario's `smp`, else QEMU_SMP, else 4."""
    return int(sc.get("smp", SMP))


def kernel_cmdline(sc, key="cmdline"):
    """The scenario's command line, plus the CPU count the kernel should
    find, so that a processor that fails to show up fails a test."""
    words = sc.get(key, "").split()
    extra = os.environ.get("NK_EXTRA_CMDLINE", "").split()
    if extra:
        words.extend(extra)
    if not any(w.startswith("cpus=") for w in words):
        words.append(f"cpus={smp_of(sc)}")
    return " ".join(words)


def disk_devices(arch, disk):
    """QEMU's arguments for the scenario's data disk (`disk`: "ahci", "nvme"
    or None). Not a snapshot: what the guest writes has to be in the file
    after the boot."""
    if disk is None:
        return []
    drive = ["-drive", "if=none,id=nkdata,format=raw,file=data.img"]
    if disk == "ahci":
        if arch == "x86_64":
            # q35 has an ICH9 AHCI controller; its ports are the bus `ide`.
            return drive + ["-device", "ide-hd,drive=nkdata,bus=ide.0"]
        # `virt` has none: the same controller, as a PCIe device.
        return drive + ["-device", "ich9-ahci,id=ahci", "-device", "ide-hd,drive=nkdata,bus=ahci.0"]
    if disk == "nvme":
        if arch != "x86_64":
            raise ValueError("nvme disk is supported on x86_64 only")
        return drive + ["-device", "nvme,drive=nkdata,serial=nk-nvme"]
    if disk == "nvme-bridge":
        if arch != "x86_64":
            raise ValueError("nvme-bridge disk is supported on x86_64 only")
        return drive + [
            "-device", "pcie-root-port,id=rp1,slot=1,chassis=1",
            "-device", "nvme,bus=rp1,drive=nkdata,serial=nk-nvme",
        ]
    raise ValueError(f"unknown disk {disk!r}")


def extra_devices(arch, usb=None, usb_kbd=False, serial2=False, nic=None):
    """QEMU's arguments for optional Phase 5/7 devices: xHCI host controller,
    preattached USB keyboard, secondary ISA UART, and NIC backed by a host socket."""
    args = []
    if usb is not None:
        if usb != "xhci" or arch != "x86_64":
            raise ValueError(f"unsupported usb {usb!r} on {arch}")
        args += ["-device", "qemu-xhci,id=xhci"]
        if usb_kbd:
            args += ["-device", "usb-kbd,bus=xhci.0,port=1,id=kbd0"]
    elif usb_kbd:
        raise ValueError("usb_kbd requires usb = 'xhci'")
    if serial2:
        if arch != "x86_64":
            raise ValueError("serial2 is supported on x86_64 only")
        args += [
            "-chardev", "socket,id=ser2,path=ser2.sock,server=on,wait=off",
            "-device", "isa-serial,index=1,chardev=ser2",
        ]
    if nic is not None:
        if nic != "e1000" or arch != "x86_64":
            raise ValueError(f"unsupported nic {nic!r} on {arch}")
        args += [
            "-netdev", "stream,id=net0,server=on,addr.type=unix,addr.path=net.sock",
            "-device", "e1000,netdev=net0,mac=52:54:00:12:34:56",
        ]
    return args


@functools.lru_cache(maxsize=1)
def _qemu_x86_version():
    """Return `(major, minor)` of `qemu-system-x86_64`, or `(0, 0)` if unknown."""
    try:
        out = subprocess.check_output(
            ["qemu-system-x86_64", "--version"], text=True, stderr=subprocess.DEVNULL
        )
    except (OSError, subprocess.SubprocessError):
        return (0, 0)
    m = re.search(r"QEMU emulator version (\d+)\.(\d+)", out)
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def _x86_cpu_args(tcg_no_smap=False, no_x2apic=False):
    if kvm_usable("x86_64"):
        cpu = "host,-x2apic" if no_x2apic else "host"
        return ["-enable-kvm", "-cpu", cpu]
    # QEMU TCG < 9.1 has a `seg_helper.c` bug where Ring-3 `IRETQ` (used by
    # Windows `ntdll!RtlRestoreContext` for VEH/SEH recovery) pops the user
    # stack using `MMU_KSMAP_IDX` instead of `MMU_USER_IDX`, causing an
    # infinite `#PF(err=0x1)` loop when `CR4.SMAP` is set. Disable SMAP only
    # on affected QEMU TCG versions for scenarios that run `ntdll.dll` user
    # exception recovery; KVM and all kernel/SMAP scenarios keep SMAP armed.
    flags = ["max"]
    if tcg_no_smap and _qemu_x86_version() < (9, 1):
        flags.append("-smap")
    if no_x2apic:
        flags.append("-x2apic")
    return ["-cpu", ",".join(flags)]


_AMD_IOMMU_DMA_REMAP = None


def amd_iommu_supports_dma_remap():
    """Return True if QEMU's `amd-iommu` exposes the `dma-remap` property (QEMU 10+)."""
    global _AMD_IOMMU_DMA_REMAP
    if _AMD_IOMMU_DMA_REMAP is None:
        try:
            out = subprocess.run(
                ["qemu-system-x86_64", "-device", "amd-iommu,help"],
                capture_output=True, text=True, timeout=5,
            )
            _AMD_IOMMU_DMA_REMAP = "dma-remap=" in (out.stdout + out.stderr)
        except (OSError, subprocess.SubprocessError):
            _AMD_IOMMU_DMA_REMAP = False
    return _AMD_IOMMU_DMA_REMAP


def qemu_command(arch, smp, interactive, disk=None, usb=None, usb_kbd=False, serial2=False,
                 nic=None, memory=None, no_i8042=False, vga=None, tcg_no_smap=False,
                 iommu=False, no_x2apic=False):
    """The command line. Paths are relative to the scenario directory, where
    QEMU is started, so the QMP socket path stays short."""
    code, _ = FIRMWARE[arch]
    # `iommu`: True for the architecture's usual one (Intel VT-d, SMMUv3),
    # or "amd" for AMD-Vi on x86-64.
    if iommu not in (False, True) and (arch, iommu) != ("x86_64", "amd"):
        raise ValueError(f"no {iommu!r} IOMMU for {arch}")
    if arch == "x86_64":
        machine_opts = ["q35"]
        if no_i8042:
            machine_opts.append("i8042=off")
        if iommu and kvm_usable("x86_64"):
            machine_opts.append("kernel-irqchip=split")
        cmd = ["qemu-system-x86_64", "-machine", ",".join(machine_opts)] + _x86_cpu_args(
            tcg_no_smap, no_x2apic
        )
        if iommu:
            if iommu == "amd":
                dev_spec = (
                    "amd-iommu,intremap=on,dma-remap=on"
                    if amd_iommu_supports_dma_remap()
                    else "amd-iommu,intremap=on"
                )
            else:
                dev_spec = "intel-iommu,intremap=on"
            cmd += ["-device", dev_spec]
    else:
        if no_i8042:
            raise ValueError("no_i8042 is supported on x86_64 only")
        # gic-version=3 and ACPI are what Windows on arm64 expects of the
        # `virt` machine. Use KVM when running natively on a KVM-capable arm64
        # host; otherwise fall back to TCG neoverse-n1 emulation.
        machine = "virt,gic-version=3,iommu=smmuv3" if iommu else "virt,gic-version=3"
        cmd = ["qemu-system-aarch64", "-machine", machine]
        cmd += ["-enable-kvm", "-cpu", "host"] if kvm_usable("aarch64") else ["-cpu", "neoverse-n1"]
    cmd += [
        "-m", memory or MEM, "-smp", str(smp),
        "-drive", f"if=pflash,format=raw,readonly=on,file={code}",
        "-drive", "if=pflash,format=raw,file=vars.fd",
        "-drive", "if=none,id=esp,format=raw,snapshot=on,file=esp.img",
        "-device", "virtio-blk-pci,drive=esp,bootindex=0",
    ]
    if nic is None:
        cmd += ["-nic", "none"]
    if vga is not None:
        cmd += ["-vga", vga]
    cmd += ["-display", "none", "-no-reboot"]
    cmd += disk_devices(arch, disk)
    cmd += extra_devices(arch, usb=usb, usb_kbd=usb_kbd, serial2=serial2, nic=nic)
    if interactive:
        return cmd + ["-serial", "mon:stdio"]
    return cmd + [
        "-monitor", "none", "-serial", "stdio", "-pidfile", "qemu.pid",
        "-qmp", "unix:qmp.sock,server=on,wait=off",
    ]


def qmp(directory, commands):
    """Send QMP commands to the scenario's QEMU; return their results.
    Best effort: a QEMU too far gone to answer yields an error string."""
    results = []
    dirfd = None
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(5)
            # Connect via `/proc/self/fd/<dirfd>/qmp.sock` so parallel threads
            # never mutate process-wide CWD while staying under the 108-byte
            # `sun_path` limit.
            dirfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            s.connect(f"/proc/self/fd/{dirfd}/qmp.sock")
            with s.makefile("rw") as f:
                def reply():
                    while True:
                        msg = json.loads(f.readline())
                        if "return" in msg or "error" in msg:
                            return msg

                json.loads(f.readline())  # greeting
                for command in [{"execute": "qmp_capabilities"}] + commands:
                    f.write(json.dumps(command) + "\n")
                    f.flush()
                    results.append(reply())
    except (OSError, ValueError) as e:
        results.append({"error": str(e)})
    finally:
        if dirfd is not None:
            os.close(dirfd)
    return results[1:]


def hang_evidence(arch, directory):
    """A hung kernel says nothing more on its own: record where every CPU
    is, then (x86) send an NMI so the kernel dumps its own view."""
    dump = qmp(directory, [{
        "execute": "human-monitor-command",
        "arguments": {"command-line": "info registers -a"},
    }])
    text = "\n".join(str(r.get("return", r)) for r in dump)
    (directory / "hang-registers.txt").write_text(text + "\n")
    if arch == "x86_64":
        qmp(directory, [{"execute": "inject-nmi"}])
        time.sleep(1)


def _wait_qemu_exit(proc, timeout, terminal_seen=None, nudge=None, grace=3.0):
    """Wait for QEMU `proc` up to `timeout` seconds.

    QEMU 10.2.x KVM can occasionally latch a guest ACPI S5 shutdown request
    (`PM1a_CNT` write) while its main `ppoll()` loop sleeps indefinitely
    without noticing `shutdown_requested`. Once the guest has emitted a
    terminal marker (`terminal_seen`) and still has not exited after `grace`
    seconds, issue a single read-only `nudge` (`query-status` over QMP) to
    wake `main_loop_wait`. If the guest is genuinely hung, `query-status` does
    not affect it and `proc.wait` still raises `TimeoutExpired`.
    """
    if terminal_seen is None or nudge is None:
        proc.wait(timeout=timeout)
        return
    deadline = time.monotonic() + timeout
    terminal_at = None
    nudged = False
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            if proc.poll() is not None:
                return
            raise subprocess.TimeoutExpired(proc.args, timeout)
        slice_s = min(remaining, 0.5)
        try:
            proc.wait(timeout=slice_s)
            return
        except subprocess.TimeoutExpired:
            pass
        if not nudged and terminal_seen.is_set():
            now = time.monotonic()
            if terminal_at is None:
                terminal_at = now
            elif now - terminal_at >= grace:
                nudged = True
                try:
                    nudge()
                except Exception:
                    pass


def _wait_qmp_shutdown(proc, session, timeout_s, grace=2.0):
    """Wait up to `timeout_s` for QEMU to exit after a guest shutdown command.

    QEMU 10.2.x KVM can occasionally latch a guest ACPI S5 power-off without
    waking its main loop while an idle QMP client is connected; send one
    harmless `query-status` nudge after `grace` seconds if QEMU is still up.
    """
    start = time.monotonic()
    deadline = start + timeout_s
    nudged = False
    while proc.poll() is None and time.monotonic() < deadline:
        if not nudged and (time.monotonic() - start) >= grace:
            nudged = True
            try:
                session.execute("query-status")
            except Exception:
                pass
        time.sleep(0.25)


def kill_stale(directory):
    """Kill a QEMU left behind by an earlier run of this scenario."""
    try:
        pid = int((directory / "qemu.pid").read_text())
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()
        cwd = os.readlink(f"/proc/{pid}/cwd")
    except (OSError, ValueError):
        return
    if b"qemu-system" in cmdline and Path(cwd) == directory:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


SERIAL2_EXPECT = b"NK-SER-TX:HELLO-HOST\n"
SERIAL2_REPLY = b"NK-SER-RX:HELLO-GUEST\n"

# QMP key sequences sent on `NK-QMP-KEYS <name>` markers.
QMP_KEY_SEQS = {
    "seq1": [["a"], ["b"]],
    "seq2": [["shift", "c"], ["d"]],
}


def _connect_unix(directory, sock_name, timeout=20.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        s = socket.socket(socket.AF_UNIX)
        try:
            s.settimeout(5)
            s.connect(str(directory / sock_name))
            return s
        except OSError:
            s.close()
            time.sleep(0.05)
    raise TimeoutError(f"timed out connecting to {sock_name}")


def run_serial2_peer(directory, stop_event, errors):
    """Host peer for the secondary ISA UART (`serial2 = true`). Reads the
    expected guest->host payload and sends a distinct host->guest payload."""
    try:
        s = _connect_unix(directory, "ser2.sock", timeout=30.0)
    except OSError as e:
        errors.append(f"serial2 peer failed to connect: {e}")
        return
    try:
        s.settimeout(0.2)
        buf = bytearray()
        deadline = time.monotonic() + TIMEOUT
        while not stop_event.is_set() and time.monotonic() < deadline:
            try:
                chunk = s.recv(256)
                if not chunk:
                    break
                buf.extend(chunk)
                if SERIAL2_EXPECT in buf:
                    s.sendall(SERIAL2_REPLY)
                    (directory / "serial2.log").write_bytes(bytes(buf))
                    # Keep the peer socket open until QEMU exits so QEMU's
                    # chardev does not disconnect on HUP before the 16550 FIFO
                    # drains all reply bytes.
                    stop_event.wait(timeout=TIMEOUT)
                    return
            except TimeoutError:
                continue
        (directory / "serial2.log").write_bytes(bytes(buf))
        errors.append(f"serial2 peer did not receive expected guest payload (got {bytes(buf)!r})")
    except OSError as e:
        errors.append(f"serial2 peer I/O error: {e}")
    finally:
        s.close()


NET_GUEST_MAC = bytes.fromhex("525400123456")
NET_PEER_MAC = bytes.fromhex("525400aabbcc")
NET_NDIS_ETHERTYPE = b"\x88\xb5"
NET_NDIS_PING = b"NK-NDIS-PING-01"
NET_NDIS_PONG = b"NK-NDIS-PONG-01"

NET_GUEST_IP = bytes([10, 0, 2, 15])
NET_PEER_IP = bytes([10, 0, 2, 2])
NET_TCP_PORT = 7778
NET_UDP_PORT = 7779
NET_PEER_PORT = 45000
NET_UDP_PEER_PORT = 45001
NET_ICMP_ID = 0x4E4B
NET_ICMP_PAYLOAD = b"NK-ICMP-PING-01"
NET_TCP_PAYLOAD = b"NK-TCP-EXTERNAL-PING"
NET_UDP_PAYLOAD = b"NK-UDP-EXTERNAL-PING"
NET_TCP_READY_MARKER = b"NK-NET-TCP-READY"
NET_TCP6_READY_MARKER = b"NK-NET-TCP6-READY"
NET_TCP6_PORT = 7780
NET_UDP6_PORT = 7781
NET_PEER_IPV6 = bytes.fromhex("fe80000000000000505400fffe123457")
NET_ALL_NODES_IPV6 = bytes.fromhex("ff020000000000000000000000000001")
NET_ALL_NODES_MAC = b"\x33\x33\x00\x00\x00\x01"
NET_TCP6_PAYLOAD = b"NK-TCP6-EXTERNAL-PING"
NET_UDP6_PAYLOAD = b"NK-UDP6-EXTERNAL-PING"


def inet_checksum(data):
    """RFC 1071 16-bit one's complement Internet checksum."""
    if len(data) & 1:
        data = data + b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_arp_frame(op, src_mac, src_ip, dst_mac, dst_ip):
    eth_dst = b"\xff\xff\xff\xff\xff\xff" if op == 1 else dst_mac
    arp = struct.pack(
        "!HHBBH6s4s6s4s",
        1, 0x0800, 6, 4, op, src_mac, src_ip, dst_mac, dst_ip,
    )
    return eth_dst + src_mac + b"\x08\x06" + arp


def build_ipv4_frame(dst_mac, src_mac, proto, src_ip, dst_ip, payload, ident=1):
    total_len = 20 + len(payload)
    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, ident & 0xFFFF, 0x4000, 64, proto, 0, src_ip, dst_ip,
    )
    csum = inet_checksum(hdr)
    hdr = hdr[:10] + struct.pack("!H", csum) + hdr[12:]
    return dst_mac + src_mac + b"\x08\x00" + hdr + payload


def build_icmp_echo_frame(dst_mac, src_mac, src_ip, dst_ip, ident, seq, payload):
    icmp = struct.pack("!BBHHH", 8, 0, 0, ident & 0xFFFF, seq & 0xFFFF) + payload
    csum = inet_checksum(icmp)
    icmp = icmp[:2] + struct.pack("!H", csum) + icmp[4:]
    return build_ipv4_frame(dst_mac, src_mac, 1, src_ip, dst_ip, icmp, ident=seq)


def build_tcp_segment(src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload=b"", window=65535):
    tcp = struct.pack(
        "!HHIIBBHHH",
        src_port, dst_port, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
        0x50, flags, window, 0, 0,
    ) + payload
    pseudo = struct.pack("!4s4sBBH", src_ip, dst_ip, 0, 6, len(tcp))
    csum = inet_checksum(pseudo + tcp)
    return tcp[:16] + struct.pack("!H", csum) + tcp[18:]


def build_udp_datagram(src_ip, dst_ip, src_port, dst_port, payload=b""):
    udp = struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload
    pseudo = struct.pack("!4s4sBBH", src_ip, dst_ip, 0, 17, len(udp))
    csum = inet_checksum(pseudo + udp)
    if csum == 0:
        csum = 0xFFFF
    return udp[:6] + struct.pack("!H", csum) + udp[8:]


def parse_ipv4_frame(frame):
    """Return `(dst_mac, src_mac, proto, src_ip, dst_ip, payload)` or `None`."""
    if len(frame) < 34 or frame[12:14] != b"\x08\x00":
        return None
    ver_ihl = frame[14]
    if (ver_ihl >> 4) != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(frame) < 14 + ihl:
        return None
    total_len = struct.unpack("!H", frame[16:18])[0]
    if total_len < ihl or len(frame) < 14 + total_len:
        return None
    proto = frame[23]
    src_ip = frame[26:30]
    dst_ip = frame[30:34]
    payload = frame[14 + ihl:14 + total_len]
    return frame[0:6], frame[6:12], proto, src_ip, dst_ip, payload


def ipv6_upper_checksum(src_ip, dst_ip, next_hdr, payload):
    pseudo = src_ip + dst_ip + struct.pack("!IBBBB", len(payload), 0, 0, 0, next_hdr)
    return inet_checksum(pseudo + payload)


def build_ipv6_frame(dst_mac, src_mac, next_hdr, src_ip, dst_ip, payload, hop_limit=64):
    hdr = struct.pack("!IHBB16s16s", 0x60000000, len(payload), next_hdr, hop_limit, src_ip, dst_ip)
    return dst_mac + src_mac + b"\x86\xdd" + hdr + payload


def parse_ipv6_frame(frame):
    """Return `(dst_mac, src_mac, next_hdr, src_ip, dst_ip, payload)` or `None`."""
    if len(frame) < 54 or frame[12:14] != b"\x86\xdd":
        return None
    if (frame[14] >> 4) != 6:
        return None
    plen = struct.unpack("!H", frame[18:20])[0]
    next_hdr = frame[20]
    if len(frame) < 54 + plen:
        return None
    return frame[0:6], frame[6:12], next_hdr, frame[22:38], frame[38:54], frame[54:54 + plen]


def build_icmpv6_packet(src_ip, dst_ip, icmp_type, code, body):
    pkt = struct.pack("!BBH", icmp_type, code, 0) + body
    csum = ipv6_upper_checksum(src_ip, dst_ip, 58, pkt)
    return pkt[:2] + struct.pack("!H", csum) + pkt[4:]


def build_icmpv6_na_frame(dst_mac, src_mac, src_ip, dst_ip, target_ip, solicited=True):
    flags = 0x60000000 if solicited else 0x20000000  # S+O or O
    opt = b"\x02\x01" + src_mac  # Target Link-Layer Address option
    icmp = build_icmpv6_packet(src_ip, dst_ip, 136, 0, struct.pack("!I", flags) + target_ip + opt)
    return build_ipv6_frame(dst_mac, src_mac, 58, src_ip, dst_ip, icmp, hop_limit=255)


def build_icmpv6_echo_frame(dst_mac, src_mac, src_ip, dst_ip, ident, seq, payload):
    icmp = build_icmpv6_packet(
        src_ip, dst_ip, 128, 0, struct.pack("!HH", ident & 0xFFFF, seq & 0xFFFF) + payload,
    )
    return build_ipv6_frame(dst_mac, src_mac, 58, src_ip, dst_ip, icmp)


def build_tcp6_segment(src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload=b"", window=65535):
    tcp = struct.pack(
        "!HHIIBBHHH",
        src_port, dst_port, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
        0x50, flags, window, 0, 0,
    ) + payload
    csum = ipv6_upper_checksum(src_ip, dst_ip, 6, tcp)
    return tcp[:16] + struct.pack("!H", csum) + tcp[18:]


def build_udp6_datagram(src_ip, dst_ip, src_port, dst_port, payload=b""):
    udp = struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload
    csum = ipv6_upper_checksum(src_ip, dst_ip, 17, udp)
    if csum == 0:
        csum = 0xFFFF
    return udp[:6] + struct.pack("!H", csum) + udp[8:]


def recv_eth_frame(sock, stop_event, deadline):
    """Read one 4-byte big-endian length-prefixed Ethernet frame from QEMU's
    `-netdev stream` Unix socket. Returns `None` on EOF, stop, or deadline
    expired before any byte of the next frame arrived. Once a frame header has
    started arriving, reads the entire frame so the stream never desyncs."""
    def recv_n(n, allow_idle_deadline):
        buf = bytearray()
        body_deadline = max(deadline, time.monotonic() + 5.0)
        while len(buf) < n:
            if stop_event.is_set():
                return None
            active_dl = deadline if (allow_idle_deadline and not buf) else body_deadline
            if time.monotonic() >= active_dl:
                return None
            try:
                chunk = sock.recv(n - len(buf))
            except TimeoutError:
                continue
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    hdr = recv_n(4, allow_idle_deadline=True)
    if hdr is None:
        return None
    length = struct.unpack(">I", hdr)[0]
    if length == 0 or length > 65536:
        raise ValueError(f"invalid Ethernet frame length {length}")
    return recv_n(length, allow_idle_deadline=False)


def send_eth_frame(sock, frame):
    """Write one 4-byte big-endian length-prefixed Ethernet frame to QEMU's
    `-netdev stream` Unix socket, padding short frames to 60 bytes."""
    if len(frame) < 60:
        frame = frame + bytes(60 - len(frame))
    sock.sendall(struct.pack(">I", len(frame)) + frame)


def make_ndis_pong_frame():
    return NET_GUEST_MAC + NET_PEER_MAC + NET_NDIS_ETHERTYPE + NET_NDIS_PONG


def run_ndis_echo_peer(directory, stop_event, errors):
    """Host raw-Ethernet peer for `net_peer = "ndis-echo"`. Waits for a custom
    EtherType 0x88B5 ping frame from the guest e1000 NIC and replies with a
    distinct pong frame."""
    try:
        s = _connect_unix(directory, "net.sock", timeout=30.0)
    except (OSError, TimeoutError) as e:
        if not stop_event.is_set():
            errors.append(f"ndis-echo peer failed to connect: {e}")
        return
    seen = []
    replied = False
    try:
        s.settimeout(0.2)
        deadline = time.monotonic() + TIMEOUT
        while not stop_event.is_set() and time.monotonic() < deadline:
            frame = recv_eth_frame(s, stop_event, deadline)
            if frame is None:
                break
            seen.append(f"rx len={len(frame)} dst={frame[0:6].hex()} src={frame[6:12].hex()} type={frame[12:14].hex()}")
            if (
                len(frame) >= 14 + len(NET_NDIS_PING)
                and frame[0:6] == NET_PEER_MAC
                and frame[6:12] == NET_GUEST_MAC
                and frame[12:14] == NET_NDIS_ETHERTYPE
                and frame[14:14 + len(NET_NDIS_PING)] == NET_NDIS_PING
            ):
                send_eth_frame(s, make_ndis_pong_frame())
                seen.append("tx ndis-pong")
                replied = True
    except (OSError, ValueError) as e:
        if not stop_event.is_set():
            errors.append(f"ndis-echo peer I/O error: {e}")
    finally:
        (directory / "net-peer.log").write_text("\n".join(seen) + ("\n" if seen else ""))
        s.close()
    if not replied and not errors:
        errors.append(f"ndis-echo peer did not receive expected guest ping (frames={len(seen)})")


def run_tcpip_peer(directory, stop_event, ready_event, errors, with_udp=False, ready6_event=None):
    """Host IPv4/ARP/ICMP/TCP(/UDP) and IPv6/NDP/ICMPv6/TCPv6/UDPv6 peer
    (`10.0.2.2` / `fe80::5054:ff:fe12:3457`) for `tcpip-peer` and
    `winsock-peer`."""
    try:
        s = _connect_unix(directory, "net.sock", timeout=30.0)
    except (OSError, TimeoutError) as e:
        if not stop_event.is_set():
            errors.append(f"tcpip-peer failed to connect: {e}")
        return
    log_lines = []
    guest_ipv6 = [None]

    def maybe_handle_ipv6_ndp(frame):
        v6 = parse_ipv6_frame(frame)
        if v6 is None:
            return None
        _dmac, smac, nh, sip, dip, pay = v6
        extra = f" icmp6={pay[0]}" if nh == 58 and pay else ""
        log_lines.append(f"rx ipv6 nh={nh}{extra} sip={sip.hex()} dip={dip.hex()}")
        if smac == NET_GUEST_MAC and sip[:2] == b"\xfe\x80" and guest_ipv6[0] is None:
            guest_ipv6[0] = sip
            log_lines.append(f"learned guest ipv6={sip.hex()} from src")
        if nh == 58 and len(pay) >= 24 and pay[0] == 135:  # Neighbor Solicitation
            target = pay[8:24]
            if smac == NET_GUEST_MAC and sip == bytes(16) and target[:2] == b"\xfe\x80" and guest_ipv6[0] is None:
                guest_ipv6[0] = target
                log_lines.append(f"learned guest ipv6={target.hex()} from DAD NS")
            if target == NET_PEER_IPV6 and sip != bytes(16):
                na = build_icmpv6_na_frame(smac, NET_PEER_MAC, NET_PEER_IPV6, sip, NET_PEER_IPV6, solicited=True)
                send_eth_frame(s, na)
                log_lines.append(f"tx ndp-na to {sip.hex()}")
        return v6

    def maybe_reply_arp(frame):
        maybe_handle_ipv6_ndp(frame)
        if len(frame) >= 42 and frame[12:14] == b"\x08\x06":
            htype, ptype, hlen, plen, op = struct.unpack("!HHBBH", frame[14:22])
            sha, spa, _tha, tpa = frame[22:28], frame[28:32], frame[32:38], frame[38:42]
            if htype == 1 and ptype == 0x0800 and hlen == 6 and plen == 4:
                log_lines.append(
                    f"rx arp op={op} spa={'.'.join(str(b) for b in spa)} "
                    f"tpa={'.'.join(str(b) for b in tpa)} sha={sha.hex()}"
                )
                if op == 1 and tpa == NET_PEER_IP:
                    reply = build_arp_frame(2, NET_PEER_MAC, NET_PEER_IP, sha, spa)
                    send_eth_frame(s, reply)
                    log_lines.append(f"tx arp-reply to {sha.hex()}")
                return (op, sha, spa, tpa)
        return None

    def recv_until(timeout_s, predicate):
        dl = min(time.monotonic() + timeout_s, overall_deadline)
        while not stop_event.is_set() and time.monotonic() < dl:
            frame = recv_eth_frame(s, stop_event, dl)
            if frame is None:
                return None
            arp = maybe_reply_arp(frame)
            res = predicate(frame, arp)
            if res is not None:
                return res
        return None

    try:
        s.settimeout(0.2)
        overall_deadline = time.monotonic() + TIMEOUT
        # Wait for guest WSK listener on 10.0.2.15:7778 while answering ARP.
        while not stop_event.is_set() and not ready_event.is_set() and time.monotonic() < overall_deadline:
            step_dl = min(time.monotonic() + 0.25, overall_deadline)
            frame = recv_eth_frame(s, stop_event, step_dl)
            if frame is not None:
                maybe_reply_arp(frame)
        if stop_event.is_set() or not ready_event.is_set():
            if not stop_event.is_set():
                errors.append("tcpip-peer timed out waiting for NK-NET-TCP-READY")
            return

        # 1. ARP request for 10.0.2.15 -> expect guest MAC 52:54:00:12:34:56.
        guest_mac = None
        for attempt in range(4):
            req = build_arp_frame(1, NET_PEER_MAC, NET_PEER_IP, bytes(6), NET_GUEST_IP)
            send_eth_frame(s, req)
            log_lines.append(f"tx arp-req attempt={attempt}")
            guest_mac = recv_until(
                2.0,
                lambda _f, arp: arp[1]
                if arp and arp[0] == 2 and arp[2] == NET_GUEST_IP and arp[1] == NET_GUEST_MAC
                else None,
            )
            if guest_mac is not None:
                break
        if guest_mac != NET_GUEST_MAC:
            errors.append(f"tcpip-peer ARP resolution for 10.0.2.15 failed (got {guest_mac!r})")
            return
        log_lines.append(f"arp ok mac={guest_mac.hex()}")

        # 2. ICMP Echo Request -> expect matching ICMP Echo Reply.
        icmp_ok = False
        for seq in range(1, 5):
            pkt = build_icmp_echo_frame(
                NET_GUEST_MAC, NET_PEER_MAC, NET_PEER_IP, NET_GUEST_IP,
                NET_ICMP_ID, seq, NET_ICMP_PAYLOAD,
            )
            send_eth_frame(s, pkt)
            log_lines.append(f"tx icmp-echo seq={seq}")

            def match_icmp(frame, _arp, expected_seq=seq):
                parsed = parse_ipv4_frame(frame)
                if not parsed:
                    return None
                dst_m, src_m, proto, src_ip, dst_ip, pay = parsed
                if (
                    dst_m == NET_PEER_MAC and src_m == NET_GUEST_MAC
                    and proto == 1 and src_ip == NET_GUEST_IP and dst_ip == NET_PEER_IP
                    and len(pay) >= 8 + len(NET_ICMP_PAYLOAD)
                ):
                    itype, icode, _csum, iid, iseq = struct.unpack("!BBHHH", pay[:8])
                    body = pay[8:8 + len(NET_ICMP_PAYLOAD)]
                    log_lines.append(f"rx icmp type={itype} code={icode} id={iid:#x} seq={iseq} body={body!r}")
                    if itype == 0 and icode == 0 and iid == NET_ICMP_ID and iseq == expected_seq and body == NET_ICMP_PAYLOAD:
                        return True
                return None

            if recv_until(2.0, match_icmp):
                icmp_ok = True
                break
        if not icmp_ok:
            errors.append("tcpip-peer did not receive matching ICMP Echo Reply from 10.0.2.15")
            return
        log_lines.append("icmp ok")

        # 3. TCP 3-way handshake + payload echo against 10.0.2.15:7778.
        ip_id = 100

        def send_tcp(seq_n, ack_n, flags, payload=b""):
            nonlocal ip_id
            ip_id += 1
            seg = build_tcp_segment(
                NET_PEER_IP, NET_GUEST_IP, NET_PEER_PORT, NET_TCP_PORT,
                seq_n, ack_n, flags, payload,
            )
            send_eth_frame(
                s,
                build_ipv4_frame(NET_GUEST_MAC, NET_PEER_MAC, 6, NET_PEER_IP, NET_GUEST_IP, seg, ident=ip_id),
            )

        def parse_tcp_from_guest(frame):
            parsed = parse_ipv4_frame(frame)
            if not parsed:
                return None
            dst_m, src_m, proto, src_ip, dst_ip, pay = parsed
            if (
                dst_m != NET_PEER_MAC or src_m != NET_GUEST_MAC
                or proto != 6 or src_ip != NET_GUEST_IP or dst_ip != NET_PEER_IP
                or len(pay) < 20
            ):
                return None
            sp, dp, seq_n, ack_n, off_r, flags = struct.unpack("!HHIIBB", pay[:14])
            hdr_len = (off_r >> 4) * 4
            if sp != NET_TCP_PORT or dp != NET_PEER_PORT or hdr_len < 20 or len(pay) < hdr_len:
                return None
            return (seq_n, ack_n, flags, pay[hdr_len:])

        cli_seq = 0x1000
        syn_ack = None
        for attempt in range(4):
            send_tcp(cli_seq, 0, 0x02)  # SYN
            log_lines.append(f"tx tcp-syn attempt={attempt}")

            def match_syn_ack(frame, _arp):
                t = parse_tcp_from_guest(frame)
                if t is None:
                    return None
                seq_n, ack_n, flags, _data = t
                log_lines.append(f"rx tcp flags={flags:#x} seq={seq_n:#x} ack={ack_n:#x}")
                if (flags & 0x12) == 0x12 and ack_n == ((cli_seq + 1) & 0xFFFFFFFF):
                    return seq_n
                return None

            syn_ack = recv_until(2.0, match_syn_ack)
            if syn_ack is not None:
                break
        if syn_ack is None:
            errors.append("tcpip-peer TCP SYN to 10.0.2.15:7778 received no SYN+ACK")
            return

        cli_seq = (cli_seq + 1) & 0xFFFFFFFF
        srv_next = (syn_ack + 1) & 0xFFFFFFFF
        send_tcp(cli_seq, srv_next, 0x10)  # ACK
        send_tcp(cli_seq, srv_next, 0x18, NET_TCP_PAYLOAD)  # PSH+ACK
        cli_seq = (cli_seq + len(NET_TCP_PAYLOAD)) & 0xFFFFFFFF
        log_lines.append(f"tx tcp-data len={len(NET_TCP_PAYLOAD)}")

        echoed = bytearray()
        data_deadline = min(time.monotonic() + 8.0, overall_deadline)
        while not stop_event.is_set() and time.monotonic() < data_deadline and len(echoed) < len(NET_TCP_PAYLOAD):
            frame = recv_eth_frame(s, stop_event, data_deadline)
            if frame is None:
                break
            maybe_reply_arp(frame)
            t = parse_tcp_from_guest(frame)
            if t is None:
                continue
            seq_n, ack_n, flags, data = t
            log_lines.append(f"rx tcp flags={flags:#x} seq={seq_n:#x} ack={ack_n:#x} len={len(data)}")
            if data and seq_n == srv_next:
                echoed.extend(data)
                srv_next = (srv_next + len(data)) & 0xFFFFFFFF
                send_tcp(cli_seq, srv_next, 0x10)  # ACK
            if flags & 0x01:  # FIN
                srv_next = (srv_next + 1) & 0xFFFFFFFF
                send_tcp(cli_seq, srv_next, 0x10)
                break
            if flags & 0x04:  # RST
                break

        if bytes(echoed) != NET_TCP_PAYLOAD:
            errors.append(f"tcpip-peer TCP echo mismatch: got {bytes(echoed)!r}, expected {NET_TCP_PAYLOAD!r}")
            return
        log_lines.append("tcp echo ok")
        send_tcp(cli_seq, srv_next, 0x11)  # FIN+ACK
        cli_seq = (cli_seq + 1) & 0xFFFFFFFF
        # Answer any final FIN/ACK while guest finishes teardown.
        fin_dl = min(time.monotonic() + 2.0, overall_deadline)
        while not stop_event.is_set() and time.monotonic() < fin_dl:
            frame = recv_eth_frame(s, stop_event, fin_dl)
            if frame is None:
                break
            maybe_reply_arp(frame)
            t = parse_tcp_from_guest(frame)
            if t is not None and (t[2] & 0x01):
                srv_next = (t[0] + len(t[3]) + 1) & 0xFFFFFFFF
                send_tcp(cli_seq, srv_next, 0x10)
                break

        if with_udp:
            # 4. External UDP datagram echo against 10.0.2.15:7779.
            def match_udp_echo(frame, _arp):
                ip = parse_ipv4_frame(frame)
                if ip is None:
                    return None
                _, _, proto, sip, dip, pay = ip
                if proto != 17 or sip != NET_GUEST_IP or dip != NET_PEER_IP or len(pay) < 8:
                    return None
                sport, dport, ulen, _ = struct.unpack("!HHHH", pay[:8])
                if sport != NET_UDP_PORT or dport != NET_UDP_PEER_PORT or ulen < 8:
                    return None
                return pay[8:ulen]

            udp_ok = False
            for _attempt in range(4):
                ip_id += 1
                udp = build_udp_datagram(
                    NET_PEER_IP, NET_GUEST_IP, NET_UDP_PEER_PORT, NET_UDP_PORT, NET_UDP_PAYLOAD,
                )
                send_eth_frame(
                    s, build_ipv4_frame(guest_mac, NET_PEER_MAC, 17, NET_PEER_IP, NET_GUEST_IP, udp, ident=ip_id),
                )
                got_udp = recv_until(2.0, match_udp_echo)
                if got_udp == NET_UDP_PAYLOAD:
                    udp_ok = True
                    break
            if not udp_ok:
                errors.append(
                    f"winsock-peer UDP echo against 10.0.2.15:{NET_UDP_PORT} failed"
                )
                return
            log_lines.append("udp echo ok")

            if ready6_event is not None:
                # 5. Wait for guest IPv6 listeners (`NK-NET-TCP6-READY`), answering ARP/NDP.
                while not stop_event.is_set() and not ready6_event.is_set() and time.monotonic() < overall_deadline:
                    step_dl = min(time.monotonic() + 0.25, overall_deadline)
                    frame = recv_eth_frame(s, stop_event, step_dl)
                    if frame is not None:
                        maybe_reply_arp(frame)
                if stop_event.is_set() or not ready6_event.is_set():
                    if not stop_event.is_set():
                        errors.append("winsock-peer timed out waiting for NK-NET-TCP6-READY")
                    return

                # 6. ICMPv6 Echo Request (discovers guest link-local if not yet learned).
                icmp6_ok = False
                for seq in range(1, 5):
                    dst6 = guest_ipv6[0] or NET_ALL_NODES_IPV6
                    dmac6 = guest_mac if guest_ipv6[0] else NET_ALL_NODES_MAC
                    pkt = build_icmpv6_echo_frame(
                        dmac6, NET_PEER_MAC, NET_PEER_IPV6, dst6, NET_ICMP_ID, seq, NET_ICMP_PAYLOAD,
                    )
                    send_eth_frame(s, pkt)

                    def match_icmp6_reply(frame, _arp, expected_seq=seq):
                        v6 = parse_ipv6_frame(frame)
                        if v6 is None:
                            return None
                        _, smac, nh, sip, dip, pay = v6
                        if smac != guest_mac or nh != 58 or dip != NET_PEER_IPV6 or len(pay) < 8:
                            return None
                        itype, icode, _, rid, rseq = struct.unpack("!BBHHH", pay[:8])
                        if itype == 129 and icode == 0 and rid == NET_ICMP_ID and rseq == expected_seq and pay[8:] == NET_ICMP_PAYLOAD:
                            if guest_ipv6[0] is None:
                                guest_ipv6[0] = sip
                            return True
                        return None

                    if recv_until(2.0, match_icmp6_reply):
                        icmp6_ok = True
                        break
                if not icmp6_ok or guest_ipv6[0] is None:
                    errors.append("winsock-peer ICMPv6 Echo Reply failed")
                    return
                g6 = guest_ipv6[0]
                log_lines.append(f"icmp6 ok addr={g6.hex()}")

                # 7. External IPv6 TCP 3-way handshake + payload echo against [g6]:7780.
                cseq6 = 0x20001000
                snext6 = None

                def send_tcp6(seq_n, ack_n, flags, payload=b""):
                    seg = build_tcp6_segment(
                        NET_PEER_IPV6, g6, NET_PEER_PORT + 10, NET_TCP6_PORT, seq_n, ack_n, flags, payload,
                    )
                    send_eth_frame(s, build_ipv6_frame(guest_mac, NET_PEER_MAC, 6, NET_PEER_IPV6, g6, seg))

                def parse_tcp6_from_guest(frame):
                    v6 = parse_ipv6_frame(frame)
                    if v6 is None:
                        return None
                    _, _, nh, sip, dip, pay = v6
                    if nh != 6 or sip != g6 or dip != NET_PEER_IPV6 or len(pay) < 20:
                        return None
                    sport, dport, tseq, tack, doff_res, tflags = struct.unpack("!HHIIBB", pay[:14])
                    hdr_len = (doff_res >> 4) * 4
                    if sport != NET_TCP6_PORT or dport != NET_PEER_PORT + 10 or hdr_len < 20 or len(pay) < hdr_len:
                        return None
                    return tseq, tack, tflags, pay[hdr_len:]

                for _ in range(4):
                    send_tcp6(cseq6, 0, 0x02)  # SYN
                    synack = recv_until(
                        2.0,
                        lambda f, _a: t if (t := parse_tcp6_from_guest(f)) and (t[2] & 0x12) == 0x12 and t[1] == cseq6 + 1 else None,
                    )
                    if synack is not None:
                        snext6 = (synack[0] + 1) & 0xFFFFFFFF
                        break
                if snext6 is None:
                    errors.append("winsock-peer IPv6 TCP SYN received no SYN+ACK")
                    return
                cseq6 = (cseq6 + 1) & 0xFFFFFFFF
                send_tcp6(cseq6, snext6, 0x10)
                send_tcp6(cseq6, snext6, 0x18, NET_TCP6_PAYLOAD)
                cseq6 = (cseq6 + len(NET_TCP6_PAYLOAD)) & 0xFFFFFFFF

                echoed6 = bytearray()
                echo6_dl = min(time.monotonic() + 8.0, overall_deadline)
                while len(echoed6) < len(NET_TCP6_PAYLOAD) and time.monotonic() < echo6_dl:
                    pkt = recv_until(1.5, lambda f, _a: parse_tcp6_from_guest(f))
                    if pkt is None:
                        break
                    tseq, _tack, tflags, tpay = pkt
                    if tpay:
                        echoed6.extend(tpay)
                        snext6 = (tseq + len(tpay)) & 0xFFFFFFFF
                        send_tcp6(cseq6, snext6, 0x10)
                    if tflags & 0x01:
                        snext6 = (snext6 + 1) & 0xFFFFFFFF
                        send_tcp6(cseq6, snext6, 0x10)
                        break
                    if tflags & 0x04:
                        break
                if bytes(echoed6) != NET_TCP6_PAYLOAD:
                    errors.append(f"winsock-peer IPv6 TCP echo mismatch: got {bytes(echoed6)!r}")
                    return
                send_tcp6(cseq6, snext6, 0x11)
                log_lines.append("tcp6 echo ok")

                # 8. External IPv6 UDP datagram echo against [g6]:7781.
                def match_udp6_echo(frame, _arp):
                    v6 = parse_ipv6_frame(frame)
                    if v6 is None:
                        return None
                    _, _, nh, sip, dip, pay = v6
                    if nh != 17 or sip != g6 or dip != NET_PEER_IPV6 or len(pay) < 8:
                        return None
                    sport, dport, ulen, _ = struct.unpack("!HHHH", pay[:8])
                    if sport != NET_UDP6_PORT or dport != NET_UDP_PEER_PORT + 10 or ulen < 8:
                        return None
                    return pay[8:ulen]

                udp6_ok = False
                for _ in range(4):
                    udp6 = build_udp6_datagram(
                        NET_PEER_IPV6, g6, NET_UDP_PEER_PORT + 10, NET_UDP6_PORT, NET_UDP6_PAYLOAD,
                    )
                    send_eth_frame(s, build_ipv6_frame(guest_mac, NET_PEER_MAC, 17, NET_PEER_IPV6, g6, udp6))
                    if recv_until(2.0, match_udp6_echo) == NET_UDP6_PAYLOAD:
                        udp6_ok = True
                        break
                if not udp6_ok:
                    errors.append("winsock-peer IPv6 UDP echo failed")
                    return
                log_lines.append("ipv6 echo ok")
    except Exception as e:
        if not stop_event.is_set():
            errors.append(f"tcpip-peer error: {e}")
    finally:
        (directory / "net-peer.log").write_text("\n".join(log_lines) + ("\n" if log_lines else ""))
        s.close()


NET_DHCP_LEASE_IP = bytes([10, 0, 2, 20])
NET_DHCP_MASK = bytes([255, 255, 255, 0])
NET_STAGE4_TCP_PORT = 7790
NET_STAGE4_UDP6_PORT = 7791
DHCP_MAGIC_COOKIE = b"\x63\x82\x53\x63"


def _parse_dhcp_options(opts):
    parsed = {}
    i = 0
    while i < len(opts):
        code = opts[i]
        i += 1
        if code == 0:
            continue
        if code == 255:
            break
        if i >= len(opts):
            break
        olen = opts[i]
        i += 1
        if i + olen > len(opts):
            break
        parsed[code] = opts[i:i + olen]
        i += olen
    return parsed


def _build_dhcp_reply(xid, flags, chaddr, msg_type, yiaddr, server_ip):
    hdr = struct.pack(
        "!BBBBIHH4s4s4s4s16s64s128s",
        2, 1, 6, 0,  # BOOTREPLY, Ethernet, hlen=6, hops=0
        xid, 0, flags,
        bytes(4), yiaddr, server_ip, bytes(4),
        chaddr + bytes(16 - len(chaddr)),
        bytes(64), bytes(128),
    )
    opts = bytearray(DHCP_MAGIC_COOKIE)
    opts += bytes([53, 1, msg_type])  # DHCP Message Type (2=OFFER, 5=ACK)
    opts += bytes([54, 4]) + server_ip  # Server Identifier
    opts += bytes([51, 4]) + struct.pack("!I", 3600)  # Lease Time
    opts += bytes([1, 4]) + NET_DHCP_MASK  # Subnet Mask
    opts += bytes([3, 4]) + server_ip  # Router
    opts += bytes([6, 4]) + server_ip  # DNS Server
    dom = b"nk.test"
    opts += bytes([15, len(dom)]) + dom  # Domain Name
    opts += b"\xff"
    while len(hdr) + len(opts) < 300:
        opts += b"\x00"
    return hdr + bytes(opts)


def _parse_dns_name(pkt, off):
    labels = []
    cur = off
    while cur < len(pkt):
        n = pkt[cur]
        cur += 1
        if n == 0:
            return ".".join(labels), cur
        if n & 0xC0 or cur + n > len(pkt):
            return None, off
        labels.append(pkt[cur:cur + n].decode("ascii", errors="replace"))
        cur += n
    return None, off


def _build_dns_reply(req):
    if len(req) < 12:
        return None
    txid, flags, qdcount, _, _, _ = struct.unpack("!HHHHHH", req[:12])
    if qdcount < 1:
        return None
    qname, qend = _parse_dns_name(req, 12)
    if qname is None or qend + 4 > len(req):
        return None
    qtype, qclass = struct.unpack("!HH", req[qend:qend + 4])
    question = req[12:qend + 4]
    rd = flags & 0x0100
    low = qname.lower().rstrip(".")
    if qclass == 1 and low == "nk.test" and qtype == 1:  # A
        rflags = 0x8180 | rd  # QR=1, AA=0, RA=1, NOERROR
        ans = struct.pack("!HHHIH", 0xC00C, 1, 1, 300, 4) + NET_PEER_IP
        return (qname, qtype, struct.pack("!HHHHHH", txid, rflags, 1, 1, 0, 0) + question + ans)
    if qclass == 1 and low == "nk.test" and qtype == 28:  # AAAA
        rflags = 0x8180 | rd
        ans = struct.pack("!HHHIH", 0xC00C, 28, 1, 300, 16) + NET_PEER_IPV6
        return (qname, qtype, struct.pack("!HHHHHH", txid, rflags, 1, 1, 0, 0) + question + ans)
    rflags = 0x8183 | rd  # NXDOMAIN
    return (qname, qtype, struct.pack("!HHHHHH", txid, rflags, 1, 0, 0, 0) + question)


def run_stage4_peer(directory, stop_event, errors):
    """Host Phase 11 Stage 4 peer (`10.0.2.2` / `fe80::5054:ff:fe12:3457`):
    serves ARP, NDP, RFC 2131 DHCPv4 DORA (leasing `10.0.2.20/24` with DNS
    `10.0.2.2`), RFC 1035 DNS (`nk.test` -> `A 10.0.2.2` and `AAAA
    fe80::5054:ff:fe12:3457`), IPv4 TCP echo on port 7790, and IPv6 UDP echo
    on port 7791."""
    try:
        s = _connect_unix(directory, "net.sock", timeout=30.0)
    except (OSError, TimeoutError) as e:
        if not stop_event.is_set():
            errors.append(f"stage4-peer failed to connect: {e}")
        return
    log_lines = []
    ip_id = 500
    tcp_state = {}  # (sip, sport) -> [sseq, cnext]
    try:
        s.settimeout(0.2)
        overall_deadline = time.monotonic() + TIMEOUT
        while not stop_event.is_set() and time.monotonic() < overall_deadline:
            step_dl = min(time.monotonic() + 0.25, overall_deadline)
            frame = recv_eth_frame(s, stop_event, step_dl)
            if frame is None:
                continue

            # ARP responder for 10.0.2.2
            if len(frame) >= 42 and frame[12:14] == b"\x08\x06":
                htype, ptype, hlen, plen, op = struct.unpack("!HHBBH", frame[14:22])
                sha, spa, _tha, tpa = frame[22:28], frame[28:32], frame[32:38], frame[38:42]
                if htype == 1 and ptype == 0x0800 and hlen == 6 and plen == 4 and op == 1 and tpa == NET_PEER_IP:
                    send_eth_frame(s, build_arp_frame(2, NET_PEER_MAC, NET_PEER_IP, sha, spa))
                    log_lines.append(f"tx arp-reply to {sha.hex()} spa={'.'.join(str(b) for b in spa)}")
                continue

            # IPv6: NDP NS->NA + UDPv6 DNS(53) & echo(7791)
            v6 = parse_ipv6_frame(frame)
            if v6 is not None:
                _dmac, smac, nh, sip, dip, pay = v6
                if nh == 58 and len(pay) >= 24 and pay[0] == 135:
                    target = pay[8:24]
                    if target == NET_PEER_IPV6 and sip != bytes(16):
                        na = build_icmpv6_na_frame(smac, NET_PEER_MAC, NET_PEER_IPV6, sip, NET_PEER_IPV6, solicited=True)
                        send_eth_frame(s, na)
                        log_lines.append(f"tx ndp-na to {sip.hex()}")
                elif nh == 17 and dip == NET_PEER_IPV6 and len(pay) >= 8:
                    sport, dport, ulen, _ = struct.unpack("!HHHH", pay[:8])
                    upay = pay[8:ulen]
                    if dport == 53:
                        res = _build_dns_reply(upay)
                        if res is not None:
                            qname, qtype, reply = res
                            udp = build_udp6_datagram(NET_PEER_IPV6, sip, 53, sport, reply)
                            send_eth_frame(s, build_ipv6_frame(smac, NET_PEER_MAC, 17, NET_PEER_IPV6, sip, udp))
                            log_lines.append(f"dns6 q={qname} type={qtype}")
                    elif dport == NET_STAGE4_UDP6_PORT:
                        udp = build_udp6_datagram(NET_PEER_IPV6, sip, NET_STAGE4_UDP6_PORT, sport, upay)
                        send_eth_frame(s, build_ipv6_frame(smac, NET_PEER_MAC, 17, NET_PEER_IPV6, sip, udp))
                        log_lines.append(f"stage4 udp6 echo ok len={len(upay)}")
                continue

            # IPv4: ICMP(1), DHCPv4(67), DNS(53), TCP echo(7790)
            v4 = parse_ipv4_frame(frame)
            if v4 is None:
                continue
            _dmac, smac, proto, sip, dip, pay = v4
            if proto == 1 and dip == NET_PEER_IP and len(pay) >= 8 and pay[0] == 8:
                ident, seq = struct.unpack("!HH", pay[4:8])
                reply_icmp = struct.pack("!BBHHH", 0, 0, 0, ident, seq) + pay[8:]
                csum = inet_checksum(reply_icmp)
                reply_icmp = reply_icmp[:2] + struct.pack("!H", csum) + reply_icmp[4:]
                ip_id += 1
                send_eth_frame(s, build_ipv4_frame(smac, NET_PEER_MAC, 1, NET_PEER_IP, sip, reply_icmp, ident=ip_id))
                log_lines.append(
                    f"stage4 icmp4 echo ok src={'.'.join(str(b) for b in sip)} id={ident:#x} seq={seq}"
                )
            elif proto == 17 and len(pay) >= 8:
                sport, dport, ulen, _ = struct.unpack("!HHHH", pay[:8])
                upay = pay[8:ulen]
                if dport == 67 and len(upay) >= 240 and upay[236:240] == DHCP_MAGIC_COOKIE:
                    op = upay[0]
                    xid = struct.unpack("!I", upay[4:8])[0]
                    flags = struct.unpack("!H", upay[10:12])[0]
                    chaddr = upay[28:34]
                    opts = _parse_dhcp_options(upay[240:])
                    mtype = opts.get(53, b"\x00")[0]
                    if op == 1 and mtype in (1, 3):
                        rtype = 2 if mtype == 1 else 5
                        reply = _build_dhcp_reply(xid, flags, chaddr, rtype, NET_DHCP_LEASE_IP, NET_PEER_IP)
                        dst_ip = b"\xff\xff\xff\xff" if (flags & 0x8000 or sip == bytes(4)) else sip
                        dst_mac = b"\xff\xff\xff\xff\xff\xff" if dst_ip == b"\xff\xff\xff\xff" else smac
                        ip_id += 1
                        udp = build_udp_datagram(NET_PEER_IP, dst_ip, 67, sport, reply)
                        send_eth_frame(s, build_ipv4_frame(dst_mac, NET_PEER_MAC, 17, NET_PEER_IP, dst_ip, udp, ident=ip_id))
                        if mtype == 1:
                            log_lines.append(f"dhcp discover->offer xid={xid:#x} lease=10.0.2.20")
                        else:
                            log_lines.append(f"dhcp ack ok xid={xid:#x} lease=10.0.2.20")
                elif dport == 53 and dip == NET_PEER_IP:
                    res = _build_dns_reply(upay)
                    if res is not None:
                        qname, qtype, reply = res
                        ip_id += 1
                        udp = build_udp_datagram(NET_PEER_IP, sip, 53, sport, reply)
                        send_eth_frame(s, build_ipv4_frame(smac, NET_PEER_MAC, 17, NET_PEER_IP, sip, udp, ident=ip_id))
                        if qname.lower().rstrip(".") == "nk.test" and qtype == 1:
                            log_lines.append("dns A ok")
                        elif qname.lower().rstrip(".") == "nk.test" and qtype == 28:
                            log_lines.append("dns AAAA ok")
                        else:
                            log_lines.append(f"dns q={qname} type={qtype}")
            elif proto == 6 and dip == NET_PEER_IP and len(pay) >= 20:
                sport, dport, tseq, tack, doff_res, tflags = struct.unpack("!HHIIBB", pay[:14])
                hdr_len = (doff_res >> 4) * 4
                if dport != NET_STAGE4_TCP_PORT or hdr_len < 20 or len(pay) < hdr_len:
                    continue
                tpay = pay[hdr_len:]
                key = (sip, sport)
                if tflags & 0x02:  # SYN
                    sseq = 0x30001000
                    cnext = (tseq + 1) & 0xFFFFFFFF
                    tcp_state[key] = [sseq + 1, cnext]
                    ip_id += 1
                    seg = build_tcp_segment(NET_PEER_IP, sip, NET_STAGE4_TCP_PORT, sport, sseq, cnext, 0x12)
                    send_eth_frame(s, build_ipv4_frame(smac, NET_PEER_MAC, 6, NET_PEER_IP, sip, seg, ident=ip_id))
                elif key in tcp_state:
                    sseq, cnext = tcp_state[key]
                    if tpay:
                        cnext = (tseq + len(tpay)) & 0xFFFFFFFF
                        ip_id += 1
                        seg = build_tcp_segment(NET_PEER_IP, sip, NET_STAGE4_TCP_PORT, sport, sseq, cnext, 0x18, tpay)
                        send_eth_frame(s, build_ipv4_frame(smac, NET_PEER_MAC, 6, NET_PEER_IP, sip, seg, ident=ip_id))
                        sseq = (sseq + len(tpay)) & 0xFFFFFFFF
                        tcp_state[key] = [sseq, cnext]
                        log_lines.append(f"stage4 tcp4 echo ok src={'.'.join(str(b) for b in sip)} len={len(tpay)}")
                    if tflags & 0x01:  # FIN
                        cnext = (cnext + 1) & 0xFFFFFFFF
                        ip_id += 1
                        seg = build_tcp_segment(NET_PEER_IP, sip, NET_STAGE4_TCP_PORT, sport, sseq, cnext, 0x11)
                        send_eth_frame(s, build_ipv4_frame(smac, NET_PEER_MAC, 6, NET_PEER_IP, sip, seg, ident=ip_id))
                        tcp_state.pop(key, None)
    except Exception as e:
        if not stop_event.is_set():
            errors.append(f"stage4-peer error: {e}")
    finally:
        (directory / "net-peer.log").write_text("\n".join(log_lines) + ("\n" if log_lines else ""))
        s.close()


class QmpSession:
    """Persistent QMP connection supporting command replies and async events
    (such as `DEVICE_DELETED`) for host-driven USB hotplug scenarios.

    Uses raw `socket.recv()` with an internal byte buffer rather than
    `socket.makefile()`, because a `TimeoutError` on a Python `BufferedReader`
    invalidates the file wrapper and drops subsequent reads."""

    def __init__(self, directory=None, sock=None, stop_event=None):
        self.stop_event = stop_event
        if sock is None:
            self.sock = _connect_unix(directory, "qmp.sock", timeout=30.0)
        else:
            self.sock = sock
        self._buf = bytearray()
        self.events = []
        greeting = self._readline(timeout=20.0)
        if not greeting:
            raise OSError("QMP socket closed before greeting")
        json.loads(greeting)
        self.execute("qmp_capabilities")

    def close(self):
        self.sock.close()

    def _readline(self, timeout):
        deadline = time.monotonic() + timeout
        while True:
            if self.stop_event is not None and self.stop_event.is_set():
                raise TimeoutError("QMP session stopped")
            nl = self._buf.find(b"\n")
            if nl != -1:
                line = bytes(self._buf[:nl + 1])
                del self._buf[:nl + 1]
                return line.decode("utf-8")
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("timed out reading QMP line")
            slice_t = min(rem, 0.2 if self.stop_event is not None else 1.0)
            self.sock.settimeout(slice_t)
            try:
                chunk = self.sock.recv(4096)
            except TimeoutError:
                continue
            if not chunk:
                return ""
            self._buf.extend(chunk)

    def execute(self, cmd, arguments=None, timeout=20.0):
        req = {"execute": cmd}
        if arguments is not None:
            req["arguments"] = arguments
        self.sock.settimeout(timeout)
        self.sock.sendall((json.dumps(req) + "\n").encode("utf-8"))
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"timed out waiting for QMP reply to {cmd}")
            line = self._readline(timeout=rem)
            if not line:
                raise OSError("QMP socket closed")
            msg = json.loads(line)
            if "event" in msg:
                self.events.append(msg)
                continue
            if "error" in msg:
                raise RuntimeError(f"QMP {cmd} failed: {msg['error']}")
            if "return" in msg:
                return msg["return"]

    def wait_event(self, name, device_id=None, timeout=20.0):
        deadline = time.monotonic() + timeout
        while True:
            for i, ev in enumerate(self.events):
                if ev.get("event") == name and (
                    device_id is None or ev.get("data", {}).get("device") == device_id
                ):
                    return self.events.pop(i)
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"timed out waiting for QMP event {name} ({device_id})")
            line = self._readline(timeout=rem)
            if not line:
                raise OSError("QMP socket closed while waiting for event")
            msg = json.loads(line)
            if "event" in msg:
                self.events.append(msg)


def _qmp_type_ascii(session, text):
    for chord in screendump.ascii_to_qcodes(text):
        session.execute("send-key", {
            "keys": [{"type": "qcode", "data": k} for k in chord],
            "hold-time": 40,
        })
        time.sleep(0.06)


def handle_qmp_marker(session, line, errors, actions, directory=None, console_nonce=None):
    """Execute one host QMP step requested by a guest serial marker."""
    text = line.decode(errors="replace").strip()
    try:
        if "NK-QMP-ADD-KBD" in text:
            session.execute("device_add", {
                "driver": "usb-kbd", "bus": "xhci.0", "port": "1", "id": "kbd0",
            })
            actions.append("add-kbd")
        elif "NK-QMP-DEL-KBD" in text:
            session.execute("device_del", {"id": "kbd0"})
            session.wait_event("DEVICE_DELETED", device_id="kbd0", timeout=20.0)
            actions.append("del-kbd")
        elif "NK-QMP-CON-READY" in text:
            if directory is None or not console_nonce:
                errors.append("NK-QMP-CON-READY received without console_nonce/directory")
                return
            f0 = directory / "frame0_ready.ppm"
            f1 = directory / "frame1_vid.ppm"
            f2 = directory / "frame2_type.ppm"
            session.execute("screendump", {"filename": str(f0.resolve())})
            _qmp_type_ascii(session, f"echo NKVID_{console_nonce}\n")
            time.sleep(1.5)
            session.execute("screendump", {"filename": str(f1.resolve())})
            _qmp_type_ascii(session, f"echo NKDISK_{console_nonce}>p10.txt\n")
            time.sleep(1.0)
            _qmp_type_ascii(session, "type p10.txt\n")
            time.sleep(1.5)
            session.execute("screendump", {"filename": str(f2.resolve())})
            _qmp_type_ascii(session, "exit 7\n")
            actions.append("con-session")
        elif "NK-QMP-KEYS " in text:
            seq_name = text.split("NK-QMP-KEYS ", 1)[1].split()[0]
            keys = QMP_KEY_SEQS.get(seq_name)
            if not keys:
                errors.append(f"unknown QMP key sequence {seq_name!r}")
                return
            for chord in keys:
                session.execute("send-key", {
                    "keys": [{"type": "qcode", "data": k} for k in chord],
                    "hold-time": 40,
                })
                time.sleep(0.08)
            actions.append(f"keys:{seq_name}")
    except (OSError, RuntimeError, TimeoutError, ValueError) as e:
        errors.append(f"QMP action failed for {text!r}: {e}")


FATAL_MARKERS = (b"BUGCHECK", b"NK-VERIFY", b"KERNEL PANIC")
# A guest that prints nothing for this long before its timeout is waiting
# for something; one that keeps printing is slow.
STALL_SECONDS = 30.0


class SerialTap:
    """Copy a guest's serial output to `<directory>/serial.log` as it
    arrives, and note in `serial.times` when each line did.

    `serial.times` has one line for each line of the log: the seconds since
    the tap started, by the host's clock. `observe` is called with each line,
    as bytes, from the tap's own thread. `fatal` is set by a line that says
    the kernel stopped."""

    def __init__(self, proc, directory, observe=None):
        self.path = directory / "serial.log"
        self.times_path = directory / "serial.times"
        self.fatal = threading.Event()
        self._stream = proc.stdout
        self._observe = observe
        self._start = time.monotonic()
        self._arrivals = []
        self._thread = threading.Thread(target=self._pump, daemon=True)
        self._thread.start()

    def join(self, timeout=None):
        self._thread.join(timeout)

    def text(self):
        return self.path.read_text(errors="replace") if self.path.exists() else ""

    def pace(self):
        """What the arrival times say about a boot that ran out of time."""
        return describe_pace(list(self._arrivals), time.monotonic() - self._start)

    def _line(self, raw, times):
        now = time.monotonic() - self._start
        self._arrivals.append(now)
        times.write(f"{now:.3f}\n")
        times.flush()
        if any(marker in raw for marker in FATAL_MARKERS):
            self.fatal.set()
        if self._observe is not None:
            self._observe(raw.rstrip(b"\r"))

    def _pump(self):
        # Unbuffered copy: a hung boot still leaves what it printed.
        pending = b""
        with open(self.path, "wb") as log, open(self.times_path, "w") as times:
            for chunk in iter(lambda: self._stream.read1(4096), b""):
                log.write(chunk)
                log.flush()
                *lines, pending = (pending + chunk).split(b"\n")
                for raw in lines:
                    self._line(raw, times)
            if pending:
                self._line(pending, times)


def describe_pace(arrivals, elapsed):
    """One sentence that tells a boot that waited from one that was slow."""
    if not arrivals:
        return f"no serial output in {elapsed:.0f} s"
    quiet = elapsed - arrivals[-1]
    if quiet >= STALL_SECONDS:
        return (f"stalled: no serial output for the last {quiet:.0f} s, "
                f"after line {len(arrivals)}")
    gap, line = max(((later - earlier, index + 2) for index, (earlier, later)
                     in enumerate(zip(arrivals, arrivals[1:]))), default=(0.0, 1))
    return (f"still printing: {len(arrivals)} lines in {elapsed:.0f} s, "
            f"longest gap {gap:.1f} s before line {line}")


def boot(arch, smp, directory, interactive, disk=None, usb=None, usb_kbd=False,
         serial2=False, hotplug=False, nic=None, net_peer=None, memory=None,
         no_i8042=False, vga=None, console_nonce=None, tcg_no_smap=False,
         iommu=False, no_x2apic=False):
    """Run QEMU in `directory` (which holds esp.img, vars.fd and, for a
    scenario with a disk, data.img). Returns
    (timed_out, marks, host_errors)."""
    proc, timed_out, marks, host_errors = None, 0, [], []
    stop_event = threading.Event()
    net_ready_event = threading.Event()
    peer_thread = None
    net_thread = None
    qmp_queue = []
    qmp_cond = threading.Condition()
    qmp_thread = None
    qmp_actions = []
    cmd = qemu_command(arch, smp, interactive, disk=disk, usb=usb,
                       usb_kbd=usb_kbd, serial2=serial2, nic=nic, memory=memory,
                       no_i8042=no_i8042, vga=vga, tcg_no_smap=tcg_no_smap,
                       iommu=iommu, no_x2apic=no_x2apic)
    try:
        if interactive:
            proc = subprocess.Popen(cmd, cwd=directory)
            proc.wait()
            return 0, marks, host_errors
        with open(directory / "qemu.err", "wb") as err:
            proc = subprocess.Popen(
                cmd, cwd=directory,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=err,
                start_new_session=True, preexec_fn=die_with_parent,
            )
            if serial2:
                peer_thread = threading.Thread(
                    target=run_serial2_peer, args=(directory, stop_event, host_errors), daemon=True,
                )
                peer_thread.start()
            if net_peer == "ndis-echo":
                net_thread = threading.Thread(
                    target=run_ndis_echo_peer, args=(directory, stop_event, host_errors), daemon=True,
                )
                net_thread.start()
            elif net_peer in ("tcpip-peer", "winsock-peer"):
                net_ready6_event = threading.Event() if net_peer == "winsock-peer" else None
                net_thread = threading.Thread(
                    target=run_tcpip_peer,
                    args=(
                        directory,
                        stop_event,
                        net_ready_event,
                        host_errors,
                        net_peer == "winsock-peer",
                        net_ready6_event,
                    ),
                    daemon=True,
                )
                net_thread.start()
            elif net_peer == "stage4-peer":
                net_thread = threading.Thread(
                    target=run_stage4_peer, args=(directory, stop_event, host_errors), daemon=True,
                )
                net_thread.start()
            if hotplug:
                def qmp_worker():
                    try:
                        session = QmpSession(directory, stop_event=stop_event)
                    except (OSError, RuntimeError, TimeoutError) as e:
                        if not stop_event.is_set():
                            host_errors.append(f"QMP connect failed: {e}")
                        return
                    try:
                        while True:
                            with qmp_cond:
                                while not qmp_queue and not stop_event.is_set():
                                    qmp_cond.wait(timeout=0.2)
                                if stop_event.is_set():
                                    return
                                marker = qmp_queue.pop(0)
                            handle_qmp_marker(
                                session, marker, host_errors, qmp_actions,
                                directory=directory, console_nonce=console_nonce,
                            )
                    finally:
                        session.close()

                qmp_thread = threading.Thread(target=qmp_worker, daemon=True)
                qmp_thread.start()

            terminal_seen = threading.Event()

            def observe(line):
                # Note when each clock mark arrives, by the host's clock.
                if b"NK-CLOCK-MARK" in line:
                    marks.append(time.monotonic())
                if (
                    b"NK-TEST-COMPLETE" in line
                    or b"BUGCHECK:" in line
                    or b"NK-OS-BOOT exit=" in line
                ):
                    terminal_seen.set()
                if net_peer in ("tcpip-peer", "winsock-peer") and NET_TCP_READY_MARKER in line:
                    net_ready_event.set()
                if net_peer == "winsock-peer" and NET_TCP6_READY_MARKER in line:
                    net_ready6_event.set()
                if hotplug and b"NK-QMP-" in line:
                    with qmp_cond:
                        qmp_queue.append(line)
                        qmp_cond.notify()

            tap = SerialTap(proc, directory, observe)
            try:
                _wait_qemu_exit(
                    proc,
                    TIMEOUT,
                    terminal_seen=terminal_seen if not hotplug else None,
                    nudge=lambda: qmp(directory, [{"execute": "query-status"}]),
                )
            except subprocess.TimeoutExpired:
                timed_out = TIMEOUT
                print(f"  {directory.name}: {tap.pace()}")
                # Release the live QMP worker's socket before hang_evidence
                # connects to QEMU's single-client qmp.sock.
                stop_event.set()
                with qmp_cond:
                    qmp_cond.notify_all()
                if qmp_thread:
                    qmp_thread.join(timeout=3)
                hang_evidence(arch, directory)
            finally:
                stop_event.set()
                with qmp_cond:
                    qmp_cond.notify_all()
                kill(proc)
                tap.join()
                if peer_thread:
                    peer_thread.join(timeout=5)
                if net_thread:
                    net_thread.join(timeout=5)
                if qmp_thread:
                    qmp_thread.join(timeout=5)
        if hotplug and not qmp_actions and not host_errors and not timed_out:
            # When an interactive console scenario skips cleanly (no local WinVM
            # data staged), the guest never emits NK-QMP-CON-READY.
            if console_nonce is None:
                host_errors.append("hotplug scenario performed no host QMP actions")
        return timed_out, marks, host_errors
    finally:
        stop_event.set()
        if proc:
            kill(proc)


def kill(proc):
    if proc.poll() is None:
        try:
            # QEMU leads its own session: take the whole group.
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            proc.kill()
    proc.wait()


def make_disk(sc, data):
    """Write the scenario's data disk: a FAT or NTFS volume if it names one
    (`disk_image`), else the pattern disk."""
    if "disk_image" in sc:
        if sc["disk_image"] in ntfsdisk.LAYOUTS:
            ntfsdisk.create(data, sc["disk_image"])
        else:
            fatdisk.create(data, sc["disk_image"])
    else:
        datadisk.create(data, sc.get("disk_size", datadisk.DEFAULT_MIB))


def check_disk(sc, data, console_nonce=None):
    """What is wrong with the data disk after the boot."""
    if "disk_image" in sc:
        if sc["disk_image"] in ntfsdisk.LAYOUTS:
            return ntfsdisk.verify(data, sc["disk_expect"])
        return fatdisk.verify(data, sc["disk_expect"], console_nonce=console_nonce)
    return datadisk.verify(data, sc["disk_expect"], sc.get("disk_size", datadisk.DEFAULT_MIB))


def _read_winpe_fat_file(image_path, fat_name):
    """Read a file from the flat-boot WinPE FAT32 partition via mtype."""
    env = {**os.environ, "MTOOLS_SKIP_CHECK": "1"}
    res = subprocess.run(
        ["mtype", "-i", f"{image_path}@@{winpe.PART_OFFSET}", f"::{fat_name}"],
        env=env,
        capture_output=True,
        text=True,
    )
    return res.stdout if res.returncode == 0 else ""


def _winpe_flat_qemu_command(sc, interactive):
    """Build QEMU q35 command for flat-boot Microsoft WinPE on a single AHCI disk."""
    code, _ = FIRMWARE["x86_64"]
    cmd = ["qemu-system-x86_64", "-machine", "q35"] + _x86_cpu_args(
        bool(sc.get("tcg_no_smap", False))
    )
    cmd += [
        "-m", sc.get("memory", "1536M"),
        "-smp", str(smp_of(sc)),
        "-drive", f"if=pflash,format=raw,readonly=on,file={code}",
        "-drive", "if=pflash,format=raw,file=vars.fd",
        "-drive", "if=none,id=winpe,format=raw,file=winpe.img",
        "-device", "ide-hd,drive=winpe,bus=ide.0,bootindex=0",
        "-vga", sc.get("vga", "std"),
        "-display", "none",
        "-no-reboot",
        "-device", "qemu-xhci,id=xhci",
        "-device", "usb-kbd,bus=xhci.0,port=1,id=kbd0",
        "-netdev", "user,id=net0",
        "-device", "e1000,netdev=net0,mac=52:54:00:12:34:56",
    ]
    if interactive:
        return cmd + ["-serial", "mon:stdio"]
    return cmd + [
        "-monitor", "none", "-serial", "stdio", "-pidfile", "qemu.pid",
        "-qmp", "unix:qmp.sock,server=on,wait=off",
    ]


def run_winpe_flat_scenario(name, sc, directory, interactive=False):
    """Run Phase 11 flat-boot Microsoft WinPE scenario with live QMP keyboard
    input, DHCP/ICMP verification, FAT32 witness check, and GOP screendump."""
    require = bool(os.environ.get("NK_REQUIRE_WINPE"))
    wim_path = winpe.find_wim()
    if wim_path is None:
        if not KEEP:
            shutil.rmtree(directory, ignore_errors=True)
        if require:
            print(f"boot test {name}: FAILED")
            print("  NK_REQUIRE_WINPE=1 requires WinPE WIM (none found; set NK_WINPE_WIM)")
            return 1
        print(f"boot test {name}: SKIPPED (no WinPE WIM available; set NK_WINPE_WIM)")
        return 0

    winpe_img = directory / "winpe.img"
    passed = False
    proc = None
    try:
        winpe.build_flat_image(
            winpe_img,
            payload="nk",
            wim=wim_path,
            kernel_variant=sc.get("kernel", "os"),
            cmdline=kernel_cmdline(sc),
        )
        shutil.copyfile(FIRMWARE["x86_64"][1], directory / "vars.fd")
        cmd = _winpe_flat_qemu_command(sc, interactive)
        if interactive:
            subprocess.run(cmd, cwd=directory)
            passed = True
            return 0

        e1g_ready = threading.Event()
        stop_event = threading.Event()
        host_errors = []

        with open(directory / "qemu.err", "wb") as err_file:
            proc = subprocess.Popen(
                cmd,
                cwd=directory,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=err_file,
                start_new_session=True,
                preexec_fn=die_with_parent,
            )

        def observe(line):
            if b"started (E1G60)" in line:
                e1g_ready.set()

        tap = SerialTap(proc, directory, observe)

        tcg_scale = 1.0 if kvm_usable("x86_64") else 3.0
        boot_timeout = int(max(TIMEOUT, 150) * tcg_scale)
        deadline = time.monotonic() + boot_timeout
        timed_out = 0
        while not e1g_ready.is_set() and not tap.fatal.is_set():
            if proc.poll() is not None:
                break
            if time.monotonic() >= deadline:
                timed_out = boot_timeout
                break
            time.sleep(0.25)

        def sleep_while_alive(seconds):
            end = time.monotonic() + seconds * tcg_scale
            while time.monotonic() < end and proc.poll() is None and not tap.fatal.is_set():
                time.sleep(min(0.25, max(0.0, end - time.monotonic())))
            return proc.poll() is None and not tap.fatal.is_set()

        nonce = secrets.token_hex(4).upper()
        frame_ppm = directory / "frame_winpe.ppm"
        frame_rgb = None
        if e1g_ready.is_set() and sleep_while_alive(10.0):
            # Wait for wpeinit DHCP lease acquisition and cmd.exe prompt.
            try:
                session = QmpSession(directory, stop_event=stop_event)
                try:
                    _qmp_type_ascii(session, "ipconfig > X:\\nk-net.txt\n")
                    if sleep_while_alive(2.5):
                        _qmp_type_ascii(session, "ping -n 2 10.0.2.2 >> X:\\nk-net.txt\n")
                    if sleep_while_alive(5.0):
                        _qmp_type_ascii(
                            session,
                            f"echo NK-WINPE-OK-{nonce} > X:\\nk-witness.txt\n",
                        )
                    if sleep_while_alive(3.0):
                        session.execute("screendump", {"filename": str(frame_ppm.resolve())})
                        _qmp_type_ascii(session, "wpeutil shutdown\n")
                        # Wait for clean shutdown (flushes fastfat), else cleanly quit QEMU.
                        _wait_qmp_shutdown(proc, session, 15.0 * tcg_scale)
                    if proc.poll() is None:
                        try:
                            session.execute("quit")
                        except (OSError, RuntimeError, ValueError):
                            pass
                        try:
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            pass
                finally:
                    session.close()
            except Exception as exc:
                host_errors.append(f"QMP WinPE interaction failed: {exc}")

        # Before the evidence is taken: the NMI for it makes the guest print.
        pace = tap.pace()
        if timed_out and proc.poll() is None:
            try:
                hang_evidence("x86_64", directory)
            except Exception:
                pass

        stop_event.set()
        if proc.poll() is None:
            kill(proc)
        else:
            proc.wait()
        tap.join(timeout=5)
        if proc.stdout is not None:
            proc.stdout.close()

        text = tap.text()
        net_text = _read_winpe_fat_file(winpe_img, "nk-net.txt")
        witness_text = _read_winpe_fat_file(winpe_img, "nk-witness.txt")

        if frame_ppm.exists():
            try:
                w, h, frame_rgb = screendump.read_ppm(frame_ppm)
                shot_dir = ROOT / "target" / "screenshots" / name
                shot_dir.mkdir(parents=True, exist_ok=True)
                screendump.write_png(shot_dir / "winpe.png", w, h, frame_rgb)
            except Exception as exc:
                host_errors.append(f"screendump decode failed: {exc}")
        elif not timed_out and not tap.fatal.is_set():
            host_errors.append("missing WinPE screendump frame_winpe.ppm")

        problems = judge.judge_winpe_flat(
            text,
            net_text=net_text,
            witness_text=witness_text,
            nonce=nonce,
            frame_rgb=frame_rgb,
            timed_out=timed_out,
        ) + host_errors

        if problems:
            print(f"boot test {name}: FAILED")
            for p in problems:
                print(f"  {p}")
            if timed_out:
                print(f"  {pace}")
            if net_text:
                print("  X:\\nk-net.txt:")
                for line in net_text.splitlines()[:20]:
                    print(f"    {line}")
            print(f"  last serial lines ({tap.path}):")
            for line in judge.Log(text).tail():
                print(f"    {line}")
            return 1

        print(f"boot test {name}: PASSED (WinPE flat-boot + E1G60 + DHCP 10.0.2.15 + ICMP + FAT32 witness)")
        passed = True
        return 0
    finally:
        if proc is not None and proc.poll() is None:
            kill(proc)
        if proc is not None and proc.stdout is not None:
            proc.stdout.close()
        # Always remove the 4 GiB flat-boot copy and transient sockets.
        for scratch in ("winpe.img", "vars.fd", "qmp.sock", "qemu.pid"):
            (directory / scratch).unlink(missing_ok=True)
        if passed and not KEEP:
            shutil.rmtree(directory, ignore_errors=True)


def run_winpe_wim_scenario(name, sc, directory, interactive=False):
    """Run Phase 11b untouched `boot.wim` + `boot.sdi` RAM-disk WinPE scenario
    (`ramdisk.sys` + `ntfs.sys` + `fltmgr.sys` + `wimfsf.sys` + `fbwf.sys`) with
    live QMP keyboard input, DHCP/ICMP verification, live `fbwf.sys` write
    witness (`X:\\nk-witness.txt` -> `C:\\nk-witness.txt`), and GOP screendump."""
    require = bool(os.environ.get("NK_REQUIRE_WINPE"))
    found = winpe.find_boot_wim_and_sdi()
    if found is None:
        if not KEEP:
            shutil.rmtree(directory, ignore_errors=True)
        if require:
            print(f"boot test {name}: FAILED")
            print(
                "  NK_REQUIRE_WINPE=1 requires untouched boot.wim + boot.sdi "
                "(set NK_WINPE_BOOT_WIM/NK_WINPE_BOOT_SDI or cache Windows 10 ISO)"
            )
            return 1
        print(f"boot test {name}: SKIPPED (no untouched boot.wim + boot.sdi available)")
        return 0
    wim_path, sdi_path = found

    winpe_img = directory / "winpe.img"
    passed = False
    proc = None
    try:
        winpe.build_wim_image(
            winpe_img,
            wim=wim_path,
            sdi=sdi_path,
            kernel_variant=sc.get("kernel", "os"),
            cmdline=kernel_cmdline(sc),
        )
        shutil.copyfile(FIRMWARE["x86_64"][1], directory / "vars.fd")
        cmd = _winpe_flat_qemu_command(sc, interactive)
        if interactive:
            subprocess.run(cmd, cwd=directory)
            passed = True
            return 0

        e1g_ready = threading.Event()
        setup_started = threading.Event()
        setup_prompt = threading.Event()
        stop_event = threading.Event()
        host_errors = []

        with open(directory / "qemu.err", "wb") as err_file:
            proc = subprocess.Popen(
                cmd,
                cwd=directory,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=err_file,
                start_new_session=True,
                preexec_fn=die_with_parent,
            )

        setup_pid = None

        def observe(raw_line):
            nonlocal setup_pid
            line = raw_line.decode("utf-8", errors="replace")
            if "started (E1G60)" in line:
                e1g_ready.set()
            process = re.fullmatch(
                r'ps-new: pid=(\d+) caller=(\d+) image="([^"]+)"', line
            )
            if process:
                pid, caller, image = process.groups()
                image_name = image.rsplit("\\", 1)[-1].lower()
                if image_name == "setup.exe" and setup_pid is None:
                    setup_pid = pid
                    setup_started.set()
                elif image_name == "cmd.exe" and caller == setup_pid:
                    setup_prompt.set()

        tap = SerialTap(proc, directory, observe)

        tcg_scale = 1.0 if kvm_usable("x86_64") else 3.0
        boot_timeout = int(max(TIMEOUT, 150) * tcg_scale)
        deadline = time.monotonic() + boot_timeout
        timed_out = 0

        def guest_alive():
            return proc.poll() is None and not tap.fatal.is_set()

        def sleep_while_alive(seconds):
            end = time.monotonic() + seconds * tcg_scale
            while time.monotonic() < end and guest_alive():
                time.sleep(min(0.25, max(0.0, end - time.monotonic())))
            return guest_alive()

        # Setup media opens setup.exe once SystemDrive expands. Use Setup's
        # diagnostic prompt to run the same stock script as the default shell.
        while (guest_alive() and time.monotonic() < deadline
               and not (setup_started.is_set() or e1g_ready.is_set())):
            time.sleep(0.25)
        if setup_started.is_set() and guest_alive():
            try:
                session = QmpSession(directory, stop_event=stop_event)
                try:
                    # Setup's window takes the keyboard when it opens, and
                    # covers a prompt opened before it: let it open first.
                    setup_ppm = directory / "frame_winpe_setup_window.ppm"
                    while guest_alive() and time.monotonic() < deadline:
                        session.execute("screendump", {"filename": str(setup_ppm.resolve())})
                        if screendump.setup_window_visible(*screendump.read_ppm(setup_ppm)):
                            break
                        time.sleep(0.5)
                    else:
                        host_errors.append("Windows Setup did not show its first page")
                    while not setup_prompt.is_set() and guest_alive():
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            break
                        session.execute("send-key", {
                            "keys": [{"type": "qcode", "data": key} for key in ("shift", "f10")],
                            "hold-time": 100,
                        })
                        setup_prompt.wait(min(4.0 * tcg_scale, remaining))
                    if not setup_prompt.is_set():
                        host_errors.append("Windows Setup did not open its Shift+F10 command prompt")
                    else:
                        # cmd.exe creation precedes conhost drawing its banner
                        # and prompt. Wait for both rows before typing.
                        prompt_ppm = directory / "frame_winpe_setup_prompt.ppm"
                        while guest_alive() and time.monotonic() < deadline:
                            session.execute("screendump", {"filename": str(prompt_ppm.resolve())})
                            lines = screendump.decode_console_lines(*screendump.read_ppm(prompt_ppm))
                            if sum(bool(line.strip()) for line in lines) >= 2:
                                _qmp_type_ascii(session, "X:\\Windows\\System32\\startnet.cmd\n")
                                break
                            time.sleep(0.5)
                        else:
                            host_errors.append("Windows Setup command prompt did not become visible")
                finally:
                    session.close()
            except (OSError, RuntimeError, ValueError) as exc:
                host_errors.append(f"QMP Windows Setup prompt failed: {exc}")

        while not e1g_ready.is_set() and guest_alive():
            if time.monotonic() >= deadline:
                timed_out = boot_timeout
                break
            time.sleep(0.25)

        nonce = secrets.token_hex(4).upper()
        frame_ppm = directory / "frame_winpe_wim.ppm"
        frame_rgb = None
        if e1g_ready.is_set() and sleep_while_alive(10.0):
            try:
                session = QmpSession(directory, stop_event=stop_event)
                try:
                    # Write witness onto X: (live fbwf.sys RAM overlay) then copy to C: (AHCI FAT32).
                    _qmp_type_ascii(
                        session,
                        f"echo NK-WIM-OK-{nonce} > X:\\nk-witness.txt\n",
                    )
                    if sleep_while_alive(1.5):
                        _qmp_type_ascii(session, "echo SystemDrive=%SystemDrive%>>X:\\nk-witness.txt\n")
                    if sleep_while_alive(1.5):
                        _qmp_type_ascii(
                            session, "type X:\\nk-witness.txt > C:\\nk-witness.txt\n"
                        )
                    if sleep_while_alive(1.5):
                        _qmp_type_ascii(session, "ipconfig > C:\\nk-net.txt\n")
                    if sleep_while_alive(2.5):
                        _qmp_type_ascii(session, "ping -n 2 10.0.2.2 >> C:\\nk-net.txt\n")
                    if sleep_while_alive(5.0):
                        session.execute("screendump", {"filename": str(frame_ppm.resolve())})
                        _qmp_type_ascii(session, "wpeutil shutdown\n")
                        _wait_qmp_shutdown(proc, session, 20.0 * tcg_scale)
                    if proc.poll() is None:
                        host_errors.append("WinPE WIM did not power off after wpeutil shutdown")
                        try:
                            session.execute("quit")
                        except (OSError, RuntimeError, ValueError):
                            pass
                        try:
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            pass
                    elif proc.returncode != 0:
                        host_errors.append(f"WinPE WIM QEMU exited with status {proc.returncode}")
                finally:
                    session.close()
            except Exception as exc:
                host_errors.append(f"QMP WinPE WIM interaction failed: {exc}")

        # Before the evidence is taken: the NMI for it makes the guest print.
        pace = tap.pace()
        if timed_out and proc.poll() is None:
            try:
                hang_evidence("x86_64", directory)
            except Exception:
                pass

        stop_event.set()
        if proc.poll() is None:
            kill(proc)
        else:
            proc.wait()
        tap.join(timeout=5)
        if proc.stdout is not None:
            proc.stdout.close()

        text = tap.text()
        net_text = _read_winpe_fat_file(winpe_img, "nk-net.txt")
        witness_text = _read_winpe_fat_file(winpe_img, "nk-witness.txt")

        if frame_ppm.exists():
            try:
                w, h, frame_rgb = screendump.read_ppm(frame_ppm)
                shot_dir = ROOT / "target" / "screenshots" / name
                shot_dir.mkdir(parents=True, exist_ok=True)
                screendump.write_png(shot_dir / "winpe-wim.png", w, h, frame_rgb)
            except Exception as exc:
                host_errors.append(f"screendump decode failed: {exc}")
        elif not timed_out and not tap.fatal.is_set():
            host_errors.append("missing WinPE WIM screendump frame_winpe_wim.ppm")

        problems = judge.judge_winpe_wim(
            text,
            net_text=net_text,
            witness_text=witness_text,
            nonce=nonce,
            frame_rgb=frame_rgb,
            timed_out=timed_out,
        ) + host_errors

        if problems:
            print(f"boot test {name}: FAILED")
            for p in problems:
                print(f"  {p}")
            if timed_out:
                print(f"  {pace}")
            if net_text:
                print("  C:\\nk-net.txt:")
                for line in net_text.splitlines()[:20]:
                    print(f"    {line}")
            print(f"  last serial lines ({tap.path}):")
            for line in judge.Log(text).tail():
                print(f"    {line}")
            return 1

        print(
            f"boot test {name}: PASSED "
            "(untouched boot.wim RAM-disk + wimfsf/fbwf + E1G60 + DHCP 10.0.2.15 + ICMP)"
        )
        passed = True
        return 0
    finally:
        if proc is not None and proc.poll() is None:
            kill(proc)
        if proc is not None and proc.stdout is not None:
            proc.stdout.close()
        for scratch in ("winpe.img", "vars.fd", "qmp.sock", "qemu.pid"):
            (directory / scratch).unlink(missing_ok=True)
        if passed and not KEEP:
            shutil.rmtree(directory, ignore_errors=True)


def _win10_ntfs_qemu_command(sc, interactive):
    """Build QEMU q35 command for an installed Windows 10 NTFS boot on AHCI."""
    code, _ = FIRMWARE["x86_64"]
    cmd = ["qemu-system-x86_64", "-machine", "q35"] + _x86_cpu_args(
        bool(sc.get("tcg_no_smap", False))
    )
    cmd += [
        "-m", sc.get("memory", "2560M"),
        "-smp", str(smp_of(sc)),
        "-drive", f"if=pflash,format=raw,readonly=on,file={code}",
        "-drive", "if=pflash,format=raw,file=vars.fd",
        "-drive", "if=none,id=win10,format=qcow2,file=win10.qcow2",
        "-device", "ide-hd,drive=win10,bus=ide.0,bootindex=0",
        "-vga", sc.get("vga", "std"),
        "-display", "none",
        "-no-reboot",
        "-device", "qemu-xhci,id=xhci",
        "-device", "usb-kbd,bus=xhci.0,port=1,id=kbd0",
        "-nic", "none",
    ]
    if interactive:
        return cmd + ["-serial", "mon:stdio"]
    return cmd + [
        "-monitor", "none", "-serial", "stdio", "-pidfile", "qemu.pid",
        "-qmp", "unix:qmp.sock,server=on,wait=off",
    ]


def run_win10_ntfs_scenario(name, sc, directory, interactive=False):
    """Run Phase 13 installed Windows 10 NTFS boot scenario over a disposable
    qcow2 overlay created by `tools/win10.py`."""
    require = bool(os.environ.get("NK_REQUIRE_WIN10"))
    install = win10.find_install(os.environ.get("NK_WIN10_IMAGE"))
    if install is None:
        if not KEEP:
            shutil.rmtree(directory, ignore_errors=True)
        if require:
            print(f"boot test {name}: FAILED")
            print(
                "  NK_REQUIRE_WIN10=1 requires installed Windows 10 image "
                "(none found; set NK_WIN10_IMAGE or run tools/oracle.py build)"
            )
            return 1
        print(f"boot test {name}: SKIPPED (no installed Windows 10 image available)")
        return 0

    win10_img = directory / "win10.qcow2"
    passed = False
    proc = None
    try:
        win10.build_image(
            win10_img,
            install=install,
            kernel_variant=sc.get("kernel", "os"),
            cmdline=kernel_cmdline(sc),
        )
        shutil.copyfile(FIRMWARE["x86_64"][1], directory / "vars.fd")
        cmd = _win10_ntfs_qemu_command(sc, interactive)
        if interactive:
            subprocess.run(cmd, cwd=directory)
            passed = True
            return 0

        checkpoint_ready = threading.Event()
        stop_event = threading.Event()

        with open(directory / "qemu.err", "wb") as err_file:
            proc = subprocess.Popen(
                cmd,
                cwd=directory,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=err_file,
                start_new_session=True,
                preexec_fn=die_with_parent,
            )

        checkpoint = judge.Win10NtfsCheckpoint()

        def observe(line):
            checkpoint.observe(line.decode("utf-8", errors="replace").strip())
            if checkpoint.ready():
                checkpoint_ready.set()

        tap = SerialTap(proc, directory, observe)

        tcg_scale = 1.0 if kvm_usable("x86_64") else 3.0
        boot_timeout = int(max(TIMEOUT, 240) * tcg_scale)
        deadline = time.monotonic() + boot_timeout
        timed_out = 0
        premature_exit = None

        while not checkpoint_ready.is_set() and not tap.fatal.is_set():
            rc = proc.poll()
            if rc is not None:
                premature_exit = rc
                break
            if time.monotonic() >= deadline:
                timed_out = boot_timeout
                break
            time.sleep(0.25)

        # Before the evidence is taken: the NMI for it makes the guest print.
        pace = tap.pace()
        if timed_out and proc.poll() is None:
            try:
                hang_evidence("x86_64", directory)
            except Exception:
                pass
        elif checkpoint_ready.is_set() and proc.poll() is None:
            try:
                session = QmpSession(directory, stop_event=stop_event)
                try:
                    session.execute("quit")
                finally:
                    session.close()
                proc.wait(timeout=5)
            except Exception:
                pass

        stop_event.set()
        if proc.poll() is None:
            kill(proc)
        else:
            proc.wait()
        tap.join(timeout=5)
        if proc.stdout is not None:
            proc.stdout.close()

        text = tap.text()
        if checkpoint_ready.is_set():
            premature_exit = None
        problems = judge.judge_win10_ntfs(
            text,
            timed_out=timed_out,
            premature_exit=premature_exit,
        )

        if problems:
            print(f"boot test {name}: FAILED")
            for p in problems:
                print(f"  {p}")
            if timed_out:
                print(f"  {pace}")
            print(f"  last serial lines ({tap.path}):")
            for line in judge.Log(text).tail():
                print(f"    {line}")
            return 1

        print(
            f"boot test {name}: PASSED "
            "(installed Windows 10 NTFS: smss -> wininit -> services/lsass -> winlogon"
            " -> dwm + LogonUI stay up -> LSA Administrator logon token)"
        )
        passed = True
        return 0
    finally:
        if proc is not None and proc.poll() is None:
            kill(proc)
        if proc is not None and proc.stdout is not None:
            proc.stdout.close()
        for scratch in ("win10.qcow2", "vars.fd", "qmp.sock", "qemu.pid"):
            (directory / scratch).unlink(missing_ok=True)
        if passed and not KEEP:
            shutil.rmtree(directory, ignore_errors=True)


def run_scenario(name, sc, image=None, interactive=False, bless=False, instance=None):
    arch = sc["arch"]
    for f in FIRMWARE[arch]:
        if not Path(f).exists():
            sys.exit(f"boot_test: firmware {f} not found (see DEVELOPMENT.md)")
    if image and not image.exists():
        sys.exit(f"boot_test: {image} not found")

    # A scenario repeated in one run gets a directory per repetition.
    directory = OUT / (name if instance is None else f"{name}.{instance}")
    force_tcg = scenario_uses_tcg(sc)
    if force_tcg:
        os.environ["NO_KVM"] = "1"
    check_require_kvm(arch, force_tcg=force_tcg)
    kill_stale(directory)
    shutil.rmtree(directory, ignore_errors=True)
    directory.mkdir(parents=True)
    if sc.get("expect") == "winpe-flat":
        if image is not None:
            sys.exit("boot_test: --image is not supported for winpe-flat scenarios")
        return run_winpe_flat_scenario(name, sc, directory, interactive=interactive)
    if sc.get("expect") == "winpe-wim":
        if image is not None:
            sys.exit("boot_test: --image is not supported for winpe-wim scenarios")
        return run_winpe_wim_scenario(name, sc, directory, interactive=interactive)
    if sc.get("expect") == "win10-ntfs":
        if image is not None:
            sys.exit("boot_test: --image is not supported for win10-ntfs scenarios")
        return run_win10_ntfs_scenario(name, sc, directory, interactive=interactive)
    esp = directory / "esp.img"
    disk, data = sc.get("disk"), directory / "data.img"
    passed, disk_wrong = False, False
    try:
        if image:
            # Booted as a snapshot, never written; a link keeps it in place.
            esp.symlink_to(image.resolve())
            missing = ["(prebuilt image)"]
        else:
            missing = mkesp.build(arch, esp, cmdline=kernel_cmdline(sc),
                                  registry=sc.get("registry", ()),
                                  kernel_variant=sc.get("kernel", "default"))
        shutil.copyfile(FIRMWARE[arch][1], directory / "vars.fd")
        if disk:
            make_disk(sc, data)
        usb = sc.get("usb")
        usb_kbd = bool(sc.get("usb_kbd", False))
        serial2 = bool(sc.get("serial2", False))
        hotplug = bool(sc.get("hotplug", False))
        nic = sc.get("nic")
        net_peer = sc.get("net_peer")
        memory = sc.get("memory")
        no_i8042 = bool(sc.get("no_i8042", False))
        vga = sc.get("vga")
        tcg_no_smap = bool(sc.get("tcg_no_smap", False))
        no_x2apic = bool(sc.get("no_x2apic", False))
        iommu = sc.get("iommu", False)
        console_nonce = secrets.token_hex(3).upper() if sc.get("disk_expect") == "win32-console" else None
        timed_out, marks, host_errors = boot(
            arch, smp_of(sc), directory, interactive, disk=disk,
            usb=usb, usb_kbd=usb_kbd, serial2=serial2, hotplug=hotplug,
            nic=nic, net_peer=net_peer, memory=memory,
            no_i8042=no_i8042, vga=vga, console_nonce=console_nonce,
            tcg_no_smap=tcg_no_smap, iommu=iommu, no_x2apic=no_x2apic,
        )
        if interactive:
            passed = True
            return 0

        text = (directory / "serial.log").read_text(errors="replace")
        if judge.firmware_hung(text, timed_out):
            # Rare, and not NK: the firmware itself hung before starting
            # the loader. Say so, keep what was saved, and boot once
            # more; a second hang is judged like any other.
            print(f"boot test {name}: firmware never started the loader; booting once more")
            for kept in ("serial.log", "hang-registers.txt"):
                if (directory / kept).exists():
                    (directory / kept).rename(directory / f"firmware-hang.{kept}")
            shutil.copyfile(FIRMWARE[arch][1], directory / "vars.fd")
            if disk:
                make_disk(sc, data)
            timed_out, marks, host_errors = boot(
                arch, smp_of(sc), directory, interactive, disk=disk,
                usb=usb, usb_kbd=usb_kbd, serial2=serial2, hotplug=hotplug,
                nic=nic, net_peer=net_peer, memory=memory,
                no_i8042=no_i8042, vga=vga, console_nonce=console_nonce,
                tcg_no_smap=tcg_no_smap, iommu=iommu, no_x2apic=no_x2apic,
            )
            text = (directory / "serial.log").read_text(errors="replace")
        if "cmdline2" in sc and not image:
            boot1_log = judge.Log(text)
            boot1_problems = []
            if timed_out:
                boot1_problems.append("boot 1 timed out before abrupt power-off")
            if boot1_log.fatal:
                boot1_problems.append(f"boot 1 fatal: {boot1_log.fatal[0][1]}")
            if boot1_log.verify:
                boot1_problems.append(f"boot 1 verifier: {boot1_log.verify[0]}")
            if boot1_log.malformed:
                boot1_problems.append(f"boot 1 malformed: {boot1_log.malformed[0]}")
            for tname, verdict, detail in boot1_log.tests:
                if verdict not in ("ok", "skip"):
                    suffix = f": {detail}" if detail else ""
                    boot1_problems.append(f"boot 1 test {tname} {verdict}{suffix}")
            if "NK-CRASH-SEED-POWEROFF" not in text:
                boot1_problems.append("boot 1 did not reach NK-CRASH-SEED-POWEROFF")
            boot1_problems += host_errors
            if not boot1_problems and sc.get("disk_expect") == "ntfs-crash-replay":
                boot1_problems += ntfsdisk.verify_logfile_dirty(data)
            if boot1_problems:
                print(f"boot test {name}: FAILED (boot 1)")
                for p in boot1_problems:
                    print(f"  {p}")
                print(f"  last serial lines ({directory / 'serial.log'}):")
                for line in boot1_log.tail():
                    print(f"    {line}")
                return 1
            (directory / "serial.log").rename(directory / "boot1-serial.log")
            missing = mkesp.build(arch, esp, cmdline=kernel_cmdline(sc, "cmdline2"),
                                  registry=sc.get("registry", ()),
                                  kernel_variant=sc.get("kernel", "default"))
            shutil.copyfile(FIRMWARE[arch][1], directory / "vars.fd")
            # Keep `data.img` untouched from Boot 1 so Boot 2 mounts the dirty
            # volume and replays `$LogFile`.
            timed_out, marks, host_errors = boot(
                arch, smp_of(sc), directory, interactive, disk=disk,
                usb=usb, usb_kbd=usb_kbd, serial2=serial2, hotplug=hotplug,
                nic=nic, net_peer=net_peer, memory=memory,
                no_i8042=no_i8042, vga=vga, console_nonce=console_nonce,
                tcg_no_smap=tcg_no_smap, iommu=iommu, no_x2apic=no_x2apic,
            )
            text = (directory / "serial.log").read_text(errors="replace")
            if judge.firmware_hung(text, timed_out):
                print(f"boot test {name}: firmware never started the loader on boot 2; booting once more")
                for kept in ("serial.log", "hang-registers.txt"):
                    if (directory / kept).exists():
                        (directory / kept).rename(directory / f"firmware-hang-boot2.{kept}")
                shutil.copyfile(FIRMWARE[arch][1], directory / "vars.fd")
                timed_out, marks, host_errors = boot(
                    arch, smp_of(sc), directory, interactive, disk=disk,
                    usb=usb, usb_kbd=usb_kbd, serial2=serial2, hotplug=hotplug,
                    nic=nic, net_peer=net_peer, memory=memory,
                    no_i8042=no_i8042, vga=vga, console_nonce=console_nonce,
                    tcg_no_smap=tcg_no_smap, iommu=iommu, no_x2apic=no_x2apic,
                )
                text = (directory / "serial.log").read_text(errors="replace")
        log = judge.Log(text)
        golden = load_golden(sc["golden"]) if "golden" in sc and not bless else None
        allow_skip = (
            sc.get("allow_skip") == "winvm" and not os.environ.get("NK_REQUIRE_WINVM")
        )
        problems = judge.judge(
            text, sc.get("expect", "ok"), golden=golden, degraded=bool(missing),
            allow_skip=allow_skip,
            match=sc.get("match"), then=sc.get("then"),
            must_fail=sc.get("must_fail", ()),
            timed_out=timed_out, marks=marks,
        )
        problems += host_errors
        expect = sc.get("expect", "ok")
        counts = log.completes[0] if log.completes else (0, 0, 0)
        winvm_disk_images = (
            "fat32-win32-gpt",
            "fat32-winsock-gpt",
            "fat32-gui-gpt",
            "fat32-console-gpt",
        )
        if (
            expect == "ok"
            and os.environ.get("NK_REQUIRE_WINVM")
            and sc.get("disk_image") in winvm_disk_images
        ):
            if counts[2] > 0 or counts[0] == 0:
                problems.append(
                    f"NK_REQUIRE_WINVM=1 requires non-skipped pass verdict (got pass={counts[0]} skip={counts[2]})"
                )
        if expect == "ok" and counts[0] > 0 and net_peer in ("tcpip-peer", "winsock-peer"):
            peer_log_path = directory / "net-peer.log"
            peer_log = peer_log_path.read_text(errors="replace") if peer_log_path.exists() else ""
            if "tcp echo ok" not in peer_log:
                problems.append(f"{net_peer} did not record 'tcp echo ok' in net-peer.log")
            if net_peer == "winsock-peer" and "udp echo ok" not in peer_log:
                problems.append("winsock-peer did not record 'udp echo ok' in net-peer.log")
            if net_peer == "winsock-peer" and "ipv6 echo ok" not in peer_log:
                problems.append("winsock-peer did not record 'ipv6 echo ok' in net-peer.log")
        if expect == "ok" and counts[0] > 0 and net_peer == "stage4-peer":
            peer_log_path = directory / "net-peer.log"
            peer_log = peer_log_path.read_text(errors="replace") if peer_log_path.exists() else ""
            for marker in (
                "dhcp ack ok",
                "dns A ok",
                "dns AAAA ok",
                "stage4 tcp4 echo ok",
                "stage4 udp6 echo ok",
                "stage4 icmp4 echo ok",
            ):
                if marker not in peer_log:
                    problems.append(f"stage4-peer did not record {marker!r} in net-peer.log")
        if expect == "ok" and counts[0] > 0 and console_nonce is not None:
            save_dir = ROOT / "target" / "screenshots" / name
            problems += screendump.verify_console_frames(
                directory / "frame0_ready.ppm",
                directory / "frame1_vid.ppm",
                directory / "frame2_type.ppm",
                console_nonce,
                save_dir=save_dir,
            )
        if disk:
            # QEMU has exited, or been killed: either way what it wrote
            # is in the file.
            wrong = check_disk(sc, data, console_nonce=console_nonce)
            disk_wrong = bool(wrong)
            problems += wrong
        if sc.get("canonical") and not image:
            shutil.copyfile(directory / "serial.log", OUT / f"serial-{arch}.log")
            if log.exports():
                (OUT / f"exports-{arch}.txt").write_text("\n".join(log.exports()) + "\n")
                (OUT / f"lookups-{arch}.txt").write_text("".join(f"{l}\n" for l in log.lookups()))
            if log.services():
                (OUT / f"svcs-{arch}.txt").write_text("\n".join(log.services()) + "\n")

        for test, verdict, detail in log.tests:
            if verdict != "OK":
                print(f"  NK-TEST {test}:{verdict} {detail}".rstrip())
        if missing:
            print(f"  fixtures absent, their tests may skip: {', '.join(missing)}")
        if problems:
            print(f"boot test {name}: FAILED")
            for p in problems:
                print(f"  {p}")
            if disk_wrong:
                print(f"  the data disk is kept: {data}")
            print(f"  last serial lines ({directory / 'serial.log'}):")
            for line in log.tail():
                print(f"    {line}")
            return 1
        if bless and "golden" in sc:
            files = {}
            for test, verdict, _ in log.tests:
                files.setdefault(golden_file(test), []).append(f"{test} {verdict.lower()}")
            # Not `directory`: that is the run's own, deleted on a pass.
            listed = golden_dir(sc["golden"])
            listed.mkdir(exist_ok=True)
            for stale in set(p.name for p in listed.glob("*.txt")) - set(files):
                (listed / stale).unlink()
            for file, lines in files.items():
                (listed / file).write_text("\n".join(lines) + "\n")
            print(f"  wrote {listed.relative_to(ROOT)}/")
        expect = sc.get("expect", "ok")
        counts = log.completes[0] if log.completes else (0, 0, 0)
        detail = f"pass={counts[0]} skip={counts[2]}" if expect == "ok" else f"expected {expect}"
        degraded_tag = ", degraded" if missing else ""
        print(f"boot test {name}: PASSED ({detail}{degraded_tag})")
        passed = True
        return 0
    finally:
        # The image and the firmware variables are rebuilt each run and
        # never help a diagnosis; the logs stay unless the run passed.
        for scratch in ("esp.img", "vars.fd", "qmp.sock", "ser2.sock", "net.sock", "qemu.pid"):
            (directory / scratch).unlink(missing_ok=True)
        # The disk is the evidence when it is what was wrong.
        if not disk_wrong:
            data.unlink(missing_ok=True)
        if passed and not KEEP:
            shutil.rmtree(directory, ignore_errors=True)


def matches(paths, changed):
    """Does a scenario's `paths` name one of the changed files? Each path
    is a file, or a directory ending in `/`: a prefix of what it names.
    `changed` None is "everything changed"."""
    if changed is None:
        return True
    return any(file.startswith(path) for path in paths for file in changed)


def select(scenarios, gate, changed):
    """The names of the gate tier's scenarios that `gate` ("fast", "batch",
    "arm" or "full") boots, given the changed files (None: all of them)."""
    names = []
    for name, sc in scenarios.items():
        if sc.get("tier") != "gate":
            continue
        selected = "paths" in sc and matches(sc["paths"], changed)
        if gate == "fast":
            run = sc["arch"] == "x86_64" and (name == "x86_64" or selected)
        elif gate == "batch":
            run = sc["arch"] == "x86_64" and (
                sc.get("expect", "ok") in ("ok", "os-boot", "winpe-flat", "winpe-wim", "win10-ntfs")
                or changed is None
                or selected
            )
        elif gate == "arm":
            run = sc["arch"] == "aarch64"
        else:
            run = True
        if run:
            names.append(name)
    return names


def git(*args):
    """The output of a git command in the tree, or None if it failed."""
    done = subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True)
    return done.stdout if done.returncode == 0 else None


def gate_base(gate):
    """The commit a gate compares the tree with, or None if there is none:
    the fast gate's is where the branch left `updates`, the batch gate's
    is where that gate last passed."""
    if gate == "fast":
        base = os.environ.get("GATE_BASE") or (git("merge-base", "HEAD", "updates") or "").strip()
    else:
        try:
            base = GATE_PASSED.read_text().strip()
        except OSError:
            base = ""
    if base and git("cat-file", "-e", f"{base}^{{commit}}") is not None:
        return base
    return None


def changed_files(base):
    """The files that differ between the commit `base` and the working
    tree, and those not tracked; None (everything) if `base` is None or
    git cannot say."""
    if base is None:
        return None
    differing = git("diff", "--name-only", base)
    untracked = git("ls-files", "--others", "--exclude-standard")
    if differing is None or untracked is None:
        return None
    return sorted(set((differing + untracked).split("\n")) - {""})


def parse_shard(spec):
    """Parse `--shard K/N` (1-indexed) into `(index, count)`."""
    if "/" not in spec:
        raise ValueError(f"invalid shard {spec!r}: expected K/N")
    left, right = spec.split("/", 1)
    index, count = int(left), int(right)
    if count < 1 or not (1 <= index <= count):
        raise ValueError(f"invalid shard {spec!r}: require 1 <= K <= N")
    return index, count


def shard_names(names, index, count, scenarios):
    """Deterministically partition `names` into `count` balanced shards.

    Canonical scenarios are always assigned to shard 1 so shard 1 writes
    `exports-<arch>.txt` / `lookups-<arch>.txt` / `svcs-<arch>.txt` for
    post-boot `ledger-check`. Non-canonical scenarios are distributed
    round-robin across shards `1..=count`.
    """
    if count == 1:
        return list(names)
    canonical = [n for n in names if scenarios[n].get("canonical")]
    rest = [n for n in names if not scenarios[n].get("canonical")]
    out = list(canonical) if index == 1 else []
    offset = len(canonical)
    out.extend(n for i, n in enumerate(rest) if ((i + offset) % count) == (index - 1))
    return out


def run_gate(gate, scenarios, shard=None):
    """Run what `gate` selects of the gate tier, and say what that was."""
    if gate == "full":
        names = [n for n, sc in scenarios.items() if sc.get("tier") == "gate"]
        label = "tier gate (full)"
    elif gate == "arm":
        names = select(scenarios, "arm", None)
        print(f"arm gate: {len(names)} aarch64 scenarios")
        label = "tier gate (arm)"
    else:
        total = sum(sc.get("tier") == "gate" for sc in scenarios.values())
        base = gate_base(gate)
        changed = changed_files(base)
        names = select(scenarios, gate, changed)
        since = "every file taken as changed" if changed is None \
            else f"{len(changed)} files changed since {base[:12]}"
        print(f"{gate} gate: {len(names)} of the gate tier's {total} scenarios ({since})")
        label = f"tier gate ({gate})"
    if shard is not None:
        idx, cnt = shard
        names = shard_names(names, idx, cnt, scenarios)
        label = f"{label} shard {idx}/{cnt}"
        print(f"{label}: {len(names)} scenarios (accel={accel_summary(names, scenarios)})")
    return run_tier("gate", scenarios, label=label, names=names)


def tier_passes(names, scenarios, cpus, repeat, all_tcg, jobs=None):
    """The passes a tier's boots are run in, each `(jobs, names)`: that
    many of those scenarios at a time.

    `jobs`, from the environment, is taken as given. Otherwise, under KVM
    each guest can pin as many host processors as it has, so the boots that
    fit the host share it by the widest of them, and a guest with more
    processors than the host has runs alone, after the rest: counted with
    the others it would make every boot of the tier wait its turn. A
    repeated soak run asks for twice the host on purpose, to shake out
    races. Under software emulation guests spend most of their time in
    firmware and I/O and rarely keep every guest processor busy, so half
    the host's count of boots run at once whatever their widths."""
    if jobs is not None:
        return [(int(jobs), list(names))]
    if all_tcg and repeat == 1:
        return [(max(1, cpus // 2), list(names))]
    fitting = [n for n in names if smp_of(scenarios[n]) <= cpus]
    wider = [n for n in names if smp_of(scenarios[n]) > cpus]
    passes = []
    if fitting:
        widest = max(smp_of(scenarios[n]) for n in fitting)
        share = cpus if repeat == 1 else 2 * cpus
        passes.append((max(1, share // widest), fitting))
    if wider:
        passes.append((1, wider))
    return passes


def run_tier(tier, scenarios, repeat=1, label=None, names=None):
    """Run every scenario of `tier` (or those of it in `names`), `repeat`
    times each, several at a time ([`tier_passes`]), each in its own
    process so that one cannot disturb another."""
    label = label or f"tier {tier}"
    if names is None:
        names = [n for n, sc in scenarios.items() if sc.get("tier") == tier]
    if not names:
        sys.exit(f"boot_test: no scenario in tier {tier!r}")
    for n in names:
        sc = scenarios[n]
        check_require_kvm(sc.get("arch", "x86_64"), force_tcg=scenario_uses_tcg(sc))
    accel = accel_summary(names, scenarios)
    all_tcg = all(not kvm_usable(scenarios[n].get("arch", "x86_64")) for n in names)
    passes = tier_passes(
        names, scenarios, os.cpu_count() or 1, repeat, all_tcg, os.environ.get("JOBS"))
    runs = [(n, i) for i in range(repeat) for n in names]
    children, lock = [], threading.Lock()

    def one(run):
        name, instance = run
        command = [sys.executable, __file__, name]
        if repeat > 1:
            command += ["--instance", str(instance)]
        proc = subprocess.Popen(
            command, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, preexec_fn=die_with_parent,
        )
        with lock:
            children.append(proc)
        out, _ = proc.communicate()
        return name if repeat == 1 else f"{name}.{instance}", proc.returncode, out

    failed = []
    degraded_boots = 0
    for jobs, pass_names in passes:
        pass_runs = [(n, i) for i in range(repeat) for n in pass_names]
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=jobs)
        try:
            for name, status, out in pool.map(one, pass_runs):
                if status == 0:
                    # A long run says only what went wrong, and what was
                    # retried.
                    last_line = out.strip().splitlines()[-1]
                    if ", degraded)" in last_line:
                        degraded_boots += 1
                    if repeat == 1:
                        print(last_line)
                    for line in out.splitlines():
                        if repeat > 1 and "once more" in line:
                            print(line)
                else:
                    failed.append(name)
                    print(out.rstrip())
                    # A boot that died without a verdict still gets the line
                    # `failures` finds it by.
                    if not any(is_failed_line(line) for line in out.splitlines()):
                        print(f"boot test {name}: FAILED (exit status {status}, no verdict)")
        finally:
            # Reached on Ctrl-C or SIGTERM too: each child then cleans up
            # its own QEMU and files.
            with lock:
                for proc in children:
                    if proc.poll() is None:
                        proc.terminate()
            pool.shutdown(wait=True, cancel_futures=True)
    if failed:
        print(f"{label}: FAILED {len(failed)} of {len(runs)} boots ({', '.join(failed)})")
        return 1
    if repeat == 1:
        print(f"{label}: {len(names)} scenarios passed (accel={accel})")
    else:
        print(f"{label}: {len(runs)} boots passed ({len(names)} scenarios, {repeat} times each, accel={accel})")
    if degraded_boots:
        print(f"DEGRADED: {degraded_boots} boot(s) ran with missing fixtures")
    return 0


def is_failed_line(line):
    return line.startswith("boot test ") and ": FAILED" in line


def failures(text):
    """From the output of a tier, the lines of the boots that failed: each
    one's `boot test <name>: FAILED` line and what follows it, up to the
    next boot's line; then the tier's own last line and anything after
    it. Empty if no boot is reported as failed: the output is then of
    something else that went wrong (a build, say).

    The boots of a tier are printed in the order they were listed (those
    with more processors than the host has, after the rest), so the one
    that failed can be far from the end of a long output."""
    kept, showing, any_failed = [], False, False
    for line in text.splitlines():
        if line.startswith("boot test "):
            showing = is_failed_line(line)
            any_failed |= showing
        elif line.startswith("tier "):
            showing = True
        if showing:
            kept.append(line)
    return kept if any_failed else []


def main():
    argv = sys.argv[1:]

    def option(flag):
        if flag not in argv:
            return None
        i = argv.index(flag)
        if i + 1 >= len(argv):
            sys.exit(__doc__)
        value = argv[i + 1]
        del argv[i:i + 2]
        return value

    log = option("--failures")
    if log:
        if argv:
            sys.exit(__doc__)
        lines = failures(Path(log).read_text(errors="replace"))
        for line in lines:
            print(line)
        return 0 if lines else 1
    image, tier, gate = option("--image"), option("--tier"), option("--gate")
    repeat, instance = int(option("--repeat") or 1), option("--instance")
    shard_arg = option("--shard")
    shard = None
    if shard_arg is not None:
        try:
            shard = parse_shard(shard_arg)
        except ValueError as err:
            sys.exit(f"boot_test: {err}")
    flags = {a for a in argv if a.startswith("--")}
    args = [a for a in argv if not a.startswith("--")]
    scenarios = load_scenarios()
    if flags - {"--run", "--bless"}:
        sys.exit(__doc__)
    # Turn a polite kill into an exception, so every `finally` runs.
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, lambda n, _: sys.exit(128 + n))
    OUT.mkdir(parents=True, exist_ok=True)
    if gate:
        if args or flags or image or tier or repeat != 1 or gate not in ("fast", "batch", "arm", "full"):
            sys.exit(__doc__)
        return run_gate(gate, scenarios, shard=shard)
    if tier:
        if args or flags or image:
            sys.exit(__doc__)
        names = [n for n, sc in scenarios.items() if sc.get("tier") == tier]
        label = None
        if shard is not None:
            names = shard_names(names, shard[0], shard[1], scenarios)
            label = f"tier {tier} shard {shard[0]}/{shard[1]}"
        return run_tier(tier, scenarios, repeat, label=label, names=names)
    if len(args) != 1 or args[0] not in scenarios:
        sys.exit(f"{__doc__}\nscenarios: {', '.join(scenarios)}")
    return run_scenario(
        args[0], scenarios[args[0]], image=Path(image) if image else None,
        interactive="--run" in flags, bless="--bless" in flags, instance=instance,
    )


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
