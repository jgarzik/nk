"""Unit tests for the parts of tools/boot_test.py that boot nothing. Run by
`make test`."""

import json
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

import boot_test

TIER = """\
   Compiling nkkrnl v0.2.0
ok       null.x64.sys
boot test x86_64: PASSED (pass=3 skip=0)
  NK-TEST io.late:SKIP no fixture
  NK-TEST mm.pool:FAIL lost a block
boot test aarch64: FAILED
  NK-TEST mm.pool:FAIL lost a block
  last serial lines (target/qemu/aarch64/serial.log):
    NK-TEST-COMPLETE pass=2 fail=1 skip=1
boot test x86_64-smp1: PASSED (pass=3 skip=0)
boot test x86_64-neg-panic: firmware never started the loader; booting once more
boot test x86_64-neg-panic: PASSED (expected bugcheck)
Traceback (most recent call last):
OSError: no space left
boot test aarch64-smp1: FAILED (exit status 1, no verdict)
boot test aarch64-neg-panic: PASSED (expected bugcheck)
tier gate: FAILED 2 of 6 boots (aarch64, aarch64-smp1)
make: *** [Makefile:66: boot-gate] Error 1
"""


class Pace(unittest.TestCase):
    def test_a_guest_that_went_quiet_is_stalled(self):
        said = boot_test.describe_pace([1.0, 2.0, 3.0], 150.0)
        self.assertEqual(said, "stalled: no serial output for the last 147 s, after line 3")

    def test_a_guest_that_keeps_printing_is_slow(self):
        said = boot_test.describe_pace([1.0, 2.0, 14.5, 149.0 - 10.0, 149.0], 150.0)
        self.assertIn("still printing: 5 lines in 150 s", said)
        self.assertIn("longest gap 124.5 s before line 4", said)

    def test_a_guest_that_said_nothing(self):
        self.assertEqual(boot_test.describe_pace([], 9.0), "no serial output in 9 s")

    def test_the_tap_times_every_line_and_sees_a_stop(self):
        seen = []
        script = "import sys; sys.stdout.write('one\\r\\nBUGCHECK: x\\nlast')"
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            proc = subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE)
            tap = boot_test.SerialTap(proc, directory, seen.append)
            proc.wait()
            tap.join()
            proc.stdout.close()
            self.assertEqual(seen, [b"one", b"BUGCHECK: x", b"last"])
            self.assertTrue(tap.fatal.is_set())
            self.assertEqual(tap.path.read_bytes(), b"one\r\nBUGCHECK: x\nlast")
            self.assertEqual(len(tap.times_path.read_text().splitlines()), 3)


class Failures(unittest.TestCase):
    def test_the_failed_boots_and_the_last_line(self):
        self.assertEqual(boot_test.failures(TIER), [
            "boot test aarch64: FAILED",
            "  NK-TEST mm.pool:FAIL lost a block",
            "  last serial lines (target/qemu/aarch64/serial.log):",
            "    NK-TEST-COMPLETE pass=2 fail=1 skip=1",
            "boot test aarch64-smp1: FAILED (exit status 1, no verdict)",
            "tier gate: FAILED 2 of 6 boots (aarch64, aarch64-smp1)",
            "make: *** [Makefile:66: boot-gate] Error 1",
        ])

    def test_output_that_names_no_failed_boot_yields_nothing(self):
        # The caller then shows the end of the output instead.
        self.assertEqual(boot_test.failures(""), [])
        self.assertEqual(boot_test.failures("error: could not compile `nkkrnl`\n"), [])
        self.assertEqual(boot_test.failures(
            "boot test x86_64: PASSED (pass=3 skip=0)\ntier gate: 1 scenarios passed\n"), [])

    def test_a_gate_s_last_line_is_kept_too(self):
        self.assertEqual(boot_test.failures(
            "fast gate: 2 of the gate tier's 9 scenarios (3 files changed since 0123456789ab)\n"
            "boot test x86_64: PASSED (pass=3 skip=0)\n"
            "boot test x86_64-storage: FAILED\n"
            "  NK-TEST stor.load:FAIL no disk\n"
            "tier gate (fast): FAILED 1 of 2 boots (x86_64-storage)\n"), [
            "boot test x86_64-storage: FAILED",
            "  NK-TEST stor.load:FAIL no disk",
            "tier gate (fast): FAILED 1 of 2 boots (x86_64-storage)",
        ])


def scenario(arch="x86_64", tier="gate", **keys):
    return {"arch": arch, "tier": tier, **keys}


SCENARIOS = {
    "x86_64": scenario(),
    "aarch64": scenario("aarch64"),
    "x86_64-smp1": scenario(smp=1),
    "x86_64-storage": scenario(paths=["kernel/", "lib/"]),
    "x86_64-neg-lock": scenario(expect="bugcheck", paths=["kernel/kcore/spinlock.rs", "lib/kcore/"]),
    "x86_64-neg-other": scenario(expect="bugcheck"),
    "x86_64-known-bad": scenario(expect="fail", paths=["tools/"]),
    "aarch64-neg-lock": scenario("aarch64", expect="bugcheck", paths=["kernel/kcore/spinlock.rs"]),
    "x86_64-soak": scenario(tier="soak", paths=["kernel/"]),
}


class Selection(unittest.TestCase):
    def select(self, gate, changed):
        return boot_test.select(SCENARIOS, gate, changed)

    def test_a_path_is_a_file_or_a_directory_s_prefix(self):
        paths = ["kernel/kcore/spinlock.rs", "lib/kcore/"]
        self.assertTrue(boot_test.matches(paths, ["doc/x.md", "kernel/kcore/spinlock.rs"]))
        self.assertTrue(boot_test.matches(paths, ["lib/kcore/order.rs"]))
        self.assertFalse(boot_test.matches(paths, ["kernel/kcore/kspin.rs", "lib/kernel.rs"]))
        self.assertFalse(boot_test.matches(paths, []))
        # Nothing known about what changed: everything did.
        self.assertTrue(boot_test.matches(paths, None))

    def test_the_fast_gate_boots_the_main_scenario_whatever_changed(self):
        self.assertEqual(self.select("fast", []), ["x86_64"])
        self.assertEqual(self.select("fast", ["doc/DESIGN.md"]), ["x86_64"])

    def test_the_fast_gate_adds_the_scenarios_whose_paths_changed(self):
        self.assertEqual(self.select("fast", ["kernel/io/irp.rs"]), ["x86_64", "x86_64-storage"])
        self.assertEqual(self.select("fast", ["lib/kcore/order.rs"]),
                         ["x86_64", "x86_64-storage", "x86_64-neg-lock"])
        self.assertEqual(self.select("fast", ["tools/judge.py"]), ["x86_64", "x86_64-known-bad"])

    def test_the_fast_gate_with_no_base_boots_every_scenario_with_paths(self):
        self.assertEqual(self.select("fast", None),
                         ["x86_64", "x86_64-storage", "x86_64-neg-lock", "x86_64-known-bad"])

    def test_the_batch_gate_boots_what_must_pass_and_the_changed_must_fail(self):
        passing = ["x86_64", "x86_64-smp1", "x86_64-storage"]
        self.assertEqual(self.select("batch", []), passing)
        self.assertEqual(self.select("batch", ["kernel/kcore/spinlock.rs"]),
                         passing + ["x86_64-neg-lock"])
        self.assertEqual(self.select("batch", ["tools/boot_test.py"]),
                         passing + ["x86_64-known-bad"])

    def test_the_batch_gate_with_no_base_boots_all_of_x86_64(self):
        self.assertEqual(self.select("batch", None), [
            "x86_64", "x86_64-smp1", "x86_64-storage", "x86_64-neg-lock",
            "x86_64-neg-other", "x86_64-known-bad"])

    def test_the_arm_gate_boots_every_aarch64_gate_scenario(self):
        self.assertEqual(self.select("arm", None), ["aarch64", "aarch64-neg-lock"])
        self.assertEqual(self.select("arm", []), ["aarch64", "aarch64-neg-lock"])

    def test_the_full_gate_boots_the_whole_tier(self):
        whole = [name for name in SCENARIOS if name != "x86_64-soak"]
        self.assertEqual(self.select("full", None), whole)
        self.assertEqual(self.select("full", []), whole)

    def test_no_gate_boots_another_tier_or_arm64_but_arm_and_full(self):
        for gate in ("fast", "batch"):
            for changed in (None, ["kernel/kcore/spinlock.rs"]):
                names = self.select(gate, changed)
                self.assertFalse([n for n in names if SCENARIOS[n]["arch"] != "x86_64"])
                self.assertNotIn("x86_64-soak", names)


class Devices(unittest.TestCase):
    def test_nvme_and_phase5_devices_emit_expected_qemu_args(self):
        self.assertEqual(
            boot_test.disk_devices("x86_64", "nvme"),
            ["-drive", "if=none,id=nkdata,format=raw,file=data.img",
             "-device", "nvme,drive=nkdata,serial=nk-nvme"],
        )
        self.assertEqual(
            boot_test.extra_devices("x86_64", usb="xhci", usb_kbd=True, serial2=True, nic="e1000"),
            ["-device", "qemu-xhci,id=xhci",
             "-device", "usb-kbd,bus=xhci.0,port=1,id=kbd0",
             "-chardev", "socket,id=ser2,path=ser2.sock,server=on,wait=off",
             "-device", "isa-serial,index=1,chardev=ser2",
             "-netdev", "stream,id=net0,server=on,addr.type=unix,addr.path=net.sock",
             "-device", "e1000,netdev=net0,mac=52:54:00:12:34:56"],
        )
        with self.assertRaises(ValueError):
            boot_test.disk_devices("aarch64", "nvme")
        with self.assertRaises(ValueError):
            boot_test.extra_devices("x86_64", usb_kbd=True)

    def test_iommu_emits_expected_qemu_args(self):
        from unittest import mock

        with mock.patch.object(boot_test, "kvm_usable", return_value=True):
            x64_kvm = boot_test.qemu_command("x86_64", 2, False, iommu=True)
            self.assertIn("q35,kernel-irqchip=split", x64_kvm)
            self.assertIn("intel-iommu,intremap=on", x64_kvm)
            x64_noi8042 = boot_test.qemu_command("x86_64", 2, False, no_i8042=True, iommu=True)
            self.assertIn("q35,i8042=off,kernel-irqchip=split", x64_noi8042)
            self.assertIn("intel-iommu,intremap=on", x64_noi8042)
        with mock.patch.object(boot_test, "kvm_usable", return_value=False):
            x64_tcg = boot_test.qemu_command("x86_64", 2, False, iommu=True)
            self.assertIn("q35", x64_tcg)
            self.assertNotIn("q35,kernel-irqchip=split", x64_tcg)
            self.assertIn("intel-iommu,intremap=on", x64_tcg)
        arm = boot_test.qemu_command("aarch64", 2, False, iommu=True)
        self.assertIn("virt,gic-version=3,iommu=smmuv3", arm)
        # AMD-Vi is asked for by name, and only x86-64 has it.
        with (
            mock.patch.object(boot_test, "kvm_usable", return_value=True),
            mock.patch.object(boot_test, "amd_iommu_supports_dma_remap", return_value=False),
        ):
            amd = boot_test.qemu_command("x86_64", 2, False, iommu="amd")
        self.assertIn("q35,kernel-irqchip=split", amd)
        self.assertIn("amd-iommu,intremap=on", amd)
        self.assertNotIn("intel-iommu,intremap=on", amd)
        with (
            mock.patch.object(boot_test, "kvm_usable", return_value=True),
            mock.patch.object(boot_test, "amd_iommu_supports_dma_remap", return_value=True),
        ):
            amd10 = boot_test.qemu_command("x86_64", 2, False, iommu="amd")
        self.assertIn("amd-iommu,intremap=on,dma-remap=on", amd10)
        with self.assertRaises(ValueError):
            boot_test.qemu_command("aarch64", 2, False, iommu="amd")
        with self.assertRaises(ValueError):
            boot_test.qemu_command("x86_64", 2, False, iommu="intel")
        with self.assertRaises(ValueError):
            boot_test.extra_devices("aarch64", nic="e1000")


class Qmp(unittest.TestCase):
    def test_wait_event_survives_internal_recv_timeout_and_chunked_lines(self):
        client, server = socket.socketpair()
        errors = []

        def peer():
            try:
                server.sendall(b'{"QMP": {"version": {}}}\n')
                buf = b""
                while b"\n" not in buf:
                    buf += server.recv(4096)
                req = json.loads(buf.decode("utf-8"))
                if req.get("execute") != "qmp_capabilities":
                    errors.append(f"unexpected cmd {req!r}")
                    return
                server.sendall(b'{"return": {}}\n')
                # Delay past QmpSession's 1.0s internal recv timeout slice so
                # socket.makefile() would have poisoned the reader, then send
                # the event split across two chunks.
                time.sleep(1.15)
                ev = b'{"event": "DEVICE_DELETED", "data": {"device": "kbd0"}}\n'
                server.sendall(ev[:20])
                time.sleep(0.05)
                server.sendall(ev[20:])
            except OSError as e:
                errors.append(str(e))
            finally:
                server.close()

        t = threading.Thread(target=peer, daemon=True)
        t.start()
        session = boot_test.QmpSession(sock=client)
        try:
            event = session.wait_event("DEVICE_DELETED", device_id="kbd0", timeout=3.0)
            self.assertEqual(event["event"], "DEVICE_DELETED")
            self.assertEqual(event["data"]["device"], "kbd0")
        finally:
            session.close()
            t.join(timeout=2.0)
        self.assertEqual(errors, [])

    def test_qmp_session_stops_promptly_on_stop_event(self):
        client, server = socket.socketpair()
        stop = threading.Event()

        def peer():
            try:
                server.sendall(b'{"QMP": {"version": {}}}\n')
                buf = b""
                while b"\n" not in buf:
                    buf += server.recv(4096)
                server.sendall(b'{"return": {}}\n')
                time.sleep(0.15)
                stop.set()
                time.sleep(0.5)
            except OSError:
                pass
            finally:
                server.close()

        t = threading.Thread(target=peer, daemon=True)
        t.start()
        session = boot_test.QmpSession(sock=client, stop_event=stop)
        started = time.monotonic()
        try:
            with self.assertRaises(TimeoutError):
                session.wait_event("DEVICE_DELETED", device_id="kbd0", timeout=20.0)
            elapsed = time.monotonic() - started
            self.assertLess(elapsed, 2.0)
        finally:
            session.close()
            t.join(timeout=2.0)

    def test_eth_frame_roundtrip_pads_short_frames(self):
        a, b = socket.socketpair()
        stop = threading.Event()
        try:
            a.settimeout(1.0)
            b.settimeout(1.0)
            pong = boot_test.make_ndis_pong_frame()
            boot_test.send_eth_frame(a, pong)
            got = boot_test.recv_eth_frame(b, stop, time.monotonic() + 2.0)
            self.assertEqual(len(got), 60)
            self.assertEqual(got[:len(pong)], pong)
            self.assertEqual(got[len(pong):], bytes(60 - len(pong)))
        finally:
            a.close()
            b.close()

    def test_tcpip_peer_packet_builders_and_checksums(self):
        arp = boot_test.build_arp_frame(
            1, boot_test.NET_PEER_MAC, boot_test.NET_PEER_IP,
            bytes(6), boot_test.NET_GUEST_IP,
        )
        self.assertEqual(len(arp), 42)
        self.assertEqual(arp[0:6], b"\xff\xff\xff\xff\xff\xff")
        self.assertEqual(arp[12:14], b"\x08\x06")

        icmp_frame = boot_test.build_icmp_echo_frame(
            boot_test.NET_GUEST_MAC, boot_test.NET_PEER_MAC,
            boot_test.NET_PEER_IP, boot_test.NET_GUEST_IP,
            0x4E4B, 1, b"NK-ICMP-PING-01",
        )
        # IPv4 header checksum validates to 0.
        self.assertEqual(boot_test.inet_checksum(icmp_frame[14:34]), 0)
        parsed = boot_test.parse_ipv4_frame(icmp_frame)
        self.assertIsNotNone(parsed)
        dst_m, src_m, proto, src_ip, dst_ip, payload = parsed
        self.assertEqual((dst_m, src_m, proto, src_ip, dst_ip), (
            boot_test.NET_GUEST_MAC, boot_test.NET_PEER_MAC, 1,
            boot_test.NET_PEER_IP, boot_test.NET_GUEST_IP,
        ))
        self.assertEqual(boot_test.inet_checksum(payload), 0)

        seg = boot_test.build_tcp_segment(
            boot_test.NET_PEER_IP, boot_test.NET_GUEST_IP,
            45000, 7778, 0x1000, 0x2000, 0x18, b"NK-TCP-EXTERNAL-PING",
        )
        pseudo = struct.pack(
            "!4s4sBBH", boot_test.NET_PEER_IP, boot_test.NET_GUEST_IP, 0, 6, len(seg),
        )
        self.assertEqual(boot_test.inet_checksum(pseudo + seg), 0)

        udp = boot_test.build_udp_datagram(
            boot_test.NET_PEER_IP, boot_test.NET_GUEST_IP,
            boot_test.NET_UDP_PEER_PORT, boot_test.NET_UDP_PORT,
            boot_test.NET_UDP_PAYLOAD,
        )
        udp_pseudo = struct.pack(
            "!4s4sBBH", boot_test.NET_PEER_IP, boot_test.NET_GUEST_IP, 0, 17, len(udp),
        )
        self.assertEqual(boot_test.inet_checksum(udp_pseudo + udp), 0)
        sp, dp, ulen, _ = struct.unpack("!HHHH", udp[:8])
        self.assertEqual((sp, dp, ulen), (
            boot_test.NET_UDP_PEER_PORT, boot_test.NET_UDP_PORT, 8 + len(boot_test.NET_UDP_PAYLOAD),
        ))
        self.assertEqual(udp[8:], boot_test.NET_UDP_PAYLOAD)

    def test_eth_frame_does_not_desync_when_deadline_expires_mid_frame(self):
        a, b = socket.socketpair()
        stop = threading.Event()
        frame = b"\xff\xff\xff\xff\xff\xff" + b"\x52\x54\x00\x12\x34\x56" + b"\x08\x06" + bytes(46)

        def sender():
            # Send only the 4-byte length header first, wait past the caller's
            # short step deadline, then send the broadcast frame body.
            a.sendall(struct.pack(">I", len(frame)))
            time.sleep(0.12)
            a.sendall(frame)

        t = threading.Thread(target=sender, daemon=True)
        t.start()
        try:
            b.settimeout(0.05)
            got = boot_test.recv_eth_frame(b, stop, time.monotonic() + 0.05)
            self.assertEqual(got, frame)
        finally:
            t.join(timeout=2.0)
            a.close()
            b.close()


class Sharding(unittest.TestCase):
    def test_parse_shard_valid_and_invalid(self):
        self.assertEqual(boot_test.parse_shard("1/4"), (1, 4))
        self.assertEqual(boot_test.parse_shard("4/4"), (4, 4))
        for bad in ("0/4", "5/4", "1/0", "1", "a/b"):
            with self.assertRaises(ValueError):
                boot_test.parse_shard(bad)

    def test_shard_names_partitions_all_and_keeps_canonical_in_shard_1(self):
        scenarios = {
            "x86_64": {"canonical": True},
            "s1": {},
            "s2": {},
            "s3": {},
            "s4": {},
            "s5": {},
            "s6": {},
            "s7": {},
        }
        names = list(scenarios.keys())
        shards = [boot_test.shard_names(names, i, 4, scenarios) for i in range(1, 5)]
        self.assertIn("x86_64", shards[0])
        for sh in shards[1:]:
            self.assertNotIn("x86_64", sh)
        flat = [n for sh in shards for n in sh]
        self.assertEqual(len(flat), len(names))
        self.assertEqual(set(flat), set(names))


class Passes(unittest.TestCase):
    """How a tier's boots share the host's processors."""

    SCENARIOS = {
        "one": {"smp": 1},
        "two": {"smp": 2},
        "four": {"smp": 4},
        "huge": {"smp": 68},
    }

    def passes(self, names, cpus=24, repeat=1, all_tcg=False, jobs=None):
        return boot_test.tier_passes(names, self.SCENARIOS, cpus, repeat, all_tcg, jobs)

    def test_boots_that_fit_the_host_share_it_by_the_widest_of_them(self):
        self.assertEqual(self.passes(["one", "two", "four"]), [(6, ["one", "two", "four"])])
        self.assertEqual(self.passes(["one", "two"]), [(12, ["one", "two"])])

    def test_a_boot_wider_than_the_host_runs_alone_after_the_rest(self):
        # One 68-processor guest must not make every other boot wait its turn.
        self.assertEqual(
            self.passes(["one", "huge", "four"]),
            [(6, ["one", "four"]), (1, ["huge"])],
        )
        self.assertEqual(self.passes(["huge"]), [(1, ["huge"])])

    def test_a_small_host_still_runs_one_boot_at_a_time(self):
        self.assertEqual(self.passes(["two", "four"], cpus=4), [(1, ["two", "four"])])
        self.assertEqual(self.passes(["four"], cpus=2), [(1, ["four"])])

    def test_a_soak_asks_for_twice_the_host(self):
        self.assertEqual(self.passes(["two", "four"], repeat=3), [(12, ["two", "four"])])

    def test_software_emulation_runs_half_the_host_whatever_the_widths(self):
        self.assertEqual(
            self.passes(["one", "huge"], cpus=4, all_tcg=True), [(2, ["one", "huge"])]
        )

    def test_a_job_count_from_the_environment_is_taken_as_given(self):
        self.assertEqual(self.passes(["one", "huge"], jobs="2"), [(2, ["one", "huge"])])


class WinpeFlatHarness(unittest.TestCase):
    def test_missing_wim_skips_unless_required(self):
        import os
        import tempfile
        from pathlib import Path
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            sc = {"arch": "x86_64", "expect": "winpe-flat", "allow_skip": "winpe"}
            with mock.patch.object(boot_test.winpe, "find_wim", return_value=None):
                with mock.patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("NK_REQUIRE_WINPE", None)
                    self.assertEqual(boot_test.run_winpe_flat_scenario("x86_64-winpe-flat", sc, d), 0)
                with mock.patch.dict(os.environ, {"NK_REQUIRE_WINPE": "1"}, clear=False):
                    self.assertEqual(boot_test.run_winpe_flat_scenario("x86_64-winpe-flat", sc, d), 1)

    def test_missing_boot_wim_skips_unless_required(self):
        import os
        import tempfile
        from pathlib import Path
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            sc = {"arch": "x86_64", "expect": "winpe-wim", "allow_skip": "winpe"}
            with mock.patch.object(boot_test.winpe, "find_boot_wim_and_sdi", return_value=None):
                with mock.patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("NK_REQUIRE_WINPE", None)
                    self.assertEqual(boot_test.run_winpe_wim_scenario("x86_64-winpe-wim", sc, d), 0)
                with mock.patch.dict(os.environ, {"NK_REQUIRE_WINPE": "1"}, clear=False):
                    self.assertEqual(boot_test.run_winpe_wim_scenario("x86_64-winpe-wim", sc, d), 1)

    def test_missing_win10_image_skips_unless_required(self):
        import os
        import tempfile
        from pathlib import Path
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            sc = {"arch": "x86_64", "expect": "win10-ntfs", "allow_skip": "win10"}
            with mock.patch.object(boot_test.win10, "find_install", return_value=None):
                with mock.patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("NK_REQUIRE_WIN10", None)
                    self.assertEqual(boot_test.run_win10_ntfs_scenario("x86_64-win10-ntfs", sc, d), 0)
                with mock.patch.dict(os.environ, {"NK_REQUIRE_WIN10": "1"}, clear=False):
                    self.assertEqual(boot_test.run_win10_ntfs_scenario("x86_64-win10-ntfs", sc, d), 1)


class ShutdownNudge(unittest.TestCase):
    def test_nudges_once_after_terminal_marker_and_grace(self):
        import subprocess
        import threading

        class FakeProc:
            args = ["qemu"]

            def __init__(self):
                self.exited = False

            def poll(self):
                return 0 if self.exited else None

            def wait(self, timeout=None):
                if self.exited:
                    return 0
                raise subprocess.TimeoutExpired(self.args, timeout)

        proc = FakeProc()
        ev = threading.Event()
        ev.set()
        nudges = []

        def nudge():
            nudges.append(1)
            proc.exited = True

        boot_test._wait_qemu_exit(proc, timeout=5.0, terminal_seen=ev, nudge=nudge, grace=0.05)
        self.assertEqual(len(nudges), 1)

    def test_exit_during_nudge_at_deadline_does_not_raise_timeout(self):
        import subprocess
        import threading
        import time

        class LateExitProc:
            args = ["qemu"]

            def __init__(self):
                self.exited = False

            def poll(self):
                return 0 if self.exited else None

            def wait(self, timeout=None):
                if self.exited:
                    return 0
                time.sleep(timeout)
                raise subprocess.TimeoutExpired(self.args, timeout)

        proc = LateExitProc()
        ev = threading.Event()
        ev.set()
        nudged = []

        def nudge():
            nudged.append(1)
            time.sleep(0.1)
            proc.exited = True

        boot_test._wait_qemu_exit(proc, timeout=0.6, terminal_seen=ev, nudge=nudge, grace=0.05)
        self.assertEqual(len(nudged), 1)

    def test_genuinely_hung_guest_still_times_out(self):
        import subprocess
        import threading

        class HungProc:
            args = ["qemu"]

            def poll(self):
                return None

            def wait(self, timeout=None):
                raise subprocess.TimeoutExpired(self.args, timeout)

        ev = threading.Event()
        ev.set()
        nudges = []
        with self.assertRaises(subprocess.TimeoutExpired):
            boot_test._wait_qemu_exit(
                HungProc(), timeout=0.6, terminal_seen=ev, nudge=lambda: nudges.append(1), grace=0.05
            )
        self.assertEqual(len(nudges), 1)

    def test_winpe_qmp_shutdown_nudges_once(self):
        class FakeProc:
            def __init__(self):
                self.exited = False

            def poll(self):
                return 0 if self.exited else None

        class FakeSession:
            def __init__(self, proc):
                self.proc = proc
                self.calls = []

            def execute(self, cmd):
                self.calls.append(cmd)
                self.proc.exited = True

        proc = FakeProc()
        sess = FakeSession(proc)
        boot_test._wait_qmp_shutdown(proc, sess, timeout_s=3.0, grace=0.05)
        self.assertEqual(sess.calls, ["query-status"])
        self.assertTrue(proc.exited)


class AccelPolicy(unittest.TestCase):
    def test_accel_summary_and_require_kvm(self):
        import os
        from unittest import mock

        scs = {
            "x": {"arch": "x86_64"},
            "x_tcg": {"arch": "x86_64", "accel": "tcg"},
            "x_smp68": {"arch": "x86_64", "smp": 68},
            "a": {"arch": "aarch64"},
        }
        self.assertTrue(boot_test.scenario_uses_tcg(scs["x_tcg"], host_cpus=24))
        self.assertFalse(boot_test.scenario_uses_tcg(scs["x_smp68"], host_cpus=24))
        self.assertTrue(boot_test.scenario_uses_tcg(scs["x_smp68"], host_cpus=4))
        with mock.patch.object(boot_test, "kvm_usable", side_effect=lambda arch=None: arch == "x86_64"):
            self.assertEqual(boot_test.accel_summary(["x"], scs, host_cpus=4), "kvm")
            self.assertEqual(boot_test.accel_summary(["x_tcg"], scs, host_cpus=4), "tcg")
            self.assertEqual(boot_test.accel_summary(["x", "x_tcg"], scs, host_cpus=4), "kvm+tcg")
            self.assertEqual(boot_test.accel_summary(["x", "x_smp68"], scs, host_cpus=4), "kvm+tcg")
            self.assertEqual(boot_test.accel_summary(["x", "x_smp68"], scs, host_cpus=24), "kvm")
            self.assertEqual(boot_test.accel_summary(["a"], scs, host_cpus=4), "tcg")
            with mock.patch.dict(os.environ, {"REQUIRE_KVM": "1"}, clear=False):
                boot_test.check_require_kvm("x86_64")
                boot_test.check_require_kvm("x86_64", force_tcg=True)
                with self.assertRaises(SystemExit):
                    boot_test.check_require_kvm("aarch64")


if __name__ == "__main__":
    unittest.main()
