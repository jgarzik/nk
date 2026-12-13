"""Unit tests for tools/judge.py: every way a boot can be wrong must be
caught, and a good boot must pass. Run by `make test`."""

import unittest

from judge import judge
import judge as judge_module

GOOD = """\
nkload: starting kernel
NK 0.0.1 (x86_64)
NK-EXPORT ntoskrnl.exe DbgPrint implemented
NK-TEST-PLAN 3
NK-TEST boot:OK
NK-TEST mm.pool:OK
NK-TEST sioctl.neither:SKIP needs SEH
NK-TEST-COMPLETE pass=2 fail=0 skip=1
"""
GOLDEN = {"boot": "ok", "mm.pool": "ok", "sioctl.neither": "skip"}

ARMED = """\
NK-TEST-PLAN 1
NK-NEG-ARMED neg.panic
BUGCHECK: KERNEL PANIC: panicked at kernel/selftest/neg.rs:26:5:
neg.panic: deliberate panic
"""

KNOWN_BAD = """\
NK-TEST-PLAN 1
NK-TEST meta.fail:FAIL deliberate failure
NK-TEST-COMPLETE pass=0 fail=1 skip=0
"""


def edit(text, old, new):
    assert old in text, old
    return text.replace(old, new)


class ExpectOk(unittest.TestCase):
    def assertProblem(self, text, fragment, **kw):
        problems = judge(text, golden=GOLDEN, **kw)
        self.assertTrue(any(fragment in p for p in problems),
                        f"wanted a problem containing {fragment!r}, got {problems}")

    def test_good_boot_passes(self):
        self.assertEqual(judge(GOOD, golden=GOLDEN), [])
        # Without a golden list, a boot with zero skips passes; a boot with
        # unexpected skips fails unless explicitly allowed (`allow_skip=True`).
        no_skip = edit(
            edit(GOOD, "NK-TEST sioctl.neither:SKIP needs SEH\n", ""),
            "NK-TEST-PLAN 3",
            "NK-TEST-PLAN 2",
        )
        no_skip = edit(no_skip, "pass=2 fail=0 skip=1", "pass=2 fail=0 skip=0")
        self.assertEqual(judge(no_skip), [])
        self.assertTrue(any("unexpected skip" in p for p in judge(GOOD)))
        self.assertEqual(judge(GOOD, allow_skip=True), [])
        self.assertEqual(judge(GOOD, degraded=True), [])

    def test_torn_verify_and_markers_are_malformed(self):
        self.assertProblem(GOOD + "prefix NK-VERIFY bad irql\n", "malformed test line")
        self.assertProblem(GOOD + "prefix NK-CLOCK-MARK start\n", "malformed test line")
        self.assertProblem(GOOD + "prefix NK-OS-BOOT started smss\n", "malformed test line")

    def test_carriage_returns_and_blank_lines_are_tolerated(self):
        self.assertEqual(judge(GOOD.replace("\n", "\r\n\r\n"), golden=GOLDEN), [])

    def test_failed_test(self):
        text = edit(GOOD, "NK-TEST mm.pool:OK", "NK-TEST mm.pool:FAIL overrun")
        text = edit(text, "pass=2 fail=0", "pass=1 fail=1")
        self.assertProblem(text, "NK-TEST mm.pool:FAIL overrun")
        self.assertProblem(text, "1 failed")

    def test_failure_line_alone_is_enough(self):
        # Even if the totals lie.
        text = edit(GOOD, "NK-TEST mm.pool:OK", "NK-TEST mm.pool:FAIL overrun")
        self.assertProblem(text, "NK-TEST mm.pool:FAIL")

    def test_totals_must_match_the_lines(self):
        self.assertProblem(edit(GOOD, "pass=2", "pass=3"), "do not match")

    def test_no_complete_line(self):
        text = edit(GOOD, "NK-TEST-COMPLETE pass=2 fail=0 skip=1\n", "")
        self.assertProblem(text, "expected one NK-TEST-COMPLETE line, found 0")

    def test_two_complete_lines(self):
        self.assertProblem(GOOD + "NK-TEST-COMPLETE pass=2 fail=0 skip=1\n",
                           "expected one NK-TEST-COMPLETE line, found 2")

    def test_no_plan_line(self):
        self.assertProblem(edit(GOOD, "NK-TEST-PLAN 3\n", ""),
                           "expected one NK-TEST-PLAN line, found 0")

    def test_a_plan_of_nothing_fails(self):
        # A test= pattern that selects no group runs nothing; that is no
        # pass.
        text = "NK-TEST-PLAN 0\nNK-TEST-COMPLETE pass=0 fail=0 skip=0\n"
        self.assertProblem(text, "the boot planned no tests: test= selected no group")

    def test_fewer_verdicts_than_planned(self):
        text = edit(GOOD, "NK-TEST mm.pool:OK\n", "")
        text = edit(text, "pass=2", "pass=1")
        self.assertProblem(text, "plan declared 3 verdicts, 2 were reported")
        self.assertProblem(text, "mm.pool: in the golden list but not run")

    def test_more_verdicts_than_planned(self):
        text = edit(GOOD, "NK-TEST mm.pool:OK\n", "NK-TEST mm.pool:OK\nNK-TEST extra:OK\n")
        text = edit(text, "pass=2", "pass=3")
        self.assertProblem(text, "plan declared 3 verdicts, 4 were reported")
        self.assertProblem(text, "extra: run but not in the golden list")

    def test_duplicate_verdict(self):
        text = edit(GOOD, "NK-TEST mm.pool:OK\n", "NK-TEST mm.pool:OK\nNK-TEST mm.pool:OK\n")
        self.assertProblem(text, "mm.pool: reported 2 times")

    def test_torn_line(self):
        # Two CPUs printing at once.
        text = edit(GOOD, "NK-TEST mm.pool:OK\n", "NK-TEST mm.pNK-TEST boot:OK\nool:OK\n")
        self.assertProblem(text, "malformed test line")

    def test_truncated_line(self):
        self.assertProblem(edit(GOOD, "NK-TEST mm.pool:OK", "NK-TEST mm.pool:O"),
                           "malformed test line")

    def test_bugcheck_after_the_tests(self):
        self.assertProblem(GOOD + "BUGCHECK: page fault (vector 14)\n", "BUGCHECK: page fault")

    def test_panic(self):
        self.assertProblem(GOOD + "KERNEL PANIC: oops\n", "KERNEL PANIC")

    def test_timeout(self):
        self.assertProblem(GOOD, "timeout after 120s", timed_out=120)

    def test_a_firmware_hang_is_told_from_a_kernel_hang(self):
        firmware = "UEFI firmware (version 2024.02)\n\x1b[2J\x1b[01;01H"
        self.assertTrue(judge_module.firmware_hung(firmware, 120))
        self.assertTrue(judge_module.firmware_hung("", 120))
        # The loader ran: whatever hung after that is NK's.
        started = firmware + "nkload: NK loader 0.0.1 (aarch64)\n"
        self.assertFalse(judge_module.firmware_hung(started, 120))
        self.assertFalse(judge_module.firmware_hung(started + "NK 0.0.1\n", 120))
        # Not killed: not a hang at all.
        self.assertFalse(judge_module.firmware_hung(firmware, 0))

    def test_clock_marks(self):
        marked = GOOD + "NK-CLOCK-MARK start\nNK-CLOCK-MARK end\n"
        self.assertEqual(judge(marked, golden=GOLDEN, marks=[10.0, 12.05]), [])
        self.assertEqual(judge(marked, golden=GOLDEN, marks=[10.0, 17.0]), [],
                         "a busy host may stretch a stall")
        self.assertProblem(marked, "runs fast", marks=[10.0, 11.0])
        self.assertProblem(marked, "runs fast", marks=[10.0, 11.8])
        self.assertProblem(marked, "runs slow", marks=[10.0, 40.0])
        self.assertProblem(marked, "two clock marks", marks=[10.0])
        self.assertProblem(marked, "two clock marks")
        self.assertProblem(GOOD + "NK-CLOCK-MARK start\n", "two clock marks", marks=[1.0])
        # No marks in the log: nothing to check.
        self.assertEqual(judge(GOOD, golden=GOLDEN, marks=[]), [])

    def test_a_driver_breaking_a_rule_windows_tolerates(self):
        self.assertProblem(GOOD + "NK-VERIFY IRQL raised from 2 down to 1\n",
                           "NK-VERIFY IRQL raised from 2 down to 1")

    def test_empty_log(self):
        problems = judge("", golden=GOLDEN)
        self.assertTrue(any("NK-TEST-PLAN" in p for p in problems))
        self.assertTrue(any("NK-TEST-COMPLETE" in p for p in problems))

    def test_unfinished_run_does_not_list_every_missing_test(self):
        problems = judge("NK 0.0.1\n", golden=GOLDEN, timed_out=5)
        self.assertFalse(any("golden list" in p for p in problems), problems)

    def test_ok_that_became_skip(self):
        text = edit(GOOD, "NK-TEST mm.pool:OK", "NK-TEST mm.pool:SKIP no module")
        text = edit(text, "pass=2 fail=0 skip=1", "pass=1 fail=0 skip=2")
        self.assertProblem(text, "mm.pool: golden list says ok, the run says skip")

    def test_missing_fixtures_allow_skip_only(self):
        text = edit(GOOD, "NK-TEST mm.pool:OK", "NK-TEST mm.pool:SKIP no module")
        text = edit(text, "pass=2 fail=0 skip=1", "pass=1 fail=0 skip=2")
        self.assertEqual(judge(text, golden=GOLDEN, degraded=True), [])
        # A new or vanished test is still a problem.
        self.assertProblem(edit(text, "mm.pool", "mm.other"), "mm.other", degraded=True)
        # An unreasoned or non-fixture skip is NOT allowed even under degraded=True.
        bad_skip = edit(GOOD, "NK-TEST mm.pool:OK", "NK-TEST mm.pool:SKIP")
        bad_skip = edit(bad_skip, "pass=2 fail=0 skip=1", "pass=1 fail=0 skip=2")
        self.assertProblem(
            bad_skip, "mm.pool: golden list says ok, the run says skip", degraded=True
        )

    def test_skip_that_became_ok_must_be_blessed(self):
        text = edit(GOOD, "NK-TEST sioctl.neither:SKIP needs SEH", "NK-TEST sioctl.neither:OK")
        text = edit(text, "pass=2 fail=0 skip=1", "pass=3 fail=0 skip=0")
        self.assertProblem(text, "sioctl.neither: golden list says skip, the run says ok")

    def test_unplanned_leak_line(self):
        text = edit(GOOD, "NK-TEST-COMPLETE pass=2 fail=0",
                    "NK-TEST leak:FAIL group of boot: before 1, after 2\n"
                    "NK-TEST-COMPLETE pass=2 fail=1")
        self.assertProblem(text, "NK-TEST leak:FAIL")
        self.assertProblem(text, "plan declared 3 verdicts, 4 were reported")


class ExpectBugcheck(unittest.TestCase):
    MATCH = r"KERNEL PANIC: panicked at kernel/selftest/neg\.rs"

    def problems(self, text, **kw):
        return judge(text, "bugcheck", match=self.MATCH, **kw)

    def test_armed_bugcheck_passes(self):
        self.assertEqual(self.problems(ARMED), [])

    def test_verifier_line_fails_an_expected_bugcheck_too(self):
        text = edit(ARMED, "NK-NEG-ARMED neg.panic\n",
                    "NK-NEG-ARMED neg.panic\nNK-VERIFY IRQL raised from 2 down to 1\n")
        self.assertIn("NK-VERIFY IRQL raised from 2 down to 1", self.problems(text))

    def test_a_second_error_while_stopping_fails_an_expected_bugcheck(self):
        again = ("a second error while stopping: KERNEL PANIC: panicked at "
                 "kernel/kcore/thread.rs:1351:9:")
        problems = self.problems(ARMED + again + "\n")
        self.assertIn(again, problems)

    def test_bugcheck_before_the_test_armed(self):
        text = "BUGCHECK: KERNEL PANIC: panicked at kernel/selftest/neg.rs:1:1:\n" \
               "NK-NEG-ARMED neg.panic\n"
        self.assertTrue(any("before the test was armed" in p for p in self.problems(text)))

    def test_bugcheck_that_was_never_armed(self):
        text = edit(ARMED, "NK-NEG-ARMED neg.panic\n", "")
        self.assertTrue(any("NK-NEG-ARMED" in p for p in self.problems(text)))

    def test_the_wrong_bugcheck(self):
        text = edit(ARMED, "KERNEL PANIC: panicked at kernel/selftest/neg.rs:26:5:",
                    "page fault (vector 14)")
        self.assertTrue(any("does not match" in p for p in self.problems(text)))

    def test_no_bugcheck_at_all(self):
        text = "NK-TEST-PLAN 1\nNK-NEG-ARMED neg.panic\n" \
               "NK-TEST neg.panic:OK\nNK-TEST-COMPLETE pass=1 fail=0 skip=0\n"
        problems = self.problems(text)
        self.assertTrue(any("expected one BUGCHECK line, found 0" in p for p in problems))
        self.assertTrue(any("ran to completion" in p for p in problems))

    def test_two_bugchecks(self):
        self.assertTrue(any("found 2" in p for p in self.problems(ARMED + "BUGCHECK: again\n")))

    def test_timeout(self):
        self.assertTrue(any("timeout" in p for p in self.problems(ARMED, timed_out=9)))

    def test_a_line_wanted_after_the_bugcheck(self):
        then = r"NK-STOP-CALLBACK ran"
        self.assertTrue(any("no line after the bugcheck" in p
                            for p in self.problems(ARMED, then=then)))
        self.assertEqual(self.problems(ARMED + "NK-STOP-CALLBACK ran\n", then=then), [])
        # Before the bugcheck it is not what a callback printed.
        early = edit(ARMED, "NK-NEG-ARMED neg.panic\n",
                     "NK-NEG-ARMED neg.panic\nNK-STOP-CALLBACK ran\n")
        self.assertTrue(any("no line after the bugcheck" in p
                            for p in self.problems(early, then=then)))

    def test_a_failed_test_before_the_bugcheck(self):
        text = "NK-TEST neg.fault:FAIL no kernel address space\n" + ARMED
        self.assertTrue(any("neg.fault:FAIL" in p for p in self.problems(text)))


class ExpectFail(unittest.TestCase):
    def problems(self, text, **kw):
        return judge(text, "fail", must_fail=["meta.fail"], **kw)

    def test_the_known_bad_run_is_judged_bad(self):
        self.assertEqual(self.problems(KNOWN_BAD), [])
        # ... which is to say, as a plain run it fails.
        self.assertNotEqual(judge(KNOWN_BAD), [])

    def test_a_run_that_passes_is_wrong(self):
        text = "NK-TEST-PLAN 1\nNK-TEST meta.fail:OK\nNK-TEST-COMPLETE pass=1 fail=0 skip=0\n"
        self.assertTrue(any("judged a pass" in p for p in self.problems(text)))

    def test_failing_for_another_reason_is_wrong(self):
        text = edit(KNOWN_BAD, "NK-TEST-PLAN 1\n", "")
        self.assertTrue(any("unexpected problem" in p for p in self.problems(text)))
        self.assertTrue(any("unexpected problem" in p
                            for p in self.problems(KNOWN_BAD + "BUGCHECK: x\n")))
        self.assertTrue(any("unexpected problem" in p
                            for p in self.problems(KNOWN_BAD, timed_out=3)))

    def test_a_different_test_failing_is_wrong(self):
        text = edit(KNOWN_BAD, "meta.fail", "mm.pool")
        self.assertTrue(any("expected exactly ['meta.fail'] to fail" in p
                            for p in self.problems(text)))


class OsBoot(unittest.TestCase):
    def test_clean_os_boot_passes_and_selftest_output_is_rejected(self):
        ok = "NK 0.11.0 (x86-64)\nNK-OS-BOOT started \\SystemRoot\\System32\\smss.exe\nNK-OS-BOOT shutdown=2\n"
        self.assertEqual(judge(ok, expect="os-boot"), [])
        self.assertNotEqual(judge(ok + "NK-TEST-PLAN 1\n", expect="os-boot"), [])
        self.assertNotEqual(judge("NK 0.11.0\n", expect="os-boot"), [])
        self.assertNotEqual(judge(ok + "BUGCHECK 0x1\n", expect="os-boot"), [])


class WinpeFlat(unittest.TestCase):
    def test_valid_winpe_flat_boot_passes_and_missing_proofs_fail(self):
        from judge import judge_winpe_flat

        serial = (
            "NK 0.11.0 (x86-64)\n"
            "NK-OS-BOOT started \\SystemRoot\\System32\\smss.exe\n"
            "pnp: PCI\\VEN_8086&DEV_100E\\3&11583659&0&20 started (E1G60)\n"
        )
        net = (
            "IPv4 Address. . . . . . . . . . . : 10.0.2.15\n"
            "Default Gateway . . . . . . . . . : 10.0.2.2\n"
            "Reply from 10.0.2.2: bytes=32 time<1ms TTL=255\n"
            "Packets: Sent = 2, Received = 2, Lost = 0 (0% loss)\n"
        )
        witness = "NK-WINPE-OK-ABCD1234\r\n"
        frame = bytes([200, 200, 200] * 32)
        self.assertEqual(
            judge_winpe_flat(serial, net_text=net, witness_text=witness, nonce="ABCD1234", frame_rgb=frame),
            [],
        )
        # Real Windows ipconfig prints IPv6 gateway first, then IPv4 gateway on an indented line.
        net_dual_stack = (
            "   IPv4 Address. . . . . . . . . . . : 10.0.2.15\n"
            "   Default Gateway . . . . . . . . . : fe80::2%3\n"
            "                                       10.0.2.2\n"
            "\n"
            "Reply from 10.0.2.2: bytes=32 time<1ms TTL=255\n"
            "    Packets: Sent = 2, Received = 2, Lost = 0 (0% loss),\n"
        )
        self.assertEqual(
            judge_winpe_flat(serial, net_text=net_dual_stack, witness_text=witness, nonce="ABCD1234", frame_rgb=frame),
            [],
        )
        # Ping reply alone must not satisfy the DHCP Default Gateway check.
        net_no_gw = (
            "IPv4 Address. . . . . . . . . . . : 10.0.2.15\n"
            "Default Gateway . . . . . . . . . :\n"
            "Reply from 10.0.2.2: bytes=32 time<1ms TTL=255\n"
            "Packets: Sent = 2, Received = 2, Lost = 0 (0% loss)\n"
        )
        self.assertNotEqual(
            judge_winpe_flat(serial, net_text=net_no_gw, witness_text=witness, nonce="ABCD1234", frame_rgb=frame),
            [],
        )
        self.assertNotEqual(
            judge_winpe_flat(serial, net_text="", witness_text=witness, nonce="ABCD1234", frame_rgb=frame),
            [],
        )
        self.assertNotEqual(
            judge_winpe_flat(serial, net_text=net, witness_text="", nonce="ABCD1234", frame_rgb=frame),
            [],
        )
        self.assertNotEqual(
            judge_winpe_flat(serial + "BUGCHECK 0x1\n", net_text=net, witness_text=witness, nonce="ABCD1234", frame_rgb=frame),
            [],
        )
        # Completely black, single-pixel near-black, and missing frames must all fail.
        self.assertNotEqual(
            judge_winpe_flat(serial, net_text=net, witness_text=witness, nonce="ABCD1234", frame_rgb=bytes(96)),
            [],
        )
        self.assertNotEqual(
            judge_winpe_flat(serial, net_text=net, witness_text=witness, nonce="ABCD1234", frame_rgb=bytes([0, 0, 0, 200, 200, 200])),
            [],
        )
        self.assertNotEqual(
            judge_winpe_flat(serial, net_text=net, witness_text=witness, nonce="ABCD1234", frame_rgb=None),
            [],
        )

    def test_valid_winpe_wim_boot_passes_and_missing_ramdisk_markers_fail(self):
        from judge import judge_winpe_wim

        serial = (
            "nkload: WIM ramdisk boot loaded 114 boot-start images (ramdisk=0x73940000, total=0x285aeb42)\n"
            "io: boot ramdisk created (base_page=0x73940, part_off=0x2000, part_len=0x303c00)\n"
            "NK-OS-BOOT started \\SystemRoot\\System32\\smss.exe\n"
            "pnp: PCI\\VEN_8086&DEV_100E\\3&11583659&0&20: started (E1G60)\n"
            "NK-OS-BOOT shutdown=2\n"
        )
        net = (
            "IPv4 Address. . . . . . . . . . . : 10.0.2.15\n"
            "Default Gateway . . . . . . . . . : 10.0.2.2\n"
            "Reply from 10.0.2.2: bytes=32 time<1ms TTL=255\n"
            "Packets: Sent = 2, Received = 2, Lost = 0 (0% loss)\n"
        )
        witness = "NK-WIM-OK-BEEF5678\r\nSystemDrive=X:\r\n"
        frame = bytes([200, 200, 200] * 32)
        self.assertEqual(
            judge_winpe_wim(serial, net_text=net, witness_text=witness, nonce="BEEF5678", frame_rgb=frame),
            [],
        )
        # Missing nkload or kernel ramdisk marker must fail.
        self.assertNotEqual(
            judge_winpe_wim(
                serial.replace("nkload: WIM ramdisk boot loaded ", ""),
                net_text=net,
                witness_text=witness,
                nonce="BEEF5678",
                frame_rgb=frame,
            ),
            [],
        )
        self.assertNotEqual(
            judge_winpe_wim(
                serial.replace("io: boot ramdisk created (", ""),
                net_text=net,
                witness_text=witness,
                nonce="BEEF5678",
                frame_rgb=frame,
            ),
            [],
        )
        self.assertNotEqual(
            judge_winpe_wim(serial, net_text=net, witness_text="wrong", nonce="BEEF5678", frame_rgb=frame),
            [],
        )
        for shutdown in ("", "NK-OS-BOOT shutdown=1\n"):
            with self.subTest(shutdown=shutdown):
                forced_exit = serial.replace("NK-OS-BOOT shutdown=2\n", shutdown)
                problems = judge_winpe_wim(
                    forced_exit, net_text=net, witness_text=witness, nonce="BEEF5678", frame_rgb=frame,
                )
                self.assertTrue(any("guest power-off marker" in problem for problem in problems))
        for value in ("", "SystemDrive=%SystemDrive%\r\n", "SystemDrive=C:\r\n"):
            with self.subTest(value=value):
                problems = judge_winpe_wim(
                    serial,
                    net_text=net,
                    witness_text=f"NK-WIM-OK-BEEF5678\r\n{value}",
                    nonce="BEEF5678",
                    frame_rgb=frame,
                )
                self.assertEqual(problems, ["WinPE WIM cmd.exe did not expand SystemDrive to X:"])


class Win10NtfsJudge(unittest.TestCase):
    GOOD_LOG = "\n".join([
        r"NK-OS-BOOT started \SystemRoot\System32\smss.exe",
        r'ps-new: pid=312 caller=228 image="\??\C:\Windows\system32\wininit.exe"',
        r'ps-new: pid=400 caller=304 image="\??\C:\Windows\system32\winlogon.exe"',
        r'ps-new: pid=420 caller=312 image="\??\C:\Windows\system32\services.exe"',
        r'ps-new: pid=452 caller=312 image="\??\C:\Windows\system32\lsass.exe"',
        r'ps-new: pid=760 caller=400 image="\??\C:\Windows\system32\dwm.exe"',
        r"se-token-open: pid=760 target=760 mode=user desired=0x8 granted=0x8",
        r'ps-new: pid=772 caller=400 image="\??\C:\Windows\system32\LogonUI.exe"',
    ] + [
        rf'ps-new: pid={800 + 4 * n} caller=420 image="\??\C:\Windows\system32\svchost.exe"'
        for n in range(judge_module.LOGONUI_OUTLIVES)
    ] + [
        r"se-token-create: pid=452 user=S-1-5-21-1908688756-3943739093-3430853524-500 type=primary",
    ]) + "\n"

    def test_valid_checkpoint_passes(self):
        self.assertEqual(judge_module.judge_win10_ntfs(self.GOOD_LOG), [])

    def test_logonui_and_dwm_must_come_from_winlogon_and_stay_up(self):
        logonui = 'caller=400 image="\\??\\C:\\Windows\\system32\\LogonUI.exe"'
        self.assertIn(logonui, self.GOOD_LOG)
        wrong_parent = self.GOOD_LOG.replace(logonui, logonui.replace("caller=400", "caller=420"))
        problems = judge_module.judge_win10_ntfs(wrong_parent)
        self.assertTrue(any("LogonUI.exe did not launch from winlogon.exe" in p for p in problems), problems)

        lines = self.GOOD_LOG.splitlines()
        # Drop the last svchost process start (keeping the admin token line).
        too_soon = "\n".join(lines[:-2] + [lines[-1]]) + "\n"
        problems = judge_module.judge_win10_ntfs(too_soon)
        self.assertTrue(any("LogonUI.exe was not seen to stay up" in p for p in problems), problems)

        for exit_line, expected_msg in (
            ('ps-exit: pid=772 image="LogonUI.exe" status=0xc0000028', "LogonUI.exe (pid 772) exited with status 0xc0000028"),
            ('ps-exit: pid=760 image="dwm.exe" status=0xc00001ad', "dwm.exe (pid 760) exited with status 0xc00001ad"),
        ):
            for where in (len(lines) - 3, len(lines)):
                with self.subTest(exit_line=exit_line, exit_at=where):
                    ended = "\n".join(lines[:where] + [exit_line] + lines[where:]) + "\n"
                    problems = judge_module.judge_win10_ntfs(ended)
                    self.assertTrue(any(expected_msg in p for p in problems), problems)

        other_exit = self.GOOD_LOG + 'ps-exit: pid=800 image="svchost.exe" status=0xc0000005\n'
        self.assertEqual(judge_module.judge_win10_ntfs(other_exit), [])

    def test_checkpoint_is_ready_only_when_all_milestones_or_exit(self):
        checkpoint = judge_module.Win10NtfsCheckpoint()
        lines = self.GOOD_LOG.splitlines()
        for line in lines[:-1]:
            checkpoint.observe(line)
            self.assertFalse(checkpoint.ready(), line)
        checkpoint.observe(lines[-1])
        self.assertTrue(checkpoint.ready())

        for exit_line in (
            'ps-exit: pid=772 image="LogonUI.exe" status=0xc0000005',
            'ps-exit: pid=760 image="dwm.exe" status=0xc00001ad',
        ):
            with self.subTest(exit_line=exit_line):
                gone = judge_module.Win10NtfsCheckpoint()
                for line in lines[:-4]:
                    gone.observe(line)
                self.assertFalse(gone.ready())
                gone.observe(exit_line)
                self.assertTrue(gone.ready())
                self.assertTrue(any("exited with status" in p for p in gone.problems()))

    def test_admin_logon_token_validation(self):
        good_tok = "se-token-create: pid=452 user=S-1-5-21-1908688756-3943739093-3430853524-500 type=primary"
        for bad_tok in (
            "se-token-create: pid=400 user=S-1-5-21-1908688756-3943739093-3430853524-500 type=primary",
            "se-token-create: pid=452 user=S-1-5-18 type=primary",
            "se-token-create: pid=452 user=S-1-5-21-1908688756-3943739093-3430853524-501 type=primary",
            "se-token-create: pid=452 user=S-1-5-21-1908688756-3943739093-3430853524-500 type=impersonation",
            "",
        ):
            with self.subTest(bad_tok=bad_tok):
                altered = self.GOOD_LOG.replace(good_tok, bad_tok)
                problems = judge_module.judge_win10_ntfs(altered)
                self.assertTrue(
                    any("primary logon token for Administrator" in p for p in problems),
                    problems,
                )

    def test_wrong_pid_dwm_services_and_token_open_fail(self):
        wrong_dwm = self.GOOD_LOG.replace(
            'caller=400 image="\\??\\C:\\Windows\\system32\\dwm.exe"',
            'caller=420 image="\\??\\C:\\Windows\\system32\\dwm.exe"',
        )
        problems = judge_module.judge_win10_ntfs(wrong_dwm)
        self.assertTrue(any("dwm.exe did not launch from winlogon.exe" in p for p in problems), problems)

        wrong_svc = self.GOOD_LOG.replace(
            'caller=312 image="\\??\\C:\\Windows\\system32\\services.exe"',
            'caller=999 image="\\??\\C:\\Windows\\system32\\services.exe"',
        )
        problems = judge_module.judge_win10_ntfs(wrong_svc)
        self.assertTrue(any("services.exe did not launch from wininit.exe" in p for p in problems), problems)

        for bad_tok in (
            "se-token-open: pid=400 target=760 mode=user desired=0x8 granted=0x8",
            "se-token-open: pid=760 target=400 mode=user desired=0x8 granted=0x8",
            "se-token-open: pid=760 target=760 mode=user desired=0x2 granted=0x2",
            "se-token-open: pid=760 target=760 mode=kernel desired=0x8 granted=0x8",
            "",
        ):
            with self.subTest(bad_tok=bad_tok):
                altered = self.GOOD_LOG.replace(
                    "se-token-open: pid=760 target=760 mode=user desired=0x8 granted=0x8",
                    bad_tok,
                )
                problems = judge_module.judge_win10_ntfs(altered)
                self.assertTrue(
                    any("dwm.exe did not open its own primary token" in p for p in problems),
                    problems,
                )

    def test_missing_milestones_fail(self):
        for needle, expected in (
            ("NK-OS-BOOT started", "smss.exe"),
            ("services.exe", "services.exe"),
            ("lsass.exe", "lsass.exe"),
            ("winlogon.exe", "winlogon.exe"),
            ("dwm.exe", "dwm.exe"),
            ("LogonUI.exe", "LogonUI.exe"),
        ):
            with self.subTest(missing=needle):
                trimmed = "\n".join(
                    l for l in self.GOOD_LOG.splitlines() if needle not in l
                ) + "\n"
                problems = judge_module.judge_win10_ntfs(trimmed)
                self.assertTrue(any(expected in p for p in problems), problems)

    def test_fatal_timeout_and_premature_exit_fail(self):
        fatal_log = self.GOOD_LOG + "BUGCHECK: 0x0000001E KMODE_EXCEPTION_NOT_HANDLED\n"
        self.assertTrue(any("BUGCHECK" in p for p in judge_module.judge_win10_ntfs(fatal_log)))
        self.assertTrue(
            any("timeout after 240s" in p for p in judge_module.judge_win10_ntfs(self.GOOD_LOG, timed_out=240))
        )
        self.assertTrue(
            any(
                "QEMU exited prematurely (status 1)" in p
                for p in judge_module.judge_win10_ntfs(self.GOOD_LOG, premature_exit=1)
            )
        )


if __name__ == "__main__":
    unittest.main()
