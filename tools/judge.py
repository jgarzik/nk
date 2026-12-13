"""Decide whether a boot passed, from its serial log alone.

A pure function over text, so it can be tested without booting anything
(`tools/test_judge.py`). The kernel's side of the format is documented at
the top of `kernel/test.rs`.

A scenario states what it expects:

  ok        the tests ran to the end and none failed
  bugcheck  the kernel stopped with a bugcheck that a test armed first
  fail      the named tests failed and the run was reported as failed
            (proves that a failure is not mistaken for a pass)
"""

import re

TEST = re.compile(r"^NK-TEST (\S+):(OK|FAIL|SKIP)(?: (.*))?$")
PLAN = re.compile(r"^NK-TEST-PLAN (\d+)$")
COMPLETE = re.compile(r"^NK-TEST-COMPLETE pass=(\d+) fail=(\d+) skip=(\d+)$")
ARMED = re.compile(r"^NK-NEG-ARMED (\S+)$")
FATAL = re.compile(r"BUGCHECK|KERNEL PANIC")
PS_NEW = re.compile(r'^ps-new: pid=(\d+) caller=(\d+) image="([^"]+)"$')
# What the kernel prints when reporting a stop stops again.
SECOND_ERROR = "a second error while stopping"
PS_EXIT = re.compile(r'^ps-exit: pid=(\d+) image="[^"]*" status=(0x[0-9a-fA-F]+)$')
# How many processes must start after LogonUI.exe while it is still there
# before an installed Windows 10 boot counts it as staying up: its start-up
# has then run for as long as several services take to start, which a
# LogonUI that fails while starting does not survive.
LOGONUI_OUTLIVES = 6
SE_TOKEN_OPEN = re.compile(
    r"^se-token-open: pid=(\d+) target=(\d+) mode=user desired=(0x[0-9a-fA-F]+) granted=(0x[0-9a-fA-F]+)$"
)
SE_TOKEN_CREATE = re.compile(
    r"^se-token-create: pid=(\d+) user=(\S+) type=(primary|impersonation)$"
)
ADMIN_SID = re.compile(r"^S-1-5-21-\d+-\d+-\d+-500$")
TOKEN_QUERY = 0x8


class Log:
    """What the serial log says, with nothing decided yet."""

    def __init__(self, text):
        self.lines = [l.strip() for l in text.splitlines()]
        self.tests = []      # (name, verdict, detail)
        self.plans = []      # declared verdict counts
        self.completes = []  # (pass, fail, skip)
        self.armed = []      # (line number, test name)
        self.fatal = []      # (line number, line)
        self.malformed = []  # lines that mention the protocol but break it
        self.verify = []     # a driver broke a rule Windows does not enforce
        for n, line in enumerate(self.lines):
            if FATAL.search(line):
                self.fatal.append((n, line))
            if line.startswith("NK-VERIFY "):
                self.verify.append(line)
            elif "NK-VERIFY" in line:
                self.malformed.append(line)
            if m := TEST.match(line):
                self.tests.append((m[1], m[2], m[3] or ""))
            elif m := PLAN.match(line):
                self.plans.append(int(m[1]))
            elif m := COMPLETE.match(line):
                self.completes.append(tuple(int(x) for x in m.groups()))
            elif m := ARMED.match(line):
                self.armed.append((n, m[1]))
            elif (
                "NK-TEST" in line
                or "NK-NEG-ARMED" in line
                or ("NK-CLOCK-MARK" in line and not line.startswith("NK-CLOCK-MARK"))
                or ("NK-OS-BOOT" in line and not line.startswith("NK-OS-BOOT "))
            ):
                # Torn or interleaved output: two lines run together, or a
                # line cut short. Never ignore it.
                self.malformed.append(line)

    def verdicts(self):
        """{name: verdict}; a repeated name keeps its last verdict."""
        return {name: verdict for name, verdict, _ in self.tests}

    def exports(self):
        return [l for l in self.lines if l.startswith("NK-EXPORT ")]

    def services(self):
        return [l for l in self.lines if l.startswith(("NK-SVC ", "NK-SVC-TOTAL "))]

    def lookups(self):
        """The names drivers asked `MmGetSystemRoutineAddress` for that the
        kernel does not export, as it printed them."""
        return [l for l in self.lines if l.startswith("NK-LOOKUP ")]

    def tail(self, count=8):
        return [l for l in self.lines if l][-count:]


def _run_problems(log, timed_out):
    """Problems of a boot that should have run its tests to the end."""
    problems = [f"malformed test line: {l}" for l in log.malformed]
    problems += log.verify
    problems += [l for _, l in log.fatal]
    problems += [f"NK-TEST {n}:FAIL {d}".rstrip() for n, v, d in log.tests if v == "FAIL"]
    if timed_out:
        problems.append(f"timeout after {timed_out}s: the kernel did not power off")

    names = [n for n, _, _ in log.tests]
    for name in sorted({n for n in names if names.count(n) > 1}):
        problems.append(f"{name}: reported {names.count(name)} times")

    if len(log.plans) != 1:
        problems.append(f"expected one NK-TEST-PLAN line, found {len(log.plans)}")
    elif log.plans[0] == 0:
        problems.append("the boot planned no tests: test= selected no group")
    elif log.plans[0] != len(log.tests):
        problems.append(f"plan declared {log.plans[0]} verdicts, {len(log.tests)} were reported")

    if len(log.completes) != 1:
        problems.append(f"expected one NK-TEST-COMPLETE line, found {len(log.completes)}")
    else:
        counted = tuple(sum(1 for _, v, _ in log.tests if v == k) for k in ("OK", "FAIL", "SKIP"))
        if log.completes[0] != counted:
            problems.append(
                f"totals pass/fail/skip {log.completes[0]} do not match the lines {counted}")
        if log.completes[0][1] != 0:
            problems.append(f"{log.completes[0][1]} failed")
    return problems


# The kernel marks the start and end of a stall it believes lasts this
# long; the harness times the marks with the host's clock.
MARKED_SECONDS = 2.0


def _clock_problems(log, marks):
    """Check NK's second against the host's. The lower bound is strict: a
    stall may run long on a busy host but never short, and a kernel whose
    clock runs fast shows up as a short one. `marks` are the host times at
    which the kernel's NK-CLOCK-MARK lines arrived."""
    printed = sum(1 for l in log.lines if l.startswith("NK-CLOCK-MARK"))
    if printed == 0:
        return []
    if printed != 2 or marks is None or len(marks) != 2:
        return [f"expected two clock marks, the log has {printed}"]
    elapsed = marks[1] - marks[0]
    if elapsed < 0.95 * MARKED_SECONDS:
        return [f"{MARKED_SECONDS:g} s by NK's clock took {elapsed:.2f} s by the host's: "
                "NK's clock runs fast"]
    if elapsed > 10 * MARKED_SECONDS:
        return [f"{MARKED_SECONDS:g} s by NK's clock took {elapsed:.2f} s by the host's: "
                "NK's clock runs slow"]
    return []


def firmware_hung(text, timed_out):
    """Whether a boot that had to be killed never got as far as NK: the
    machine's firmware did not start the loader, whose first act is to
    print a line beginning `nkload:`. Nothing of NK's ran, so the boot
    says nothing about NK and may be tried again."""
    return bool(timed_out) and "nkload:" not in text


# Skip reasons that legitimately reflect missing external driver/WinVM fixtures
# during offline degraded runs. An empty or unrelated skip reason is
# never silently accepted under `degraded=True`.
_FIXTURE_SKIP_RE = re.compile(
    r"(?:no\s|missing|absent|not\s+(?:present|found|loaded|available)|fixture|module|driver|winvm|unsupported)",
    re.I,
)


def _golden_problems(log, golden, degraded):
    """Compare the verdicts with the committed list for this scenario.

    `golden` maps each test name to "ok" or "skip". A test that vanishes,
    appears, or silently turns into a skip is a failure. `degraded` (driver
    fixtures are absent) allows ok -> skip only when the test reports a
    fixture/absence skip reason.
    """
    problems = []
    seen = log.verdicts()
    details = {name: detail for name, _, detail in log.tests}
    for name in sorted(golden.keys() - seen.keys()):
        problems.append(f"{name}: in the golden list but not run")
    for name in sorted(seen.keys() - golden.keys()):
        problems.append(f"{name}: run but not in the golden list")
    for name in sorted(golden.keys() & seen.keys()):
        want, got = golden[name], seen[name].lower()
        if got == "fail" or got == want:
            continue  # a failure is already reported as one
        if (
            want == "ok"
            and got == "skip"
            and degraded
            and _FIXTURE_SKIP_RE.search(details.get(name, ""))
        ):
            continue
        problems.append(f"{name}: golden list says {want}, the run says {got}")
    return problems


def _bugcheck_problems(log, match, then, timed_out):
    """Problems of a boot that should have ended in an armed bugcheck."""
    problems = [f"malformed test line: {l}" for l in log.malformed]
    problems += log.verify
    problems += [f"NK-TEST {n}:FAIL {d}".rstrip() for n, v, d in log.tests if v == "FAIL"]
    if timed_out:
        problems.append(f"timeout after {timed_out}s: the kernel did not power off")
    if log.completes:
        problems.append("the tests ran to completion; a bugcheck was expected")
    # The stop itself went wrong: its report is cut short and the drivers'
    # bugcheck callbacks are not called.
    problems += [l for l in log.lines if SECOND_ERROR in l]
    bugchecks = [(n, l) for n, l in log.fatal if "BUGCHECK" in l]
    if len(log.armed) != 1:
        problems.append(f"expected one NK-NEG-ARMED line, found {len(log.armed)}")
    if len(bugchecks) != 1:
        problems.append(f"expected one BUGCHECK line, found {len(bugchecks)}")
        problems += [l for _, l in bugchecks]
    elif log.armed and bugchecks[0][0] < log.armed[0][0]:
        problems.append(f"bugcheck before the test was armed: {bugchecks[0][1]}")
    elif not re.search(match, bugchecks[0][1]):
        problems.append(f"bugcheck does not match /{match}/: {bugchecks[0][1]}")
    elif then and not any(re.search(then, l) for l in log.lines[bugchecks[0][0] + 1:]):
        problems.append(f"no line after the bugcheck matches /{then}/")
    return problems


def _os_boot_problems(log, timed_out):
    """Problems of a self-test-free OS boot (`expect = "os-boot"`)."""
    problems = [f"malformed test line: {l}" for l in log.malformed]
    problems += log.verify
    problems += [l for _, l in log.fatal]
    if timed_out:
        problems.append(f"timeout after {timed_out}s: the kernel did not power off")
    if log.plans or log.tests or log.completes:
        problems.append("self-test lines emitted during a self-test-free OS boot")
    started = [l for l in log.lines if l.startswith("NK-OS-BOOT started ")]
    stopped = [
        l for l in log.lines
        if l.startswith("NK-OS-BOOT shutdown=") or l == "NK-OS-BOOT exit=0x00000000"
    ]
    if len(started) != 1:
        problems.append(f"expected one NK-OS-BOOT started line, found {len(started)}")
    if len(stopped) != 1:
        problems.append(f"expected clean NK-OS-BOOT shutdown/exit line, found {len(stopped)}")
    return problems


def judge_winpe_flat(
    text,
    *,
    net_text="",
    witness_text="",
    nonce="",
    frame_rgb=None,
    timed_out=0,
):
    """Judge a Phase 11 flat-boot Microsoft WinPE run (`expect = "winpe-flat"`)."""
    log = Log(text)
    problems = [f"malformed test line: {l}" for l in log.malformed]
    problems += log.verify
    problems += [l for _, l in log.fatal]
    if timed_out:
        problems.append(f"timeout after {timed_out}s waiting for WinPE boot/NIC start")
    if log.plans or log.tests or log.completes:
        problems.append("self-test lines emitted during a self-test-free WinPE OS boot")
    if not any(l.startswith("NK-OS-BOOT started ") for l in log.lines):
        problems.append("missing NK-OS-BOOT started line")
    if "started (E1G60)" not in text:
        problems.append("E1G6032E.sys did not reach 'started (E1G60)' via wpeinit/DrvInst/NetSetupSvc")
    for needle, desc in (
        ("10.0.2.15", "DHCP IPv4 address 10.0.2.15"),
        ("Reply from 10.0.2.2:", "live ICMP echo reply from 10.0.2.2"),
        ("Lost = 0", "0% ICMP packet loss"),
    ):
        if needle not in net_text:
            problems.append(f"WinPE network output missing {desc} ({needle!r})")
    if not re.search(
        r"Default Gateway[^\n]*:(?:[ \t]*[^\n]*\n[ \t]+)*[ \t]*10\.0\.2\.2\b",
        net_text,
    ):
        problems.append("WinPE network output missing DHCP default gateway 10.0.2.2")
    expected_witness = f"NK-WINPE-OK-{nonce}" if nonce else "NK-WINPE-OK"
    if expected_witness not in witness_text:
        problems.append(f"FAT32 witness X:\\nk-witness.txt missing {expected_witness!r}")
    if frame_rgb is None:
        if not timed_out and not log.fatal:
            problems.append("missing WinPE UEFI GOP framebuffer screendump")
    else:
        import screendump

        if screendump.non_black_pixels(frame_rgb) < 16:
            problems.append("WinPE UEFI GOP framebuffer is blank or near-black")
    return problems


def judge_winpe_wim(
    text,
    *,
    net_text="",
    witness_text="",
    nonce="",
    frame_rgb=None,
    timed_out=0,
):
    """Judge a Phase 11b untouched `boot.wim` RAM-disk WinPE run (`expect = "winpe-wim"`)."""
    log = Log(text)
    problems = [f"malformed test line: {l}" for l in log.malformed]
    problems += log.verify
    problems += [l for _, l in log.fatal]
    if timed_out:
        problems.append(f"timeout after {timed_out}s waiting for WinPE WIM boot/NIC start")
    if log.plans or log.tests or log.completes:
        problems.append("self-test lines emitted during a self-test-free WinPE OS boot")
    if "nkload: WIM ramdisk boot loaded " not in text:
        problems.append("missing nkload WIM ramdisk boot marker")
    if log.lines.count("NK-OS-BOOT shutdown=2") != 1:
        problems.append("expected one WinPE WIM guest power-off marker (NK-OS-BOOT shutdown=2)")
    if "io: boot ramdisk created (" not in text:
        problems.append("missing kernel FSCTL_CREATE_RAM_DISK boot ramdisk marker")
    if not any(l.startswith("NK-OS-BOOT started ") for l in log.lines):
        problems.append("missing NK-OS-BOOT started line")
    if "started (E1G60)" not in text:
        problems.append("E1G6032E.sys did not reach 'started (E1G60)' via wpeinit/DrvInst/NetSetupSvc")
    for needle, desc in (
        ("10.0.2.15", "DHCP IPv4 address 10.0.2.15"),
        ("Reply from 10.0.2.2:", "live ICMP echo reply from 10.0.2.2"),
        ("Lost = 0", "0% ICMP packet loss"),
    ):
        if needle not in net_text:
            problems.append(f"WinPE WIM network output missing {desc} ({needle!r})")
    if not re.search(
        r"Default Gateway[^\n]*:(?:[ \t]*[^\n]*\n[ \t]+)*[ \t]*10\.0\.2\.2\b",
        net_text,
    ):
        problems.append("WinPE WIM network output missing DHCP default gateway 10.0.2.2")
    expected_witness = f"NK-WIM-OK-{nonce}" if nonce else "NK-WIM-OK"
    if expected_witness not in witness_text:
        problems.append(f"fbwf.sys RAM-disk witness X:\\nk-witness.txt missing {expected_witness!r}")
    if "SystemDrive=X:" not in witness_text.splitlines():
        problems.append("WinPE WIM cmd.exe did not expand SystemDrive to X:")
    if frame_rgb is None:
        if not timed_out and not log.fatal:
            problems.append("missing WinPE WIM UEFI GOP framebuffer screendump")
    else:
        import screendump

        if screendump.non_black_pixels(frame_rgb) < 16:
            problems.append("WinPE WIM UEFI GOP framebuffer is blank or near-black")
    return problems


class Win10NtfsCheckpoint:
    """Track PID-correlated milestones as the installed system boots."""

    def __init__(self):
        self.smss_started = False
        self.wininit_pids = set()
        self.services_started = False
        self.lsass_pids = set()
        self.winlogon_pids = set()
        self.dwm_pids = set()
        self.dwm_wrong_parent = []
        self.dwm_exits = []
        self.started_after_dwm = 0
        self.dwm_token_opened = False
        self.logonui_pids = set()
        self.logonui_wrong_parent = []
        self.logonui_exits = []
        self.started_after_logonui = 0
        self.admin_logon_token_created = False

    def observe(self, line):
        if line.startswith("NK-OS-BOOT started ") and line.lower().endswith("smss.exe"):
            self.smss_started = True

        match = PS_NEW.match(line)
        if match:
            pid, caller, image = match.groups()
            leaf = image.replace("/", "\\").rsplit("\\", 1)[-1].lower()
            if leaf == "wininit.exe":
                self.wininit_pids.add(pid)
            elif leaf == "services.exe" and caller in self.wininit_pids:
                self.services_started = True
            elif leaf == "lsass.exe" and caller in self.wininit_pids:
                self.lsass_pids.add(pid)
            elif leaf == "winlogon.exe":
                self.winlogon_pids.add(pid)
            if leaf == "dwm.exe":
                if caller in self.winlogon_pids:
                    self.dwm_pids.add(pid)
                else:
                    self.dwm_wrong_parent.append((pid, caller))
            elif self.dwm_pids and not self.dwm_exits:
                self.started_after_dwm += 1
            if leaf == "logonui.exe":
                if caller in self.winlogon_pids:
                    self.logonui_pids.add(pid)
                else:
                    self.logonui_wrong_parent.append((pid, caller))
            elif self.logonui_pids and not self.logonui_exits:
                self.started_after_logonui += 1
            return

        match = PS_EXIT.match(line)
        if match:
            pid, status = match.groups()
            if pid in self.dwm_pids:
                self.dwm_exits.append((pid, status))
            if pid in self.logonui_pids:
                self.logonui_exits.append((pid, status))
            return

        match = SE_TOKEN_OPEN.match(line)
        if match:
            pid, target, _desired, granted = match.groups()
            if pid in self.dwm_pids and target == pid and int(granted, 16) & TOKEN_QUERY:
                self.dwm_token_opened = True
            return

        match = SE_TOKEN_CREATE.match(line)
        if match:
            pid, user_sid, tok_type = match.groups()
            if (
                pid in self.lsass_pids
                and tok_type == "primary"
                and ADMIN_SID.match(user_sid)
            ):
                self.admin_logon_token_created = True

    def dwm_stayed(self):
        """dwm.exe opened its own token and outlived later process starts."""
        return (
            bool(self.dwm_pids)
            and self.dwm_token_opened
            and not self.dwm_exits
            and self.started_after_dwm >= LOGONUI_OUTLIVES
        )

    def logonui_stayed(self):
        """LogonUI.exe outlived the processes started after it."""
        return (
            bool(self.logonui_pids)
            and not self.logonui_exits
            and self.started_after_logonui >= LOGONUI_OUTLIVES
        )

    def ready(self):
        """Nothing more to wait for: every milestone is there, or dwm.exe /
        LogonUI.exe has gone, which no later line can mend."""
        if self.dwm_exits or self.logonui_exits:
            return True
        return (
            self.smss_started
            and self.services_started
            and bool(self.lsass_pids)
            and self.dwm_stayed()
            and self.logonui_stayed()
            and self.admin_logon_token_created
        )

    def problems(self):
        problems = []
        if not self.smss_started:
            problems.append("missing NK-OS-BOOT started smss.exe line")
        if not self.wininit_pids:
            problems.append("wininit.exe did not launch")
        if not self.services_started:
            problems.append("services.exe did not launch from wininit.exe")
        if not self.lsass_pids:
            problems.append("lsass.exe did not launch from wininit.exe")
        if not self.winlogon_pids:
            problems.append("winlogon.exe did not launch")
        if not self.dwm_pids:
            if self.dwm_wrong_parent:
                detail = ", ".join(f"pid={p} caller={c}" for p, c in self.dwm_wrong_parent)
                problems.append(f"dwm.exe did not launch from winlogon.exe (observed {detail})")
            else:
                problems.append("winlogon.exe did not launch dwm.exe")
        else:
            if not self.dwm_token_opened:
                problems.append(
                    "Winlogon-launched dwm.exe did not open its own primary token with TOKEN_QUERY"
                )
            if self.dwm_exits:
                problems += [
                    f"dwm.exe (pid {pid}) exited with status {status}"
                    for pid, status in self.dwm_exits
                ]
            elif self.started_after_dwm < LOGONUI_OUTLIVES:
                problems.append(
                    "dwm.exe was not seen to stay up: "
                    f"{self.started_after_dwm} of {LOGONUI_OUTLIVES} later process starts seen"
                )
        if not self.logonui_pids:
            if self.logonui_wrong_parent:
                detail = ", ".join(f"pid={p} caller={c}" for p, c in self.logonui_wrong_parent)
                problems.append(f"LogonUI.exe did not launch from winlogon.exe (observed {detail})")
            else:
                problems.append("winlogon.exe did not launch LogonUI.exe")
        elif self.logonui_exits:
            problems += [
                f"LogonUI.exe (pid {pid}) exited with status {status}"
                for pid, status in self.logonui_exits
            ]
        elif not self.logonui_stayed():
            problems.append(
                "LogonUI.exe was not seen to stay up: "
                f"{self.started_after_logonui} of {LOGONUI_OUTLIVES} later process starts seen"
            )
        if not self.admin_logon_token_created:
            problems.append(
                "lsass.exe did not create a primary logon token for Administrator (S-1-5-21-*-500)"
            )
        return problems


def judge_win10_ntfs(
    text,
    *,
    timed_out=0,
    premature_exit=None,
):
    """Judge a Phase 13 installed Windows 10 NTFS boot (`expect = "win10-ntfs"`)."""
    log = Log(text)
    problems = [f"malformed test line: {l}" for l in log.malformed]
    problems += log.verify
    problems += [l for _, l in log.fatal]
    if timed_out:
        problems.append(f"timeout after {timed_out}s waiting for Windows 10 NTFS boot checkpoint")
    if premature_exit is not None:
        problems.append(
            f"QEMU exited prematurely (status {premature_exit}) before Windows 10 NTFS boot checkpoint"
        )
    if log.plans or log.tests or log.completes:
        problems.append("self-test lines emitted during a self-test-free Windows 10 NTFS boot")
    checkpoint = Win10NtfsCheckpoint()
    for line in log.lines:
        checkpoint.observe(line)
    return problems + checkpoint.problems()


def judge(text, expect="ok", *, golden=None, degraded=False, allow_skip=False,
          match=None, then=None, must_fail=(), timed_out=0, marks=None):
    """Return the list of problems; an empty list means the boot passed.

    text       the serial log
    expect     "ok", "bugcheck", "fail" or "os-boot"
    golden     {name: "ok"|"skip"} to compare against, or None
    degraded   driver fixtures are missing: ok may become skip
    allow_skip non-golden expect="ok" scenario is allowed to skip (e.g. WinVM)
    match      regular expression the bugcheck line must contain
    then       regular expression a line after the bugcheck line must
               contain: what a bugcheck callback printed
    must_fail  for expect="fail": exactly these tests must fail
    timed_out  the timeout in seconds if QEMU had to be killed, else 0
    marks      host times at which the kernel's clock marks arrived
    """
    log = Log(text)
    if expect == "bugcheck":
        return _bugcheck_problems(log, match or "", then, timed_out)
    if expect == "os-boot":
        return _os_boot_problems(log, timed_out)

    problems = _run_problems(log, timed_out) + _clock_problems(log, marks)
    # A run that never finished has said why above; listing every test it
    # did not reach would only bury that.
    if golden is not None and len(log.completes) == 1:
        problems += _golden_problems(log, golden, degraded)
    elif (
        expect == "ok"
        and len(log.completes) == 1
        and log.completes[0][2] > 0
        and not degraded
        and not allow_skip
    ):
        skipped = [f"{n} ({d})".rstrip(" ()") for n, v, d in log.tests if v == "SKIP"]
        problems.append(
            f"unexpected skip in non-golden ok scenario ({log.completes[0][2]} skipped): "
            + ", ".join(skipped)
        )
    if expect == "ok":
        return problems

    if expect != "fail":
        raise ValueError(f"unknown expectation {expect!r}")
    # The run must have been judged a failure, for exactly the stated
    # reason: the named tests failed and nothing else went wrong.
    failed = sorted(n for n, v, _ in log.tests if v == "FAIL")
    wanted = sorted(must_fail)
    inverted = []
    if not problems:
        inverted.append("the boot was judged a pass; a failure was expected")
    if failed != wanted:
        inverted.append(f"expected exactly {wanted} to fail, got {failed}")
    allowed = [f"NK-TEST {n}:FAIL" for n in wanted] + [f"{len(wanted)} failed"]
    for p in problems:
        if not any(p == a or p.startswith(a + " ") for a in allowed):
            inverted.append(f"unexpected problem: {p}")
    return inverted
