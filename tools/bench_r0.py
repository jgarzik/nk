#!/usr/bin/env python3
"""Run NK's two-tier Ring 0 microbenchmark suite and optionally compare against
a saved JSON baseline.

Tier 1 (host, <2 s): native `nk-bench-r0` binary exercising pure `lib/` and
`boot/logic/` Ring 0 hot paths.
Tier 2 (KVM x86-64 <10 s, optional aarch64 TCG smoke): boots `x86_64-bench-r0`
(and optionally `aarch64-bench-r0`) via `tools/boot_test.py`, parses every
`NK-BENCH-R0` line from the serial log, and cleans up temporary scenario files.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET_BENCH = ROOT / "target" / "bench"
LINE_RE = re.compile(
    r"NK-BENCH-R0\s+(?P<name>\S+)\s+iters=(?P<iters>\d+)\s+"
    r"p50_cyc=(?P<p50_cyc>[0-9.]+)\s+p95_cyc=(?P<p95_cyc>[0-9.]+)\s+"
    r"mean_cyc=(?P<mean_cyc>[0-9.]+)\s+p50_ns=(?P<p50_ns>[0-9.]+)\s+"
    r"p95_ns=(?P<p95_ns>[0-9.]+)\s+mean_ns=(?P<mean_ns>[0-9.]+)"
)


def parse_lines(text: str, prefix: str = "") -> dict[str, dict[str, float | int]]:
    out: dict[str, dict[str, float | int]] = {}
    for line in text.splitlines():
        m = LINE_RE.search(line)
        if not m:
            continue
        name = f"{prefix}{m.group('name')}"
        out[name] = {
            "iters": int(m.group("iters")),
            "p50_cyc": float(m.group("p50_cyc")),
            "p95_cyc": float(m.group("p95_cyc")),
            "mean_cyc": float(m.group("mean_cyc")),
            "p50_ns": float(m.group("p50_ns")),
            "p95_ns": float(m.group("p95_ns")),
            "mean_ns": float(m.group("mean_ns")),
        }
    return out


def run_host() -> tuple[dict[str, dict[str, float | int]], float]:
    t0 = time.monotonic()
    exe = ROOT / "target" / "release" / "nk-bench-r0"
    if not exe.exists():
        subprocess.run(
            ["cargo", "build", "--release", "-p", "nk-bench-r0"],
            cwd=ROOT,
            check=True,
        )
    proc = subprocess.run([str(exe)], cwd=ROOT, capture_output=True, text=True, check=True)
    return parse_lines(proc.stdout), time.monotonic() - t0


def run_scenario(scenario: str, prefix: str = "") -> tuple[dict[str, dict[str, float | int]], float]:
    t0 = time.monotonic()
    env = os.environ.copy()
    env["KEEP"] = "1"
    proc = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "boot_test.py"), scenario],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        sys.exit(proc.returncode)
    sc_dir = ROOT / "target" / "qemu" / scenario
    serial = (sc_dir / "serial.log").read_text(errors="replace")
    shutil.rmtree(sc_dir, ignore_errors=True)
    return parse_lines(serial, prefix=prefix), time.monotonic() - t0


def git_head() -> str:
    proc = subprocess.run(
        ["git", "rev-parse", "--short", "HEAD"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip() if proc.returncode == 0 else "unknown"


def print_table(results: dict[str, dict[str, float | int]], baseline: dict | None) -> None:
    if baseline is None:
        print(f"{'Benchmark':<38} {'p50 cyc':>9} {'p95 cyc':>9} {'p50 ns':>9} {'p95 ns':>9}")
        print("-" * 78)
        for name, row in results.items():
            print(
                f"{name:<38} {row['p50_cyc']:>9.1f} {row['p95_cyc']:>9.1f} "
                f"{row['p50_ns']:>9.1f} {row['p95_ns']:>9.1f}"
            )
        return

    base_map = baseline.get("results", baseline)
    print(f"{'Benchmark':<36} {'base ns':>8} {'now ns':>8} {'delta':>9} {'speedup':>8}")
    print("-" * 73)
    for name, row in results.items():
        now = float(row["p50_ns"])
        if name in base_map and float(base_map[name]["p50_ns"]) > 0:
            old = float(base_map[name]["p50_ns"])
            pct = ((now - old) / old) * 100.0
            spd = old / now if now > 0 else 0.0
            flag = " !" if pct > 5.0 else (" *" if pct < -5.0 else "")
            print(f"{name:<36} {old:>8.1f} {now:>8.1f} {pct:>+8.1f}% {spd:>7.2f}x{flag}")
        else:
            print(f"{name:<36} {'(new)':>8} {now:>8.1f} {'':>9} {'':>8}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--tier",
        choices=("host", "x86_64", "aarch64", "default", "all"),
        default="default",
        help="default = host + x86_64 KVM; all = host + x86_64 + aarch64",
    )
    ap.add_argument("--save", type=Path, default=TARGET_BENCH / "latest.json")
    ap.add_argument("--compare", type=Path, default=None)
    args = ap.parse_args()

    results: dict[str, dict[str, float | int]] = {}
    timings: dict[str, float] = {}

    if args.tier in ("host", "default", "all"):
        r, dt = run_host()
        results.update(r)
        timings["host"] = round(dt, 2)
    if args.tier in ("x86_64", "default", "all"):
        r, dt = run_scenario("x86_64-bench-r0")
        results.update(r)
        timings["x86_64"] = round(dt, 2)
    if args.tier in ("aarch64", "all"):
        r, dt = run_scenario("aarch64-bench-r0", prefix="arm64.")
        results.update(r)
        timings["aarch64"] = round(dt, 2)

    if not results:
        sys.stderr.write("bench_r0: no benchmark lines captured\n")
        return 1

    baseline = json.loads(args.compare.read_text()) if args.compare else None
    print_table(results, baseline)
    print(f"\nWall clock: {timings}  (head={git_head()})")

    args.save.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "head": git_head(),
        "timings_sec": timings,
        "results": results,
    }
    args.save.write_text(json.dumps(payload, indent=2) + "\n")
    print(f"Saved: {args.save}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
