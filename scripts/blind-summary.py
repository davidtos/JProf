#!/usr/bin/env python3
"""Render the stored blind probe artifacts as a compact text summary."""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path


def number(value, default=0.0):
    if isinstance(value, (int, float)):
        return float(value)
    return default


def integer(value, default=0):
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    return default


def pct(part, total):
    return (100.0 * part / total) if total else 0.0


def stack_entries(stacks, limit):
    lines = stacks.get("lines") or []
    total = integer(stacks.get("total_samples"))
    entries = []
    for line in lines:
        if not isinstance(line, str):
            continue
        text, _, count = line.rpartition(" ")
        try:
            samples = int(count)
        except ValueError:
            text, samples = line, 0
        entries.append((samples, pct(samples, total), text))
    entries.sort(key=lambda item: item[0], reverse=True)
    return entries[:limit]


def render_mode(mode, data, out):
    overview = data.get("overview") or {}
    capture = data.get("capture") or {}
    cpu = overview.get("cpu") or {}
    offcpu = overview.get("off_cpu") or {}
    futex = overview.get("futex") or {}
    pmu = overview.get("pmu") or {}
    jfr = overview.get("jfr") or {}
    stacks = data.get("stacks") or {}

    out.write(
        f"MODE {mode}  session={data.get('session_id', '?')}  "
        f"label={data.get('label', '?')}  capture_ms={number(capture.get('duration_ms')):.1f}\n"
    )

    cpu_total = number(cpu.get("total_ns")) / 1_000_000.0
    out.write(
        f"  CPU      samples={integer(cpu.get('sample_count'))} "
        f"total_ms={cpu_total:.3f}\n"
    )
    for thread in (cpu.get("top_threads") or [])[:6]:
        samples = integer(thread.get("sample_count"))
        out.write(
            f"    thread {thread.get('thread_name', '?')}: samples={samples} "
            f"pct={number(thread.get('pct')):.2f}\n"
        )
    out.write(
        f"  OFF-CPU  samples={integer(offcpu.get('sample_count'))} "
        f"total_ms={number(offcpu.get('total_ms')):.3f}\n"
    )
    for thread in (offcpu.get("top_threads") or [])[:4]:
        out.write(
            f"    thread {thread.get('thread_name', '?')}: "
            f"total_ms={number(thread.get('total_ms')):.3f} "
            f"pct={number(thread.get('pct')):.2f}\n"
        )
    out.write(
        f"  FUTEX    count={integer(futex.get('count'))} "
        f"total_ms={number(futex.get('total_ms')):.3f}\n"
    )
    for site in (futex.get("lock_sites") or [])[:5]:
        out.write(
            f"    site thread={site.get('thread_name', '?')} "
            f"waits={integer(site.get('sample_count'))} "
            f"total_ms={number(site.get('total_ms')):.3f}\n"
            f"      {site.get('stack_text', '')}\n"
        )
    out.write(
        f"  PMU      available={bool(pmu.get('available'))} ipc={pmu.get('ipc')} "
        f"cycles={pmu.get('cycles')} instructions={pmu.get('instructions')} "
        f"llc_misses={pmu.get('llc_misses')} branch_misses={pmu.get('branch_misses')}\n"
    )
    if not pmu.get("available"):
        out.write(f"           reason={pmu.get('reason', '')}\n")

    method_timing = jfr.get("method_timing") or {}
    if isinstance(method_timing, dict):
        mt = (
            f"available={method_timing.get('available')} "
            f"reason={method_timing.get('reason', '')}"
        )
    else:
        mt = str(method_timing)
    gc = jfr.get("gc_phase_pause") or {}
    sp = jfr.get("safepoint") or {}
    sp_begin = sp.get("begin") or {}
    out.write(
        f"  JFR      available={bool(jfr.get('available'))} "
        f"gc_count={integer(gc.get('count'))} "
        f"gc_total_ms={number(gc.get('total_ms')):.3f} "
        f"safepoint_count={integer(sp_begin.get('count'))} "
        f"safepoint_pause_ms={number(sp.get('pause_total_ms')):.3f}\n"
    )
    out.write(f"           method_timing {mt}\n")

    limits = {"cpu": 6, "off_cpu": 5, "futex": 4}
    for kind in ("cpu", "off_cpu", "futex"):
        entries = stack_entries(stacks.get(kind) or {}, limits[kind])
        if not entries:
            out.write(f"  STACKS[{kind}] (none)\n")
            continue
        out.write(f"  STACKS[{kind}] total_samples={integer((stacks.get(kind) or {}).get('total_samples'))}\n")
        for samples, percent, text in entries:
            out.write(f"    {percent:6.2f}%  {samples:6d}  {text}\n")
    out.write("\n")


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: blind-summary.py <results-dir> <output.txt>")
    results = Path(sys.argv[1])
    output = Path(sys.argv[2])
    files = sorted(results.glob("part*.json"))
    if not files:
        raise SystemExit(f"no per-mode JSON artifacts in {results}")

    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with output.open("w", encoding="utf-8") as out:
        out.write("Blind Java profile summary\n")
        out.write(f"generated: {stamp}\n")
        out.write(f"modes: {len(files)}\n")
        out.write("PMU/c2c are unavailable under TCG; CPU, off-CPU, futex and JFR values are real captures.\n")
        out.write("JFR is enabled selectively; each mode reports whether the sidecar was available.\n\n")
        for path in files:
            data = json.loads(path.read_text(encoding="utf-8"))
            render_mode(path.stem, data, out)
    print(f"wrote {output} ({output.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
