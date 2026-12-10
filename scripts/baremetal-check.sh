#!/bin/bash
# Bare-metal smoke test for jprof.
#
# Builds the release CLI + JVMTI agent (unless JPROF_SKIP_BUILD=1), runs
# `jprof doctor`, starts a real daemon on a writable socket/database under the
# report directory, launches `bench-java/InlineBench.java` with the required
# agent flags, captures ~5 s with CPU/off-CPU/futex/JFR/PMU enabled, optionally
# runs a bounded `perf c2c` capture, and writes:
#
#   baremetal-report/doctor.json       raw doctor report
#   baremetal-report/doctor.txt        human doctor report
#   baremetal-report/capture.log       real CLI capture output
#   baremetal-report/summarize.txt     CLI summarizer output
#   baremetal-report/mcp-tools.out     unprivileged tools/call results for the
#                                      new session surface (overview, details,
#                                      pmu, syscalls, cpu accounting, jfr, c2c)
#   baremetal-report/c2c.json          bounded c2c result (or exact reason)
#   baremetal-report/baremetal-summary.json
#   baremetal-report/baremetal-summary.txt
#
# The final stdout line is `BAREMETAL: PASS|WARN|FAIL`.  Exit code is 0 for
# PASS/WARN and 1 for FAIL.  Expected unavailability of PMU or perf c2c is a
# WARN, never a fabricated zero; a failed capture is a FAIL with the exact
# error in the report.
#
# Usage:
#   bash scripts/baremetal-check.sh
#
# Environment:
#   JPROF_SKIP_BUILD=1        use existing target/release/jprof + agent
#   JPROF_BAREMETAL_REPORT=DIR report directory (default ./baremetal-report)
#   JPROF_SMOKE_DURATION=5    capture window seconds (1..60)
#   JPROF_SMOKE_C2C_DURATION=2 bounded c2c seconds (0 disables)
#   JPROF_CLI / JPROF_AGENT   explicit binaries
#   JPROF_JAVA / JPROF_JAVAC / JPROF_JCMD  explicit JDK tools
#   JPROF_SMOKE_SOCKET_GROUP=GROUP  pass --socket-group to the daemon
#   JPROF_SMOKE_SOCKET_MODE=0660    socket mode
#
# This script never invents measurements.  In the development container the
# build/doctor/daemon/JVM stages run but the real BPF load fails EPERM, so the
# report is FAIL with that concrete reason.

set -uo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$ROOT" || exit 1

# shellcheck disable=SC1091
. scripts/env.sh

REPORT_DIR=${JPROF_BAREMETAL_REPORT:-"$ROOT/baremetal-report"}
CLI=${JPROF_CLI:-"$ROOT/target/release/jprof"}
AGENT=${JPROF_AGENT:-"$ROOT/agent-jvmti/build/libjprof_agent.so"}
DURATION=${JPROF_SMOKE_DURATION:-5}
C2C_DURATION=${JPROF_SMOKE_C2C_DURATION:-2}
SKIP_BUILD=${JPROF_SKIP_BUILD:-0}
SOCKET_MODE=${JPROF_SMOKE_SOCKET_MODE:-0660}
SOCKET="$REPORT_DIR/daemon.sock"
DB="$REPORT_DIR/smoke.db"
CLASSES="$REPORT_DIR/classes"
WORK="$REPORT_DIR/work"

mkdir -p "$REPORT_DIR" "$CLASSES" "$WORK"
rm -f "$SOCKET" "$DB" "$DB-wal" "$DB-shm" \
      "$REPORT_DIR"/build.log "$REPORT_DIR"/javac.log \
      "$REPORT_DIR"/doctor.json "$REPORT_DIR"/doctor.txt "$REPORT_DIR"/doctor.err \
      "$REPORT_DIR"/daemon.log "$REPORT_DIR"/mcp.out "$REPORT_DIR"/mcp.err \
      "$REPORT_DIR"/mcp-tools.out "$REPORT_DIR"/mcp-tools.err \
      "$REPORT_DIR"/workload.log "$REPORT_DIR"/capture.log "$REPORT_DIR"/capture.err \
      "$REPORT_DIR"/summarize.txt "$REPORT_DIR"/c2c.json "$REPORT_DIR"/c2c.err \
      "$REPORT_DIR"/baremetal-summary.json "$REPORT_DIR"/baremetal-summary.txt

BUILD_STATUS="skipped"
BUILD_RC=0
COMPILE_RC=0
DOCTOR_RC=127
DAEMON_RC=127
MCP_RC=127
MCP_TOOLS_RC=127
CAPTURE_RC=127
C2C_RC=127
SID=""
BPID=""
DPID=""
JITBIN=""
JAVA=${JPROF_JAVA:-}
JAVAC=${JPROF_JAVAC:-}
JCMD=${JPROF_JCMD:-}
if [ -z "$JAVA" ] && [ -n "${JAVA_HOME:-}" ]; then JAVA="$JAVA_HOME/bin/java"; fi
if [ -z "$JAVAC" ] && [ -n "${JAVA_HOME:-}" ]; then JAVAC="$JAVA_HOME/bin/javac"; fi
if [ -z "$JCMD" ] && [ -n "${JAVA_HOME:-}" ]; then JCMD="$JAVA_HOME/bin/jcmd"; fi
if [ -z "$JAVA" ]; then JAVA=$(command -v java || true); fi
if [ -z "$JAVAC" ]; then JAVAC=$(command -v javac || true); fi
if [ -z "$JCMD" ]; then JCMD=$(command -v jcmd || true); fi

cleanup() {
    if [ -n "$BPID" ] && kill -0 "$BPID" 2>/dev/null; then
        kill "$BPID" 2>/dev/null || true
        wait "$BPID" 2>/dev/null || true
    fi
    if [ -n "$DPID" ] && kill -0 "$DPID" 2>/dev/null; then
        kill "$DPID" 2>/dev/null || true
        wait "$DPID" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

echo "== build release CLI and JVMTI agent =="
if [ "$SKIP_BUILD" = "1" ]; then
    BUILD_STATUS="skipped"
    echo "JPROF_SKIP_BUILD=1: using $CLI and $AGENT"
else
    BUILD_STATUS="ok"
    if cargo build --release -p jprof-cli >"$REPORT_DIR/build.log" 2>&1; then
        BUILD_RC=0
    else
        BUILD_RC=$?
        BUILD_STATUS="failed"
        echo "release build failed; see $REPORT_DIR/build.log" >&2
    fi
    if [ ! -f "$AGENT" ]; then
        if ! command -v cmake >/dev/null 2>&1; then
            BUILD_STATUS="failed"
            BUILD_RC=${BUILD_RC:-127}
            echo "agent missing and cmake unavailable" | tee -a "$REPORT_DIR/build.log" >&2
        else
            {
                cmake -S agent-jvmti -B agent-jvmti/build -DCMAKE_BUILD_TYPE=Release
                cmake --build agent-jvmti/build --parallel
            } >>"$REPORT_DIR/build.log" 2>&1 || {
                BUILD_STATUS="failed"
                BUILD_RC=$?
            }
        fi
    fi
fi
if [ ! -x "$CLI" ]; then
    echo "jprof CLI not found at $CLI" >&2
    BUILD_STATUS="failed"
fi
if [ ! -f "$AGENT" ]; then
    echo "JVMTI agent not found at $AGENT" >&2
    BUILD_STATUS="failed"
fi

echo "== compile InlineBench =="
if [ -n "$JAVAC" ] && [ -x "$JAVAC" ]; then
    "$JAVAC" -d "$CLASSES" bench-java/InlineBench.java >"$REPORT_DIR/javac.log" 2>&1
    COMPILE_RC=$?
else
    COMPILE_RC=127
    echo "javac not found (set JPROF_JAVAC or JAVA_HOME)" >"$REPORT_DIR/javac.log"
fi
if [ "$COMPILE_RC" -ne 0 ]; then
    echo "InlineBench compilation failed; see $REPORT_DIR/javac.log" >&2
fi

echo "== doctor =="
if [ -x "$CLI" ]; then
    "$CLI" doctor --json --human-output "$REPORT_DIR/doctor.txt" \
        --socket "$SOCKET" --db "$DB" --agent "$AGENT" \
        --java "$JAVA" --jcmd "$JCMD" \
        >"$REPORT_DIR/doctor.json" 2>"$REPORT_DIR/doctor.err"
    DOCTOR_RC=$?
    echo "doctor rc=$DOCTOR_RC; see $REPORT_DIR/doctor.txt"
else
    DOCTOR_RC=127
fi

echo "== start daemon =="
if [ -x "$CLI" ] && [ "$BUILD_STATUS" != "failed" ]; then
    DAEMON_ARGS=(daemon --socket "$SOCKET" --db "$DB" --socket-mode "$SOCKET_MODE")
    if [ -n "${JPROF_SMOKE_SOCKET_GROUP:-}" ]; then
        DAEMON_ARGS+=(--socket-group "$JPROF_SMOKE_SOCKET_GROUP")
    fi
    "$CLI" "${DAEMON_ARGS[@]}" >"$REPORT_DIR/daemon.log" 2>&1 &
    DPID=$!
    DAEMON_RC=0
    for _ in $(seq 1 100); do
        [ -S "$SOCKET" ] && break
        if ! kill -0 "$DPID" 2>/dev/null; then
            DAEMON_RC=1
            break
        fi
        sleep 0.1
    done
    if [ ! -S "$SOCKET" ]; then
        DAEMON_RC=1
        echo "daemon did not create $SOCKET; see $REPORT_DIR/daemon.log" >&2
    else
        echo "daemon listening on $SOCKET (pid $DPID)"
    fi
else
    DAEMON_RC=127
fi

echo "== MCP handshake (unprivileged stdio client) =="
if [ "$DAEMON_RC" -eq 0 ] && [ -S "$SOCKET" ]; then
    {
        printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
        printf '%s\n' '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
    } | timeout 15 "$CLI" mcp --socket "$SOCKET" >"$REPORT_DIR/mcp.out" 2>"$REPORT_DIR/mcp.err"
    MCP_RC=$?
else
    MCP_RC=127
fi
if [ "$MCP_RC" -ne 0 ]; then
    echo "MCP handshake failed (rc=$MCP_RC); see $REPORT_DIR/mcp.err" >&2
fi

echo "== launch InlineBench =="
if [ "$COMPILE_RC" -eq 0 ] && [ -x "$JAVA" ] && [ -f "$AGENT" ]; then
    "$JAVA" -Xmx256m -Xms256m \
        -XX:+PreserveFramePointer \
        -XX:+UnlockDiagnosticVMOptions \
        -XX:+DebugNonSafepoints \
        -agentpath:"$AGENT" \
        -cp "$CLASSES" InlineBench 120 "$WORK" \
        >"$REPORT_DIR/workload.log" 2>&1 &
    BPID=$!
    JITBIN="/tmp/jprof-$BPID.jitbin"
    for _ in $(seq 1 100); do
        [ -s "$JITBIN" ] && break
        if ! kill -0 "$BPID" 2>/dev/null; then break; fi
        sleep 0.1
    done
    if [ -s "$JITBIN" ]; then
        echo "InlineBench pid=$BPID JVMTI log=$JITBIN"
    else
        echo "warning: JVMTI log $JITBIN not ready" >&2
    fi
    sleep 1
else
    BPID=""
    echo "skipping InlineBench launch (compile/java/agent prerequisite missing)" >&2
fi

echo "== real capture (${DURATION}s, CPU/off-CPU/futex/JFR/PMU) =="
if [ "$DAEMON_RC" -eq 0 ] && [ -n "$BPID" ] && kill -0 "$BPID" 2>/dev/null; then
    "$CLI" record --pid "$BPID" --duration "$DURATION" --db "$DB" \
        --label baremetal-smoke --sample-hz 999 --jfr \
        --syscall futex --syscall clock_gettime \
        >"$REPORT_DIR/capture.log" 2>"$REPORT_DIR/capture.err"
    CAPTURE_RC=$?
    SID=$(sed -n 's/^session: //p' "$REPORT_DIR/capture.log" | head -1)
else
    CAPTURE_RC=127
fi
if [ "$CAPTURE_RC" -ne 0 ]; then
    echo "capture failed rc=$CAPTURE_RC; last error lines:" >&2
    tail -5 "$REPORT_DIR/capture.err" >&2 || true
fi

if [ -n "$SID" ] && [ "$CAPTURE_RC" -eq 0 ]; then
    echo "== summarize =="
    "$CLI" summarize --db "$DB" --session "$SID" >"$REPORT_DIR/summarize.txt" 2>&1 || true

    if [ "$C2C_DURATION" -gt 0 ] && kill -0 "$BPID" 2>/dev/null; then
        echo "== bounded perf c2c (${C2C_DURATION}s) =="
        timeout 90 "$CLI" c2c --db "$DB" --session "$SID" \
            --duration "$C2C_DURATION" --json \
            >"$REPORT_DIR/c2c.json" 2>"$REPORT_DIR/c2c.err"
        C2C_RC=$?
        if [ "$C2C_RC" -ne 0 ]; then
            echo "c2c unavailable/failed rc=$C2C_RC; see $REPORT_DIR/c2c.err" >&2
        fi
    else
        C2C_RC=0
    fi

    echo "== MCP tool surface (unprivileged client, session $SID) =="
    {
        printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
        printf '{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"get_overview","arguments":{"session_id":"%s"}}}\n' "$SID"
        printf '{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"get_session_details","arguments":{"session_id":"%s"}}}\n' "$SID"
        printf '{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"get_pmu","arguments":{"session_id":"%s"}}}\n' "$SID"
        printf '{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"get_syscalls","arguments":{"session_id":"%s"}}}\n' "$SID"
        printf '{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"get_cpu_accounting","arguments":{"session_id":"%s","limit":10}}}\n' "$SID"
        printf '{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"get_jfr","arguments":{"session_id":"%s"}}}\n' "$SID"
        printf '{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"get_c2c_hotspots","arguments":{"session_id":"%s"}}}\n' "$SID"
    } | timeout 60 "$CLI" mcp --socket "$SOCKET" >"$REPORT_DIR/mcp-tools.out" 2>"$REPORT_DIR/mcp-tools.err"
    MCP_TOOLS_RC=$?
    if [ "$MCP_TOOLS_RC" -ne 0 ]; then
        echo "MCP tool-surface calls failed rc=$MCP_TOOLS_RC; see $REPORT_DIR/mcp-tools.err" >&2
    fi
fi

# Stop the workload/daemon before reading the DB for the final summary.
if [ -n "$BPID" ] && kill -0 "$BPID" 2>/dev/null; then
    kill "$BPID" 2>/dev/null || true
    wait "$BPID" 2>/dev/null || true
fi
if [ -n "$DPID" ] && kill -0 "$DPID" 2>/dev/null; then
    kill "$DPID" 2>/dev/null || true
    wait "$DPID" 2>/dev/null || true
fi
BPID=""
DPID=""

# Build the report from the real files/database above.
export ROOT REPORT_DIR DB SID CAPTURE_RC DOCTOR_RC DAEMON_RC MCP_RC MCP_TOOLS_RC C2C_RC
export BUILD_STATUS BUILD_RC COMPILE_RC DURATION JAVA AGENT JITBIN SOCKET CLI
python3 - <<'PY'
import datetime
import json
import os
import platform
import sqlite3
import socket as socketlib
import subprocess
import sys
from pathlib import Path

root = Path(os.environ["ROOT"])
report_dir = Path(os.environ["REPORT_DIR"])
db_path = Path(os.environ["DB"])
sid = os.environ.get("SID", "").strip()
capture_rc = int(os.environ.get("CAPTURE_RC", "127"))
doctor_rc = int(os.environ.get("DOCTOR_RC", "127"))
daemon_rc = int(os.environ.get("DAEMON_RC", "127"))
mcp_rc = int(os.environ.get("MCP_RC", "127"))
c2c_rc = int(os.environ.get("C2C_RC", "127"))
mcp_tools_rc = int(os.environ.get("MCP_TOOLS_RC", "127"))
build_status = os.environ.get("BUILD_STATUS", "unknown")
build_rc = int(os.environ.get("BUILD_RC", "0"))
compile_rc = int(os.environ.get("COMPILE_RC", "0"))
duration = int(os.environ.get("DURATION", "5"))
jitbin = os.environ.get("JITBIN", "")

failures = []
warnings = []

def read_json(path):
    try:
        return json.loads(Path(path).read_text())
    except Exception:
        return None

def tail(path, lines=8):
    try:
        data = Path(path).read_text(errors="replace").splitlines()
        return "\n".join(data[-lines:])
    except Exception as exc:
        return f"<unreadable: {exc}>"

doctor = read_json(report_dir / "doctor.json")
c2c_cli = read_json(report_dir / "c2c.json")
session = None
config = {}
folded = {}
tops = {}
pmu_row = None
hotspot_count = 0

if db_path.exists():
    try:
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        if not sid:
            row = conn.execute(
                "SELECT id FROM sessions WHERE label='baremetal-smoke' "
                "ORDER BY start_mono_ns DESC LIMIT 1"
            ).fetchone()
            if row:
                sid = row["id"]
        if sid:
            row = conn.execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
            if row:
                session = dict(row)
                try:
                    config = json.loads(session.get("config_json") or "{}")
                except Exception:
                    config = {}
            for row in conn.execute(
                "SELECT kind, SUM(sample_count) AS count, SUM(total_ns) AS total_ns "
                "FROM folded_stacks WHERE session_id=? GROUP BY kind", (sid,)
            ):
                folded[row["kind"]] = {"count": int(row["count"] or 0), "total_ns": int(row["total_ns"] or 0)}
            for kind in ("cpu", "off_cpu", "futex", "syscall"):
                rows = []
                total = folded.get(kind, {}).get("count", 0)
                for row in conn.execute(
                    "SELECT stack_text, SUM(sample_count) AS count, SUM(total_ns) AS total_ns "
                    "FROM folded_stacks WHERE session_id=? AND kind=? "
                    "GROUP BY stack_text ORDER BY count DESC LIMIT 5", (sid, kind)
                ):
                    count = int(row["count"] or 0)
                    rows.append({
                        "stack": row["stack_text"],
                        "count": count,
                        "pct": round(count * 100.0 / total, 3) if total else 0.0,
                        "total_ns": int(row["total_ns"] or 0),
                    })
                tops[kind] = rows
            row = conn.execute(
                "SELECT cycles, instructions, llc_misses, branch_misses, ipc "
                "FROM pmu_windows WHERE session_id=? LIMIT 1", (sid,)
            ).fetchone()
            if row:
                pmu_row = dict(row)
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM c2c_hotspots WHERE session_id=?", (sid,)
            ).fetchone()
            hotspot_count = int(row["n"] or 0) if row else 0
        conn.close()
    except Exception as exc:
        failures.append(f"could not read session database {db_path}: {exc}")

if build_status == "failed" or build_rc != 0:
    failures.append(f"release build/agent build failed (rc={build_rc}); see build.log")
if compile_rc != 0:
    failures.append(f"InlineBench compilation failed (rc={compile_rc}); see javac.log")
if capture_rc != 0:
    failures.append(
        f"real capture failed rc={capture_rc}: "
        + (tail(report_dir / "capture.err", 6) or "no stderr captured")
    )
if not session:
    failures.append("no captured session found in the database")
elif folded.get("cpu", {}).get("count", 0) <= 0:
    failures.append("capture produced zero CPU samples")

if session:
    dropped = int(session.get("dropped_events") or 0)
    if dropped > 0:
        warnings.append(f"dropped_events={dropped} (some outlier/ring records were lost)")
    else:
        dropped = 0
    if folded.get("off_cpu", {}).get("count", 0) <= 0:
        warnings.append("off-CPU collection produced zero wait samples")
    pmu = config.get("pmu") or {}
    if not pmu.get("available"):
        warnings.append(f"PMU unavailable: {pmu.get('reason', 'no reason recorded')}")
    elif pmu.get("ipc") is None:
        warnings.append(f"PMU available but IPC is NULL: {pmu.get('reason', 'no reason')}")
    jfr = config.get("jfr") or {}
    if not jfr.get("enabled"):
        warnings.append("JFR sidecar was not enabled in the recorded config")
    elif not jfr.get("available"):
        warnings.append(f"JFR unavailable: {jfr.get('reason', 'no reason recorded')}")
    if not config.get("enable_futex"):
        warnings.append("futex tracking was not enabled in the recorded config")
    if c2c_rc not in (0, 127):
        warnings.append(f"bounded perf c2c run exited {c2c_rc}: " + (tail(report_dir / "c2c.err", 4) or "no stderr"))
    if daemon_rc != 0:
        failures.append(f"daemon failed to start rc={daemon_rc}: " + (tail(report_dir / "daemon.log", 6) or "no log"))
    if mcp_rc != 0:
        warnings.append(f"MCP handshake failed rc={mcp_rc}: " + (tail(report_dir / "mcp.err", 4) or "no stderr"))
    expected_tools = 24
    if mcp_tools is None:
        warnings.append("tools/list did not return a tool count")
    elif mcp_tools < expected_tools:
        warnings.append(f"tools/list returned {mcp_tools} tools; expected at least {expected_tools}")
    if mcp_tools_rc != 0:
        failures.append(
            f"MCP tool-surface calls failed rc={mcp_tools_rc}: "
            + (tail(report_dir / "mcp-tools.err", 6) or "no stderr")
        )
    for name, call in mcp_tool_calls.items():
        if not call.get("ok"):
            failures.append(f"MCP tool {name} failed: {call.get('error') or 'unknown error'}")
    if cpu_accounting_rows is None:
        warnings.append("get_cpu_accounting returned no parseable count")
    elif cpu_accounting_rows == 0:
        failures.append("get_cpu_accounting returned zero thread rows for a successful capture")
    if syscall_thread_rows is None:
        warnings.append("get_syscalls returned no parseable per-thread data")
    elif syscall_thread_rows == 0:
        warnings.append(
            "get_syscalls returned zero per-thread slices although futex/clock_gettime were configured"
        )
    if doctor and doctor.get("overall") == "FAIL" and capture_rc == 0:
        warnings.append("doctor reported FAIL but the capture succeeded; re-check capabilities")

if not doctor:
    warnings.append("doctor JSON missing (doctor could not run)")
elif doctor.get("overall") == "FAIL" and capture_rc != 0:
    pass  # the capture failure above already carries the concrete cause

status = "FAIL" if failures else ("WARN" if warnings else "PASS")

pmu = config.get("pmu") or {}
c2c_config = config.get("c2c") or {}
jfr = config.get("jfr") or {}
doctor_pmu = (((doctor or {}).get("sections") or {}).get("cpu") or {}).get("pmu") or {}
doctor_c2c = (((doctor or {}).get("sections") or {}).get("cpu") or {}).get("c2c") or {}
if c2c_cli:
    c2c_view = {
        "available": c2c_cli.get("available"),
        "reason": c2c_cli.get("reason"),
        "events": c2c_cli.get("events"),
        "duration_ms": c2c_cli.get("duration_ms"),
        "hotspot_count": c2c_cli.get("hotspot_count"),
    }
else:
    c2c_view = {
        "available": c2c_config.get("available"),
        "reason": c2c_config.get("reason", "c2c was not run"),
        "events": c2c_config.get("events"),
        "duration_sec": c2c_config.get("duration_sec"),
        "hotspot_count": c2c_config.get("hotspot_count", hotspot_count),
    }

mcp_tools = None
try:
    for line in (report_dir / "mcp.out").read_text(errors="replace").splitlines():
        msg = json.loads(line)
        if msg.get("id") == 2 and isinstance(msg.get("result"), dict):
            mcp_tools = len(msg["result"].get("tools") or [])
except Exception:
    pass

tool_call_names = {
    11: "get_overview",
    12: "get_session_details",
    13: "get_pmu",
    14: "get_syscalls",
    15: "get_cpu_accounting",
    16: "get_jfr",
    17: "get_c2c_hotspots",
}
mcp_tool_calls = {}
cpu_accounting_rows = None
syscall_presets = None
syscall_thread_rows = None
try:
    for line in (report_dir / "mcp-tools.out").read_text(errors="replace").splitlines():
        msg = json.loads(line)
        name = tool_call_names.get(msg.get("id"))
        if not name:
            continue
        result = msg.get("result") or {}
        ok = result.get("isError") is False
        payload = None
        error = None
        if ok:
            try:
                payload = json.loads(result["content"][0]["text"])
            except Exception as exc:
                ok = False
                error = f"unparseable tool payload: {exc}"
        else:
            try:
                error = result["content"][0]["text"]
            except Exception:
                error = msg.get("error") or "tool call failed"
        mcp_tool_calls[name] = {"ok": ok, "error": error}
        if not ok or not isinstance(payload, dict):
            continue
        if name == "get_cpu_accounting":
            cpu_accounting_rows = payload.get("count")
        elif name == "get_syscalls":
            syscall_presets = payload.get("count")
            syscall_thread_rows = sum(
                len(row.get("threads") or []) for row in (payload.get("syscalls") or [])
            )
except FileNotFoundError:
    pass
except Exception as exc:
    mcp_tool_calls["_parse_error"] = {"ok": False, "error": str(exc)}

jitbin_size = None
if jitbin:
    try:
        jitbin_size = Path(jitbin).stat().st_size
    except OSError:
        jitbin_size = None

overview = {}
if session:
    start = int(session.get("start_mono_ns") or 0)
    end = int(session.get("end_mono_ns") or 0)
    overview = {
        "session_id": session.get("id"),
        "pid": session.get("pid"),
        "label": session.get("label"),
        "start_wall_iso": session.get("start_wall_iso"),
        "duration_sec": round((end - start) / 1e9, 3) if end > start else None,
        "dropped_events": int(session.get("dropped_events") or 0),
        "cpu_samples": folded.get("cpu", {}).get("count", 0),
        "off_cpu_waits": folded.get("off_cpu", {}).get("count", 0),
        "off_cpu_total_ms": round(folded.get("off_cpu", {}).get("total_ns", 0) / 1e6, 3),
        "futex_waits": folded.get("futex", {}).get("count", 0),
        "futex_total_ms": round(folded.get("futex", {}).get("total_ns", 0) / 1e6, 3),
        "jfr_enabled": bool(jfr.get("enabled")),
        "jfr_available": bool(jfr.get("available")),
        "pmu_available": bool(pmu.get("available")),
        "c2c_available": c2c_view.get("available"),
    }

report = {
    "command": "baremetal-check",
    "spec_version": 1,
    "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "status": status,
    "exit_code": 0 if status != "FAIL" else 1,
    "host": {
        "hostname": socketlib.gethostname(),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "user": os.environ.get("USER", ""),
        "python": platform.python_version(),
    },
    "paths": {
        "report_dir": str(report_dir),
        "socket": os.environ.get("SOCKET"),
        "db": str(db_path),
        "cli": os.environ.get("CLI"),
        "agent": os.environ.get("AGENT"),
    },
    "doctor": {
        "overall": (doctor or {}).get("overall"),
        "counts": (doctor or {}).get("counts"),
        "pmu_available": (((doctor or {}).get("sections") or {}).get("cpu") or {}).get("pmu", {}).get("available"),
        "pmu_reason": (((doctor or {}).get("sections") or {}).get("cpu") or {}).get("pmu", {}).get("reason"),
        "c2c_available": (((doctor or {}).get("sections") or {}).get("cpu") or {}).get("c2c", {}).get("available"),
        "c2c_reason": (((doctor or {}).get("sections") or {}).get("cpu") or {}).get("c2c", {}).get("reason"),
        "rc": doctor_rc,
        "json": str(report_dir / "doctor.json"),
        "human": str(report_dir / "doctor.txt"),
    },
    "build": {
        "status": build_status,
        "rc": build_rc,
        "compile_rc": compile_rc,
        "cli": os.environ.get("CLI"),
        "agent": os.environ.get("AGENT"),
    },
    "daemon": {
        "rc": daemon_rc,
        "socket": os.environ.get("SOCKET"),
        "db": str(db_path),
        "mcp_rc": mcp_rc,
        "mcp_tools": mcp_tools,
        "log": str(report_dir / "daemon.log"),
    },
    "workload": {
        "java": os.environ.get("JAVA"),
        "jitbin": jitbin or None,
        "jitbin_bytes": jitbin_size,
        "log": str(report_dir / "workload.log"),
    },
    "capture": {
        "ok": capture_rc == 0 and bool(session),
        "rc": capture_rc,
        "session_id": sid or None,
        "duration_sec": duration,
        "fallback_summary": "capture.err",
        "log": str(report_dir / "capture.log"),
    },
    "overview": overview,
    "top_stacks": tops,
    "pmu": {
        "available": pmu.get("available"),
        "reason": pmu.get("reason"),
        "ipc": pmu.get("ipc"),
        "cycles": pmu.get("cycles"),
        "instructions": pmu.get("instructions"),
        "llc_misses": pmu.get("llc_misses"),
        "branch_misses": pmu.get("branch_misses"),
        "pmu_window": pmu_row,
        "doctor_probe": {
            "available": doctor_pmu.get("available"),
            "reason": doctor_pmu.get("reason"),
            "ipc": doctor_pmu.get("ipc"),
            "cycles": doctor_pmu.get("cycles"),
            "instructions": doctor_pmu.get("instructions"),
            "llc_misses": doctor_pmu.get("llc_misses"),
            "branch_misses": doctor_pmu.get("branch_misses"),
            "duration_ms": doctor_pmu.get("duration_ms"),
            "target_pids": doctor_pmu.get("target_pids"),
        },
    },
    "c2c": dict(c2c_view, doctor_probe={
        "available": doctor_c2c.get("available"),
        "reason": doctor_c2c.get("reason"),
        "events": doctor_c2c.get("events"),
        "vendor": doctor_c2c.get("vendor"),
        "virtualization": doctor_c2c.get("virtualization"),
        "perf_path": doctor_c2c.get("perf_path"),
        "probe_total_records": doctor_c2c.get("probe_total_records"),
        "probe_load_operations": doctor_c2c.get("probe_load_operations"),
    }),
    "jfr": {
        "enabled": jfr.get("enabled"),
        "available": jfr.get("available"),
        "reason": jfr.get("reason"),
        "gc_pause_count": ((jfr.get("gc_phase_pause") or {}).get("count")),
        "safepoint_begin_count": (((jfr.get("safepoint") or {}).get("begin") or {}).get("count")),
    },
    "checks": [
        {"id": "build", "status": "pass" if build_status != "failed" else "fail",
         "detail": f"BUILD_STATUS={build_status} rc={build_rc}"},
        {"id": "capture", "status": "pass" if capture_rc == 0 else "fail",
         "detail": f"capture rc={capture_rc}" + ("" if capture_rc == 0 else ": " + (tail(report_dir / "capture.err", 3) or "no stderr"))},
        {"id": "cpu_samples", "status": "pass" if overview.get("cpu_samples", 0) > 0 else "fail",
         "detail": f"cpu_samples={overview.get('cpu_samples', 0)}"},
        {"id": "pmu", "status": "pass" if pmu.get("available") else "warn",
         "detail": pmu.get("reason", "no reason recorded")},
        {"id": "c2c", "status": "pass" if c2c_view.get("available") else "warn",
         "detail": c2c_view.get("reason", "no reason recorded")},
        {"id": "jfr", "status": "pass" if jfr.get("available") else "warn",
         "detail": jfr.get("reason", "no reason recorded")},
        {"id": "mcp", "status": "pass" if mcp_rc == 0 and (mcp_tools or 0) > 0 else "warn",
         "detail": f"rc={mcp_rc} tools={mcp_tools}"},
        {"id": "mcp_tool_calls",
         "status": "pass" if mcp_tool_calls and all(call.get("ok") for call in mcp_tool_calls.values()) else "fail",
         "detail": f"rc={mcp_tools_rc} calls=" + ",".join(mcp_tool_calls)},
        {"id": "cpu_accounting",
         "status": "pass" if (cpu_accounting_rows or 0) > 0 else "fail",
         "detail": f"thread_rows={cpu_accounting_rows}"},
        {"id": "syscall_threads",
         "status": "pass" if (syscall_thread_rows or 0) > 0 else "warn",
         "detail": f"presets={syscall_presets} thread_rows={syscall_thread_rows}"},
    ],
    "mcp_tool_calls": mcp_tool_calls,
    "syscall_threads": {"presets": syscall_presets, "thread_rows": syscall_thread_rows},
    "warnings": warnings,
    "failures": failures,
}

summary_path = report_dir / "baremetal-summary.json"
human_path = report_dir / "baremetal-summary.txt"
summary_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")

lines = []
lines.append("jprof bare-metal smoke report")
lines.append("=" * 34)
lines.append(f"status: {status}")
lines.append(f"host: {report['host']['hostname']} kernel={report['host']['kernel']} arch={report['host']['arch']} user={report['host']['user']}")
lines.append(f"report dir: {report_dir}")
lines.append(f"doctor: {(doctor or {}).get('overall')} rc={doctor_rc}  ({(doctor or {}).get('counts')})")
lines.append(f"build: {build_status} rc={build_rc} compile_rc={compile_rc}")
lines.append(f"daemon: rc={daemon_rc} socket={report['daemon']['socket']} mcp_rc={mcp_rc} tools={mcp_tools}")
lines.append("mcp tool calls: " + (", ".join(
    f"{name}={'ok' if call.get('ok') else 'FAIL'}" for name, call in mcp_tool_calls.items()
) or "<none>"))
lines.append(f"cpu accounting: thread_rows={cpu_accounting_rows}")
lines.append(f"syscalls: presets={syscall_presets} thread_rows={syscall_thread_rows}")
lines.append(f"workload: java={os.environ.get('JAVA')} jitbin_bytes={jitbin_size}")
lines.append(f"capture: ok={report['capture']['ok']} rc={capture_rc} session={sid or '<none>'} duration={duration}s")
if overview:
    lines.append(f"overview: cpu_samples={overview['cpu_samples']} off_cpu_waits={overview['off_cpu_waits']} "
                 f"off_cpu_total_ms={overview['off_cpu_total_ms']} futex_waits={overview['futex_waits']} "
                 f"dropped_events={overview['dropped_events']}")
    lines.append("")
    for kind in ("cpu", "off_cpu", "futex"):
        lines.append(f"top {kind} stacks:")
        rows = tops.get(kind) or []
        if not rows:
            lines.append("  <none>")
        for row in rows:
            lines.append(f"  {row['pct']:6.2f}% {row['count']:>8}  {row['stack'][:240]}")
        lines.append("")
else:
    lines.append(f"capture error: {tail(report_dir / 'capture.err', 8) or '<none>'}")
    lines.append("")
lines.append(f"pmu (capture): available={pmu.get('available')} ipc={pmu.get('ipc')} cycles={pmu.get('cycles')} "
             f"instructions={pmu.get('instructions')}")
lines.append(f"pmu reason: {pmu.get('reason', '<none>')}")
lines.append(f"pmu probe (doctor, real perf_event_open): available={doctor_pmu.get('available')} "
             f"ipc={doctor_pmu.get('ipc')} duration_ms={doctor_pmu.get('duration_ms')}")
lines.append(f"pmu probe reason: {doctor_pmu.get('reason', '<none>')}")
lines.append(f"c2c (capture): available={c2c_view.get('available')} events={c2c_view.get('events')} "
             f"hotspots={c2c_view.get('hotspot_count')}")
lines.append(f"c2c reason: {c2c_view.get('reason', '<none>')}")
lines.append(f"c2c probe (doctor, perf c2c): available={doctor_c2c.get('available')} "
             f"events={doctor_c2c.get('events')}")
lines.append(f"c2c probe reason: {doctor_c2c.get('reason', '<none>')}")
lines.append(f"jfr: enabled={jfr.get('enabled')} available={jfr.get('available')} reason={jfr.get('reason', '<none>')}")
if overview:
    lines.append(f"dropped: {overview['dropped_events']}  stack failures are in capture.log")
lines.append("")
lines.append("warnings: " + (", ".join(warnings) if warnings else "<none>"))
lines.append("failures: " + (", ".join(failures) if failures else "<none>"))
lines.append("")
lines.append("artifacts: doctor.json, doctor.txt, daemon.log, mcp.out, mcp-tools.out, capture.log, capture.err, summarize.txt, c2c.json, baremetal-summary.json")
lines.append(f"BAREMETAL: {status}")
text = "\n".join(lines) + "\n"
human_path.write_text(text)
sys.stdout.write(text)
sys.exit(0 if status != "FAIL" else 1)
PY
STATUS_RC=$?
if [ "$STATUS_RC" -ne 0 ]; then
    exit 1
fi
exit 0
