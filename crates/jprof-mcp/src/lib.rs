//! `jprof-mcp` — unprivileged MCP stdio server that translates MCP tool calls
//! into newline-delimited JSON-RPC requests over the daemon's Unix socket.
//!
//! The MCP wire protocol is implemented directly (it is small): JSON-RPC 2.0
//! messages separated by newlines on stdin/stdout.  All diagnostics go to
//! stderr so stdout stays a clean protocol stream.

#![recursion_limit = "256"]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde_json::{json, Map, Value};

pub const PROTOCOL_VERSION: &str = "2024-11-05";
pub const SERVER_NAME: &str = "jprof-mcp";

/// Serve MCP over stdin/stdout, forwarding tool calls to `socket`.
pub fn run_stdio(socket: &Path) -> Result<()> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::BufWriter::new(std::io::stdout());
    let mut client = DaemonClient::new(socket);
    let mut line = String::new();

    loop {
        line.clear();
        let read = stdin
            .lock()
            .read_line(&mut line)
            .context("reading MCP request from stdin")?;
        if read == 0 {
            return Ok(());
        }
        if line.trim().is_empty() {
            continue;
        }

        let message: Value = match serde_json::from_str(&line) {
            Ok(message) => message,
            Err(err) => {
                write_message(
                    &mut stdout,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": {"code": -32700, "message": format!("parse error: {err}")},
                    }),
                )?;
                continue;
            }
        };

        let is_notification = message.get("id").is_none();
        let response = handle_message(&mut client, &message);
        if is_notification {
            continue;
        }
        if let Some(response) = response {
            write_message(&mut stdout, &response)?;
        }
    }
}

fn write_message(stdout: &mut impl Write, message: &Value) -> Result<()> {
    let line = serde_json::to_string(message).context("serializing MCP response")?;
    stdout
        .write_all(line.as_bytes())
        .and_then(|_| stdout.write_all(b"\n"))
        .and_then(|_| stdout.flush())
        .context("writing MCP response to stdout")
}

fn handle_message(client: &mut DaemonClient, message: &Value) -> Option<Value> {
    let id = message.get("id").cloned().unwrap_or(Value::Null);
    if message.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(error_response(id, -32600, "jsonrpc must be \"2.0\""));
    }
    let Some(method) = message.get("method").and_then(Value::as_str) else {
        return Some(error_response(id, -32600, "missing JSON-RPC method"));
    };

    match method {
        "initialize" => Some(ok_response(id, initialize_result())),
        "notifications/initialized" => None,
        other if other.starts_with("notifications/") => None,
        "ping" => Some(ok_response(id, json!({}))),
        "tools/list" => Some(ok_response(id, json!({"tools": tool_definitions()}))),
        "tools/call" => Some(ok_response(id, call_tool(client, message.get("params")))),
        other => Some(error_response(
            id,
            -32601,
            &format!("method not found: {other}"),
        )),
    }
}

fn initialize_result() -> Value {
    json!({
        "protocolVersion": PROTOCOL_VERSION,
        "capabilities": {"tools": {}},
        "serverInfo": {
            "name": SERVER_NAME,
            "version": env!("CARGO_PKG_VERSION"),
        },
    })
}

fn ok_response(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": message},
    })
}

/// The exact Phase 2 tool surface from SPEC.md §4.5 tools 1–5.
pub fn tool_definitions() -> Value {
    json!([
        {
            "name": "configure_probes",
            "description": "Configure CPU/off-CPU, producer-to-consumer handoff latency and optional io_uring/block-I/O probing for one or more target processes. Provide pid (single, backward compatible), pids (set), or pgid (expand /proc groups at configure time); the resulting set is deduplicated and limited to 16 pids.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "pid": {"type": "integer", "description": "Single target process id (tgid); backward-compatible shorthand for pids: [pid]."},
                    "pids": {"type": "array", "items": {"type": "integer"}, "maxItems": 16, "description": "Target process ids (tgids), at most 16. Both sides of an IPC channel can be recorded on one CLOCK_MONOTONIC timeline."},
                    "pgid": {"type": "integer", "description": "Process-group id to expand to concrete live PIDs at configure time (at most 16 total targets)."},
                    "sample_hz": {"type": "integer", "minimum": 1, "maximum": 1999, "description": "CPU sampling frequency in Hz (default 999)."},
                    "tids": {"type": "array", "items": {"type": "integer"}, "description": "Optional thread-id filter (at most 1024 tids)."},
                    "enable_offcpu": {"type": "boolean", "description": "Track off-CPU blocked time via sched_switch (default true)."},
                    "enable_uring": {"type": "boolean", "description": "Attach io_uring submit/async-work/complete tracepoints and produce latency histograms plus gated outliers (default false).", "default": false},
                    "enable_block_io": {"type": "boolean", "description": "Attach block_rq_issue/complete tracepoints and stitch block latency into io_uring requests (default false).", "default": false},
                    "enable_futex": {"type": "boolean", "description": "Attach syscalls:sys_enter_futex/sys_exit_futex and aggregate FUTEX_WAIT/WAIT_BITSET blocked time with user+kernel stacks into folded_stacks kind='futex' (default true; Phase 4).", "default": true},
                    "uring_min_latency_us": {"type": "integer", "minimum": 1, "description": "Emit an individual io_uring outlier only at or above this latency in microseconds (default 1000)."},
                    "custom_probes": {
                        "type": "array",
                        "maxItems": 32,
                        "description": "Declarative custom probes for the next capture. Supported kinds: uprobe, uretprobe, kprobe, kretprobe, tracepoint, raw_tracepoint, usdt. Each item supplies target fields (binary/symbol/category/event/provider/probe), optional typed args, filters, sample_period, arg_histogram and an optional start/end latency pair. See docs/CUSTOM_PROBES.md.",
                        "items": {"type": "object", "additionalProperties": true}
                    },
                    "syscalls": {"type": "array", "items": {"type": "string"}, "maxItems": 16, "description": "Built-in syscall latency profile: lowercase syscall names such as futex, clock_gettime, sched_yield, madvise. Each becomes a thread-scoped syscalls:sys_enter/sys_exit custom-probe pair named syscall_<name>; results are available through get_syscalls."},
                    "syscall_stacks": {"type": "boolean", "default": false, "description": "Capture user/kernel stacks for the syscall probes (default false to keep high-rate syscalls cheap)."},
                    "syscall_threshold_us": {"type": "integer", "minimum": 0, "default": 10, "description": "Emit a syscall outlier only at or above this latency in microseconds; 0 disables outliers (default 10)."}
                },
                "required": [],
                "additionalProperties": false
            }
        },
        {
            "name": "capture_window",
            "description": "Run a bounded profiling capture (1..=60 s) with the configured target set plus 1 Hz PSI, persist the session, and return its id. With pid, capture only that process; without pid, use the most recently configured set. Optional JFR can include standard channels, generic application event aggregates and configurable start/end pairing.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "pid": {"type": "integer", "description": "Optional single target process id (tgid); when omitted the configured target set is used."},
                    "duration_sec": {"type": "integer", "minimum": 1, "maximum": 60, "description": "Capture duration in seconds."},
                    "label": {"type": "string", "description": "Optional human-readable session label."},
                    "auto_c2c": {"type": "boolean", "default": false, "description": "After the window, run a short perf c2c capture only if a Phase 4 PMU window exists and IPC < c2c_ipc_max and LLC misses/instruction > c2c_llc_misses_per_instruction_min (default false; VM/cloud hosts usually skip with an explicit reason)."},
                    "c2c_duration_sec": {"type": "integer", "minimum": 1, "maximum": 10, "default": 3, "description": "Duration of the auto-triggered perf c2c capture (default 3 s)."},
                    "c2c_ipc_max": {"type": "number", "minimum": 0.000001, "default": 1.0, "description": "Auto-trigger requires IPC below this value (default 1.0)."},
                    "c2c_llc_misses_per_instruction_min": {"type": "number", "minimum": 0, "default": 0.02, "description": "Auto-trigger requires LLC misses per retired instruction above this value (default 0.02)."},
                    "enable_jfr": {"type": "boolean", "default": false, "description": "Capture an optional JFR sidecar for every target JVM (bounded by the window): jdk.GCPhasePause, jdk.SafepointBegin/End, and jdk.ExecutionSample at a 10 ms period are aggregated into sessions.config_json.jfr, including execution_samples.top_methods/top_stacks (default false)."},
                    "jfr_methods": {"type": "array", "items": {"type": "string"}, "maxItems": 5, "description": "JEP 520 on-demand method timing filters such as LockBench::work (at most 5; requires enable_jfr=true and target JDK 25+; otherwise the overview reports the exact unavailability reason)."},
                    "jfr_events": {"type": "array", "items": {"type": "string"}, "maxItems": 16, "description": "Arbitrary application JFR event types to aggregate generically, such as com.example.QueueEnqueue (at most 16; requires enable_jfr=true). Each event's values object is summarized by count, observed types and scalar top values; no application-specific field names are assumed. The event class must be loaded in the target before JFR.start."},
                    "jfr_pairs": {"type": "array", "maxItems": 8, "description": "Generic start/end pairing specs for application JFR events (requires enable_jfr=true). Each item names start_event, end_event, key_fields and an optional timestamp_field; pair events are added to jfr_events automatically. Results are exposed in get_jfr.custom_pairs with a bounded latency histogram and slow outliers.", "items": {"type": "object", "additionalProperties": false, "required": ["name", "start_event", "end_event", "key_fields"], "properties": {"name": {"type": "string"}, "start_event": {"type": "string"}, "end_event": {"type": "string"}, "key_fields": {"type": "array", "minItems": 1, "maxItems": 4, "items": {"type": "string"}}, "timestamp_field": {"type": "string", "description": "Optional numeric-or-ISO-8601 field; default is the JFR startTime."}}}},
                    "jfr_series": {"type": "array", "maxItems": 8, "description": "Bounded per-group time series for numeric application JFR fields (requires enable_jfr=true). Each item names an event, a numeric field, an optional scalar group_by field (for example queue) and an optional bucket_ms (default 100). Series events are added to jfr_events automatically. Results are exposed in get_jfr.custom_series; buckets are sparse and only exist where samples landed. Integer values only; nulls/floats/strings are counted separately, never coerced.", "items": {"type": "object", "additionalProperties": false, "required": ["name", "event", "field"], "properties": {"name": {"type": "string"}, "event": {"type": "string"}, "field": {"type": "string"}, "group_by": {"type": "string", "description": "Optional scalar field used to split the series (for example queue)."}, "bucket_ms": {"type": "integer", "minimum": 1, "maximum": 3600000, "default": 100, "description": "Requested bucket width in milliseconds; widened automatically when the window would exceed 256 buckets."}}}}
                },
                "required": ["duration_sec"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_overview",
            "description": "Return compact session KPIs: target PIDs, CPU samples, off-CPU time, top threads, PSI deltas, io_uring p50/p95/p99/max from the log2 histogram, io-wq fallback count, block-stitch diagnostics (including unmatched_block_completions), the full-DB outlier stack aggregate (resolved/unknown counts plus top 10 resolved JUring/JDK Java frames), top producer-to-consumer handoff pairs, futex lock sites, PMU cycles/instructions/LLC/branch counters and IPC (null with an explicit reason when the hardware PMU is unavailable), JFR GC/safepoint pause totals, heap/leak-suspect summary, execution_samples.top_methods/top_stacks, method-timing availability, generic custom_events, configurable custom_pairs, numeric custom_series, c2c availability, and dropped events.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "Session id returned by capture_window."}
                },
                "required": ["session_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_folded_stacks",
            "description": "Return pruned folded stacks (with stored [inlined] and file:line annotations) plus total sample count and the percentage pruned. kind=\"cpu\" also reports the JEP 509 jdk.CPUTimeSample availability/lost-sample summary; kind=\"jfr_cpu\" returns the CPU-time folded stacks themselves (Linux + JDK 25+).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "Session id."},
                    "kind": {"type": "string", "enum": ["cpu", "off_cpu", "syscall", "futex", "jfr_cpu"], "description": "Stack kind; jfr_cpu returns JEP 509 jdk.CPUTimeSample folded stacks (Linux + JDK 25+)."},
                    "thread_filter": {"type": "string", "description": "Thread id (numeric) or case-insensitive thread-name substring."},
                    "frame_prefix": {"type": "string", "description": "Only keep stacks containing a frame with this prefix."},
                    "min_pct": {"type": "number", "minimum": 0, "maximum": 100, "default": 0.5, "description": "Prune stacks below this percentage of filtered samples (default 0.5)."}
                },
                "required": ["session_id", "kind"],
                "additionalProperties": false
            }
        },
        {
            "name": "query_sql",
            "description": "Run one read-only SELECT/WITH/table-valued PRAGMA query against the session database. Writes are rejected; at most 200 rows and 2 seconds.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "Session id (must exist in the database)."},
                    "sql": {"type": "string", "description": "A single read-only SQL statement."}
                },
                "required": ["session_id", "sql"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_uring_outliers",
            "description": "Return a page of the slowest stitched io_uring operations (latency-gated rows only) with opcode, latency, io-wq flag, stitched block latency, user_data and the symbolized submission stack. Every response also includes stack_aggregate: resolved/unknown outlier counts and the top 10 resolved Java frames over all persisted outliers, so the full DB is visible without transferring every row.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "Session id returned by capture_window."},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 2000, "default": 200, "description": "Maximum number of slowest outliers to return (default 200, max 2000)."},
                    "offset": {"type": "integer", "minimum": 0, "default": 0, "description": "Number of slowest outliers to skip for paging (default 0)."}
                },
                "required": ["session_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "diff_sessions",
            "description": "Compare a baseline and candidate session: CPU/off-CPU, io_uring p50/p99, io-wq fallbacks, IPC and dTLB deltas, plus top positive/negative differential folded stacks. Additive blocks compare futex waits/time, scheduler handoffs (all/cross-process), JFR custom-event counts, custom-pair residence, c2c HITM/mapping groups, repeated-c2c rates and consistency transitions (`c2c.repeat`, `comparable`, `stopped`/`started`), hot-method assembly and JMH scores. `warnings` flags non-TSC/clock-governor/affinity issues and `instrumented_pmu` when JFR or method timing makes PMU/throughput rows non-comparable; unavailable channels are null.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "baseline_id": {"type": "string", "description": "Baseline session id."},
                    "candidate_id": {"type": "string", "description": "Candidate session id."},
                    "kind": {"type": "string", "enum": ["cpu", "off_cpu", "syscall", "futex"], "default": "cpu", "description": "Folded-stack kind to diff (default cpu)."},
                    "min_delta_pct": {"type": "number", "minimum": 0, "maximum": 100, "default": 5.0, "description": "Prune differential stacks below this percentage-point change (default 5)."}
                },
                "required": ["baseline_id", "candidate_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "capture_c2c",
            "description": "Run a bounded perf c2c cache-line contention capture (1..=10 s) and persist shared-cacheline HITM hotspots. Set repeat>1 to run the capture N times and get HITM/s, run-to-run spread and per-mapping consistency instead of a single directional count. Attaches to an existing session via session_id, or creates a c2c-only session. On hosts/VM guests without usable Intel PEBS / AMD IBS / Arm SPE memory sampling, returns available=false with a concrete structured reason and zero fabricated rows.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "Optional existing session to attach results to; when omitted a c2c-only session is created."},
                    "pid": {"type": "integer", "description": "Single target process id (tgid)."},
                    "pids": {"type": "array", "items": {"type": "integer"}, "maxItems": 16, "description": "Target process ids (tgids), at most 16."},
                    "pgid": {"type": "integer", "description": "Optional process-group id expanded to concrete live PIDs at capture time."},
                    "duration_sec": {"type": "integer", "minimum": 1, "maximum": 10, "default": 3, "description": "Bounded perf c2c capture duration in seconds (default 3, max 10)."},
                    "repeat": {"type": "integer", "minimum": 1, "maximum": 5, "default": 1, "description": "Repeat the bounded capture N times (1..=5), each --duration seconds, and report per-run HITM/s plus a `consistent` flag on mapping groups that recur. Hotspot rows are merged (summed) across runs."}
                },
                "required": [],
                "additionalProperties": false
            }
        },
        {
            "name": "get_c2c_hotspots",
            "description": "Return persisted cache-line contention hotspots (cacheline, pid, tid, symbol, module, code_addr, java_method when the JIT log maps it, mapping/mapping_kind/mapping_offset from /proc/<pid>/maps when resolvable, local/remote HITM, loads/stores when attributable, source) plus the structured c2c availability and reason, java_methods_mapped, a `java_mapping` block that warns when no Java method could be resolved, `mapping_groups` that aggregate HITM by backing mapping (ring shared memory, JVM heap, native library) with offsets even when Java attribution is unavailable, and the stored `repeat` block (per-run HITM/s, totals, run-to-run stats and per-mapping consistency) when the capture used repeat>1. When c2c was unavailable the result has count=0 and the exact unavailability reason.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "Session id (c2c-only or a session with an attached c2c capture)."},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 20, "description": "Maximum hotspot rows to return, largest HITM first (default 20)."}
                },
                "required": ["session_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "list_sessions",
            "description": "List persisted sessions (newest first), bounded by limit/offset. Each row carries id, pid, label, monotonic start/end, start wall time, duration, dropped_events, config_json target_pids, per-kind folded-stack row/sample totals, whether PMU/JFR/c2c data exists, and the JMH benchmark @Param values/scores when the jmh-jprof external profiler attached them. Optional label is a case-insensitive substring filter. Read-only.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50, "description": "Maximum session rows to return (default 50, max 200)."},
                    "offset": {"type": "integer", "minimum": 0, "maximum": 10000000, "default": 0, "description": "Rows to skip for paging (default 0)."},
                    "label": {"type": "string", "description": "Optional case-insensitive substring filter on sessions.label."}
                },
                "required": [],
                "additionalProperties": false
            }
        },
        {
            "name": "get_session_details",
            "description": "Return one comprehensive, bounded JSON document for a session: session row, target pids, parsed config_json (targets, PMU/JFR/io_uring summary/c2c availability), env_snapshot, additive session_metadata (hardware/clock guardrails, JMH params/scores), per-kind folded-stack totals, bounded PSI samples plus summary, PMU counters with availability/reason, JFR summary including execution_samples top methods/stacks, top handoff pairs, io_uring histogram summary + full-DB outlier stack aggregate + block-stitch diagnostics, c2c availability/top hotspots, and the method count. Collections embedded here are capped (see limits); use the granular tools for paging. Read-only.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "Session id returned by capture_window or list_sessions."}
                },
                "required": ["session_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_pmu",
            "description": "Return the persisted hardware PMU window (cycles, instructions, LLC misses, branch misses, IPC, plus dTLB-loads/dTLB-load-misses/dTLB-store-misses and the dTLB miss rate), the same counters split per thread (`threads`/`top_threads`) and per target process (`processes`/`top_processes`), structured `available` and a concrete `reason`, a single top-level `unavailable_counters` reason map, and `instrumentation` (JFR/JEP 520 method timing) so instrumented PMU/throughput numbers are not mistaken for a clean run. Unavailable counters are explicit nulls, never zero. Read-only and session-scoped.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "Session id."}
                },
                "required": ["session_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_jfr",
            "description": "Return the persisted JFR summary: enabled/available/reason, target and captured pids, jdk versions, GC phase pause totals, safepoint totals, heap memory/GC summary and old-object leak suspects, JEP 520 method timing, execution_samples (top_methods/top_stacks), allocation_samples (sampled weight by class/stack/thread), monitor_enter (contended-monitor duration by class/stack/thread), virtual_thread_pinned (pinned duration by reason/blocking operation/carrier/stack), custom_events (generic aggregates for jfr_events: event count, field types, bounded scalar top values and integer min/max/sum), custom_pairs (start/end pairing by configured key fields with latency histogram, percentiles and slow outliers), and custom_series (bounded per-group, per-bucket min/max/sum/avg/last for numeric jfr_series fields). When JFR was not enabled or a channel had no events, that channel carries available=false with the exact reason. Read-only.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "Session id."}
                },
                "required": ["session_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_handoffs",
            "description": "Return the highest-count producer-to-consumer handoff pairs for a session (count/total/avg/max/p50/p99 plus producer/consumer tgid+tid), bounded by limit. Empty sessions return count=0 with an empty array. Read-only.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "Session id."},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 50, "description": "Maximum handoff pairs to return, highest count first (default 50, max 1000)."}
                },
                "required": ["session_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_syscalls",
            "description": "Return the built-in syscall profile for a session: one row per configured syscall with count, total/avg/p50/p99/max latency, orphan ends, overwrites, dropped events, up to three slow outliers, and per-thread slices (top 8 tids by total time with tgid/name/count/avg/max; a pair is charged to the thread that completed it). The profile is implemented as thread-scoped custom-probe pairs named syscall_<name>; stack capture is opt-in at configure time. Read-only.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "Session id."}
                },
                "required": ["session_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_cpu_accounting",
            "description": "Return per-thread OS CPU accounting for a session: window deltas of utime/stime from /proc/<tid>/stat and voluntary/involuntary context switches from /proc/<tid>/status, plus session totals and per-process aggregates. Only threads present before and after the window are listed; a thread that appeared or exited is counted in meta. Null switches mean the status file was unreadable, never zero. Read-only.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "Session id."},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 2000, "default": 100, "description": "Maximum thread rows to return (default 100, max 2000)."},
                    "offset": {"type": "integer", "minimum": 0, "maximum": 10000000, "default": 0, "description": "Paging offset into the thread list ordered by CPU time."}
                },
                "required": ["session_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_custom_probes",
            "description": "List the declarative probes configured for a session: probe id/name/kind, spec, recorded/seen/filtered counts, stack rows, per-probe dropped events, and latency-pair summaries (count/total/max/avg/p50/p99, orphan ends, overwrites, dropped). Read-only.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "Session id."}
                },
                "required": ["session_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_custom_probe_stacks",
            "description": "Return bounded folded stacks for one custom probe or all custom probes, with tid/tgid/thread name, event count and last timestamp. Highest count first. Read-only.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "Session id."},
                    "probe_id": {"type": "integer", "minimum": 0, "maximum": 31, "description": "Optional probe id; omit for all probes."},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 2000, "default": 200, "description": "Maximum stack rows to return (default 200, max 2000)."}
                },
                "required": ["session_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_custom_probe_histograms",
            "description": "Return the persisted log2 argument histograms for custom probes. Bucket i covers [2^i, 2^(i+1)); 0 and 1 are bucket 0. Read-only.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "Session id."},
                    "probe_id": {"type": "integer", "minimum": 0, "maximum": 31, "description": "Optional probe id; omit for all probes."}
                },
                "required": ["session_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_custom_probe_latency",
            "description": "Return custom-probe start/end latency pairs: exact count/total/max, interpolated p50/p99 from the in-kernel log2(ns) histogram, and diagnostics for orphan ends, overwritten starts and dropped events. Read-only.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "Session id."},
                    "pair_id": {"type": "integer", "minimum": 0, "maximum": 15, "description": "Optional pair id; omit for all pairs."}
                },
                "required": ["session_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_custom_probe_outliers",
            "description": "Page latency-gated custom-probe pair outliers, slowest first, with start/end timestamps, key, tids/tgids and symbolized start/end stacks. Read-only.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "Session id."},
                    "pair_id": {"type": "integer", "minimum": 0, "maximum": 15, "description": "Optional pair id; omit for all pairs."},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 2000, "default": 200, "description": "Maximum outlier rows to return (default 200, max 2000)."},
                    "offset": {"type": "integer", "minimum": 0, "maximum": 10000000, "default": 0, "description": "Rows to skip for paging (default 0)."}
                },
                "required": ["session_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_psi",
            "description": "Return PSI pressure samples plus per-resource summary (some_total_us delta, max avg10). Selects the most recent `limit` rows, returned chronologically; `resource` defaults to all three. Empty sessions return count=0 with an empty array. Read-only.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "Session id."},
                    "resource": {"type": "string", "enum": ["all", "cpu", "memory", "io"], "default": "all", "description": "PSI resource to return (default all)."},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 2000, "default": 500, "description": "Maximum sample rows to return across the selected resources, most recent first selection (default 500, max 2000)."}
                },
                "required": ["session_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_methods",
            "description": "Page the persisted method definitions (method_id, class_name, method_name, signature, source_file) with an optional prefix filter applied to class_name, method_name, or Class::method, and limit/offset paging. Returns total_methods and next_offset; never returns folded stacks. Read-only.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "Session id."},
                    "prefix": {"type": "string", "description": "Optional prefix matched against class_name, method_name, or Class::method."},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 2000, "default": 500, "description": "Maximum method rows to return (default 500, max 2000)."},
                    "offset": {"type": "integer", "minimum": 0, "maximum": 10000000, "default": 0, "description": "Rows to skip for paging (default 0)."}
                },
                "required": ["session_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_method_asm",
            "description": "Return the persisted x86_64 disassembly for a hot compiled Java method from a session: instruction count, bounds checks, memory barriers, safepoint polls, null checks, decoded Intel-syntax instructions annotated with the JVMTI PC-map inline Java method and bytecode index, and classified key instructions. Falls back to the live /tmp/jprof-<pid>.jitbin when the method was not persisted. Read-only.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "Session id."},
                    "method": {"type": "string", "description": "Method selector: pkg.Class.method (also accepts pkg.Class::method, a folded frame with (File.java:line), or an unambiguous bare method name)."}
                },
                "required": ["session_id", "method"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_outlier_stacks",
            "description": "Return the aggregated top Java frames over every persisted io_uring outlier submission stack (resolved/unknown outlier and frame counts, per-source counts, block-latency counts) plus bounded top_frames ordered by count. This is an aggregate, not raw rows; use get_uring_outliers for individual outliers. Read-only.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "Session id."},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 50, "description": "Maximum aggregated top frames to return (default 50, max 1000)."}
                },
                "required": ["session_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_series",
            "description": "Return bounded external-collector time series pushed by `jprof sample` (or any client of `ingest_series`): per series name and optional group, sample count, min/max/mean/last and first/last timestamps, plus an optional sparse bucket curve (`bucket_ms`; buckets coalesce by doubling when a group exceeds 256). The core does not interpret the names, so ring occupancy, queue depth and any other sampled gauge share this shape. An empty session returns available=false with a concrete reason, never a fabricated zero.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string", "description": "Session id that received collector samples."},
                    "name": {"type": "string", "description": "Optional series name filter (exact match); omit for all series."},
                    "bucket_ms": {"type": "integer", "minimum": 1, "maximum": 60000, "description": "Optional bucket width in milliseconds for the per-group curve. Buckets coalesce (doubling the width) when a group would exceed 256 buckets."},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20, "description": "Maximum series names to return, sorted by name (default 20, max 100)."}
                },
                "required": ["session_id"],
                "additionalProperties": false
            }
        }
    ])
}

fn call_tool(client: &mut DaemonClient, params: Option<&Value>) -> Value {
    let params = match params {
        Some(params) => params,
        None => return tool_error("tools/call requires params"),
    };
    let name = match params.get("name").and_then(Value::as_str) {
        Some(name) => name,
        None => return tool_error("tools/call params.name must be a string"),
    };
    let arguments = match params.get("arguments") {
        None | Some(Value::Null) => json!({}),
        Some(value @ Value::Object(_)) => value.clone(),
        Some(_) => return tool_error("tools/call params.arguments must be an object"),
    };

    if let Value::Object(map) = &arguments {
        if let Err(err) = validate_arguments(name, map) {
            return tool_error(format!("{err:#}"));
        }
    }

    let Some(method) = tool_method(name) else {
        return tool_error(format!("unknown tool: {name}"));
    };

    match client.call(method, arguments) {
        Ok(result) => json!({
            "content": [{
                "type": "text",
                "text": serde_json::to_string(&result).unwrap_or_else(|_| "null".to_string()),
            }],
            "isError": false,
        }),
        Err(err) => tool_error(format!("{err:#}")),
    }
}

fn tool_error(message: impl Into<String>) -> Value {
    json!({
        "content": [{"type": "text", "text": message.into()}],
        "isError": true,
    })
}

struct DaemonConn {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
}

struct DaemonClient {
    socket: PathBuf,
    conn: Option<DaemonConn>,
    next_id: u64,
}

impl DaemonClient {
    fn new(socket: &Path) -> Self {
        Self {
            socket: socket.to_path_buf(),
            conn: None,
            next_id: 1,
        }
    }

    fn ensure_connected(&mut self) -> Result<&mut DaemonConn> {
        if self.conn.is_none() {
            let stream = UnixStream::connect(&self.socket).with_context(|| {
                format!("connecting to jprof daemon at {}", self.socket.display())
            })?;
            let reader_stream = stream
                .try_clone()
                .context("cloning daemon connection for reading")?;
            self.conn = Some(DaemonConn {
                reader: BufReader::new(reader_stream),
                writer: stream,
            });
        }
        Ok(self.conn.as_mut().expect("connection was just set"))
    }

    fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        let result = self.call_once(method, params);
        if result.is_err() {
            // Force a fresh connection on the next tool call; the daemon may
            // have restarted or the previous stream may be broken.
            self.conn = None;
        }
        result
    }

    fn call_once(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        let request = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let request_line = serde_json::to_string(&request).context("serializing daemon request")?;

        let conn = self.ensure_connected()?;
        conn.writer
            .write_all(request_line.as_bytes())
            .and_then(|_| conn.writer.write_all(b"\n"))
            .and_then(|_| conn.writer.flush())
            .with_context(|| format!("writing daemon request {method}"))?;

        let mut response_line = String::new();
        let read = conn
            .reader
            .read_line(&mut response_line)
            .with_context(|| format!("reading daemon response for {method}"))?;
        if read == 0 {
            bail!("jprof daemon closed the connection before responding to {method}");
        }
        let response: Value = serde_json::from_str(&response_line)
            .with_context(|| format!("parsing daemon response for {method}"))?;

        let response_id = response.get("id").cloned().unwrap_or(Value::Null);
        if response_id != json!(id) {
            bail!("daemon response id mismatch for {method}: expected {id}, got {response_id}");
        }
        if let Some(error) = response.get("error") {
            let code = error.get("code").and_then(Value::as_i64).unwrap_or(0);
            let message = error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown daemon error");
            bail!("daemon error {code}: {message}");
        }
        Ok(response.get("result").cloned().unwrap_or(Value::Null))
    }
}

/// Map an MCP tool name to its daemon JSON-RPC method.  Every exposed tool is
/// a 1:1 forward today; keeping the mapping in one place makes an accidental
/// name mismatch a unit-test failure instead of a runtime surprise.
pub fn tool_method(name: &str) -> Option<&'static str> {
    match name {
        "configure_probes" => Some("configure_probes"),
        "capture_window" => Some("capture_window"),
        "get_overview" => Some("get_overview"),
        "get_folded_stacks" => Some("get_folded_stacks"),
        "query_sql" => Some("query_sql"),
        "get_uring_outliers" => Some("get_uring_outliers"),
        "diff_sessions" => Some("diff_sessions"),
        "capture_c2c" => Some("capture_c2c"),
        "get_c2c_hotspots" => Some("get_c2c_hotspots"),
        "list_sessions" => Some("list_sessions"),
        "get_session_details" => Some("get_session_details"),
        "get_pmu" => Some("get_pmu"),
        "get_jfr" => Some("get_jfr"),
        "get_handoffs" => Some("get_handoffs"),
        "get_syscalls" => Some("get_syscalls"),
        "get_cpu_accounting" => Some("get_cpu_accounting"),
        "get_custom_probes" => Some("get_custom_probes"),
        "get_custom_probe_stacks" => Some("get_custom_probe_stacks"),
        "get_custom_probe_histograms" => Some("get_custom_probe_histograms"),
        "get_custom_probe_latency" => Some("get_custom_probe_latency"),
        "get_custom_probe_outliers" => Some("get_custom_probe_outliers"),
        "get_psi" => Some("get_psi"),
        "get_methods" => Some("get_methods"),
        "get_method_asm" => Some("get_method_asm"),
        "get_outlier_stacks" => Some("get_outlier_stacks"),
        "get_series" => Some("get_series"),
        _ => None,
    }
}

/// Validate that a tool invocation uses only arguments declared in its schema.
/// The daemon does the authoritative checking; this catches obvious client
/// mistakes before the round trip.
pub fn validate_arguments(name: &str, arguments: &Map<String, Value>) -> Result<()> {
    let definitions = tool_definitions();
    let Some(tool) = definitions
        .as_array()
        .and_then(|tools| tools.iter().find(|tool| tool["name"] == name))
    else {
        bail!("unknown tool: {name}");
    };
    let properties = tool["inputSchema"]["properties"]
        .as_object()
        .context("tool schema has no properties")?;
    for key in arguments.keys() {
        if !properties.contains_key(key) {
            bail!("unknown argument {key:?} for tool {name}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_surface_matches_spec() {
        let tools = tool_definitions();
        let tools = tools.as_array().unwrap();
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            vec![
                "configure_probes",
                "capture_window",
                "get_overview",
                "get_folded_stacks",
                "query_sql",
                "get_uring_outliers",
                "diff_sessions",
                "capture_c2c",
                "get_c2c_hotspots",
                "list_sessions",
                "get_session_details",
                "get_pmu",
                "get_jfr",
                "get_handoffs",
                "get_syscalls",
                "get_cpu_accounting",
                "get_custom_probes",
                "get_custom_probe_stacks",
                "get_custom_probe_histograms",
                "get_custom_probe_latency",
                "get_custom_probe_outliers",
                "get_psi",
                "get_methods",
                "get_method_asm",
                "get_outlier_stacks",
                "get_series"
            ]
        );
        for tool in tools {
            assert!(tool["description"].as_str().is_some());
            assert_eq!(tool["inputSchema"]["type"], "object");
            assert!(tool["inputSchema"]["properties"].as_object().is_some());
        }
    }

    #[test]
    fn required_arguments_match_spec() {
        let tools = tool_definitions();
        let required = |name: &str| {
            tools
                .as_array()
                .unwrap()
                .iter()
                .find(|tool| tool["name"] == name)
                .unwrap()["inputSchema"]["required"]
                .clone()
        };
        assert_eq!(required("configure_probes"), json!([]));
        assert_eq!(required("capture_window"), json!(["duration_sec"]));
        assert_eq!(required("get_overview"), json!(["session_id"]));
        assert_eq!(required("get_folded_stacks"), json!(["session_id", "kind"]));
        assert_eq!(required("query_sql"), json!(["session_id", "sql"]));
        assert_eq!(required("get_uring_outliers"), json!(["session_id"]));
        assert_eq!(
            required("diff_sessions"),
            json!(["baseline_id", "candidate_id"])
        );
        assert_eq!(required("capture_c2c"), json!([]));
        assert_eq!(required("get_c2c_hotspots"), json!(["session_id"]));
        assert_eq!(required("list_sessions"), json!([]));
        assert_eq!(required("get_session_details"), json!(["session_id"]));
        assert_eq!(required("get_pmu"), json!(["session_id"]));
        assert_eq!(required("get_jfr"), json!(["session_id"]));
        assert_eq!(required("get_handoffs"), json!(["session_id"]));
        assert_eq!(required("get_syscalls"), json!(["session_id"]));
        assert_eq!(required("get_cpu_accounting"), json!(["session_id"]));
        assert_eq!(required("get_custom_probes"), json!(["session_id"]));
        assert_eq!(required("get_custom_probe_stacks"), json!(["session_id"]));
        assert_eq!(
            required("get_custom_probe_histograms"),
            json!(["session_id"])
        );
        assert_eq!(required("get_custom_probe_latency"), json!(["session_id"]));
        assert_eq!(required("get_custom_probe_outliers"), json!(["session_id"]));
        assert_eq!(required("get_psi"), json!(["session_id"]));
        assert_eq!(required("get_methods"), json!(["session_id"]));
        assert_eq!(required("get_method_asm"), json!(["session_id", "method"]));
        assert_eq!(required("get_outlier_stacks"), json!(["session_id"]));
    }

    #[test]
    fn session_data_tool_schemas_are_bounded_and_documented() {
        let tools = tool_definitions();
        let tool = |name: &str| {
            tools
                .as_array()
                .unwrap()
                .iter()
                .find(|tool| tool["name"] == name)
                .unwrap()
        };

        let list = tool("list_sessions");
        assert_eq!(list["inputSchema"]["properties"]["limit"]["default"], 50);
        assert_eq!(list["inputSchema"]["properties"]["limit"]["maximum"], 200);
        assert_eq!(list["inputSchema"]["properties"]["offset"]["default"], 0);
        assert_eq!(
            list["inputSchema"]["properties"]["offset"]["maximum"],
            10_000_000
        );
        assert!(list["inputSchema"]["properties"]["label"].is_object());

        for name in ["get_session_details", "get_pmu", "get_jfr"] {
            assert_eq!(tool(name)["inputSchema"]["required"], json!(["session_id"]));
        }

        let handoffs = tool("get_handoffs");
        assert_eq!(
            handoffs["inputSchema"]["properties"]["limit"]["default"],
            50
        );
        assert_eq!(
            handoffs["inputSchema"]["properties"]["limit"]["maximum"],
            1000
        );

        let psi = tool("get_psi");
        assert_eq!(
            psi["inputSchema"]["properties"]["resource"]["default"],
            "all"
        );
        assert_eq!(
            psi["inputSchema"]["properties"]["resource"]["enum"],
            json!(["all", "cpu", "memory", "io"])
        );
        assert_eq!(psi["inputSchema"]["properties"]["limit"]["default"], 500);
        assert_eq!(psi["inputSchema"]["properties"]["limit"]["maximum"], 2000);

        let methods = tool("get_methods");
        assert!(methods["inputSchema"]["properties"]["prefix"].is_object());
        assert_eq!(
            methods["inputSchema"]["properties"]["limit"]["default"],
            500
        );
        assert_eq!(
            methods["inputSchema"]["properties"]["limit"]["maximum"],
            2000
        );
        assert_eq!(methods["inputSchema"]["properties"]["offset"]["default"], 0);

        let stacks = tool("get_outlier_stacks");
        assert_eq!(stacks["inputSchema"]["properties"]["limit"]["default"], 50);
        assert_eq!(
            stacks["inputSchema"]["properties"]["limit"]["maximum"],
            1000
        );

        let mut args = Map::new();
        assert!(validate_arguments("list_sessions", &args).is_ok());
        args.insert("limit".into(), json!(200));
        args.insert("label".into(), json!("phase4"));
        assert!(validate_arguments("list_sessions", &args).is_ok());
        args.insert("bogus".into(), json!(1));
        assert!(validate_arguments("list_sessions", &args).is_err());

        let mut psi_args = Map::new();
        psi_args.insert("session_id".into(), json!("s"));
        psi_args.insert("resource".into(), json!("memory"));
        psi_args.insert("limit".into(), json!(10));
        assert!(validate_arguments("get_psi", &psi_args).is_ok());

        let mut method_args = Map::new();
        method_args.insert("session_id".into(), json!("s"));
        method_args.insert("prefix".into(), json!("pkg.A"));
        method_args.insert("limit".into(), json!(100));
        method_args.insert("offset".into(), json!(200));
        assert!(validate_arguments("get_methods", &method_args).is_ok());
        method_args.insert("kind".into(), json!("cpu"));
        assert!(validate_arguments("get_methods", &method_args).is_err());

        let mut stack_args = Map::new();
        stack_args.insert("session_id".into(), json!("s"));
        stack_args.insert("limit".into(), json!(25));
        assert!(validate_arguments("get_outlier_stacks", &stack_args).is_ok());
    }

    #[test]
    fn every_declared_tool_has_a_daemon_dispatch_method() {
        for tool in tool_definitions().as_array().unwrap() {
            let name = tool["name"].as_str().unwrap();
            assert_eq!(
                tool_method(name),
                Some(name),
                "tool {name} has no 1:1 daemon dispatch mapping"
            );
        }
        assert_eq!(tool_method("not_a_tool"), None);
    }

    #[test]
    fn c2c_tool_schemas_have_documented_bounds_and_defaults() {
        let tools = tool_definitions();
        let tool = |name: &str| {
            tools
                .as_array()
                .unwrap()
                .iter()
                .find(|tool| tool["name"] == name)
                .unwrap()
        };
        let capture = tool("capture_c2c");
        assert_eq!(
            capture["inputSchema"]["properties"]["duration_sec"]["default"],
            3
        );
        assert_eq!(
            capture["inputSchema"]["properties"]["duration_sec"]["minimum"],
            1
        );
        assert_eq!(
            capture["inputSchema"]["properties"]["duration_sec"]["maximum"],
            10
        );
        assert_eq!(capture["inputSchema"]["properties"]["pids"]["maxItems"], 16);
        let hotspots = tool("get_c2c_hotspots");
        assert_eq!(
            hotspots["inputSchema"]["properties"]["limit"]["default"],
            20
        );
        assert_eq!(
            hotspots["inputSchema"]["properties"]["limit"]["maximum"],
            200
        );
        let window = tool("capture_window");
        assert_eq!(
            window["inputSchema"]["properties"]["auto_c2c"]["default"],
            false
        );
        assert_eq!(
            window["inputSchema"]["properties"]["c2c_duration_sec"]["default"],
            3
        );
        assert_eq!(
            window["inputSchema"]["properties"]["c2c_ipc_max"]["default"],
            1.0
        );
        assert_eq!(
            window["inputSchema"]["properties"]["c2c_llc_misses_per_instruction_min"]["default"],
            0.02
        );
        assert_eq!(
            window["inputSchema"]["properties"]["enable_jfr"]["default"],
            false
        );
        assert_eq!(
            window["inputSchema"]["properties"]["jfr_methods"]["maxItems"],
            5
        );
        assert_eq!(
            window["inputSchema"]["properties"]["jfr_events"]["maxItems"],
            16
        );
        assert!(
            window["inputSchema"]["properties"]["jfr_events"]["description"]
                .as_str()
                .unwrap()
                .contains("no application-specific")
        );
        assert_eq!(
            window["inputSchema"]["properties"]["jfr_pairs"]["maxItems"],
            8
        );
        assert_eq!(
            window["inputSchema"]["properties"]["jfr_pairs"]["items"]["properties"]["key_fields"]
                ["maxItems"],
            4
        );
        assert_eq!(
            window["inputSchema"]["properties"]["jfr_series"]["maxItems"],
            8
        );
        assert_eq!(
            window["inputSchema"]["properties"]["jfr_series"]["items"]["properties"]["bucket_ms"]
                ["default"],
            100
        );
        let configure = tool("configure_probes");
        assert_eq!(
            configure["inputSchema"]["properties"]["enable_futex"]["default"],
            true
        );
        assert_eq!(
            configure["inputSchema"]["properties"]["syscalls"]["maxItems"],
            16
        );
        assert_eq!(
            configure["inputSchema"]["properties"]["syscall_stacks"]["default"],
            false
        );

        let mut jfr_args = Map::new();
        jfr_args.insert("duration_sec".into(), json!(2));
        jfr_args.insert("enable_jfr".into(), json!(true));
        jfr_args.insert("jfr_methods".into(), json!(["LockBench::work"]));
        assert!(validate_arguments("capture_window", &jfr_args).is_ok());
        jfr_args.insert("jfr_methods".into(), json!(["a", "b", "c", "d", "e", "f"]));
        // The MCP layer only checks declared keys; the daemon enforces the
        // 5-method cap.  The schema still advertises maxItems=5.
        assert!(validate_arguments("capture_window", &jfr_args).is_ok());
        jfr_args.insert("jfr_events".into(), json!(["com.example.QueueEnqueue"]));
        assert!(validate_arguments("capture_window", &jfr_args).is_ok());
        jfr_args.insert(
            "jfr_pairs".into(),
            json!([{"name":"ring","start_event":"com.example.Start","end_event":"com.example.End","key_fields":["queue","seq"]}]),
        );
        assert!(validate_arguments("capture_window", &jfr_args).is_ok());
        jfr_args.insert(
            "jfr_series".into(),
            json!([{"name":"backlog","event":"ipcring.ProducerStats","field":"backlogBytes","group_by":"queue","bucket_ms":100}]),
        );
        assert!(validate_arguments("capture_window", &jfr_args).is_ok());

        let mut args = Map::new();
        args.insert("pid".into(), json!(123));
        args.insert("duration_sec".into(), json!(2));
        assert!(validate_arguments("capture_c2c", &args).is_ok());
        args.insert("bogus".into(), json!(1));
        assert!(validate_arguments("capture_c2c", &args).is_err());
        let mut hargs = Map::new();
        hargs.insert("session_id".into(), json!("s"));
        hargs.insert("limit".into(), json!(5));
        assert!(validate_arguments("get_c2c_hotspots", &hargs).is_ok());
    }

    #[test]
    fn folded_stacks_defaults_to_half_percent() {
        let tools = tool_definitions();
        let tool = tools
            .as_array()
            .unwrap()
            .iter()
            .find(|tool| tool["name"] == "get_folded_stacks")
            .unwrap();
        assert_eq!(tool["inputSchema"]["properties"]["min_pct"]["default"], 0.5);
        assert_eq!(
            tool["inputSchema"]["properties"]["kind"]["enum"],
            json!(["cpu", "off_cpu", "syscall", "futex", "jfr_cpu"])
        );
    }

    #[test]
    fn phase3_tool_schemas_have_documented_defaults() {
        let tools = tool_definitions();
        let tool = |name: &str| {
            tools
                .as_array()
                .unwrap()
                .iter()
                .find(|tool| tool["name"] == name)
                .unwrap()
        };
        let outliers = tool("get_uring_outliers");
        assert_eq!(
            outliers["inputSchema"]["properties"]["limit"]["default"],
            200
        );
        assert_eq!(
            outliers["inputSchema"]["properties"]["limit"]["maximum"],
            2000
        );
        assert_eq!(
            outliers["inputSchema"]["properties"]["offset"]["default"],
            0
        );
        let diff = tool("diff_sessions");
        assert_eq!(diff["inputSchema"]["properties"]["kind"]["default"], "cpu");
        assert_eq!(
            diff["inputSchema"]["properties"]["kind"]["enum"],
            json!(["cpu", "off_cpu", "syscall", "futex"])
        );
        assert_eq!(
            diff["inputSchema"]["properties"]["min_delta_pct"]["default"],
            5.0
        );

        let mut args = Map::new();
        args.insert("session_id".into(), json!("s"));
        args.insert("limit".into(), json!(50));
        args.insert("offset".into(), json!(100));
        assert!(validate_arguments("get_uring_outliers", &args).is_ok());
        args.insert("limit".into(), json!(2000));
        assert!(validate_arguments("get_uring_outliers", &args).is_ok());
        args.insert("limit".into(), json!(10));
        args.insert("offset".into(), json!(0));
        assert!(validate_arguments("get_uring_outliers", &args).is_ok());
        let mut diff_args = Map::new();
        diff_args.insert("baseline_id".into(), json!("a"));
        diff_args.insert("candidate_id".into(), json!("b"));
        diff_args.insert("min_delta_pct".into(), json!(1.0));
        assert!(validate_arguments("diff_sessions", &diff_args).is_ok());
        diff_args.insert("bogus".into(), json!(1));
        assert!(validate_arguments("diff_sessions", &diff_args).is_err());
    }

    #[test]
    fn custom_probe_tool_schemas_are_bounded_and_documented() {
        let tools = tool_definitions();
        let tool = |name: &str| {
            tools
                .as_array()
                .unwrap()
                .iter()
                .find(|tool| tool["name"] == name)
                .unwrap()
        };
        let configure = tool("configure_probes");
        assert_eq!(
            configure["inputSchema"]["properties"]["custom_probes"]["maxItems"],
            32
        );
        let stacks = tool("get_custom_probe_stacks");
        assert_eq!(stacks["inputSchema"]["properties"]["limit"]["default"], 200);
        assert_eq!(
            stacks["inputSchema"]["properties"]["limit"]["maximum"],
            2000
        );
        assert_eq!(
            stacks["inputSchema"]["properties"]["probe_id"]["maximum"],
            31
        );
        let outliers = tool("get_custom_probe_outliers");
        assert_eq!(
            outliers["inputSchema"]["properties"]["limit"]["default"],
            200
        );
        assert_eq!(
            outliers["inputSchema"]["properties"]["limit"]["maximum"],
            2000
        );
        assert_eq!(
            outliers["inputSchema"]["properties"]["offset"]["maximum"],
            10_000_000
        );
        let latency = tool("get_custom_probe_latency");
        assert_eq!(
            latency["inputSchema"]["properties"]["pair_id"]["maximum"],
            15
        );

        let mut args = Map::new();
        args.insert("session_id".into(), json!("s"));
        args.insert("probe_id".into(), json!(1));
        args.insert("limit".into(), json!(50));
        assert!(validate_arguments("get_custom_probe_stacks", &args).is_ok());
        args.insert("bogus".into(), json!(1));
        assert!(validate_arguments("get_custom_probe_stacks", &args).is_err());

        let mut configure_args = Map::new();
        configure_args.insert("pid".into(), json!(1));
        configure_args.insert("custom_probes".into(), json!([]));
        assert!(validate_arguments("configure_probes", &configure_args).is_ok());
    }

    #[test]
    fn initialize_declares_tools_capability() {
        let result = initialize_result();
        assert_eq!(result["protocolVersion"], PROTOCOL_VERSION);
        assert!(result["capabilities"]["tools"].is_object());
        assert_eq!(result["serverInfo"]["name"], SERVER_NAME);
    }

    #[test]
    fn multi_pid_arguments_are_declared() {
        let tools = tool_definitions();
        let configure = tools
            .as_array()
            .unwrap()
            .iter()
            .find(|tool| tool["name"] == "configure_probes")
            .unwrap();
        assert_eq!(
            configure["inputSchema"]["properties"]["pids"]["maxItems"],
            16
        );
        assert!(configure["inputSchema"]["properties"]["pgid"].is_object());
        let mut args = Map::new();
        args.insert("pids".into(), json!([1, 2]));
        assert!(validate_arguments("configure_probes", &args).is_ok());
        args.insert("pgid".into(), json!(1));
        assert!(validate_arguments("configure_probes", &args).is_ok());
        let capture = tools
            .as_array()
            .unwrap()
            .iter()
            .find(|tool| tool["name"] == "capture_window")
            .unwrap();
        assert_eq!(capture["inputSchema"]["required"], json!(["duration_sec"]));
    }

    #[test]
    fn unknown_arguments_are_rejected() {
        let mut args = Map::new();
        args.insert("pid".into(), json!(1));
        assert!(validate_arguments("configure_probes", &args).is_ok());
        args.insert("bogus".into(), json!(1));
        assert!(validate_arguments("configure_probes", &args).is_err());
        assert!(validate_arguments("nope", &Map::new()).is_err());
    }
}
