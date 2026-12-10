//! JMH demo MCP probe.
//!
//! A real newline-delimited JSON-RPC client for `jprof mcp`.  It is run by
//! `scripts/jmh-demo-guest.sh` once per JMH workload and drives the complete
//! MCP surface used by the demo:
//!
//! 1. `initialize`
//! 2. `notifications/initialized`
//! 3. `tools/list` (all nine tools must be present)
//! 4. `configure_probes` (CPU sampling, off-CPU, futex tracepoints)
//! 5. `capture_window` (bounded window, optional JFR sidecar)
//! 6. `get_overview`
//! 7. `get_folded_stacks` for `cpu` and `futex`
//! 8. `query_sql` sanity checks against persisted rows
//! 9. `diff_sessions` against a baseline session (cpu and futex kinds)
//!
//! Every JSON-RPC error (transport error, `error` response, or
//! `tools/call` result with `isError=true`) aborts with a non-zero exit; the
//! probe never invents samples.  The full structured result is written as
//! JSON (--out) and compact, greppable evidence lines are printed to stdout.
//!
//! Build:
//!   cargo build -p jprof-mcp --example jmh_probe
//!
//! Usage:
//!   jmh_probe --socket /work/daemon.sock --pid 123 --label falseSharing \
//!       --duration 5 --enable-jfr --out /work/jmh-falseSharing.json \
//!       --expect-cpu JmhBench.falseSharing --min-threads 2 \
//!       [--diff-baseline <session-id>] [--require-diff cpu|futex] \
//!       [--require-futex] [--require-jfr] [--require-jfr-gc]

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use anyhow::{bail, Context, Result};
use serde_json::{json, Map, Value};

struct Args {
    socket: PathBuf,
    pid: u32,
    label: String,
    duration_sec: u64,
    enable_jfr: bool,
    out: Option<PathBuf>,
    diff_baseline: Option<String>,
    expect_cpu: Option<String>,
    min_threads: u64,
    require_futex: bool,
    require_jfr: bool,
    require_jfr_gc: bool,
    require_diff: Option<String>,
    sample_hz: u32,
}

fn parse_args() -> Result<Args> {
    let mut args = std::env::args().skip(1);
    let mut socket = None;
    let mut pid = None;
    let mut label = None;
    let mut duration_sec = 5u64;
    let mut enable_jfr = false;
    let mut out = None;
    let mut diff_baseline = None;
    let mut expect_cpu = None;
    let mut min_threads = 0u64;
    let mut require_futex = false;
    let mut require_jfr = false;
    let mut require_jfr_gc = false;
    let mut require_diff = None;
    let mut sample_hz = 499u32;
    while let Some(arg) = args.next() {
        let mut value = |flag: &str| -> Result<String> {
            args.next()
                .with_context(|| format!("{flag} requires a value"))
        };
        match arg.as_str() {
            "--socket" => socket = Some(PathBuf::from(value("--socket")?)),
            "--pid" => {
                pid = Some(
                    value("--pid")?
                        .parse()
                        .context("--pid must be an integer")?,
                )
            }
            "--label" => label = Some(value("--label")?),
            "--duration" => {
                duration_sec = value("--duration")?
                    .parse()
                    .context("--duration must be an integer")?
            }
            "--enable-jfr" => enable_jfr = true,
            "--out" => out = Some(PathBuf::from(value("--out")?)),
            "--diff-baseline" => diff_baseline = Some(value("--diff-baseline")?),
            "--expect-cpu" => expect_cpu = Some(value("--expect-cpu")?),
            "--min-threads" => {
                min_threads = value("--min-threads")?
                    .parse()
                    .context("--min-threads must be an integer")?
            }
            "--require-futex" => require_futex = true,
            "--require-jfr" => require_jfr = true,
            "--require-jfr-gc" => require_jfr_gc = true,
            "--require-diff" => {
                let kind = value("--require-diff")?;
                if kind != "cpu" && kind != "futex" {
                    bail!("--require-diff must be cpu or futex");
                }
                require_diff = Some(kind);
            }
            "--sample-hz" => {
                sample_hz = value("--sample-hz")?
                    .parse()
                    .context("--sample-hz must be an integer")?
            }
            "-h" | "--help" => {
                println!(
                    "usage: jmh_probe --socket <path> --pid <pid> --label <label> \
                     [--duration <sec>] [--enable-jfr] [--out <json>] \
                     [--diff-baseline <session>] [--expect-cpu <substr>] \
                     [--min-threads <n>] [--require-futex] [--require-jfr] \
                     [--require-jfr-gc] [--require-diff cpu|futex] [--sample-hz <hz>]"
                );
                std::process::exit(0);
            }
            other => bail!("unknown argument {other}"),
        }
    }
    Ok(Args {
        socket: socket.context("--socket is required")?,
        pid: pid.context("--pid is required")?,
        label: label.unwrap_or_else(|| "jmh".to_string()),
        duration_sec,
        enable_jfr,
        out,
        diff_baseline,
        expect_cpu,
        min_threads,
        require_futex,
        require_jfr,
        require_jfr_gc,
        require_diff,
        sample_hz,
    })
}

struct McpChild {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpChild {
    fn spawn(socket: &PathBuf) -> Result<Self> {
        let jprof = std::env::var("JPROF_BIN").unwrap_or_else(|_| "/opt/jprof/jprof".to_string());
        let mut child = Command::new(&jprof)
            .arg("mcp")
            .arg("--socket")
            .arg(socket)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .with_context(|| format!("spawning {jprof} mcp --socket {}", socket.display()))?;
        let stdin = child.stdin.take().context("MCP child has no stdin")?;
        let stdout = BufReader::new(child.stdout.take().context("MCP child has no stdout")?);
        Ok(Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        })
    }

    fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        let message = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let mut line = serde_json::to_string(&message)?;
        line.push('\n');
        self.stdin.write_all(line.as_bytes())?;
        self.stdin.flush()?;
        let mut response = String::new();
        let read = self
            .stdout
            .read_line(&mut response)
            .with_context(|| format!("reading MCP response for {method}"))?;
        if read == 0 {
            bail!("MCP server closed stdout while waiting for response {id} ({method})");
        }
        let response: Value = serde_json::from_str(&response)
            .with_context(|| format!("invalid MCP response line: {response:?}"))?;
        if response["jsonrpc"] != "2.0" || response["id"] != json!(id) {
            bail!("unexpected MCP response for {method}: {response}");
        }
        if let Some(error) = response.get("error") {
            bail!(
                "MCP JSON-RPC error for {method}: {} (code {})",
                error["message"],
                error["code"]
            );
        }
        Ok(response["result"].clone())
    }

    fn notify(&mut self, method: &str, params: Value) -> Result<()> {
        let message = json!({"jsonrpc": "2.0", "method": method, "params": params});
        let mut line = serde_json::to_string(&message)?;
        line.push('\n');
        self.stdin.write_all(line.as_bytes())?;
        self.stdin.flush()?;
        Ok(())
    }

    /// `tools/call`, unwrapping the MCP content envelope and failing loudly on
    /// `isError=true` or a non-JSON payload.
    fn tool(&mut self, name: &str, arguments: Value) -> Result<Value> {
        let result = self.call("tools/call", json!({"name": name, "arguments": arguments}))?;
        if result["isError"].as_bool().unwrap_or(false) {
            bail!(
                "tool {name} returned isError=true: {}",
                result["content"][0]["text"].as_str().unwrap_or("<no text>")
            );
        }
        let text = result["content"][0]["text"]
            .as_str()
            .with_context(|| format!("tool {name} result has no text content: {result}"))?;
        serde_json::from_str(text)
            .with_context(|| format!("tool {name} payload is not JSON: {text}"))
    }
}

impl Drop for McpChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn as_u64(value: &Value) -> u64 {
    value
        .as_u64()
        .or_else(|| value.as_i64().map(|v| v.max(0) as u64))
        .unwrap_or(0)
}

fn as_f64(value: &Value) -> f64 {
    value.as_f64().unwrap_or(0.0)
}

fn query_rows(mcp: &mut McpChild, session_id: &str, sql: &str) -> Result<Vec<Value>> {
    let payload = mcp.tool("query_sql", json!({"session_id": session_id, "sql": sql}))?;
    Ok(payload["rows"].as_array().cloned().unwrap_or_default())
}

fn scalar_u64(mcp: &mut McpChild, session_id: &str, sql: &str) -> Result<u64> {
    let rows = query_rows(mcp, session_id, sql)?;
    let first = rows.first().cloned().unwrap_or(Value::Null);
    let value = first
        .as_object()
        .and_then(|object| object.values().next())
        .cloned()
        .unwrap_or(Value::Null);
    Ok(as_u64(&value))
}

fn trim_line(line: &str) -> String {
    line.replace(['\n', '\r'], " ")
}

fn main() -> Result<()> {
    let args = parse_args()?;
    let label = args.label.clone();
    let mut mcp = McpChild::spawn(&args.socket)?;

    // ---------------- initialize ----------------
    let init = mcp.call(
        "initialize",
        json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "jprof-jmh-probe", "version": "0.1.0"}
        }),
    )?;
    let protocol = init["protocolVersion"]
        .as_str()
        .context("initialize did not return protocolVersion")?;
    mcp.notify("notifications/initialized", json!({}))?;
    println!(
        "MCP-INITIALIZE[{label}]: PASS protocol={protocol} server={}",
        init["serverInfo"]["name"].as_str().unwrap_or("<unknown>")
    );

    // ---------------- tools/list ----------------
    let tools = mcp.call("tools/list", json!({}))?;
    let tools = tools["tools"]
        .as_array()
        .context("tools/list result has no tools array")?;
    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap_or("<missing>"))
        .collect();
    let expected = [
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
        "get_psi",
        "get_methods",
        "get_outlier_stacks",
    ];
    // The gate checks that every required tool is present, so newly added
    // tools do not invalidate the evidence.
    for required in expected {
        if !names.contains(&required) {
            bail!("tools/list is missing {required}: {names:?}");
        }
    }
    println!("MCP-TOOLS[{label}]: PASS count={}", names.len());

    // ---------------- configure_probes ----------------
    let configure = mcp.tool(
        "configure_probes",
        json!({
            "pid": args.pid,
            "sample_hz": args.sample_hz,
            "enable_offcpu": true,
            "enable_futex": true
        }),
    )?;
    if configure["enable_futex"] != true {
        bail!("configure_probes did not report enable_futex=true: {configure}");
    }
    println!(
        "MCP-CONFIGURE[{label}]: PASS pid={} pids={} sample_hz={} futex={}",
        args.pid, configure["pids"], configure["sample_hz"], configure["enable_futex"]
    );

    // ---------------- capture_window ----------------
    let mut capture_args = json!({
        "pid": args.pid,
        "duration_sec": args.duration_sec,
        "label": args.label,
        "enable_jfr": args.enable_jfr
    });
    if !args.enable_jfr {
        capture_args["enable_jfr"] = json!(false);
    }
    let capture = mcp.tool("capture_window", capture_args)?;
    let session_id = capture["session_id"]
        .as_str()
        .context("capture_window did not return session_id")?
        .to_string();
    let cpu_samples = as_u64(&capture["cpu_samples"]);
    if cpu_samples == 0 {
        bail!("capture_window recorded zero CPU samples (target not on-CPU?): {capture}");
    }
    println!(
        "MCP-CAPTURE[{label}]: PASS session={session_id} duration_ms={:.1} cpu_samples={} \
         off_cpu_waits={} futex_count={} dropped_events={}",
        as_f64(&capture["duration_ms"]),
        cpu_samples,
        as_u64(&capture["off_cpu_waits"]),
        as_u64(&capture["futex"]["count"]),
        as_u64(&capture["dropped_events"])
    );

    // ---------------- get_overview ----------------
    let overview = mcp.tool("get_overview", json!({"session_id": session_id}))?;
    let ov_cpu_samples = as_u64(&overview["cpu"]["sample_count"]);
    let ov_cpu_total_ms = as_f64(&overview["cpu"]["total_ns"]) / 1_000_000.0;
    let ov_offcpu_ms = as_f64(&overview["off_cpu"]["total_ms"]);
    let ov_futex_count = as_u64(&overview["futex"]["count"]);
    let ov_futex_total_ms = as_f64(&overview["futex"]["total_ms"]);
    let jfr_available = overview["jfr"]["available"].as_bool().unwrap_or(false);
    let gc_count = as_u64(&overview["jfr"]["gc_phase_pause"]["count"]);
    let gc_total_ms = as_f64(&overview["jfr"]["gc_phase_pause"]["total_ms"]);
    let gc_total_ns = as_u64(&overview["jfr"]["gc_phase_pause"]["total_ns"]);
    let sp_count = as_u64(&overview["jfr"]["safepoint"]["begin"]["count"]);
    let sp_total_ms = as_f64(&overview["jfr"]["safepoint"]["pause_total_ms"]);
    let pmu_available = overview["pmu"]["available"].as_bool().unwrap_or(false);
    let pmu_reason = overview["pmu"]["reason"].as_str().unwrap_or("");
    println!(
        "MCP-OVERVIEW[{label}]: cpu_samples={ov_cpu_samples} cpu_total_ms={ov_cpu_total_ms:.3} \
         offcpu_ms={ov_offcpu_ms:.3} futex_count={ov_futex_count} \
         futex_total_ms={ov_futex_total_ms:.3} jfr_available={jfr_available} \
         jfr_gc_count={gc_count} jfr_gc_total_ms={gc_total_ms:.3} \
         jfr_safepoint_count={sp_count} jfr_safepoint_total_ms={sp_total_ms:.3} \
         pmu_available={pmu_available}"
    );
    println!("MCP-PMU[{label}]: available={pmu_available} reason={pmu_reason}");
    let c2c = &overview["c2c"];
    println!(
        "MCP-C2C[{label}]: captured={} available={} reason={}",
        c2c["captured"],
        c2c["available"],
        c2c["reason"].as_str().unwrap_or("")
    );
    // Top futex lock sites (thread name + count + stack) make the contended
    // lock unambiguous; folded-stack lines alone do not carry the thread name.
    if let Some(sites) = overview["futex"]["lock_sites"].as_array() {
        for site in sites.iter().take(5) {
            println!(
                "MCP-FUTEX-SITE[{label}]: thread={} waits={} total_ms={:.3} stack={}",
                site["thread_name"].as_str().unwrap_or(""),
                as_u64(&site["sample_count"]),
                as_f64(&site["total_ms"]),
                trim_line(site["stack_text"].as_str().unwrap_or(""))
            );
        }
    }

    if args.require_jfr && (!jfr_available || capture["jfr"]["available"] != true) {
        bail!(
            "JFR sidecar was requested but not available: {}",
            capture["jfr"]
        );
    }
    if args.require_jfr_gc && (gc_count == 0 || gc_total_ns == 0) {
        bail!("JFR GCPhasePause totals are zero: {}", overview["jfr"]);
    }

    // ---------------- folded stacks ----------------
    let cpu_stacks = mcp.tool(
        "get_folded_stacks",
        json!({"session_id": session_id, "kind": "cpu", "min_pct": 0.0}),
    )?;
    let futex_stacks = mcp.tool(
        "get_folded_stacks",
        json!({"session_id": session_id, "kind": "futex", "min_pct": 0.0}),
    )?;
    let cpu_total_samples = as_u64(&cpu_stacks["total_samples"]);
    let futex_total_samples = as_u64(&futex_stacks["total_samples"]);
    if cpu_total_samples == 0 {
        bail!("cpu folded stacks are empty: {cpu_stacks}");
    }
    if futex_total_samples != ov_futex_count {
        bail!(
            "folded futex samples ({futex_total_samples}) != overview futex count \
             ({ov_futex_count})"
        );
    }
    let cpu_lines = cpu_stacks["lines"].as_array().cloned().unwrap_or_default();
    for line in cpu_lines.iter().take(8) {
        println!(
            "MCP-CPU-STACK[{label}]: {}",
            trim_line(line.as_str().unwrap_or(""))
        );
    }
    let futex_lines = futex_stacks["lines"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    for line in futex_lines.iter().take(8) {
        println!(
            "MCP-FUTEX-STACK[{label}]: {}",
            trim_line(line.as_str().unwrap_or(""))
        );
    }

    // ---------------- expectation checks ----------------
    let mut expect_summary = Value::Null;
    if let Some(substr) = &args.expect_cpu {
        // The substring is a Java class/method name in this demo; reject single
        // quotes rather than pretending to implement SQL escaping.
        if substr.contains('\'') {
            bail!("--expect-cpu must not contain a single quote");
        }
        let sql = format!(
            "SELECT COUNT(*) AS n, COALESCE(SUM(sample_count), 0) AS samples, \
             COUNT(DISTINCT tid) AS threads FROM folded_stacks \
             WHERE session_id = '{session_id}' AND kind = 'cpu' \
             AND stack_text LIKE '%{substr}%'"
        );
        let rows = query_rows(&mut mcp, &session_id, &sql)?;
        let row = rows.first().cloned().unwrap_or(Value::Null);
        let matching_rows = as_u64(&row["n"]);
        let matching_samples = as_u64(&row["samples"]);
        let matching_threads = as_u64(&row["threads"]);
        let matching_lines = cpu_lines
            .iter()
            .filter(|line| line.as_str().unwrap_or("").contains(substr))
            .count();
        if matching_samples == 0 {
            bail!(
                "expected CPU stacks containing {substr:?} but found none \
                 (cpu total samples={cpu_total_samples})"
            );
        }
        if matching_threads < args.min_threads {
            bail!(
                "expected at least {} distinct threads for {substr:?}, found {matching_threads}",
                args.min_threads
            );
        }
        println!(
            "MCP-EXPECT[{label}]: PASS substr={substr} matching_lines={matching_lines} \
             matching_rows={matching_rows} matching_samples={matching_samples} \
             matching_threads={matching_threads} min_threads={}",
            args.min_threads
        );
        expect_summary = json!({
            "cpu_substr": substr,
            "matching_lines": matching_lines,
            "matching_rows": matching_rows,
            "matching_samples": matching_samples,
            "matching_threads": matching_threads,
            "min_threads": args.min_threads,
        });
    }

    let futex_markers = [
        "ReentrantLock",
        "AbstractQueuedSynchronizer",
        "LockSupport.park",
        "Unsafe.park",
        "Parker::park",
        "futex_wait",
    ];
    let mut found_markers: Vec<&str> = Vec::new();
    for marker in futex_markers {
        if futex_lines
            .iter()
            .any(|line| line.as_str().unwrap_or("").contains(marker))
        {
            found_markers.push(marker);
        }
    }
    if ov_futex_count > 0 {
        println!(
            "MCP-FUTEX-MARKERS[{label}]: PASS count={ov_futex_count} markers={}",
            found_markers.join(",")
        );
    } else {
        println!("MCP-FUTEX-MARKERS[{label}]: count=0 markers=");
    }
    if args.require_futex {
        if ov_futex_count == 0 {
            bail!("expected futex contention but overview futex count is zero");
        }
        if found_markers.is_empty() {
            bail!("futex stacks contain none of the expected lock markers");
        }
    }
    if args.require_jfr {
        println!(
            "MCP-JFR[{label}]: PASS available={jfr_available} gc_count={gc_count} \
             gc_total_ms={gc_total_ms:.3} safepoint_count={sp_count} \
             safepoint_total_ms={sp_total_ms:.3}"
        );
    }

    // ---------------- SQL sanity ----------------
    let session_rows = scalar_u64(
        &mut mcp,
        &session_id,
        &format!("SELECT COUNT(*) AS n FROM sessions WHERE id = '{session_id}'"),
    )?;
    let cpu_rows = scalar_u64(
        &mut mcp,
        &session_id,
        &format!(
            "SELECT COUNT(*) AS n FROM folded_stacks \
             WHERE session_id = '{session_id}' AND kind = 'cpu'"
        ),
    )?;
    let futex_rows = scalar_u64(
        &mut mcp,
        &session_id,
        &format!(
            "SELECT COUNT(*) AS n FROM folded_stacks \
             WHERE session_id = '{session_id}' AND kind = 'futex'"
        ),
    )?;
    let jmh_cpu_rows = scalar_u64(
        &mut mcp,
        &session_id,
        &format!(
            "SELECT COUNT(*) AS n FROM folded_stacks \
             WHERE session_id = '{session_id}' AND kind = 'cpu' \
             AND stack_text LIKE '%JmhBench%'"
        ),
    )?;
    if session_rows != 1 || cpu_rows == 0 {
        bail!(
            "query_sql sanity failed: session_rows={session_rows} cpu_rows={cpu_rows} \
             futex_rows={futex_rows}"
        );
    }
    println!(
        "MCP-SQL[{label}]: PASS session_rows={session_rows} cpu_rows={cpu_rows} \
         futex_rows={futex_rows} jmh_cpu_rows={jmh_cpu_rows}"
    );

    // ---------------- optional session diff ----------------
    let mut diff_json = json!({});
    if let Some(baseline) = &args.diff_baseline {
        if baseline == &session_id {
            bail!("--diff-baseline equals the candidate session");
        }
        let mut diff_summary = Map::new();
        for kind in ["cpu", "futex"] {
            let diff = mcp.tool(
                "diff_sessions",
                json!({
                    "baseline_id": baseline,
                    "candidate_id": session_id,
                    "kind": kind,
                    "min_delta_pct": 1.0
                }),
            )?;
            let positive = diff["stacks"]["positive"]
                .as_array()
                .map(|rows| rows.len())
                .unwrap_or(0);
            let negative = diff["stacks"]["negative"]
                .as_array()
                .map(|rows| rows.len())
                .unwrap_or(0);
            let baseline_total = as_u64(&diff["stacks"]["baseline_total_samples"]);
            let candidate_total = as_u64(&diff["stacks"]["candidate_total_samples"]);
            let delta = as_f64(&diff["kpis"]["cpu_total_ms"]["delta"]);
            println!(
                "MCP-DIFF[{label}]: PASS kind={kind} baseline={baseline} \
                 candidate={session_id} positive_stacks={positive} \
                 negative_stacks={negative} baseline_samples={baseline_total} \
                 candidate_samples={candidate_total} cpu_total_ms_delta={delta:.3}"
            );
            if candidate_total == 0 {
                bail!("diff kind={kind} candidate has no samples");
            }
            if positive + negative == 0 {
                bail!("diff kind={kind} returned no differential stacks");
            }
            if let Some(required) = &args.require_diff {
                if required == kind && positive == 0 {
                    bail!("diff kind={kind} has no positive differential stacks");
                }
            }
            diff_summary.insert(kind.to_string(), diff);
        }
        diff_json = Value::Object(diff_summary);
    }

    // ---------------- structured output ----------------
    let result = json!({
        "label": args.label,
        "pid": args.pid,
        "socket": args.socket,
        "duration_sec": args.duration_sec,
        "enable_jfr": args.enable_jfr,
        "session_id": session_id,
        "initialize": init,
        "tools": names,
        "configure": configure,
        "capture": capture,
        "overview": overview,
        "cpu_stacks": cpu_stacks,
        "futex_stacks": futex_stacks,
        "expect": expect_summary,
        "futex_markers": found_markers,
        "sql": {
            "session_rows": session_rows,
            "cpu_rows": cpu_rows,
            "futex_rows": futex_rows,
            "jmh_cpu_rows": jmh_cpu_rows,
        },
        "diff": diff_json,
    });
    if let Some(path) = &args.out {
        let serialized = serde_json::to_vec_pretty(&result)?;
        std::fs::write(path, serialized)
            .with_context(|| format!("writing probe result to {}", path.display()))?;
    }
    println!(
        "MCP-PROBE[{label}]: PASS session={} out={}",
        result["session_id"].as_str().unwrap_or(""),
        args.out
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "<stdout-only>".to_string())
    );
    Ok(())
}
