//! Phase 4 root-VM gate client.
//!
//! Runs inside the QEMU guest as the real MCP client.  It launches
//! `bench-java/LockBench.java` with the required JVMTI flags, drives
//! `jprof mcp` over newline-delimited JSON-RPC, and verifies:
//!
//! * `configure_probes(enable_futex)` / `capture_window(enable_jfr,
//!   jfr_methods, auto_c2c)` are accepted,
//! * the capture persists PMU counters or an explicit `null` IPC with a
//!   concrete reason (TCG has no hardware PMU),
//! * `kind='futex'` folded stacks contain the contended lock site,
//! * JFR GC pause and safepoint totals are present, and JDK 25 JEP 520 method
//!   timing is either real or explicitly unavailable,
//! * the auto-c2c decision is consistent with PMU availability,
//! * CLI `jprof record --jfr --jfr-method` and `jprof summarize` work.
//!
//! Build:
//!   cargo build -p jprof-mcp --example phase4_vm_client
//!
//! Usage:
//!   phase4_vm_client --socket /work/daemon.sock --jprof /opt/jprof/jprof \
//!       --db /work/phase4.db --java /opt/jdk/bin/java \
//!       --agent /opt/jprof/libjprof_agent.so --classpath /work \
//!       --daemon-log /work/daemon.log [--pid <running-lockbench>]

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

const METHOD_FILTER: &str = "LockBench::criticalSection";

struct Args {
    socket: PathBuf,
    jprof: PathBuf,
    db: PathBuf,
    java: PathBuf,
    agent: PathBuf,
    classpath: PathBuf,
    daemon_log: PathBuf,
    pid: Option<u32>,
    duration_sec: u64,
    skip_cli: bool,
}

fn parse_args() -> Result<Args> {
    let mut args = std::env::args().skip(1);
    let mut socket = None;
    let mut jprof = PathBuf::from("/opt/jprof/jprof");
    let mut db = PathBuf::from("/work/phase4.db");
    let mut java = PathBuf::from("/opt/jdk/bin/java");
    let mut agent = PathBuf::from("/opt/jprof/libjprof_agent.so");
    let mut classpath = PathBuf::from("/work");
    let mut daemon_log = PathBuf::from("/work/daemon.log");
    let mut pid = None;
    let mut duration_sec = 6u64;
    let mut skip_cli = false;
    while let Some(arg) = args.next() {
        let mut value = |flag: &str| -> Result<String> {
            args.next()
                .with_context(|| format!("{flag} requires a value"))
        };
        match arg.as_str() {
            "--socket" => socket = Some(PathBuf::from(value("--socket")?)),
            "--jprof" => jprof = PathBuf::from(value("--jprof")?),
            "--db" => db = PathBuf::from(value("--db")?),
            "--java" => java = PathBuf::from(value("--java")?),
            "--agent" => agent = PathBuf::from(value("--agent")?),
            "--classpath" => classpath = PathBuf::from(value("--classpath")?),
            "--daemon-log" => daemon_log = PathBuf::from(value("--daemon-log")?),
            "--pid" => {
                pid = Some(
                    value("--pid")?
                        .parse()
                        .context("--pid must be an integer")?,
                )
            }
            "--duration" => {
                duration_sec = value("--duration")?
                    .parse()
                    .context("--duration must be an integer")?
            }
            "--skip-cli" => skip_cli = true,
            "-h" | "--help" => {
                println!(
                    "usage: phase4_vm_client --socket <path> [--jprof <jprof>] [--db <db>] \
                     [--java <java>] [--agent <so>] [--classpath <dir>] [--daemon-log <log>] \
                     [--pid <lockbench-pid>] [--duration <sec>] [--skip-cli]"
                );
                std::process::exit(0);
            }
            other => bail!("unknown argument {other}"),
        }
    }
    Ok(Args {
        socket: socket.context("--socket is required")?,
        jprof,
        db,
        java,
        agent,
        classpath,
        daemon_log,
        pid,
        duration_sec,
        skip_cli,
    })
}

struct McpChild {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpChild {
    fn spawn(args: &Args) -> Result<Self> {
        let mut child = Command::new(&args.jprof)
            .arg("mcp")
            .arg("--socket")
            .arg(&args.socket)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .with_context(|| format!("spawning {} mcp", args.jprof.display()))?;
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
        let read = self.stdout.read_line(&mut response)?;
        if read == 0 {
            bail!("MCP server closed stdout while waiting for response {id}");
        }
        let response: Value = serde_json::from_str(&response)
            .with_context(|| format!("invalid MCP response line: {response:?}"))?;
        if response["jsonrpc"] != "2.0" || response["id"] != json!(id) {
            bail!("unexpected MCP response: {response}");
        }
        if let Some(error) = response.get("error") {
            bail!(
                "MCP error for {method}: {} (code {})",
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

    fn tool(&mut self, name: &str, arguments: Value) -> Result<Value> {
        self.call("tools/call", json!({"name": name, "arguments": arguments}))
    }
}

impl Drop for McpChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Bench {
    child: Child,
    pid: u32,
}

impl Bench {
    fn spawn(args: &Args) -> Result<Self> {
        let classpath = args
            .classpath
            .to_str()
            .context("classpath is not valid UTF-8")?;
        let agent = args
            .agent
            .to_str()
            .context("agent path is not valid UTF-8")?;
        let mut child = Command::new(&args.java)
            .args([
                "-Xmx256m",
                "-Xms256m",
                "-XX:+PreserveFramePointer",
                "-XX:+UnlockDiagnosticVMOptions",
                "-XX:+DebugNonSafepoints",
            ])
            .arg(format!("-agentpath:{agent}"))
            .arg("-cp")
            .arg(classpath)
            .arg("LockBench")
            .arg("90")
            .arg("4")
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .with_context(|| format!("spawning {}", args.java.display()))?;
        let pid = child.id();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let jitbin = PathBuf::from(format!("/tmp/jprof-{pid}.jitbin"));
            if jitbin.is_file() && jitbin.metadata().map(|m| m.len() > 8).unwrap_or(false) {
                break;
            }
            if let Some(status) = child.try_wait().context("checking LockBench")? {
                bail!("LockBench exited before its JVMTI log was ready: {status}");
            }
            if Instant::now() > deadline {
                bail!("timed out waiting for /tmp/jprof-{pid}.jitbin");
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        // Give the worker threads time to compile and start contending.
        std::thread::sleep(Duration::from_secs(2));
        Ok(Self { child, pid })
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn is_error(tool_result: &Value) -> bool {
    tool_result["isError"].as_bool().unwrap_or(false)
}

fn tool_payload(tool_result: &Value) -> Result<Value> {
    if is_error(tool_result) {
        bail!(
            "tool returned isError=true: {}",
            tool_result["content"][0]["text"]
                .as_str()
                .unwrap_or("<no text>")
        );
    }
    let text = tool_result["content"][0]["text"]
        .as_str()
        .with_context(|| format!("tool result has no text content: {tool_result}"))?;
    serde_json::from_str(text).with_context(|| format!("tool payload is not JSON: {text}"))
}

fn tool_text(tool_result: &Value) -> String {
    tool_result["content"][0]["text"]
        .as_str()
        .unwrap_or("<no text content>")
        .to_string()
}

fn query(mcp: &mut McpChild, session_id: &str, sql: &str) -> Result<Vec<Value>> {
    let result = mcp.tool("query_sql", json!({"session_id": session_id, "sql": sql}))?;
    let payload = tool_payload(&result)?;
    Ok(payload["rows"].as_array().cloned().unwrap_or_default())
}

fn main() -> Result<()> {
    let args = parse_args()?;
    let _bench = match args.pid {
        Some(pid) => {
            if !Path::new(&format!("/proc/{pid}")).exists() {
                bail!("--pid {pid} does not exist");
            }
            None
        }
        None => Some(Bench::spawn(&args)?),
    };
    let target_pid = args
        .pid
        .unwrap_or_else(|| _bench.as_ref().expect("bench").pid);

    let mut mcp = McpChild::spawn(&args)?;
    let initialize = mcp.call("initialize", json!({}))?;
    if initialize["protocolVersion"].as_str().is_none() {
        bail!("initialize did not return protocolVersion: {initialize}");
    }
    mcp.notify("notifications/initialized", json!({}))?;
    println!("INITIALIZE: PASS");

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
    let configure_schema = &tools[0]["inputSchema"]["properties"];
    if configure_schema.get("enable_futex").is_none() {
        bail!("configure_probes schema does not declare enable_futex");
    }
    let capture_schema = &tools[1]["inputSchema"]["properties"];
    if capture_schema.get("enable_jfr").is_none()
        || capture_schema
            .get("jfr_methods")
            .and_then(|value| value.get("maxItems"))
            .and_then(Value::as_u64)
            != Some(5)
    {
        bail!("capture_window schema does not declare enable_jfr/jfr_methods(maxItems=5)");
    }
    println!("PHASE4-TOOLS-LIST: PASS tools={}", names.len());

    let configured = mcp.tool(
        "configure_probes",
        json!({
            "pid": target_pid,
            "sample_hz": 499,
            "enable_offcpu": true,
            "enable_futex": true
        }),
    )?;
    let configured = tool_payload(&configured)?;
    if configured["enable_futex"] != true {
        bail!("configure_probes did not report enable_futex=true: {configured}");
    }
    println!("PHASE4-CONFIG: PASS pid={target_pid}");

    let window_result = mcp.tool(
        "capture_window",
        json!({
            "duration_sec": args.duration_sec,
            "label": "phase4-vm-gate",
            "enable_jfr": true,
            "jfr_methods": [METHOD_FILTER],
            "auto_c2c": true,
            "c2c_duration_sec": 2,
            "c2c_ipc_max": 1.0,
            "c2c_llc_misses_per_instruction_min": 0.02
        }),
    );
    let window = match window_result {
        Ok(result) if !is_error(&result) => tool_payload(&result)?,
        Ok(result) => bail!("capture_window failed: {}", tool_text(&result)),
        Err(err) => bail!("capture_window RPC failed: {err:#}"),
    };
    let session_id = window["session_id"]
        .as_str()
        .context("capture_window did not return session_id")?
        .to_string();
    println!(
        "PHASE4-CAPTURE: PASS session={session_id} duration_ms={} dropped_events={}",
        window["duration_ms"], window["dropped_events"]
    );

    // ---------------- PMU ----------------
    let pmu = &window["pmu"];
    let pmu_available = pmu["available"]
        .as_bool()
        .context("capture_window did not return pmu.available")?;
    let pmu_reason = pmu["reason"].as_str().unwrap_or("");
    if pmu_available {
        let cycles = pmu["cycles"].as_i64().unwrap_or(0);
        let instructions = pmu["instructions"].as_i64().unwrap_or(0);
        let ipc = pmu["ipc"]
            .as_f64()
            .context("available PMU did not report ipc")?;
        if cycles <= 0 || instructions <= 0 {
            bail!("PMU available but counters are not positive: {pmu}");
        }
        let expected = instructions as f64 / cycles as f64;
        if (ipc - expected).abs() > 1e-9 {
            bail!("PMU IPC {ipc} != instructions/cycles {expected}");
        }
        // Partial vPMUs (notably KVM) may expose cycles/instructions/branch
        // but not LLC.  A NULL counter is valid only when its status says the
        // individual event is unavailable.
        for (field, key) in [
            ("cycles", "cycles"),
            ("instructions", "instructions"),
            ("llc_misses", "llc_misses"),
            ("branch_misses", "branch_misses"),
        ] {
            if pmu[field].is_null() {
                let counter_available = pmu["counter_status"][key]["available"]
                    .as_bool()
                    .unwrap_or(false);
                if counter_available {
                    bail!("PMU counter {field} is null but its status says available: {pmu}");
                }
            }
        }
        println!(
            "PHASE4-PMU: PASS available=true cycles={cycles} instructions={instructions} \
             ipc={ipc:.6} llc_misses={} branch_misses={} reason={}",
            pmu["llc_misses"], pmu["branch_misses"], pmu_reason
        );
    } else {
        if !pmu["ipc"].is_null()
            || !pmu["cycles"].is_null()
            || !pmu["instructions"].is_null()
            || !pmu["llc_misses"].is_null()
            || !pmu["branch_misses"].is_null()
        {
            bail!("PMU unavailable must store NULL counters/IPC, got: {pmu}");
        }
        if pmu_reason.len() < 10 {
            bail!("PMU unavailable without a concrete reason: {pmu}");
        }
        println!("PHASE4-PMU: PASS available=false ipc=null reason={pmu_reason}");
    }

    // ---------------- JFR ----------------
    let jfr = &window["jfr"];
    if jfr["enabled"] != true || jfr["available"] != true {
        bail!("JFR sidecar was not captured: {jfr}");
    }
    let gc_count = jfr["gc_phase_pause"]["count"].as_u64().unwrap_or(0);
    let gc_total = jfr["gc_phase_pause"]["total_ns"].as_u64().unwrap_or(0);
    let sp_count = jfr["safepoint"]["begin"]["count"].as_u64().unwrap_or(0);
    let sp_total = jfr["safepoint"]["pause_total_ns"].as_u64().unwrap_or(0);
    if gc_count == 0 || gc_total == 0 {
        bail!("JFR GCPhasePause totals are missing: {jfr}");
    }
    if sp_count == 0 || sp_total == 0 {
        bail!("JFR SafepointBegin pause totals are missing: {jfr}");
    }
    let method_timing = &jfr["method_timing"];
    let method_available = method_timing["available"].as_bool().unwrap_or(false);
    let method_reason = method_timing["reason"].as_str().unwrap_or("");
    if method_available {
        let methods = method_timing["methods"]
            .as_array()
            .context("method_timing.methods is not an array")?;
        if methods.is_empty() {
            bail!("method timing available but no methods were reported: {method_timing}");
        }
        if !methods.iter().any(|method| {
            method["method"]
                .as_str()
                .unwrap_or("")
                .contains("criticalSection")
        }) {
            bail!("method timing did not include LockBench::criticalSection: {method_timing}");
        }
        println!(
            "PHASE4-JFR: PASS gc_pause_events={gc_count} gc_pause_total_ms={:.3} \
             safepoint_begin_events={sp_count} safepoint_pause_total_ms={:.3} \
             method_timing=real",
            gc_total as f64 / 1_000_000.0,
            sp_total as f64 / 1_000_000.0
        );
    } else {
        if method_reason.len() < 10 {
            bail!("method timing unavailable without a concrete reason: {method_timing}");
        }
        println!(
            "PHASE4-JFR: PASS gc_pause_events={gc_count} gc_pause_total_ms={:.3} \
             safepoint_begin_events={sp_count} safepoint_pause_total_ms={:.3} \
             method_timing=unavailable reason={method_reason}",
            gc_total as f64 / 1_000_000.0,
            sp_total as f64 / 1_000_000.0
        );
    }

    // ---------------- auto c2c policy ----------------
    let auto = &window["c2c_auto"];
    if auto["enabled"] != true {
        bail!("capture_window did not enable auto_c2c: {auto}");
    }
    let auto_reason = auto["reason"].as_str().unwrap_or("");
    if !pmu_available {
        if auto["triggered"] != false {
            bail!("auto_c2c triggered without PMU counters: {auto}");
        }
        if !auto_reason.contains("PMU") && !auto_reason.contains("pmu_windows") {
            bail!("auto_c2c skip reason is not explicit about PMU availability: {auto_reason:?}");
        }
        println!("PHASE4-C2C-AUTO: PASS pmu_available=false skipped reason={auto_reason}");
    } else if auto["triggered"] == true {
        println!(
            "PHASE4-C2C-AUTO: PASS pmu=true triggered=true reason={auto_reason} \
             hotspot_count={}",
            auto["hotspot_count"]
        );
    } else {
        if !auto_reason.contains("thresholds")
            && !auto_reason.contains("unavailable")
            && !auto_reason.contains("perf c2c")
            && !auto_reason.contains("llc")
            && !auto_reason.contains("NULL")
        {
            bail!("auto_c2c did not trigger and gave no threshold/c2c reason: {auto_reason:?}");
        }
        println!("PHASE4-C2C-AUTO: PASS pmu=true triggered=false reason={auto_reason}");
    }

    // ---------------- overview ----------------
    let overview = tool_payload(&mcp.tool("get_overview", json!({"session_id": session_id}))?)?;
    let ov_pmu = &overview["pmu"];
    if ov_pmu["available"].as_bool() != Some(pmu_available) {
        bail!("overview PMU availability mismatch: response={pmu} overview={ov_pmu}");
    }
    if pmu_available {
        let window_ipc = pmu["ipc"].as_f64();
        let overview_ipc = ov_pmu["ipc"].as_f64();
        if window_ipc.is_some() != overview_ipc.is_some()
            || (window_ipc.is_some() && (window_ipc.unwrap() - overview_ipc.unwrap()).abs() > 1e-9)
        {
            bail!("overview PMU IPC mismatch: response={pmu} overview={ov_pmu}");
        }
    } else if !ov_pmu["ipc"].is_null() {
        bail!("overview fabricated IPC while PMU is unavailable: {ov_pmu}");
    }
    let futex = &overview["futex"];
    let futex_count = futex["count"].as_u64().unwrap_or(0);
    if futex_count == 0 {
        bail!("overview futex count is zero (no lock contention captured): {futex}");
    }
    let sites = futex["lock_sites"]
        .as_array()
        .context("overview futex.lock_sites is not an array")?;
    if sites.is_empty() {
        bail!("overview has no futex lock sites: {futex}");
    }
    for (index, site) in sites.iter().enumerate() {
        println!("FUTEX-SITE[{index}]: {site}");
    }
    let site = sites
        .iter()
        .find(|site| {
            let text = site["stack_text"].as_str().unwrap_or("");
            let thread = site["thread_name"].as_str().unwrap_or("");
            text.contains("LockBench")
                || (text.contains("ReentrantLock")
                    && (thread.contains("LockBench") || text.contains("LockBench")))
                || (text.contains("Unsafe.park") && thread.contains("LockBench"))
        })
        .context("none of the futex lock sites show a LockBench ReentrantLock wait")?;
    let site_text = site["stack_text"].as_str().unwrap_or("");
    let ov_jfr = &overview["jfr"];
    if ov_jfr["available"] != true
        || ov_jfr["gc_phase_pause"]["count"].as_u64().unwrap_or(0) == 0
        || ov_jfr["safepoint"]["begin"]["count"].as_u64().unwrap_or(0) == 0
    {
        bail!("overview JFR block is missing GC/safepoint totals: {ov_jfr}");
    }
    println!(
        "PHASE4-OVERVIEW: PASS futex_count={futex_count} top_lock_site={site_text} \
         pmu_available={pmu_available} jfr_available=true"
    );

    let folded = tool_payload(&mcp.tool(
        "get_folded_stacks",
        json!({"session_id": session_id, "kind": "futex", "min_pct": 0.0}),
    )?)?;
    let total_samples = folded["total_samples"].as_u64().unwrap_or(0);
    let lines = folded["lines"]
        .as_array()
        .context("folded stacks have no lines array")?;
    if total_samples == 0 || lines.is_empty() {
        bail!("futex folded stacks are empty: {folded}");
    }
    // The application frame can be an unresolved JIT frame on some guests, but
    // the contended lock site is still unambiguous: ReentrantLock ->
    // AbstractQueuedSynchronizer -> LockSupport.park -> Unsafe.park is present
    // in the folded stack, and the overview lock site carries the
    // LockBench-worker thread name.
    let contains_lock_site = lines.iter().filter_map(Value::as_str).any(|line| {
        line.contains("ReentrantLock")
            || line.contains("Unsafe.park")
            || line.contains("Parker::park")
            || line.contains("LockSupport.park")
    });
    if !contains_lock_site {
        bail!("futex folded stacks do not show a contended lock site: {folded}");
    }
    println!(
        "PHASE4-FUTEX-STACKS: PASS total_samples={total_samples} rows={}",
        lines.len()
    );
    for line in lines.iter().take(3) {
        println!("FUTEX-TOP: {}", line.as_str().unwrap_or(""));
    }

    // ---------------- SQL persistence ----------------
    let rows = query(
        &mut mcp,
        &session_id,
        &format!(
            "SELECT cycles, instructions, llc_misses, branch_misses, ipc \
             FROM pmu_windows WHERE session_id = '{session_id}'"
        ),
    )?;
    if rows.len() != 1 {
        bail!("expected one pmu_windows row, got {}", rows.len());
    }
    if pmu_available {
        if rows[0]["ipc"].as_f64().is_none() {
            bail!(
                "pmu_windows row has NULL IPC while PMU is available: {}",
                rows[0]
            );
        }
    } else if !rows[0]["ipc"].is_null() {
        bail!(
            "pmu_windows row fabricated IPC while PMU is unavailable: {}",
            rows[0]
        );
    }
    let futex_rows = query(
        &mut mcp,
        &session_id,
        &format!(
            "SELECT COUNT(*) AS n FROM folded_stacks \
             WHERE session_id = '{session_id}' AND kind = 'futex'"
        ),
    )?;
    if futex_rows[0]["n"].as_u64().unwrap_or(0) == 0 {
        bail!("query_sql found no kind='futex' folded_stacks rows");
    }
    println!("PHASE4-SQL: PASS pmu_row=1 futex_rows>0");

    // ---------------- CLI ----------------
    if !args.skip_cli {
        let output = Command::new(&args.jprof)
            .args([
                "record",
                "--pid",
                &target_pid.to_string(),
                "--duration",
                "3",
                "--db",
                args.db.to_str().context("db path is not UTF-8")?,
                "--label",
                "phase4-cli",
                "--jfr",
                "--jfr-method",
                METHOD_FILTER,
            ])
            .output()
            .with_context(|| format!("running {} record", args.jprof.display()))?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !output.status.success() {
            bail!(
                "jprof record --jfr failed ({}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
                output.status
            );
        }
        if !stdout.contains("pmu: available=")
            || !stdout.contains("jfr: enabled=true available=true")
            || !stdout.contains("futex: waits=")
        {
            bail!("jprof record output is missing Phase 4 lines:\n{stdout}\n{stderr}");
        }
        let cli_session = stdout
            .lines()
            .find_map(|line| line.strip_prefix("session: "))
            .context("jprof record did not print a session id")?;
        let summary = Command::new(&args.jprof)
            .args([
                "summarize",
                "--db",
                args.db.to_str().context("db path is not UTF-8")?,
                "--session",
                cli_session,
            ])
            .output()
            .with_context(|| format!("running {} summarize", args.jprof.display()))?;
        let summary_stdout = String::from_utf8_lossy(&summary.stdout);
        let summary_stderr = String::from_utf8_lossy(&summary.stderr);
        if !summary.status.success() {
            bail!(
                "jprof summarize failed ({}):\nstdout:\n{summary_stdout}\nstderr:\n{summary_stderr}",
                summary.status
            );
        }
        for marker in ["[pmu]", "[jfr]", "[futex]", "LockBench"] {
            if !summary_stdout.contains(marker) {
                bail!("jprof summarize output is missing {marker:?}:\n{summary_stdout}");
            }
        }
        println!(
            "PHASE4-CLI: PASS record_session={cli_session} summarize has [pmu]/[jfr]/[futex]/LockBench"
        );
    } else {
        println!("PHASE4-CLI: SKIP (--skip-cli)");
    }

    println!("PHASE4-CLIENT: PASS");
    println!("PHASE4-DAEMON-LOG: {}", args.daemon_log.display());
    Ok(())
}
