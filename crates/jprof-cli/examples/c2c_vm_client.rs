//! `jprof c2c` verifier used by `scripts/c2c-vm-gate.sh`.
//!
//! It drives the real daemon + MCP stdio path:
//!   * starts the native false-sharing benchmark (or uses `--pid`),
//!   * starts `jprof daemon` and `jprof mcp`,
//!   * checks tools/list exposes the two c2c tools,
//!   * calls `capture_c2c`, `get_c2c_hotspots` and `get_overview`,
//!   * re-attaches a second capture to the existing session,
//!   * runs two `capture_c2c repeat=2` sessions and diffs them to exercise the
//!     repeated-c2c comparison (`c2c.repeat.comparable` + warnings),
//!   * exercises the `jprof c2c --repeat 2` CLI,
//!   * optionally verifies the Phase-4 PMU auto-trigger is skipped with an
//!     explicit reason,
//!   * with `--require-hitm`, asserts a real local/remote HITM (bare metal;
//!     the TCG VM gate expects the graceful `available:false` path instead).
//!
//! Usage:
//!   c2c_vm_client --db /work/c2c.db --jprof /opt/jprof/jprof \
//!       --socket /work/c2c.sock --bench /opt/jprof/false-sharing-bench \
//!       --daemon-log /work/c2c-daemon.log [--skip-window]
//!
//! Build:
//!   cargo build -p jprof-cli --example c2c_vm_client

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

use jprof_common::{c2c_config_json, load_c2c_hotspots, open_db};

/// Validate the shape of a `repeat` block and return the completed run count.
fn check_repeat_shape(repeat: &Value, requested: u64, available: bool, label: &str) -> Result<u64> {
    if repeat["requested"].as_u64() != Some(requested) {
        bail!("{label}: repeat.requested is not {requested}: {repeat}");
    }
    let completed = repeat["completed"]
        .as_u64()
        .with_context(|| format!("{label}: repeat.completed missing: {repeat}"))?;
    let per_run = repeat["per_run"]
        .as_array()
        .with_context(|| format!("{label}: repeat.per_run is not an array: {repeat}"))?;
    if per_run.len() as u64 != completed {
        bail!(
            "{label}: repeat.per_run has {} entries but completed={completed}",
            per_run.len()
        );
    }
    if !repeat["totals"]["hitm_per_sec"].is_number() {
        bail!("{label}: repeat.totals.hitm_per_sec is not a number: {repeat}");
    }
    if !repeat["run_rate_stats"]["median_per_sec"].is_number() {
        bail!("{label}: repeat.run_rate_stats.median_per_sec is not a number: {repeat}");
    }
    if !repeat["groups"].is_array() {
        bail!("{label}: repeat.groups is not an array: {repeat}");
    }
    if available && completed != requested {
        bail!("{label}: available capture completed {completed}/{requested} runs");
    }
    if !available && completed != 0 {
        bail!("{label}: unavailable capture completed {completed} runs");
    }
    Ok(completed)
}

struct Args {
    db: PathBuf,
    jprof: PathBuf,
    socket: PathBuf,
    bench: PathBuf,
    daemon_log: PathBuf,
    pid: Option<u32>,
    skip_window: bool,
    require_hitm: bool,
}

fn parse_args() -> Result<Args> {
    let mut db = None;
    let mut jprof = None;
    let mut socket = None;
    let mut bench = None;
    let mut daemon_log = None;
    let mut pid = None;
    let mut skip_window = false;
    let mut require_hitm = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = |flag: &str| -> Result<String> {
            args.next()
                .with_context(|| format!("missing value for {flag}"))
        };
        match arg.as_str() {
            "--db" => db = Some(PathBuf::from(value("--db")?)),
            "--jprof" => jprof = Some(PathBuf::from(value("--jprof")?)),
            "--socket" => socket = Some(PathBuf::from(value("--socket")?)),
            "--bench" => bench = Some(PathBuf::from(value("--bench")?)),
            "--daemon-log" => daemon_log = Some(PathBuf::from(value("--daemon-log")?)),
            "--pid" => {
                pid = Some(value("--pid")?.parse::<u32>().context("parsing --pid")?);
            }
            "--skip-window" => skip_window = true,
            "--require-hitm" => require_hitm = true,
            other => bail!("unknown argument {other}"),
        }
    }
    Ok(Args {
        db: db.context("--db is required")?,
        jprof: jprof.context("--jprof is required")?,
        socket: socket.context("--socket is required")?,
        bench: bench.context("--bench is required")?,
        daemon_log: daemon_log.context("--daemon-log is required")?,
        pid,
        skip_window,
        require_hitm,
    })
}

fn main() {
    if let Err(err) = run() {
        eprintln!("C2C-CLIENT: FAIL: {err:#}");
        std::process::exit(1);
    }
}

struct Guard {
    child: Option<Child>,
}

impl Guard {
    fn spawn(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn id(&self) -> u32 {
        self.child.as_ref().map(|child| child.id()).unwrap_or(0)
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn run() -> Result<()> {
    let args = parse_args()?;
    remove_if_exists(&args.db)?;
    let _ = std::fs::remove_file(&args.socket);

    let _bench = match args.pid {
        Some(pid) => {
            if !Path::new(&format!("/proc/{pid}")).exists() {
                bail!("--pid {pid} does not exist");
            }
            println!("C2C-BENCH-PID: {pid} (external)");
            None
        }
        None => {
            let log = std::fs::File::create(args.db.with_extension("bench.log"))
                .context("creating benchmark log")?;
            let err = log.try_clone()?;
            let child = Command::new(&args.bench)
                .arg("120")
                .stdin(Stdio::null())
                .stdout(log)
                .stderr(err)
                .spawn()
                .with_context(|| format!("spawning {}", args.bench.display()))?;
            let guard = Guard::spawn(child);
            println!("C2C-BENCH-PID: {}", guard.id());
            Some(guard)
        }
    };
    let bench_pid = _bench
        .as_ref()
        .map(|guard| guard.id())
        .or(args.pid)
        .context("no benchmark pid")?;
    std::thread::sleep(Duration::from_millis(800));

    let daemon_log = std::fs::File::create(&args.daemon_log).context("creating daemon log")?;
    let daemon_err = daemon_log.try_clone()?;
    let daemon = Command::new(&args.jprof)
        .arg("daemon")
        .arg("--socket")
        .arg(&args.socket)
        .arg("--db")
        .arg(&args.db)
        .stdin(Stdio::null())
        .stdout(daemon_log)
        .stderr(daemon_err)
        .spawn()
        .with_context(|| format!("spawning {} daemon", args.jprof.display()))?;
    let _daemon = Guard::spawn(daemon);
    wait_for_socket(&args.socket, Duration::from_secs(15))?;

    let mut mcp = Mcp::spawn(&args)?;
    let init = mcp.request(
        "initialize",
        json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "c2c-vm-client", "version": "1"}
        }),
    )?;
    if init["protocolVersion"] != "2024-11-05" {
        bail!("unexpected protocolVersion: {init}");
    }
    let tools = mcp.request("tools/list", json!({}))?;
    let names: Vec<&str> = tools["tools"]
        .as_array()
        .context("tools/list result is not an array")?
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
    println!("C2C-TOOLS-LIST: PASS tools={}", names.len());

    // ---------------- primary c2c capture ----------------
    // A single short window may legitimately contain no memory samples on a
    // busy bare-metal host.  The HITM requirement gets a couple of retries;
    // the VM/unavailable path is never retried because the reason is permanent.
    let attempts = if args.require_hitm { 3 } else { 1 };
    let mut capture = Value::Null;
    for attempt in 1..=attempts {
        capture = mcp.tool("capture_c2c", json!({"pid": bench_pid, "duration_sec": 2}))?;
        let got_hitm = capture["available"].as_bool() == Some(true)
            && capture["hotspot_count"].as_u64().unwrap_or(0) > 0;
        if !args.require_hitm || got_hitm {
            break;
        }
        eprintln!(
            "C2C-RETRY: attempt {attempt}/{attempts} produced no HITM: {}",
            capture["reason"].as_str().unwrap_or("<no reason>")
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    let session_id = capture["session_id"]
        .as_str()
        .context("capture_c2c did not return session_id")?
        .to_string();
    let available = capture["available"]
        .as_bool()
        .context("capture_c2c did not return a boolean available")?;
    let reason = capture["reason"]
        .as_str()
        .context("capture_c2c did not return a reason")?
        .to_string();
    if reason.trim().len() < 20 {
        bail!("capture_c2c reason is not concrete: {reason:?}");
    }
    if capture["vendor"].as_str().unwrap_or("").is_empty() {
        bail!("capture_c2c did not report a CPU vendor: {capture}");
    }
    if capture["virtualization"].as_str().unwrap_or("").is_empty() {
        bail!("capture_c2c did not report virtualization: {capture}");
    }
    let hotspot_count = capture["hotspot_count"]
        .as_u64()
        .context("capture_c2c did not return hotspot_count")?;
    println!(
        "C2C-CAPTURE: PASS session={session_id} available={available} \
         hotspot_count={hotspot_count} reason={reason}"
    );

    let persisted = load_c2c_hotspots(&open_db(&args.db)?, &session_id, 200)?;
    if persisted.len() != hotspot_count as usize {
        bail!(
            "c2c_hotspots persisted {} rows but capture_c2c returned {}",
            persisted.len(),
            hotspot_count
        );
    }
    let config = c2c_config_json(&open_db(&args.db)?, &session_id)?
        .context("sessions.config_json has no c2c object")?;
    if config["available"].as_bool() != Some(available) {
        bail!("stored c2c availability {config} disagrees with capture result {available}");
    }

    if args.require_hitm {
        if !available {
            bail!("--require-hitm set but perf c2c is unavailable: {reason}");
        }
        if hotspot_count == 0 {
            bail!("--require-hitm set but no c2c hotspots were captured: {reason}");
        }
        let interesting = persisted
            .iter()
            .find(|row| row.cacheline != 0 && (row.local_hitm > 0 || row.remote_hitm > 0));
        let Some(row) = interesting else {
            bail!("--require-hitm set but no row has a non-zero HITM at a real cacheline");
        };
        if row.symbol.as_deref().unwrap_or("").is_empty() {
            bail!("HITM hotspot has no symbol attribution: {row:?}");
        }
        println!(
            "C2C-HITM: PASS cacheline=0x{:x} pid={:?} tid={:?} symbol={:?} \
             local_hitm={} remote_hitm={}",
            row.cacheline, row.pid, row.tid, row.symbol, row.local_hitm, row.remote_hitm
        );
    } else {
        if available {
            bail!(
                "TCG/VM gate expected available:false (set --require-hitm on bare metal), \
                 got available:true: {reason}"
            );
        }
        if hotspot_count != 0 || !persisted.is_empty() {
            bail!("unavailable c2c capture fabricated {hotspot_count} hotspot rows");
        }
        println!("C2C-UNAVAILABLE: PASS reason={reason}");
    }

    // ---------------- get_c2c_hotspots ----------------
    let hotspots = mcp.tool(
        "get_c2c_hotspots",
        json!({"session_id": session_id, "limit": 10}),
    )?;
    if hotspots["available"].as_bool() != Some(available) {
        bail!("get_c2c_hotspots availability mismatch: {hotspots}");
    }
    if hotspots["reason"].as_str() != Some(reason.as_str()) {
        bail!("get_c2c_hotspots reason mismatch: {hotspots}");
    }
    if hotspots["count"].as_u64() != Some(hotspot_count) {
        bail!("get_c2c_hotspots count mismatch: {hotspots}");
    }
    if !hotspots["hotspots"].is_array() {
        bail!("get_c2c_hotspots did not return an array: {hotspots}");
    }
    println!("C2C-HOTSPOTS: PASS count={hotspot_count}");

    // ---------------- get_overview integration ----------------
    let overview = mcp.tool("get_overview", json!({"session_id": session_id}))?;
    if overview["c2c"]["captured"] != true {
        bail!("get_overview has no captured c2c block: {overview}");
    }
    if overview["c2c"]["available"].as_bool() != Some(available) {
        bail!("get_overview c2c availability mismatch: {overview}");
    }
    if overview["c2c"]["reason"].as_str() != Some(reason.as_str()) {
        bail!("get_overview c2c reason mismatch: {overview}");
    }
    if overview["c2c"]["hotspot_count"].as_u64() != Some(hotspot_count) {
        bail!("get_overview c2c hotspot_count mismatch: {overview}");
    }
    println!("C2C-OVERVIEW: PASS hotspot_count={hotspot_count}");

    // ---------------- attach to an existing session ----------------
    let attached = mcp.tool(
        "capture_c2c",
        json!({"session_id": session_id, "pid": bench_pid, "duration_sec": 1}),
    )?;
    if attached["session_id"].as_str() != Some(session_id.as_str()) {
        bail!("capture_c2c did not attach to the existing session: {attached}");
    }
    if attached["created_session"].as_bool() != Some(false) {
        bail!("capture_c2c unexpectedly created a new session: {attached}");
    }
    println!("C2C-ATTACH: PASS session={session_id}");

    // ---------------- CLI ----------------
    let cli = Command::new(&args.jprof)
        .arg("c2c")
        .arg("--pid")
        .arg(bench_pid.to_string())
        .arg("--duration")
        .arg("1")
        .arg("--repeat")
        .arg("2")
        .arg("--db")
        .arg(&args.db)
        .arg("--json")
        .output()
        .with_context(|| format!("running {} c2c", args.jprof.display()))?;
    if !cli.status.success() {
        bail!(
            "jprof c2c CLI failed ({}): {}",
            cli.status,
            String::from_utf8_lossy(&cli.stderr)
        );
    }
    let cli_json: Value = serde_json::from_slice(&cli.stdout).with_context(|| {
        format!(
            "parsing jprof c2c JSON: {}",
            String::from_utf8_lossy(&cli.stdout)
        )
    })?;
    if cli_json["available"].as_bool() != Some(available) {
        bail!("CLI available mismatch: {cli_json}");
    }
    if cli_json["reason"].as_str().unwrap_or("").trim().len() < 20 {
        bail!("CLI reason is not concrete: {cli_json}");
    }
    if cli_json["session_id"].as_str().is_none() {
        bail!("CLI did not return a session id: {cli_json}");
    }
    let cli_repeat = cli_json
        .get("repeat")
        .context("CLI repeat=2 returned no repeat block")?;
    let cli_completed = check_repeat_shape(cli_repeat, 2, available, "CLI")?;
    println!(
        "C2C-CLI: PASS session={} available={} hotspot_count={} repeat={cli_completed}/2",
        cli_json["session_id"].as_str().unwrap_or("<missing>"),
        cli_json["available"],
        cli_json["hotspot_count"]
    );

    // ---------------- repeated capture + diff evidence ----------------
    // The repeat block is the statistical-strength path: two runs per capture,
    // two captures, then a diff.  TCG keeps the graceful shape (0 completed
    // runs, explicit reason); bare metal must complete them and the diff must
    // mark the pair comparable.
    let mut repeat_sessions = Vec::new();
    let mut repeat_completed = Vec::new();
    for index in 0..2 {
        let repeated = mcp.tool(
            "capture_c2c",
            json!({"pid": bench_pid, "duration_sec": 1, "repeat": 2}),
        )?;
        let session = repeated["session_id"]
            .as_str()
            .with_context(|| format!("repeat capture {index} returned no session id: {repeated}"))?
            .to_string();
        let repeat = repeated.get("repeat").with_context(|| {
            format!("capture_c2c repeat=2 returned no repeat block: {repeated}")
        })?;
        let completed =
            check_repeat_shape(repeat, 2, available, &format!("MCP repeat capture {index}"))?;
        println!("C2C-REPEAT: PASS session={session} completed={completed}/2");
        repeat_sessions.push(session);
        repeat_completed.push(completed);
    }

    let repeated_hotspots = mcp.tool(
        "get_c2c_hotspots",
        json!({"session_id": repeat_sessions[0].clone(), "limit": 5}),
    )?;
    if repeated_hotspots["repeat"]["requested"].as_u64() != Some(2) {
        bail!("get_c2c_hotspots did not surface the repeat summary: {repeated_hotspots}");
    }
    println!("C2C-REPEAT-HOTSPOTS: PASS");

    let repeat_diff = mcp.tool(
        "diff_sessions",
        json!({
            "baseline_id": repeat_sessions[0].clone(),
            "candidate_id": repeat_sessions[1].clone(),
        }),
    )?;
    let diff_repeat = &repeat_diff["c2c"]["repeat"];
    let expected_comparable = repeat_completed.iter().all(|completed| *completed >= 2);
    if diff_repeat["comparable"].as_bool() != Some(expected_comparable) {
        bail!("diff c2c.repeat.comparable should be {expected_comparable}: {repeat_diff}");
    }
    if !diff_repeat["transitions"].is_array() {
        bail!("diff c2c.repeat has no transitions array: {repeat_diff}");
    }
    let codes: Vec<&str> = repeat_diff["warnings"]
        .as_array()
        .map(|warnings| {
            warnings
                .iter()
                .filter_map(|warning| warning["code"].as_str())
                .collect()
        })
        .unwrap_or_default();
    if !expected_comparable && !codes.contains(&"c2c_repeat_insufficient") {
        bail!("diff did not warn about insufficient repeat evidence: {codes:?}");
    }
    println!("C2C-REPEAT-DIFF: PASS comparable={expected_comparable} warnings={codes:?}");

    // ---------------- PMU auto-trigger skip path ----------------
    if !args.skip_window {
        mcp.tool("configure_probes", json!({"pid": bench_pid}))?;
        let window = mcp.tool(
            "capture_window",
            json!({
                "duration_sec": 2,
                "auto_c2c": true,
                "c2c_ipc_max": 1.0,
                "c2c_llc_misses_per_instruction_min": 0.02
            }),
        )?;
        let window_session = window["session_id"]
            .as_str()
            .context("capture_window did not return a session id")?;
        let auto = &window["c2c_auto"];
        if auto["enabled"] != true {
            bail!("capture_window ignored auto_c2c: {window}");
        }
        if auto["triggered"] != false {
            bail!("Phase 4 PMU data is absent, so auto_c2c must not trigger: {window}");
        }
        let auto_reason = auto["reason"].as_str().unwrap_or("");
        if !auto_reason.contains("PMU")
            && !auto_reason.contains("pmu_windows")
            && !auto_reason.contains("thresholds")
        {
            bail!("auto_c2c skip reason is not explicit: {auto_reason:?}");
        }
        let skipped = mcp.tool("get_c2c_hotspots", json!({"session_id": window_session}))?;
        if skipped["captured"] != true
            || skipped["count"] != 0
            || skipped["available"] != Value::Null
        {
            bail!("auto-skip c2c should be captured with 0 rows and null availability: {skipped}");
        }
        println!("C2C-AUTO-SKIP: PASS reason={auto_reason}");
    }

    println!("C2C-CLIENT: PASS");
    Ok(())
}

fn remove_if_exists(path: &Path) -> Result<()> {
    for suffix in ["", "-wal", "-shm"] {
        let candidate = PathBuf::from(format!("{}{suffix}", path.display()));
        if candidate.exists() {
            std::fs::remove_file(&candidate)
                .with_context(|| format!("removing {}", candidate.display()))?;
        }
    }
    Ok(())
}

fn wait_for_socket(path: &Path, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if path.exists() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    bail!("daemon socket {} did not appear", path.display())
}

struct Mcp {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl Mcp {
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
        let stdin = child.stdin.take().context("MCP stdin missing")?;
        let stdout = BufReader::new(child.stdout.take().context("MCP stdout missing")?);
        Ok(Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        })
    }

    fn request(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        let request = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let line = serde_json::to_string(&request)?;
        self.stdin
            .write_all(line.as_bytes())
            .and_then(|_| self.stdin.write_all(b"\n"))
            .and_then(|_| self.stdin.flush())
            .with_context(|| format!("writing MCP {method}"))?;
        let mut response = String::new();
        let read = self
            .stdout
            .read_line(&mut response)
            .with_context(|| format!("reading MCP {method} response"))?;
        if read == 0 {
            bail!("jprof mcp exited before responding to {method}");
        }
        let value: Value = serde_json::from_str(&response)
            .with_context(|| format!("parsing MCP {method} response: {response}"))?;
        if let Some(error) = value.get("error") {
            bail!("MCP {method} error: {error}");
        }
        Ok(value["result"].clone())
    }

    fn tool(&mut self, name: &str, arguments: Value) -> Result<Value> {
        let result = self.request("tools/call", json!({"name": name, "arguments": arguments}))?;
        if result["isError"] == true {
            bail!(
                "tool {name} returned an error: {}",
                result["content"][0]["text"].as_str().unwrap_or("<no text>")
            );
        }
        let text = result["content"][0]["text"]
            .as_str()
            .with_context(|| format!("tool {name} response has no text content"))?;
        serde_json::from_str(text)
            .with_context(|| format!("tool {name} payload is not JSON: {text}"))
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
