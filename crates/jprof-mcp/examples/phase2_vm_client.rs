//! Phase 2 root-VM gate client.
//!
//! Runs inside the QEMU guest as the *real* MCP client: it spawns
//! `jprof mcp --socket ...`, speaks newline-delimited JSON-RPC over its
//! stdin/stdout, exercises tools 1–5, kills the MCP process in the middle of a
//! capture, and then proves a fresh MCP client can still use the daemon.
//!
//! Build with:
//!   cargo build -p jprof-mcp --example phase2_vm_client
//!
//! Usage:
//!   phase2_vm_client --socket /work/daemon.sock --pid <bench-pid> \
//!                    [--jprof /opt/jprof/jprof] [--daemon-log /work/daemon.log]

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

struct Args {
    socket: PathBuf,
    pid: u32,
    jprof: PathBuf,
    daemon_log: PathBuf,
}

fn parse_args() -> Result<Args> {
    let mut args = std::env::args().skip(1);
    let mut socket = None;
    let mut pid = None;
    let mut jprof = PathBuf::from("/opt/jprof/jprof");
    let mut daemon_log = PathBuf::from("/work/daemon.log");
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => socket = Some(PathBuf::from(next_value(&mut args, "--socket")?)),
            "--pid" => {
                pid = Some(
                    next_value(&mut args, "--pid")?
                        .parse::<u32>()
                        .context("--pid must be an integer")?,
                )
            }
            "--jprof" => jprof = PathBuf::from(next_value(&mut args, "--jprof")?),
            "--daemon-log" => daemon_log = PathBuf::from(next_value(&mut args, "--daemon-log")?),
            "-h" | "--help" => {
                println!(
                    "usage: phase2_vm_client --socket <path> --pid <pid> \
                     [--jprof <jprof>] [--daemon-log <path>]"
                );
                std::process::exit(0);
            }
            other => bail!("unknown argument {other}"),
        }
    }
    Ok(Args {
        socket: socket.context("--socket is required")?,
        pid: pid.context("--pid is required")?,
        jprof,
        daemon_log,
    })
}

fn next_value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String> {
    args.next()
        .with_context(|| format!("{flag} requires a value"))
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

    fn send(&mut self, message: &Value) -> Result<u64> {
        let id = self.next_id;
        self.next_id += 1;
        let mut message = message.clone();
        message["id"] = json!(id);
        let line = serde_json::to_string(&message)?;
        self.stdin.write_all(line.as_bytes())?;
        self.stdin.write_all(b"\n")?;
        self.stdin.flush()?;
        Ok(id)
    }

    fn send_notification(&mut self, method: &str, params: Value) -> Result<()> {
        let message = json!({"jsonrpc": "2.0", "method": method, "params": params});
        let line = serde_json::to_string(&message)?;
        self.stdin.write_all(line.as_bytes())?;
        self.stdin.write_all(b"\n")?;
        self.stdin.flush()?;
        Ok(())
    }

    fn send_method(&mut self, method: &str, params: Value) -> Result<u64> {
        self.send(&json!({"jsonrpc": "2.0", "method": method, "params": params}))
    }

    fn read_response(&mut self, expected_id: u64) -> Result<Value> {
        let mut line = String::new();
        let read = self.stdout.read_line(&mut line)?;
        if read == 0 {
            bail!("MCP server closed stdout while waiting for response {expected_id}");
        }
        let response: Value = serde_json::from_str(&line)
            .with_context(|| format!("invalid MCP response line: {line:?}"))?;
        if response["jsonrpc"] != "2.0" {
            bail!("MCP response is not JSON-RPC 2.0: {response}");
        }
        if response["id"] != json!(expected_id) {
            bail!(
                "MCP response id mismatch: expected {expected_id}, got {}",
                response["id"]
            );
        }
        Ok(response)
    }

    fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.send_method(method, params)?;
        let response = self.read_response(id)?;
        if let Some(error) = response.get("error") {
            bail!(
                "MCP error for {method}: {} (code {})",
                error["message"],
                error["code"]
            );
        }
        Ok(response["result"].clone())
    }

    fn tool(&mut self, name: &str, arguments: Value) -> Result<Value> {
        self.call("tools/call", json!({"name": name, "arguments": arguments}))
    }

    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for McpChild {
    fn drop(&mut self) {
        self.kill();
    }
}

fn is_error(tool_result: &Value) -> bool {
    tool_result["isError"].as_bool().unwrap_or(false)
}

fn tool_text(tool_result: &Value) -> String {
    tool_result["content"][0]["text"]
        .as_str()
        .unwrap_or("<no text content>")
        .to_string()
}

fn tool_payload(tool_result: &Value) -> Result<Value> {
    let text = tool_result["content"][0]["text"]
        .as_str()
        .with_context(|| format!("tool result has no text content: {tool_result}"))?;
    serde_json::from_str(text).with_context(|| format!("tool payload is not JSON: {text}"))
}

fn log_count(path: &Path, needle: &str) -> usize {
    match std::fs::read_to_string(path) {
        Ok(text) => text.matches(needle).count(),
        Err(_) => 0,
    }
}

fn wait_for_log_count(path: &Path, needle: &str, want: usize, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        let count = log_count(path, needle);
        if count >= want {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!(
                "timed out waiting for {want} occurrences of {needle:?} in {} (saw {count})",
                path.display()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn wait_for_log_any(path: &Path, needles: &[&str], timeout: Duration) -> Result<String> {
    let deadline = Instant::now() + timeout;
    loop {
        for needle in needles {
            if log_count(path, needle) > 0 {
                return Ok((*needle).to_string());
            }
        }
        if Instant::now() >= deadline {
            bail!(
                "timed out waiting for any of {needles:?} in {}",
                path.display()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn check_names(tools: &Value) -> Result<()> {
    let names: Vec<&str> = tools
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
    Ok(())
}

fn names_len(tools: &Value) -> usize {
    tools.as_array().map_or(0, Vec::len)
}

fn run(args: &Args) -> Result<()> {
    let mut mcp = McpChild::spawn(args)?;

    // initialize
    let init = mcp.call(
        "initialize",
        json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "phase2-vm-client", "version": "1"}
        }),
    )?;
    if init["protocolVersion"] != "2024-11-05" {
        bail!("unexpected protocolVersion: {init}");
    }
    if !init["capabilities"]["tools"].is_object() {
        bail!("initialize did not advertise the tools capability: {init}");
    }
    println!(
        "INITIALIZE: PASS protocolVersion={}",
        init["protocolVersion"]
    );

    // notifications/initialized must not produce a response; tools/list is the
    // next message and must come back with its own id.
    mcp.send_notification("notifications/initialized", json!({}))?;
    let tools = mcp.call("tools/list", json!({}))?;
    check_names(&tools["tools"])?;
    println!("TOOLS-LIST: PASS tools={}", names_len(&tools["tools"]));

    // configure_probes: valid Phase 2 config.
    let configured = mcp.tool(
        "configure_probes",
        json!({
            "pid": args.pid,
            "sample_hz": 499,
            "enable_offcpu": true,
            "enable_uring": false,
            "enable_block_io": false,
            "uring_min_latency_us": 1000
        }),
    )?;
    if is_error(&configured) {
        bail!("configure_probes failed: {}", tool_text(&configured));
    }
    let configured = tool_payload(&configured)?;
    if configured["sample_hz"] != 499 {
        bail!("configure_probes echoed {configured}");
    }
    println!("CONFIGURE-PROBES: PASS");

    // Phase 3 makes the io_uring flags real; they are validated here and
    // attached by capture_window (not exercised by this Phase 2 gate).
    let uring = mcp.tool(
        "configure_probes",
        json!({"pid": args.pid, "enable_uring": true, "enable_block_io": true}),
    )?;
    if is_error(&uring) {
        bail!(
            "configure_probes rejected Phase 3 probes: {}",
            tool_text(&uring)
        );
    }
    let uring_payload = tool_payload(&uring)?;
    if uring_payload["enable_uring"] != true || uring_payload["enable_block_io"] != true {
        bail!("configure_probes did not echo Phase 3 flags: {uring_payload}");
    }
    // Reset to the Phase 1/2 configuration for the capture below.
    let reset = mcp.tool(
        "configure_probes",
        json!({"pid": args.pid, "enable_uring": false, "enable_block_io": false}),
    )?;
    if is_error(&reset) {
        bail!("resetting Phase 3 probes failed: {}", tool_text(&reset));
    }
    println!("PHASE3-FLAGS: PASS");

    // Real capture.
    let capture = mcp.tool(
        "capture_window",
        json!({"pid": args.pid, "duration_sec": 3, "label": "phase2-vm-gate"}),
    )?;
    if is_error(&capture) {
        bail!("capture_window failed: {}", tool_text(&capture));
    }
    let capture = tool_payload(&capture)?;
    let session_id = capture["session_id"]
        .as_str()
        .context("capture_window returned no session_id")?
        .to_string();
    if session_id.is_empty() {
        bail!("capture_window returned an empty session_id");
    }
    if capture["dropped_events"].as_i64().is_none() {
        bail!("capture_window did not report dropped_events: {capture}");
    }
    println!("SESSION-ID: {session_id}");
    println!(
        "CAPTURE: PASS duration_ms={} dropped_events={} cpu_samples={} psi_samples={}",
        capture["duration_ms"],
        capture["dropped_events"],
        capture["cpu_samples"],
        capture["psi_samples"]
    );

    // get_overview
    let overview = mcp.tool("get_overview", json!({"session_id": session_id}))?;
    if is_error(&overview) {
        bail!("get_overview failed: {}", tool_text(&overview));
    }
    let overview = tool_payload(&overview)?;
    let cpu_samples = overview["cpu"]["sample_count"]
        .as_i64()
        .context("overview has no cpu.sample_count")?;
    if cpu_samples <= 0 {
        bail!("overview reported no CPU samples: {overview}");
    }
    if overview["dropped_events"].as_i64().is_none() {
        bail!("overview has no dropped_events: {overview}");
    }
    if !overview["io_uring"]["p50_us"].is_null() || !overview["pmu"]["ipc"].is_null() {
        bail!("overview invented Phase 3/4 values: {overview}");
    }
    println!(
        "OVERVIEW: PASS cpu_samples={} off_cpu_ms={} dropped_events={}",
        cpu_samples, overview["off_cpu"]["total_ms"], overview["dropped_events"]
    );
    println!("DROPPED-EVENTS: {}", overview["dropped_events"]);

    // get_folded_stacks
    let folded = mcp.tool(
        "get_folded_stacks",
        json!({"session_id": session_id, "kind": "cpu", "min_pct": 0.5}),
    )?;
    if is_error(&folded) {
        bail!("get_folded_stacks failed: {}", tool_text(&folded));
    }
    let folded = tool_payload(&folded)?;
    let lines = folded["lines"]
        .as_array()
        .context("folded stacks response has no lines")?;
    if lines.is_empty() {
        bail!("get_folded_stacks returned no lines");
    }
    let joined = lines
        .iter()
        .map(|line| line.as_str().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    if !joined.contains("InlineBench") {
        bail!("folded stacks do not contain InlineBench frames:\n{joined}");
    }
    if !joined.contains("[inlined]") {
        bail!("folded stacks do not contain [inlined] frames:\n{joined}");
    }
    if !joined.contains(".java:") {
        bail!("folded stacks do not contain file:line annotations:\n{joined}");
    }
    println!(
        "FOLDED-STACKS: PASS lines={} total_samples={} pruned_pct={}",
        lines.len(),
        folded["total_samples"],
        folded["pruned_pct"]
    );

    // query_sql: success + table-valued PRAGMA.
    let sql = mcp.tool(
        "query_sql",
        json!({
            "session_id": session_id,
            "sql": format!(
                "SELECT COUNT(*) AS n FROM folded_stacks WHERE session_id = '{}'",
                session_id
            )
        }),
    )?;
    if is_error(&sql) {
        bail!("query_sql SELECT failed: {}", tool_text(&sql));
    }
    let sql = tool_payload(&sql)?;
    if sql["rows"][0]["n"].as_i64().unwrap_or(0) <= 0 {
        bail!("query_sql COUNT returned no rows: {sql}");
    }
    println!("QUERY-SQL: PASS rows={}", sql["row_count"]);

    let pragma = mcp.tool(
        "query_sql",
        json!({"session_id": session_id, "sql": "PRAGMA table_info(folded_stacks)"}),
    )?;
    if is_error(&pragma) {
        bail!("table-valued PRAGMA failed: {}", tool_text(&pragma));
    }
    println!("QUERY-SQL-PRAGMA: PASS");

    for (label, bad_sql) in [
        ("DROP-REJECTED", "DROP TABLE sessions"),
        ("INSERT-REJECTED", "INSERT INTO sessions VALUES (1)"),
        ("MULTI-STATEMENT-REJECTED", "SELECT 1; DROP TABLE sessions"),
    ] {
        let rejected = mcp.tool(
            "query_sql",
            json!({"session_id": session_id, "sql": bad_sql}),
        )?;
        if !is_error(&rejected) {
            bail!("{bad_sql} was not rejected: {rejected}");
        }
        println!("{label}: PASS");
    }

    // Mid-capture client disconnect: send a capture request, wait until the
    // daemon is really capturing, then SIGKILL the MCP client.
    let started_before = log_count(&args.daemon_log, "capture started");
    let detached_before = log_count(&args.daemon_log, "probes detached");
    mcp.send_method(
        "tools/call",
        json!({
            "name": "capture_window",
            "arguments": {"pid": args.pid, "duration_sec": 6, "label": "mid-capture-kill"}
        }),
    )?;
    wait_for_log_count(
        &args.daemon_log,
        "capture started",
        started_before + 1,
        Duration::from_secs(15),
    )?;
    std::thread::sleep(Duration::from_secs(3));
    println!("MID-CAPTURE: killing MCP client during a 6s window");
    mcp.kill();

    wait_for_log_count(
        &args.daemon_log,
        "client disconnected while capture active",
        1,
        Duration::from_secs(10),
    )?;
    wait_for_log_count(
        &args.daemon_log,
        "probes detached",
        detached_before + 1,
        Duration::from_secs(15),
    )?;
    if log_count(&args.daemon_log, "panicked") > 0 {
        bail!("daemon log contains a panic");
    }
    println!("MID-CAPTURE-DETACH: PASS");

    // The daemon tries to persist the samples collected before the disconnect.
    // Waiting for its log line also ensures the capture handler has finished
    // before the next assertion.
    let persistence = wait_for_log_any(
        &args.daemon_log,
        &[
            "persisted partial session",
            "could not persist partial session",
        ],
        Duration::from_secs(20),
    )?;
    if persistence.starts_with("persisted") {
        println!("PARTIAL-SESSION-PERSISTED: PASS");
    } else {
        println!("PARTIAL-SESSION-PERSISTED: WARN ({persistence})");
    }

    // A fresh MCP connection must work against the same daemon.
    let mut mcp2 = McpChild::spawn(args)?;
    let init2 = mcp2.call(
        "initialize",
        json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "phase2-vm-client-after-kill", "version": "1"}
        }),
    )?;
    if init2["protocolVersion"] != "2024-11-05" {
        bail!("second MCP initialize failed: {init2}");
    }
    let overview2 = mcp2.tool("get_overview", json!({"session_id": session_id}))?;
    if is_error(&overview2) {
        bail!(
            "daemon was not responsive after the mid-capture kill: {}",
            tool_text(&overview2)
        );
    }
    println!("DAEMON-RESPONSIVE: PASS");

    println!("PHASE2-CLIENT: PASS");
    Ok(())
}

fn main() {
    match parse_args().and_then(|args| run(&args)) {
        Ok(()) => {}
        Err(err) => {
            eprintln!("PHASE2-CLIENT: FAIL: {err:#}");
            std::process::exit(1);
        }
    }
}
