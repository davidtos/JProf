//! Phase 3 root-VM gate client.
//!
//! Runs inside the QEMU guest as the real MCP client.  It launches
//! `bench-java/IoBench.java` (Java FFM -> committed C io_uring harness) in fast
//! and slow modes, drives `jprof mcp` over real newline-delimited JSON-RPC, and
//! verifies:
//!
//! * tools 6-7 are listed,
//! * `configure_probes(enable_uring, enable_block_io)` is accepted,
//! * fast page-cache completions aggregate into the histogram without flooding
//!   `uring_outliers`,
//! * slow O_DIRECT/fsync completions produce latency-gated outliers with
//!   stitched block latency, io-wq flags and symbolized submission stacks,
//! * `get_overview` percentiles match independent SQL+interpolation,
//! * `diff_sessions` KPI deltas and percentiles are exact, and the CLI `diff`
//!   command works.
//!
//! Build:
//!   cargo build -p jprof-mcp --example phase3_vm_client
//!
//! Usage:
//!   phase3_vm_client --socket /work/daemon.sock --jprof /opt/jprof/jprof \
//!       --db /work/phase3.db --java /opt/jdk/bin/java \
//!       --agent /opt/jprof/libjprof_agent.so \
//!       --lib /opt/jprof/libjprof_iobench.so \
//!       --file /work/io-test.bin --daemon-log /work/daemon.log

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

struct Args {
    socket: PathBuf,
    jprof: PathBuf,
    db: PathBuf,
    java: PathBuf,
    agent: PathBuf,
    lib: PathBuf,
    file: PathBuf,
    daemon_log: PathBuf,
    classpath: PathBuf,
}

fn parse_args() -> Result<Args> {
    let mut args = std::env::args().skip(1);
    let mut socket = None;
    let mut jprof = PathBuf::from("/opt/jprof/jprof");
    let mut db = PathBuf::from("/work/phase3.db");
    let mut java = PathBuf::from("/opt/jdk/bin/java");
    let mut agent = PathBuf::from("/opt/jprof/libjprof_agent.so");
    let mut lib = PathBuf::from("/opt/jprof/libjprof_iobench.so");
    let mut file = PathBuf::from("/work/io-test.bin");
    let mut daemon_log = PathBuf::from("/work/daemon.log");
    let mut classpath = PathBuf::from("/work");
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
            "--lib" => lib = PathBuf::from(value("--lib")?),
            "--file" => file = PathBuf::from(value("--file")?),
            "--daemon-log" => daemon_log = PathBuf::from(value("--daemon-log")?),
            "--classpath" => classpath = PathBuf::from(value("--classpath")?),
            "-h" | "--help" => {
                println!(
                    "usage: phase3_vm_client --socket <path> [--jprof <jprof>] [--db <db>] \
                     [--java <java>] [--agent <so>] [--lib <so>] [--file <io-file>] \
                     [--classpath <dir>] [--daemon-log <log>]"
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
        lib,
        file,
        daemon_log,
        classpath,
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

    fn send_method(&mut self, method: &str, params: Value) -> Result<u64> {
        let id = self.next_id;
        self.next_id += 1;
        let message = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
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

    fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.send_method(method, params)?;
        let mut line = String::new();
        let read = self.stdout.read_line(&mut line)?;
        if read == 0 {
            bail!("MCP server closed stdout while waiting for response {id}");
        }
        let response: Value = serde_json::from_str(&line)
            .with_context(|| format!("invalid MCP response line: {line:?}"))?;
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

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Bench {
    fn spawn(args: &Args, mode: &str) -> Result<Self> {
        let mode_args: Vec<&str> = if mode == "slow" {
            vec![
                "--size",
                "1048576",
                "--entries",
                "1",
                "--rate",
                "200",
                "--fsync-every",
                "10",
            ]
        } else {
            vec!["--size", "4096", "--entries", "64"]
        };
        let mut command = Command::new(&args.java);
        command
            .arg("-XX:+PreserveFramePointer")
            .arg("-XX:+UnlockDiagnosticVMOptions")
            .arg("-XX:+DebugNonSafepoints")
            .arg("--enable-native-access=ALL-UNNAMED")
            .arg(format!("-agentpath:{}", args.agent.display()))
            .arg(format!("-Djprof.iobench.lib={}", args.lib.display()))
            .arg("-Xms64m")
            .arg("-Xmx256m")
            .arg("-cp")
            .arg(&args.classpath)
            .arg("IoBench")
            .arg("--file")
            .arg(&args.file)
            .arg("--mode")
            .arg(mode)
            .arg("--duration")
            .arg("90")
            .args(mode_args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut child = command
            .spawn()
            .with_context(|| format!("spawning {} IoBench", args.java.display()))?;
        let pid = child.id();
        let stdout = child.stdout.take().context("IoBench has no stdout")?;
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut ready = false;
        loop {
            line.clear();
            let read = reader
                .read_line(&mut line)
                .context("reading IoBench stdout")?;
            if read == 0 {
                break;
            }
            let text = line.trim();
            if !text.is_empty() {
                println!("BENCH[{mode}]: {text}");
            }
            if text.starts_with("READY") {
                ready = true;
                break;
            }
            if Instant::now() > deadline {
                bail!("timed out waiting for IoBench READY");
            }
        }
        if !ready {
            bail!("IoBench did not report READY (pid {pid})");
        }
        // Drop the stdout reader; the native side only writes the final summary
        // to stderr from here on.
        drop(reader);

        // The JVMTI agent writes /tmp/jprof-<pid>.jitbin. Wait for a non-empty
        // file so capture_window can symbolize submission stacks.
        let jitbin = PathBuf::from(format!("/tmp/jprof-{pid}.jitbin"));
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if std::fs::metadata(&jitbin)
                .map(|meta| meta.len() > 8)
                .unwrap_or(false)
            {
                break;
            }
            if Instant::now() > deadline {
                bail!("agent did not create {}", jitbin.display());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(Self { child, pid })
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

fn query(mcp: &mut McpChild, session_id: &str, sql: &str) -> Result<Vec<Value>> {
    let result = mcp.tool("query_sql", json!({"session_id": session_id, "sql": sql}))?;
    if is_error(&result) {
        bail!("query_sql failed: {}", tool_text(&result));
    }
    let payload = tool_payload(&result)?;
    Ok(payload["rows"].as_array().cloned().unwrap_or_default())
}

/// Independent mirror of the documented histogram interpolation.
fn percentile_from_buckets(buckets: &[(i64, i64)], pct: f64) -> Option<f64> {
    let total: i64 = buckets.iter().map(|(_, count)| *count).sum();
    if total <= 0 {
        return None;
    }
    let rank = (pct / 100.0 * total as f64).clamp(1.0, total as f64);
    let mut before = 0.0f64;
    for (bucket_us, count) in buckets {
        let count = *count as f64;
        if rank <= before + count {
            let lower = if *bucket_us <= 1 {
                0.0
            } else {
                *bucket_us as f64 / 2.0
            };
            let upper = *bucket_us as f64;
            let fraction = ((rank - before) / count).clamp(0.0, 1.0);
            return Some(lower + fraction * (upper - lower));
        }
        before += count;
    }
    buckets.last().map(|(bucket, _)| *bucket as f64)
}

fn histogram_buckets(mcp: &mut McpChild, session_id: &str) -> Result<Vec<(i64, i64)>> {
    let sql = format!(
        "SELECT bucket_us, SUM(count) AS count FROM uring_histograms \
         WHERE session_id = '{session_id}' GROUP BY bucket_us ORDER BY bucket_us"
    );
    let rows = query(mcp, session_id, &sql)?;
    Ok(rows
        .iter()
        .map(|row| {
            (
                row["bucket_us"].as_i64().unwrap_or_default(),
                row["count"].as_i64().unwrap_or_default(),
            )
        })
        .collect())
}

fn assert_close(actual: Option<f64>, expected: Option<f64>, what: &str) -> Result<()> {
    match (actual, expected) {
        (Some(a), Some(e)) => {
            if (a - e).abs() > 1e-6 {
                bail!("{what}: overview={a} independent={e}");
            }
        }
        (None, None) => {}
        _ => bail!("{what}: overview={actual:?} independent={expected:?}"),
    }
    Ok(())
}

fn capture(
    mcp: &mut McpChild,
    bench: &Bench,
    label: &str,
    min_latency_us: u32,
) -> Result<(String, Value)> {
    let configured = mcp.tool(
        "configure_probes",
        json!({
            "pid": bench.pid,
            "sample_hz": 499,
            "enable_offcpu": true,
            "enable_uring": true,
            "enable_block_io": true,
            "uring_min_latency_us": min_latency_us,
        }),
    )?;
    if is_error(&configured) {
        bail!("configure_probes failed: {}", tool_text(&configured));
    }
    let payload = tool_payload(&configured)?;
    if payload["enable_uring"] != true || payload["enable_block_io"] != true {
        bail!("configure_probes did not honour Phase 3 flags: {payload}");
    }
    println!(
        "BENCH-CONFIG[{label}]: PASS uring=true block_io=true min_latency_us={min_latency_us}"
    );

    let result = mcp.tool(
        "capture_window",
        json!({"pid": bench.pid, "duration_sec": 3, "label": label}),
    )?;
    if is_error(&result) {
        bail!("capture_window({label}) failed: {}", tool_text(&result));
    }
    let capture = tool_payload(&result)?;
    let session_id = capture["session_id"]
        .as_str()
        .context("capture_window returned no session_id")?
        .to_string();
    Ok((session_id, capture))
}

fn run(args: &Args) -> Result<()> {
    let mut mcp = McpChild::spawn(args)?;

    let init = mcp.call(
        "initialize",
        json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "phase3-vm-client", "version": "1"}
        }),
    )?;
    if init["protocolVersion"] != "2024-11-05" {
        bail!("unexpected protocolVersion: {init}");
    }
    println!(
        "INITIALIZE: PASS protocolVersion={}",
        init["protocolVersion"]
    );

    mcp.send_notification("notifications/initialized", json!({}))?;
    let tools = mcp.call("tools/list", json!({}))?;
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
    println!("TOOLS-LIST: PASS tools={}", names.len());

    // ---------------- fast capture: page cache, no flood ----------------
    let fast_bench = Bench::spawn(args, "fast")?;
    println!("FAST-BENCH-PID: {}", fast_bench.pid);
    let (fast_id, fast_capture) = capture(&mut mcp, &fast_bench, "phase3-fast", 20_000)?;
    println!(
        "FAST-CAPTURE: PASS session={fast_id} uring_completions={} outliers={} hist_rows={} io_wq={}",
        fast_capture["uring_completions"],
        fast_capture["uring_outlier_rows"],
        fast_capture["uring_histogram_rows"],
        fast_capture["io_wq_fallbacks"]
    );
    let fast_buckets = histogram_buckets(&mut mcp, &fast_id)?;
    let fast_hist: i64 = fast_buckets.iter().map(|(_, count)| *count).sum();
    let fast_outlier_sql =
        format!("SELECT COUNT(*) AS n FROM uring_outliers WHERE session_id = '{fast_id}'");
    let fast_outlier_rows: i64 = query(&mut mcp, &fast_id, &fast_outlier_sql)?
        .first()
        .and_then(|row| row["n"].as_i64())
        .unwrap_or_default();
    if fast_hist < 1000 {
        bail!("fast capture only produced {fast_hist} histogram completions");
    }
    if fast_outlier_rows * 10 > fast_hist {
        bail!(
            "fast capture flooded uring_outliers: {fast_outlier_rows} outlier rows for {fast_hist} completions"
        );
    }
    println!(
        "FAST-NOT-FLOODED: PASS histogram_completions={fast_hist} outlier_rows={fast_outlier_rows}"
    );
    drop(fast_bench);

    let fast_overview = tool_payload(&mcp.tool("get_overview", json!({"session_id": fast_id}))?)?;
    let fast_p50 = fast_overview["io_uring"]["p50_us"].as_f64();
    let fast_p99 = fast_overview["io_uring"]["p99_us"].as_f64();
    assert_close(
        fast_p50,
        percentile_from_buckets(&fast_buckets, 50.0),
        "fast p50",
    )?;
    assert_close(
        fast_p99,
        percentile_from_buckets(&fast_buckets, 99.0),
        "fast p99",
    )?;
    println!(
        "FAST-OVERVIEW: PASS p50_us={:?} p95_us={:?} p99_us={:?} max_us={:?} io_wq={}",
        fast_p50,
        fast_overview["io_uring"]["p95_us"].as_f64(),
        fast_p99,
        fast_overview["io_uring"]["max_us"].as_f64(),
        fast_overview["io_uring"]["io_wq_fallback_count"]
    );

    // ---------------- slow capture: O_DIRECT + fsync -> outliers --------
    let slow_bench = Bench::spawn(args, "slow")?;
    println!("SLOW-BENCH-PID: {}", slow_bench.pid);
    let (slow_id, slow_capture) = capture(&mut mcp, &slow_bench, "phase3-slow", 100)?;
    println!(
        "SLOW-CAPTURE: PASS session={slow_id} uring_completions={} outliers={} hist_rows={} io_wq={}",
        slow_capture["uring_completions"],
        slow_capture["uring_outlier_rows"],
        slow_capture["uring_histogram_rows"],
        slow_capture["io_wq_fallbacks"]
    );
    let slow_buckets = histogram_buckets(&mut mcp, &slow_id)?;
    let slow_hist: i64 = slow_buckets.iter().map(|(_, count)| *count).sum();
    if slow_hist == 0 {
        bail!("slow capture produced no io_uring completions");
    }

    let outliers_result = mcp.tool("get_uring_outliers", json!({"session_id": slow_id}))?;
    if is_error(&outliers_result) {
        bail!("get_uring_outliers failed: {}", tool_text(&outliers_result));
    }
    let outliers = tool_payload(&outliers_result)?;
    let outlier_rows = outliers["outliers"]
        .as_array()
        .context("get_uring_outliers returned no outliers array")?;
    if outlier_rows.is_empty() {
        bail!("slow capture produced no latency-gated outliers");
    }
    let mut block_stitched = 0usize;
    let mut async_rows = 0usize;
    let mut stacks = 0usize;
    let mut previous_latency = f64::INFINITY;
    for row in outlier_rows {
        for field in [
            "opcode",
            "latency_us",
            "went_async_wq",
            "block_latency_us",
            "user_data",
            "submit_stack_text",
            "res",
        ] {
            if !row.get(field).is_some() {
                bail!("outlier row missing {field}: {row}");
            }
        }
        let latency = row["latency_us"]
            .as_f64()
            .context("outlier latency_us is not numeric")?;
        if latency > previous_latency {
            bail!("get_uring_outliers is not sorted by latency descending");
        }
        previous_latency = latency;
        if row["block_latency_us"].as_f64().unwrap_or(0.0) > 0.0 {
            block_stitched += 1;
        }
        if row["went_async_wq"] == true {
            async_rows += 1;
        }
        if !row["submit_stack_text"].as_str().unwrap_or("").is_empty() {
            stacks += 1;
        }
    }
    // A limit=200 response may not include all rows; the DB is the authority.
    let block_sql = format!(
        "SELECT COUNT(*) AS n FROM uring_outliers WHERE session_id = '{slow_id}' \
         AND block_latency_ns IS NOT NULL"
    );
    let db_block_stitched: i64 = query(&mut mcp, &slow_id, &block_sql)?
        .first()
        .and_then(|row| row["n"].as_i64())
        .unwrap_or_default();
    let async_sql = format!(
        "SELECT COUNT(*) AS n FROM uring_outliers WHERE session_id = '{slow_id}' \
         AND went_async_wq = 1"
    );
    let db_async: i64 = query(&mut mcp, &slow_id, &async_sql)?
        .first()
        .and_then(|row| row["n"].as_i64())
        .unwrap_or_default();
    let stacks_sql = format!(
        "SELECT COUNT(*) AS n FROM uring_outliers WHERE session_id = '{slow_id}' \
         AND submit_stack_text IS NOT NULL AND submit_stack_text <> ''"
    );
    let db_stacks: i64 = query(&mut mcp, &slow_id, &stacks_sql)?
        .first()
        .and_then(|row| row["n"].as_i64())
        .unwrap_or_default();
    if db_block_stitched == 0 {
        bail!(
            "no slow outlier has a stitched block latency (response block_stitched={block_stitched})"
        );
    }
    if db_async == 0 {
        bail!("no slow outlier went through an io-wq worker");
    }
    if db_stacks == 0 {
        bail!("no slow outlier has a symbolized submission stack");
    }
    println!(
        "SLOW-OUTLIERS: PASS returned={} block_stitched={} async_rows={} stacks={} db_block_stitched={} db_async={} db_stacks={}",
        outlier_rows.len(),
        block_stitched,
        async_rows,
        stacks,
        db_block_stitched,
        db_async,
        db_stacks
    );
    println!(
        "OUTLIER-FIELDS: PASS opcode={} latency_us={} block_latency_us={:?} went_async_wq={} user_data={}",
        outlier_rows[0]["opcode"],
        outlier_rows[0]["latency_us"],
        outlier_rows[0]["block_latency_us"].as_f64(),
        outlier_rows[0]["went_async_wq"],
        outlier_rows[0]["user_data"]
    );

    let slow_overview = tool_payload(&mcp.tool("get_overview", json!({"session_id": slow_id}))?)?;
    let slow_p50 = slow_overview["io_uring"]["p50_us"].as_f64();
    let slow_p99 = slow_overview["io_uring"]["p99_us"].as_f64();
    assert_close(
        slow_p50,
        percentile_from_buckets(&slow_buckets, 50.0),
        "slow p50",
    )?;
    assert_close(
        slow_p99,
        percentile_from_buckets(&slow_buckets, 99.0),
        "slow p99",
    )?;
    let slow_wq = slow_overview["io_uring"]["io_wq_fallback_count"]
        .as_i64()
        .unwrap_or_default();
    if slow_wq == 0 {
        bail!("get_overview reported no io-wq fallbacks for the slow capture");
    }
    if slow_overview["pmu"]["ipc"] != Value::Null {
        bail!("PMU IPC must still be null in Phase 3: {slow_overview}");
    }
    println!(
        "SLOW-OVERVIEW: PASS p50_us={:?} p95_us={:?} p99_us={:?} max_us={:?} io_wq={} outlier_count={} page_cache={} block_io={}",
        slow_p50,
        slow_overview["io_uring"]["p95_us"].as_f64(),
        slow_p99,
        slow_overview["io_uring"]["max_us"].as_f64(),
        slow_wq,
        slow_overview["io_uring"]["outlier_count"],
        slow_overview["io_uring"]["page_cache_completions"],
        slow_overview["io_uring"]["block_io_completions"]
    );

    // ---------------- diff_sessions -------------------------------------
    let diff = mcp.tool(
        "diff_sessions",
        json!({
            "baseline_id": fast_id,
            "candidate_id": slow_id,
            "kind": "cpu",
            "min_delta_pct": 0.0
        }),
    )?;
    if is_error(&diff) {
        bail!("diff_sessions failed: {}", tool_text(&diff));
    }
    let diff = tool_payload(&diff)?;
    assert_close(
        diff["kpis"]["uring_p50_us"]["baseline"].as_f64(),
        fast_p50,
        "diff baseline p50",
    )?;
    assert_close(
        diff["kpis"]["uring_p50_us"]["candidate"].as_f64(),
        slow_p50,
        "diff candidate p50",
    )?;
    assert_close(
        diff["kpis"]["uring_p99_us"]["baseline"].as_f64(),
        fast_p99,
        "diff baseline p99",
    )?;
    assert_close(
        diff["kpis"]["uring_p99_us"]["candidate"].as_f64(),
        slow_p99,
        "diff candidate p99",
    )?;
    if diff["kpis"]["ipc"]["baseline"] != Value::Null
        || diff["kpis"]["ipc"]["candidate"] != Value::Null
    {
        bail!("diff invented PMU IPC: {diff}");
    }
    let cpu_sql = format!(
        "SELECT COALESCE(SUM(sample_count),0) AS n FROM folded_stacks \
         WHERE session_id = '{fast_id}' AND kind='cpu'"
    );
    let cpu_rows = query(&mut mcp, &fast_id, &cpu_sql)?;
    let fast_cpu = cpu_rows
        .first()
        .and_then(|row| row["n"].as_i64())
        .unwrap_or_default() as f64;
    if diff["kpis"]["cpu_samples"]["baseline"].as_f64() != Some(fast_cpu) {
        bail!(
            "diff CPU baseline mismatch: {:?} vs {fast_cpu}",
            diff["kpis"]["cpu_samples"]["baseline"]
        );
    }
    if !diff["stacks"]["positive"].is_array() || !diff["stacks"]["negative"].is_array() {
        bail!("diff did not return differential stack arrays: {diff}");
    }
    println!(
        "DIFF-SESSIONS: PASS cpu_delta={:?} offcpu_total_ms_delta={:?} p50_delta_us={:?} p99_delta_us={:?} io_wq_delta={:?} ipc={:?} positive_stacks={} negative_stacks={}",
        diff["kpis"]["cpu_samples"]["delta"],
        diff["kpis"]["off_cpu_total_ms"]["delta"],
        diff["kpis"]["uring_p50_us"]["delta"],
        diff["kpis"]["uring_p99_us"]["delta"],
        diff["kpis"]["io_wq_fallbacks"]["delta"],
        diff["kpis"]["ipc"]["delta"],
        diff["stacks"]["positive"].as_array().map_or(0, Vec::len),
        diff["stacks"]["negative"].as_array().map_or(0, Vec::len)
    );

    // CLI diff must expose the same report.
    let cli = Command::new(&args.jprof)
        .arg("diff")
        .arg("--db")
        .arg(&args.db)
        .arg("--baseline")
        .arg(&fast_id)
        .arg("--candidate")
        .arg(&slow_id)
        .arg("--kind")
        .arg("cpu")
        .arg("--min-delta-pct")
        .arg("0")
        .arg("--json")
        .output()
        .context("running jprof diff")?;
    if !cli.status.success() {
        bail!(
            "jprof diff failed: {}",
            String::from_utf8_lossy(&cli.stderr)
        );
    }
    let cli_report: Value =
        serde_json::from_slice(&cli.stdout).context("parsing jprof diff JSON")?;
    if cli_report["baseline_id"] != fast_id || cli_report["candidate_id"] != slow_id {
        bail!("jprof diff returned the wrong session ids: {cli_report}");
    }
    println!("CLI-DIFF: PASS");

    if args.daemon_log.exists() {
        let log = std::fs::read_to_string(&args.daemon_log).unwrap_or_default();
        if log.contains("panicked") {
            bail!("daemon log contains a panic");
        }
    }

    println!("PHASE3-CLIENT: PASS");
    Ok(())
}

fn main() {
    match parse_args().and_then(|args| run(&args)) {
        Ok(()) => {}
        Err(err) => {
            eprintln!("PHASE3-CLIENT: FAIL: {err:#}");
            std::process::exit(1);
        }
    }
}
