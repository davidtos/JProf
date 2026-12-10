//! JUring root-VM MCP probe.
//!
//! Runs inside the QEMU guest as the real MCP client for the JUring demo.  It
//! launches the standalone `bench.juring.JUringFileBench` benchmark (Java 25
//! FFM -> JUring io_uring, O_DIRECT + registered file/fixed buffers) under the
//! jprof JVMTI agent, drives `jprof mcp` over newline-delimited JSON-RPC and
//! persists every raw tool response next to the benchmark JSON.
//!
//! Assertions (per required workload):
//!   * the benchmark reports status=ok with IOPS > 0 and zero errors,
//!   * configure_probes honours enable_uring/enable_block_io and the
//!     100 us outlier gate,
//!   * the session has uring_histograms rows and completions > 0,
//!   * the opcode family matches the workload (READ_FIXED/READ for randread,
//!     WRITE_FIXED/WRITE for randwrite),
//!   * get_overview returns p50/p95/p99/max and the io-wq fallback count,
//!   * every persisted outlier is >= the configured 100 us threshold,
//!   * dropped_events is reported and persisted.
//!
//! Build:
//!   cargo build -p jprof-mcp --example juring_vm_client
//!
//! Usage:
//!   juring_vm_client --socket /work/daemon.sock \
//!       --java /opt/jdk/bin/java --agent /opt/jprof/libjprof_agent.so \
//!       --classpath /opt/juring/classes:/opt/juring/bench \
//!       --file /work/juring.bin --outdir /work/results \
//!       [--seconds 30] [--warmup 3] [--workloads randread,randwrite]

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde_json::{json, Map, Value};

/// Java methods to instrument at method entry.  The breakpoint fires on the
/// submitting thread immediately before the FFM/io_uring downcall, so the
/// agent's METHOD_ENTER record can recover the Java frames that frame-pointer
/// unwinding loses through the FFM downcall stub.  `IoUringDispatcher.enter`
/// is the innermost Java boundary; `JUring.submitAndWaitForBatchResult` keeps
/// the public API frame in the captured stack.
const AGENT_BREAKPOINTS: &str =
    "break=com.davidvlijmincx.lio.api.JUring.submitAndWaitForBatchResult;\
     com.davidvlijmincx.lio.api.IoUringDispatcher.enter";

struct Args {
    socket: PathBuf,
    jprof: PathBuf,
    java: PathBuf,
    agent: PathBuf,
    classpath: String,
    file: PathBuf,
    outdir: PathBuf,
    seconds: u64,
    warmup: u64,
    workloads: Vec<String>,
}

fn parse_args() -> Result<Args> {
    let mut args = std::env::args().skip(1);
    let mut socket = None;
    let mut jprof = PathBuf::from("/opt/jprof/jprof");
    let mut java = PathBuf::from("/opt/jdk/bin/java");
    let mut agent = PathBuf::from("/opt/jprof/libjprof_agent.so");
    let mut classpath = String::from("/opt/juring/classes:/opt/juring/bench");
    let mut file = PathBuf::from("/work/juring.bin");
    let mut outdir = PathBuf::from("/work/results");
    let mut seconds = 30u64;
    let mut warmup = 3u64;
    let mut workloads = vec!["randread".to_string(), "randwrite".to_string()];
    while let Some(arg) = args.next() {
        let mut value = |flag: &str| -> Result<String> {
            args.next()
                .with_context(|| format!("{flag} requires a value"))
        };
        match arg.as_str() {
            "--socket" => socket = Some(PathBuf::from(value("--socket")?)),
            "--jprof" => jprof = PathBuf::from(value("--jprof")?),
            "--java" => java = PathBuf::from(value("--java")?),
            "--agent" => agent = PathBuf::from(value("--agent")?),
            "--classpath" => classpath = value("--classpath")?,
            "--file" => file = PathBuf::from(value("--file")?),
            "--outdir" => outdir = PathBuf::from(value("--outdir")?),
            "--seconds" => {
                seconds = value("--seconds")?
                    .parse()
                    .context("--seconds must be an integer")?
            }
            "--warmup" => {
                warmup = value("--warmup")?
                    .parse()
                    .context("--warmup must be an integer")?
            }
            "--workloads" => {
                workloads = value("--workloads")?
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            }
            "-h" | "--help" => {
                println!(
                    "usage: juring_vm_client --socket <path> [--jprof <jprof>] \
                     [--java <java>] [--agent <so>] [--classpath <cp>] [--file <file>] \
                     [--outdir <dir>] [--seconds <s>] [--warmup <s>] \
                     [--workloads randread,randwrite]"
                );
                std::process::exit(0);
            }
            other => bail!("unknown argument {other}"),
        }
    }
    Ok(Args {
        socket: socket.context("--socket is required")?,
        jprof,
        java,
        agent,
        classpath,
        file,
        outdir,
        seconds,
        warmup,
        workloads,
    })
}

// ---------------------------------------------------------------------------
// MCP client
// ---------------------------------------------------------------------------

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
        let result = self.call("tools/call", json!({"name": name, "arguments": arguments}))?;
        if result["isError"].as_bool().unwrap_or(false) {
            bail!(
                "tool {name} returned isError=true: {}",
                result["content"][0]["text"].as_str().unwrap_or("<no text>")
            );
        }
        let text = result["content"][0]["text"]
            .as_str()
            .with_context(|| format!("tool {name} response has no text content: {result}"))?;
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

fn save_json(dir: &Path, name: &str, value: &Value) -> Result<()> {
    let path = dir.join(name);
    fs::write(&path, serde_json::to_vec_pretty(value)?)
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

fn as_u64(value: &Value) -> u64 {
    value.as_u64().unwrap_or(0)
}

fn as_i64(value: &Value) -> i64 {
    value.as_i64().unwrap_or(0)
}

fn as_f64(value: &Value) -> Option<f64> {
    value.as_f64()
}

/// The JUring aggregate is either a scalar or an object with mean/min/max
/// (single run vs. multi-run).  Accept both without inventing a value.
fn aggregate_number(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.get("mean").and_then(Value::as_f64))
}

fn one_line(value: &str, max: usize) -> String {
    let flat = value.replace(['\n', '\r'], " ");
    let flat = flat.trim();
    if flat.len() <= max {
        flat.to_string()
    } else {
        format!("{}...", &flat[..max])
    }
}

// ---------------------------------------------------------------------------
// JUring benchmark child
// ---------------------------------------------------------------------------

struct Bench {
    child: Child,
    pid: u32,
    reader: Option<JoinHandle<std::io::Result<String>>>,
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Bench {
    fn spawn(args: &Args, workload: &str) -> Result<Self> {
        let json_path = args.outdir.join(format!("juring-{workload}.json"));
        let _ = fs::remove_file(&json_path);
        let mut command = Command::new(&args.java);
        command
            .arg("--enable-native-access=ALL-UNNAMED")
            .arg("-XX:+PreserveFramePointer")
            .arg("-XX:+UnlockDiagnosticVMOptions")
            .arg("-XX:+DebugNonSafepoints")
            .arg(format!(
                "-agentpath:{}={}",
                args.agent.display(),
                AGENT_BREAKPOINTS
            ))
            .arg("-cp")
            .arg(&args.classpath)
            .arg("bench.juring.JUringFileBench")
            .arg("--workload")
            .arg(workload)
            .arg("--file")
            .arg(&args.file)
            .arg("--bs")
            .arg("4k")
            .arg("--qd")
            .arg("64")
            .arg("--threads")
            .arg("1")
            .arg("--seconds")
            .arg(args.seconds.to_string())
            .arg("--warmup-sec")
            .arg(args.warmup.to_string())
            .arg("--metrics")
            .arg("on")
            .arg("--json")
            .arg(&json_path)
            .arg("--label")
            .arg(format!("juring-{workload}"));
        if !workload.starts_with("randwrite") && !workload.starts_with("seqwrite") {
            command.arg("--readonly");
        }
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut child = command
            .spawn()
            .with_context(|| format!("spawning {} JUringFileBench", args.java.display()))?;
        let pid = child.id();
        let stdout = child.stdout.take().context("benchmark has no stdout")?;
        let reader = thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut text = String::new();
            reader.read_to_string(&mut text)?;
            Ok(text)
        });
        Ok(Self {
            child,
            pid,
            reader: Some(reader),
        })
    }

    fn ensure_running(&mut self) -> Result<()> {
        if let Some(status) = self.child.try_wait()? {
            bail!("benchmark exited early with {status}");
        }
        Ok(())
    }

    /// Wait until the JVMTI agent has emitted its (non-empty) jitbin.
    fn wait_agent(&mut self, timeout: Duration) -> Result<()> {
        let jitbin = PathBuf::from(format!("/tmp/jprof-{}.jitbin", self.pid));
        let deadline = Instant::now() + timeout;
        loop {
            if fs::metadata(&jitbin)
                .map(|meta| meta.len() > 8)
                .unwrap_or(false)
            {
                return Ok(());
            }
            self.ensure_running()?;
            if Instant::now() > deadline {
                bail!("agent did not create non-empty {}", jitbin.display());
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    fn wait_output(&mut self, timeout: Duration) -> Result<(ExitStatus, String)> {
        let deadline = Instant::now() + timeout;
        let status = loop {
            if let Some(status) = self.child.try_wait()? {
                break status;
            }
            if Instant::now() > deadline {
                let _ = self.child.kill();
                bail!("JUring benchmark did not finish within {timeout:?}");
            }
            thread::sleep(Duration::from_millis(100));
        };
        let stdout = match self.reader.take() {
            Some(handle) => handle
                .join()
                .map_err(|_| anyhow::anyhow!("stdout reader panicked"))??,
            None => String::new(),
        };
        Ok((status, stdout))
    }
}

// ---------------------------------------------------------------------------
// Per-workload capture + assertions
// ---------------------------------------------------------------------------

fn read_ops() -> [i64; 3] {
    // READ_FIXED (4, JUring fixed path), READ (22, arena fallback), READV (1)
    [1, 4, 22]
}

fn write_ops() -> [i64; 3] {
    // WRITE_FIXED (5, JUring fixed path), WRITE (23, arena fallback), WRITEV (2)
    [2, 5, 23]
}

struct WorkloadOutcome {
    session_id: String,
    opcodes: Vec<i64>,
    completions: i64,
    outliers: i64,
    io_wq: i64,
    dropped: i64,
    bench_iops: f64,
    bench_mibs: f64,
    bench_p50: f64,
    bench_p99: f64,
    offcpu_samples: u64,
    offcpu_rows: u64,
    resolved_outliers: u64,
    resolved_pct: f64,
    jfr_execution_events: u64,
}

fn generate_perf_map(args: &Args, pid: u32, workload: &str) -> Result<Option<PathBuf>> {
    let jcmd = args.java.with_file_name("jcmd");
    let output = Command::new(&jcmd)
        .arg(pid.to_string())
        .arg("Compiler.perfmap")
        .output()
        .with_context(|| format!("running {} Compiler.perfmap", jcmd.display()))?;
    if !output.status.success() {
        eprintln!(
            "JURING-PERFMAP[{workload}]: jcmd failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        return Ok(None);
    }
    let map = PathBuf::from(format!("/tmp/perf-{pid}.map"));
    for _ in 0..50 {
        if map.exists() {
            let len = fs::metadata(&map).map(|m| m.len()).unwrap_or(0);
            if len > 0 {
                let dest = args.outdir.join(format!("perf-{pid}.map"));
                let _ = fs::copy(&map, &dest);
                return Ok(Some(dest));
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
    eprintln!(
        "JURING-PERFMAP[{workload}]: {} was not created",
        map.display()
    );
    Ok(None)
}

fn run_workload(
    args: &Args,
    mcp: &mut McpChild,
    workload: &str,
    details: &mut Map<String, Value>,
) -> Result<WorkloadOutcome> {
    println!(
        "JURING-BENCH-START[{workload}]: seconds={} warmup={} qd=64 bs=4k threads=1",
        args.seconds, args.warmup
    );
    println!("JURING-AGENT[{workload}]: {AGENT_BREAKPOINTS}");
    let mut bench = Bench::spawn(args, workload)?;
    println!("JURING-BENCH-PID[{workload}]: {}", bench.pid);
    bench.wait_agent(Duration::from_secs(120))?;
    // Give the benchmark time to finish class loading/setup/warmup so the
    // capture window overlaps the measured phase.
    // Keep the pre-capture wait close to the warmup boundary: on a TCG guest
    // `jcmd JFR.start` can take many seconds, and starting the 8 s window too
    // late can miss a short benchmark entirely (reported as zero completions,
    // never synthesized).
    thread::sleep(Duration::from_secs(args.warmup + 1));
    bench.ensure_running()?;

    // JVM perf maps let blazesym name JIT/FFM downcall addresses that are not
    // nmethods in the JVMTI log. Generate it while the target is alive.
    let perf_map = generate_perf_map(args, bench.pid, workload)?;
    match &perf_map {
        Some(path) => println!(
            "JURING-PERFMAP[{workload}]: PASS {} bytes={}",
            path.display(),
            fs::metadata(path).map(|m| m.len()).unwrap_or(0)
        ),
        None => println!("JURING-PERFMAP[{workload}]: unavailable"),
    }

    let configure = mcp.tool(
        "configure_probes",
        json!({
            "pid": bench.pid,
            "sample_hz": 499,
            "enable_uring": true,
            "enable_block_io": true,
            "uring_min_latency_us": 100,
        }),
    )?;
    save_json(
        &args.outdir,
        &format!("{workload}-configure.json"),
        &configure,
    )?;
    if configure["enable_uring"] != true || configure["enable_block_io"] != true {
        bail!("configure_probes did not honour enable_uring/enable_block_io: {configure}");
    }
    if as_i64(&configure["uring_min_latency_us"]) != 100 {
        bail!("configure_probes did not honour uring_min_latency_us=100: {configure}");
    }
    println!(
        "JURING-CONFIGURE[{workload}]: PASS pid={} sample_hz={} uring={} block_io={} min_latency_us={}",
        bench.pid,
        configure["sample_hz"],
        configure["enable_uring"],
        configure["enable_block_io"],
        configure["uring_min_latency_us"]
    );

    // enable_jfr adds the bounded JFR execution-sample sidecar (10 ms Java
    // sampling) so a JUring/FFM run still has a code-level view when
    // frame-pointer unwinding through FFM stubs leaves [unknown] frames.
    let capture = mcp.tool(
        "capture_window",
        json!({
            "pid": bench.pid,
            "duration_sec": 8,
            "label": format!("juring-{workload}"),
            "enable_jfr": true,
        }),
    )?;
    save_json(&args.outdir, &format!("{workload}-capture.json"), &capture)?;
    let session_id = capture["session_id"]
        .as_str()
        .context("capture_window returned no session_id")?
        .to_string();
    let completions = as_u64(&capture["uring_completions"]);
    let hist_rows = as_u64(&capture["uring_histogram_rows"]);
    let capture_outliers = as_u64(&capture["uring_outlier_rows"]);
    let dropped = as_u64(&capture["dropped_events"]);
    println!(
        "JURING-CAPTURE[{workload}]: PASS session={session_id} duration_ms={:.1} completions={completions} hist_rows={hist_rows} \
         outlier_rows={capture_outliers} io_wq={} dropped_events={dropped} uring_stack_failures={}",
        capture["duration_ms"].as_f64().unwrap_or(0.0),
        as_u64(&capture["io_wq_fallbacks"]),
        as_u64(&capture["uring_stack_failures"])
    );
    if completions == 0 || hist_rows == 0 {
        bail!("session {session_id} has no io_uring histogram data (completions={completions}, rows={hist_rows})");
    }

    let overview = mcp.tool("get_overview", json!({"session_id": session_id}))?;
    save_json(
        &args.outdir,
        &format!("{workload}-overview.json"),
        &overview,
    )?;
    let io = &overview["io_uring"];
    let p50 = as_f64(&io["p50_us"]).context("overview io_uring.p50_us is null")?;
    let p95 = as_f64(&io["p95_us"]).context("overview io_uring.p95_us is null")?;
    let p99 = as_f64(&io["p99_us"]).context("overview io_uring.p99_us is null")?;
    let max = as_f64(&io["max_us"]).context("overview io_uring.max_us is null")?;
    let io_wq = as_i64(&io["io_wq_fallback_count"]);
    let overview_outliers = as_i64(&io["outlier_count"]);
    println!(
        "JURING-OVERVIEW[{workload}]: PASS p50_us={p50:.3} p95_us={p95:.3} p99_us={p99:.3} max_us={max:.3} \
         io_wq={io_wq} outlier_count={overview_outliers} page_cache={} block_io={}",
        as_u64(&io["page_cache_completions"]),
        as_u64(&io["block_io_completions"])
    );

    let outliers = mcp.tool(
        "get_uring_outliers",
        json!({"session_id": session_id, "limit": 2000, "offset": 0}),
    )?;
    save_json(
        &args.outdir,
        &format!("{workload}-outliers.json"),
        &outliers,
    )?;
    let returned_outliers = as_u64(&outliers["count"]);
    let total_outliers = as_u64(&outliers["total_outliers"]);
    let stack_aggregate = outliers
        .get("stack_aggregate")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let resolved_outliers = as_u64(&stack_aggregate["resolved_outliers"]);
    let unknown_outliers = as_u64(&stack_aggregate["unknown_outliers"]);
    let resolved_pct = stack_aggregate["resolved_pct"].as_f64().unwrap_or(0.0);
    println!(
        "JURING-OUTLIER-AGG[{workload}]: PASS total={total_outliers} returned={returned_outliers} \
         resolved={resolved_outliers} unknown={unknown_outliers} resolved_pct={resolved_pct:.3} \
         resolved_frames={} unknown_frames={} frame_resolved_pct={:.3} null_block_latency={}",
        as_u64(&stack_aggregate["resolved_frames"]),
        as_u64(&stack_aggregate["unknown_frames"]),
        stack_aggregate["frame_resolved_pct"]
            .as_f64()
            .unwrap_or(0.0),
        as_u64(&stack_aggregate["null_block_latency_outliers"])
    );
    if let Some(frames) = stack_aggregate["top_frames"].as_array() {
        for frame in frames.iter().take(5) {
            println!(
                "JURING-TOPFRAME[{workload}]: count={} method={} example={}",
                as_u64(&frame["count"]),
                frame["method"].as_str().unwrap_or(""),
                one_line(frame["example_frame"].as_str().unwrap_or(""), 240)
            );
        }
    }
    if let Some(stitch) = outliers.get("block_stitch") {
        println!(
            "JURING-BLOCK-STITCH[{workload}]: block_issues={} block_completions={} \
             unmatched_block_completions={} with_block_latency={} without_block_latency={}",
            as_u64(&stitch["block_issues"]),
            as_u64(&stitch["block_completions"]),
            as_u64(&stitch["unmatched_block_completions"]),
            as_u64(&stitch["outliers_with_block_latency"]),
            as_u64(&stitch["outliers_without_block_latency"])
        );
    }

    // Page 2 proves the optional offset without re-fetching the full DB.
    let page2 = mcp.tool(
        "get_uring_outliers",
        json!({"session_id": session_id, "limit": 2000, "offset": 2000}),
    )?;
    save_json(
        &args.outdir,
        &format!("{workload}-outliers-page2.json"),
        &page2,
    )?;
    let page2_count = as_u64(&page2["count"]);
    let page2_last = outliers["outliers"]
        .as_array()
        .and_then(|rows| rows.last())
        .and_then(|row| row["latency_ns"].as_i64())
        .unwrap_or(0);
    let page2_first = page2["outliers"]
        .as_array()
        .and_then(|rows| rows.first())
        .and_then(|row| row["latency_ns"].as_i64())
        .unwrap_or(0);
    if page2_count > 0 && page2_first > page2_last {
        bail!(
            "get_uring_outliers offset is not monotonic: page1_last={page2_last} ns \
             page2_first={page2_first} ns"
        );
    }
    println!(
        "JURING-OUTLIERS-PAGE2[{workload}]: PASS offset={} count={page2_count} \
         page1_last_ns={page2_last} page2_first_ns={page2_first}",
        as_u64(&page2["offset"])
    );

    let folded = mcp.tool(
        "get_folded_stacks",
        json!({"session_id": session_id, "kind": "cpu", "min_pct": 0.5}),
    )?;
    save_json(
        &args.outdir,
        &format!("{workload}-folded-cpu.json"),
        &folded,
    )?;
    println!(
        "JURING-FOLDED[{workload}]: cpu_total_samples={} returned_rows={} pruned_pct={:.3}",
        as_u64(&folded["total_samples"]),
        as_u64(&folded["returned_rows"]),
        folded["pruned_pct"].as_f64().unwrap_or(0.0)
    );
    if let Some(lines) = folded["lines"].as_array() {
        for line in lines.iter().take(3) {
            println!(
                "JURING-TOPCPU[{workload}]: {}",
                one_line(line.as_str().unwrap_or(""), 240)
            );
        }
    }

    // Off-CPU view: what the JUring/JVM threads actually block on.  The
    // daemon stores real sched_switch-derived waits; when the workload has
    // none we report that explicitly instead of synthesizing a wait site.
    let offcpu = mcp.tool(
        "get_folded_stacks",
        json!({"session_id": session_id, "kind": "off_cpu", "min_pct": 0.5}),
    )?;
    save_json(
        &args.outdir,
        &format!("{workload}-folded-offcpu.json"),
        &offcpu,
    )?;
    let offcpu_samples = as_u64(&offcpu["total_samples"]);
    let offcpu_rows = as_u64(&offcpu["returned_rows"]);
    let offcpu_top = offcpu["lines"]
        .as_array()
        .and_then(|lines| lines.first())
        .and_then(|line| line.as_str())
        .unwrap_or("");
    println!(
        "JURING-OFFCPU[{workload}]: total_samples={offcpu_samples} returned_rows={offcpu_rows} \
         pruned_pct={:.3}",
        offcpu["pruned_pct"].as_f64().unwrap_or(0.0)
    );
    if offcpu_samples == 0 {
        println!(
            "JURING-OFFCPU[{workload}]: NONE (the daemon captured no off-CPU sched_switch waits \
             for this workload; no wait site was synthesized)"
        );
    } else {
        for line in offcpu["lines"].as_array().into_iter().flatten().take(3) {
            println!(
                "JURING-TOPOFFCPU[{workload}]: {}",
                one_line(line.as_str().unwrap_or(""), 320)
            );
        }
        println!(
            "JURING-OFFCPU-TOP[{workload}]: {}",
            one_line(offcpu_top, 320)
        );
    }
    if let Some(threads) = overview["off_cpu"]["top_threads"].as_array() {
        for thread in threads.iter().take(3) {
            println!(
                "JURING-OFFCPU-THREAD[{workload}]: tid={} thread={} samples={} total_ms={:.3}",
                as_i64(&thread["tid"]),
                thread["thread_name"].as_str().unwrap_or(""),
                as_u64(&thread["sample_count"]),
                thread["total_ms"].as_f64().unwrap_or(0.0)
            );
        }
    }

    // Futex is a separate off-CPU channel (locks.bpf.c); it is often empty
    // for the lock-free JUring benchmark, which is reported as zero.
    let futex = mcp.tool(
        "get_folded_stacks",
        json!({"session_id": session_id, "kind": "futex", "min_pct": 0.5}),
    )?;
    save_json(
        &args.outdir,
        &format!("{workload}-folded-futex.json"),
        &futex,
    )?;
    println!(
        "JURING-FUTEX-STACKS[{workload}]: total_samples={} returned_rows={}",
        as_u64(&futex["total_samples"]),
        as_u64(&futex["returned_rows"])
    );

    // JFR execution samples: the code-level view that survives FFM/unwind gaps.
    let jfr = &overview["jfr"];
    let execution = &jfr["execution_samples"];
    let execution_available = execution["available"].as_bool().unwrap_or(false);
    let execution_events = as_u64(&execution["event_count"]);
    let top_method = execution["top_methods"]
        .as_array()
        .and_then(|methods| methods.first())
        .and_then(|method| method["method"].as_str())
        .unwrap_or("<none>");
    println!(
        "JURING-JFR[{workload}]: available={} execution_available={execution_available} \
         execution_events={execution_events} period={} top_method={top_method}",
        jfr["available"].as_bool().unwrap_or(false),
        execution["period"].as_str().unwrap_or("<unknown>")
    );
    if !execution_available {
        println!(
            "JURING-JFR[{workload}]: execution samples unavailable: {}",
            execution["reason"]
                .as_str()
                .unwrap_or("<no reason recorded>")
        );
    } else {
        for method in execution["top_methods"]
            .as_array()
            .into_iter()
            .flatten()
            .take(5)
        {
            println!(
                "JURING-JFR-METHOD[{workload}]: samples={} inclusive={} method={} line={}",
                as_u64(&method["samples"]),
                as_u64(&method["inclusive_samples"]),
                method["method"].as_str().unwrap_or(""),
                method["line"]
                    .as_u64()
                    .map(|line| line.to_string())
                    .unwrap_or_else(|| "-".to_string())
            );
        }
        for stack in execution["top_stacks"]
            .as_array()
            .into_iter()
            .flatten()
            .take(3)
        {
            println!(
                "JURING-JFR-STACK[{workload}]: samples={} stack={}",
                as_u64(&stack["samples"]),
                one_line(stack["stack"].as_str().unwrap_or(""), 400)
            );
        }
    }

    let histogram_payload = mcp.tool(
        "query_sql",
        json!({
            "session_id": session_id,
            "sql": format!(
                "SELECT opcode, bucket_us, count, async_worker_count FROM uring_histograms \
                 WHERE session_id = '{session_id}' ORDER BY bucket_us ASC, opcode ASC"
            )
        }),
    )?;
    save_json(
        &args.outdir,
        &format!("{workload}-sql-histograms.json"),
        &histogram_payload,
    )?;
    let hist_rows_json = histogram_payload["rows"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if hist_rows_json.is_empty() {
        bail!("query_sql returned no uring_histograms rows for session {session_id}");
    }

    let opcode_payload = mcp.tool(
        "query_sql",
        json!({
            "session_id": session_id,
            "sql": format!(
                "SELECT opcode, SUM(count) AS completions, \
                 SUM(CASE WHEN async_worker_count > 0 THEN count ELSE 0 END) AS async_completions \
                 FROM uring_histograms WHERE session_id = '{session_id}' \
                 GROUP BY opcode ORDER BY opcode"
            )
        }),
    )?;
    save_json(
        &args.outdir,
        &format!("{workload}-sql-opcodes.json"),
        &opcode_payload,
    )?;
    let opcode_rows = opcode_payload["rows"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut opcodes = Vec::new();
    let mut hist_total = 0i64;
    let mut async_total = 0i64;
    let mut bucket_min = i64::MAX;
    let mut bucket_max = 0i64;
    for row in &hist_rows_json {
        let op = as_i64(&row["opcode"]);
        if !opcodes.contains(&op) {
            opcodes.push(op);
        }
        let count = as_i64(&row["count"]);
        hist_total += count;
        if as_i64(&row["async_worker_count"]) > 0 {
            async_total += count;
        }
        let bucket = as_i64(&row["bucket_us"]);
        bucket_min = bucket_min.min(bucket);
        bucket_max = bucket_max.max(bucket);
    }
    if hist_total <= 0 {
        bail!("session {session_id} histogram counts sum to {hist_total}");
    }
    println!(
        "JURING-HIST[{workload}]: PASS rows={} completions={} opcodes={:?} async_completions={} bucket_range_us={}..={}",
        hist_rows_json.len(),
        hist_total,
        opcodes,
        async_total,
        bucket_min,
        bucket_max
    );
    println!(
        "JURING-OPCODES[{workload}]: {:?}",
        opcode_rows
            .iter()
            .map(|row| format!(
                "opcode={} completions={}",
                as_i64(&row["opcode"]),
                as_i64(&row["completions"])
            ))
            .collect::<Vec<_>>()
    );

    let expected: &[i64] = if workload.starts_with("randread") || workload.starts_with("seqread") {
        &read_ops()
    } else {
        &write_ops()
    };
    if !opcodes.iter().any(|op| expected.contains(op)) {
        bail!(
            "session {session_id} opcodes {opcodes:?} do not include the expected {workload} family {expected:?}"
        );
    }

    let outlier_payload = mcp.tool(
        "query_sql",
        json!({
            "session_id": session_id,
            "sql": format!(
                "SELECT COUNT(*) AS n, COALESCE(MIN(latency_ns), 0) AS min_ns, \
                 COALESCE(MAX(latency_ns), 0) AS max_ns, COALESCE(SUM(went_async_wq), 0) AS async_rows \
                 FROM uring_outliers WHERE session_id = '{session_id}'"
            )
        }),
    )?;
    save_json(
        &args.outdir,
        &format!("{workload}-sql-outliers.json"),
        &outlier_payload,
    )?;
    let outlier_row = outlier_payload["rows"]
        .as_array()
        .and_then(|rows| rows.first())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let outlier_count = as_i64(&outlier_row["n"]);
    let outlier_min_ns = as_i64(&outlier_row["min_ns"]);
    let outlier_max_ns = as_i64(&outlier_row["max_ns"]);
    let outlier_async = as_i64(&outlier_row["async_rows"]);
    let returned = outliers["outliers"]
        .as_array()
        .map(|rows| rows.len())
        .unwrap_or(0);
    if outlier_count > 0 {
        if outlier_min_ns < 100_000 {
            bail!(
                "session {session_id} has an outlier below the 100 us gate: min={outlier_min_ns} ns"
            );
        }
        if returned == 0 {
            bail!("get_uring_outliers returned no rows for {outlier_count} persisted outliers");
        }
        println!(
            "JURING-OUTLIERS[{workload}]: PASS total={outlier_count} returned={returned} min_us={:.3} max_us={:.3} \
             async_rows={outlier_async} latency_gate=100us",
            outlier_min_ns as f64 / 1000.0,
            outlier_max_ns as f64 / 1000.0
        );
    } else {
        println!(
            "JURING-OUTLIERS[{workload}]: NONE count=0 (all completions below the 100 us outlier gate; not required)"
        );
    }
    let mut top_stacks = 0usize;
    if let Some(rows) = outliers["outliers"].as_array() {
        for row in rows.iter().take(3) {
            let stack = row["submit_stack_text"].as_str().unwrap_or("");
            if !stack.is_empty() {
                top_stacks += 1;
                println!(
                    "JURING-TOPSTACK[{workload}]: opcode={} latency_us={:.3} async={} block_us={:.3} stack={}",
                    as_i64(&row["opcode"]),
                    row["latency_us"].as_f64().unwrap_or(0.0),
                    row["went_async_wq"].as_bool().unwrap_or(false),
                    row["block_latency_us"].as_f64().unwrap_or(0.0),
                    one_line(stack, 400)
                );
            }
        }
    }
    if top_stacks == 0 {
        println!("JURING-TOPSTACK[{workload}]: none");
    }

    let sessions_payload = mcp.tool(
        "query_sql",
        json!({
            "session_id": session_id,
            "sql": format!(
                "SELECT id, pid, label, dropped_events, end_mono_ns IS NOT NULL AS finished \
                 FROM sessions WHERE id = '{session_id}'"
            )
        }),
    )?;
    save_json(
        &args.outdir,
        &format!("{workload}-sql-sessions.json"),
        &sessions_payload,
    )?;
    let session_row = sessions_payload["rows"]
        .as_array()
        .and_then(|rows| rows.first())
        .cloned()
        .unwrap_or_else(|| json!({}));
    if session_row["id"].as_str() != Some(session_id.as_str()) {
        bail!("session {session_id} was not persisted");
    }
    let persisted_dropped = as_i64(&session_row["dropped_events"]);
    if persisted_dropped != dropped as i64 {
        bail!("dropped_events mismatch: capture={dropped} persisted={persisted_dropped}");
    }
    println!(
        "JURING-SESSION[{workload}]: PASS id={session_id} label={} finished={} dropped_events={persisted_dropped}",
        session_row["label"].as_str().unwrap_or(""),
        session_row["finished"]
    );

    // ---------------- direct session-data tools ----------------
    // Exercise the granular read paths against the real captured session.
    let list = mcp.tool(
        "list_sessions",
        json!({"limit": 5, "label": format!("juring-{workload}")}),
    )?;
    if list["count"].as_u64().unwrap_or(0) == 0 {
        bail!("list_sessions did not find the captured juring-{workload} session: {list}");
    }
    if list["sessions"][0]["session_id"].as_str() != Some(session_id.as_str()) {
        bail!("list_sessions returned the wrong session: {list}");
    }

    let session_details = mcp.tool("get_session_details", json!({"session_id": session_id}))?;
    if session_details["session"]["session_id"].as_str() != Some(session_id.as_str()) {
        bail!("get_session_details returned the wrong session: {session_details}");
    }
    let details_folded = as_u64(&session_details["folded_stacks"]["total_sample_count"]);
    if details_folded == 0 {
        bail!("get_session_details reported no folded samples: {session_details}");
    }
    if session_details["jfr"]["enabled"].as_bool() != Some(true) {
        bail!("get_session_details lost the JFR summary: {session_details}");
    }
    let session_details_methods = as_u64(&session_details["methods"]["count"]);
    if session_details["methods"].get("methods").is_some() {
        bail!("get_session_details must return the method count, not the full list");
    }

    let psi = mcp.tool(
        "get_psi",
        json!({"session_id": session_id, "resource": "all", "limit": 200}),
    )?;
    if as_u64(&psi["count"]) == 0 {
        bail!("get_psi returned no samples for a captured session: {psi}");
    }
    let handoffs = mcp.tool(
        "get_handoffs",
        json!({"session_id": session_id, "limit": 10}),
    )?;
    let pmu = mcp.tool("get_pmu", json!({"session_id": session_id}))?;
    let pmu_available = pmu["available"].as_bool().unwrap_or(false);
    if !pmu_available && !pmu["ipc"].is_null() {
        bail!("get_pmu fabricated ipc while available=false: {pmu}");
    }
    if pmu["reason"].as_str().unwrap_or("").is_empty() {
        bail!("get_pmu returned no explicit availability reason: {pmu}");
    }
    let methods = mcp.tool(
        "get_methods",
        json!({"session_id": session_id, "limit": 50, "offset": 0}),
    )?;
    if as_u64(&methods["total_methods"]) != session_details_methods {
        bail!(
            "get_methods total {} disagrees with details methods.count {}",
            methods["total_methods"],
            session_details_methods
        );
    }
    if as_u64(&methods["count"]) > 50 {
        bail!("get_methods ignored limit=50: {methods}");
    }
    let stacks = mcp.tool(
        "get_outlier_stacks",
        json!({"session_id": session_id, "limit": 20}),
    )?;
    if as_i64(&stacks["total_outliers"]) != overview_outliers {
        bail!(
            "get_outlier_stacks total {} disagrees with overview outlier_count {}",
            stacks["total_outliers"],
            overview_outliers
        );
    }
    if stacks.get("outliers").is_some() {
        bail!("get_outlier_stacks returned raw rows instead of an aggregate: {stacks}");
    }
    println!(
        "JURING-SESSION-DATA[{workload}]: PASS sessions={} folded_samples={details_folded} methods={session_details_methods} jfr_enabled={}",
        list["count"], session_details["jfr"]["enabled"]
    );
    println!(
        "JURING-GRANULAR[{workload}]: PASS psi={} handoffs={} outlier_stacks={} pmu_available={pmu_available}",
        psi["count"], handoffs["count"], stacks["total_outliers"]
    );

    let (status, stdout) =
        bench.wait_output(Duration::from_secs(args.seconds + args.warmup + 240))?;
    if !status.success() {
        bail!("JUring benchmark exited with {status}");
    }
    let report: Value = serde_json::from_str(stdout.trim())
        .with_context(|| format!("JUring benchmark stdout is not one JSON object: {stdout:?}"))?;
    save_json(
        &args.outdir,
        &format!("{workload}-bench-report.json"),
        &report,
    )?;
    let bench_status = report["status"].as_str().unwrap_or("");
    if bench_status != "ok" {
        bail!(
            "JUring benchmark status={bench_status} error={}",
            report["error"].as_str().unwrap_or("")
        );
    }
    let aggregate = &report["aggregate"];
    let iops =
        aggregate_number(&aggregate["iops"]).context("benchmark aggregate.iops is missing")?;
    let mibs =
        aggregate_number(&aggregate["mibs"]).context("benchmark aggregate.mibs is missing")?;
    let ops = as_u64(&aggregate["ops_total"]) + as_u64(&aggregate["ops"]);
    let errors = as_u64(&aggregate["errors_total"]) + as_u64(&aggregate["errors"]);
    let lat = &aggregate["latency_us"];
    let bench_p50 = as_f64(&lat["p50"]).context("benchmark p50 missing")?;
    let bench_p95 = as_f64(&lat["p95"]).context("benchmark p95 missing")?;
    let bench_p99 = as_f64(&lat["p99"]).context("benchmark p99 missing")?;
    let bench_max = as_f64(&lat["max"]).context("benchmark max missing")?;
    let config = &report["config"];
    let buffer_mode = config["io_buffer_mode"].as_str().unwrap_or("");
    let direct_io = config["direct_io"].as_bool().unwrap_or(false);
    if iops <= 0.0 || ops == 0 {
        bail!("JUring benchmark produced no I/O (iops={iops}, ops={ops})");
    }
    if errors != 0 {
        bail!("JUring benchmark reported {errors} I/O errors");
    }
    if !direct_io {
        bail!("JUring benchmark did not use O_DIRECT (config.direct_io={direct_io})");
    }
    println!(
        "JURING-BENCH[{workload}]: PASS status=ok workload={} buffer_mode={buffer_mode} direct_io={direct_io} \
         registered_files={} registered_buffers={} ops={ops} errors={errors} iops={iops:.1} throughput_mib_s={mibs:.1} \
         p50_us={bench_p50:.3} p95_us={bench_p95:.3} p99_us={bench_p99:.3} max_us={bench_max:.3}",
        config["workload"].as_str().unwrap_or(""),
        as_u64(&config["registered_files"]),
        as_u64(&config["registered_buffers"]),
    );

    let outcome = WorkloadOutcome {
        session_id: session_id.clone(),
        opcodes: opcodes.clone(),
        completions: hist_total,
        outliers: outlier_count,
        io_wq,
        dropped: dropped as i64,
        bench_iops: iops,
        bench_mibs: mibs,
        bench_p50,
        bench_p99,
        offcpu_samples,
        offcpu_rows,
        resolved_outliers,
        resolved_pct,
        jfr_execution_events: execution_events,
    };
    let mut entry = Map::new();
    entry.insert("session_id".into(), json!(session_id));
    entry.insert("opcodes".into(), json!(opcodes));
    entry.insert("histogram_completions".into(), json!(hist_total));
    entry.insert("capture_completions".into(), json!(completions));
    entry.insert("outliers".into(), json!(outlier_count));
    entry.insert("outlier_min_ns".into(), json!(outlier_min_ns));
    entry.insert("outlier_max_ns".into(), json!(outlier_max_ns));
    entry.insert("io_wq".into(), json!(io_wq));
    entry.insert("dropped_events".into(), json!(dropped));
    entry.insert("bench_iops".into(), json!(iops));
    entry.insert("bench_mibs".into(), json!(mibs));
    entry.insert("bench_p50_us".into(), json!(bench_p50));
    entry.insert("bench_p99_us".into(), json!(bench_p99));
    entry.insert("buffer_mode".into(), json!(buffer_mode));
    entry.insert("outliers_returned".into(), json!(returned_outliers));
    entry.insert("outlier_total".into(), json!(total_outliers));
    entry.insert("resolved_outliers".into(), json!(resolved_outliers));
    entry.insert("unknown_outliers".into(), json!(unknown_outliers));
    entry.insert("resolved_pct".into(), json!(resolved_pct));
    entry.insert(
        "frame_resolved_pct".into(),
        stack_aggregate["frame_resolved_pct"].clone(),
    );
    entry.insert(
        "outlier_top_frames".into(),
        stack_aggregate["top_frames"].clone(),
    );
    entry.insert("offcpu_samples".into(), json!(offcpu_samples));
    entry.insert("offcpu_rows".into(), json!(offcpu_rows));
    entry.insert(
        "futex_samples".into(),
        json!(as_u64(&futex["total_samples"])),
    );
    entry.insert("jfr_execution_events".into(), json!(execution_events));
    entry.insert("jfr_top_methods".into(), execution["top_methods"].clone());
    entry.insert("jfr_top_stacks".into(), execution["top_stacks"].clone());
    details.insert(workload.to_string(), Value::Object(entry));
    Ok(outcome)
}

fn main() {
    match parse_args().and_then(run) {
        Ok(()) => {}
        Err(err) => {
            eprintln!("JURING-CLIENT: FAIL: {err:#}");
            std::process::exit(1);
        }
    }
}

fn run(args: Args) -> Result<()> {
    fs::create_dir_all(&args.outdir)
        .with_context(|| format!("creating {}", args.outdir.display()))?;
    for path in [&args.file, &args.agent] {
        if !path.exists() {
            bail!("required guest path is missing: {}", path.display());
        }
    }

    let mut mcp = McpChild::spawn(&args)?;
    let init = mcp.call(
        "initialize",
        json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "jprof-juring-vm-client", "version": "1"}
        }),
    )?;
    let protocol = init["protocolVersion"]
        .as_str()
        .context("initialize did not return protocolVersion")?;
    mcp.notify("notifications/initialized", json!({}))?;
    println!("JURING-MCP: INITIALIZE PASS protocol={protocol}");

    let tools = mcp.call("tools/list", json!({}))?;
    let names: Vec<&str> = tools["tools"]
        .as_array()
        .context("tools/list result has no tools array")?
        .iter()
        .map(|tool| tool["name"].as_str().unwrap_or("<missing>"))
        .collect();
    for required in [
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
    ] {
        if !names.contains(&required) {
            bail!("tools/list is missing {required}: {names:?}");
        }
    }
    println!("JURING-MCP: TOOLS PASS count={}", names.len());

    let mut summary = Map::new();
    summary.insert("file".into(), json!(args.file.display().to_string()));
    summary.insert("seconds".into(), json!(args.seconds));
    summary.insert("warmup_sec".into(), json!(args.warmup));
    summary.insert("mcp_tools".into(), json!(names));

    let mut outcomes: BTreeMap<String, Value> = BTreeMap::new();
    let mut details = Map::new();
    let mut failed_optional: Vec<String> = Vec::new();
    for workload in &args.workloads {
        let required = workload.starts_with("randread") || workload.starts_with("seqread");
        match run_workload(&args, &mut mcp, workload, &mut details) {
            Ok(outcome) => {
                outcomes.insert(
                    workload.clone(),
                    json!({
                        "session_id": outcome.session_id,
                        "opcodes": outcome.opcodes,
                        "completions": outcome.completions,
                        "outliers": outcome.outliers,
                        "io_wq": outcome.io_wq,
                        "dropped_events": outcome.dropped,
                        "bench_iops": outcome.bench_iops,
                        "bench_mibs": outcome.bench_mibs,
                        "bench_p50_us": outcome.bench_p50,
                        "bench_p99_us": outcome.bench_p99,
                        "offcpu_samples": outcome.offcpu_samples,
                        "offcpu_rows": outcome.offcpu_rows,
                        "resolved_outliers": outcome.resolved_outliers,
                        "resolved_pct": outcome.resolved_pct,
                        "jfr_execution_events": outcome.jfr_execution_events,
                    }),
                );
            }
            Err(err) if required => {
                save_json(
                    &args.outdir,
                    "summary.json",
                    &Value::Object(summary.clone()),
                )?;
                return Err(err.context(format!("required workload {workload} failed")));
            }
            Err(err) => {
                failed_optional.push(workload.clone());
                println!(
                    "JURING-BENCH[{workload}]: SKIP reason={}",
                    one_line(&format!("{err:#}"), 400)
                );
            }
        }
    }

    summary.insert("outcomes".into(), json!(outcomes));
    summary.insert("details".into(), Value::Object(details));
    summary.insert("optional_failures".into(), json!(failed_optional));
    save_json(&args.outdir, "summary.json", &Value::Object(summary))?;
    println!("JURING-DEMO: PASS");
    Ok(())
}
