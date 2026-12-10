//! Generic MCP probe for the blind VM profiling harness.
//!
//! Speaks newline-delimited JSON-RPC 2.0 to `jprof mcp`, runs one bounded
//! capture against a live target, and records the overview, folded stacks and
//! optional session diff in a single JSON artifact.  Every value comes from
//! the daemon; a transport error, JSON-RPC error or `isError` tool result is a
//! hard failure.
//!
//! Build:
//!   cargo build -p jprof-mcp --example blind_probe
//!
//! Usage:
//!   blind_probe --socket /work/daemon.sock --pid 123 --label part1 \
//!       --duration 6 --out /work/blind/results/part1.json \
//!       [--baseline <session-id>] [--sample-hz 249]

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

struct Args {
    socket: PathBuf,
    jprof: PathBuf,
    pid: u32,
    label: String,
    duration_sec: u64,
    sample_hz: u32,
    out: Option<PathBuf>,
    baseline: Option<String>,
    jfr: bool,
}

fn parse_args() -> Result<Args> {
    let mut args = std::env::args().skip(1);
    let mut socket = None;
    let mut jprof = PathBuf::from("/opt/jprof/jprof");
    let mut pid = None;
    let mut label = String::from("mode");
    let mut duration_sec = 6u64;
    let mut sample_hz = 249u32;
    let mut out = None;
    let mut baseline = None;
    let mut jfr = true;
    while let Some(arg) = args.next() {
        let mut value = |flag: &str| -> Result<String> {
            args.next()
                .with_context(|| format!("{flag} requires a value"))
        };
        match arg.as_str() {
            "--socket" => socket = Some(PathBuf::from(value("--socket")?)),
            "--jprof" => jprof = PathBuf::from(value("--jprof")?),
            "--pid" => {
                pid = Some(
                    value("--pid")?
                        .parse()
                        .context("--pid must be an integer")?,
                )
            }
            "--label" => label = value("--label")?,
            "--duration" => {
                duration_sec = value("--duration")?
                    .parse()
                    .context("--duration must be an integer")?
            }
            "--sample-hz" => {
                sample_hz = value("--sample-hz")?
                    .parse()
                    .context("--sample-hz must be an integer")?
            }
            "--out" => out = Some(PathBuf::from(value("--out")?)),
            "--baseline" => baseline = Some(value("--baseline")?),
            "--no-jfr" => jfr = false,
            "--jfr" => jfr = true,
            "-h" | "--help" => {
                println!(
                    "usage: blind_probe --socket <path> --pid <pid> [--label <name>] \
                     [--duration <sec>] [--sample-hz <hz>] [--out <json>] \
                     [--baseline <session-id>] [--no-jfr]"
                );
                std::process::exit(0);
            }
            other => bail!("unknown argument {other}"),
        }
    }
    Ok(Args {
        socket: socket.context("--socket is required")?,
        jprof,
        pid: pid.context("--pid is required")?,
        label,
        duration_sec,
        sample_hz,
        out,
        baseline,
        jfr,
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

fn as_u64(value: &Value) -> u64 {
    value.as_u64().unwrap_or(0)
}

fn as_f64(value: &Value) -> f64 {
    value.as_f64().unwrap_or(0.0)
}

fn one_line(value: &str) -> String {
    value.replace(['\n', '\r'], " ")
}

fn print_stack_lines(label: &str, kind: &str, stacks: &Value, limit: usize) {
    let lines = stacks["lines"].as_array().cloned().unwrap_or_default();
    for line in lines.iter().take(limit) {
        println!(
            "MODE[{label}] STACK[{kind}]: {}",
            one_line(line.as_str().unwrap_or(""))
        );
    }
}

fn main() -> Result<()> {
    let args = parse_args()?;
    let label = args.label.clone();
    let mut mcp = McpChild::spawn(&args)?;

    let init = mcp.call(
        "initialize",
        json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "jprof-blind-probe", "version": "0.1.0"}
        }),
    )?;
    let protocol = init["protocolVersion"]
        .as_str()
        .context("initialize did not return protocolVersion")?;
    mcp.notify("notifications/initialized", json!({}))?;
    println!("MODE[{label}] INIT: PASS protocol={protocol}");

    let tools = mcp.call("tools/list", json!({}))?;
    let tools = tools["tools"]
        .as_array()
        .context("tools/list result has no tools array")?;
    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap_or("<missing>"))
        .collect();
    if names.len() != 9
        || !names.contains(&"configure_probes")
        || !names.contains(&"capture_window")
        || !names.contains(&"get_overview")
        || !names.contains(&"get_folded_stacks")
    {
        bail!("tools/list did not expose the expected tool surface: {names:?}");
    }
    println!("MODE[{label}] TOOLS: PASS count={}", names.len());

    let configure = mcp.tool(
        "configure_probes",
        json!({
            "pid": args.pid,
            "sample_hz": args.sample_hz,
            "enable_offcpu": true,
            "enable_futex": true
        }),
    )?;
    println!(
        "MODE[{label}] CONFIGURE: PASS pid={} sample_hz={} offcpu={} futex={}",
        args.pid, configure["sample_hz"], configure["enable_offcpu"], configure["enable_futex"]
    );

    let capture = mcp.tool(
        "capture_window",
        json!({
            "pid": args.pid,
            "duration_sec": args.duration_sec,
            "label": args.label,
            "enable_jfr": args.jfr
        }),
    )?;
    let session_id = capture["session_id"]
        .as_str()
        .context("capture_window did not return session_id")?
        .to_string();
    println!(
        "MODE[{label}] CAPTURE: PASS session={session_id} duration_ms={:.1} cpu_samples={} \
         off_cpu_waits={} futex_count={} dropped_events={} jfr_available={}",
        as_f64(&capture["duration_ms"]),
        as_u64(&capture["cpu_samples"]),
        as_u64(&capture["off_cpu_waits"]),
        as_u64(&capture["futex"]["count"]),
        as_u64(&capture["dropped_events"]),
        capture["jfr"]["available"].as_bool().unwrap_or(false)
    );

    let overview = mcp.tool("get_overview", json!({"session_id": session_id}))?;
    let jfr = &overview["jfr"];
    let gc_count = as_u64(&jfr["gc_phase_pause"]["count"]);
    let gc_total_ms = as_f64(&jfr["gc_phase_pause"]["total_ms"]);
    let sp_count = as_u64(&jfr["safepoint"]["begin"]["count"]);
    let sp_total_ms = as_f64(&jfr["safepoint"]["pause_total_ms"]);
    let pmu = &overview["pmu"];
    println!(
        "MODE[{label}] OVERVIEW: cpu_samples={} cpu_ms={:.3} off_cpu_samples={} \
         off_cpu_ms={:.3} futex_count={} futex_ms={:.3} pmu_available={} \
         jfr_available={} jfr_gc_count={} jfr_gc_ms={:.3} \
         jfr_safepoint_count={} jfr_safepoint_ms={:.3}",
        as_u64(&overview["cpu"]["sample_count"]),
        as_f64(&overview["cpu"]["total_ns"]) / 1_000_000.0,
        as_u64(&overview["off_cpu"]["sample_count"]),
        as_f64(&overview["off_cpu"]["total_ms"]),
        as_u64(&overview["futex"]["count"]),
        as_f64(&overview["futex"]["total_ms"]),
        pmu["available"].as_bool().unwrap_or(false),
        jfr["available"].as_bool().unwrap_or(false),
        gc_count,
        gc_total_ms,
        sp_count,
        sp_total_ms
    );
    println!(
        "MODE[{label}] PMU: available={} ipc={} reason={}",
        pmu["available"].as_bool().unwrap_or(false),
        pmu["ipc"],
        one_line(pmu["reason"].as_str().unwrap_or(""))
    );
    if let Some(sites) = overview["futex"]["lock_sites"].as_array() {
        for site in sites.iter().take(5) {
            println!(
                "MODE[{label}] FUTEX-SITE: thread={} waits={} total_ms={:.3} stack={}",
                site["thread_name"].as_str().unwrap_or(""),
                as_u64(&site["sample_count"]),
                as_f64(&site["total_ms"]),
                one_line(site["stack_text"].as_str().unwrap_or(""))
            );
        }
    }

    let mut stacks = serde_json::Map::new();
    for kind in ["cpu", "off_cpu", "futex"] {
        let result = mcp.tool(
            "get_folded_stacks",
            json!({"session_id": session_id, "kind": kind, "min_pct": 0.5}),
        )?;
        println!(
            "MODE[{label}] FOLDED[{kind}]: total_samples={} returned_samples={} \
             returned_rows={} pruned_pct={:.3}",
            as_u64(&result["total_samples"]),
            as_u64(&result["returned_samples"]),
            as_u64(&result["returned_rows"]),
            as_f64(&result["pruned_pct"])
        );
        print_stack_lines(&label, kind, &result, 6);
        stacks.insert(kind.to_string(), result);
    }

    let mut diff = Value::Object(serde_json::Map::new());
    if let Some(baseline) = &args.baseline {
        if baseline != &session_id {
            let mut per_kind = serde_json::Map::new();
            for kind in ["cpu", "off_cpu", "futex"] {
                let result = mcp.tool(
                    "diff_sessions",
                    json!({
                        "baseline_id": baseline,
                        "candidate_id": session_id,
                        "kind": kind,
                        "min_delta_pct": 1.0
                    }),
                )?;
                let positive = result["stacks"]["positive"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                println!(
                    "MODE[{label}] DIFF[{kind}]: baseline={baseline} positive={} \
                     negative={}",
                    positive.len(),
                    result["stacks"]["negative"]
                        .as_array()
                        .map(|rows| rows.len())
                        .unwrap_or(0)
                );
                for row in positive.iter().take(3) {
                    println!(
                        "MODE[{label}] DIFF-TOP[{kind}]: delta_pct={:.3} {}",
                        as_f64(&row["delta_pct"]),
                        one_line(row["stack_text"].as_str().unwrap_or(""))
                    );
                }
                per_kind.insert(kind.to_string(), result);
            }
            diff = Value::Object(per_kind);
        }
    }

    let result = json!({
        "label": args.label,
        "pid": args.pid,
        "duration_sec": args.duration_sec,
        "sample_hz": args.sample_hz,
        "enable_jfr": args.jfr,
        "session_id": session_id,
        "initialize": init,
        "tools": names,
        "configure": configure,
        "capture": capture,
        "overview": overview,
        "stacks": stacks,
        "baseline": args.baseline,
        "diff": diff,
    });
    if let Some(path) = &args.out {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        std::fs::write(path, serde_json::to_vec_pretty(&result)?)
            .with_context(|| format!("writing probe result to {}", path.display()))?;
    }
    println!(
        "MODE[{label}] DONE: PASS session={}",
        result["session_id"].as_str().unwrap_or("")
    );
    Ok(())
}
