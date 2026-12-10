//! Root-VM MCP query check for declarative custom probes.
//!
//! The CLI gate has already produced a session.  This client starts a real
//! `jprof mcp` stdio server against the daemon and verifies the custom-probe
//! tools are listed and return persisted rows.
//!
//! Usage:
//!   custom_probe_vm_client --socket /work/custom-daemon.sock \
//!       --session <id> [--jprof /opt/jprof/jprof]

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

struct Args {
    socket: PathBuf,
    session: String,
    jprof: PathBuf,
    pids: Vec<u32>,
}

fn parse_args() -> Result<Args> {
    let mut args = std::env::args().skip(1);
    let mut socket = None;
    let mut session = None;
    let mut jprof = PathBuf::from("/opt/jprof/jprof");
    let mut pids = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => socket = Some(PathBuf::from(next(&mut args, "--socket")?)),
            "--session" => session = Some(next(&mut args, "--session")?),
            "--jprof" => jprof = PathBuf::from(next(&mut args, "--jprof")?),
            "--pid" => pids.push(
                next(&mut args, "--pid")?
                    .parse::<u32>()
                    .context("--pid must be an integer")?,
            ),
            other => bail!("unknown argument {other}"),
        }
    }
    Ok(Args {
        socket: socket.context("--socket is required")?,
        session: session.context("--session is required")?,
        jprof,
        pids,
    })
}

fn next(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String> {
    args.next()
        .with_context(|| format!("{flag} requires a value"))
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
        let stdin = child.stdin.take().context("MCP child has no stdin")?;
        let stdout = BufReader::new(child.stdout.take().context("MCP child has no stdout")?);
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
        let message = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let line = serde_json::to_string(&message)?;
        self.stdin.write_all(line.as_bytes())?;
        self.stdin.write_all(b"\n")?;
        self.stdin.flush()?;
        let mut response = String::new();
        let read = self.stdout.read_line(&mut response)?;
        if read == 0 {
            bail!("MCP server closed before responding to {method}");
        }
        let response: Value = serde_json::from_str(&response)
            .with_context(|| format!("parsing MCP response for {method}"))?;
        if let Some(error) = response.get("error") {
            bail!("MCP error for {method}: {error}");
        }
        Ok(response.get("result").cloned().unwrap_or(Value::Null))
    }

    fn tool(&mut self, name: &str, arguments: Value) -> Result<Value> {
        let result = self.request("tools/call", json!({"name": name, "arguments": arguments}))?;
        if result["isError"] == true {
            bail!("tool {name} failed: {}", result["content"][0]["text"]);
        }
        let text = result["content"][0]["text"]
            .as_str()
            .context("tool response has no text content")?;
        serde_json::from_str(text).with_context(|| format!("parsing {name} payload"))
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn main() -> Result<()> {
    let args = parse_args()?;
    let mut mcp = Mcp::spawn(&args)?;
    mcp.request(
        "initialize",
        json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "custom-probe-gate", "version": "1"}
        }),
    )?;
    let tools = mcp.request("tools/list", json!({}))?;
    let names: Vec<&str> = tools["tools"]
        .as_array()
        .context("tools/list has no tools")?
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    for expected in [
        "get_custom_probes",
        "get_custom_probe_stacks",
        "get_custom_probe_histograms",
        "get_custom_probe_latency",
        "get_custom_probe_outliers",
    ] {
        if !names.contains(&expected) {
            bail!("tools/list is missing {expected}: {names:?}");
        }
    }

    if !args.pids.is_empty() {
        let configured = mcp.tool(
            "configure_probes",
            json!({
                "pids": args.pids,
                "custom_probes": [
                    {
                        "name": "mcp_ring_enqueue",
                        "kind": "uprobe",
                        "binary": "/opt/jprof/custom-ring-bench",
                        "symbol": "ring_enqueue",
                        "args": [
                            {"name": "ring", "index": 0, "kind": "ptr"},
                            {"name": "seq", "index": 1, "kind": "u64"}
                        ],
                        "arg_histogram": "seq",
                        "pair": {"name": "mcp_ring", "role": "start", "key": "seq", "threshold_ns": 50000}
                    },
                    {
                        "name": "mcp_ring_dequeue",
                        "kind": "uprobe",
                        "binary": "/opt/jprof/custom-ring-bench",
                        "symbol": "ring_dequeue",
                        "args": [
                            {"name": "ring", "index": 0, "kind": "ptr"},
                            {"name": "seq", "index": 1, "kind": "u64"}
                        ],
                        "pair": {"name": "mcp_ring", "role": "end", "key": "seq", "threshold_ns": 50000}
                    }
                ]
            }),
        )?;
        if configured["custom_probes"]
            .as_array()
            .map(|p| p.len())
            .unwrap_or(0)
            < 2
        {
            bail!("configure_probes did not echo the custom probes: {configured}");
        }
        let capture = mcp.tool(
            "capture_window",
            json!({"duration_sec": 2, "label": "custom-mcp-capture"}),
        )?;
        let mcp_session = capture["session_id"]
            .as_str()
            .context("MCP capture returned no session_id")?;
        let mcp_probes = mcp.tool("get_custom_probes", json!({"session_id": mcp_session}))?;
        if mcp_probes["count"].as_u64().unwrap_or(0) < 2 {
            bail!("MCP capture did not persist custom probes: {mcp_probes}");
        }
        if mcp_probes["pairs"][0]["count"].as_u64().unwrap_or(0) == 0 {
            bail!("MCP capture pair had no completions: {mcp_probes}");
        }
        let mcp_outliers = mcp.tool(
            "get_custom_probe_outliers",
            json!({"session_id": mcp_session, "limit": 5}),
        )?;
        if mcp_outliers["count"].as_u64().unwrap_or(0) == 0 {
            bail!("MCP capture had no custom outliers: {mcp_outliers}");
        }
        println!(
            "MCP-CAPTURE: PASS session={mcp_session} probes={}",
            mcp_probes["count"]
        );
    }

    let session = &args.session;
    let probes = mcp.tool("get_custom_probes", json!({"session_id": session}))?;
    if probes["count"].as_u64().unwrap_or(0) < 6 {
        bail!("expected at least 6 custom probes: {probes}");
    }
    if probes["pairs"][0]["count"].as_u64().unwrap_or(0) == 0 {
        bail!("expected a non-empty ring latency pair: {probes}");
    }
    let stacks = mcp.tool(
        "get_custom_probe_stacks",
        json!({"session_id": session, "probe_id": 1, "limit": 10}),
    )?;
    if stacks["count"].as_u64().unwrap_or(0) == 0 {
        bail!("expected ring_enqueue stack rows: {stacks}");
    }
    let hist = mcp.tool(
        "get_custom_probe_histograms",
        json!({"session_id": session, "probe_id": 1}),
    )?;
    if hist["count"].as_u64().unwrap_or(0) == 0 {
        bail!("expected ring_enqueue histogram rows: {hist}");
    }
    let latency = mcp.tool(
        "get_custom_probe_latency",
        json!({"session_id": session, "pair_id": 0}),
    )?;
    if latency["count"].as_u64().unwrap_or(0) == 0 {
        bail!("expected a ring latency pair: {latency}");
    }
    let outliers = mcp.tool(
        "get_custom_probe_outliers",
        json!({"session_id": session, "pair_id": 0, "limit": 5}),
    )?;
    if outliers["count"].as_u64().unwrap_or(0) == 0 {
        bail!("expected persisted ring outliers: {outliers}");
    }
    let details = mcp.tool("get_session_details", json!({"session_id": session}))?;
    if details["custom_probes"]["count"].as_u64().unwrap_or(0) < 6 {
        bail!("get_session_details omitted custom probes: {details}");
    }

    // The CLI capture configured clock_gettime and futex presets; both the
    // pair-wide rows and the bounded per-thread slices must be present.
    let syscalls = mcp.tool("get_syscalls", json!({"session_id": session}))?;
    if syscalls["count"].as_u64().unwrap_or(0) == 0 {
        bail!("expected configured syscall presets: {syscalls}");
    }
    let syscall_thread_rows: usize = syscalls["syscalls"]
        .as_array()
        .map(|rows| {
            rows.iter()
                .map(|row| row["threads"].as_array().map_or(0, Vec::len))
                .sum()
        })
        .unwrap_or(0);
    if syscall_thread_rows == 0 {
        bail!("expected per-thread syscall slices: {syscalls}");
    }
    println!(
        "SYSCALL-THREADS: PASS presets={} thread_rows={syscall_thread_rows}",
        syscalls["count"]
    );

    println!(
        "CUSTOM-MCP: PASS probes={} stacks={} hist={} latency={} outliers={}",
        probes["count"], stacks["count"], hist["count"], latency["count"], outliers["count"]
    );
    Ok(())
}
