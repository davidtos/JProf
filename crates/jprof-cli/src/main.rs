//! `jprof` command-line interface.
//!
//! Phase 0: `env`. Phase 1: `record` (JVMTI inline expansion + eBPF CPU/off-CPU
//! sampling → SQLite) and `summarize`. `doctor` reports bare-metal readiness.

mod doctor;
mod sample;

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use jprof_bpf::collector::{capture, ProbeConfig, MAX_CAPTURE_SECS};
use jprof_common::{
    annotate_mappings, build_syscall_probe_specs, c2c_config_value, c2c_repeat_summary,
    capture_c2c, create_session_at, detect_c2c_availability, diff_sessions, expand_process_group,
    finish_session, insert_custom_probe_rows, insert_folded_stacks, insert_handoff_latency,
    insert_methods, insert_thread_cpu, insert_uring_histograms, insert_uring_outliers,
    load_c2c_hotspots, load_custom_probe_histograms, load_custom_probe_latency,
    load_custom_probe_outliers, load_custom_probe_pair_threads, load_custom_probes,
    load_env_snapshot, load_folded_stacks, load_handoff_latency, load_pmu_window, load_session,
    load_thread_cpu, merge_c2c_captures, mono_now_ns, normalize_jfr_event_names,
    normalize_jfr_pair_specs, normalize_jfr_series_specs, normalize_target_pids, open_db,
    persist_pmu_window, replace_c2c_hotspots, require_alive, session_target_pids,
    thread_cpu_totals, update_session_c2c_config, upsert_session_metadata, wall_iso8601_now,
    C2cCapture, CpuAccountingSession, CustomProbeSpec, EnvSnapshot, HardwareSnapshot, JfrCapture,
    JfrPairSpec, JfrSeriesSpec, JfrSession, PmuSession, SessionRecord, DEFAULT_C2C_CAPTURE_SECS,
    MAX_C2C_CAPTURE_SECS, MAX_C2C_REPEATS, MAX_CUSTOM_PROBES, MAX_JFR_METHODS, MAX_JFR_PAIR_SPECS,
    MAX_JFR_SERIES_SPECS,
};
use jprof_daemon::pipeline::{
    build_custom_probe_rows, build_folded_rows, build_handoff_rows, build_uring_histogram_rows,
    build_uring_outlier_rows, futex_summary_json, load_symbolizers, methods_from_symbolizers,
    uring_summary_json,
};
use jprof_symbolizer::{java_frames_for_pc, JitLog};
use serde_json::{json, Value};

#[derive(Debug, Parser)]
#[command(
    name = "jprof",
    version,
    about = "Unified Linux Java + eBPF profiler (JVMTI inline attribution + kernel stacks)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Capture the target JVM's environment into a session database.
    Env(EnvArgs),
    /// Sample CPU/off-CPU stacks for a bounded window and store a session.
    Record(RecordArgs),
    /// Print an aggregated summary of a recorded session.
    Summarize(SummarizeArgs),
    /// Print collector series pushed into a session by `jprof sample`.
    Series(SeriesArgs),
    /// Run the privileged collector daemon (Unix socket + JSON-RPC).
    Daemon(DaemonArgs),
    /// Run the unprivileged MCP stdio server that talks to the daemon.
    Mcp(McpArgs),
    /// Compare two sessions (KPI deltas + differential folded stacks).
    Diff(DiffArgs),
    /// Capture cache-line contention / false-sharing hotspots with perf c2c.
    C2c(C2cArgs),
    /// Sample counters from a mapped file and push them to a live session.
    Sample(sample::SampleArgs),
    /// Check this host and JVM toolchain for a bare-metal validation run.
    Doctor(DoctorArgs),
    /// Run a command under the JVMTI agent and capture it through the daemon.
    Run(RunArgs),
}

#[derive(Debug, Args)]
struct C2cArgs {
    /// Target process id. Repeatable: --pid A --pid B analyzes both halves of
    /// a shared-memory ring / IPC pipeline in one c2c report.
    #[arg(long = "pid", action = clap::ArgAction::Append, value_name = "PID")]
    pid: Vec<u32>,

    /// Comma-separated target process ids, e.g. --pids 1234,5678 (max 16).
    #[arg(long, value_delimiter = ',', value_name = "PIDS")]
    pids: Vec<u32>,

    /// Expand this process group to concrete PIDs at capture time.
    #[arg(long, value_name = "PGID")]
    pgid: Option<u32>,

    /// Bounded perf c2c capture duration in seconds (1..=10).
    #[arg(long, default_value_t = DEFAULT_C2C_CAPTURE_SECS)]
    duration: u64,

    /// Repeat the capture N times (1..=5) to measure run-to-run variation.
    /// Each run lasts --duration seconds; HITM/s and group consistency are
    /// reported across runs.
    #[arg(long, default_value_t = 1, value_name = "N")]
    repeat: u32,

    /// SQLite session database to create or append to.
    #[arg(long, value_name = "PATH")]
    db: PathBuf,

    /// Attach results to an existing session id instead of creating a c2c-only
    /// session. Without --pid/--pids/--pgid the session's target set is used.
    #[arg(long)]
    session: Option<String>,

    /// Optional human-readable label for a new c2c-only session.
    #[arg(long)]
    label: Option<String>,

    /// Print the complete result as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct EnvArgs {
    /// Target JVM process id.
    pid: u32,

    /// SQLite session database to create or append to.
    #[arg(long, value_name = "PATH")]
    db: PathBuf,

    /// Optional human-readable session label.
    #[arg(long)]
    label: Option<String>,
}

#[derive(Debug, Args)]
struct RecordArgs {
    /// Target process id. Repeatable: --pid A --pid B records both sides of an
    /// IPC channel on one CLOCK_MONOTONIC timeline.
    #[arg(long = "pid", action = clap::ArgAction::Append, value_name = "PID")]
    pid: Vec<u32>,

    /// Comma-separated target process ids, e.g. --pids 1234,5678 (max 16).
    #[arg(long, value_delimiter = ',', value_name = "PIDS")]
    pids: Vec<u32>,

    /// Expand this process group to concrete PIDs at configure time.
    #[arg(long, value_name = "PGID")]
    pgid: Option<u32>,

    /// Capture duration in seconds (1..=60).
    #[arg(long)]
    duration: u64,

    /// SQLite session database to create or append to.
    #[arg(long, value_name = "PATH")]
    db: PathBuf,

    /// Optional human-readable session label.
    #[arg(long)]
    label: Option<String>,

    /// Sampling frequency in Hz (1..=1999, default 999).
    #[arg(long, default_value_t = 999)]
    sample_hz: u32,

    /// Disable off-CPU sched_switch tracking.
    #[arg(long)]
    no_offcpu: bool,

    /// Restrict sampling to these thread ids (comma separated).
    #[arg(long, value_delimiter = ',')]
    tids: Vec<u32>,

    /// Disable Phase 4 futex wait contention tracking (enabled by default).
    #[arg(long)]
    no_futex: bool,

    /// Capture an optional JFR sidecar (GC/safepoint pause totals and JDK 25+
    /// method timing) for every target JVM.
    #[arg(long)]
    jfr: bool,

    /// JEP 520 on-demand method timing filter, e.g. --jfr-method LockBench::work
    /// (repeatable, at most 5). Requires --jfr and a target JDK 25+.
    #[arg(long = "jfr-method", action = clap::ArgAction::Append, value_name = "CLASS::METHOD")]
    jfr_methods: Vec<String>,

    /// Arbitrary JFR event type to capture and aggregate, e.g.
    /// --jfr-event com.example.QueueEnqueue (repeatable, at most 16).
    /// Requires --jfr. No event-specific fields are assumed.
    #[arg(long = "jfr-event", action = clap::ArgAction::Append, value_name = "EVENT")]
    jfr_events: Vec<String>,

    /// JSON file with start/end JFR pairing specs (array, or an object with a
    /// `pairs` array). Requires --jfr. Pairing events are added to the
    /// custom-event capture automatically.
    #[arg(long = "jfr-pair-spec", action = clap::ArgAction::Append, value_name = "PATH")]
    jfr_pair_spec: Vec<PathBuf>,

    /// JSON file with bounded numeric time-series specs (array, or an object
    /// with a `series` array). Requires --jfr. Each spec names an event, a
    /// numeric field, an optional `group_by` field and an optional bucket_ms.
    #[arg(long = "jfr-series", action = clap::ArgAction::Append, value_name = "PATH")]
    jfr_series: Vec<PathBuf>,

    /// Attach io_uring tracepoints and aggregate completion latency.
    #[arg(long)]
    uring: bool,

    /// Attach block_rq_issue/complete and stitch block latency to uring ops.
    #[arg(long)]
    block_io: bool,

    /// Emit an individual io_uring outlier only at/above this latency (us).
    #[arg(long, default_value_t = 1000)]
    uring_min_latency_us: u32,

    /// Declarative custom-probe JSON file (array, or an object with a
    /// `probes` array). Repeatable; all files are concatenated.
    #[arg(long = "probe-spec", action = clap::ArgAction::Append, value_name = "PATH")]
    probe_spec: Vec<PathBuf>,

    /// Built-in syscall latency profile, e.g. --syscall futex --syscall
    /// clock_gettime (repeatable, at most 16).
    #[arg(long = "syscall", action = clap::ArgAction::Append, value_name = "NAME")]
    syscalls: Vec<String>,

    /// Capture stacks for syscall enter/exit probes (default off).
    #[arg(long)]
    syscall_stacks: bool,

    /// Syscall outlier threshold in microseconds (default 10; 0 disables).
    #[arg(long, default_value_t = 10)]
    syscall_threshold_us: u64,
}

#[derive(Debug, Args)]
struct DaemonArgs {
    /// Unix domain socket to listen on.
    #[arg(long, default_value = jprof_daemon::DEFAULT_SOCKET, value_name = "PATH")]
    socket: PathBuf,

    /// SQLite session database owned by the daemon.
    #[arg(long, value_name = "PATH")]
    db: PathBuf,

    /// Group name or numeric GID that owns the daemon socket (for unprivileged
    /// MCP clients). Requires privilege to `chown`; systemd sets this to `jprof`.
    #[arg(long, value_name = "GROUP")]
    socket_group: Option<String>,

    /// Octal permission mode for the daemon socket (default 0660, so clients
    /// in `--socket-group` can connect).
    #[arg(long, default_value = "0660", value_name = "MODE")]
    socket_mode: String,
}

#[derive(Debug, Args)]
struct DoctorArgs {
    /// Print the complete machine-readable report as one JSON line.
    #[arg(long)]
    json: bool,

    /// When --json is set, also write the human PASS/WARN/FAIL report to this
    /// file (one doctor run, consistent evidence for scripts).
    #[arg(long, value_name = "PATH")]
    human_output: Option<PathBuf>,

    /// Daemon socket path whose parent directory should be writable.
    #[arg(long, default_value = jprof_daemon::DEFAULT_SOCKET, value_name = "PATH")]
    socket: PathBuf,

    /// SQLite session database path whose parent directory should be writable.
    #[arg(
        long,
        default_value = "/var/lib/jprof/sessions.db",
        value_name = "PATH"
    )]
    db: PathBuf,

    /// JVMTI agent .so to check. Defaults to JPROF_AGENT, the in-tree build,
    /// the install prefix and common system locations.
    #[arg(long, value_name = "PATH")]
    agent: Option<PathBuf>,

    /// JDK root to check (defaults to $JAVA_HOME).
    #[arg(long, value_name = "PATH")]
    java_home: Option<PathBuf>,

    /// `java` executable to run (defaults to $JAVA_HOME/bin/java then PATH).
    #[arg(long, value_name = "PATH")]
    java: Option<PathBuf>,

    /// `jcmd` executable to run (defaults to $JPROF_JCMD, $JAVA_HOME/bin/jcmd,
    /// then PATH).
    #[arg(long, value_name = "PATH")]
    jcmd: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct RunArgs {
    /// Capture duration in seconds (1..=60).
    #[arg(long, default_value_t = 10)]
    duration: u64,

    /// Seconds to wait after spawning the child before capture starts
    /// (JVM startup / benchmark warmup; fractional values are accepted).
    #[arg(long, default_value_t = 0.0)]
    delay: f64,

    /// Only profile a JVM whose main class/package matches this prefix via the
    /// agent `filter=` option. Wrapper JVMs launched under JAVA_TOOL_OPTIONS
    /// (Gradle/Maven daemons) then disable the agent without writing a
    /// .jitbin, e.g. --filter com.example.Bench.
    #[arg(long, value_name = "PKG")]
    filter: Option<String>,

    /// Optional human-readable session label.
    #[arg(long, value_name = "NAME")]
    label: Option<String>,

    /// Daemon Unix socket used to start the capture.
    #[arg(long, default_value = jprof_daemon::DEFAULT_SOCKET, value_name = "PATH")]
    socket: PathBuf,

    /// JVMTI agent .so injected through JAVA_TOOL_OPTIONS. Defaults to
    /// $JPROF_AGENT, then /usr/local/lib/jprof/libjprof_agent.so.
    #[arg(long, value_name = "PATH")]
    agent: Option<PathBuf>,

    /// Print the capture result as one JSON line instead of the terminal
    /// summary.
    #[arg(long)]
    json: bool,

    /// Command to run, after `--`, e.g. `jprof run -- java -jar bench.jar`.
    #[arg(last = true, required = true, value_name = "COMMAND")]
    command: Vec<String>,
}

#[derive(Debug, Args)]
struct McpArgs {
    /// Unix domain socket of a running `jprof daemon`.
    #[arg(long, default_value = jprof_daemon::DEFAULT_SOCKET, value_name = "PATH")]
    socket: PathBuf,
}

#[derive(Debug, Args)]
struct DiffArgs {
    /// SQLite session database containing both sessions.
    #[arg(long, value_name = "PATH")]
    db: PathBuf,

    /// Baseline session id.
    #[arg(long)]
    baseline: String,

    /// Candidate session id.
    #[arg(long)]
    candidate: String,

    /// Folded-stack kind to diff.
    #[arg(long, default_value = "cpu")]
    kind: String,

    /// Prune differential stacks below this percentage-point change.
    #[arg(long, default_value_t = 5.0)]
    min_delta_pct: f64,

    /// Print compact JSON instead of pretty JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct SummarizeArgs {
    /// SQLite session database.
    #[arg(long, value_name = "PATH")]
    db: PathBuf,

    /// Session id to summarize.
    #[arg(long)]
    session: String,
}

#[derive(Debug, Args)]
struct SeriesArgs {
    /// SQLite session database.
    #[arg(long, value_name = "PATH")]
    db: PathBuf,

    /// Session id that received collector samples (`jprof sample`).
    #[arg(long)]
    session: String,

    /// Optional series name filter (exact match).
    #[arg(long, value_name = "NAME")]
    name: Option<String>,

    /// Bucket width in milliseconds for the per-group curve (1..=60000).
    #[arg(long, value_name = "MS")]
    bucket_ms: Option<u64>,

    /// Maximum series names to print (1..=100).
    #[arg(long, default_value_t = jprof_common::DEFAULT_SERIES_LIMIT)]
    limit: usize,

    /// Print the complete result as JSON.
    #[arg(long)]
    json: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Env(args) => run_env(args),
        Command::Record(args) => run_record(args),
        Command::Summarize(args) => run_summarize(args),
        Command::Series(args) => run_series(args),
        Command::Daemon(args) => {
            let mode = jprof_daemon::parse_socket_mode(&args.socket_mode)?;
            jprof_daemon::serve_with_options(
                &args.socket,
                &args.db,
                &jprof_daemon::SocketOptions {
                    group: args.socket_group,
                    mode,
                },
            )
        }
        Command::Mcp(args) => jprof_mcp::run_stdio(&args.socket),
        Command::Diff(args) => run_diff(args),
        Command::C2c(args) => run_c2c(args),
        Command::Sample(args) => sample::run(args),
        Command::Doctor(args) => run_doctor(args),
        Command::Run(args) => run_run(args),
    }
}

fn run_doctor(args: DoctorArgs) -> Result<()> {
    let options = doctor::DoctorOptions {
        socket: args.socket.clone(),
        db: args.db.clone(),
        agent: args.agent,
        java_home: args.java_home,
        java: args.java,
        jcmd: args.jcmd,
    };
    let report = doctor::collect(&options)?;
    if args.json {
        println!("{}", serde_json::to_string(&report.to_json())?);
        if let Some(path) = &args.human_output {
            std::fs::write(path, doctor::format_human(&report, &args.socket, &args.db))
                .with_context(|| format!("writing human doctor report to {}", path.display()))?;
        }
    } else {
        doctor::print_human(&report, &args.socket, &args.db);
    }
    if report.exit_code() != 0 {
        std::process::exit(report.exit_code());
    }
    Ok(())
}

/// Default installed agent path; `--agent` or `$JPROF_AGENT` override it for
/// in-tree development.
const DEFAULT_AGENT_PATH: &str = "/usr/local/lib/jprof/libjprof_agent.so";

/// Minimal newline-delimited JSON-RPC client for the daemon socket.
struct DaemonRpc {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
    next_id: u64,
}

impl DaemonRpc {
    fn connect(path: &Path) -> Result<Self> {
        let stream = UnixStream::connect(path)
            .with_context(|| format!("connecting to jprof daemon at {}", path.display()))?;
        let reader = BufReader::new(stream.try_clone().context("cloning daemon socket")?);
        Ok(Self {
            reader,
            writer: stream,
            next_id: 1,
        })
    }

    fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        let request = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let line = serde_json::to_string(&request).context("serializing daemon request")?;
        self.writer
            .write_all(line.as_bytes())
            .and_then(|_| self.writer.write_all(b"\n"))
            .and_then(|_| self.writer.flush())
            .with_context(|| format!("writing daemon request {method}"))?;
        let mut response_line = String::new();
        let read = self
            .reader
            .read_line(&mut response_line)
            .with_context(|| format!("reading daemon response for {method}"))?;
        if read == 0 {
            bail!("jprof daemon closed the connection before responding to {method}");
        }
        let response: Value =
            serde_json::from_str(&response_line).context("parsing daemon response")?;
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

fn validate_filter(filter: &str) -> Result<()> {
    if filter.is_empty()
        || filter
            .chars()
            .any(|c| c.is_whitespace() || c == ',' || c == '=' || c == ';')
    {
        bail!(
            "--filter must be a non-empty class/package prefix without whitespace, ',', '=' or ';'"
        );
    }
    Ok(())
}

/// Build the JAVA_TOOL_OPTIONS value injected into the child.
///
/// The existing value (if any) is preserved and our flags are appended, so a
/// later `-agentpath:` wins over an earlier one in the JVM's option processing.
fn merged_java_tool_options(
    existing: Option<&str>,
    agent: &Path,
    filter: Option<&str>,
) -> Result<String> {
    let mut agent_option = format!("-agentpath:{}", agent.display());
    if let Some(filter) = filter {
        validate_filter(filter)?;
        agent_option.push_str(&format!("=filter={filter}"));
    }
    let flags = format!(
        "-XX:+PreserveFramePointer -XX:+UnlockDiagnosticVMOptions \
         -XX:+DebugNonSafepoints {agent_option}"
    );
    match existing.map(str::trim).filter(|value| !value.is_empty()) {
        Some(existing) => {
            // Drop a previous jprof agent from an inherited JAVA_TOOL_OPTIONS;
            // loading two copies would race on the same /tmp/jitbin.  Other
            // agents are preserved.
            let kept: Vec<&str> = existing
                .split_whitespace()
                .filter(|token| !(token.starts_with("-agentpath:") && token.contains("jprof")))
                .collect();
            if kept.is_empty() {
                Ok(flags)
            } else {
                Ok(format!("{} {flags}", kept.join(" ")))
            }
        }
        None => Ok(flags),
    }
}

fn resolve_agent_path(explicit: Option<PathBuf>) -> Result<PathBuf> {
    let path = explicit
        .or_else(|| std::env::var_os("JPROF_AGENT").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_AGENT_PATH));
    if !path.is_file() {
        bail!(
            "JVMTI agent {} not found; install it at {DEFAULT_AGENT_PATH}, pass --agent, \
             or set JPROF_AGENT",
            path.display()
        );
    }
    Ok(path)
}

fn run_run(args: RunArgs) -> Result<()> {
    if !(1..=MAX_CAPTURE_SECS).contains(&args.duration) {
        bail!("--duration must be in 1..={MAX_CAPTURE_SECS} seconds");
    }
    if !args.delay.is_finite() || args.delay < 0.0 {
        bail!("--delay must be a finite non-negative number of seconds");
    }
    if args.command.is_empty() {
        bail!("jprof run requires a command after `--`");
    }
    let agent = resolve_agent_path(args.agent)?;
    let tool_options = merged_java_tool_options(
        std::env::var("JAVA_TOOL_OPTIONS").ok().as_deref(),
        &agent,
        args.filter.as_deref(),
    )?;

    eprintln!(
        "jprof run: launching {} with the JVMTI agent; capture starts in {}s for {}s",
        args.command.join(" "),
        args.delay,
        args.duration
    );
    let mut child = StdCommand::new(&args.command[0])
        .args(&args.command[1..])
        .env("JAVA_TOOL_OPTIONS", &tool_options)
        .spawn()
        .with_context(|| format!("spawning {}", args.command[0]))?;
    let pid = child.id();

    if args.delay > 0.0 {
        std::thread::sleep(Duration::from_secs_f64(args.delay));
    }
    if let Some(status) = child.try_wait().context("polling child process")? {
        bail!(
            "child exited ({status}) before the capture started; nothing was captured for pid {pid}"
        );
    }

    let mut rpc = match DaemonRpc::connect(&args.socket) {
        Ok(rpc) => rpc,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
    };
    let mut capture_params = json!({
        "pid": pid,
        "duration_sec": args.duration,
    });
    if let Some(label) = &args.label {
        capture_params["label"] = Value::String(label.clone());
    }
    let capture = match rpc.call("capture_window", capture_params) {
        Ok(capture) => capture,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err.context("capture_window failed"));
        }
    };
    let Some(session_id) = capture
        .get("session_id")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
    else {
        let _ = child.kill();
        let _ = child.wait();
        bail!("daemon returned no session_id");
    };

    let stacks = rpc
        .call(
            "get_folded_stacks",
            json!({"session_id": session_id, "kind": "cpu", "min_pct": 1.0}),
        )
        .ok();

    if args.json {
        println!(
            "{}",
            serde_json::to_string(&json!({
                "session_id": session_id,
                "capture": capture,
            }))?
        );
    } else {
        print_run_summary(&session_id, &capture, stacks.as_ref());
    }

    // The benchmark may legitimately outlive the capture window.  Wait for it
    // so the wrapper is a drop-in replacement for running the command.
    match child.wait() {
        Ok(status) if !status.success() => {
            eprintln!("jprof run: child exited with {status}");
        }
        Ok(_) => {}
        Err(err) => eprintln!("jprof run: waiting for child failed: {err:#}"),
    }
    Ok(())
}

fn print_run_summary(session_id: &str, capture: &Value, stacks: Option<&Value>) {
    let number = |key: &str| {
        capture
            .get(key)
            .and_then(Value::as_u64)
            .map(|value| value.to_string())
            .unwrap_or_else(|| "n/a".to_string())
    };
    println!("session_id: {session_id}");
    println!("pid: {}", number("pid"));
    println!(
        "duration_ms: {:.1}",
        capture
            .get("duration_ms")
            .and_then(Value::as_f64)
            .unwrap_or(0.0)
    );
    println!("cpu_samples: {}", number("cpu_samples"));
    println!("off_cpu_waits: {}", number("off_cpu_waits"));
    println!("handoff_count: {}", number("handoff_count"));
    println!(
        "jfr: available={} reason={}",
        capture
            .pointer("/jfr/available")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        capture
            .pointer("/jfr/reason")
            .and_then(Value::as_str)
            .unwrap_or("not requested"),
    );
    println!(
        "cputime(lost_samples): {}",
        capture
            .pointer("/jfr/cputime/lost_samples")
            .and_then(Value::as_u64)
            .map(|value| value.to_string())
            .unwrap_or_else(|| "n/a".to_string())
    );
    if capture.get("stopped").and_then(Value::as_bool) == Some(true) {
        println!("stopped: true");
    }
    if let Some(reason) = capture
        .pointer("/instrumentation/reason")
        .and_then(Value::as_str)
    {
        println!("instrumentation_warning: {reason}");
    }
    if let Some(lines) = stacks
        .and_then(|stacks| stacks.get("lines"))
        .and_then(Value::as_array)
    {
        if !lines.is_empty() {
            println!("top CPU stacks (min 1%):");
            for line in lines.iter().take(5) {
                if let Some(line) = line.as_str() {
                    println!("  {line}");
                }
            }
        }
    }
}

fn run_env(args: EnvArgs) -> Result<()> {
    eprintln!(
        "jprof env: collecting environment for pid {} (jcmd VM.flags, sysfs, procfs)",
        args.pid
    );
    let env = EnvSnapshot::collect(args.pid)
        .with_context(|| format!("collecting environment for pid {}", args.pid))?;
    let hardware = HardwareSnapshot::collect(&[args.pid], &[]);

    let mut conn = open_db(&args.db)?;
    let config = json!({
        "command": "env",
        "spec_version": 2,
        "hardware": hardware.to_json(),
    });
    let created = create_session_at(
        &mut conn,
        args.pid,
        args.label.as_deref(),
        &config,
        &env,
        mono_now_ns(),
        &wall_iso8601_now(),
    )?;
    upsert_session_metadata(&conn, &created.id, "hardware", &hardware.to_json())?;

    let session = load_session(&conn, &created.id)?;
    let snapshot = load_env_snapshot(&conn, &created.id)?;

    println!("database: {}", args.db.display());
    print_session(&session);
    print_env(&snapshot);
    Ok(())
}

fn run_record(args: RecordArgs) -> Result<()> {
    if !(1..=MAX_CAPTURE_SECS).contains(&args.duration) {
        bail!("--duration must be in 1..={MAX_CAPTURE_SECS} seconds");
    }

    let target_pids = resolve_record_targets(&args.pid, &args.pids, args.pgid)?;
    require_alive(&target_pids)?;
    let primary_pid = target_pids[0];
    // Clock/governor/affinity hygiene is sampled before the BPF window, like
    // the daemon path; the values are persisted as session metadata.
    let hardware = HardwareSnapshot::collect(&target_pids, &args.tids);
    if args.jfr_methods.len() > MAX_JFR_METHODS {
        bail!(
            "--jfr-method was given {} times; JEP 520 method timing is capped at {MAX_JFR_METHODS}              methods per capture",
            args.jfr_methods.len()
        );
    }
    if !args.jfr_methods.is_empty() && !args.jfr {
        bail!("--jfr-method requires --jfr");
    }
    for method in &args.jfr_methods {
        if method.trim().is_empty() || method.contains(';') {
            bail!("invalid --jfr-method {method:?}: must be non-empty and must not contain ';'");
        }
    }
    if !args.jfr_events.is_empty() && !args.jfr {
        bail!("--jfr-event requires --jfr");
    }
    let jfr_events = normalize_jfr_event_names(&args.jfr_events)?;
    let jfr_pairs = load_jfr_pair_specs(&args.jfr_pair_spec)?;
    if !jfr_pairs.is_empty() && !args.jfr {
        bail!("--jfr-pair-spec requires --jfr");
    }
    let jfr_pairs = normalize_jfr_pair_specs(&jfr_pairs)?;
    let jfr_series = load_jfr_series_specs(&args.jfr_series)?;
    if !jfr_series.is_empty() && !args.jfr {
        bail!("--jfr-series requires --jfr");
    }
    let jfr_series = normalize_jfr_series_specs(&jfr_series)?;

    if !args.jfr_methods.is_empty() {
        eprintln!(
            "jprof record: WARNING: --jfr-method enables JEP 520 method timing, which \
             instruments method entries (including clock_gettime); PMU counters and \
             throughput from this run are not representative. Keep a clean PMU-only \
             run for headline numbers."
        );
    }

    let mut custom_probes = load_custom_probe_specs(&args.probe_spec)?;
    custom_probes.extend(build_syscall_probe_specs(
        &args.syscalls,
        args.syscall_stacks,
        args.syscall_threshold_us.saturating_mul(1_000),
    )?);
    if custom_probes.len() > MAX_CUSTOM_PROBES {
        bail!(
            "custom probes + syscall probes have {} entries; at most {MAX_CUSTOM_PROBES} are allowed",
            custom_probes.len()
        );
    }
    let config = ProbeConfig {
        target_pids: target_pids.clone(),
        sample_hz: args.sample_hz,
        tids: args.tids.clone(),
        enable_offcpu: !args.no_offcpu,
        enable_uring: args.uring,
        enable_block_io: args.block_io,
        enable_futex: !args.no_futex,
        uring_min_latency_us: args.uring_min_latency_us,
        custom_probes,
    };
    config.validate()?;

    let env = EnvSnapshot::collect_allow_non_jvm(primary_pid)
        .with_context(|| format!("collecting environment for pid {primary_pid}"))?;

    let start_wall_iso = wall_iso8601_now();
    eprintln!(
        "jprof record: sampling pids {:?} (primary {}) at {} Hz for {}s (off-CPU {} io_uring {} block_io {} futex {} jfr {}) ...",
        target_pids,
        primary_pid,
        args.sample_hz,
        args.duration,
        if config.enable_offcpu { "on" } else { "off" },
        if config.enable_uring { "on" } else { "off" },
        if config.enable_block_io { "on" } else { "off" },
        if config.enable_futex { "on" } else { "off" },
        if args.jfr { "on" } else { "off" }
    );

    let jfr_session = if args.jfr {
        Some(JfrSession::start(
            &target_pids,
            Duration::from_secs(args.duration),
            &args.jfr_methods,
            &jfr_events,
            &jfr_pairs,
            &jfr_series,
        ))
    } else {
        None
    };
    let pmu_session = PmuSession::start(&target_pids);
    let cpu_session = CpuAccountingSession::start(&target_pids);
    let thread_identities = cpu_session.identities();
    let start_mono_ns = mono_now_ns();
    let outcome = capture(&config, Duration::from_secs(args.duration));
    let end_mono_ns = mono_now_ns();
    let pmu_capture = pmu_session.finish();
    let cpu_capture = cpu_session.finish();
    let jfr_capture = match jfr_session {
        Some(session) => session.finish(),
        None => JfrCapture::not_requested(&target_pids),
    };
    let window = outcome.context("eBPF capture failed")?;

    let symbolizers = load_symbolizers(&target_pids)?;

    let folded = build_folded_rows(&window, &symbolizers, args.sample_hz);
    let methods = methods_from_symbolizers(&symbolizers);
    let uring_histograms = build_uring_histogram_rows(&window);
    let uring_outliers = build_uring_outlier_rows(&window, &symbolizers);
    let handoffs = build_handoff_rows(&window);
    let custom = build_custom_probe_rows(&window, &symbolizers, &thread_identities);
    let uring_summary = uring_summary_json(&window);
    let futex_summary = futex_summary_json(&window);

    let instrumentation = jprof_common::instrumentation_status(&json!({
        "enable_jfr": args.jfr,
        "jfr_methods": args.jfr_methods,
    }));

    let mut conn = open_db(&args.db)?;
    let config_json = json!({
        "command": "record",
        "spec_version": 5,
        "instrumentation": instrumentation,
        "duration_sec": args.duration,
        "sample_hz": args.sample_hz,
        "primary_pid": primary_pid,
        "target_pids": target_pids,
        "pgid": args.pgid,
        "enable_offcpu": config.enable_offcpu,
        "enable_uring": config.enable_uring,
        "enable_block_io": config.enable_block_io,
        "enable_futex": config.enable_futex,
        "enable_jfr": args.jfr,
        "jfr_methods": args.jfr_methods,
        "jfr_events": jfr_events,
        "jfr_pairs": jfr_pairs,
        "jfr_series": jfr_series,
        "syscalls": args.syscalls,
        "tids": args.tids,
        "uring_min_latency_us": config.uring_min_latency_us,
        "io_uring_summary": uring_summary,
        "futex": futex_summary,
        "pmu": pmu_capture.to_json(),
        "cpu_accounting": cpu_capture.to_json(),
        "jfr": jfr_capture.to_json(),
        "custom_probes": {
            "count": custom.probes.len(),
            "probes": custom.probes.iter().map(|probe| json!({
                "probe_id": probe.probe_id,
                "name": probe.name,
                "kind": probe.kind,
                "count": probe.count,
                "seen": probe.seen,
                "filtered": probe.filtered,
                "stack_rows": probe.stack_rows,
                "dropped_events": probe.dropped_events,
            })).collect::<Vec<_>>(),
            "pairs": custom.latency.iter().map(|pair| json!({
                "pair_id": pair.pair_id,
                "pair_name": pair.pair_name,
                "count": pair.count,
                "total_ns": pair.total_ns,
                "max_ns": pair.max_ns,
                "orphan_ends": pair.orphan_ends,
                "dropped_events": pair.dropped_events,
            })).collect::<Vec<_>>(),
            "outlier_rows": custom.outliers.len(),
            "pair_thread_rows": custom.pair_threads.len(),
            "pair_thread_dropped": window.custom.as_ref().map(|c| c.pair_thread_dropped).unwrap_or(0),
        },
    });
    let session = create_session_at(
        &mut conn,
        primary_pid,
        args.label.as_deref(),
        &config_json,
        &env,
        start_mono_ns,
        &start_wall_iso,
    )?;
    upsert_session_metadata(&conn, &session.id, "hardware", &hardware.to_json())?;
    insert_methods(&mut conn, &session.id, &methods)?;
    insert_folded_stacks(&mut conn, &session.id, &folded)?;
    insert_handoff_latency(&mut conn, &session.id, &handoffs)?;
    insert_uring_histograms(&mut conn, &session.id, &uring_histograms)?;
    insert_uring_outliers(&mut conn, &session.id, &uring_outliers)?;
    insert_custom_probe_rows(&mut conn, &session.id, &custom)?;
    persist_pmu_window(&mut conn, &session.id, &pmu_capture)?;
    insert_thread_cpu(&mut conn, &session.id, &cpu_capture.rows)?;
    finish_session(
        &conn,
        &session.id,
        end_mono_ns,
        i64::try_from(window.dropped_events).unwrap_or(i64::MAX),
    )?;

    let cpu_count: u64 = window.cpu_samples.iter().map(|s| s.count).sum();
    let offcpu_count: u64 = window.off_cpu_samples.iter().map(|s| s.count).sum();
    let offcpu_ns: u64 = window.off_cpu_samples.iter().map(|s| s.total_ns).sum();
    println!("session: {}", session.id);
    println!("database: {}", args.db.display());
    println!("target_pids: {:?}", target_pids);
    println!(
        "cpu:     {cpu_count} samples in {} folded rows",
        folded.iter().filter(|r| r.kind == "cpu").count()
    );
    println!(
        "off_cpu: {offcpu_count} waits, {:.3} ms blocked, {} folded rows",
        offcpu_ns as f64 / 1_000_000.0,
        folded.iter().filter(|r| r.kind == "off_cpu").count()
    );
    println!("jvmti_methods: {}", methods.len());
    println!(
        "pmu: available={} ipc={:?} cycles={:?} instructions={:?} llc_misses={:?} branch_misses={:?} \
         dtlb_loads={:?} dtlb_load_misses={:?} dtlb_store_misses={:?}",
        pmu_capture.availability.available,
        pmu_capture.ipc(),
        pmu_capture.counters.cycles,
        pmu_capture.counters.instructions,
        pmu_capture.counters.llc_misses,
        pmu_capture.counters.branch_misses,
        pmu_capture.counters.dtlb_loads,
        pmu_capture.counters.dtlb_load_misses,
        pmu_capture.counters.dtlb_store_misses
    );
    println!("pmu_reason: {}", pmu_capture.availability.reason);
    if let Some(reason) = instrumentation.get("reason").and_then(Value::as_str) {
        println!("instrumentation_warning: {reason}");
    }
    println!(
        "jfr: enabled={} available={} gc_pause_events={} safepoint_begin_events={} \
         safepoint_end_events={} allocation_sample_events={} monitor_enter_events={} \
         virtual_thread_pinned_events={}",
        jfr_capture.enabled,
        jfr_capture.available,
        jfr_capture.summary.gc_phase_pause.count,
        jfr_capture.summary.safepoint_begin.count,
        jfr_capture.summary.safepoint_end.count,
        jfr_capture.summary.allocation.event_count,
        jfr_capture.summary.monitor.event_count,
        jfr_capture.summary.pinned.event_count
    );
    println!("jfr_reason: {}", jfr_capture.reason);
    println!(
        "jfr_custom_pairs: requested={} available={} matched={}",
        jfr_capture.custom_pairs_requested.len(),
        jfr_capture.custom_pairs_available,
        jfr_capture
            .summary
            .custom_pairs
            .values()
            .map(|summary| summary.matched)
            .sum::<u64>()
    );
    println!(
        "jfr_custom_events: requested={} available={} events={}",
        jfr_capture.custom_events_requested.len(),
        jfr_capture.custom_events_available,
        jfr_capture
            .summary
            .custom
            .values()
            .map(|summary| summary.event_count)
            .sum::<u64>()
    );
    println!(
        "futex: waits={} total={:.3} ms rows={} entries={} completions={} skipped={} dropped={}",
        window
            .futex_samples
            .iter()
            .map(|row| row.count)
            .sum::<u64>(),
        window
            .futex_samples
            .iter()
            .map(|row| row.total_ns)
            .sum::<u64>() as f64
            / 1_000_000.0,
        window.futex_samples.len(),
        window.futex_entries,
        window.futex_completions,
        window.futex_skipped_returns,
        window.futex_dropped_events
    );
    println!("handoff_pairs: {}", handoffs.len());
    println!(
        "handoffs: {} wakeup->switch hops, total {:.3} ms",
        handoffs.iter().map(|row| row.count).sum::<i64>(),
        handoffs.iter().map(|row| row.total_ns).sum::<i64>() as f64 / 1_000_000.0
    );
    for row in handoffs.iter().take(5) {
        println!(
            "  {} -> {}: count={} avg={:.1} us max={:.1} us p50={:?} ns p99={:?} ns",
            row.producer_tgid,
            row.consumer_tgid,
            row.count,
            row.avg_ns() / 1_000.0,
            row.max_ns as f64 / 1_000.0,
            jprof_common::handoff_percentile_ns(&row.histogram, 50.0),
            jprof_common::handoff_percentile_ns(&row.histogram, 99.0),
        );
    }
    println!(
        "handoff_probe: candidates={} matches={} dropped={}",
        window.handoff_candidates, window.handoff_matches, window.handoff_dropped_events
    );
    println!(
        "custom_probes: probes={} events={} pairs={} outliers={} dropped={}",
        custom.probes.len(),
        custom.probes.iter().map(|probe| probe.count).sum::<i64>(),
        custom.latency.len(),
        custom.outliers.len(),
        window
            .custom
            .as_ref()
            .map(|capture| capture.dropped_events)
            .unwrap_or(0)
    );
    for probe in custom.probes.iter().take(10) {
        println!(
            "  probe[{}] {} kind={} recorded={} seen={} filtered={} stacks={} dropped={}",
            probe.probe_id,
            probe.name,
            probe.kind,
            probe.count,
            probe.seen,
            probe.filtered,
            probe.stack_rows,
            probe.dropped_events
        );
    }
    for pair in custom.latency.iter().take(10) {
        println!(
            "  pair[{}] {} count={} avg={:.3} us max={:.3} us p50={:?} ns p99={:?} ns",
            pair.pair_id,
            pair.pair_name,
            pair.count,
            if pair.count > 0 {
                pair.total_ns as f64 / pair.count as f64 / 1_000.0
            } else {
                0.0
            },
            pair.max_ns as f64 / 1_000.0,
            jprof_common::handoff_percentile_ns(&pair.histogram, 50.0),
            jprof_common::handoff_percentile_ns(&pair.histogram, 99.0),
        );
    }
    println!("dropped_events: {}", window.dropped_events);
    println!(
        "stack_failures: user={} kernel={}",
        window.stack_user_failures, window.stack_kernel_failures
    );
    println!(
        "io_uring: completions={} hist_rows={} outliers={} io_wq_fallbacks={} page_cache={} block_io={}",
        window.uring_histograms.iter().map(|row| row.count).sum::<u64>(),
        uring_histograms.len(),
        uring_outliers.len(),
        window.uring_histograms.iter()
            .filter(|row| row.async_worker_count > 0)
            .map(|row| row.count)
            .sum::<u64>(),
        window.uring_counters.page_cache_completions,
        window.uring_counters.block_io_completions
    );
    println!(
        "summarize with: jprof summarize --db {} --session {}",
        args.db.display(),
        session.id
    );
    Ok(())
}

/// Load one or more declarative probe-spec files.  A file may be a JSON array
/// of probes or an object with a `probes` array.
fn load_jfr_pair_specs(paths: &[PathBuf]) -> Result<Vec<JfrPairSpec>> {
    let mut pairs = Vec::new();
    for path in paths {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading JFR pair spec {}", path.display()))?;
        let value: Value = serde_json::from_str(&text)
            .with_context(|| format!("parsing JFR pair spec {}", path.display()))?;
        let array = match value {
            Value::Array(array) => array,
            Value::Object(mut object) => object
                .remove("pairs")
                .and_then(|value| value.as_array().cloned())
                .with_context(|| {
                    format!(
                        "JFR pair spec {} must be a JSON array or an object with a `pairs` array",
                        path.display()
                    )
                })?,
            _ => bail!(
                "JFR pair spec {} must be a JSON array or an object with a `pairs` array",
                path.display()
            ),
        };
        for spec in array {
            pairs.push(
                serde_json::from_value::<JfrPairSpec>(spec)
                    .with_context(|| format!("parsing a pair in {}", path.display()))?,
            );
        }
    }
    if pairs.len() > MAX_JFR_PAIR_SPECS {
        bail!(
            "{} JFR pairing specs were provided; at most {MAX_JFR_PAIR_SPECS} are allowed",
            pairs.len()
        );
    }
    Ok(pairs)
}

fn load_jfr_series_specs(paths: &[PathBuf]) -> Result<Vec<JfrSeriesSpec>> {
    let mut series = Vec::new();
    for path in paths {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading JFR series spec {}", path.display()))?;
        let value: Value = serde_json::from_str(&text)
            .with_context(|| format!("parsing JFR series spec {}", path.display()))?;
        let array = match value {
            Value::Array(array) => array,
            Value::Object(mut object) => object
                .remove("series")
                .and_then(|value| value.as_array().cloned())
                .with_context(|| {
                    format!(
                        "JFR series spec {} must be a JSON array or an object with a `series` array",
                        path.display()
                    )
                })?,
            _ => bail!(
                "JFR series spec {} must be a JSON array or an object with a `series` array",
                path.display()
            ),
        };
        for spec in array {
            series.push(
                serde_json::from_value::<JfrSeriesSpec>(spec)
                    .with_context(|| format!("parsing a series in {}", path.display()))?,
            );
        }
    }
    if series.len() > MAX_JFR_SERIES_SPECS {
        bail!(
            "{} JFR series specs were provided; at most {MAX_JFR_SERIES_SPECS} are allowed",
            series.len()
        );
    }
    Ok(series)
}

fn load_custom_probe_specs(paths: &[PathBuf]) -> Result<Vec<CustomProbeSpec>> {
    let mut probes = Vec::new();
    for path in paths {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading probe spec {}", path.display()))?;
        let value: Value = serde_json::from_str(&text)
            .with_context(|| format!("parsing probe spec {}", path.display()))?;
        let array = match value {
            Value::Array(array) => array,
            Value::Object(mut object) => object
                .remove("probes")
                .and_then(|value| value.as_array().cloned())
                .with_context(|| {
                    format!(
                        "probe spec {} must be a JSON array or an object with a `probes` array",
                        path.display()
                    )
                })?,
            _ => bail!(
                "probe spec {} must be a JSON array or an object with a `probes` array",
                path.display()
            ),
        };
        for spec in array {
            probes.push(
                serde_json::from_value::<CustomProbeSpec>(spec)
                    .with_context(|| format!("parsing a probe in {}", path.display()))?,
            );
        }
    }
    if probes.len() > MAX_CUSTOM_PROBES {
        bail!(
            "{} custom probes were provided; at most {MAX_CUSTOM_PROBES} are allowed",
            probes.len()
        );
    }
    Ok(probes)
}

/// Merge repeated `--pid`, comma-separated `--pids`, and `--pgid` into one
/// validated target set (deduplicated, max 16, non-empty).
fn resolve_record_targets(repeated: &[u32], comma: &[u32], pgid: Option<u32>) -> Result<Vec<u32>> {
    let mut requested = repeated.to_vec();
    requested.extend(comma.iter().copied());
    if let Some(pgid) = pgid {
        requested.extend(
            expand_process_group(pgid)
                .with_context(|| format!("expanding process group {pgid}"))?,
        );
    }
    normalize_target_pids(requested)
}

/// Map `perf c2c` JIT code addresses to Java methods using the target's JVMTI
/// log.  Missing logs are non-fatal: the native `[JIT] tid` symbol stays.
fn annotate_c2c_java_methods(rows: &mut [jprof_common::C2cHotspotRow]) {
    let sample_ts_ns = u64::try_from(mono_now_ns()).unwrap_or(0);
    let mut logs: HashMap<u32, JitLog> = HashMap::new();
    for row in rows.iter_mut().filter(|row| row.java_method.is_none()) {
        let (Some(pid), Some(pc)) = (row.pid, row.code_addr) else {
            continue;
        };
        let Ok(pid) = u32::try_from(pid) else {
            continue;
        };
        let log = logs.entry(pid).or_insert_with(|| {
            JitLog::from_pid(pid).unwrap_or_else(|err| {
                eprintln!("jprof c2c: Java mapping skipped for pid {pid}: {err:#}");
                JitLog::default()
            })
        });
        if let Some(method) = java_frames_for_pc(log, pc, sample_ts_ns) {
            row.java_method = Some(method);
        }
    }
}

/// Run `repeat` bounded c2c captures, annotate each run, and return the merged
/// capture (used for persistence) plus the per-run/consistency summary.
///
/// When c2c is unavailable no `perf` subprocess is spawned; the result keeps
/// the previous `None` capture so unavailable counters stay `null`, never `0`.
fn capture_c2c_repeated(
    availability: &jprof_common::C2cAvailability,
    target_pids: &[u32],
    duration: u64,
    repeat: u32,
) -> Result<(Option<C2cCapture>, Value)> {
    if !availability.available {
        return Ok((None, c2c_repeat_summary(&[], repeat, duration)));
    }
    let mut captures = Vec::with_capacity(repeat as usize);
    for _ in 0..repeat {
        let mut capture =
            capture_c2c(availability, target_pids, duration).context("perf c2c capture failed")?;
        annotate_c2c_java_methods(&mut capture.report.hotspots);
        annotate_mappings(&mut capture.report.hotspots);
        captures.push(capture);
    }
    let summary = c2c_repeat_summary(&captures, repeat, duration);
    Ok((merge_c2c_captures(&captures), summary))
}

fn run_c2c(args: C2cArgs) -> Result<()> {
    if !(1..=MAX_C2C_CAPTURE_SECS).contains(&args.duration) {
        bail!(
            "--duration must be in 1..={MAX_C2C_CAPTURE_SECS} seconds for perf c2c \
             (bounded to keep the high-overhead event sampling short)"
        );
    }
    if !(1..=MAX_C2C_REPEATS).contains(&args.repeat) {
        bail!("--repeat must be in 1..={MAX_C2C_REPEATS}");
    }

    let mut requested = args.pid.clone();
    requested.extend(args.pids.iter().copied());
    if let Some(pgid) = args.pgid {
        requested.extend(
            expand_process_group(pgid)
                .with_context(|| format!("expanding process group {pgid}"))?,
        );
    }
    let explicit_targets = !requested.is_empty();

    if let Some(session_id) = &args.session {
        if !args.db.exists() {
            bail!("database {} does not exist", args.db.display());
        }
        let conn = open_db(&args.db)?;
        let session = load_session(&conn, session_id)?;
        let target_pids = if explicit_targets {
            normalize_target_pids(requested)?
        } else {
            session_target_pids(&session.config_json, session.pid)
        };
        if target_pids.is_empty() {
            bail!("session {session_id} has no target pids; pass --pid/--pids/--pgid");
        }
        require_alive(&target_pids)?;

        let availability = detect_c2c_availability();
        let (capture, repeat) =
            capture_c2c_repeated(&availability, &target_pids, args.duration, args.repeat)?;
        let effective = capture
            .as_ref()
            .map(|capture| &capture.availability)
            .unwrap_or(&availability);
        let mut c2c_json = c2c_config_value(
            effective,
            capture.as_ref(),
            args.duration,
            &target_pids,
            "manual",
        );
        if args.repeat > 1 {
            c2c_json["repeat"] = repeat.clone();
        }
        {
            let mut conn = open_db(&args.db)?;
            update_session_c2c_config(&conn, session_id, &c2c_json)?;
            if let Some(capture) = &capture {
                replace_c2c_hotspots(&mut conn, session_id, &capture.report.hotspots)?;
            }
        }
        let conn = open_db(&args.db)?;
        let hotspots = load_c2c_hotspots(&conn, session_id, 10)?;
        print_c2c_result(
            args.json,
            session_id,
            false,
            &args.db,
            &target_pids,
            args.duration,
            effective,
            capture
                .as_ref()
                .map(|capture| capture.duration_ms)
                .unwrap_or(0.0),
            &hotspots,
            (args.repeat > 1).then_some(&repeat),
        )?;
        return Ok(());
    }

    let target_pids = normalize_target_pids(requested)?;
    require_alive(&target_pids)?;
    let primary_pid = target_pids[0];

    let env = EnvSnapshot::collect_allow_non_jvm(primary_pid)
        .with_context(|| format!("collecting environment for pid {primary_pid}"))?;
    let start_mono_ns = mono_now_ns();
    let start_wall_iso = wall_iso8601_now();

    let availability = detect_c2c_availability();
    let (capture, repeat) =
        capture_c2c_repeated(&availability, &target_pids, args.duration, args.repeat)?;
    let effective = capture
        .as_ref()
        .map(|capture| &capture.availability)
        .unwrap_or(&availability);
    let mut c2c_json = c2c_config_value(
        effective,
        capture.as_ref(),
        args.duration,
        &target_pids,
        "manual",
    );
    if args.repeat > 1 {
        c2c_json["repeat"] = repeat.clone();
    }
    let config_json = json!({
        "command": "c2c",
        "spec_version": 1,
        "target_pids": target_pids,
        "duration_sec": args.duration,
        "c2c": c2c_json,
    });

    let mut conn = open_db(&args.db)?;
    let session = create_session_at(
        &mut conn,
        primary_pid,
        args.label.as_deref(),
        &config_json,
        &env,
        start_mono_ns,
        &start_wall_iso,
    )?;
    if let Some(capture) = &capture {
        replace_c2c_hotspots(&mut conn, &session.id, &capture.report.hotspots)?;
    }
    finish_session(&conn, &session.id, mono_now_ns(), 0)?;
    let hotspots = load_c2c_hotspots(&conn, &session.id, 10)?;
    print_c2c_result(
        args.json,
        &session.id,
        true,
        &args.db,
        &target_pids,
        args.duration,
        effective,
        capture
            .as_ref()
            .map(|capture| capture.duration_ms)
            .unwrap_or(0.0),
        &hotspots,
        (args.repeat > 1).then_some(&repeat),
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn print_c2c_result(
    json_output: bool,
    session_id: &str,
    created_session: bool,
    db: &std::path::Path,
    target_pids: &[u32],
    duration_sec: u64,
    availability: &jprof_common::C2cAvailability,
    duration_ms: f64,
    hotspots: &[jprof_common::C2cHotspotRow],
    repeat: Option<&Value>,
) -> Result<()> {
    let hotspot_json: Vec<Value> = hotspots.iter().map(|row| row.to_json()).collect();
    let mapping_groups = jprof_common::c2c_mapping_groups(hotspots, 20);
    if json_output {
        let value = json!({
            "session_id": session_id,
            "created_session": created_session,
            "available": availability.available,
            "reason": availability.reason,
            "vendor": availability.vendor,
            "virtualization": availability.virtualization,
            "perf_path": availability.perf_path,
            "events": availability.events,
            "perf_event_paranoid": availability.perf_event_paranoid,
            "duration_sec": duration_sec,
            "duration_ms": duration_ms,
            "target_pids": target_pids,
            "trigger": "manual",
            "hotspot_count": hotspots.len(),
            "java_methods_mapped": hotspots.iter().filter(|row| row.java_method.is_some()).count(),
            "mapping_groups": mapping_groups,
            "repeat": repeat,
            "hotspots": hotspot_json,
        });
        println!("{}", serde_json::to_string(&value)?);
        return Ok(());
    }

    println!(
        "c2c: available={} vendor={} virtualization={} perf={} events={}",
        availability.available,
        availability.vendor,
        availability.virtualization,
        availability.perf_path.as_deref().unwrap_or("<none>"),
        availability.events.as_deref().unwrap_or("<none>")
    );
    println!("c2c: reason={}", availability.reason);
    println!(
        "c2c: hotspots={} duration_ms={:.3} target_pids={:?}",
        hotspots.len(),
        duration_ms,
        target_pids
    );
    if let Some(repeat) = repeat {
        let completed = repeat.get("completed").and_then(Value::as_u64).unwrap_or(0);
        let requested = repeat.get("requested").and_then(Value::as_u64).unwrap_or(0);
        if requested > 1 {
            let rate = |value: Option<&Value>| value.and_then(Value::as_f64).unwrap_or(0.0);
            let stats = repeat.get("run_rate_stats").cloned().unwrap_or(Value::Null);
            println!(
                "c2c: repeat {completed}/{requested} runs: hitm_per_sec total={:.3} \
                 median={:.3} range={:.3}..{:.3} ({} run(s) with HITM)",
                rate(
                    repeat
                        .get("totals")
                        .and_then(|totals| totals.get("hitm_per_sec"))
                ),
                rate(stats.get("median_per_sec")),
                rate(stats.get("min_per_sec")),
                rate(stats.get("max_per_sec")),
                repeat
                    .get("runs_with_hitm")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
            );
            if let Some(groups) = repeat.get("groups").and_then(Value::as_array) {
                let consistent: Vec<&Value> = groups
                    .iter()
                    .filter(|group| {
                        group
                            .get("consistent")
                            .and_then(Value::as_bool)
                            .unwrap_or(false)
                    })
                    .collect();
                if consistent.is_empty() {
                    println!("c2c: no mapping group recurred in at least half of the runs");
                } else {
                    println!("c2c: consistent groups (recurred in >= half of runs):");
                    for group in consistent.iter().take(8) {
                        println!(
                            "  mapping={:?} kind={:?} hitm_per_sec={:.3} presence={}/{}",
                            group.get("mapping"),
                            group.get("mapping_kind"),
                            rate(group.get("hitm_per_sec")),
                            group
                                .get("runs_present")
                                .and_then(Value::as_u64)
                                .unwrap_or(0),
                            group.get("runs_total").and_then(Value::as_u64).unwrap_or(0),
                        );
                    }
                }
            }
        }
    }
    if let Some(groups) = mapping_groups.get("groups").and_then(Value::as_array) {
        if !groups.is_empty() {
            println!("c2c: mapping groups (data-address attribution):");
            for group in groups.iter().take(8) {
                println!(
                    "  mapping={:?} kind={:?} offsets={:?} lcl_hitm={} rmt_hitm={} rows={}",
                    group.get("mapping"),
                    group.get("mapping_kind"),
                    group.get("offsets"),
                    group.get("local_hitm").and_then(Value::as_i64).unwrap_or(0),
                    group
                        .get("remote_hitm")
                        .and_then(Value::as_i64)
                        .unwrap_or(0),
                    group.get("rows").and_then(Value::as_u64).unwrap_or(0),
                );
            }
        }
    }
    for row in hotspots {
        println!(
            "  cacheline={} pid={:?} tid={:?} symbol={:?} module={:?} code_addr={:?} java_method={:?} lcl_hitm={} rmt_hitm={} loads={:?} stores={:?}",
            format_args!("0x{:x}", row.cacheline),
            row.pid,
            row.tid,
            row.symbol,
            row.module,
            row.code_addr.map(|addr| format!("0x{addr:x}")),
            row.java_method,
            row.local_hitm,
            row.remote_hitm,
            row.loads,
            row.stores,
        );
    }
    println!("session: {session_id}");
    println!("database: {}", db.display());
    Ok(())
}

fn run_diff(args: DiffArgs) -> Result<()> {
    if !args.db.exists() {
        bail!("database {} does not exist", args.db.display());
    }
    let conn = open_db(&args.db)?;
    let report = diff_sessions(
        &conn,
        &args.baseline,
        &args.candidate,
        Some(&args.kind),
        Some(args.min_delta_pct),
    )?;
    if args.json {
        println!("{}", serde_json::to_string(&report)?);
    } else {
        println!("{}", serde_json::to_string_pretty(&report)?);
    }
    Ok(())
}

fn optional_counter(value: Option<u64>) -> String {
    value
        .map(|count| count.to_string())
        .unwrap_or_else(|| "null".to_string())
}

fn run_series(args: SeriesArgs) -> Result<()> {
    if !args.db.exists() {
        bail!("database {} does not exist", args.db.display());
    }
    let conn = open_db(&args.db)?;
    let summary = jprof_common::series_summary(
        &conn,
        &args.session,
        args.name.as_deref(),
        args.bucket_ms,
        args.limit,
    )?;
    if args.json {
        println!("{}", serde_json::to_string(&summary)?);
        return Ok(());
    }
    if summary["available"].as_bool() != Some(true) {
        println!(
            "series: unavailable: {}",
            summary["reason"]
                .as_str()
                .unwrap_or("no collector series for this session")
        );
        return Ok(());
    }
    let value = |v: &Value| v.as_f64().unwrap_or(f64::NAN);
    println!(
        "series: session={} rows={} series={}",
        args.session,
        summary["row_count"].as_u64().unwrap_or(0),
        summary["series"].as_array().map(|s| s.len()).unwrap_or(0),
    );
    for series in summary["series"].as_array().into_iter().flatten() {
        println!(
            "  {} samples={}",
            series["name"].as_str().unwrap_or("<unnamed>"),
            series["samples"].as_u64().unwrap_or(0),
        );
        for group in series["groups"].as_array().into_iter().flatten() {
            println!(
                "    group={} samples={} min={:.3} p50={:.3} p95={:.3} p99={:.3} \
                 max={:.3} mean={:.3} last={:.3}",
                group["group"].as_str().unwrap_or("<ungrouped>"),
                group["samples"].as_u64().unwrap_or(0),
                value(&group["min"]),
                value(&group["p50"]),
                value(&group["p95"]),
                value(&group["p99"]),
                value(&group["max"]),
                value(&group["mean"]),
                value(&group["last"]),
            );
            if let Some(buckets) = group.get("buckets") {
                println!(
                    "    buckets={} bucket_ms={} coalesced={}",
                    buckets["buckets"].as_array().map(|b| b.len()).unwrap_or(0),
                    buckets["bucket_ms"].as_u64().unwrap_or(0),
                    buckets["coalesced"].as_bool().unwrap_or(false),
                );
            }
        }
    }
    if summary["names_truncated"].as_bool() == Some(true) {
        println!("  (series names truncated; raise --limit)");
    }
    Ok(())
}

fn run_summarize(args: SummarizeArgs) -> Result<()> {
    if !args.db.exists() {
        bail!("database {} does not exist", args.db.display());
    }
    let conn = open_db(&args.db)?;
    let session = load_session(&conn, &args.session)?;
    let rows = load_folded_stacks(&conn, &args.session)?;

    print_session(&session);
    let target_pids = target_pids_from_config(&session);
    println!("target_pids     = {target_pids:?}");
    let duration_ns = session
        .end_mono_ns
        .map(|end| end.saturating_sub(session.start_mono_ns))
        .unwrap_or(0);
    println!("duration_ms     = {:.3}", duration_ns as f64 / 1_000_000.0);

    for kind in ["cpu", "off_cpu", "syscall", "futex"] {
        let mut group: Vec<_> = rows.iter().filter(|row| row.kind == kind).collect();
        if group.is_empty() {
            continue;
        }
        group.sort_by(|a, b| {
            b.sample_count
                .cmp(&a.sample_count)
                .then_with(|| b.total_ns.cmp(&a.total_ns))
        });
        let total_count: i64 = group.iter().map(|row| row.sample_count).sum();
        let total_ns: i64 = group.iter().map(|row| row.total_ns).sum();
        println!(
            "\n[{kind}] rows={} samples={} total={:.3} ms",
            group.len(),
            total_count,
            total_ns as f64 / 1_000_000.0
        );
        for row in group.iter().take(15) {
            let pct = if total_count > 0 {
                row.sample_count as f64 * 100.0 / total_count as f64
            } else {
                0.0
            };
            println!(
                "{pct:6.2}% {:>8} samples {:>10.3} ms  tid={} {:<16} {}",
                row.sample_count,
                row.total_ns as f64 / 1_000_000.0,
                row.tid,
                row.thread_name,
                row.stack_text
            );
        }
    }

    let handoffs = load_handoff_latency(&conn, &args.session, 10)?;
    println!(
        "\n[handoffs] pairs={} count={} total={:.3} ms",
        handoffs.len(),
        handoffs.iter().map(|row| row.count).sum::<i64>(),
        handoffs.iter().map(|row| row.total_ns).sum::<i64>() as f64 / 1_000_000.0
    );
    for row in &handoffs {
        println!(
            "producer={} consumer={} (producer_tid={} consumer_tid={}) count={} total={:.3} ms avg={:.1} us max={:.1} us p50={:?} ns p99={:?} ns",
            row.producer_tgid,
            row.consumer_tgid,
            row.producer_tid,
            row.consumer_tid,
            row.count,
            row.total_ns as f64 / 1_000_000.0,
            row.avg_ns() / 1_000.0,
            row.max_ns as f64 / 1_000.0,
            jprof_common::handoff_percentile_ns(&row.histogram, 50.0),
            jprof_common::handoff_percentile_ns(&row.histogram, 99.0),
        );
    }

    let custom_probes = load_custom_probes(&conn, &args.session)?;
    let custom_latency = load_custom_probe_latency(&conn, &args.session, None)?;
    let custom_hist = load_custom_probe_histograms(&conn, &args.session, None)?;
    let custom_outliers = load_custom_probe_outliers(&conn, &args.session, None, 5, 0)?;
    let pair_threads =
        load_custom_probe_pair_threads(&conn, &args.session, None, 200).unwrap_or_default();
    let syscall_pairs: Vec<_> = custom_latency
        .iter()
        .filter(|pair| pair.pair_name.starts_with("syscall_"))
        .collect();
    if !syscall_pairs.is_empty() {
        println!("\n[syscalls] pairs={}", syscall_pairs.len());
        for pair in syscall_pairs {
            println!(
                "syscall={} count={} total={:.3} ms avg={:.3} us p50={:?} ns p99={:?} ns max={:.1} us orphans={} overwrites={} dropped={}",
                pair.pair_name.strip_prefix("syscall_").unwrap_or(&pair.pair_name),
                pair.count,
                pair.total_ns as f64 / 1_000_000.0,
                if pair.count > 0 { pair.total_ns as f64 / pair.count as f64 / 1_000.0 } else { 0.0 },
                jprof_common::handoff_percentile_ns(&pair.histogram, 50.0),
                jprof_common::handoff_percentile_ns(&pair.histogram, 99.0),
                pair.max_ns as f64 / 1_000.0,
                pair.orphan_ends,
                pair.overwrites,
                pair.dropped_events,
            );
            let mut slices: Vec<_> = pair_threads
                .iter()
                .filter(|slice| slice.pair_id == pair.pair_id)
                .collect();
            slices.sort_by(|a, b| b.total_ns.cmp(&a.total_ns).then_with(|| a.tid.cmp(&b.tid)));
            for slice in slices.iter().take(3) {
                println!(
                    "  tid={} tgid={:?} {:<16} count={} total={:.3} ms avg={:.3} us max={:.1} us",
                    slice.tid,
                    slice.tgid,
                    slice.thread_name,
                    slice.count,
                    slice.total_ns as f64 / 1_000_000.0,
                    if slice.count > 0 {
                        slice.total_ns as f64 / slice.count as f64 / 1_000.0
                    } else {
                        0.0
                    },
                    slice.max_ns as f64 / 1_000.0
                );
            }
        }
    }

    println!(
        "\n[custom_probes] probes={} events={} pairs={} hist_rows={} outliers={}",
        custom_probes.len(),
        custom_probes.iter().map(|probe| probe.count).sum::<i64>(),
        custom_latency.len(),
        custom_hist.len(),
        custom_outliers.len()
    );
    for probe in custom_probes.iter().take(20) {
        println!(
            "probe[{}] {} kind={} recorded={} seen={} filtered={} hist_count={} stacks={} dropped={}",
            probe.probe_id,
            probe.name,
            probe.kind,
            probe.count,
            probe.seen,
            probe.filtered,
            probe.hist_count,
            probe.stack_rows,
            probe.dropped_events
        );
    }
    for pair in custom_latency.iter().take(20) {
        println!(
            "pair[{}] {} count={} total={:.3} ms max={:.3} us p50={:?} ns p99={:?} ns orphan_ends={} overwrites={} dropped={}",
            pair.pair_id,
            pair.pair_name,
            pair.count,
            pair.total_ns as f64 / 1_000_000.0,
            pair.max_ns as f64 / 1_000.0,
            jprof_common::handoff_percentile_ns(&pair.histogram, 50.0),
            jprof_common::handoff_percentile_ns(&pair.histogram, 99.0),
            pair.orphan_ends,
            pair.overwrites,
            pair.dropped_events
        );
    }
    for outlier in custom_outliers.iter().take(5) {
        println!(
            "outlier pair[{}] latency={:.3} us key={} start_tid={} end_tid={} start_stack={} end_stack={}",
            outlier.pair_id,
            outlier.latency_ns as f64 / 1_000.0,
            outlier.key,
            outlier.start_tid,
            outlier.end_tid,
            outlier.start_stack_text.as_deref().unwrap_or("<none>"),
            outlier.end_stack_text.as_deref().unwrap_or("<none>")
        );
    }

    let config: Value = serde_json::from_str(&session.config_json).unwrap_or(Value::Null);
    let instrumentation = jprof_common::instrumentation_status(&config);
    if let Some(reason) = instrumentation.get("reason").and_then(Value::as_str) {
        println!("\n[instrumentation] WARNING: {reason}");
    }
    if let Some(pmu) = load_pmu_window(&conn, &args.session)? {
        let pmu_config = config.get("pmu").cloned().unwrap_or(Value::Null);
        println!(
            "\n[pmu] available={} ipc={:?} cycles={:?} instructions={:?} llc_misses={:?} branch_misses={:?} \
             dtlb_loads={:?} dtlb_load_misses={:?} dtlb_store_misses={:?}",
            pmu_config
                .get("available")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            pmu.ipc_or_compute(),
            pmu.cycles,
            pmu.instructions,
            pmu.llc_misses,
            pmu.branch_misses,
            pmu.dtlb_loads,
            pmu.dtlb_load_misses,
            pmu.dtlb_store_misses
        );
        println!(
            "[pmu] reason: {}",
            pmu_config
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("<no reason recorded>")
        );
        if let Some(unavailable) = pmu_config.get("unavailable_counters") {
            println!("[pmu] unavailable_counters: {unavailable}");
        }
    } else {
        println!("\n[pmu] no pmu_windows row for this session (not an eBPF capture window)");
    }
    let cpu_totals = thread_cpu_totals(&conn, &args.session)?;
    if cpu_totals.threads > 0 {
        println!(
            "\n[cpu-accounting] threads={} user={:.3} ms system={:.3} ms total={:.3} ms voluntary_ctxt={} involuntary_ctxt={}",
            cpu_totals.threads,
            cpu_totals.user_ns as f64 / 1_000_000.0,
            cpu_totals.system_ns as f64 / 1_000_000.0,
            cpu_totals.total_ns as f64 / 1_000_000.0,
            cpu_totals.voluntary_ctxt_switches,
            cpu_totals.involuntary_ctxt_switches
        );
        for row in load_thread_cpu(&conn, &args.session, 10, 0)? {
            println!(
                "  {:>10.3} ms  tid={} {:<16} user={:.3} sys={:.3} vcsw={} ivcsw={}",
                row.total_ns as f64 / 1_000_000.0,
                row.tid,
                row.thread_name,
                row.user_ns as f64 / 1_000_000.0,
                row.system_ns as f64 / 1_000_000.0,
                optional_counter(row.voluntary_ctxt_switches),
                optional_counter(row.involuntary_ctxt_switches)
            );
        }
    } else if let Some(meta) = config.get("cpu_accounting") {
        println!(
            "\n[cpu-accounting] unavailable: {}",
            meta.get("reason")
                .and_then(Value::as_str)
                .unwrap_or("no reason recorded")
        );
    }
    if let Some(jfr) = config.get("jfr") {
        println!(
            "[jfr] enabled={} available={} gc_pause_events={} gc_pause_total_ms={:.3} safepoint_begin_events={} safepoint_pause_total_ms={:.3} method_timing_available={}",
            jfr.get("enabled").and_then(Value::as_bool).unwrap_or(false),
            jfr.get("available").and_then(Value::as_bool).unwrap_or(false),
            jfr.pointer("/gc_phase_pause/count").and_then(Value::as_u64).unwrap_or(0),
            jfr.pointer("/gc_phase_pause/total_ms").and_then(Value::as_f64).unwrap_or(0.0),
            jfr.pointer("/safepoint/begin/count").and_then(Value::as_u64).unwrap_or(0),
            jfr.pointer("/safepoint/pause_total_ms").and_then(Value::as_f64).unwrap_or(0.0),
            jfr.pointer("/method_timing/available").and_then(Value::as_bool).unwrap_or(false),
        );
        println!(
            "[jfr] reason: {}",
            jfr.get("reason")
                .and_then(Value::as_str)
                .unwrap_or("<no reason recorded>")
        );
        let execution = jfr.get("execution_samples");
        println!(
            "[jfr] execution_samples: available={} events={} period={} top_method={}",
            execution
                .and_then(|exec| exec.get("available"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            execution
                .and_then(|exec| exec.get("event_count"))
                .and_then(Value::as_u64)
                .unwrap_or(0),
            execution
                .and_then(|exec| exec.get("period"))
                .and_then(Value::as_str)
                .unwrap_or("<unknown>"),
            execution
                .and_then(|exec| exec.pointer("/top_methods/0/method"))
                .and_then(Value::as_str)
                .unwrap_or("<none>"),
        );
        if let Some(reason) = execution
            .and_then(|exec| exec.get("reason"))
            .and_then(Value::as_str)
        {
            println!("[jfr] execution_samples_reason: {reason}");
        }
        if let Some(allocation) = jfr.get("allocation_samples") {
            println!(
                "[jfr] allocation_samples: available={} events={} sampled_weight_mib={:.3} top_class={} top_stack={}",
                allocation
                    .get("available")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                allocation
                    .get("event_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                allocation
                    .get("sampled_weight_mib")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0),
                allocation
                    .pointer("/top_classes/0/class")
                    .and_then(Value::as_str)
                    .unwrap_or("<none>"),
                allocation
                    .pointer("/top_stacks/0/stack")
                    .and_then(Value::as_str)
                    .unwrap_or("<none>"),
            );
            if let Some(reason) = allocation.get("reason").and_then(Value::as_str) {
                println!("[jfr] allocation_samples_reason: {reason}");
            }
        }
        if let Some(monitor) = jfr.get("monitor_enter") {
            println!(
                "[jfr] monitor_enter: available={} events={} total_ms={:.3} max_ms={:.3} top_class={} top_stack={}",
                monitor
                    .get("available")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                monitor
                    .get("event_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                monitor
                    .get("total_ms")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0),
                monitor
                    .get("max_ms")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0),
                monitor
                    .pointer("/top_monitor_classes/0/monitor_class")
                    .and_then(Value::as_str)
                    .unwrap_or("<none>"),
                monitor
                    .pointer("/top_stacks/0/stack")
                    .and_then(Value::as_str)
                    .unwrap_or("<none>"),
            );
            if let Some(reason) = monitor.get("reason").and_then(Value::as_str) {
                println!("[jfr] monitor_enter_reason: {reason}");
            }
        }
        if let Some(pinned) = jfr.get("virtual_thread_pinned") {
            println!(
                "[jfr] virtual_thread_pinned: available={} events={} total_ms={:.3} max_ms={:.3} top_reason={} top_carrier={}",
                pinned
                    .get("available")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                pinned
                    .get("event_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                pinned
                    .get("total_ms")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0),
                pinned
                    .get("max_ms")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0),
                pinned
                    .pointer("/reasons")
                    .and_then(Value::as_object)
                    .and_then(|reasons| {
                        reasons
                            .iter()
                            .max_by_key(|(_, count)| count.as_u64().unwrap_or(0))
                            .map(|(reason, _)| reason.as_str())
                    })
                    .unwrap_or("<none>"),
                pinned
                    .pointer("/top_carriers/0/carrier")
                    .and_then(Value::as_str)
                    .unwrap_or("<none>"),
            );
            if let Some(reason) = pinned.get("reason").and_then(Value::as_str) {
                println!("[jfr] virtual_thread_pinned_reason: {reason}");
            }
        }
        if let Some(heap) = jfr.get("heap") {
            println!(
                "[jfr] heap: available={} max_bytes={:?} used_last={:?} used_min={:?} used_max={:?} after_gc_last={:?}",
                heap.get("available").and_then(Value::as_bool).unwrap_or(false),
                heap.get("max_heap_bytes").and_then(Value::as_u64),
                heap.pointer("/memory_usage/used_last").and_then(Value::as_u64),
                heap.pointer("/memory_usage/used_min").and_then(Value::as_u64),
                heap.pointer("/memory_usage/used_max").and_then(Value::as_u64),
                heap.pointer("/gc_summary/after_gc_last").and_then(Value::as_u64),
            );
            if let Some(old) = heap.get("old_object_samples") {
                println!(
                    "[jfr] old_object_samples: available={} events={} top_class={} top_size_bytes={}",
                    old.get("available").and_then(Value::as_bool).unwrap_or(false),
                    old.get("event_count").and_then(Value::as_u64).unwrap_or(0),
                    old.pointer("/top/0/class").and_then(Value::as_str).unwrap_or("<none>"),
                    old.pointer("/top/0/object_size").and_then(Value::as_u64).unwrap_or(0),
                );
            }
            if let Some(series) = heap.get("memory_series").and_then(Value::as_array) {
                for point in series.iter().rev().take(5).rev() {
                    println!(
                        "[jfr] heap_point: time={} used_mib={:.3} committed={:?} max={:?}",
                        point
                            .get("start_time")
                            .and_then(Value::as_str)
                            .unwrap_or("<unknown>"),
                        point.get("used_mib").and_then(Value::as_f64).unwrap_or(0.0),
                        point.get("committed").and_then(Value::as_u64),
                        point.get("max").and_then(Value::as_u64),
                    );
                }
            }
            if let Some(series) = heap.get("gc_series").and_then(Value::as_array) {
                for point in series.iter().rev().take(5).rev() {
                    println!(
                        "[jfr] gc_point: time={} when={} used_mib={:.3}",
                        point
                            .get("start_time")
                            .and_then(Value::as_str)
                            .unwrap_or("<unknown>"),
                        point
                            .get("when")
                            .and_then(Value::as_str)
                            .unwrap_or("<unknown>"),
                        point
                            .get("heap_used_mib")
                            .and_then(Value::as_f64)
                            .unwrap_or(0.0),
                    );
                }
            }
            if let Some(reason) = heap.get("reason").and_then(Value::as_str) {
                println!("[jfr] heap_reason: {reason}");
            }
        }
        if let Some(pairs) = jfr.get("custom_pairs") {
            let pair_map = pairs
                .get("pairs")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            println!(
                "[jfr] custom_pairs: available={} requested={} specs={}",
                pairs
                    .get("available")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                pairs
                    .get("requested")
                    .and_then(Value::as_array)
                    .map(|values| values.len())
                    .unwrap_or(0),
                pair_map.len()
            );
            for (name, summary) in pair_map.iter().take(8) {
                println!(
                    "[jfr] custom_pair: {name} matched={} unmatched_starts={} unmatched_ends={} p50_us={:?} p99_us={:?} max_us={:?}",
                    summary.get("matched").and_then(Value::as_u64).unwrap_or(0),
                    summary
                        .get("unmatched_starts")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    summary
                        .get("unmatched_ends")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    summary.get("p50_us").and_then(Value::as_f64),
                    summary.get("p99_us").and_then(Value::as_f64),
                    summary.get("max_us").and_then(Value::as_f64),
                );
            }
            if let Some(reason) = pairs.get("reason").and_then(Value::as_str) {
                println!("[jfr] custom_pairs_reason: {reason}");
            }
        }
        if let Some(series) = jfr.get("custom_series") {
            let series_map = series
                .get("series")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let samples: u64 = series_map
                .values()
                .map(|summary| summary.get("events").and_then(Value::as_u64).unwrap_or(0))
                .sum();
            println!(
                "[jfr] custom_series: available={} requested={} specs={} samples={}",
                series
                    .get("available")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                series
                    .get("requested")
                    .and_then(Value::as_array)
                    .map(|values| values.len())
                    .unwrap_or(0),
                series_map.len(),
                samples
            );
            for (name, summary) in series_map.iter().take(8) {
                println!(
                    "[jfr] custom_series_spec: {name} event={} field={} group_by={:?} bucket_ms={:?} events={} coalesced={} truncated={}",
                    summary
                        .get("event")
                        .and_then(Value::as_str)
                        .unwrap_or("<unknown>"),
                    summary
                        .get("field")
                        .and_then(Value::as_str)
                        .unwrap_or("<unknown>"),
                    summary.get("group_by").and_then(Value::as_str),
                    summary.get("bucket_ms").and_then(Value::as_f64),
                    summary.get("events").and_then(Value::as_u64).unwrap_or(0),
                    summary
                        .get("coalesced")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    summary
                        .get("events_truncated")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                );
                if let Some(groups) = summary.get("groups").and_then(Value::as_object) {
                    for (group, aggregate) in groups.iter().take(8) {
                        println!(
                            "[jfr] custom_series_group: {name}/{group} count={} min={:?} max={:?} avg={:?} last={} points={}",
                            aggregate.get("count").and_then(Value::as_u64).unwrap_or(0),
                            aggregate.get("min").and_then(Value::as_i64),
                            aggregate.get("max").and_then(Value::as_i64),
                            aggregate.get("avg").and_then(Value::as_f64),
                            aggregate.get("last").and_then(Value::as_i64).unwrap_or(0),
                            aggregate
                                .get("points")
                                .and_then(Value::as_u64)
                                .unwrap_or(0),
                        );
                    }
                }
            }
            if let Some(reason) = series.get("reason").and_then(Value::as_str) {
                println!("[jfr] custom_series_reason: {reason}");
            }
        }
        if let Some(custom) = jfr.get("custom_events") {
            let event_types = custom
                .get("event_types")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let total_events: u64 = event_types
                .values()
                .map(|summary| {
                    summary
                        .get("event_count")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                })
                .sum();
            println!(
                "[jfr] custom_events: available={} requested={} event_types={} events={}",
                custom
                    .get("available")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                custom
                    .get("requested")
                    .and_then(Value::as_array)
                    .map(|values| values.len())
                    .unwrap_or(0),
                event_types.len(),
                total_events
            );
            for (event, summary) in event_types.iter().take(8) {
                let fields = summary
                    .get("fields")
                    .and_then(Value::as_object)
                    .map(|fields| fields.len())
                    .unwrap_or(0);
                println!(
                    "[jfr] custom_event: {event} events={} fields={} truncated={}",
                    summary
                        .get("event_count")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    fields,
                    summary
                        .get("events_truncated")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                );
            }
            if let Some(reason) = custom.get("reason").and_then(Value::as_str) {
                println!("[jfr] custom_events_reason: {reason}");
            }
        }
        if let Some(reason) = jfr.pointer("/method_timing/reason").and_then(Value::as_str) {
            println!("[jfr] method_timing_reason: {reason}");
        }
    }
    if let Some(futex) = config.get("futex") {
        println!(
            "[futex] waits={} total_ms={:.3} entries={} completions={} skipped_returns={} missing_starts={} dropped_events={}",
            futex.get("count").and_then(Value::as_u64).unwrap_or(0),
            futex.get("total_ns").and_then(Value::as_u64).unwrap_or(0) as f64 / 1_000_000.0,
            futex.get("entries").and_then(Value::as_u64).unwrap_or(0),
            futex.get("completions").and_then(Value::as_u64).unwrap_or(0),
            futex.get("skipped_returns").and_then(Value::as_u64).unwrap_or(0),
            futex.get("missing_starts").and_then(Value::as_u64).unwrap_or(0),
            futex.get("dropped_events").and_then(Value::as_u64).unwrap_or(0),
        );
    }

    println!("\ndropped_events  = {}", session.dropped_events);
    Ok(())
}

/// Full target set from `sessions.config_json`, falling back to the primary pid
/// for sessions written before multi-PID support.
fn target_pids_from_config(session: &SessionRecord) -> Vec<i64> {
    let value: Value = serde_json::from_str(&session.config_json).unwrap_or(Value::Null);
    let mut pids: Vec<i64> = value
        .get("target_pids")
        .and_then(Value::as_array)
        .map(|pids| {
            pids.iter()
                .filter_map(Value::as_u64)
                .map(|pid| pid as i64)
                .collect()
        })
        .unwrap_or_default();
    if pids.is_empty() {
        pids.push(session.pid);
    }
    pids
}

fn print_session(session: &SessionRecord) {
    println!("sessions row:");
    println!("  id             = {}", session.id);
    println!("  pid            = {}", session.pid);
    println!(
        "  label          = {}",
        session.label.as_deref().unwrap_or("<null>")
    );
    println!("  start_mono_ns  = {}", session.start_mono_ns);
    println!("  end_mono_ns    = {:?}", session.end_mono_ns);
    println!("  start_wall_iso = {}", session.start_wall_iso);
    println!("  config_json    = {}", session.config_json);
    println!("  dropped_events = {}", session.dropped_events);
}

fn print_env(env: &EnvSnapshot) {
    println!("env_snapshot row:");
    println!("  kernel_release = {}", env.kernel_release);
    print_json_field("cpu_topology_json", &env.cpu_topology_json);
    print_json_field("block_devices_json", &env.block_devices_json);
    print_json_field("cgroup_limits_json", &env.cgroup_limits_json);
    println!("  jvm_flags_text =");
    for line in env.jvm_flags_text.lines() {
        println!("    {line}");
    }
}

fn print_json_field(name: &str, raw: &str) {
    println!("  {name} =");
    match serde_json::from_str::<Value>(raw) {
        Ok(value) => {
            let pretty = serde_json::to_string_pretty(&value).unwrap_or_else(|_| raw.to_string());
            for line in pretty.lines() {
                println!("    {line}");
            }
        }
        Err(_) => println!("    {raw}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jprof_bpf::collector::{CaptureWindow, RawCpuSample, RawOffCpuSample};
    use jprof_symbolizer::{
        CompiledRegion, InlineFrame, JavaMethod, JitLog, LineEntry, PcEntry, Symbolizer,
    };

    fn synthetic_symbolizer() -> Symbolizer {
        let root = JavaMethod {
            method_id: 100,
            class_name: "pkg.Outer".into(),
            method_name: "run".into(),
            signature: "()V".into(),
            source_file: Some("Outer.java".into()),
            lines: vec![LineEntry {
                start_bci: 0,
                line_number: 20,
            }],
        };
        let helper = JavaMethod {
            method_id: 101,
            class_name: "pkg.Outer".into(),
            method_name: "helper".into(),
            signature: "()V".into(),
            source_file: Some("Outer.java".into()),
            lines: vec![LineEntry {
                start_bci: 0,
                line_number: 42,
            }],
        };
        let mut log = JitLog::default();
        log.methods.insert(root.method_id, root);
        log.methods.insert(helper.method_id, helper);
        log.regions.push(CompiledRegion {
            code_addr: 0x1000,
            code_size: 0x100,
            load_ts_ns: 1_000,
            unload_ts_ns: u64::MAX,
            root_method_id: 100,
            code: None,
            pcs: vec![PcEntry {
                pc: 0x1010,
                frames: vec![
                    InlineFrame {
                        method_id: 101,
                        bci: 0,
                    },
                    InlineFrame {
                        method_id: 100,
                        bci: 0,
                    },
                ],
            }],
        });
        Symbolizer::with_jit(1, log)
    }

    #[test]
    fn run_java_tool_options_include_agent_filter_and_preserve_existing() {
        let agent = std::path::Path::new("/usr/local/lib/jprof/libjprof_agent.so");
        let options =
            merged_java_tool_options(Some("-Dfoo=bar"), agent, Some("com.example.Bench")).unwrap();
        assert!(options.starts_with("-Dfoo=bar "), "{options}");
        for flag in [
            "-XX:+PreserveFramePointer",
            "-XX:+UnlockDiagnosticVMOptions",
            "-XX:+DebugNonSafepoints",
            "-agentpath:/usr/local/lib/jprof/libjprof_agent.so=filter=com.example.Bench",
        ] {
            assert!(options.contains(flag), "missing {flag} in {options}");
        }
        // An inherited jprof agent is replaced, not loaded twice.
        let options = merged_java_tool_options(
            Some("-agentpath:/old/libjprof_agent.so -Dkeep=1"),
            agent,
            None,
        )
        .unwrap();
        assert!(!options.contains("/old/libjprof_agent.so"), "{options}");
        assert!(options.contains("-Dkeep=1"), "{options}");
        // No existing value: the injected flags stand alone.
        let options = merged_java_tool_options(None, agent, None).unwrap();
        assert!(!options.starts_with(' '));
        assert!(!options.contains("filter="));
        assert!(validate_filter("com.example.Bench").is_ok());
        assert!(validate_filter("!org.gradle").is_ok());
        for bad in ["", "a b", "a,b", "a=b"] {
            assert!(validate_filter(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn record_target_resolution_handles_repeated_comma_and_invalid_sets() {
        assert_eq!(
            resolve_record_targets(&[7, 9], &[9, 11], None).unwrap(),
            vec![7, 9, 11]
        );
        assert!(resolve_record_targets(&[], &[], None).is_err());
        assert!(resolve_record_targets(&[0], &[], None).is_err());
        assert!(resolve_record_targets(&[1, 2, 3], &[], Some(0)).is_err());
        let too_many: Vec<u32> = (1..=17).collect();
        assert!(resolve_record_targets(&too_many, &[], None).is_err());
    }

    #[test]
    fn folded_rows_aggregate_cpu_and_offcpu_with_inline_tags() {
        let mut symbolizers = std::collections::HashMap::new();
        symbolizers.insert(1u32, synthetic_symbolizer());
        let window = CaptureWindow {
            cpu_samples: vec![RawCpuSample {
                tid: 42,
                tgid: 1,
                count: 3,
                last_ts_ns: 2_000,
                user_pcs: vec![0x1015],
                kernel_pcs: vec![],
            }],
            off_cpu_samples: vec![RawOffCpuSample {
                tid: 42,
                tgid: 1,
                count: 1,
                total_ns: 5_000_000,
                start_ts_ns: 1_500,
                user_pcs: vec![0x1015],
                kernel_pcs: vec![],
            }],
            dropped_events: 0,
            ..CaptureWindow::default()
        };
        let rows = build_folded_rows(&window, &symbolizers, 1_000);
        assert_eq!(rows.len(), 2);
        let cpu = rows.iter().find(|row| row.kind == "cpu").unwrap();
        assert_eq!(cpu.sample_count, 3);
        assert_eq!(cpu.total_ns, 3_000_000);
        assert_eq!(
            cpu.stack_text,
            "pkg.Outer.run(Outer.java:20);pkg.Outer.helper(Outer.java:42)[inlined]"
        );
        let offcpu = rows.iter().find(|row| row.kind == "off_cpu").unwrap();
        assert_eq!(offcpu.sample_count, 1);
        assert_eq!(offcpu.total_ns, 5_000_000);
        assert!(offcpu.stack_text.contains("[inlined]"));
    }
}
