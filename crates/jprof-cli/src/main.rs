//! `jprof` command-line interface.
//!
//! Phase 0: `env`. Phase 1: `record` (JVMTI inline expansion + eBPF CPU/off-CPU
//! sampling → SQLite) and `summarize`. `doctor` reports bare-metal readiness.

mod doctor;

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use jprof_bpf::collector::{capture, ProbeConfig, MAX_CAPTURE_SECS};
use jprof_common::{
    annotate_mappings, build_syscall_probe_specs, c2c_config_value, capture_c2c, create_session_at,
    detect_c2c_availability, diff_sessions, expand_process_group, finish_session,
    insert_custom_probe_rows, insert_folded_stacks, insert_handoff_latency, insert_methods,
    insert_thread_cpu, insert_uring_histograms, insert_uring_outliers, load_c2c_hotspots,
    load_custom_probe_histograms, load_custom_probe_latency, load_custom_probe_outliers,
    load_custom_probe_pair_threads, load_custom_probes, load_env_snapshot, load_folded_stacks,
    load_handoff_latency, load_pmu_window, load_session, load_thread_cpu, mono_now_ns,
    normalize_jfr_event_names, normalize_jfr_pair_specs, normalize_target_pids, open_db,
    persist_pmu_window, replace_c2c_hotspots, require_alive, session_target_pids,
    thread_cpu_totals, update_session_c2c_config, wall_iso8601_now, CpuAccountingSession,
    CustomProbeSpec, EnvSnapshot, JfrCapture, JfrPairSpec, JfrSession, PmuSession, SessionRecord,
    DEFAULT_C2C_CAPTURE_SECS, MAX_C2C_CAPTURE_SECS, MAX_CUSTOM_PROBES, MAX_JFR_METHODS,
    MAX_JFR_PAIR_SPECS,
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
    /// Run the privileged collector daemon (Unix socket + JSON-RPC).
    Daemon(DaemonArgs),
    /// Run the unprivileged MCP stdio server that talks to the daemon.
    Mcp(McpArgs),
    /// Compare two sessions (KPI deltas + differential folded stacks).
    Diff(DiffArgs),
    /// Capture cache-line contention / false-sharing hotspots with perf c2c.
    C2c(C2cArgs),
    /// Check this host and JVM toolchain for a bare-metal validation run.
    Doctor(DoctorArgs),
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

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Env(args) => run_env(args),
        Command::Record(args) => run_record(args),
        Command::Summarize(args) => run_summarize(args),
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
        Command::Doctor(args) => run_doctor(args),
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

fn run_env(args: EnvArgs) -> Result<()> {
    eprintln!(
        "jprof env: collecting environment for pid {} (jcmd VM.flags, sysfs, procfs)",
        args.pid
    );
    let env = EnvSnapshot::collect(args.pid)
        .with_context(|| format!("collecting environment for pid {}", args.pid))?;

    let mut conn = open_db(&args.db)?;
    let config = json!({
        "command": "env",
        "spec_version": 1,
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

    let mut conn = open_db(&args.db)?;
    let config_json = json!({
        "command": "record",
        "spec_version": 4,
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
        "pmu: available={} ipc={:?} cycles={:?} instructions={:?} llc_misses={:?} branch_misses={:?}",
        pmu_capture.availability.available,
        pmu_capture.ipc(),
        pmu_capture.counters.cycles,
        pmu_capture.counters.instructions,
        pmu_capture.counters.llc_misses,
        pmu_capture.counters.branch_misses
    );
    println!("pmu_reason: {}", pmu_capture.availability.reason);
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

fn run_c2c(args: C2cArgs) -> Result<()> {
    if !(1..=MAX_C2C_CAPTURE_SECS).contains(&args.duration) {
        bail!(
            "--duration must be in 1..={MAX_C2C_CAPTURE_SECS} seconds for perf c2c \
             (bounded to keep the high-overhead event sampling short)"
        );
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
        let mut capture = if availability.available {
            Some(
                capture_c2c(&availability, &target_pids, args.duration)
                    .context("perf c2c capture failed")?,
            )
        } else {
            None
        };
        if let Some(capture) = capture.as_mut() {
            annotate_c2c_java_methods(&mut capture.report.hotspots);
            annotate_mappings(&mut capture.report.hotspots);
        }
        let effective = capture
            .as_ref()
            .map(|capture| &capture.availability)
            .unwrap_or(&availability);
        let c2c_json = c2c_config_value(
            effective,
            capture.as_ref(),
            args.duration,
            &target_pids,
            "manual",
        );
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
    let mut capture = if availability.available {
        Some(
            capture_c2c(&availability, &target_pids, args.duration)
                .context("perf c2c capture failed")?,
        )
    } else {
        None
    };
    if let Some(capture) = capture.as_mut() {
        annotate_c2c_java_methods(&mut capture.report.hotspots);
        annotate_mappings(&mut capture.report.hotspots);
    }
    let effective = capture
        .as_ref()
        .map(|capture| &capture.availability)
        .unwrap_or(&availability);
    let c2c_json = c2c_config_value(
        effective,
        capture.as_ref(),
        args.duration,
        &target_pids,
        "manual",
    );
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
) -> Result<()> {
    let hotspot_json: Vec<Value> = hotspots.iter().map(|row| row.to_json()).collect();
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
    if let Some(pmu) = load_pmu_window(&conn, &args.session)? {
        let pmu_config = config.get("pmu").cloned().unwrap_or(Value::Null);
        println!(
            "\n[pmu] available={} ipc={:?} cycles={:?} instructions={:?} llc_misses={:?} branch_misses={:?}",
            pmu_config
                .get("available")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            pmu.ipc_or_compute(),
            pmu.cycles,
            pmu.instructions,
            pmu.llc_misses,
            pmu.branch_misses
        );
        println!(
            "[pmu] reason: {}",
            pmu_config
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("<no reason recorded>")
        );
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
