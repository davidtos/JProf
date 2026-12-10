//! Privileged daemon: Unix-socket JSON-RPC server and capture orchestration.

use std::collections::HashMap;
use std::ffi::CString;
use std::io::{BufRead, BufReader, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use rusqlite::{Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};

use jprof_bpf::collector::{
    capture_with_cancel, ProbeConfig, MAX_CAPTURE_SECS, MAX_SAMPLE_HZ, MAX_TID_FILTER,
};
use jprof_common::{
    annotate_mappings, build_syscall_probe_specs, c2c_config_value, c2c_repeat_summary,
    capture_c2c, create_session_at, detect_c2c_availability, diff_sessions, expand_process_group,
    finish_session, insert_custom_probe_rows, insert_folded_stacks, insert_handoff_latency,
    insert_method_asm, insert_methods, insert_thread_cpu, insert_uring_histograms,
    insert_uring_outliers, load_method_asm, load_session, merge_c2c_captures, mono_now_ns,
    normalize_jfr_event_names, normalize_jfr_pair_specs, normalize_jfr_series_specs,
    normalize_target_pids, open_db, persist_pmu_window, replace_c2c_hotspots, require_alive,
    session_target_pids, update_session_c2c_config, upsert_session_metadata, wall_iso8601_now,
    C2cAvailability, CpuAccountingSession, CustomProbeSpec, EnvSnapshot, HardwareSnapshot,
    JfrCapture, JfrPairSpec, JfrSeriesSpec, JfrSession, PmuSession, DEFAULT_C2C_CAPTURE_SECS,
    MAX_ASM_INSTRUCTIONS_PERSISTED, MAX_C2C_CAPTURE_SECS, MAX_C2C_REPEATS, MAX_CUSTOM_PROBES,
    MAX_JFR_METHODS,
};
use jprof_symbolizer::{AsmInstruction, JitLog};

use crate::c2c::{
    annotate_java_methods, c2c_hotspots, evaluate_auto_c2c, load_pmu_reason, load_pmu_window,
};
use crate::overview::{
    folded_stacks, insert_psi_samples, session_overview, uring_outliers, DEFAULT_URING_OUTLIERS,
};
use crate::pipeline::{
    build_custom_probe_rows, build_folded_rows, build_handoff_rows, build_method_asm_rows,
    build_uring_histogram_rows, build_uring_outlier_rows, futex_summary_json, load_symbolizers,
    methods_from_symbolizers, uring_summary_json,
};
use crate::psi;
use crate::query::execute_query;
use crate::session_data;

pub const DEFAULT_SOCKET: &str = "/run/jprof/daemon.sock";
const MAX_REQUEST_BYTES: usize = 16 * 1024 * 1024;

/// JSON-RPC / MCP-style error with a stable numeric code.
#[derive(Debug, Clone)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

impl RpcError {
    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self {
            code: -32602,
            message: message.into(),
        }
    }

    pub fn server(message: impl Into<String>) -> Self {
        Self {
            code: -32000,
            message: message.into(),
        }
    }

    pub fn method_not_found(method: &str) -> Self {
        Self {
            code: -32601,
            message: format!("method not found: {method}"),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct RpcRequest {
    #[serde(default)]
    pub jsonrpc: Option<String>,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

/// Parameters of MCP tool #1 / daemon method `configure_probes`.
///
/// A target set is built from `pid` (backward-compatible single target),
/// `pids` (explicit set), and `pgid` (expanded from `/proc/*/stat` at
/// configure time).  All three may be combined; the result is deduplicated and
/// bounded to 16 processes.
#[derive(Debug, Clone, Deserialize)]
pub struct ConfigureProbesParams {
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub pids: Option<Vec<u32>>,
    #[serde(default)]
    pub pgid: Option<u32>,
    #[serde(default)]
    pub sample_hz: Option<u32>,
    #[serde(default)]
    pub tids: Option<Vec<u32>>,
    #[serde(default)]
    pub enable_offcpu: Option<bool>,
    #[serde(default)]
    pub enable_uring: Option<bool>,
    #[serde(default)]
    pub enable_block_io: Option<bool>,
    /// Attach the Phase 4 futex wait entry/exit tracepoints (default true).
    #[serde(default)]
    pub enable_futex: Option<bool>,
    #[serde(default)]
    pub uring_min_latency_us: Option<u32>,
    /// Declarative uprobe/kprobe/tracepoint/USDT probes for the next capture.
    #[serde(default)]
    pub custom_probes: Option<Vec<CustomProbeSpec>>,
    /// Built-in syscall names to profile as thread-scoped start/end pairs.
    #[serde(default)]
    pub syscalls: Option<Vec<String>>,
    /// Capture stacks for syscall enter/exit probes (default false).
    #[serde(default)]
    pub syscall_stacks: Option<bool>,
    /// Syscall outlier threshold in microseconds (default 10; 0 disables).
    #[serde(default)]
    pub syscall_threshold_us: Option<u64>,
}

/// Parameters of MCP tool #2 / daemon method `capture_window`.
///
/// `pid` is optional: when present it selects a single-target capture (the
/// pre-multi-PID behaviour); when absent the most recently configured target
/// set is used as-is.
#[derive(Debug, Clone, Deserialize)]
pub struct CaptureWindowParams {
    #[serde(default)]
    pub pid: Option<u32>,
    pub duration_sec: u64,
    #[serde(default)]
    pub label: Option<String>,
    /// Optional Phase-4-PMU-driven `perf c2c` capture after the window.
    #[serde(default)]
    pub auto_c2c: Option<bool>,
    #[serde(default)]
    pub c2c_duration_sec: Option<u64>,
    #[serde(default)]
    pub c2c_ipc_max: Option<f64>,
    #[serde(default)]
    pub c2c_llc_misses_per_instruction_min: Option<f64>,
    /// Optional Phase 4 JFR sidecar capture for the target JVM(s).
    #[serde(default)]
    pub enable_jfr: Option<bool>,
    /// JEP 520 on-demand method timing filters (max 5; `Class::method`).
    #[serde(default)]
    pub jfr_methods: Option<Vec<String>>,
    /// Arbitrary application JFR event types (max 16) to aggregate generically.
    #[serde(default)]
    pub jfr_events: Option<Vec<String>>,
    /// Generic start/end event pairing specs (max 8).
    #[serde(default)]
    pub jfr_pairs: Option<Vec<JfrPairSpec>>,
    /// Bounded per-group time-series specs (max 8).
    #[serde(default)]
    pub jfr_series: Option<Vec<JfrSeriesSpec>>,
}

/// Parameters of the `capture_c2c` extension tool.
#[derive(Debug, Clone, Deserialize)]
pub struct CaptureC2cParams {
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub pids: Option<Vec<u32>>,
    #[serde(default)]
    pub pgid: Option<u32>,
    #[serde(default)]
    pub duration_sec: Option<u64>,
    /// Repeat the bounded capture N times (1..=5) for run-to-run variation.
    #[serde(default)]
    pub repeat: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
struct C2cHotspotsParams {
    session_id: String,
    #[serde(default)]
    limit: Option<u32>,
}

/// Parameters of `ingest_series` (collector → daemon, not an MCP tool).
#[derive(Debug, Clone, Deserialize)]
struct IngestSeriesParams {
    session_id: String,
    #[serde(default)]
    source: Option<String>,
    samples: Vec<jprof_common::SeriesSample>,
}

#[derive(Debug, Clone, Deserialize)]
struct GetSeriesParams {
    session_id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    bucket_ms: Option<u64>,
    #[serde(default)]
    limit: Option<usize>,
}

/// Default auto-trigger thresholds (documented in README).
pub const DEFAULT_C2C_IPC_MAX: f64 = 1.0;
pub const DEFAULT_C2C_LLC_MISSES_PER_INSTRUCTION_MIN: f64 = 0.02;

#[derive(Debug, Clone, Deserialize)]
struct MethodAsmParams {
    session_id: String,
    method: String,
}

#[derive(Debug, Clone, Deserialize)]
struct AnnotateSessionParams {
    session_id: String,
    /// One named metadata block (`jmh`, `hardware`, ...).  Either `key`+`value`
    /// or a `metadata` object of key -> value may be supplied.
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    value: Option<Value>,
    #[serde(default)]
    metadata: Option<serde_json::Map<String, Value>>,
}

#[derive(Debug, Clone, Deserialize)]
struct SessionParams {
    session_id: String,
}

#[derive(Debug, Clone, Deserialize)]
struct FoldedStacksParams {
    session_id: String,
    kind: String,
    #[serde(default)]
    thread_filter: Option<String>,
    #[serde(default)]
    frame_prefix: Option<String>,
    #[serde(default = "default_min_pct")]
    min_pct: f64,
}

fn default_min_pct() -> f64 {
    0.5
}

#[derive(Debug, Clone, Deserialize)]
struct QuerySqlParams {
    session_id: String,
    sql: String,
}

#[derive(Debug, Clone, Deserialize)]
struct UringOutliersParams {
    session_id: String,
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    offset: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
struct ListSessionsParams {
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    offset: Option<u32>,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct GetHandoffsParams {
    session_id: String,
    #[serde(default)]
    limit: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
struct CustomProbeStacksParams {
    session_id: String,
    #[serde(default)]
    probe_id: Option<i64>,
    #[serde(default)]
    limit: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
struct CustomProbeHistParams {
    session_id: String,
    #[serde(default)]
    probe_id: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
struct CustomProbeLatencyParams {
    session_id: String,
    #[serde(default)]
    pair_id: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
struct CustomProbeOutliersParams {
    session_id: String,
    #[serde(default)]
    pair_id: Option<i64>,
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    offset: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
struct GetPsiParams {
    session_id: String,
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
struct GetMethodsParams {
    session_id: String,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    offset: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
struct GetCpuAccountingParams {
    session_id: String,
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    offset: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
struct GetOutlierStacksParams {
    session_id: String,
    #[serde(default)]
    limit: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
struct DiffSessionsParams {
    baseline_id: String,
    candidate_id: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    min_delta_pct: Option<f64>,
}

fn pid_alive(pid: u32) -> bool {
    pid != 0 && Path::new(&format!("/proc/{pid}")).exists()
}

/// Validate the optional JFR sidecar parameters shared by the daemon and CLI.
fn validate_jfr_request(
    enable_jfr: bool,
    methods: &[String],
    events: &[String],
    pairs: &[JfrPairSpec],
    series: &[JfrSeriesSpec],
) -> Result<()> {
    if methods.len() > MAX_JFR_METHODS {
        bail!(
            "jfr_methods has {} entries; JEP 520 method timing is capped at {MAX_JFR_METHODS}              methods per capture",
            methods.len()
        );
    }
    if !methods.is_empty() && !enable_jfr {
        bail!("jfr_methods requires enable_jfr=true");
    }
    for method in methods {
        if method.trim().is_empty() || method.contains(';') {
            bail!(
                "invalid jfr method filter {method:?}: each filter must be non-empty and must \
                 not contain ';' (filters are joined with ';')"
            );
        }
    }
    if !events.is_empty() && !enable_jfr {
        bail!("jfr_events requires enable_jfr=true");
    }
    if !pairs.is_empty() && !enable_jfr {
        bail!("jfr_pairs requires enable_jfr=true");
    }
    if !series.is_empty() && !enable_jfr {
        bail!("jfr_series requires enable_jfr=true");
    }
    normalize_jfr_event_names(events)?;
    normalize_jfr_pair_specs(pairs)?;
    normalize_jfr_series_specs(series)?;
    Ok(())
}

/// Validate a `configure_probes` request without touching any process.
///
/// Phase 3 makes `enable_uring` and `enable_block_io` real: the values are
/// stored here and honoured when `capture_window` loads and attaches the
/// probes.  Process-group expansion happens once, here, so later captures use
/// the concrete PID set that existed at configure time.
pub fn validate_configure_params(params: &ConfigureProbesParams) -> Result<ProbeConfig> {
    let mut requested = Vec::new();
    if let Some(pid) = params.pid {
        requested.push(pid);
    }
    if let Some(pids) = &params.pids {
        requested.extend(pids.iter().copied());
    }
    if let Some(pgid) = params.pgid {
        requested.extend(
            expand_process_group(pgid)
                .with_context(|| format!("expanding process group {pgid}"))?,
        );
    }
    let target_pids = normalize_target_pids(requested)?;
    require_alive(&target_pids)
        .with_context(|| format!("validating target set {target_pids:?}"))?;

    let sample_hz = params.sample_hz.unwrap_or(999);
    if !(1..=MAX_SAMPLE_HZ).contains(&sample_hz) {
        bail!("sample_hz {sample_hz} is outside the allowed range 1..={MAX_SAMPLE_HZ}");
    }
    let uring_min_latency_us = params.uring_min_latency_us.unwrap_or(1_000);
    if uring_min_latency_us == 0 {
        bail!("uring_min_latency_us must be at least 1 microsecond");
    }
    let mut tids = params.tids.clone().unwrap_or_default();
    if tids.len() > MAX_TID_FILTER {
        bail!(
            "tids has {} entries; at most {MAX_TID_FILTER} are allowed",
            tids.len()
        );
    }
    tids.sort_unstable();
    tids.dedup();

    let mut custom_probes = params.custom_probes.clone().unwrap_or_default();
    if let Some(syscalls) = &params.syscalls {
        let threshold_us = params.syscall_threshold_us.unwrap_or(10);
        let syscall_specs = build_syscall_probe_specs(
            syscalls,
            params.syscall_stacks.unwrap_or(false),
            threshold_us.saturating_mul(1_000),
        )?;
        custom_probes.extend(syscall_specs);
    }
    if custom_probes.len() > MAX_CUSTOM_PROBES {
        bail!(
            "custom_probes + syscall probes have {} entries; at most {MAX_CUSTOM_PROBES} are allowed",
            custom_probes.len()
        );
    }
    let config = ProbeConfig {
        target_pids,
        sample_hz,
        tids,
        enable_offcpu: params.enable_offcpu.unwrap_or(true),
        enable_uring: params.enable_uring.unwrap_or(false),
        enable_block_io: params.enable_block_io.unwrap_or(false),
        enable_futex: params.enable_futex.unwrap_or(true),
        uring_min_latency_us,
        custom_probes,
    };
    config.validate()?;
    Ok(config)
}

/// Active probe configurations keyed by the canonical target set (sorted
/// tgids), not by a single pid.  `last_targets` remembers the most recently
/// configured set so a `capture_window` without `pid` can use it.
#[derive(Debug, Default)]
pub struct ActiveConfigs {
    pub by_targets: HashMap<Vec<u32>, ProbeConfig>,
    pub last_targets: Option<Vec<u32>>,
}

/// Shared daemon state. One SQLite connection is serialized behind a mutex;
/// `query_sql` deliberately opens its own read-only connection instead.
pub struct DaemonState {
    pub db_path: PathBuf,
    pub db: Mutex<Connection>,
    pub active: Mutex<ActiveConfigs>,
    pub capturing: AtomicBool,
    /// Set by `stop_capture`; a graceful stop persists the partial session and
    /// returns it, unlike a client disconnect.
    pub stop_requested: AtomicBool,
    /// Cancel flag of the in-flight capture, so `stop_capture` can end it.
    pub current_cancel: Mutex<Option<Arc<AtomicBool>>>,
}

impl DaemonState {
    pub fn new(db_path: PathBuf, conn: Connection) -> Self {
        Self {
            db_path,
            db: Mutex::new(conn),
            active: Mutex::new(ActiveConfigs::default()),
            capturing: AtomicBool::new(false),
            stop_requested: AtomicBool::new(false),
            current_cancel: Mutex::new(None),
        }
    }

    fn lock_db(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

struct CaptureGuard<'a>(&'a AtomicBool);

impl Drop for CaptureGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Unix-socket ownership and mode requested for the daemon listener.
///
/// The defaults (`0660`, no group change) let an unprivileged MCP client in
/// the daemon's group connect; the CLI and systemd unit pass explicit values.
#[derive(Debug, Clone)]
pub struct SocketOptions {
    /// Group name or numeric GID applied to the socket after bind.
    pub group: Option<String>,
    /// Permission bits, e.g. `0o660`.
    pub mode: u32,
}

impl Default for SocketOptions {
    fn default() -> Self {
        Self {
            group: None,
            mode: 0o660,
        }
    }
}

/// Parse an octal socket mode such as `0660` or `0o660`.
pub fn parse_socket_mode(raw: &str) -> Result<u32> {
    let trimmed = raw.trim();
    let digits = trimmed
        .strip_prefix("0o")
        .or_else(|| trimmed.strip_prefix("0O"))
        .unwrap_or(trimmed);
    if digits.is_empty() {
        bail!("--socket-mode must be an octal mode such as 0660");
    }
    let mode = u32::from_str_radix(digits, 8)
        .with_context(|| format!("--socket-mode {raw:?} is not an octal permission mode"))?;
    if mode > 0o777 {
        bail!("--socket-mode {raw:?} is out of range (0..=0777)");
    }
    Ok(mode)
}

/// Resolve a group name or numeric GID.
pub fn resolve_group_gid(group: &str) -> Result<u32> {
    if let Ok(gid) = group.parse::<u32>() {
        return Ok(gid);
    }
    let name = CString::new(group)
        .with_context(|| format!("group name {group:?} contains an interior NUL"))?;
    // SAFETY: `getgrnam` reads a NUL-terminated string and returns a pointer
    // into libc's static storage.  The daemon resolves this once at startup
    // before any client threads exist, so there is no concurrent caller.
    let entry = unsafe { libc::getgrnam(name.as_ptr()) };
    if entry.is_null() {
        bail!("group {group:?} does not exist");
    }
    // SAFETY: `entry` is non-null and points at a valid `struct group`.
    Ok(unsafe { (*entry).gr_gid })
}

/// Run the daemon until the process is killed (default socket options).
pub fn serve(socket: &Path, db_path: &Path) -> Result<()> {
    serve_with_options(socket, db_path, &SocketOptions::default())
}

/// Run the daemon with explicit socket group/mode.
pub fn serve_with_options(socket: &Path, db_path: &Path, options: &SocketOptions) -> Result<()> {
    // Resolve the group before binding so an invalid --socket-group cannot
    // leave a stale socket behind.
    let group_gid = options
        .group
        .as_deref()
        .map(resolve_group_gid)
        .transpose()?;
    if let Some(parent) = socket.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("creating daemon socket directory {}", parent.display())
            })?;
        }
    }
    if socket.exists() {
        match UnixStream::connect(socket) {
            Ok(_) => bail!(
                "another jprof daemon is already listening on {}",
                socket.display()
            ),
            Err(_) => {
                std::fs::remove_file(socket).with_context(|| {
                    format!("removing stale daemon socket {}", socket.display())
                })?;
            }
        }
    }

    let conn = open_db(db_path)?;
    let state = Arc::new(DaemonState::new(db_path.to_path_buf(), conn));

    let listener = UnixListener::bind(socket)
        .with_context(|| format!("binding daemon socket {}", socket.display()))?;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(options.mode)).with_context(
        || {
            format!(
                "setting mode {:04o} on daemon socket {}",
                options.mode,
                socket.display()
            )
        },
    )?;
    if let (Some(group), Some(gid)) = (&options.group, group_gid) {
        std::os::unix::fs::chown(socket, None, Some(gid)).with_context(|| {
            format!(
                "changing daemon socket {} group to {group} (gid {gid})",
                socket.display()
            )
        })?;
    }

    eprintln!(
        "jprof daemon: listening on {} db={} mode={:04o} group={}",
        socket.display(),
        db_path.display(),
        options.mode,
        options.group.as_deref().unwrap_or("<unchanged>")
    );

    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(stream) => stream,
            Err(err) => {
                eprintln!("jprof daemon: accept failed: {err}");
                continue;
            }
        };
        let state = Arc::clone(&state);
        std::thread::spawn(move || {
            if let Err(err) = handle_client(&state, stream) {
                eprintln!("jprof daemon: client handler error: {err:#}");
            }
        });
    }
    Ok(())
}

fn handle_client(state: &Arc<DaemonState>, stream: UnixStream) -> Result<()> {
    let read_stream = stream
        .try_clone()
        .context("cloning daemon client socket for reading")?;
    let mut reader = BufReader::new(read_stream);
    let mut writer = stream;
    let mut line = String::new();

    loop {
        line.clear();
        let read = reader
            .read_line(&mut line)
            .context("reading daemon JSON-RPC request")?;
        if read == 0 {
            return Ok(());
        }
        if line.trim().is_empty() {
            continue;
        }
        if line.len() > MAX_REQUEST_BYTES {
            let response = error_response(
                Value::Null,
                &RpcError::invalid_params(format!("request larger than {MAX_REQUEST_BYTES} bytes")),
            );
            write_json_line(&mut writer, &response)?;
            continue;
        }

        let request: RpcRequest = match serde_json::from_str(&line) {
            Ok(request) => request,
            Err(err) => {
                let response = error_response(
                    Value::Null,
                    &RpcError {
                        code: -32700,
                        message: format!("parse error: {err}"),
                    },
                );
                write_json_line(&mut writer, &response)?;
                continue;
            }
        };

        if request.jsonrpc.as_deref() != Some("2.0") {
            let response = error_response(
                request.id.clone().unwrap_or(Value::Null),
                &RpcError::invalid_params("jsonrpc must be \"2.0\""),
            );
            write_json_line(&mut writer, &response)?;
            continue;
        }

        let id = request.id.clone();
        let is_notification = id.is_none();
        let result = dispatch(state, writer.as_raw_fd(), &request.method, request.params);
        if is_notification {
            continue;
        }
        let response = match result {
            Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
            Err(err) => error_response(id.unwrap_or(Value::Null), &err),
        };
        if let Err(err) = write_json_line(&mut writer, &response) {
            eprintln!("jprof daemon: client write failed (client likely disconnected): {err}");
            return Ok(());
        }
    }
}

fn error_response(id: Value, error: &RpcError) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": error.code, "message": error.message},
    })
}

fn write_json_line(writer: &mut UnixStream, value: &Value) -> std::io::Result<()> {
    let mut line = serde_json::to_string(value).map_err(std::io::Error::other)?;
    line.push('\n');
    writer.write_all(line.as_bytes())?;
    writer.flush()
}

fn dispatch(
    state: &Arc<DaemonState>,
    client_fd: RawFd,
    method: &str,
    params: Value,
) -> std::result::Result<Value, RpcError> {
    match method {
        "ping" => Ok(json!({"ok": true})),
        "configure_probes" => configure_probes(state, params),
        "capture_window" => capture_window(state, client_fd, params),
        "get_overview" => {
            let params: SessionParams = parse_params(params)?;
            let conn = state.lock_db();
            session_overview(&conn, &params.session_id).map_err(server_error)
        }
        "get_folded_stacks" => {
            let params: FoldedStacksParams = parse_params(params)?;
            let conn = state.lock_db();
            folded_stacks(
                &conn,
                &params.session_id,
                &params.kind,
                params.thread_filter.as_deref(),
                params.frame_prefix.as_deref(),
                params.min_pct,
            )
            .map_err(|err| {
                let message = format!("{err:#}");
                if message.contains("not found") || message.contains("invalid") {
                    RpcError::invalid_params(message)
                } else {
                    RpcError::server(message)
                }
            })
        }
        "query_sql" => {
            let params: QuerySqlParams = parse_params(params)?;
            execute_query(&state.db_path, &params.session_id, &params.sql)
                .map_err(|err| RpcError::invalid_params(format!("{err:#}")))
        }
        "get_uring_outliers" => {
            let params: UringOutliersParams = parse_params(params)?;
            let conn = state.lock_db();
            uring_outliers(
                &conn,
                &params.session_id,
                params.limit.unwrap_or(DEFAULT_URING_OUTLIERS),
                params.offset.unwrap_or(0),
            )
            .map_err(map_query_error)
        }
        "list_sessions" => {
            let params: ListSessionsParams = parse_params(params)?;
            let conn = state.lock_db();
            session_data::list_sessions(
                &conn,
                params.limit.unwrap_or(session_data::DEFAULT_SESSION_LIMIT),
                params.offset.unwrap_or(0),
                params.label.as_deref(),
            )
            .map_err(map_query_error)
        }
        "get_session_details" => {
            let params: SessionParams = parse_params(params)?;
            let conn = state.lock_db();
            session_data::session_details(&conn, &params.session_id).map_err(map_query_error)
        }
        "get_pmu" => {
            let params: SessionParams = parse_params(params)?;
            let conn = state.lock_db();
            session_data::pmu(&conn, &params.session_id).map_err(map_query_error)
        }
        "get_jfr" => {
            let params: SessionParams = parse_params(params)?;
            let conn = state.lock_db();
            session_data::jfr(&conn, &params.session_id).map_err(map_query_error)
        }
        "get_handoffs" => {
            let params: GetHandoffsParams = parse_params(params)?;
            let conn = state.lock_db();
            session_data::handoffs(
                &conn,
                &params.session_id,
                params.limit.unwrap_or(session_data::DEFAULT_HANDOFF_LIMIT),
            )
            .map_err(map_query_error)
        }
        "get_syscalls" => {
            let params: SessionParams = parse_params(params)?;
            let conn = state.lock_db();
            session_data::syscalls(&conn, &params.session_id).map_err(map_query_error)
        }
        "get_cpu_accounting" => {
            let params: GetCpuAccountingParams = parse_params(params)?;
            let conn = state.lock_db();
            session_data::cpu_accounting(
                &conn,
                &params.session_id,
                params
                    .limit
                    .unwrap_or(session_data::DEFAULT_CPU_ACCOUNTING_LIMIT),
                params.offset.unwrap_or(0),
            )
            .map_err(map_query_error)
        }
        "get_custom_probes" => {
            let params: SessionParams = parse_params(params)?;
            let conn = state.lock_db();
            session_data::custom_probe_list(&conn, &params.session_id).map_err(map_query_error)
        }
        "get_custom_probe_stacks" => {
            let params: CustomProbeStacksParams = parse_params(params)?;
            let conn = state.lock_db();
            session_data::custom_probe_stacks(
                &conn,
                &params.session_id,
                params.probe_id,
                params
                    .limit
                    .unwrap_or(session_data::DEFAULT_CUSTOM_STACK_LIMIT),
            )
            .map_err(map_query_error)
        }
        "get_custom_probe_histograms" => {
            let params: CustomProbeHistParams = parse_params(params)?;
            let conn = state.lock_db();
            session_data::custom_probe_histograms(&conn, &params.session_id, params.probe_id)
                .map_err(map_query_error)
        }
        "get_custom_probe_latency" => {
            let params: CustomProbeLatencyParams = parse_params(params)?;
            let conn = state.lock_db();
            session_data::custom_probe_latency(&conn, &params.session_id, params.pair_id)
                .map_err(map_query_error)
        }
        "get_custom_probe_outliers" => {
            let params: CustomProbeOutliersParams = parse_params(params)?;
            let conn = state.lock_db();
            session_data::custom_probe_outliers(
                &conn,
                &params.session_id,
                params.pair_id,
                params
                    .limit
                    .unwrap_or(session_data::DEFAULT_CUSTOM_OUTLIER_LIMIT),
                params.offset.unwrap_or(0),
            )
            .map_err(map_query_error)
        }
        "get_psi" => {
            let params: GetPsiParams = parse_params(params)?;
            let conn = state.lock_db();
            session_data::psi(
                &conn,
                &params.session_id,
                params.resource.as_deref(),
                params.limit.unwrap_or(session_data::DEFAULT_PSI_LIMIT),
            )
            .map_err(map_query_error)
        }
        "get_methods" => {
            let params: GetMethodsParams = parse_params(params)?;
            let conn = state.lock_db();
            session_data::methods(
                &conn,
                &params.session_id,
                params.prefix.as_deref(),
                params.limit.unwrap_or(session_data::DEFAULT_METHODS_LIMIT),
                params.offset.unwrap_or(0),
            )
            .map_err(map_query_error)
        }
        "get_outlier_stacks" => {
            let params: GetOutlierStacksParams = parse_params(params)?;
            let conn = state.lock_db();
            session_data::outlier_stacks(
                &conn,
                &params.session_id,
                params
                    .limit
                    .unwrap_or(session_data::DEFAULT_OUTLIER_STACK_LIMIT),
            )
            .map_err(map_query_error)
        }
        "diff_sessions" => {
            let params: DiffSessionsParams = parse_params(params)?;
            let conn = state.lock_db();
            diff_sessions(
                &conn,
                &params.baseline_id,
                &params.candidate_id,
                params.kind.as_deref(),
                params.min_delta_pct,
            )
            .map_err(map_query_error)
        }
        "capture_c2c" => capture_c2c_tool(state, params),
        "ingest_series" => ingest_series_tool(state, params),
        "get_series" => {
            let params: GetSeriesParams = parse_params(params)?;
            let conn = state.lock_db();
            jprof_common::series_summary(
                &conn,
                &params.session_id,
                params.name.as_deref(),
                params.bucket_ms,
                params.limit.unwrap_or(jprof_common::DEFAULT_SERIES_LIMIT),
            )
            .map_err(map_query_error)
        }
        "get_c2c_hotspots" => {
            let params: C2cHotspotsParams = parse_params(params)?;
            let conn = state.lock_db();
            c2c_hotspots(
                &conn,
                &params.session_id,
                params.limit.unwrap_or(jprof_common::DEFAULT_C2C_HOTSPOTS),
            )
            .map_err(map_query_error)
        }
        "get_method_asm" => {
            let params: MethodAsmParams = parse_params(params)?;
            let conn = state.lock_db();
            get_method_asm(&conn, &params.session_id, &params.method).map_err(map_query_error)
        }
        "annotate_session" => annotate_session(state, params),
        "stop_capture" => stop_capture(state),
        other => Err(RpcError::method_not_found(other)),
    }
}

/// `get_method_asm`: return the persisted disassembly for one hot method.
///
/// When the session has no persisted row (for example a session captured
/// before code dumping, or a method that was not hot), fall back to the live
/// `/tmp/jprof-<pid>.jitbin` if it still exists.  The fallback is reported as
/// `source = "live-jitbin"`; the tool never fabricates instructions.
fn get_method_asm(conn: &Connection, session_id: &str, method: &str) -> Result<Value> {
    let session = load_session(conn, session_id)?;
    if let Some(row) = load_method_asm(conn, session_id, method)? {
        let instructions = parse_json_or_empty(&row.instructions_json);
        let key_instructions = parse_json_or_empty(&row.key_json);
        return Ok(json!({
            "session_id": session_id,
            "method": row.method,
            "available": row.available,
            "bytes_available": row.bytes_available,
            "source": "session",
            "code_addr": row.code_addr,
            "code_size": row.code_size,
            "load_ts_ns": row.load_ts_ns,
            "samples": row.samples,
            "instruction_count": row.instruction_count,
            "instruction_limit": row.instruction_limit,
            "instructions_truncated": row
                .instruction_count
                .map(|count| count > row.instruction_limit),
            "bounds_checks": row.bounds_checks,
            "memory_barriers": row.memory_barriers,
            "safepoint_polls": row.safepoint_polls,
            "null_checks": row.null_checks,
            "reason": row.reason,
            "instructions": instructions,
            "key_instructions": key_instructions,
            "read_only": true,
        }));
    }

    // Fallback: the target may still be alive and its jitbin still on disk.
    let pid = u32::try_from(session.pid).ok();
    if let Some(pid) = pid {
        let path = std::path::PathBuf::from(format!("/tmp/jprof-{pid}.jitbin"));
        if path.exists() {
            let jit = JitLog::from_pid(pid)
                .with_context(|| format!("loading JVMTI log {}", path.display()))?;
            let at_ts = session
                .end_mono_ns
                .and_then(|end| u64::try_from(end).ok())
                .unwrap_or(u64::MAX - 1);
            if let Some(asm) = jit.disassemble_method(method, at_ts) {
                let (instructions, key_instructions, truncated) = bounded_asm_json(&asm);
                return Ok(json!({
                    "session_id": session_id,
                    "method": asm.method,
                    "available": asm.available,
                    "bytes_available": asm.bytes_available,
                    "source": "live-jitbin",
                    "jitbin": path.display().to_string(),
                    "code_addr": asm.code_addr,
                    "code_size": asm.code_size,
                    "load_ts_ns": asm.load_ts_ns,
                    "samples": Value::Null,
                    "instruction_count": if asm.available { json!(asm.instruction_count) } else { Value::Null },
                    "instruction_limit": MAX_ASM_INSTRUCTIONS_PERSISTED,
                    "instructions_truncated": if asm.available { json!(truncated) } else { Value::Null },
                    "bounds_checks": if asm.available { json!(asm.bounds_checks) } else { Value::Null },
                    "memory_barriers": if asm.available { json!(asm.memory_barriers) } else { Value::Null },
                    "safepoint_polls": if asm.available { json!(asm.safepoint_polls) } else { Value::Null },
                    "null_checks": if asm.available { json!(asm.null_checks) } else { Value::Null },
                    "reason": asm.reason,
                    "instructions": instructions,
                    "key_instructions": key_instructions,
                    "read_only": true,
                }));
            }
        }
    }

    bail!(
        "no disassembly for method {method:?} in session {session_id}: it was not persisted as a \
         hot method and no live /tmp/jprof-<pid>.jitbin contains a compiled region for it. \
         Methods are only persisted when the capture included the JVMTI code dump \
         (application methods by default; use the agent include= option for others)"
    )
}

fn parse_json_or_empty(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap_or_else(|_| Value::Array(Vec::new()))
}

fn bounded_asm_json(asm: &jprof_symbolizer::MethodAsm) -> (Value, Value, bool) {
    let truncated = asm.instructions.len() > MAX_ASM_INSTRUCTIONS_PERSISTED
        || asm.instruction_count > asm.instructions.len() as u64;
    let instructions: Vec<&AsmInstruction> = asm
        .instructions
        .iter()
        .take(MAX_ASM_INSTRUCTIONS_PERSISTED)
        .collect();
    let key: Vec<Value> = instructions
        .iter()
        .filter(|instruction| instruction.kind.is_some())
        .take(256)
        .map(|instruction| {
            json!({
                "kind": instruction.kind,
                "text": instruction.text,
                "address": instruction.address,
            })
        })
        .collect();
    (json!(instructions), Value::Array(key), truncated)
}

/// `annotate_session`: attach an additive metadata block (JMH params/scores,
/// wrapper labels, ...) to an existing session.
fn annotate_session(
    state: &Arc<DaemonState>,
    params: Value,
) -> std::result::Result<Value, RpcError> {
    let params: AnnotateSessionParams = parse_params(params)?;
    let mut entries: Vec<(String, Value)> = Vec::new();
    if let Some(metadata) = params.metadata {
        for (key, value) in metadata {
            entries.push((key, value));
        }
    }
    if let Some(key) = params.key {
        let value = params
            .value
            .ok_or_else(|| RpcError::invalid_params("key was supplied without value"))?;
        entries.push((key, value));
    }
    if entries.is_empty() {
        return Err(RpcError::invalid_params(
            "annotate_session requires key+value or a metadata object",
        ));
    }
    for (key, _) in &entries {
        let key = key.trim();
        if key.is_empty() || key.len() > 64 {
            return Err(RpcError::invalid_params(
                "metadata key must be 1..=64 non-empty characters",
            ));
        }
        if !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
        {
            return Err(RpcError::invalid_params(format!(
                "invalid metadata key {key:?}: use ASCII letters, digits, '_', '-' or '.'"
            )));
        }
    }
    let conn = state.lock_db();
    load_session(&conn, &params.session_id)
        .map_err(|err| RpcError::invalid_params(format!("{err:#}")))?;
    let mut stored = Vec::new();
    for (key, value) in &entries {
        upsert_session_metadata(&conn, &params.session_id, key, value)
            .map_err(|err| RpcError::server(format!("{err:#}")))?;
        stored.push(key.clone());
    }
    Ok(json!({
        "session_id": params.session_id,
        "stored": stored,
        "updated": true,
        "read_only": false,
    }))
}

/// `stop_capture`: gracefully end the in-flight capture.  The partial session
/// is persisted and returned normally (unlike a client disconnect).
fn stop_capture(state: &Arc<DaemonState>) -> std::result::Result<Value, RpcError> {
    if !state.capturing.load(Ordering::SeqCst) {
        return Ok(json!({
            "stopped": false,
            "reason": "no capture is in progress",
        }));
    }
    state.stop_requested.store(true, Ordering::SeqCst);
    let cancel = state
        .current_cancel
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    if let Some(cancel) = cancel {
        cancel.store(true, Ordering::SeqCst);
    }
    Ok(json!({
        "stopped": true,
        "reason": "graceful stop requested; the capture will persist and return its session",
    }))
}

fn map_query_error(err: anyhow::Error) -> RpcError {
    let message = format!("{err:#}");
    if message.contains("not found") || message.contains("invalid") || message.contains("must") {
        RpcError::invalid_params(message)
    } else {
        RpcError::server(message)
    }
}

fn parse_params<T: serde::de::DeserializeOwned>(params: Value) -> std::result::Result<T, RpcError> {
    serde_json::from_value(params)
        .map_err(|err| RpcError::invalid_params(format!("invalid params: {err}")))
}

fn server_error(err: anyhow::Error) -> RpcError {
    RpcError::server(format!("{err:#}"))
}

fn configure_probes(
    state: &Arc<DaemonState>,
    params: Value,
) -> std::result::Result<Value, RpcError> {
    let params: ConfigureProbesParams = parse_params(params)?;
    let config = validate_configure_params(&params)
        .map_err(|err| RpcError::invalid_params(format!("{err:#}")))?;

    let key = config.target_key();
    let mut active = state
        .active
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    active.by_targets.insert(key.clone(), config.clone());
    active.last_targets = Some(key);

    eprintln!(
        "jprof daemon: configure_probes: pids={:?} primary={:?} pgid={:?} sample_hz={} tids={} offcpu={} uring={} block_io={} futex={} uring_min_latency_us={}",
        config.target_pids,
        config.primary_pid(),
        params.pgid,
        config.sample_hz,
        config.tids.len(),
        config.enable_offcpu,
        config.enable_uring,
        config.enable_block_io,
        config.enable_futex,
        config.uring_min_latency_us
    );

    Ok(json!({
        "pid": config.primary_pid(),
        "pids": config.target_pids,
        "pgid": params.pgid,
        "sample_hz": config.sample_hz,
        "tids": config.tids,
        "enable_offcpu": config.enable_offcpu,
        "enable_uring": config.enable_uring,
        "enable_block_io": config.enable_block_io,
        "enable_futex": config.enable_futex,
        "uring_min_latency_us": config.uring_min_latency_us,
        "custom_probes": config.custom_probes.iter().map(|probe| json!({
            "name": probe.name,
            "kind": probe.kind.as_str(),
            "args": probe.args.len(),
            "pair": probe.pair.as_ref().map(|pair| pair.name.clone()),
            "histogram": probe.arg_histogram,
        })).collect::<Vec<_>>(),
    }))
}

fn capture_window(
    state: &Arc<DaemonState>,
    client_fd: RawFd,
    params: Value,
) -> std::result::Result<Value, RpcError> {
    let params: CaptureWindowParams = parse_params(params)?;
    if !(1..=MAX_CAPTURE_SECS).contains(&params.duration_sec) {
        return Err(RpcError::invalid_params(format!(
            "duration_sec {} is outside the allowed range 1..={MAX_CAPTURE_SECS}",
            params.duration_sec
        )));
    }
    let c2c_duration_sec = params.c2c_duration_sec.unwrap_or(DEFAULT_C2C_CAPTURE_SECS);
    if !(1..=MAX_C2C_CAPTURE_SECS).contains(&c2c_duration_sec) {
        return Err(RpcError::invalid_params(format!(
            "c2c_duration_sec {c2c_duration_sec} is outside the allowed range \
             1..={MAX_C2C_CAPTURE_SECS}"
        )));
    }
    let c2c_ipc_max = params.c2c_ipc_max.unwrap_or(DEFAULT_C2C_IPC_MAX);
    if !c2c_ipc_max.is_finite() || c2c_ipc_max <= 0.0 {
        return Err(RpcError::invalid_params(
            "c2c_ipc_max must be a positive finite number",
        ));
    }
    let c2c_llc_min = params
        .c2c_llc_misses_per_instruction_min
        .unwrap_or(DEFAULT_C2C_LLC_MISSES_PER_INSTRUCTION_MIN);
    if !c2c_llc_min.is_finite() || c2c_llc_min < 0.0 {
        return Err(RpcError::invalid_params(
            "c2c_llc_misses_per_instruction_min must be a finite non-negative number",
        ));
    }
    let enable_jfr = params.enable_jfr.unwrap_or(false);
    let jfr_methods = params.jfr_methods.clone().unwrap_or_default();
    let jfr_events = params.jfr_events.clone().unwrap_or_default();
    let jfr_pairs = params.jfr_pairs.clone().unwrap_or_default();
    let jfr_series = params.jfr_series.clone().unwrap_or_default();
    validate_jfr_request(
        enable_jfr,
        &jfr_methods,
        &jfr_events,
        &jfr_pairs,
        &jfr_series,
    )
    .map_err(|err| RpcError::invalid_params(format!("{err:#}")))?;
    let jfr_events = normalize_jfr_event_names(&jfr_events)
        .map_err(|err| RpcError::invalid_params(format!("{err:#}")))?;
    let jfr_pairs = normalize_jfr_pair_specs(&jfr_pairs)
        .map_err(|err| RpcError::invalid_params(format!("{err:#}")))?;
    let jfr_series = normalize_jfr_series_specs(&jfr_series)
        .map_err(|err| RpcError::invalid_params(format!("{err:#}")))?;

    // `pid` keeps the pre-multi-PID behaviour: a single-target capture that
    // inherits probe options from an active configuration containing that pid.
    // Without `pid`, use the most recently configured target set unchanged.
    let (config, primary_pid) = {
        let active = state
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(pid) = params.pid {
            if !pid_alive(pid) {
                return Err(RpcError::invalid_params(format!(
                    "process {pid} does not exist"
                )));
            }
            // Prefer the most recently configured set that contains this pid;
            // fall back to any matching set, then to a fresh single target.
            let mut config = active
                .last_targets
                .as_ref()
                .and_then(|key| active.by_targets.get(key))
                .filter(|config| config.target_pids.contains(&pid))
                .or_else(|| {
                    active
                        .by_targets
                        .values()
                        .find(|config| config.target_pids.contains(&pid))
                })
                .cloned()
                .unwrap_or_else(|| ProbeConfig::for_pid(pid));
            config.target_pids = vec![pid];
            (config, pid)
        } else {
            let key = active.last_targets.clone().ok_or_else(|| {
                RpcError::invalid_params(
                    "no probes configured; call configure_probes with pid, pids, or pgid first",
                )
            })?;
            let config = active.by_targets.get(&key).cloned().ok_or_else(|| {
                RpcError::invalid_params("configured target set is no longer active")
            })?;
            let primary_pid = config
                .primary_pid()
                .ok_or_else(|| RpcError::invalid_params("configured target set is empty"))?;
            (config, primary_pid)
        }
    };
    require_alive(&config.target_pids)
        .map_err(|err| RpcError::invalid_params(format!("target set is not alive: {err:#}")))?;
    config
        .validate()
        .map_err(|err| RpcError::invalid_params(format!("invalid probe config: {err:#}")))?;

    // Hardware/clock hygiene must be sampled before the BPF window starts so
    // the recorded clocksource/governor/affinity describe the conditions the
    // samples were taken under.  Collection never fails; missing values carry
    // a reason.
    let hardware = HardwareSnapshot::collect(&config.target_pids, &config.tids);

    if state
        .capturing
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err(RpcError {
            code: -32001,
            message: "capture already in progress; only one capture window is allowed at a time"
                .to_string(),
        });
    }
    let _guard = CaptureGuard(&state.capturing);
    state.stop_requested.store(false, Ordering::SeqCst);

    eprintln!(
        "jprof daemon: capture started: pids={:?} primary={} duration={}s sample_hz={} offcpu={} uring={} block_io={} futex={} jfr={} label={}",
        config.target_pids,
        primary_pid,
        params.duration_sec,
        config.sample_hz,
        config.enable_offcpu,
        config.enable_uring,
        config.enable_block_io,
        config.enable_futex,
        enable_jfr,
        params.label.as_deref().unwrap_or("<null>")
    );

    let start_wall_iso = wall_iso8601_now();

    let cancel = Arc::new(AtomicBool::new(false));
    *state
        .current_cancel
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::clone(&cancel));
    let watcher = DisconnectWatcher::start(client_fd, Arc::clone(&cancel))
        .map_err(|err| RpcError::server(format!("starting disconnect watcher: {err:#}")))?;

    // Phase 4 sidecars are started before the BPF window and stopped after it.
    // JFR startup runs first so its recording covers the whole window; the PMU
    // session starts right before the sampler so its duration stays tight.
    let jfr_session = if enable_jfr {
        Some(JfrSession::start(
            &config.target_pids,
            Duration::from_secs(params.duration_sec),
            &jfr_methods,
            &jfr_events,
            &jfr_pairs,
            &jfr_series,
        ))
    } else {
        None
    };
    let pmu_session = PmuSession::start(&config.target_pids);
    // OS CPU accounting brackets the same window as the BPF sampler: both
    // snapshots are taken at the edges so the delta is the capture window.
    let cpu_session = CpuAccountingSession::start(&config.target_pids);
    // Thread names for tids that exit before the session is persisted.
    let thread_identities = cpu_session.identities();

    let start_mono_ns = mono_now_ns();
    let psi_stop = Arc::new(AtomicBool::new(false));
    let psi_handle = psi::spawn_poller(Arc::clone(&psi_stop));

    let outcome = capture_with_cancel(&config, Duration::from_secs(params.duration_sec), &cancel);
    let end_mono_ns = mono_now_ns();
    let graceful_stop = state.stop_requested.swap(false, Ordering::SeqCst);
    state
        .current_cancel
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    let pmu_capture = pmu_session.finish();
    let cpu_capture = cpu_session.finish();
    let jfr_capture = match jfr_session {
        Some(session) => session.finish(),
        None => JfrCapture::not_requested(&config.target_pids),
    };
    drop(watcher);
    psi_stop.store(true, Ordering::SeqCst);
    let psi_samples = psi_handle.join().unwrap_or_default();

    let window = match outcome {
        Ok(window) => window,
        Err(err) => {
            eprintln!(
                "jprof daemon: probes detached after capture error: pids={:?} err={err:#}",
                config.target_pids
            );
            return Err(RpcError::server(format!("{err:#}")));
        }
    };
    eprintln!(
        "jprof daemon: probes detached: pids={:?} cancelled={} cpu_keys={} offcpu_keys={} futex_keys={} handoff_pairs={} uring_hist_rows={} uring_outliers={} pmu_available={} jfr_available={}",
        config.target_pids,
        window.cancelled,
        window.cpu_samples.len(),
        window.off_cpu_samples.len(),
        window.futex_samples.len(),
        window.handoffs.len(),
        window.uring_histograms.len(),
        window.uring_outliers.len(),
        pmu_capture.availability.available,
        jfr_capture.available
    );
    eprintln!(
        "jprof daemon: pmu: available={} reason={}",
        pmu_capture.availability.available, pmu_capture.availability.reason
    );
    eprintln!(
        "jprof daemon: jfr: enabled={} available={} reason={}",
        jfr_capture.enabled, jfr_capture.available, jfr_capture.reason
    );
    eprintln!(
        "jprof daemon: futex: entries={} completions={} skipped={} missing_starts={} dropped={} rows={}",
        window.futex_entries,
        window.futex_completions,
        window.futex_skipped_returns,
        window.futex_missing_starts,
        window.futex_dropped_events,
        window.futex_samples.len()
    );

    let disconnected = window.cancelled && !graceful_stop;
    if disconnected {
        eprintln!(
            "jprof daemon: client disconnected mid-capture: pids={:?} cancelling and detaching probes",
            config.target_pids
        );
    } else if graceful_stop {
        eprintln!(
            "jprof daemon: graceful stop requested: pids={:?} persisting the partial window",
            config.target_pids
        );
    }

    if disconnected && window.cpu_samples.is_empty() && window.off_cpu_samples.is_empty() {
        return Err(RpcError {
            code: -32002,
            message: "capture cancelled: client disconnected before samples were collected"
                .to_string(),
        });
    }

    let dropped_events = i64::try_from(window.dropped_events).unwrap_or(i64::MAX);
    let persist_result: anyhow::Result<String> = (|| {
        let env = EnvSnapshot::collect_allow_non_jvm(primary_pid)
            .with_context(|| format!("collecting environment for pid {primary_pid}"))?;
        let symbolizers = load_symbolizers(&config.target_pids)?;
        let folded = build_folded_rows(&window, &symbolizers, config.sample_hz);
        let methods = methods_from_symbolizers(&symbolizers);
        let method_asm = build_method_asm_rows(
            &symbolizers,
            &folded,
            u64::try_from(end_mono_ns).unwrap_or(u64::MAX - 1),
        );
        let uring_histograms = build_uring_histogram_rows(&window);
        let uring_outliers = build_uring_outlier_rows(&window, &symbolizers);
        let handoffs = build_handoff_rows(&window);
        let custom = build_custom_probe_rows(&window, &symbolizers, &thread_identities);
        let uring_summary = uring_summary_json(&window);
        let futex_summary = futex_summary_json(&window);
        let pmu_json = pmu_capture.to_json();
        let jfr_json = jfr_capture.to_json();

        // Evidence for the Java-boundary path: how many submission stacks came
        // from a METHOD_ENTER breakpoint capture versus the normal BPF unwind.
        let mut uring_stack_sources: std::collections::BTreeMap<String, u64> =
            std::collections::BTreeMap::new();
        for row in &uring_outliers {
            let label = match row
                .submit_stack_source
                .as_deref()
                .filter(|source| !source.trim().is_empty())
            {
                Some(source) => source.to_string(),
                None if row
                    .submit_stack_text
                    .as_deref()
                    .is_some_and(|text| !text.trim().is_empty()) =>
                {
                    "unattributed".to_string()
                }
                None => "missing".to_string(),
            };
            *uring_stack_sources.entry(label).or_insert(0) += 1;
        }
        let jvmti_method_enters: u64 = symbolizers
            .values()
            .map(|symbolizer| symbolizer.jit.method_enters.len() as u64)
            .sum();
        eprintln!(
            "jprof daemon: uring submit stacks: jvmti-entry={} bpf-ffm-unwind={} \
             unattributed={} missing={} method_enter_records={}",
            uring_stack_sources.get("jvmti-entry").copied().unwrap_or(0),
            uring_stack_sources
                .get("bpf-ffm-unwind")
                .copied()
                .unwrap_or(0),
            uring_stack_sources
                .get("unattributed")
                .copied()
                .unwrap_or(0),
            uring_stack_sources.get("missing").copied().unwrap_or(0),
            jvmti_method_enters
        );

        let instrumentation = jprof_common::instrumentation_status(&json!({
            "enable_jfr": enable_jfr,
            "jfr_methods": &jfr_methods,
        }));
        let config_json = json!({
            "command": "capture_window",
            "spec_version": 6,
            "instrumentation": instrumentation,
            "hardware": hardware.to_json(),
            "duration_sec": params.duration_sec,
            "sample_hz": config.sample_hz,
            "primary_pid": primary_pid,
            "target_pids": config.target_pids,
            "enable_offcpu": config.enable_offcpu,
            "enable_uring": config.enable_uring,
            "enable_block_io": config.enable_block_io,
            "enable_futex": config.enable_futex,
            "enable_jfr": enable_jfr,
            "jfr_methods": jfr_methods,
            "jfr_events": jfr_events,
            "jfr_pairs": jfr_pairs,
            "jfr_series": jfr_series,
            "tids": config.tids,
            "uring_min_latency_us": config.uring_min_latency_us,
            "io_uring_summary": uring_summary,
            "uring_submit_stack_sources": uring_stack_sources,
            "jvmti_method_enter_records": jvmti_method_enters,
            "futex": futex_summary,
            "pmu": pmu_json,
            "cpu_accounting": cpu_capture.to_json(),
            "jfr": jfr_json,
            "custom_probes": {
                "count": custom.probes.len(),
                "probes": custom.probes.iter().map(|probe| json!({
                    "probe_id": probe.probe_id,
                    "name": probe.name,
                    "kind": probe.kind,
                    "count": probe.count,
                    "seen": probe.seen,
                    "filtered": probe.filtered,
                    "hist_count": probe.hist_count,
                    "hist_sum": probe.hist_sum,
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
                "pair_thread_rows": window.custom.as_ref().map(|c| c.pair_threads.len()).unwrap_or(0),
                "pair_thread_dropped": window.custom.as_ref().map(|c| c.pair_thread_dropped).unwrap_or(0),
                "dropped_events": window.custom.as_ref().map(|c| c.dropped_events).unwrap_or(0),
            },
        });

        let session = {
            let mut conn = state.lock_db();
            let session = create_session_at(
                &mut conn,
                primary_pid,
                params.label.as_deref(),
                &config_json,
                &env,
                start_mono_ns,
                &start_wall_iso,
            )?;
            upsert_session_metadata(&conn, &session.id, "hardware", &hardware.to_json())?;
            insert_methods(&mut conn, &session.id, &methods)?;
            insert_method_asm(&mut conn, &session.id, &method_asm)?;
            insert_folded_stacks(&mut conn, &session.id, &folded)?;
            insert_handoff_latency(&mut conn, &session.id, &handoffs)?;
            insert_uring_histograms(&mut conn, &session.id, &uring_histograms)?;
            insert_uring_outliers(&mut conn, &session.id, &uring_outliers)?;
            insert_custom_probe_rows(&mut conn, &session.id, &custom)?;
            insert_psi_samples(&mut conn, &session.id, &psi_samples)?;
            persist_pmu_window(&mut conn, &session.id, &pmu_capture)?;
            insert_thread_cpu(&mut conn, &session.id, &cpu_capture.rows)?;
            finish_session(&conn, &session.id, end_mono_ns, dropped_events)?;
            session
        };
        Ok(session.id)
    })();

    let session_id = match persist_result {
        Ok(session_id) => session_id,
        Err(err) => {
            if disconnected {
                eprintln!(
                    "jprof daemon: could not persist partial session after client disconnect: {err:#}"
                );
                return Err(RpcError {
                    code: -32002,
                    message: format!(
                        "capture cancelled: client disconnected; partial persistence failed: {err:#}"
                    ),
                });
            }
            return Err(RpcError::server(format!("{err:#}")));
        }
    };

    let duration_ms = (end_mono_ns - start_mono_ns) as f64 / 1_000_000.0;
    if disconnected {
        eprintln!(
            "jprof daemon: persisted partial session {} after client disconnect (pids={:?})",
            session_id, config.target_pids
        );
        return Err(RpcError {
            code: -32002,
            message: format!(
                "capture cancelled: client disconnected; partial session {} persisted",
                session_id
            ),
        });
    }

    let handoff_count: u64 = window.handoffs.iter().map(|row| row.count).sum();
    let futex_count: u64 = window.futex_samples.iter().map(|row| row.count).sum();
    eprintln!(
        "jprof daemon: capture finished: session={} pids={:?} duration_ms={:.3} dropped_events={} handoffs={} futex_waits={} pmu_available={} jfr_available={}",
        session_id,
        config.target_pids,
        duration_ms,
        dropped_events,
        handoff_count,
        futex_count,
        pmu_capture.availability.available,
        jfr_capture.available
    );

    // Optional PMU-driven c2c follow-up.  This runs after the BPF window has
    // been persisted and does not extend its recorded duration.
    let c2c_auto = if params.auto_c2c.unwrap_or(false) {
        maybe_auto_c2c(
            state,
            &session_id,
            &config.target_pids,
            c2c_duration_sec,
            c2c_ipc_max,
            c2c_llc_min,
        )
        .map_err(server_error)?
    } else {
        json!({
            "enabled": false,
            "triggered": false,
            "reason": "auto_c2c is disabled (default); pass auto_c2c=true to enable the \
                       PMU-threshold-driven perf c2c follow-up",
            "ipc": Value::Null,
            "llc_misses_per_instruction": Value::Null,
        })
    };

    let instrumentation = jprof_common::instrumentation_status(&json!({
        "enable_jfr": enable_jfr,
        "jfr_methods": &jfr_methods,
    }));
    Ok(json!({
        "session_id": session_id,
        "instrumentation": instrumentation,
        "stopped": graceful_stop,
        "cancelled": window.cancelled,
        "duration_ms": duration_ms,
        "dropped_events": dropped_events,
        "pid": primary_pid,
        "target_pids": config.target_pids,
        "label": params.label,
        "cpu_samples": window.cpu_samples.iter().map(|s| s.count).sum::<u64>(),
        "off_cpu_waits": window.off_cpu_samples.iter().map(|s| s.count).sum::<u64>(),
        "off_cpu_total_ns": window.off_cpu_samples.iter().map(|s| s.total_ns).sum::<u64>(),
        "handoff_pairs": window.handoffs.len(),
        "handoff_count": handoff_count,
        "futex": {
            "count": futex_count,
            "rows": window.futex_samples.len(),
            "total_ns": window.futex_samples.iter().map(|row| row.total_ns).sum::<u64>(),
            "entries": window.futex_entries,
            "completions": window.futex_completions,
            "skipped_returns": window.futex_skipped_returns,
            "missing_starts": window.futex_missing_starts,
            "dropped_events": window.futex_dropped_events,
            "stack_user_failures": window.futex_stack_user_failures,
            "stack_kernel_failures": window.futex_stack_kernel_failures,
        },
        "pmu": pmu_capture.to_json(),
        "jfr": jfr_capture.to_json(),
        "psi_samples": psi_samples.len(),
        "uring_completions": window.uring_histograms.iter().map(|row| row.count).sum::<u64>(),
        "uring_histogram_rows": window.uring_histograms.len(),
        "uring_outlier_rows": window.uring_outliers.len(),
        "uring_dropped_events": window.uring_dropped_events,
        "uring_stack_failures": window.uring_stack_failures,
        "uring_stack_lookup_missing": window.uring_stack_lookup_missing,
        "io_wq_fallbacks": window.uring_histograms.iter()
            .filter(|row| row.async_worker_count > 0)
            .map(|row| row.count)
            .sum::<u64>(),
        "custom_probes": {
            "count": window.custom.as_ref().map(|c| c.probes.len()).unwrap_or(0),
            "events": window.custom.as_ref().map(|c| c.probes.iter().map(|p| p.recorded).sum::<u64>()).unwrap_or(0),
            "pairs": window.custom.as_ref().map(|c| c.pairs.len()).unwrap_or(0),
            "outliers": window.custom.as_ref().map(|c| c.outliers.len()).unwrap_or(0),
            "dropped_events": window.custom.as_ref().map(|c| c.dropped_events).unwrap_or(0),
        },
        "c2c_auto": c2c_auto,
    }))
}

/// PMU-threshold-driven follow-up used by `capture_window(auto_c2c=true)`.
///
/// A `perf c2c` capture is only attempted when a real `pmu_windows` row exists
/// for the session and both thresholds are crossed.  Without Phase 4 PMU data
/// this records an explicit skip reason in `sessions.config_json.c2c` and never
/// fabricates a HITM result.
fn maybe_auto_c2c(
    state: &Arc<DaemonState>,
    session_id: &str,
    target_pids: &[u32],
    duration_sec: u64,
    ipc_max: f64,
    llc_misses_per_instruction_min: f64,
) -> Result<Value> {
    let (pmu, pmu_reason) = {
        let conn = state.lock_db();
        (
            load_pmu_window(&conn, session_id)?,
            load_pmu_reason(&conn, session_id)?,
        )
    };
    let decision = evaluate_auto_c2c(
        pmu.as_ref(),
        ipc_max,
        llc_misses_per_instruction_min,
        pmu_reason.as_deref(),
    );

    if !decision.trigger {
        let c2c_json = json!({
            "available": Value::Null,
            "reason": decision.reason,
            "auto": true,
            "triggered": false,
            "duration_sec": duration_sec,
            "target_pids": target_pids,
            "trigger": "auto",
            "ipc": decision.ipc,
            "llc_misses_per_instruction": decision.llc_misses_per_instruction,
        });
        {
            let conn = state.lock_db();
            update_session_c2c_config(&conn, session_id, &c2c_json)?;
        }
        eprintln!(
            "jprof daemon: auto c2c skipped: session={session_id} reason={}",
            decision.reason
        );
        return Ok(decision.to_json(true));
    }

    let availability = detect_c2c_availability();
    let mut capture = if availability.available {
        Some(capture_c2c(&availability, target_pids, duration_sec)?)
    } else {
        None
    };
    if let Some(capture) = capture.as_mut() {
        let sample_ts_ns = u64::try_from(mono_now_ns()).unwrap_or(0);
        let mapped = annotate_java_methods(&mut capture.report.hotspots, sample_ts_ns);
        annotate_mappings(&mut capture.report.hotspots);
        eprintln!(
            "jprof daemon: auto c2c Java mapping resolved {mapped}/{} hotspot(s)",
            capture.report.hotspots.len()
        );
    }
    let effective = capture
        .as_ref()
        .map(|capture| &capture.availability)
        .unwrap_or(&availability);
    let c2c_json = c2c_config_value(
        effective,
        capture.as_ref(),
        duration_sec,
        target_pids,
        "auto",
    );
    {
        let mut conn = state.lock_db();
        update_session_c2c_config(&conn, session_id, &c2c_json)?;
        if capture.is_some() {
            let rows = capture
                .as_ref()
                .map(|capture| capture.report.hotspots.clone())
                .unwrap_or_default();
            replace_c2c_hotspots(&mut conn, session_id, &rows)?;
        }
    }
    let mut result = decision.to_json(true);
    result["triggered"] = json!(effective.available);
    result["available"] = json!(effective.available);
    result["reason"] = json!(if effective.available {
        decision.reason
    } else {
        format!(
            "{}; perf c2c unavailable: {}",
            decision.reason, effective.reason
        )
    });
    result["hotspot_count"] = json!(capture
        .as_ref()
        .map(|capture| capture.hotspot_count())
        .unwrap_or(0));
    eprintln!(
        "jprof daemon: auto c2c attempt: session={session_id} available={} hotspots={}",
        effective.available, result["hotspot_count"]
    );
    Ok(result)
}

/// `capture_c2c` extension tool: bounded `perf c2c` capture attached to an
/// existing session or persisted as a c2c-only session.
fn capture_c2c_tool(
    state: &Arc<DaemonState>,
    params: Value,
) -> std::result::Result<Value, RpcError> {
    let params: CaptureC2cParams = parse_params(params)?;
    let duration_sec = params.duration_sec.unwrap_or(DEFAULT_C2C_CAPTURE_SECS);
    if !(1..=MAX_C2C_CAPTURE_SECS).contains(&duration_sec) {
        return Err(RpcError::invalid_params(format!(
            "duration_sec {duration_sec} is outside the allowed range 1..={MAX_C2C_CAPTURE_SECS}"
        )));
    }
    let repeat = params.repeat.unwrap_or(1);
    if !(1..=MAX_C2C_REPEATS).contains(&repeat) {
        return Err(RpcError::invalid_params(format!(
            "repeat {repeat} is outside the allowed range 1..={MAX_C2C_REPEATS}"
        )));
    }

    let explicit_targets = params.pid.is_some() || params.pids.is_some() || params.pgid.is_some();
    let existing = match &params.session_id {
        Some(session_id) => {
            let conn = state.lock_db();
            Some(load_session(&conn, session_id).map_err(map_query_error)?)
        }
        None => None,
    };

    let mut requested = Vec::new();
    if let Some(pid) = params.pid {
        requested.push(pid);
    }
    if let Some(pids) = &params.pids {
        requested.extend(pids.iter().copied());
    }
    if let Some(pgid) = params.pgid {
        requested.extend(
            expand_process_group(pgid)
                .map_err(|err| RpcError::invalid_params(format!("{err:#}")))?,
        );
    }

    let target_pids = if explicit_targets {
        normalize_target_pids(requested)
            .map_err(|err| RpcError::invalid_params(format!("{err:#}")))?
    } else if let Some(session) = &existing {
        session_target_pids(&session.config_json, session.pid)
    } else {
        return Err(RpcError::invalid_params(
            "capture_c2c requires session_id or pid/pids/pgid",
        ));
    };
    if target_pids.is_empty() {
        return Err(RpcError::invalid_params("capture_c2c target set is empty"));
    }
    require_alive(&target_pids)
        .map_err(|err| RpcError::invalid_params(format!("target set is not alive: {err:#}")))?;
    let primary_pid = target_pids[0];

    if state
        .capturing
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err(RpcError {
            code: -32001,
            message: "capture already in progress; only one capture at a time is allowed"
                .to_string(),
        });
    }
    let _guard = CaptureGuard(&state.capturing);

    eprintln!(
        "jprof daemon: capture_c2c started: pids={:?} duration={}s repeat={} session={:?}",
        target_pids, duration_sec, repeat, params.session_id
    );

    let start_mono_ns = mono_now_ns();
    let start_wall_iso = wall_iso8601_now();
    let availability: C2cAvailability = detect_c2c_availability();
    let mut captures = Vec::with_capacity(repeat as usize);
    if availability.available {
        for run in 0..repeat {
            let mut capture = capture_c2c(&availability, &target_pids, duration_sec)
                .map_err(|err| RpcError::server(format!("{err:#}")))?;
            let sample_ts_ns = u64::try_from(mono_now_ns()).unwrap_or(0);
            let mapped = annotate_java_methods(&mut capture.report.hotspots, sample_ts_ns);
            annotate_mappings(&mut capture.report.hotspots);
            eprintln!(
                "jprof daemon: c2c run {}/{} resolved Java mapping for {mapped}/{} hotspot(s)",
                run + 1,
                repeat,
                capture.report.hotspots.len()
            );
            captures.push(capture);
        }
    }
    let repeat_summary = c2c_repeat_summary(&captures, repeat, duration_sec);
    // A single-run capture is not a repeat: leave the block out so diff can say
    // "one side did not repeat" instead of warning on every ordinary c2c diff.
    let repeat_json = if repeat > 1 {
        repeat_summary.clone()
    } else {
        Value::Null
    };
    let capture = merge_c2c_captures(&captures);
    let effective = capture
        .as_ref()
        .map(|capture| &capture.availability)
        .unwrap_or(&availability);
    let mut c2c_json = c2c_config_value(
        effective,
        capture.as_ref(),
        duration_sec,
        &target_pids,
        "manual",
    );
    if repeat > 1 {
        c2c_json["repeat"] = repeat_json.clone();
    }

    let (session_id, created_session) = if let Some(session) = &existing {
        let mut conn = state.lock_db();
        update_session_c2c_config(&conn, &session.id, &c2c_json)
            .map_err(|err| RpcError::server(format!("{err:#}")))?;
        if let Some(capture) = &capture {
            replace_c2c_hotspots(&mut conn, &session.id, &capture.report.hotspots)
                .map_err(|err| RpcError::server(format!("{err:#}")))?;
        }
        (session.id.clone(), false)
    } else {
        let env = EnvSnapshot::collect_allow_non_jvm(primary_pid)
            .map_err(|err| RpcError::server(format!("{err:#}")))?;
        let config_json = json!({
            "command": "capture_c2c",
            "spec_version": 1,
            "target_pids": target_pids,
            "c2c": c2c_json,
        });
        let mut conn = state.lock_db();
        let session = create_session_at(
            &mut conn,
            primary_pid,
            None,
            &config_json,
            &env,
            start_mono_ns,
            &start_wall_iso,
        )
        .map_err(|err| RpcError::server(format!("{err:#}")))?;
        if let Some(capture) = &capture {
            replace_c2c_hotspots(&mut conn, &session.id, &capture.report.hotspots)
                .map_err(|err| RpcError::server(format!("{err:#}")))?;
        }
        finish_session(&conn, &session.id, mono_now_ns(), 0)
            .map_err(|err| RpcError::server(format!("{err:#}")))?;
        (session.id, true)
    };

    let hotspots = {
        let conn = state.lock_db();
        jprof_common::load_c2c_hotspots(&conn, &session_id, 10)
            .map_err(|err| RpcError::server(format!("{err:#}")))?
    };
    let hotspot_values: Vec<Value> = hotspots.iter().map(|row| row.to_json()).collect();
    let total_hotspots = capture
        .as_ref()
        .map(|capture| capture.hotspot_count())
        .unwrap_or(0);
    let duration_ms = capture
        .as_ref()
        .map(|capture| capture.duration_ms)
        .unwrap_or(0.0);
    eprintln!(
        "jprof daemon: capture_c2c finished: session={} available={} hotspots={} repeat={}/{} \
         reason={}",
        session_id,
        effective.available,
        hotspot_values.len(),
        repeat_summary
            .get("completed")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        repeat,
        effective.reason
    );

    Ok(json!({
        "session_id": session_id,
        "created_session": created_session,
        "available": effective.available,
        "reason": effective.reason,
        "vendor": effective.vendor,
        "virtualization": effective.virtualization,
        "perf_path": effective.perf_path,
        "events": effective.events,
        "perf_event_paranoid": effective.perf_event_paranoid,
        "duration_sec": duration_sec,
        "duration_ms": duration_ms,
        "target_pids": target_pids,
        "trigger": "manual",
        "hotspot_count": total_hotspots,
        "returned_hotspots": hotspot_values.len(),
        "repeat": repeat_json,
        "hotspots": hotspot_values,
    }))
}

/// `ingest_series`: persist samples pushed by an out-of-process collector.
///
/// This method is daemon-only on purpose: collectors talk to the same socket as
/// MCP clients, but the samples are data, not a tool surface.  The core never
/// inspects the names or values.
fn ingest_series_tool(
    state: &Arc<DaemonState>,
    params: Value,
) -> std::result::Result<Value, RpcError> {
    let params: IngestSeriesParams = parse_params(params)?;
    if params.samples.is_empty() {
        return Err(RpcError::invalid_params("samples must not be empty"));
    }
    let source = params.source.as_deref().unwrap_or("collector");
    let conn = state.lock_db();
    // A clear error beats a raw foreign-key failure when a collector points at
    // a session id that does not exist.
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sessions WHERE id = ?1",
            rusqlite::params![params.session_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| RpcError::server(format!("{err:#}")))?;
    if exists.is_none() {
        return Err(RpcError::invalid_params(format!(
            "session {} does not exist",
            params.session_id
        )));
    }
    let mut conn = conn;
    let outcome =
        jprof_common::insert_series(&mut conn, &params.session_id, source, &params.samples)
            .map_err(|err| RpcError::invalid_params(format!("{err:#}")))?;
    Ok(json!({
        "session_id": params.session_id,
        "source": source,
        "inserted": outcome.inserted,
        "evicted": outcome.evicted,
        "total_rows": outcome.total_rows,
    }))
}

/// Watches the client socket while a capture runs and sets `cancel` on hangup.
struct DisconnectWatcher {
    fd: RawFd,
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl DisconnectWatcher {
    fn start(client: RawFd, cancel: Arc<AtomicBool>) -> Result<Self> {
        // SAFETY: `dup` on a valid fd owned by the connection; the duplicate is
        // closed in Drop.
        let fd = unsafe { libc::dup(client) };
        if fd < 0 {
            bail!("dup(client fd) failed: {}", std::io::Error::last_os_error());
        }
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let join = std::thread::spawn(move || {
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLHUP | libc::POLLERR | libc::POLLRDHUP,
                revents: 0,
            };
            while !thread_stop.load(Ordering::SeqCst) {
                // SAFETY: one valid pollfd for the duration of the call.
                let rc = unsafe { libc::poll(&mut pfd, 1, 100) };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    eprintln!("jprof daemon: client disconnect poll failed: {err}");
                    break;
                }
                if rc > 0 && pfd.revents != 0 {
                    if !thread_stop.load(Ordering::SeqCst) {
                        eprintln!(
                            "jprof daemon: client disconnected while capture active; cancelling"
                        );
                        cancel.store(true, Ordering::SeqCst);
                    }
                    break;
                }
            }
        });
        Ok(Self {
            fd,
            stop,
            join: Some(join),
        })
    }
}

impl Drop for DisconnectWatcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
        // SAFETY: `fd` is the duplicate created in `start`, closed exactly once.
        unsafe {
            libc::close(self.fd);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(json: Value) -> ConfigureProbesParams {
        serde_json::from_value(json).unwrap()
    }

    fn self_pid() -> u32 {
        std::process::id()
    }

    #[test]
    fn session_data_methods_dispatch_through_the_daemon() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        jprof_common::init_schema(&conn).unwrap();
        let env = EnvSnapshot {
            kernel_release: "test".into(),
            cpu_topology_json: "{}".into(),
            block_devices_json: "[]".into(),
            cgroup_limits_json: "{}".into(),
            jvm_flags_text: String::new(),
        };
        let session = jprof_common::create_session(
            &mut conn,
            self_pid(),
            Some("dispatch"),
            &json!({"command": "test", "target_pids": [self_pid()]}),
            &env,
        )
        .unwrap();
        let state = Arc::new(DaemonState::new(PathBuf::from(":memory:"), conn));
        let id = session.id;

        let list = dispatch(
            &state,
            -1,
            "list_sessions",
            json!({"limit": 10, "offset": 0, "label": "dispatch"}),
        )
        .unwrap();
        assert_eq!(list["count"], 1);
        assert_eq!(list["sessions"][0]["session_id"], id);
        assert_eq!(list["sessions"][0]["pmu_present"], false);

        let details =
            dispatch(&state, -1, "get_session_details", json!({"session_id": id})).unwrap();
        assert_eq!(details["session_id"], id);
        assert_eq!(details["config_json"]["target_pids"], json!([self_pid()]));
        assert_eq!(details["methods"]["count"], 0);

        let pmu = dispatch(&state, -1, "get_pmu", json!({"session_id": id})).unwrap();
        assert_eq!(pmu["available"], false);
        assert!(pmu["reason"].as_str().is_some());

        let jfr = dispatch(&state, -1, "get_jfr", json!({"session_id": id})).unwrap();
        assert_eq!(jfr["enabled"], false);

        let handoffs = dispatch(
            &state,
            -1,
            "get_handoffs",
            json!({"session_id": id, "limit": 5}),
        )
        .unwrap();
        assert_eq!(handoffs["count"], 0);

        let cpu = dispatch(
            &state,
            -1,
            "get_cpu_accounting",
            json!({"session_id": id, "limit": 5}),
        )
        .unwrap();
        assert_eq!(cpu["available"], false);
        assert_eq!(cpu["count"], 0);

        let psi = dispatch(
            &state,
            -1,
            "get_psi",
            json!({"session_id": id, "resource": "cpu", "limit": 5}),
        )
        .unwrap();
        assert_eq!(psi["resource"], "cpu");
        assert_eq!(psi["count"], 0);

        let methods = dispatch(
            &state,
            -1,
            "get_methods",
            json!({"session_id": id, "prefix": "pkg.", "limit": 5, "offset": 0}),
        )
        .unwrap();
        assert_eq!(methods["total_methods"], 0);

        let stacks = dispatch(
            &state,
            -1,
            "get_outlier_stacks",
            json!({"session_id": id, "limit": 5}),
        )
        .unwrap();
        assert_eq!(stacks["total_outliers"], 0);

        let custom = dispatch(&state, -1, "get_custom_probes", json!({"session_id": id})).unwrap();
        assert_eq!(custom["count"], 0);
        let custom_stacks = dispatch(
            &state,
            -1,
            "get_custom_probe_stacks",
            json!({"session_id": id, "limit": 5}),
        )
        .unwrap();
        assert_eq!(custom_stacks["count"], 0);
        let custom_hist = dispatch(
            &state,
            -1,
            "get_custom_probe_histograms",
            json!({"session_id": id}),
        )
        .unwrap();
        assert_eq!(custom_hist["count"], 0);
        let custom_latency = dispatch(
            &state,
            -1,
            "get_custom_probe_latency",
            json!({"session_id": id}),
        )
        .unwrap();
        assert_eq!(custom_latency["count"], 0);
        let custom_outliers = dispatch(
            &state,
            -1,
            "get_custom_probe_outliers",
            json!({"session_id": id, "limit": 5}),
        )
        .unwrap();
        assert_eq!(custom_outliers["count"], 0);

        let missing =
            dispatch(&state, -1, "get_pmu", json!({"session_id": "missing"})).unwrap_err();
        assert_eq!(missing.code, -32602);
        assert!(missing.message.contains("not found"));

        let unknown = dispatch(&state, -1, "not_a_method", json!({})).unwrap_err();
        assert_eq!(unknown.code, -32601);
    }

    #[test]
    fn configure_accepts_custom_probes() {
        let config = validate_configure_params(&params(json!({
            "pid": self_pid(),
            "custom_probes": [
                {
                    "name": "main_entry",
                    "kind": "uprobe",
                    "binary": "/bin/true",
                    "symbol": "main",
                    "args": [{"name": "argc", "index": 0, "kind": "i32"}],
                    "arg_histogram": "argc",
                    "filters": [{"arg": "argc", "op": "ge", "value": 0}]
                }
            ]
        })))
        .unwrap();
        assert_eq!(config.custom_probes.len(), 1);
        assert_eq!(config.custom_probes[0].name, "main_entry");
    }

    #[test]
    fn configure_rejects_two_raw_tracepoints() {
        let err = validate_configure_params(&params(json!({
            "pid": self_pid(),
            "custom_probes": [
                {"name": "a", "kind": "raw_tracepoint", "event": "sys_enter"},
                {"name": "b", "kind": "raw_tracepoint", "event": "sched_switch"}
            ]
        })))
        .unwrap_err();
        assert!(
            err.to_string().contains("at most one raw_tracepoint"),
            "{err}"
        );
    }

    #[test]
    fn configure_accepts_valid_phase2_config() {
        let config = validate_configure_params(&params(json!({
            "pid": self_pid(),
            "sample_hz": 499,
            "tids": [2, 1, 2],
            "enable_offcpu": false,
            "enable_uring": false,
            "enable_block_io": false,
            "uring_min_latency_us": 2500
        })))
        .unwrap();
        assert_eq!(config.target_pids, vec![self_pid()]);
        assert_eq!(config.sample_hz, 499);
        assert_eq!(config.tids, vec![1, 2]);
        assert!(!config.enable_offcpu);
        assert_eq!(config.uring_min_latency_us, 2500);
    }

    #[test]
    fn configure_accepts_phase3_probes() {
        let config = validate_configure_params(&params(json!({
            "pid": self_pid(), "enable_uring": true, "enable_block_io": true
        })))
        .unwrap();
        assert!(config.enable_uring);
        assert!(config.enable_block_io);
        // Futex tracing is on by default in Phase 4; it can be disabled.
        assert!(config.enable_futex);
        let defaults = validate_configure_params(&params(json!({"pid": self_pid()}))).unwrap();
        assert!(!defaults.enable_uring);
        assert!(!defaults.enable_block_io);
        assert!(defaults.enable_futex);
        let no_futex =
            validate_configure_params(&params(json!({"pid": self_pid(), "enable_futex": false})))
                .unwrap();
        assert!(!no_futex.enable_futex);
    }

    #[test]
    fn jfr_request_validation_caps_methods_and_requires_enable() {
        assert!(validate_jfr_request(false, &[], &[], &[], &[]).is_ok());
        assert!(validate_jfr_request(true, &[], &[], &[], &[]).is_ok());
        assert!(validate_jfr_request(true, &["Bench::work".to_string()], &[], &[], &[]).is_ok());
        assert!(validate_jfr_request(false, &["Bench::work".to_string()], &[], &[], &[]).is_err());
        assert!(validate_jfr_request(true, &["".to_string()], &[], &[], &[]).is_err());
        assert!(validate_jfr_request(true, &["A::b;C::d".to_string()], &[], &[], &[]).is_err());
        let too_many: Vec<String> = (0..=MAX_JFR_METHODS)
            .map(|index| format!("A::m{index}"))
            .collect();
        assert!(validate_jfr_request(true, &too_many, &[], &[], &[]).is_err());

        assert!(validate_jfr_request(
            true,
            &[],
            &["com.example.QueueEnqueue".to_string()],
            &[],
            &[]
        )
        .is_ok());
        assert!(validate_jfr_request(
            false,
            &[],
            &["com.example.QueueEnqueue".to_string()],
            &[],
            &[]
        )
        .is_err());
        assert!(validate_jfr_request(true, &[], &["bad,name".to_string()], &[], &[]).is_err());
        let too_many_events: Vec<String> = (0..=jprof_common::MAX_JFR_CUSTOM_EVENT_TYPES)
            .map(|index| format!("com.example.Event{index}"))
            .collect();
        assert!(validate_jfr_request(true, &[], &too_many_events, &[], &[]).is_err());

        let pair = JfrPairSpec {
            name: "ring".into(),
            start_event: "com.example.Start".into(),
            end_event: "com.example.End".into(),
            key_fields: vec!["queue".into(), "seq".into()],
            timestamp_field: None,
        };
        assert!(validate_jfr_request(true, &[], &[], &[pair.clone()], &[]).is_ok());
        assert!(validate_jfr_request(false, &[], &[], &[pair], &[]).is_err());

        let series = JfrSeriesSpec {
            name: "backlog".into(),
            event: "com.example.QueueEnqueue".into(),
            field: "occupancy".into(),
            group_by: Some("queue".into()),
            bucket_ms: Some(100),
        };
        assert!(validate_jfr_request(true, &[], &[], &[], &[series.clone()]).is_ok());
        assert!(validate_jfr_request(false, &[], &[], &[], &[series]).is_err());
        assert!(validate_jfr_request(true, &[], &[], &[], &[]).is_ok());
    }

    #[test]
    fn configure_accepts_multi_pid_and_process_group() {
        use std::os::unix::process::CommandExt;

        let config = validate_configure_params(&params(json!({
            "pids": [self_pid(), 1],
            "sample_hz": 250
        })))
        .unwrap();
        assert_eq!(config.target_pids, vec![self_pid(), 1]);
        assert_eq!(config.primary_pid(), Some(self_pid()));

        // Put a child into its own process group; the harness pgrp can be 0.
        let mut command = std::process::Command::new("/bin/sleep");
        command.arg("30");
        // SAFETY: setpgid is async-signal-safe and only uses the child pid 0.
        unsafe {
            command.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().expect("spawn sleep in a new process group");
        let pgid = child.id();
        let config = validate_configure_params(&params(json!({ "pgid": pgid }))).unwrap();
        assert_eq!(config.target_pids, vec![pgid]);
        let _ = child.kill();
        let _ = child.wait();

        // `pid` and `pids` can be combined; duplicates are removed.
        let config = validate_configure_params(&params(json!({
            "pid": self_pid(), "pids": [self_pid(), 1]
        })))
        .unwrap();
        assert_eq!(config.target_pids, vec![self_pid(), 1]);
    }

    #[test]
    fn configure_rejects_empty_or_oversized_target_sets() {
        assert!(validate_configure_params(&params(json!({}))).is_err());
        let too_many: Vec<u32> = (1..=17).collect();
        assert!(validate_configure_params(&params(json!({ "pids": too_many }))).is_err());
        assert!(validate_configure_params(&params(json!({ "pids": [] }))).is_err());
        assert!(validate_configure_params(&params(json!({ "pgid": 0 }))).is_err());
    }

    #[test]
    fn configure_rejects_bad_hz_and_dead_pid() {
        assert!(validate_configure_params(&params(json!({
            "pid": self_pid(), "sample_hz": 0
        })))
        .is_err());
        assert!(validate_configure_params(&params(json!({
            "pid": self_pid(), "sample_hz": 2000
        })))
        .is_err());
        assert!(validate_configure_params(&params(json!({
            "pid": 0
        })))
        .is_err());
        assert!(validate_configure_params(&params(json!({
            "pid": 999_999_999u32
        })))
        .is_err());
    }

    #[test]
    fn configure_rejects_too_many_tids() {
        let tids: Vec<u32> = (0..(MAX_TID_FILTER as u32 + 1)).collect();
        assert!(validate_configure_params(&params(json!({
            "pid": self_pid(), "tids": tids
        })))
        .is_err());
    }

    #[test]
    fn method_asm_and_annotate_session_dispatch() {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        jprof_common::init_schema(&conn).unwrap();
        let env = EnvSnapshot {
            kernel_release: "test".into(),
            cpu_topology_json: "{}".into(),
            block_devices_json: "[]".into(),
            cgroup_limits_json: "{}".into(),
            jvm_flags_text: String::new(),
        };
        let session = jprof_common::create_session(
            &mut conn,
            self_pid(),
            Some("asm"),
            &json!({"command": "test"}),
            &env,
        )
        .unwrap();
        let id = session.id.clone();
        jprof_common::insert_method_asm(
            &mut conn,
            &id,
            &[jprof_common::MethodAsmRow {
                method: "pkg.C.hot".into(),
                code_addr: 0x401000,
                code_size: 0x20,
                load_ts_ns: 10,
                instruction_count: Some(12),
                bounds_checks: Some(1),
                memory_barriers: Some(1),
                safepoint_polls: Some(1),
                null_checks: Some(0),
                available: true,
                bytes_available: true,
                samples: 9,
                instruction_limit: jprof_common::MAX_ASM_INSTRUCTIONS_PERSISTED as u64,
                instructions_json: json!([{
                    "address": 0x401000,
                    "offset": 0,
                    "length": 3,
                    "bytes": "4885c0",
                    "text": "test rax,rax",
                    "java": [],
                    "kind": "null_check"
                }])
                .to_string(),
                key_json: json!([{"kind": "null_check", "text": "test rax,rax"}]).to_string(),
                reason: None,
            }],
        )
        .unwrap();
        let state = Arc::new(DaemonState::new(PathBuf::from(":memory:"), conn));

        let asm = dispatch(
            &state,
            -1,
            "get_method_asm",
            json!({"session_id": id, "method": "pkg.C::hot"}),
        )
        .unwrap();
        assert_eq!(asm["available"], true);
        assert_eq!(asm["source"], "session");
        assert_eq!(asm["instruction_count"], 12);
        assert_eq!(asm["instructions"][0]["kind"], "null_check");
        assert_eq!(asm["key_instructions"][0]["kind"], "null_check");

        // A method with no persisted/live code is an error, not an empty asm.
        assert!(dispatch(
            &state,
            -1,
            "get_method_asm",
            json!({"session_id": id, "method": "pkg.Missing.method"}),
        )
        .is_err());

        let annotated = dispatch(
            &state,
            -1,
            "annotate_session",
            json!({
                "session_id": id,
                "key": "jmh",
                "value": {"benchmark": "pkg.Bench.run", "primary": {"score": 42.0}}
            }),
        )
        .unwrap();
        assert_eq!(annotated["updated"], true);
        let list = dispatch(
            &state,
            -1,
            "list_sessions",
            json!({"limit": 5, "offset": 0}),
        )
        .unwrap();
        assert_eq!(
            list["sessions"][0]["benchmark"]["benchmark"],
            "pkg.Bench.run"
        );
        assert!(list["sessions"][0]["metadata_keys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|key| key == "jmh"));
    }

    #[test]
    fn socket_mode_parsing_is_octal_and_bounded() {
        assert_eq!(parse_socket_mode("0660").unwrap(), 0o660);
        assert_eq!(parse_socket_mode("0o600").unwrap(), 0o600);
        assert_eq!(parse_socket_mode("660").unwrap(), 0o660);
        assert!(parse_socket_mode("0799").is_err());
        assert!(parse_socket_mode("").is_err());
        assert!(parse_socket_mode("rw-rw----").is_err());
    }

    #[test]
    fn numeric_group_resolution_does_not_require_getgrnam() {
        assert_eq!(resolve_group_gid("0").unwrap(), 0);
        assert_eq!(resolve_group_gid("65534").unwrap(), 65534);
        assert!(resolve_group_gid("jprof-group-that-does-not-exist").is_err());
    }
}

#[cfg(test)]
mod series_dispatch_tests {
    use super::*;

    fn state_with_session() -> (Arc<DaemonState>, String) {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        jprof_common::init_schema(&conn).unwrap();
        let env = EnvSnapshot {
            kernel_release: "test".into(),
            cpu_topology_json: "{}".into(),
            block_devices_json: "[]".into(),
            cgroup_limits_json: "{}".into(),
            jvm_flags_text: String::new(),
        };
        let session = jprof_common::create_session(
            &mut conn,
            std::process::id(),
            Some("series"),
            &json!({"command": "test"}),
            &env,
        )
        .unwrap();
        let state = Arc::new(DaemonState::new(PathBuf::from(":memory:"), conn));
        (state, session.id)
    }

    #[test]
    fn ingest_and_read_series_dispatch_through_the_daemon() {
        let (state, session_id) = state_with_session();
        let ingest = dispatch(
            &state,
            -1,
            "ingest_series",
            json!({
                "session_id": session_id,
                "source": "spsc-ring",
                "samples": [
                    {"name": "occupancy", "group": "ring", "ts_mono_ns": 1_000_000, "value": 0.0},
                    {"name": "occupancy", "group": "ring", "ts_mono_ns": 2_000_000, "value": 7.0},
                    {"name": "occupancy", "group": "ring", "ts_mono_ns": 3_000_000, "value": 2.0}
                ]
            }),
        )
        .unwrap();
        assert_eq!(ingest["inserted"], 3);
        assert_eq!(ingest["evicted"], 0);
        assert_eq!(ingest["total_rows"], 3);

        let series = dispatch(
            &state,
            -1,
            "get_series",
            json!({"session_id": session_id, "bucket_ms": 1}),
        )
        .unwrap();
        assert_eq!(series["available"], true);
        assert_eq!(series["row_count"], 3);
        let group = &series["series"][0]["groups"][0];
        assert_eq!(group["group"], "ring");
        assert_eq!(group["max"], 7.0);
        assert_eq!(group["last"], 2.0);
        assert_eq!(group["buckets"]["buckets"].as_array().unwrap().len(), 3);

        let missing = dispatch(
            &state,
            -1,
            "ingest_series",
            json!({
                "session_id": "does-not-exist",
                "samples": [{"name": "x", "ts_mono_ns": 1, "value": 1.0}]
            }),
        )
        .unwrap_err();
        assert!(missing.message.contains("does not exist"), "{missing:?}");
    }
}
