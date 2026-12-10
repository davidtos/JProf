//! Cache-line contention / false-sharing detection via `perf c2c`.
//!
//! `perf c2c` is the Linux tool that turns Intel PEBS memory-load latency
//! samples (or AMD IBS op samples, or Arm SPE) into cacheline-level HITM
//! statistics.  A local/remote HITM means a cacheline is being bounced between
//! cores: exactly the false-sharing signature in shared-memory ring buffers,
//! DPDK/AF_XDP pipelines and lock-free queues.
//!
//! The mechanism is vendor- and environment-specific.  It is common for a VM or
//! cloud guest to expose no usable PEBS/IBS memory-sampling event even though
//! `perf` runs.  This module therefore never invents counters: it probes the
//! mechanism, and when it is unavailable it reports a [`C2cAvailability`] with
//! an explicit `reason` plus the vendor / virtualization evidence used to reach
//! that conclusion.  Zero HITM values are only ever reported when a real report
//! was parsed.
//!
//! # Capture command
//!
//! `perf` has no machine-readable `c2c report` output.  The command used here
//! was checked against the installed `perf c2c record -h`,
//! `perf c2c report -h` and `man perf-c2c` before this parser was written:
//!
//! ```text
//! perf c2c record -o perf.data -- -p <pid[,pid...]> -- sleep <secs>
//! perf c2c report -i perf.data --stdio --no-source -c pid,tid,iaddr,dso
//! ```
//!
//! The report has two relevant tables:
//!
//! * **Shared Data Cache Line Table** — exact per-cacheline totals
//!   (`LclHitm`, `RmtHitm`, `Loads`, `Stores`).
//! * **Shared Cache Line Distribution Pareto** — per-offset / pid / tid /
//!   instruction attribution as *percentages* of those cacheline totals.
//!
//! `c2c_hotspots` stores one row per attributed access site.  When a cacheline
//! has a single access site the counts are copied exactly from the cacheline
//! table.  When several access sites share a cacheline, the local/remote HITM
//! counts are apportioned with the largest-remainder method from the Pareto
//! percentages, so the rows for a cacheline sum exactly to the reported
//! cacheline totals.  Per-site load/store counts are not present in the report
//! and are stored as `NULL` in that case rather than guessed.
//!
//! # Java attribution
//!
//! The Pareto table also carries a `Code address` (`iaddr`) per access site.
//! The parser stores it as `C2cHotspotRow::code_addr`; the daemon/CLI resolves
//! JIT addresses through the target's `/tmp/jprof-<pid>.jitbin` JVMTI log and
//! fills `C2cHotspotRow::java_method` with a root-first Java frame chain.
//! Addresses outside a live compiled region keep the native `[JIT]` symbol.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::clock::mono_now_ns;

/// Longest single `perf c2c` capture accepted by the daemon and CLI.
pub const MAX_C2C_CAPTURE_SECS: u64 = 10;
/// Default capture duration.
pub const DEFAULT_C2C_CAPTURE_SECS: u64 = 3;
/// Maximum number of repeated captures in one `c2c` invocation.
///
/// One run is already the most expensive sampling mode jprof has, so repeats
/// stay small; the point is run-to-run variation, not a long soak.
pub const MAX_C2C_REPEATS: u32 = 5;
/// Upper bound on persisted hotspot rows per capture (largest HITM first).
pub const MAX_C2C_HOTSPOTS: usize = 2_000;
/// Default rows returned by `get_c2c_hotspots`.
pub const DEFAULT_C2C_HOTSPOTS: u32 = 20;
/// Maximum rows returned by `get_c2c_hotspots`.
pub const MAX_C2C_HOTSPOTS_RETURNED: u32 = 200;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Structured availability of the `perf c2c` memory-sampling mechanism.
///
/// `reason` is always a concrete explanation, including on success (it then
/// records the events and probe sample counts).  `vendor`, `virtualization`
/// and `perf_path` are the evidence used by the probe, so an unsupported VM or
/// cloud guest can be diagnosed without guessing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct C2cAvailability {
    pub available: bool,
    pub reason: String,
    /// `intel`, `amd`, `arm`, or `other`.
    pub vendor: String,
    /// `none`, `kvm`, `qemu`, `hypervisor`, `container-*`, ...
    pub virtualization: String,
    pub perf_path: Option<String>,
    pub perf_event_paranoid: Option<i32>,
    /// `perf c2c record -e list` selection, e.g. `ibs_op//` or `mem-ldst`.
    pub events: Option<String>,
    pub probe_total_records: u64,
    pub probe_load_operations: u64,
    pub probe_unable_to_parse_data_source: u64,
}

impl C2cAvailability {
    fn unavailable(reason: String) -> Self {
        Self {
            available: false,
            reason,
            vendor: "unknown".to_string(),
            virtualization: "unknown".to_string(),
            perf_path: None,
            perf_event_paranoid: None,
            events: None,
            probe_total_records: 0,
            probe_load_operations: 0,
            probe_unable_to_parse_data_source: 0,
        }
    }

    /// Stable JSON shape used in sessions/config_json and tool responses.
    pub fn to_json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
}

/// Summary counters from the report's "Trace Event Information" table.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct C2cReportSummary {
    pub total_records: u64,
    pub load_operations: u64,
    pub store_operations: u64,
    pub load_local_hitm: u64,
    pub load_remote_hitm: u64,
    pub load_llc_misses: u64,
    pub unable_to_parse_data_source: u64,
    pub events: String,
}

/// One attributed cacheline access site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct C2cHotspotRow {
    /// Cacheline address as printed by `perf c2c report` (hex parsed to u64).
    pub cacheline: i64,
    pub pid: Option<i64>,
    pub tid: Option<i64>,
    pub symbol: Option<String>,
    pub module: Option<String>,
    /// Instruction address from the Pareto table's `Code address` column.
    /// Present when `perf c2c report -c pid,tid,iaddr,dso` emitted it.
    pub code_addr: Option<u64>,
    /// Java method stack resolved from the JVMTI JIT log for `code_addr`.
    /// `None` when the address is not JIT code or no JIT log was available.
    pub java_method: Option<String>,
    pub local_hitm: i64,
    pub remote_hitm: i64,
    /// `NULL` when the report attributes this cacheline to several sites: the
    /// Pareto table has no per-site load/store counts, so guessing is avoided.
    pub loads: Option<i64>,
    pub stores: Option<i64>,
    pub source: String,
    /// Best-effort `/proc/<pid>/maps` path containing `cacheline` at capture
    /// time.  `None` when the process had already exited or the address was
    /// outside every mapping.
    pub mapping: Option<String>,
    /// File offset within `mapping`, when it is a file-backed mapping.
    pub mapping_offset: Option<i64>,
}

impl C2cHotspotRow {
    pub fn total_hitm(&self) -> i64 {
        self.local_hitm.saturating_add(self.remote_hitm)
    }

    /// JSON shape returned by `get_c2c_hotspots` / `get_overview`.
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "cacheline": format!("0x{:x}", self.cacheline),
            "cacheline_int": self.cacheline,
            "pid": self.pid,
            "tid": self.tid,
            "symbol": self.symbol,
            "module": self.module,
            "code_addr": self.code_addr.map(|addr| format!("0x{addr:x}")),
            "code_addr_int": self.code_addr,
            "java_method": self.java_method,
            "local_hitm": self.local_hitm,
            "remote_hitm": self.remote_hitm,
            "total_hitm": self.total_hitm(),
            "loads": self.loads,
            "stores": self.stores,
            "source": self.source,
            "mapping": self.mapping,
            "mapping_kind": self.mapping.as_deref().map(mapping_kind),
            "mapping_offset": self.mapping_offset,
        })
    }
}

/// Coarse classification of a `/proc/<pid>/maps` path, used to group c2c rows
/// even when the Java method cannot be resolved (for example a missing
/// `.jitbin`).
pub fn mapping_kind(path: &str) -> &'static str {
    if path.starts_with("/dev/shm/")
        || path.starts_with("/dev/hugepages/")
        || path.starts_with("/memfd:")
        || path.starts_with("/SYSV")
    {
        "shared_memory"
    } else if path == "[heap]" || path == "[stack]" || path.starts_with("[anon") {
        "anonymous"
    } else if path.starts_with('/') && (path.contains(".so") || path.contains(".dylib")) {
        "native_library"
    } else if path.starts_with('[') {
        "kernel_or_special"
    } else if path.is_empty() {
        "unknown"
    } else {
        "file"
    }
}

/// Group hotspots by backing mapping (and PID when several targets share a
/// path), preserving the per-row offsets.  This is the fallback attribution
/// when `java_method` is `None`: a raw JIT/address row still tells the reader
/// whether it touched ring shared memory, the JVM heap, a native library or an
/// anonymous mapping.
pub fn c2c_mapping_groups(rows: &[C2cHotspotRow], limit: usize) -> Value {
    use std::collections::BTreeMap as Map;
    struct Group {
        mapping: Option<String>,
        pid: Option<i64>,
        rows: u64,
        local_hitm: i64,
        remote_hitm: i64,
        loads: i64,
        stores: i64,
        offsets: Vec<i64>,
        java_methods: Vec<String>,
    }
    let mut groups: Map<(Option<String>, Option<i64>), Group> = Map::new();
    for row in rows {
        let key = (row.mapping.clone(), row.pid);
        let group = groups.entry(key).or_insert_with(|| Group {
            mapping: row.mapping.clone(),
            pid: row.pid,
            rows: 0,
            local_hitm: 0,
            remote_hitm: 0,
            loads: 0,
            stores: 0,
            offsets: Vec::new(),
            java_methods: Vec::new(),
        });
        group.rows += 1;
        group.local_hitm = group.local_hitm.saturating_add(row.local_hitm);
        group.remote_hitm = group.remote_hitm.saturating_add(row.remote_hitm);
        group.loads = group.loads.saturating_add(row.loads.unwrap_or(0));
        group.stores = group.stores.saturating_add(row.stores.unwrap_or(0));
        if let Some(offset) = row.mapping_offset {
            group.offsets.push(offset);
        }
        if let Some(method) = &row.java_method {
            if !group.java_methods.contains(method) {
                group.java_methods.push(method.clone());
            }
        }
    }
    let mut groups: Vec<Group> = groups.into_values().collect();
    groups.sort_by(|a, b| {
        b.remote_hitm
            .saturating_add(b.local_hitm)
            .cmp(&a.remote_hitm.saturating_add(a.local_hitm))
            .then(a.mapping.cmp(&b.mapping))
            .then(a.pid.cmp(&b.pid))
    });
    let total = groups.len();
    groups.truncate(limit.max(1));
    let values: Vec<Value> = groups
        .into_iter()
        .map(|mut group| {
            group.offsets.sort_unstable();
            group.offsets.dedup();
            group.java_methods.sort();
            group.java_methods.truncate(8);
            let offsets: Vec<String> = group
                .offsets
                .iter()
                .take(8)
                .map(|offset| format!("0x{offset:x}"))
                .collect();
            serde_json::json!({
                "mapping": group.mapping,
                "mapping_kind": group.mapping.as_deref().map(mapping_kind),
                "pid": group.pid,
                "rows": group.rows,
                "local_hitm": group.local_hitm,
                "remote_hitm": group.remote_hitm,
                "total_hitm": group.local_hitm.saturating_add(group.remote_hitm),
                "loads": group.loads,
                "stores": group.stores,
                "offsets": offsets,
                "offset_count": group.offsets.len(),
                "java_methods": group.java_methods,
            })
        })
        .collect();
    serde_json::json!({
        "groups": values,
        "total_groups": total,
        "truncated": total > limit.max(1),
        "note": "rows are grouped by backing /proc/<pid>/maps mapping; offsets are file/shared-memory offsets. A null mapping means the data address was outside every user mapping (or the process exited), not that contention is absent.",
    })
}

/// Resolve c2c cacheline addresses against `/proc/<pid>/maps`.
///
/// `perf c2c` reports the sampled data address.  For userspace mappings this
/// can be resolved to the backing file and offset while the target is alive;
/// the annotation is best-effort and stays `None` when the process is gone,
/// the address is outside every mapping, or the address is not user-virtual.
pub fn annotate_mappings(rows: &mut [C2cHotspotRow]) -> usize {
    let mut maps_by_pid: BTreeMap<i64, Vec<ProcMap>> = BTreeMap::new();
    let mut mapped = 0;
    for row in rows {
        let Some(pid) = row.pid else {
            continue;
        };
        if row.cacheline < 0 {
            continue;
        }
        let maps = maps_by_pid
            .entry(pid)
            .or_insert_with(|| read_proc_maps(pid));
        let address = row.cacheline as u64;
        let Some(map) = maps
            .iter()
            .find(|map| address >= map.start && address < map.end)
        else {
            continue;
        };
        row.mapping = Some(map.path.clone());
        row.mapping_offset = Some(if map.path.starts_with('[') {
            (address - map.start) as i64
        } else {
            map.file_offset.saturating_add(address - map.start) as i64
        });
        mapped += 1;
    }
    mapped
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProcMap {
    start: u64,
    end: u64,
    file_offset: u64,
    path: String,
}

fn read_proc_maps(pid: i64) -> Vec<ProcMap> {
    fs::read_to_string(format!("/proc/{pid}/maps"))
        .ok()
        .map(|text| parse_proc_maps(&text))
        .unwrap_or_default()
}

fn parse_proc_maps(text: &str) -> Vec<ProcMap> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let range = fields.next()?;
            let _perms = fields.next()?;
            let offset = fields.next()?;
            let _dev = fields.next()?;
            let _inode = fields.next()?;
            let path = fields.collect::<Vec<_>>().join(" ");
            let (start, end) = range.split_once('-')?;
            let start = u64::from_str_radix(start, 16).ok()?;
            let end = u64::from_str_radix(end, 16).ok()?;
            let file_offset = u64::from_str_radix(offset, 16).ok()?;
            Some(ProcMap {
                start,
                end,
                file_offset,
                path: if path.is_empty() {
                    "[anon]".to_string()
                } else {
                    path
                },
            })
        })
        .collect()
}

/// A parsed `perf c2c report` output.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct C2cReport {
    pub summary: C2cReportSummary,
    pub hotspots: Vec<C2cHotspotRow>,
}

impl C2cReport {
    /// True when the report proves that memory sampling worked (loads or
    /// stores were decoded), as opposed to an empty/failed capture.
    pub fn decoded_memory_samples(&self) -> bool {
        self.summary.load_operations > 0 || self.summary.store_operations > 0
    }
}

/// Result of a bounded `perf c2c` capture.
#[derive(Debug, Clone)]
pub struct C2cCapture {
    pub availability: C2cAvailability,
    pub report: C2cReport,
    pub duration_ms: f64,
    /// Truncated stderr from `perf c2c record`/`report`, for diagnostics.
    pub perf_stderr: String,
}

impl C2cCapture {
    pub fn hotspot_count(&self) -> usize {
        self.report.hotspots.len()
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct CachelineTotals {
    local_hitm: i64,
    remote_hitm: i64,
    loads: i64,
    stores: i64,
}

#[derive(Debug, Clone, Default)]
struct Detail {
    pct_remote: f64,
    pct_local: f64,
    pid: Option<i64>,
    tid: Option<i64>,
    code_addr: Option<u64>,
    symbol: Option<String>,
    module: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct DetailGroup {
    cacheline: i64,
    details: Vec<Detail>,
    detail_lines: usize,
    local_hitm: i64,
    remote_hitm: i64,
}

/// Detect `perf c2c` availability on this host.
///
/// Optional environment overrides:
/// * `JPROF_PERF` — path to the `perf` binary.
/// * `JPROF_C2C_TMPDIR` — writable directory for the bounded probe.
pub fn detect_c2c_availability() -> C2cAvailability {
    detect_c2c_with(None)
}

/// Like [`detect_c2c_availability`], with an explicit `perf` override.
pub fn detect_c2c_with(perf_override: Option<&Path>) -> C2cAvailability {
    let vendor = parse_cpu_vendor(&read_proc_cpuinfo());
    let virtualization = detect_virtualization();
    let perf_event_paranoid = read_i32("/proc/sys/kernel/perf_event_paranoid");
    let perf_path = match perf_override {
        Some(path) => Some(path.to_path_buf()),
        None => find_perf(),
    };

    let Some(perf_path) = perf_path else {
        return C2cAvailability {
            reason: format!(
                "perf binary not found (PATH has no executable `perf`); install the \
                 linux-tools/perf package. vendor={vendor}, virtualization={virtualization}"
            ),
            vendor,
            virtualization,
            perf_event_paranoid,
            ..C2cAvailability::unavailable(String::new())
        };
    };
    if !perf_path.is_file() {
        let shown = perf_path.display().to_string();
        return C2cAvailability {
            reason: format!(
                "perf path {shown} does not exist or is not a regular file; \
                 vendor={vendor}, virtualization={virtualization}"
            ),
            vendor,
            virtualization,
            perf_path: Some(shown),
            perf_event_paranoid,
            ..C2cAvailability::unavailable(String::new())
        };
    }

    let temp = match create_temp_dir() {
        Ok(temp) => temp,
        Err(err) => {
            return C2cAvailability {
                reason: format!(
                    "cannot create a writable temp directory for the perf c2c probe: {err:#}; \
                     vendor={vendor}, virtualization={virtualization}"
                ),
                vendor,
                virtualization,
                perf_path: Some(perf_path.display().to_string()),
                perf_event_paranoid,
                ..C2cAvailability::unavailable(String::new())
            }
        }
    };
    let _guard = TempDirGuard::new(temp.clone());

    let list = run_bounded(
        &perf_path,
        &["c2c".into(), "record".into(), "-e".into(), "list".into()],
        Duration::from_secs(5),
        &temp.join("list.out"),
        &temp.join("list.err"),
    );
    let list_out = list
        .as_ref()
        .map(|run| run.stdout.clone())
        .unwrap_or_default();
    let list_err = list
        .as_ref()
        .map(|run| run.stderr.clone())
        .unwrap_or_default();
    if let Ok(run) = &list {
        if run.timed_out || !run.status.map(|s| s.success()).unwrap_or(false) {
            return C2cAvailability {
                reason: format!(
                    "`perf c2c record -e list` failed ({}): {}; vendor={vendor}, \
                     virtualization={virtualization}, perf_event_paranoid={perf_event_paranoid:?}",
                    describe_status(run),
                    first_line(&list_err).unwrap_or_else(|| list_out.trim().to_string())
                ),
                vendor,
                virtualization,
                perf_path: Some(perf_path.display().to_string()),
                perf_event_paranoid,
                ..C2cAvailability::unavailable(String::new())
            };
        }
    }
    let list_text = format!("{list_out}\n{list_err}");
    if list_text.to_ascii_lowercase().contains("not available") {
        return C2cAvailability {
            reason: format!(
                "perf c2c reports the memory load/store event as not available: {}; \
                 vendor={vendor}, virtualization={virtualization}",
                first_line(&list_text).unwrap_or_default()
            ),
            vendor,
            virtualization,
            perf_path: Some(perf_path.display().to_string()),
            perf_event_paranoid,
            ..C2cAvailability::unavailable(String::new())
        };
    }

    let data = temp.join("probe.data");
    let record = run_bounded(
        &perf_path,
        &[
            "c2c".into(),
            "record".into(),
            "-o".into(),
            data.display().to_string(),
            "--".into(),
            "true".into(),
        ],
        Duration::from_secs(15),
        &temp.join("record.out"),
        &temp.join("record.err"),
    );
    let record = match record {
        Ok(record) => record,
        Err(err) => {
            return C2cAvailability {
                reason: format!(
                    "perf c2c probe could not be executed: {err:#}; vendor={vendor}, \
                     virtualization={virtualization}"
                ),
                vendor,
                virtualization,
                perf_path: Some(perf_path.display().to_string()),
                perf_event_paranoid,
                ..C2cAvailability::unavailable(String::new())
            }
        }
    };
    if record.timed_out {
        return C2cAvailability {
            reason: format!(
                "bounded `perf c2c record` probe timed out; vendor={vendor}, \
                 virtualization={virtualization}, perf_event_paranoid={perf_event_paranoid:?}"
            ),
            vendor,
            virtualization,
            perf_path: Some(perf_path.display().to_string()),
            perf_event_paranoid,
            ..C2cAvailability::unavailable(String::new())
        };
    }
    if !record.status.map(|s| s.success()).unwrap_or(false) {
        return C2cAvailability {
            reason: format!(
                "`perf c2c record` probe failed ({}): {}; vendor={vendor}, \
                 virtualization={virtualization}, perf_event_paranoid={perf_event_paranoid:?}",
                describe_status(&record),
                first_line(&record.stderr)
                    .or_else(|| first_line(&record.stdout))
                    .unwrap_or_else(|| "<no diagnostic output>".to_string())
            ),
            vendor,
            virtualization,
            perf_path: Some(perf_path.display().to_string()),
            perf_event_paranoid,
            ..C2cAvailability::unavailable(String::new())
        };
    }
    if !data.is_file() || data.metadata().map(|m| m.len()).unwrap_or(0) == 0 {
        return C2cAvailability {
            reason: format!(
                "`perf c2c record` returned success but wrote no usable data file; \
                 vendor={vendor}, virtualization={virtualization}"
            ),
            vendor,
            virtualization,
            perf_path: Some(perf_path.display().to_string()),
            perf_event_paranoid,
            ..C2cAvailability::unavailable(String::new())
        };
    }

    let report = run_bounded(
        &perf_path,
        &[
            "c2c".into(),
            "report".into(),
            "-i".into(),
            data.display().to_string(),
            "--stdio".into(),
            "--stats".into(),
        ],
        Duration::from_secs(20),
        &temp.join("report.out"),
        &temp.join("report.err"),
    );
    let report = match report {
        Ok(report) if !report.timed_out && report.status.map(|s| s.success()).unwrap_or(false) => {
            report
        }
        Ok(report) => {
            return C2cAvailability {
                reason: format!(
                    "`perf c2c report` probe failed ({}): {}; vendor={vendor}, \
                     virtualization={virtualization}",
                    describe_status(&report),
                    first_line(&report.stderr)
                        .or_else(|| first_line(&report.stdout))
                        .unwrap_or_else(|| "<no diagnostic output>".to_string())
                ),
                vendor,
                virtualization,
                perf_path: Some(perf_path.display().to_string()),
                perf_event_paranoid,
                ..C2cAvailability::unavailable(String::new())
            }
        }
        Err(err) => {
            return C2cAvailability {
                reason: format!("perf c2c report probe could not be executed: {err:#}"),
                vendor,
                virtualization,
                perf_path: Some(perf_path.display().to_string()),
                perf_event_paranoid,
                ..C2cAvailability::unavailable(String::new())
            }
        }
    };
    let summary = parse_c2c_report(&report.stdout).summary;
    let base = C2cAvailability {
        available: true,
        reason: String::new(),
        vendor,
        virtualization,
        perf_path: Some(perf_path.display().to_string()),
        perf_event_paranoid,
        events: if summary.events.is_empty() {
            None
        } else {
            Some(summary.events.clone())
        },
        probe_total_records: summary.total_records,
        probe_load_operations: summary.load_operations,
        probe_unable_to_parse_data_source: summary.unable_to_parse_data_source,
    };

    if summary.total_records == 0 {
        return C2cAvailability {
            reason: format!(
                "perf c2c probe recorded 0 samples; the memory event opens but the \
                 kernel/PMU produced no records. vendor={}, virtualization={}, \
                 perf_event_paranoid={:?}",
                base.vendor, base.virtualization, base.perf_event_paranoid
            ),
            available: false,
            ..base
        };
    }
    if summary.load_operations == 0 && summary.store_operations == 0 {
        return C2cAvailability {
            reason: format!(
                "perf c2c recorded {} samples but decoded 0 load/store operations \
                 (unable_to_parse_data_source={}); this CPU/VM does not expose usable \
                 PEBS/IBS/SPE memory sampling. vendor={}, virtualization={}, events={}",
                summary.total_records,
                summary.unable_to_parse_data_source,
                base.vendor,
                base.virtualization,
                base.events.as_deref().unwrap_or("<none>")
            ),
            available: false,
            ..base
        };
    }

    C2cAvailability {
        reason: format!(
            "perf c2c probe succeeded: events={}, total_records={}, load_operations={}, \
             store_operations={}, unable_to_parse_data_source={}",
            base.events.as_deref().unwrap_or("<none>"),
            summary.total_records,
            summary.load_operations,
            summary.store_operations,
            summary.unable_to_parse_data_source
        ),
        ..base
    }
}

/// Run a bounded `perf c2c record` + `report` capture for `target_pids`.
///
/// The capture is always attached to concrete PIDs (`perf c2c record -- -p ...`)
/// and bounded with a clean `perf record` stop (`sleep <duration>`), a hard
/// timeout with process-group `SIGKILL`, and a self-cleaning private temp dir.
/// Failures are returned as `available=false` with the captured perf stderr;
/// this function only returns `Err` for local I/O/setup problems.
pub fn capture_c2c(
    availability: &C2cAvailability,
    target_pids: &[u32],
    duration_sec: u64,
) -> Result<C2cCapture> {
    if !(1..=MAX_C2C_CAPTURE_SECS).contains(&duration_sec) {
        bail!("c2c duration_sec must be in 1..={MAX_C2C_CAPTURE_SECS}");
    }
    if target_pids.is_empty() {
        bail!("c2c capture requires at least one target pid");
    }
    if !availability.available {
        return Ok(C2cCapture {
            availability: availability.clone(),
            report: C2cReport::default(),
            duration_ms: 0.0,
            perf_stderr: String::new(),
        });
    }
    let perf_path = availability
        .perf_path
        .as_deref()
        .map(PathBuf::from)
        .context("available c2c result is missing a perf path")?;

    let temp = create_temp_dir()?;
    let _guard = TempDirGuard::new(temp.clone());
    let data = temp.join("perf.data");
    let pids = target_pids
        .iter()
        .map(|pid| pid.to_string())
        .collect::<Vec<_>>()
        .join(",");

    let start = mono_now_ns();
    let record = run_bounded(
        &perf_path,
        &[
            "c2c".into(),
            "record".into(),
            "-o".into(),
            data.display().to_string(),
            "--".into(),
            "-p".into(),
            pids.clone(),
            "--".into(),
            "sleep".into(),
            duration_sec.to_string(),
        ],
        Duration::from_secs(duration_sec + 20),
        &temp.join("record.out"),
        &temp.join("record.err"),
    )?;
    let duration_ms = (mono_now_ns().saturating_sub(start)) as f64 / 1_000_000.0;

    if record.timed_out {
        return Ok(C2cCapture {
            availability: unavailable_from(
                availability,
                format!(
                    "perf c2c record timed out after {}s (targets={}); the process group was \
                 SIGKILLed and the temp file removed",
                    duration_sec + 20,
                    pids
                ),
            ),
            report: C2cReport::default(),
            duration_ms,
            perf_stderr: truncate(&record.stderr, 8 * 1024),
        });
    }
    if !record.status.map(|s| s.success()).unwrap_or(false) {
        return Ok(C2cCapture {
            availability: unavailable_from(
                availability,
                format!(
                    "perf c2c record failed ({}): {} (targets={})",
                    describe_status(&record),
                    first_line(&record.stderr)
                        .or_else(|| first_line(&record.stdout))
                        .unwrap_or_else(|| "<no diagnostic output>".to_string()),
                    pids
                ),
            ),
            report: C2cReport::default(),
            duration_ms,
            perf_stderr: truncate(&record.stderr, 8 * 1024),
        });
    }
    if !data.is_file() || data.metadata().map(|m| m.len()).unwrap_or(0) == 0 {
        return Ok(C2cCapture {
            availability: unavailable_from(
                availability,
                "perf c2c record returned success but wrote no data file".to_string(),
            ),
            report: C2cReport::default(),
            duration_ms,
            perf_stderr: truncate(&record.stderr, 8 * 1024),
        });
    }

    let report = run_bounded(
        &perf_path,
        &[
            "c2c".into(),
            "report".into(),
            "-i".into(),
            data.display().to_string(),
            "--stdio".into(),
            "--no-source".into(),
            "--show-all".into(),
            "-c".into(),
            "pid,tid,iaddr,dso".into(),
        ],
        Duration::from_secs(30),
        &temp.join("report.out"),
        &temp.join("report.err"),
    )?;
    if report.timed_out || !report.status.map(|s| s.success()).unwrap_or(false) {
        return Ok(C2cCapture {
            availability: unavailable_from(
                availability,
                format!(
                    "perf c2c report failed ({}): {}",
                    describe_status(&report),
                    first_line(&report.stderr)
                        .or_else(|| first_line(&report.stdout))
                        .unwrap_or_else(|| "<no diagnostic output>".to_string())
                ),
            ),
            report: C2cReport::default(),
            duration_ms,
            perf_stderr: truncate(&format!("{}\n{}", record.stderr, report.stderr), 8 * 1024),
        });
    }

    let mut parsed = parse_c2c_report(&report.stdout);
    parsed.hotspots.truncate(MAX_C2C_HOTSPOTS);
    let stderr = truncate(&format!("{}\n{}", record.stderr, report.stderr), 8 * 1024);

    if parsed.summary.total_records == 0 {
        return Ok(C2cCapture {
            availability: C2cAvailability {
                reason: format!(
                    "perf c2c recorded 0 samples for targets={pids} in {duration_sec}s; \
                     no HITM rows can be reported"
                ),
                ..availability.clone()
            },
            report: parsed,
            duration_ms,
            perf_stderr: stderr,
        });
    }
    if !parsed.decoded_memory_samples() {
        return Ok(C2cCapture {
            availability: unavailable_from(
                availability,
                format!(
                    "perf c2c recorded {} samples for targets={} but decoded 0 load/store \
                 operations (unable_to_parse_data_source={}); no HITM rows can be reported",
                    parsed.summary.total_records, pids, parsed.summary.unable_to_parse_data_source
                ),
            ),
            report: parsed,
            duration_ms,
            perf_stderr: stderr,
        });
    }
    if parsed.hotspots.is_empty() {
        return Ok(C2cCapture {
            availability: C2cAvailability {
                reason: format!(
                    "perf c2c decoded {} load and {} store operations for targets={} but \
                     observed no shared-cacheline HITMs (load_local_hitm={}, \
                     load_remote_hitm={}); no false sharing detected in this window",
                    parsed.summary.load_operations,
                    parsed.summary.store_operations,
                    pids,
                    parsed.summary.load_local_hitm,
                    parsed.summary.load_remote_hitm
                ),
                ..availability.clone()
            },
            report: parsed,
            duration_ms,
            perf_stderr: stderr,
        });
    }

    let hotspot_count = parsed.hotspots.len();
    let total_remote: i64 = parsed.hotspots.iter().map(|row| row.remote_hitm).sum();
    let total_local: i64 = parsed.hotspots.iter().map(|row| row.local_hitm).sum();
    Ok(C2cCapture {
        availability: C2cAvailability {
            reason: format!(
                "perf c2c captured {hotspot_count} hotspot rows for targets={pids}: \
                 local_hitm={total_local}, remote_hitm={total_remote}"
            ),
            ..availability.clone()
        },
        report: parsed,
        duration_ms,
        perf_stderr: stderr,
    })
}

/// Stable identity of one access site across repeated captures.
///
/// Thread id is part of the key so a producer and consumer contending on the
/// same line stay separate rows; it is stable for the same process across the
/// short run-to-run window a repeat capture spans.
type HotspotKey = (i64, Option<i64>, Option<i64>, Option<u64>, Option<String>);

fn hotspot_key(row: &C2cHotspotRow) -> HotspotKey {
    (
        row.cacheline,
        row.pid,
        row.tid,
        row.code_addr,
        row.mapping.clone(),
    )
}

/// Merge the reports of several `perf c2c` runs into one capture.
///
/// Rows are summed per [`HotspotKey`], so repeated runs rank the same access
/// sites together instead of overwriting each other.  `loads`/`stores` stay
/// `None` when any contributing row lacked per-site counts, matching the
/// never-guess contract.  Returns `None` for an empty slice.
pub fn merge_c2c_captures(captures: &[C2cCapture]) -> Option<C2cCapture> {
    let first = captures.first()?;
    let mut merged: BTreeMap<HotspotKey, C2cHotspotRow> = BTreeMap::new();
    for capture in captures {
        for row in &capture.report.hotspots {
            match merged.entry(hotspot_key(row)) {
                std::collections::btree_map::Entry::Occupied(mut entry) => {
                    let acc = entry.get_mut();
                    acc.local_hitm = acc.local_hitm.saturating_add(row.local_hitm);
                    acc.remote_hitm = acc.remote_hitm.saturating_add(row.remote_hitm);
                    acc.loads = match (acc.loads, row.loads) {
                        (Some(a), Some(b)) => Some(a.saturating_add(b)),
                        _ => None,
                    };
                    acc.stores = match (acc.stores, row.stores) {
                        (Some(a), Some(b)) => Some(a.saturating_add(b)),
                        _ => None,
                    };
                }
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(row.clone());
                }
            }
        }
    }
    let mut hotspots: Vec<C2cHotspotRow> = merged.into_values().collect();
    hotspots.sort_by(|a, b| {
        b.total_hitm()
            .cmp(&a.total_hitm())
            .then(a.cacheline.cmp(&b.cacheline))
            .then(a.pid.cmp(&b.pid))
            .then(a.code_addr.cmp(&b.code_addr))
    });
    hotspots.truncate(MAX_C2C_HOTSPOTS);

    let summary = C2cReportSummary {
        total_records: captures
            .iter()
            .map(|capture| capture.report.summary.total_records)
            .sum(),
        load_operations: captures
            .iter()
            .map(|capture| capture.report.summary.load_operations)
            .sum(),
        store_operations: captures
            .iter()
            .map(|capture| capture.report.summary.store_operations)
            .sum(),
        load_local_hitm: captures
            .iter()
            .map(|capture| capture.report.summary.load_local_hitm)
            .sum(),
        load_remote_hitm: captures
            .iter()
            .map(|capture| capture.report.summary.load_remote_hitm)
            .sum(),
        load_llc_misses: captures
            .iter()
            .map(|capture| capture.report.summary.load_llc_misses)
            .sum(),
        unable_to_parse_data_source: captures
            .iter()
            .map(|capture| capture.report.summary.unable_to_parse_data_source)
            .sum(),
        events: first.report.summary.events.clone(),
    };

    let mut availability = captures
        .iter()
        .map(|capture| &capture.availability)
        .find(|availability| availability.available)
        .cloned()
        .unwrap_or_else(|| first.availability.clone());
    if captures.len() > 1 {
        let local_hitm: i64 = hotspots.iter().map(|row| row.local_hitm).sum();
        let remote_hitm: i64 = hotspots.iter().map(|row| row.remote_hitm).sum();
        availability.reason = format!(
            "perf c2c repeated {} run(s): {} merged hotspot row(s), local_hitm={}, \
             remote_hitm={}",
            captures.len(),
            hotspots.len(),
            local_hitm,
            remote_hitm
        );
    }

    Some(C2cCapture {
        availability,
        report: C2cReport { summary, hotspots },
        duration_ms: captures.iter().map(|capture| capture.duration_ms).sum(),
        perf_stderr: String::new(),
    })
}

/// Per-run and aggregate statistics for a repeated `perf c2c` capture.
///
/// HITM counts from a single short window are directional.  This summary adds
/// the denominator (HITM per second), the run-to-run spread, and how often each
/// mapping group was actually observed, so a hotspot can be quoted as a stable
/// attribution only when it recurs.  A group is `consistent` when it was seen
/// with at least one HITM in at least half of the completed runs (and in at
/// least two runs, so a single-run capture never claims consistency).
pub fn c2c_repeat_summary(captures: &[C2cCapture], requested: u32, duration_sec: u64) -> Value {
    let completed = captures.len() as u64;

    struct GroupAcc {
        mapping: Option<String>,
        pid: Option<i64>,
        local_hitm: i64,
        remote_hitm: i64,
        offsets: Vec<i64>,
        rows: u64,
        runs_present: u64,
    }

    let mut per_run: Vec<Value> = Vec::with_capacity(captures.len());
    let mut run_rates: Vec<f64> = Vec::with_capacity(captures.len());
    let mut groups: BTreeMap<(Option<String>, Option<i64>), GroupAcc> = BTreeMap::new();
    let mut captured_sec = 0.0_f64;
    let mut wall_sec = 0.0_f64;
    let mut runs_with_hitm = 0_u64;
    let (mut total_local, mut total_remote) = (0_i64, 0_i64);
    let (mut total_loads, mut total_stores) = (0_u64, 0_u64);

    for (index, capture) in captures.iter().enumerate() {
        let local_hitm: i64 = capture
            .report
            .hotspots
            .iter()
            .map(|row| row.local_hitm)
            .sum();
        let remote_hitm: i64 = capture
            .report
            .hotspots
            .iter()
            .map(|row| row.remote_hitm)
            .sum();
        let run_hitm = local_hitm.saturating_add(remote_hitm);
        // The measured record wall time includes `perf` startup/teardown, which
        // can be longer than the sampling window itself; HITM/s is quoted over
        // the requested window, and wall time is kept only for diagnostics.
        let sampling_sec = duration_sec as f64;
        let run_wall_sec = capture.duration_ms / 1000.0;
        let rate = if sampling_sec > 0.0 {
            run_hitm as f64 / sampling_sec
        } else {
            0.0
        };
        captured_sec += sampling_sec;
        wall_sec += run_wall_sec;
        run_rates.push(rate);
        if run_hitm > 0 {
            runs_with_hitm += 1;
        }
        total_local += local_hitm;
        total_remote += remote_hitm;
        total_loads += capture.report.summary.load_operations;
        total_stores += capture.report.summary.store_operations;

        per_run.push(json!({
            "index": index,
            "available": capture.availability.available,
            "reason": capture.availability.reason,
            "sampling_sec": duration_sec,
            "wall_sec": round3(run_wall_sec),
            "hotspot_rows": capture.report.hotspots.len(),
            "local_hitm": local_hitm,
            "remote_hitm": remote_hitm,
            "total_hitm": run_hitm,
            "hitm_per_sec": round3(rate),
            "loads": capture.report.summary.load_operations,
            "stores": capture.report.summary.store_operations,
        }));

        for row in &capture.report.hotspots {
            let group = groups
                .entry((row.mapping.clone(), row.pid))
                .or_insert_with(|| GroupAcc {
                    mapping: row.mapping.clone(),
                    pid: row.pid,
                    local_hitm: 0,
                    remote_hitm: 0,
                    offsets: Vec::new(),
                    rows: 0,
                    runs_present: 0,
                });
            group.local_hitm = group.local_hitm.saturating_add(row.local_hitm);
            group.remote_hitm = group.remote_hitm.saturating_add(row.remote_hitm);
            group.rows += 1;
            if let Some(offset) = row.mapping_offset {
                if !group.offsets.contains(&offset) {
                    group.offsets.push(offset);
                }
            }
        }

        let mut seen: BTreeSet<(Option<String>, Option<i64>)> = BTreeSet::new();
        for row in &capture.report.hotspots {
            if row.total_hitm() > 0 {
                seen.insert((row.mapping.clone(), row.pid));
            }
        }
        for key in seen {
            if let Some(group) = groups.get_mut(&key) {
                group.runs_present += 1;
            }
        }
    }

    let mut group_values: Vec<(i64, Value)> = groups
        .into_values()
        .map(|mut group| {
            group.offsets.sort_unstable();
            group.offsets.dedup();
            let group_hitm = group.local_hitm.saturating_add(group.remote_hitm);
            let presence = if completed > 0 {
                group.runs_present as f64 / completed as f64
            } else {
                0.0
            };
            let value = json!({
                "mapping": group.mapping,
                "mapping_kind": group.mapping.as_deref().map(mapping_kind),
                "pid": group.pid,
                "offsets": group.offsets,
                "rows": group.rows,
                "local_hitm": group.local_hitm,
                "remote_hitm": group.remote_hitm,
                "total_hitm": group_hitm,
                "hitm_per_sec": round3(if captured_sec > 0.0 {
                    group_hitm as f64 / captured_sec
                } else {
                    0.0
                }),
                "runs_present": group.runs_present,
                "runs_total": completed,
                "presence": round3(presence),
                "consistent": completed >= 2
                    && group.runs_present >= 2
                    && group.runs_present.saturating_mul(2) >= completed,
            });
            (group_hitm, value)
        })
        .collect();
    group_values.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.to_string().cmp(&b.1.to_string()))
    });
    let group_values: Vec<Value> = group_values
        .into_iter()
        .take(20)
        .map(|(_, value)| value)
        .collect();

    let total_hitm = total_local.saturating_add(total_remote);
    let mut sorted_rates = run_rates.clone();
    let median_rate = median_f64(&mut sorted_rates).unwrap_or(0.0);
    let min_rate = sorted_rates.first().copied().unwrap_or(0.0);
    let max_rate = sorted_rates.last().copied().unwrap_or(0.0);

    json!({
        "requested": requested,
        "completed": completed,
        "failed": u64::from(requested).saturating_sub(completed),
        "duration_sec_each": duration_sec,
        "captured_sec": round3(captured_sec),
        "wall_sec": round3(wall_sec),
        "runs_with_hitm": runs_with_hitm,
        "per_run": per_run,
        "totals": {
            "local_hitm": total_local,
            "remote_hitm": total_remote,
            "total_hitm": total_hitm,
            "loads": total_loads,
            "stores": total_stores,
            "hitm_per_sec": round3(if captured_sec > 0.0 {
                total_hitm as f64 / captured_sec
            } else {
                0.0
            }),
        },
        "run_rate_stats": {
            "min_per_sec": round3(min_rate),
            "median_per_sec": round3(median_rate),
            "max_per_sec": round3(max_rate),
        },
        "groups": group_values,
    })
}

fn median_f64(values: &mut [f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let middle = values.len() / 2;
    if values.len() % 2 == 0 {
        Some((values[middle - 1] + values[middle]) / 2.0)
    } else {
        Some(values[middle])
    }
}

fn round3(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

fn unavailable_from(base: &C2cAvailability, reason: String) -> C2cAvailability {
    C2cAvailability {
        available: false,
        reason,
        ..base.clone()
    }
}

/// Parse `perf c2c report --stdio` output.
///
/// The caller should use `--no-source -c pid,tid,iaddr,dso` for the richest
/// attribution; the parser also accepts the default coalesce format used by
/// `perf c2c report --stdio` without `-c`.
pub fn parse_c2c_report(report: &str) -> C2cReport {
    let summary = parse_summary(report);
    let cachelines = parse_cacheline_table(report);
    let groups = parse_pareto(report);

    let mut rows = Vec::new();
    let mut grouped: BTreeMap<i64, DetailGroup> = groups
        .into_iter()
        .map(|group| (group.cacheline, group))
        .collect();

    for (cacheline, totals) in &cachelines {
        let group = grouped.remove(cacheline);
        let Some(group) = group else {
            rows.push(C2cHotspotRow {
                cacheline: *cacheline,
                pid: None,
                tid: None,
                symbol: None,
                module: None,
                code_addr: None,
                java_method: None,
                mapping: None,
                mapping_offset: None,
                local_hitm: totals.local_hitm,
                remote_hitm: totals.remote_hitm,
                loads: Some(totals.loads),
                stores: Some(totals.stores),
                source: "perf_c2c_report".to_string(),
            });
            continue;
        };

        let mut details: Vec<Detail> = group
            .details
            .into_iter()
            .filter(|detail| detail.pct_local > 0.0 || detail.pct_remote > 0.0)
            .collect();
        if details.is_empty() {
            rows.push(C2cHotspotRow {
                cacheline: *cacheline,
                pid: None,
                tid: None,
                symbol: None,
                module: None,
                code_addr: None,
                java_method: None,
                mapping: None,
                mapping_offset: None,
                local_hitm: totals.local_hitm,
                remote_hitm: totals.remote_hitm,
                loads: Some(totals.loads),
                stores: Some(totals.stores),
                source: "perf_c2c_report".to_string(),
            });
            continue;
        }

        let exact = group.detail_lines <= 1;
        let local = attribute(
            totals.local_hitm,
            &details.iter().map(|d| d.pct_local).collect::<Vec<_>>(),
        );
        let remote = attribute(
            totals.remote_hitm,
            &details.iter().map(|d| d.pct_remote).collect::<Vec<_>>(),
        );
        // Stable ordering: highest HITM first then pid/tid, so callers see the
        // contended access sites before quiet ones.
        let mut order: Vec<usize> = (0..details.len()).collect();
        order.sort_by(|&a, &b| {
            (remote[b] + local[b])
                .cmp(&(remote[a] + local[a]))
                .then_with(|| details[a].pid.cmp(&details[b].pid))
                .then_with(|| details[a].tid.cmp(&details[b].tid))
        });
        for index in order {
            let detail = &details[index];
            rows.push(C2cHotspotRow {
                cacheline: *cacheline,
                pid: detail.pid,
                tid: detail.tid,
                symbol: detail.symbol.clone(),
                module: detail.module.clone(),
                code_addr: detail.code_addr,
                java_method: None,
                mapping: None,
                mapping_offset: None,
                local_hitm: local[index],
                remote_hitm: remote[index],
                loads: if exact { Some(totals.loads) } else { None },
                stores: if exact { Some(totals.stores) } else { None },
                source: if exact {
                    "perf_c2c_report".to_string()
                } else {
                    "perf_c2c_report:offset_pct".to_string()
                },
            });
        }
        details.clear();
    }

    // Cachelines that only appear in the Pareto table (unusual but possible if
    // `--show-all` is combined with a truncated cacheline table).
    for (cacheline, group) in grouped {
        let mut details: Vec<Detail> = group
            .details
            .into_iter()
            .filter(|detail| detail.pct_local > 0.0 || detail.pct_remote > 0.0)
            .collect();
        if details.is_empty() {
            continue;
        }
        let local = attribute(
            group.local_hitm,
            &details.iter().map(|d| d.pct_local).collect::<Vec<_>>(),
        );
        let remote = attribute(
            group.remote_hitm,
            &details.iter().map(|d| d.pct_remote).collect::<Vec<_>>(),
        );
        for (index, detail) in details.drain(..).enumerate() {
            rows.push(C2cHotspotRow {
                cacheline,
                pid: detail.pid,
                tid: detail.tid,
                symbol: detail.symbol,
                module: detail.module,
                code_addr: detail.code_addr,
                java_method: None,
                mapping: None,
                mapping_offset: None,
                local_hitm: local[index],
                remote_hitm: remote[index],
                loads: None,
                stores: None,
                source: "perf_c2c_report:offset_pct".to_string(),
            });
        }
    }

    // `--show-all` emits placeholder cachelines (e.g. address 0) with zero
    // HITM; they are not contention hotspots and must not become rows.
    rows.retain(|row| row.total_hitm() > 0);
    rows.sort_by(|a, b| {
        b.total_hitm()
            .cmp(&a.total_hitm())
            .then_with(|| a.cacheline.cmp(&b.cacheline))
            .then_with(|| a.pid.cmp(&b.pid))
            .then_with(|| a.tid.cmp(&b.tid))
    });
    C2cReport {
        summary,
        hotspots: rows,
    }
}

fn parse_summary(report: &str) -> C2cReportSummary {
    let mut summary = C2cReportSummary::default();
    for line in report.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        match key.as_str() {
            "total records" => summary.total_records = parse_u64(value).unwrap_or(0),
            "load operations" => summary.load_operations = parse_u64(value).unwrap_or(0),
            "store operations" => summary.store_operations = parse_u64(value).unwrap_or(0),
            "load local hitm" => summary.load_local_hitm = parse_u64(value).unwrap_or(0),
            "load remote hitm" => summary.load_remote_hitm = parse_u64(value).unwrap_or(0),
            "load llc misses" => summary.load_llc_misses = parse_u64(value).unwrap_or(0),
            "unable to parse data source" => {
                summary.unable_to_parse_data_source = parse_u64(value).unwrap_or(0)
            }
            "events" => {
                if !value.is_empty() {
                    summary.events = value.to_string();
                }
            }
            _ => {}
        }
    }
    summary
}

fn parse_cacheline_table(report: &str) -> BTreeMap<i64, CachelineTotals> {
    let mut table = BTreeMap::new();
    let mut in_section = false;
    let mut seen_data = false;
    for line in report.lines() {
        if line.contains("Shared Data Cache Line Table") {
            in_section = true;
            continue;
        }
        if !in_section {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.contains("Distribution Pareto") {
            break;
        }
        if trimmed.starts_with('=') {
            // The section title is followed by a `====` underline before the
            // table header; only a `====` *after* data rows ends the table.
            if seen_data {
                break;
            }
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.len() < 11 || !tokens[1].starts_with("0x") {
            continue;
        }
        let Some(cacheline) = parse_i64_hex(tokens[1]) else {
            continue;
        };
        let Some(totals) = (|| {
            Some(CachelineTotals {
                local_hitm: parse_i64(tokens[6])?,
                remote_hitm: parse_i64(tokens[7])?,
                loads: parse_i64(tokens[9])?,
                stores: parse_i64(tokens[10])?,
            })
        })() else {
            continue;
        };
        table.insert(cacheline, totals);
        seen_data = true;
    }
    table
}

fn parse_pareto(report: &str) -> Vec<DetailGroup> {
    let mut groups: Vec<DetailGroup> = Vec::new();
    let mut in_section = false;
    let mut has_pid_tid = true;
    let mut has_source = false;
    for line in report.lines() {
        if line.contains("Shared Cache Line Distribution Pareto") {
            in_section = true;
            continue;
        }
        if !in_section {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('=') {
            continue;
        }
        if trimmed.starts_with('#') {
            if trimmed.contains("Num") && trimmed.contains("RmtHitm") {
                has_pid_tid = trimmed.contains("Pid") && trimmed.contains("Tid");
                has_source = trimmed.contains("Source:Line");
            }
            continue;
        }
        if trimmed.starts_with("---") {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }
        if tokens.iter().take(5).all(|token| token.ends_with('%')) {
            let Some(group) = groups.last_mut() else {
                continue;
            };
            group.detail_lines += 1;
            if let Some(detail) = parse_detail(&tokens, has_pid_tid, has_source) {
                group.details.push(detail);
            }
            continue;
        }
        // Cacheline aggregate row:
        //   index  RmtHitm  LclHitm  L1Hit  L1Miss  N/A  address
        if tokens.len() >= 7 && tokens[6].starts_with("0x") {
            let Some(cacheline) = parse_i64_hex(tokens[6]) else {
                continue;
            };
            groups.push(DetailGroup {
                cacheline,
                details: Vec::new(),
                detail_lines: 0,
                local_hitm: parse_i64(tokens[2]).unwrap_or(0),
                remote_hitm: parse_i64(tokens[1]).unwrap_or(0),
            });
        }
    }
    groups
}

fn parse_detail(tokens: &[&str], has_pid_tid: bool, has_source: bool) -> Option<Detail> {
    let pct_remote = parse_percent(tokens[0])?;
    let pct_local = parse_percent(tokens[1])?;
    let (pid, tid, symbol_start) = if has_pid_tid {
        if tokens.len() < 17 {
            return None;
        }
        let pid = parse_i64(tokens[8]);
        let tid = tokens[9]
            .split_once(':')
            .and_then(|(tid, _)| parse_i64(tid));
        (pid, tid, 16)
    } else {
        if tokens.len() < 15 {
            return None;
        }
        (None, None, 14)
    };
    if tokens.len() <= symbol_start + 1 {
        return None;
    }
    // The `Code address` column is six columns before Symbol in both the
    // pid/tid and coalesced layouts.
    let code_addr = tokens
        .get(symbol_start.saturating_sub(6))
        .and_then(|token| parse_i64_hex(token))
        .and_then(|addr| u64::try_from(addr).ok());
    // The last column is always Node.  Object comes before Node; with the
    // optional Source:Line column there is one more column in between.  Symbol
    // may itself contain spaces (e.g. "[.] worker"), so join the span.
    let module_index = if has_source {
        tokens.len().checked_sub(3)?
    } else {
        tokens.len().checked_sub(2)?
    };
    if module_index < symbol_start {
        return None;
    }
    let symbol = tokens[symbol_start..module_index].join(" ");
    let symbol = (!symbol.is_empty() && symbol != "[.]").then_some(symbol);
    let module = tokens[module_index].to_string();
    let module = (!module.is_empty() && module != "[.]").then_some(module);
    Some(Detail {
        pct_remote,
        pct_local,
        pid,
        tid,
        code_addr,
        symbol,
        module,
    })
}

fn parse_cpu_vendor(cpuinfo: &str) -> String {
    for line in cpuinfo.lines() {
        if let Some((key, value)) = line.split_once(':') {
            if key.trim() == "vendor_id" {
                return match value.trim() {
                    "GenuineIntel" => "intel".to_string(),
                    "AuthenticAMD" => "amd".to_string(),
                    other => other.to_ascii_lowercase(),
                };
            }
            if key.trim() == "CPU implementer" {
                return "arm".to_string();
            }
        }
    }
    "other".to_string()
}

fn detect_virtualization() -> String {
    if let Ok(output) = Command::new("systemd-detect-virt").arg("--vm").output() {
        if output.status.success() {
            let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !value.is_empty() && value != "none" {
                return value;
            }
        }
    }
    if let Ok(output) = Command::new("systemd-detect-virt").output() {
        if output.status.success() {
            let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !value.is_empty() && value != "none" {
                return value;
            }
        }
    }
    let cpuinfo = read_proc_cpuinfo();
    if cpuinfo.lines().any(|line| line.contains(" hypervisor")) {
        return "hypervisor".to_string();
    }
    if let Ok(value) = fs::read_to_string("/sys/hypervisor/type") {
        let value = value.trim();
        if !value.is_empty() {
            return value.to_string();
        }
    }
    "none".to_string()
}

fn read_proc_cpuinfo() -> String {
    fs::read_to_string("/proc/cpuinfo").unwrap_or_default()
}

fn read_i32(path: &str) -> Option<i32> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn find_perf() -> Option<PathBuf> {
    if let Some(path) = env::var_os("JPROF_PERF") {
        return Some(PathBuf::from(path));
    }
    let paths = env::var_os("PATH")?;
    for dir in env::split_paths(&paths) {
        let candidate = dir.join("perf");
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata()
        .map(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

fn create_temp_dir() -> Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let base = env::var_os("JPROF_C2C_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(env::temp_dir);
    fs::create_dir_all(&base)
        .with_context(|| format!("creating c2c temp base {}", base.display()))?;
    let unique = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = base.join(format!(
        "jprof-c2c-{}-{}-{unique}",
        std::process::id(),
        mono_now_ns()
    ));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .with_context(|| format!("creating c2c temp directory {}", path.display()))?;
    Ok(path)
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug)]
struct BoundedCommand {
    status: Option<ExitStatus>,
    timed_out: bool,
    stdout: String,
    stderr: String,
}

fn run_bounded(
    program: &Path,
    args: &[String],
    timeout: Duration,
    stdout_path: &Path,
    stderr_path: &Path,
) -> Result<BoundedCommand> {
    use std::os::unix::process::CommandExt;
    let stdout = fs::File::create(stdout_path)
        .with_context(|| format!("creating {}", stdout_path.display()))?;
    let stderr = fs::File::create(stderr_path)
        .with_context(|| format!("creating {}", stderr_path.display()))?;
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));
    // A dedicated process group lets a timeout kill perf and any workload it
    // forked (`perf record -- sleep ...`) in one operation.
    // SAFETY: setpgid is async-signal-safe and only uses the child pid.
    unsafe {
        command.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command
        .spawn()
        .with_context(|| format!("spawning {}", program.display()))?;
    let group = child.id() as i32;
    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait()? {
            Some(status) => break Some(status),
            None if Instant::now() >= deadline => {
                timed_out = true;
                // SAFETY: negative pid targets the process group created above.
                unsafe {
                    libc::kill(-group, libc::SIGKILL);
                }
                let _ = child.wait();
                break None;
            }
            None => std::thread::sleep(Duration::from_millis(10)),
        }
    };
    Ok(BoundedCommand {
        status,
        timed_out,
        stdout: read_text(stdout_path),
        stderr: read_text(stderr_path),
    })
}

fn read_text(path: &Path) -> String {
    let Ok(file) = fs::File::open(path) else {
        return String::new();
    };
    let mut text = String::new();
    let _ = file.take(16 * 1024 * 1024).read_to_string(&mut text);
    text
}

fn describe_status(command: &BoundedCommand) -> String {
    if command.timed_out {
        return "timed out".to_string();
    }
    match command.status {
        Some(status) => match status.code() {
            Some(code) => format!("exit {code}"),
            None => "killed by signal".to_string(),
        },
        None => "no status".to_string(),
    }
}

fn first_line(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(|line| truncate(line, 400))
}

fn truncate(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...[truncated]", &text[..end])
}

fn parse_u64(value: &str) -> Option<u64> {
    let value = value.trim().replace(',', "");
    value.parse().ok()
}

fn parse_i64(value: &str) -> Option<i64> {
    let value = value.trim().replace(',', "");
    value.parse().ok()
}

fn parse_percent(value: &str) -> Option<f64> {
    value.trim().strip_suffix('%')?.trim().parse::<f64>().ok()
}

fn parse_i64_hex(value: &str) -> Option<i64> {
    let value = value.trim().trim_end_matches(',');
    let digits = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    if value.starts_with("0x") || value.starts_with("0X") {
        i64::from_str_radix(digits, 16).ok()
    } else {
        digits.parse().ok()
    }
}

/// Apportion `total` over `weights` with the largest-remainder method.
///
/// When the weights are Pareto percentages summing to 100 the result is the
/// rounded share; when a zero-HITM detail was filtered out the weights are
/// normalised to the cacheline total so rows still sum exactly to the report.
fn attribute(total: i64, weights: &[f64]) -> Vec<i64> {
    if weights.is_empty() {
        return Vec::new();
    }
    if total <= 0 {
        return vec![0; weights.len()];
    }
    let sum: f64 = weights.iter().map(|weight| weight.max(0.0)).sum();
    if sum <= 0.0 {
        return vec![0; weights.len()];
    }
    let scale = total as f64 / sum;
    let raw: Vec<f64> = weights
        .iter()
        .map(|weight| weight.max(0.0) * scale)
        .collect();
    let mut counts: Vec<i64> = raw.iter().map(|value| value.floor() as i64).collect();
    let assigned: i64 = counts.iter().sum();
    let mut remainder = total - assigned;
    if remainder > 0 {
        let mut order: Vec<usize> = (0..raw.len()).collect();
        order.sort_by(|&a, &b| {
            let fa = raw[a] - raw[a].floor();
            let fb = raw[b] - raw[b].floor();
            fb.partial_cmp(&fa)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.cmp(&b))
        });
        let mut index = 0;
        while remainder > 0 {
            counts[order[index % order.len()]] += 1;
            remainder -= 1;
            index += 1;
        }
    }
    counts
}

/// Insert hotspot rows without deleting existing rows.
pub fn insert_c2c_hotspots(
    conn: &mut Connection,
    session_id: &str,
    rows: &[C2cHotspotRow],
) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let tx = conn
        .transaction()
        .context("starting c2c_hotspots transaction")?;
    insert_rows(&tx, session_id, rows)?;
    tx.commit().context("committing c2c_hotspots")?;
    Ok(())
}

/// Replace all hotspot rows for a session (a re-capture supersedes old rows).
pub fn replace_c2c_hotspots(
    conn: &mut Connection,
    session_id: &str,
    rows: &[C2cHotspotRow],
) -> Result<()> {
    let tx = conn
        .transaction()
        .context("starting c2c_hotspots replacement transaction")?;
    tx.execute(
        "DELETE FROM c2c_hotspots WHERE session_id = ?1",
        params![session_id],
    )
    .with_context(|| format!("deleting old c2c hotspots for {session_id}"))?;
    insert_rows(&tx, session_id, rows)?;
    tx.commit().context("committing c2c_hotspots replacement")?;
    Ok(())
}

fn insert_rows(conn: &Connection, session_id: &str, rows: &[C2cHotspotRow]) -> Result<()> {
    let mut stmt = conn
        .prepare_cached(
            "INSERT INTO c2c_hotspots
                 (session_id, cacheline, pid, tid, symbol, module, code_addr, java_method,
                  local_hitm, remote_hitm, loads, stores, source, mapping, mapping_offset)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        )
        .context("preparing c2c_hotspots insert")?;
    for row in rows {
        stmt.execute(params![
            session_id,
            row.cacheline,
            row.pid,
            row.tid,
            row.symbol,
            row.module,
            row.code_addr.map(|addr| addr as i64),
            row.java_method,
            row.local_hitm,
            row.remote_hitm,
            row.loads,
            row.stores,
            row.source,
            row.mapping,
            row.mapping_offset,
        ])
        .with_context(|| format!("inserting c2c hotspot 0x{:x}", row.cacheline))?;
    }
    Ok(())
}

/// Load hotspot rows, largest combined HITM first.
pub fn load_c2c_hotspots(
    conn: &Connection,
    session_id: &str,
    limit: u32,
) -> Result<Vec<C2cHotspotRow>> {
    if limit == 0 {
        bail!("limit must be at least 1");
    }
    let mut stmt = conn
        .prepare(
            "SELECT cacheline, pid, tid, symbol, module, code_addr, java_method,
                    local_hitm, remote_hitm, loads, stores, source, mapping, mapping_offset
             FROM c2c_hotspots
             WHERE session_id = ?1
             ORDER BY (local_hitm + remote_hitm) DESC, cacheline ASC, pid ASC, tid ASC
             LIMIT ?2",
        )
        .with_context(|| format!("preparing c2c_hotspots query for {session_id}"))?;
    let rows = stmt
        .query_map(params![session_id, limit], |row| {
            Ok(C2cHotspotRow {
                cacheline: row.get(0)?,
                pid: row.get(1)?,
                tid: row.get(2)?,
                symbol: row.get(3)?,
                module: row.get(4)?,
                code_addr: row
                    .get::<_, Option<i64>>(5)?
                    .and_then(|addr| u64::try_from(addr).ok()),
                java_method: row.get(6)?,
                local_hitm: row.get(7)?,
                remote_hitm: row.get(8)?,
                loads: row.get(9)?,
                stores: row.get(10)?,
                source: row.get(11)?,
                mapping: row.get(12)?,
                mapping_offset: row.get(13)?,
            })
        })
        .with_context(|| format!("querying c2c_hotspots for {session_id}"))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("reading c2c_hotspots rows")?;
    Ok(rows)
}

/// Read the `c2c` object stored in `sessions.config_json`.
pub fn c2c_config_json(conn: &Connection, session_id: &str) -> Result<Option<Value>> {
    let config_json: Option<String> = conn
        .query_row(
            "SELECT config_json FROM sessions WHERE id = ?1",
            params![session_id],
            |row| row.get(0),
        )
        .optional()
        .with_context(|| format!("loading c2c config for {session_id}"))?;
    let Some(config_json) = config_json else {
        bail!("session {session_id} not found");
    };
    let value: Value = serde_json::from_str(&config_json).unwrap_or(Value::Null);
    Ok(value.get("c2c").cloned())
}

/// Merge a `c2c` object into `sessions.config_json` without disturbing other
/// keys (probe configuration, io_uring counters, ...).
pub fn update_session_c2c_config(conn: &Connection, session_id: &str, c2c: &Value) -> Result<()> {
    let config_json: String = conn
        .query_row(
            "SELECT config_json FROM sessions WHERE id = ?1",
            params![session_id],
            |row| row.get(0),
        )
        .optional()
        .with_context(|| format!("loading config_json for {session_id}"))?
        .ok_or_else(|| anyhow::anyhow!("session {session_id} not found"))?;
    let mut value: Value =
        serde_json::from_str(&config_json).unwrap_or_else(|_| serde_json::json!({}));
    if !value.is_object() {
        value = serde_json::json!({});
    }
    if let Value::Object(ref mut map) = value {
        map.insert("c2c".to_string(), c2c.clone());
    }
    let changed = conn
        .execute(
            "UPDATE sessions SET config_json = ?1 WHERE id = ?2",
            params![value.to_string(), session_id],
        )
        .with_context(|| format!("updating c2c config for {session_id}"))?;
    if changed == 0 {
        bail!("session {session_id} not found");
    }
    Ok(())
}

/// Target PIDs stored in `sessions.config_json`, falling back to `sessions.pid`.
pub fn session_target_pids(config_json: &str, pid: i64) -> Vec<u32> {
    let value: Value = serde_json::from_str(config_json).unwrap_or(Value::Null);
    let mut pids: Vec<u32> = value
        .get("target_pids")
        .and_then(Value::as_array)
        .map(|pids| {
            pids.iter()
                .filter_map(Value::as_u64)
                .filter_map(|pid| u32::try_from(pid).ok())
                .collect()
        })
        .unwrap_or_default();
    if pids.is_empty() {
        if let Ok(pid) = u32::try_from(pid) {
            pids.push(pid);
        }
    }
    pids
}

/// JSON object persisted in `sessions.config_json.c2c` for one attempt.
pub fn c2c_config_value(
    availability: &C2cAvailability,
    capture: Option<&C2cCapture>,
    duration_sec: u64,
    target_pids: &[u32],
    trigger: &str,
) -> Value {
    serde_json::json!({
        "available": availability.available,
        "reason": availability.reason,
        "vendor": availability.vendor,
        "virtualization": availability.virtualization,
        "perf_path": availability.perf_path,
        "perf_event_paranoid": availability.perf_event_paranoid,
        "events": availability.events,
        "probe_total_records": availability.probe_total_records,
        "probe_load_operations": availability.probe_load_operations,
        "probe_unable_to_parse_data_source": availability.probe_unable_to_parse_data_source,
        "duration_sec": duration_sec,
        "target_pids": target_pids,
        "trigger": trigger,
        "captured_at_mono_ns": mono_now_ns(),
        "hotspot_count": capture.map(|capture| capture.hotspot_count()).unwrap_or(0),
        "java_methods_mapped": capture
            .map(|capture| {
                capture
                    .report
                    .hotspots
                    .iter()
                    .filter(|row| row.java_method.is_some())
                    .count()
            })
            .unwrap_or(0),
        "mappings_resolved": capture
            .map(|capture| {
                capture
                    .report
                    .hotspots
                    .iter()
                    .filter(|row| row.mapping.is_some())
                    .count()
            })
            .unwrap_or(0),
        "load_operations": capture.map(|capture| capture.report.summary.load_operations),
        "store_operations": capture.map(|capture| capture.report.summary.store_operations),
        "load_local_hitm": capture.map(|capture| capture.report.summary.load_local_hitm),
        "load_remote_hitm": capture.map(|capture| capture.report.summary.load_remote_hitm),
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn proc_maps_resolve_file_and_anonymous_offsets() {
        let maps = parse_proc_maps(
            r#"7f0000000000-7f0000001000 rw-s 00000000 00:01 42 /dev/shm/ring
7f0000001000-7f0000002000 rw-p 00000000 00:00 0 [heap]
7f0000003000-7f0000004000 r-xp 00001000 08:01 7 /tmp/libfoo.so (deleted)
"#,
        );
        assert_eq!(maps.len(), 3);
        assert_eq!(maps[0].path, "/dev/shm/ring");
        assert_eq!(maps[0].file_offset, 0);
        assert_eq!(maps[2].path, "/tmp/libfoo.so (deleted)");
        assert_eq!(maps[2].file_offset, 0x1000);
    }

    use super::*;
    use crate::db::init_schema;
    use crate::env::EnvSnapshot;
    use crate::session::create_session;
    use serde_json::json;

    const FIXTURE: &str = include_str!("../tests/fixtures/perf-c2c-amd-report.txt");

    fn env() -> EnvSnapshot {
        EnvSnapshot {
            kernel_release: "test".into(),
            cpu_topology_json: "{}".into(),
            block_devices_json: "[]".into(),
            cgroup_limits_json: "{}".into(),
            jvm_flags_text: "-XX:+UseG1GC".into(),
        }
    }

    #[test]
    fn parses_real_perf_c2c_report_fixture() {
        let report = parse_c2c_report(FIXTURE);
        assert_eq!(report.summary.total_records, 24_076);
        assert_eq!(report.summary.load_operations, 8_008);
        assert_eq!(report.summary.store_operations, 10);
        assert_eq!(report.summary.load_local_hitm, 1_511);
        assert_eq!(report.summary.load_remote_hitm, 1_511);
        assert_eq!(report.summary.load_llc_misses, 1_511);
        assert_eq!(report.summary.unable_to_parse_data_source, 16_058);
        assert_eq!(report.summary.events, "ibs_op//");
        assert!(report.decoded_memory_samples());

        assert_eq!(report.hotspots.len(), 2);
        let total_local: i64 = report.hotspots.iter().map(|row| row.local_hitm).sum();
        let total_remote: i64 = report.hotspots.iter().map(|row| row.remote_hitm).sum();
        // The Pareto percentages are apportioned back onto the exact cacheline
        // totals, so the rows sum to the report and lose no HITM counts.
        assert_eq!(total_local, 1_511);
        assert_eq!(total_remote, 1_511);
        let first = &report.hotspots[0];
        assert_eq!(first.cacheline, 0x403040);
        assert_eq!(first.symbol.as_deref(), Some("[.] worker"));
        assert_eq!(first.module.as_deref(), Some("fsbench"));
        assert_eq!(first.code_addr, Some(0x401280));
        assert_eq!(first.java_method, None);
        assert_eq!(first.source, "perf_c2c_report:offset_pct");
        assert_eq!(first.loads, None);
        assert_eq!(first.stores, None);
        let pids: Vec<Option<i64>> = report.hotspots.iter().map(|row| row.pid).collect();
        assert_eq!(pids, vec![Some(12), Some(12)]);
        let tids: Vec<Option<i64>> = report.hotspots.iter().map(|row| row.tid).collect();
        assert_eq!(tids, vec![Some(14), Some(15)]);
        assert_eq!(report.hotspots[0].local_hitm, 762);
        assert_eq!(report.hotspots[0].remote_hitm, 762);
        assert_eq!(report.hotspots[1].local_hitm, 749);
        assert_eq!(report.hotspots[1].remote_hitm, 749);
    }

    #[test]
    fn parses_default_coalesce_report_without_pid_or_tid() {
        let report = "\
  Total records                     :         40
  Load Operations                   :         20
  Load Local HITM                   :          7
  Load Remote HITM                  :          5
  Store Operations                  :          3
  Unable to parse data source       :          1
  Events                            : cpu/mem-loads,ldlat=30/P
=================================================
           Shared Data Cache Line Table
=================================================
#
# Index             Address  Node  PA cnt     Hitm    Total  LclHitm  RmtHitm  records    Loads   Stores    L1Hit   L1Miss      N/A       FB       L1       L2    LclHit  LclHitm    RmtHit  RmtHitm       Lcl       Rmt
# .....  ..................  ....  ......  .......  .......  .......  .......  .......  .......  .......  .......  .......  .......  .......  .......  .......  ........  .......  ........  .......  ........  ........
      0           0x7f0000     0       4  100.00%       12        7        5        40       20        3        3        0        0        0       10        0         0        7         0        5         0         0

=================================================
      Shared Cache Line Distribution Pareto
=================================================
#
#   Num  RmtHitm  LclHitm   L1 Hit  L1 Miss      N/A              Offset  Node  PA cnt        Code address  rmt hitm  lcl hitm      load  records       cnt      Symbol   Object  Node
# .....  .......  .......  .......  .......  .......  ..................  ....  ......  ..................  ........  ........  ........  .......  ........  ..........  .......  ...........  ....
  ----------------------------------------------------------------------
      0        5        7        3        0        0            0x7f0000
  ----------------------------------------------------------------------
        100.00%   100.00%    0.00%    0.00%    0.00%                0x40     0       1            0x401280       496         0         0      40         1  [.] worker  fsbench   0
";
        let parsed = parse_c2c_report(report);
        assert_eq!(parsed.summary.events, "cpu/mem-loads,ldlat=30/P");
        assert_eq!(parsed.hotspots.len(), 1);
        let row = &parsed.hotspots[0];
        assert_eq!(row.cacheline, 0x7f0000);
        assert_eq!(row.pid, None);
        assert_eq!(row.tid, None);
        assert_eq!(row.local_hitm, 7);
        assert_eq!(row.remote_hitm, 5);
        // Single-site cacheline: per-site loads/stores are exact.
        assert_eq!(row.loads, Some(20));
        assert_eq!(row.stores, Some(3));
        assert_eq!(row.symbol.as_deref(), Some("[.] worker"));
        assert_eq!(row.module.as_deref(), Some("fsbench"));
        assert_eq!(row.code_addr, Some(0x401280));
    }

    #[test]
    fn empty_or_unavailable_report_has_no_rows() {
        let report = "\
=================================================
            Trace Event Information
=================================================
  Total records                     :          0
  Load Operations                   :          0
  Store Operations                  :          0
  Load Local HITM                   :          0
  Load Remote HITM                  :          0
  Unable to parse data source       :          0
  Events                            : ibs_op//
";
        let parsed = parse_c2c_report(report);
        assert_eq!(parsed.summary.total_records, 0);
        assert_eq!(parsed.summary.events, "ibs_op//");
        assert!(parsed.hotspots.is_empty());
        assert!(!parsed.decoded_memory_samples());
    }

    #[test]
    fn parses_optional_source_column_without_confusing_module() {
        let report = "\
  Total records                     :          5
  Load Operations                   :          5
  Load Local HITM                   :          2
  Load Remote HITM                  :          1
  Store Operations                  :          0
=================================================
           Shared Data Cache Line Table
=================================================
#
# Index             Address  Node  PA cnt     Hitm    Total  LclHitm  RmtHitm  records    Loads   Stores    L1Hit   L1Miss      N/A       FB       L1       L2    LclHit  LclHitm    RmtHit  RmtHitm       Lcl       Rmt
# .....  ..................  ....  ......  .......  .......  .......  .......  .......  .......  .......  .......  .......  .......  .......  .......  .......  ........  .......  ........  .......  ........  ........
      0           0x500000     0       1  100.00%        3        2        1         5        5        0        0        0        0        0        0        0         0        2         0        1         0         0

=================================================
      Shared Cache Line Distribution Pareto
=================================================
#
#   Num  RmtHitm  LclHitm   L1 Hit  L1 Miss      N/A              Offset  Node  PA cnt      Pid              Tid        Code address  rmt hitm  lcl hitm      load  records       cnt      Symbol   Object  Source:Line  Node
# .....  .......  .......  .......  .......  .......  ..................  ....  ......  .......  ...............  ..................  ........  ........  ........  .......  ........  ..........  .......  ...........  ....
  ----------------------------------------------------------------------
      0        1        2        0        0        0            0x500000
  ----------------------------------------------------------------------
        100.00%   100.00%    0.00%    0.00%    0.00%                0x10     0       1       77       78:worker            0x401280       496         0         0       5         1  [.] worker  bench  worker+112   0
";
        let parsed = parse_c2c_report(report);
        assert_eq!(parsed.hotspots.len(), 1);
        let row = &parsed.hotspots[0];
        assert_eq!(row.symbol.as_deref(), Some("[.] worker"));
        assert_eq!(row.module.as_deref(), Some("bench"));
        assert_eq!(row.pid, Some(77));
        assert_eq!(row.tid, Some(78));
    }

    #[test]
    fn attributes_multi_site_cacheline_exactly() {
        let counts = attribute(1_511, &[50.43, 49.57]);
        assert_eq!(counts.iter().sum::<i64>(), 1_511);
        assert_eq!(counts, vec![762, 749]);
        let counts = attribute(7, &[0.0, 0.0, 0.0]);
        assert_eq!(counts, vec![0, 0, 0]);
        let counts = attribute(0, &[100.0, 0.0]);
        assert_eq!(counts, vec![0, 0]);
    }

    #[test]
    fn vendor_and_virtualization_parsing() {
        assert_eq!(
            parse_cpu_vendor("vendor_id\t: GenuineIntel\nmodel name: x"),
            "intel"
        );
        assert_eq!(
            parse_cpu_vendor("vendor_id\t: AuthenticAMD\nmodel name: x"),
            "amd"
        );
        assert_eq!(parse_cpu_vendor("CPU implementer\t: 0x41"), "arm");
        assert_eq!(parse_cpu_vendor("nothing here"), "other");
    }

    #[test]
    fn availability_fake_perf_failure_is_structured() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "jprof-c2c-test-{}-{}-{}",
            std::process::id(),
            mono_now_ns(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let perf = dir.join("perf");
        std::fs::write(
            &perf,
            "#!/bin/sh\necho 'failed: event not supported' >&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&perf, std::fs::Permissions::from_mode(0o755)).unwrap();
        let availability = detect_c2c_with(Some(&perf));
        assert!(!availability.available);
        assert!(availability.reason.contains("perf c2c record -e list"));
        assert!(availability.reason.contains("event not supported"));
        assert_eq!(
            availability.perf_path.as_deref(),
            Some(perf.to_str().unwrap())
        );
        assert!(!availability.vendor.is_empty());
        assert!(!availability.virtualization.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn availability_fake_perf_success_reports_events() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "jprof-c2c-test-{}-{}-{}",
            std::process::id(),
            mono_now_ns(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let perf = dir.join("perf");
        std::fs::write(
            &perf,
            r#"#!/bin/sh
if [ "$1" = "c2c" ] && [ "$2" = "record" ] && [ "$3" = "-e" ]; then
  echo "mem-ldst     : available"
  exit 0
fi
if [ "$1" = "c2c" ] && [ "$2" = "record" ]; then
  out=""
  while [ $# -gt 0 ]; do
    if [ "$1" = "-o" ]; then out=$2; fi
    shift
  done
  printf 'fake perf data' > "$out"
  exit 0
fi
if [ "$1" = "c2c" ] && [ "$2" = "report" ]; then
  cat <<'EOF'
  Total records                     :         40
  Load Operations                   :         20
  Store Operations                  :          3
  Load Local HITM                   :          7
  Load Remote HITM                  :          5
  Unable to parse data source       :          1
  Events                            : ibs_op//
EOF
  exit 0
fi
exit 1
"#,
        )
        .unwrap();
        std::fs::set_permissions(&perf, std::fs::Permissions::from_mode(0o755)).unwrap();
        let availability = detect_c2c_with(Some(&perf));
        assert!(
            availability.available,
            "fake perf should be available: {}",
            availability.reason
        );
        assert_eq!(availability.events.as_deref(), Some("ibs_op//"));
        assert_eq!(availability.probe_load_operations, 20);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sql_persistence_and_read_back_order() {
        let mut conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        let session = create_session(
            &mut conn,
            4242,
            Some("c2c-test"),
            &json!({"command": "c2c"}),
            &env(),
        )
        .unwrap();
        let rows = vec![
            C2cHotspotRow {
                cacheline: 0x1000,
                pid: Some(10),
                tid: Some(11),
                symbol: Some("worker".into()),
                module: Some("bench".into()),
                code_addr: Some(0x401280),
                java_method: Some("pkg.Worker.run(Worker.java:42)".into()),
                local_hitm: 5,
                remote_hitm: 1,
                loads: Some(100),
                stores: Some(2),
                source: "perf_c2c_report".into(),
                mapping: Some("/dev/shm/test.ring".into()),
                mapping_offset: Some(0x180),
            },
            C2cHotspotRow {
                cacheline: 0x2000,
                pid: Some(12),
                tid: Some(13),
                symbol: Some("other".into()),
                module: Some("bench".into()),
                code_addr: None,
                java_method: None,
                local_hitm: 50,
                remote_hitm: 60,
                loads: None,
                stores: None,
                source: "perf_c2c_report:offset_pct".into(),
                mapping: None,
                mapping_offset: None,
            },
        ];
        insert_c2c_hotspots(&mut conn, &session.id, &rows).unwrap();
        let loaded = load_c2c_hotspots(&conn, &session.id, 10).unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(
            loaded
                .iter()
                .find(|row| row.cacheline == 0x1000)
                .and_then(|row| row.mapping.as_deref()),
            Some("/dev/shm/test.ring")
        );
        assert_eq!(
            loaded
                .iter()
                .find(|row| row.cacheline == 0x1000)
                .and_then(|row| row.mapping_offset),
            Some(0x180)
        );
        assert_eq!(loaded[0].cacheline, 0x2000);
        assert_eq!(loaded[0].local_hitm, 50);
        assert_eq!(loaded[0].remote_hitm, 60);
        assert_eq!(loaded[0].loads, None);
        assert_eq!(loaded[0].java_method, None);
        assert_eq!(loaded[1].cacheline, 0x1000);
        assert_eq!(loaded[1].loads, Some(100));
        assert_eq!(loaded[1].code_addr, Some(0x401280));
        assert_eq!(
            loaded[1].java_method.as_deref(),
            Some("pkg.Worker.run(Worker.java:42)")
        );

        replace_c2c_hotspots(&mut conn, &session.id, &rows[..1]).unwrap();
        let loaded = load_c2c_hotspots(&conn, &session.id, 10).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].cacheline, 0x1000);
    }

    #[test]
    fn config_json_merge_preserves_existing_keys() {
        let mut conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        let session = create_session(
            &mut conn,
            7,
            None,
            &json!({"command": "capture_window", "io_uring_summary": {"x": 1}}),
            &env(),
        )
        .unwrap();
        update_session_c2c_config(
            &conn,
            &session.id,
            &json!({"available": false, "reason": "r"}),
        )
        .unwrap();
        let config = c2c_config_json(&conn, &session.id).unwrap().unwrap();
        assert_eq!(config["available"], false);
        assert_eq!(config["reason"], "r");
        let raw: String = conn
            .query_row(
                "SELECT config_json FROM sessions WHERE id = ?1",
                params![session.id],
                |row| row.get(0),
            )
            .unwrap();
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed["io_uring_summary"]["x"], 1);
        assert_eq!(parsed["command"], "capture_window");
    }

    #[test]
    fn session_target_pids_falls_back_to_primary_pid() {
        assert_eq!(session_target_pids("{}", 42), vec![42]);
        assert_eq!(
            session_target_pids(r#"{"target_pids":[7,9]}"#, 42),
            vec![7, 9]
        );
        assert_eq!(session_target_pids("not json", 42), vec![42]);
    }

    #[test]
    fn availability_capture_short_circuits_when_unavailable() {
        let availability = C2cAvailability::unavailable("no PMU on this VM".into());
        let capture = capture_c2c(&availability, &[42], 3).unwrap();
        assert!(!capture.availability.available);
        assert_eq!(capture.availability.reason, "no PMU on this VM");
        assert!(capture.report.hotspots.is_empty());
        assert!(capture_c2c(&availability, &[42], 0).is_err());
    }
}

#[cfg(test)]
mod mapping_group_tests {
    use super::*;

    fn row(
        cacheline: i64,
        mapping: Option<&str>,
        offset: Option<i64>,
        local: i64,
        remote: i64,
        method: Option<&str>,
    ) -> C2cHotspotRow {
        C2cHotspotRow {
            cacheline,
            pid: Some(42),
            tid: Some(7),
            symbol: Some("[JIT]".into()),
            module: None,
            code_addr: Some(0x401000),
            java_method: method.map(ToOwned::to_owned),
            local_hitm: local,
            remote_hitm: remote,
            loads: Some(10),
            stores: Some(2),
            source: "perf-c2c".into(),
            mapping: mapping.map(ToOwned::to_owned),
            mapping_offset: offset,
        }
    }

    #[test]
    fn groups_rows_by_mapping_and_keeps_offsets_without_java() {
        let rows = vec![
            row(0x7f00180, Some("/dev/shm/ring"), Some(0x180), 2, 3, None),
            row(0x7f001c0, Some("/dev/shm/ring"), Some(0x1c0), 1, 4, None),
            row(0x7f10000, Some("[heap]"), Some(0x100), 0, 1, None),
            row(0xdead000, None, None, 0, 0, None),
        ];
        let groups = c2c_mapping_groups(&rows, 10);
        let groups = groups["groups"].as_array().unwrap();
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[0]["mapping"], "/dev/shm/ring");
        assert_eq!(groups[0]["mapping_kind"], "shared_memory");
        assert_eq!(groups[0]["remote_hitm"], 7);
        assert_eq!(groups[0]["total_hitm"], 10);
        assert_eq!(groups[0]["offsets"], serde_json::json!(["0x180", "0x1c0"]));
        assert_eq!(groups[1]["mapping"], "[heap]");
        assert_eq!(groups[1]["mapping_kind"], "anonymous");
        assert_eq!(groups[2]["mapping"], serde_json::Value::Null);
        assert_eq!(groups[2]["mapping_kind"], serde_json::Value::Null);
        assert_eq!(groups[0]["java_methods"], serde_json::json!([]));
    }

    #[test]
    fn group_limit_and_kind_classification_are_explicit() {
        let rows: Vec<C2cHotspotRow> = (0..25)
            .map(|index| {
                row(
                    index,
                    Some(if index % 2 == 0 {
                        "/dev/shm/ring"
                    } else {
                        "/lib/libfoo.so"
                    }),
                    Some(index),
                    index,
                    0,
                    None,
                )
            })
            .collect();
        let groups = c2c_mapping_groups(&rows, 1);
        assert_eq!(groups["groups"].as_array().unwrap().len(), 1);
        assert_eq!(groups["truncated"], true);
        assert_eq!(mapping_kind("/dev/shm/ring"), "shared_memory");
        assert_eq!(mapping_kind("/lib/libfoo.so"), "native_library");
        assert_eq!(mapping_kind("[heap]"), "anonymous");
    }
}

#[cfg(test)]
mod repeat_c2c_tests {
    use super::*;

    fn row(cacheline: i64, mapping: &str, offset: i64, local: i64, remote: i64) -> C2cHotspotRow {
        C2cHotspotRow {
            cacheline,
            pid: Some(42),
            tid: Some(7),
            symbol: Some("[JIT]".into()),
            module: None,
            code_addr: Some(0x401000),
            java_method: None,
            local_hitm: local,
            remote_hitm: remote,
            loads: Some(10),
            stores: Some(2),
            source: "perf-c2c".into(),
            mapping: Some(mapping.to_string()),
            mapping_offset: Some(offset),
        }
    }

    fn capture(duration_ms: f64, hotspots: Vec<C2cHotspotRow>) -> C2cCapture {
        C2cCapture {
            availability: C2cAvailability {
                available: true,
                reason: "test capture".into(),
                ..C2cAvailability::unavailable("test".into())
            },
            report: C2cReport {
                summary: C2cReportSummary {
                    load_operations: 100,
                    store_operations: 10,
                    ..C2cReportSummary::default()
                },
                hotspots,
            },
            duration_ms,
            perf_stderr: String::new(),
        }
    }

    #[test]
    fn merge_sums_sites_and_never_guesses_partial_counts() {
        let mut second_run_row = row(0x100, "/dev/shm/ring", 0x100, 2, 1);
        second_run_row.loads = None;
        let captures = vec![
            capture(
                1000.0,
                vec![
                    row(0x100, "/dev/shm/ring", 0x100, 1, 2),
                    row(0x200, "/dev/shm/ring", 0x200, 0, 1),
                ],
            ),
            capture(
                1000.0,
                vec![second_run_row, row(0x300, "/dev/shm/ring", 0x300, 5, 5)],
            ),
        ];
        let merged = merge_c2c_captures(&captures).expect("merged");
        assert_eq!(merged.report.hotspots.len(), 3);
        // Sorted by combined HITM: 0x300 (10), 0x100 (6), 0x200 (1).
        let top = &merged.report.hotspots[0];
        assert_eq!(top.cacheline, 0x300);
        let shared = merged
            .report
            .hotspots
            .iter()
            .find(|row| row.cacheline == 0x100)
            .expect("shared row");
        assert_eq!(shared.local_hitm, 3);
        assert_eq!(shared.remote_hitm, 3);
        // One run lacked per-site counts, so the merged site must not invent them.
        assert_eq!(shared.loads, None);
        assert_eq!(shared.stores, Some(4));
        assert_eq!(merged.report.summary.load_operations, 200);
        assert_eq!(merged.duration_ms, 2000.0);
    }

    #[test]
    fn repeat_summary_reports_rates_presence_and_consistency() {
        let captures = vec![
            capture(
                1000.0,
                vec![
                    row(0x100, "/dev/shm/ring", 0x100, 2, 3),
                    row(0x200, "[heap]", 0x200, 0, 1),
                ],
            ),
            capture(1000.0, vec![row(0x100, "/dev/shm/ring", 0x100, 1, 1)]),
            capture(1000.0, vec![row(0x100, "/dev/shm/ring", 0x100, 0, 0)]),
        ];
        let summary = c2c_repeat_summary(&captures, 3, 1);
        assert_eq!(summary["requested"], 3);
        assert_eq!(summary["completed"], 3);
        assert_eq!(summary["failed"], 0);
        assert_eq!(summary["runs_with_hitm"], 2);
        assert_eq!(summary["captured_sec"], 3.0);
        assert_eq!(summary["totals"]["total_hitm"], 8);
        assert_eq!(summary["totals"]["hitm_per_sec"], 2.667);
        // Run totals 6, 2, 0 per second.
        assert_eq!(summary["run_rate_stats"]["min_per_sec"], 0.0);
        assert_eq!(summary["run_rate_stats"]["median_per_sec"], 2.0);
        assert_eq!(summary["run_rate_stats"]["max_per_sec"], 6.0);
        let groups = summary["groups"].as_array().expect("groups");
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0]["mapping"], "/dev/shm/ring");
        assert_eq!(groups[0]["total_hitm"], 7);
        assert_eq!(groups[0]["runs_present"], 2);
        assert_eq!(groups[0]["presence"], 0.667);
        assert_eq!(groups[0]["consistent"], true);
        assert_eq!(groups[1]["mapping"], "[heap]");
        assert_eq!(groups[1]["runs_present"], 1);
        assert_eq!(groups[1]["consistent"], false);
    }

    #[test]
    fn a_single_run_never_claims_consistency() {
        let captures = vec![capture(
            1000.0,
            vec![row(0x100, "/dev/shm/ring", 0x100, 1, 1)],
        )];
        let summary = c2c_repeat_summary(&captures, 1, 1);
        assert_eq!(summary["completed"], 1);
        assert_eq!(summary["groups"][0]["runs_present"], 1);
        assert_eq!(summary["groups"][0]["consistent"], false);
    }

    #[test]
    fn unavailable_capture_reports_zero_completed_runs() {
        let summary = c2c_repeat_summary(&[], 5, 2);
        assert_eq!(summary["requested"], 5);
        assert_eq!(summary["completed"], 0);
        assert_eq!(summary["failed"], 5);
        assert_eq!(summary["per_run"].as_array().unwrap().len(), 0);
        assert_eq!(summary["groups"].as_array().unwrap().len(), 0);
        assert_eq!(summary["totals"]["hitm_per_sec"], 0.0);
    }
}
