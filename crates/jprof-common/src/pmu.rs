//! Hardware PMU counters via `perf_event_open(2)`.
//!
//! Phase 4 collects seven counting events per capture window: `cycles`,
//! `instructions`, last-level-cache (LLC) read misses, branch misses, and the
//! x86 data-TLB events `dTLB-loads`, `dTLB-load-misses` and
//! `dTLB-store-misses`.  IPC is `instructions / cycles`; TLB miss rates are
//! derived only from real reads.
//!
//! # Event selection
//!
//! The values below were taken from the installed
//! `/usr/include/linux/perf_event.h` (not guessed):
//!
//! * `PERF_TYPE_HARDWARE` = `0`;
//! * `PERF_COUNT_HW_CPU_CYCLES` = `0`;
//! * `PERF_COUNT_HW_INSTRUCTIONS` = `1`;
//! * `PERF_COUNT_HW_BRANCH_MISSES` = `5`;
//! * LLC misses use `PERF_TYPE_HW_CACHE` (`3`) with
//!   `PERF_COUNT_HW_CACHE_LL` (`2`), `PERF_COUNT_HW_CACHE_OP_READ` (`0`) and
//!   `PERF_COUNT_HW_CACHE_RESULT_MISS` (`1`), which is the `LLC-load-misses`
//!   event (`perf list` calls it `LLC-load-misses`).
//!
//! # Per-PID measurement
//!
//! Linux `perf_event_open` attaches process-wide hardware events to a single
//! task (a thread), not to a tgid.  The kernel has no tgid filter for
//! hardware events, so this module enumerates `/proc/<tgid>/task` and opens
//! one counting event per thread of every target process, then sums the
//! threads into per-capture-window totals.  The `pmu_windows` schema has no
//! pid column, so a multi-PID capture stores the aggregate of the whole target
//! set (documented in the session config and README).
//!
//! `read_format` includes `TOTAL_TIME_ENABLED | TOTAL_TIME_RUNNING`; when the
//! PMU multiplexes events the count is scaled by `enabled / running` exactly
//! like `perf stat` does, rather than reporting an undercount.
//!
//! # Never fabricate counters
//!
//! Virtual machines (especially QEMU TCG), cloud guests and containers may
//! expose no usable PMU even when `perf_event_open` succeeds.  If any event
//! cannot be opened, is never scheduled, or every opened event reads zero, the
//! affected columns are stored as SQL `NULL`, `available` is `false`, and
//! [`PmuAvailability::reason`] contains the concrete errno/paranoid/guest
//! evidence.  IPC is only computed from two non-zero real counter values.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::clock::mono_now_ns;

/// `PERF_TYPE_HARDWARE` from `<linux/perf_event.h>`.
pub const PERF_TYPE_HARDWARE: u32 = 0;
/// `PERF_TYPE_HW_CACHE` from `<linux/perf_event.h>`.
pub const PERF_TYPE_HW_CACHE: u32 = 3;
/// `PERF_COUNT_HW_CPU_CYCLES`.
pub const PERF_COUNT_HW_CPU_CYCLES: u64 = 0;
/// `PERF_COUNT_HW_INSTRUCTIONS`.
pub const PERF_COUNT_HW_INSTRUCTIONS: u64 = 1;
/// `PERF_COUNT_HW_BRANCH_MISSES`.
pub const PERF_COUNT_HW_BRANCH_MISSES: u64 = 5;
/// `PERF_COUNT_HW_CACHE_LL`.
pub const PERF_COUNT_HW_CACHE_LL: u64 = 2;
/// `PERF_COUNT_HW_CACHE_OP_READ`.
pub const PERF_COUNT_HW_CACHE_OP_READ: u64 = 0;
/// `PERF_COUNT_HW_CACHE_RESULT_MISS`.
pub const PERF_COUNT_HW_CACHE_RESULT_MISS: u64 = 1;
/// `PERF_COUNT_HW_CACHE_DTLB`.
pub const PERF_COUNT_HW_CACHE_DTLB: u64 = 3;
/// `PERF_COUNT_HW_CACHE_OP_WRITE`.
pub const PERF_COUNT_HW_CACHE_OP_WRITE: u64 = 1;
/// `PERF_COUNT_HW_CACHE_RESULT_ACCESS`.
pub const PERF_COUNT_HW_CACHE_RESULT_ACCESS: u64 = 0;
/// `PERF_FORMAT_TOTAL_TIME_ENABLED`.
pub const PERF_FORMAT_TOTAL_TIME_ENABLED: u64 = 1 << 0;
/// `PERF_FORMAT_TOTAL_TIME_RUNNING`.
pub const PERF_FORMAT_TOTAL_TIME_RUNNING: u64 = 1 << 1;

/// `_IO('$', 0)` from `<linux/perf_event.h>`.
pub const PERF_EVENT_IOC_ENABLE: libc::c_ulong = 0x2400;
/// `_IO('$', 1)` from `<linux/perf_event.h>`.
pub const PERF_EVENT_IOC_DISABLE: libc::c_ulong = 0x2401;

const PERF_FLAG_DISABLED: u64 = 1 << 0;
const PERF_FLAG_INHERIT: u64 = 1 << 1;
const PERF_FLAG_EXCLUDE_HV: u64 = 1 << 6;

/// `struct perf_event_attr` prefix up to `config4` (Linux 6.x, 144 bytes).
///
/// Layout measured with `offsetof()` against the installed
/// `/usr/include/linux/perf_event.h`; the bitfields are represented by
/// `flags`.  This same struct is used by the Phase 1 software CPU-clock
/// sampler in `jprof-bpf` so there is exactly one measured ABI definition.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct PerfEventAttr {
    pub type_: u32,
    pub size: u32,
    pub config: u64,
    pub sample_period: u64,
    pub sample_type: u64,
    pub read_format: u64,
    pub flags: u64,
    pub wakeup_events: u32,
    pub bp_type: u32,
    pub config1: u64,
    pub config2: u64,
    pub branch_sample_type: u64,
    pub sample_regs_user: u64,
    pub sample_stack_user: u32,
    pub clockid: i32,
    pub sample_regs_intr: u64,
    pub aux_watermark: u32,
    pub sample_max_stack: u16,
    pub reserved_2: u16,
    pub aux_sample_size: u32,
    pub aux_action: u32,
    pub sig_data: u64,
    pub config3: u64,
    pub config4: u64,
}

impl PerfEventAttr {
    /// A counting (no sampling) hardware event attribute.
    pub fn counting(type_: u32, config: u64) -> Self {
        Self {
            type_,
            size: std::mem::size_of::<Self>() as u32,
            config,
            read_format: PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING,
            flags: PERF_FLAG_DISABLED | PERF_FLAG_INHERIT | PERF_FLAG_EXCLUDE_HV,
            ..Self::default()
        }
    }
}

/// The seven Phase 4 hardware counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PmuCounter {
    Cycles,
    Instructions,
    LlcMisses,
    BranchMisses,
    DTlbLoads,
    DTlbLoadMisses,
    DTlbStoreMisses,
}

impl PmuCounter {
    pub const ALL: [PmuCounter; 7] = [
        PmuCounter::Cycles,
        PmuCounter::Instructions,
        PmuCounter::LlcMisses,
        PmuCounter::BranchMisses,
        PmuCounter::DTlbLoads,
        PmuCounter::DTlbLoadMisses,
        PmuCounter::DTlbStoreMisses,
    ];

    /// Stable key used in JSON and the counter-status map.
    pub fn key(self) -> &'static str {
        match self {
            PmuCounter::Cycles => "cycles",
            PmuCounter::Instructions => "instructions",
            PmuCounter::LlcMisses => "llc_misses",
            PmuCounter::BranchMisses => "branch_misses",
            PmuCounter::DTlbLoads => "dtlb_loads",
            PmuCounter::DTlbLoadMisses => "dtlb_load_misses",
            PmuCounter::DTlbStoreMisses => "dtlb_store_misses",
        }
    }

    /// `perf list` style label, used in diagnostics.
    pub fn perf_name(self) -> &'static str {
        match self {
            PmuCounter::Cycles => "cycles",
            PmuCounter::Instructions => "instructions",
            PmuCounter::LlcMisses => "LLC-load-misses",
            PmuCounter::BranchMisses => "branch-misses",
            PmuCounter::DTlbLoads => "dTLB-loads",
            PmuCounter::DTlbLoadMisses => "dTLB-load-misses",
            PmuCounter::DTlbStoreMisses => "dTLB-store-misses",
        }
    }

    /// `perf_event_attr` for this counter.
    pub fn attr(self) -> PerfEventAttr {
        match self {
            PmuCounter::Cycles => {
                PerfEventAttr::counting(PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES)
            }
            PmuCounter::Instructions => {
                PerfEventAttr::counting(PERF_TYPE_HARDWARE, PERF_COUNT_HW_INSTRUCTIONS)
            }
            PmuCounter::BranchMisses => {
                PerfEventAttr::counting(PERF_TYPE_HARDWARE, PERF_COUNT_HW_BRANCH_MISSES)
            }
            PmuCounter::LlcMisses => {
                PerfEventAttr::counting(PERF_TYPE_HW_CACHE, llc_load_miss_config())
            }
            PmuCounter::DTlbLoads => {
                PerfEventAttr::counting(PERF_TYPE_HW_CACHE, dtlb_load_config())
            }
            PmuCounter::DTlbLoadMisses => {
                PerfEventAttr::counting(PERF_TYPE_HW_CACHE, dtlb_load_miss_config())
            }
            PmuCounter::DTlbStoreMisses => {
                PerfEventAttr::counting(PERF_TYPE_HW_CACHE, dtlb_store_miss_config())
            }
        }
    }
}

/// `PERF_TYPE_HW_CACHE` config for LLC read misses.
///
/// The hardware cache event encoding is `(cache_id) | (op << 8) | (result <<
/// 16)`; see `PERF_COUNT_HW_CACHE_*` in `<linux/perf_event.h>`.
pub fn llc_load_miss_config() -> u64 {
    PERF_COUNT_HW_CACHE_LL
        | (PERF_COUNT_HW_CACHE_OP_READ << 8)
        | (PERF_COUNT_HW_CACHE_RESULT_MISS << 16)
}

/// `PERF_TYPE_HW_CACHE` config for `dTLB-loads`.
pub fn dtlb_load_config() -> u64 {
    PERF_COUNT_HW_CACHE_DTLB
        | (PERF_COUNT_HW_CACHE_OP_READ << 8)
        | (PERF_COUNT_HW_CACHE_RESULT_ACCESS << 16)
}

/// `PERF_TYPE_HW_CACHE` config for `dTLB-load-misses`.
pub fn dtlb_load_miss_config() -> u64 {
    PERF_COUNT_HW_CACHE_DTLB
        | (PERF_COUNT_HW_CACHE_OP_READ << 8)
        | (PERF_COUNT_HW_CACHE_RESULT_MISS << 16)
}

/// `PERF_TYPE_HW_CACHE` config for `dTLB-store-misses`.
pub fn dtlb_store_miss_config() -> u64 {
    PERF_COUNT_HW_CACHE_DTLB
        | (PERF_COUNT_HW_CACHE_OP_WRITE << 8)
        | (PERF_COUNT_HW_CACHE_RESULT_MISS << 16)
}

/// Per-counter collection status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PmuCounterStatus {
    pub available: bool,
    pub events_opened: u64,
    pub events_failed: u64,
    pub reason: Option<String>,
}

/// Structured PMU availability.  `reason` is never empty; even a successful
/// capture explains how many events were opened and over what period.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PmuAvailability {
    pub available: bool,
    pub reason: String,
    /// `intel`, `amd`, `arm`, or `other`.
    pub vendor: String,
    /// `none`, `kvm`, `qemu`, `hypervisor`, `container-*`, ...
    pub virtualization: String,
    pub perf_event_paranoid: Option<i32>,
    pub target_pids: Vec<u32>,
    pub threads_targeted: u64,
    pub threads_opened: u64,
    pub threads_failed: u64,
    pub counters: BTreeMap<String, PmuCounterStatus>,
}

impl PmuAvailability {
    fn unavailable(reason: impl Into<String>, target_pids: &[u32]) -> Self {
        let reason = reason.into();
        let mut counters = BTreeMap::new();
        for counter in PmuCounter::ALL {
            counters.insert(
                counter.key().to_string(),
                PmuCounterStatus {
                    available: false,
                    events_opened: 0,
                    events_failed: 0,
                    reason: Some(reason.clone()),
                },
            );
        }
        Self {
            available: false,
            reason,
            vendor: cpu_vendor(),
            virtualization: detect_virtualization(),
            perf_event_paranoid: read_i32("/proc/sys/kernel/perf_event_paranoid"),
            target_pids: target_pids.to_vec(),
            threads_targeted: 0,
            threads_opened: 0,
            threads_failed: 0,
            counters,
        }
    }

    /// Stable JSON shape stored in `sessions.config_json.pmu`.
    pub fn to_json(&self) -> Value {
        json!({
            "location": "sessions.config_json.pmu",
            "pmu_available": self.available,
            "available": self.available,
            "reason": self.reason,
            "vendor": self.vendor,
            "virtualization": self.virtualization,
            "perf_event_paranoid": self.perf_event_paranoid,
            "target_pids": self.target_pids,
            "threads_targeted": self.threads_targeted,
            "threads_opened": self.threads_opened,
            "threads_failed": self.threads_failed,
            "counter_status": self.counters,
        })
    }
}

/// The counters read from one capture window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PmuCounters {
    pub cycles: Option<u64>,
    pub instructions: Option<u64>,
    pub llc_misses: Option<u64>,
    pub branch_misses: Option<u64>,
    pub dtlb_loads: Option<u64>,
    pub dtlb_load_misses: Option<u64>,
    pub dtlb_store_misses: Option<u64>,
}

impl PmuCounters {
    /// `instructions / cycles`, or `None` unless both are present and positive.
    ///
    /// IPC is a ratio of two real counter reads; it is never defaulted to a
    /// placeholder value.
    pub fn ipc(&self) -> Option<f64> {
        match (self.cycles, self.instructions) {
            (Some(cycles), Some(instructions)) if cycles > 0 => {
                Some(instructions as f64 / cycles as f64)
            }
            _ => None,
        }
    }

    pub fn llc_misses_per_instruction(&self) -> Option<f64> {
        match (self.llc_misses, self.instructions) {
            (Some(llc), Some(instructions)) if instructions > 0 => {
                Some(llc as f64 / instructions as f64)
            }
            _ => None,
        }
    }

    /// `dTLB-load-misses / dTLB-loads`, or `None` unless both are real reads
    /// and loads are positive.
    pub fn dtlb_load_miss_rate(&self) -> Option<f64> {
        match (self.dtlb_load_misses, self.dtlb_loads) {
            (Some(misses), Some(loads)) if loads > 0 => Some(misses as f64 / loads as f64),
            _ => None,
        }
    }

    /// Add another thread's counters into a process aggregate.  A missing
    /// side stays missing; `NULL` is never turned into zero.
    pub fn add(&mut self, other: &PmuCounters) {
        fn add_option(a: Option<u64>, b: Option<u64>) -> Option<u64> {
            match (a, b) {
                (Some(a), Some(b)) => Some(a.saturating_add(b)),
                (a, b) => a.or(b),
            }
        }
        self.cycles = add_option(self.cycles, other.cycles);
        self.instructions = add_option(self.instructions, other.instructions);
        self.llc_misses = add_option(self.llc_misses, other.llc_misses);
        self.branch_misses = add_option(self.branch_misses, other.branch_misses);
        self.dtlb_loads = add_option(self.dtlb_loads, other.dtlb_loads);
        self.dtlb_load_misses = add_option(self.dtlb_load_misses, other.dtlb_load_misses);
        self.dtlb_store_misses = add_option(self.dtlb_store_misses, other.dtlb_store_misses);
    }

    /// True when every column is `NULL`.
    pub fn is_empty(&self) -> bool {
        self.cycles.is_none()
            && self.instructions.is_none()
            && self.llc_misses.is_none()
            && self.branch_misses.is_none()
            && self.dtlb_loads.is_none()
            && self.dtlb_load_misses.is_none()
            && self.dtlb_store_misses.is_none()
    }

    pub fn to_json(&self) -> Value {
        json!({
            "cycles": self.cycles,
            "instructions": self.instructions,
            "llc_misses": self.llc_misses,
            "branch_misses": self.branch_misses,
            "dtlb_loads": self.dtlb_loads,
            "dtlb_load_misses": self.dtlb_load_misses,
            "dtlb_store_misses": self.dtlb_store_misses,
            "dtlb_load_miss_rate": self.dtlb_load_miss_rate(),
            "ipc": self.ipc(),
            "llc_misses_per_instruction": self.llc_misses_per_instruction(),
        })
    }
}

/// Result of one PMU collection window.
#[derive(Debug, Clone)]
pub struct PmuCapture {
    pub availability: PmuAvailability,
    pub counters: PmuCounters,
    /// Per-thread counters keyed by native tid.  Empty when no event was read.
    pub threads: BTreeMap<u32, PmuCounters>,
    /// tid -> owning tgid for the target processes, used to build the
    /// per-process aggregate even when several PIDs are captured together.
    pub thread_tgids: BTreeMap<u32, u32>,
    pub duration_ms: f64,
}

impl PmuCapture {
    /// Structured "not attempted / unavailable" capture (used for sessions that
    /// are not capture windows, e.g. env-only sessions).
    pub fn unavailable(reason: impl Into<String>, target_pids: &[u32]) -> Self {
        Self {
            availability: PmuAvailability::unavailable(reason, target_pids),
            counters: PmuCounters::default(),
            threads: BTreeMap::new(),
            thread_tgids: BTreeMap::new(),
            duration_ms: 0.0,
        }
    }

    pub fn ipc(&self) -> Option<f64> {
        self.counters.ipc()
    }

    /// Stable JSON shape stored in `sessions.config_json.pmu`.
    pub fn to_json(&self) -> Value {
        let mut value = self.availability.to_json();
        if let Value::Object(map) = &mut value {
            map.insert("duration_ms".into(), json!(self.duration_ms));
            map.insert("cycles".into(), json!(self.counters.cycles));
            map.insert("instructions".into(), json!(self.counters.instructions));
            map.insert("llc_misses".into(), json!(self.counters.llc_misses));
            map.insert("branch_misses".into(), json!(self.counters.branch_misses));
            map.insert("dtlb_loads".into(), json!(self.counters.dtlb_loads));
            map.insert(
                "dtlb_load_misses".into(),
                json!(self.counters.dtlb_load_misses),
            );
            map.insert(
                "dtlb_store_misses".into(),
                json!(self.counters.dtlb_store_misses),
            );
            map.insert(
                "dtlb_load_miss_rate".into(),
                json!(self.counters.dtlb_load_miss_rate()),
            );
            map.insert("ipc".into(), json!(self.ipc()));
            map.insert(
                "llc_misses_per_instruction".into(),
                json!(self.counters.llc_misses_per_instruction()),
            );
            let unavailable: serde_json::Map<String, Value> = self
                .availability
                .counters
                .iter()
                .filter(|(_, status)| !status.available)
                .map(|(key, status)| {
                    (
                        key.clone(),
                        json!(status.reason.as_deref().unwrap_or("unavailable")),
                    )
                })
                .collect();
            map.insert("unavailable_counters".into(), Value::Object(unavailable));
            map.insert(
                "threads".into(),
                Value::Object(
                    self.threads
                        .iter()
                        .map(|(tid, counters)| {
                            let mut row = counters.to_json();
                            if let Value::Object(object) = &mut row {
                                object.insert(
                                    "tgid".into(),
                                    self.thread_tgids
                                        .get(tid)
                                        .map(|tgid| json!(tgid))
                                        .unwrap_or(Value::Null),
                                );
                            }
                            (tid.to_string(), row)
                        })
                        .collect::<serde_json::Map<String, Value>>(),
                ),
            );
            let mut top_threads: Vec<Value> = self
                .threads
                .iter()
                .map(|(tid, counters)| {
                    let mut row = counters.to_json();
                    if let Value::Object(object) = &mut row {
                        object.insert("tid".into(), json!(tid));
                        object.insert(
                            "tgid".into(),
                            self.thread_tgids
                                .get(tid)
                                .map(|tgid| json!(tgid))
                                .unwrap_or(Value::Null),
                        );
                    }
                    row
                })
                .collect();
            top_threads.sort_by(|a, b| b["cycles"].as_u64().cmp(&a["cycles"].as_u64()));
            top_threads.truncate(16);
            map.insert("top_threads".into(), Value::Array(top_threads));

            // Per-process aggregate: sum the per-thread counters by tgid so a
            // multi-PID capture still says which process paid the TLB misses.
            let mut processes: BTreeMap<u32, PmuCounters> = BTreeMap::new();
            for (tid, counters) in &self.threads {
                if let Some(tgid) = self.thread_tgids.get(tid) {
                    processes.entry(*tgid).or_default().add(counters);
                }
            }
            map.insert(
                "processes".into(),
                Value::Object(
                    processes
                        .iter()
                        .map(|(tgid, counters)| (tgid.to_string(), counters.to_json()))
                        .collect::<serde_json::Map<String, Value>>(),
                ),
            );
            let mut top_processes: Vec<Value> = processes
                .iter()
                .map(|(tgid, counters)| {
                    let mut row = counters.to_json();
                    if let Value::Object(object) = &mut row {
                        object.insert("tgid".into(), json!(tgid));
                    }
                    row
                })
                .collect();
            top_processes.sort_by(|a, b| b["cycles"].as_u64().cmp(&a["cycles"].as_u64()));
            top_processes.truncate(16);
            map.insert("top_processes".into(), Value::Array(top_processes));
            map.insert(
                "unattributed_threads".into(),
                json!(self
                    .threads
                    .keys()
                    .filter(|tid| !self.thread_tgids.contains_key(tid))
                    .count()),
            );
            map.insert(
                "processes_note".into(),
                Value::String(
                    "per-process counters sum the per-thread reads by the capture-start tid->tgid                      map; a thread created after capture start still contributes to the aggregate                      but may be counted in unattributed_threads"
                        .to_string(),
                ),
            );
        }
        value
    }
}

/// An enabled collection window.  Call [`PmuSession::finish`] after the
/// capture window; dropping without finishing still disables and closes every
/// perf fd.
pub struct PmuSession {
    start_ns: i64,
    fds: Vec<PmuFd>,
    counters: Vec<CounterBuild>,
    threads: BTreeMap<u32, PmuCounters>,
    thread_tgids: BTreeMap<u32, u32>,
    availability: PmuAvailability,
}

struct PmuFd {
    fd: i32,
    counter: usize,
    tid: u32,
}

impl Drop for PmuFd {
    fn drop(&mut self) {
        unsafe {
            libc::ioctl(self.fd, PERF_EVENT_IOC_DISABLE, 0);
            libc::close(self.fd);
        }
    }
}

#[derive(Debug, Clone, Default)]
struct CounterBuild {
    opened: u64,
    failed: u64,
    first_error: Option<String>,
    read_ok: u64,
    read_errors: u64,
    scaled_value: u128,
    scheduled: bool,
}

/// `struct read_format` when both total-time bits are set.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct PerfReadValue {
    value: u64,
    time_enabled: u64,
    time_running: u64,
}

impl PmuSession {
    /// Open and enable hardware counting events for every thread of every
    /// target process.  This never fails: an unavailable PMU produces a
    /// structured [`PmuCapture`] with `available: false` and a concrete reason.
    pub fn start(target_pids: &[u32]) -> Self {
        let start_ns = mono_now_ns();
        let mut counters = vec![CounterBuild::default(); PmuCounter::ALL.len()];
        let mut availability = PmuAvailability {
            available: false,
            reason: "PMU counter collection is in progress".to_string(),
            vendor: cpu_vendor(),
            virtualization: detect_virtualization(),
            perf_event_paranoid: read_i32("/proc/sys/kernel/perf_event_paranoid"),
            target_pids: target_pids.to_vec(),
            threads_targeted: 0,
            threads_opened: 0,
            threads_failed: 0,
            counters: BTreeMap::new(),
        };

        let (threads, missing_pids) = target_threads(target_pids);
        let thread_tgids: BTreeMap<u32, u32> = threads.iter().copied().collect();
        let tids: Vec<u32> = threads.iter().map(|(tid, _)| *tid).collect();
        availability.threads_targeted = tids.len() as u64;

        if tids.is_empty() {
            let reason = if missing_pids.is_empty() {
                format!(
                    "no threads found for target pids {target_pids:?}; the process may have exited"
                )
            } else {
                format!(
                    "no threads found for target pids {target_pids:?}; unreadable /proc/<pid>/task for {missing_pids:?} \
                     (perf_event_paranoid={:?}, virtualization={})",
                    availability.perf_event_paranoid, availability.virtualization
                )
            };
            availability = PmuAvailability::unavailable(reason, target_pids);
            availability.threads_targeted = 0;
            return Self {
                start_ns,
                fds: Vec::new(),
                counters,
                threads: BTreeMap::new(),
                thread_tgids: BTreeMap::new(),
                availability,
            };
        }

        let mut fds = Vec::new();
        let mut opened_threads = BTreeSet::new();
        for tid in &tids {
            for (index, counter) in PmuCounter::ALL.iter().enumerate() {
                match open_counter(*counter, *tid) {
                    Ok(fd) => {
                        if let Err(err) = ioctl_wait(fd, PERF_EVENT_IOC_ENABLE) {
                            unsafe {
                                libc::close(fd);
                            }
                            counters[index].failed += 1;
                            counters[index].first_error.get_or_insert_with(|| {
                                format!("{}: enable failed: {err}", counter.key())
                            });
                        } else {
                            counters[index].opened += 1;
                            opened_threads.insert(*tid);
                            fds.push(PmuFd {
                                fd,
                                counter: index,
                                tid: *tid,
                            });
                        }
                    }
                    Err(err) => {
                        counters[index].failed += 1;
                        counters[index].first_error.get_or_insert_with(|| {
                            format!(
                                "perf_event_open({}, tid={tid}) failed: {err}",
                                counter.perf_name()
                            )
                        });
                    }
                }
            }
        }

        availability.threads_opened = opened_threads.len() as u64;
        availability.threads_failed = availability
            .threads_targeted
            .saturating_sub(availability.threads_opened);

        let mut statuses = BTreeMap::new();
        for (index, counter) in PmuCounter::ALL.iter().enumerate() {
            let build = &counters[index];
            let available = build.opened > 0;
            statuses.insert(
                counter.key().to_string(),
                PmuCounterStatus {
                    available,
                    events_opened: build.opened,
                    events_failed: build.failed,
                    reason: if available {
                        None
                    } else {
                        Some(
                            build
                                .first_error
                                .clone()
                                .unwrap_or_else(|| "no event could be opened".to_string()),
                        )
                    },
                },
            );
        }
        availability.counters = statuses;
        availability.reason = if fds.is_empty() {
            let first = counters
                .iter()
                .find_map(|build| build.first_error.clone())
                .unwrap_or_else(|| "perf_event_open returned no usable event".to_string());
            format!(
                "hardware PMU counters unavailable: {first} \
                 (perf_event_paranoid={:?}, virtualization={})",
                availability.perf_event_paranoid, availability.virtualization
            )
        } else {
            format!(
                "hardware PMU counting events enabled for {} of {} target threads; \
                 collection in progress",
                availability.threads_opened, availability.threads_targeted
            )
        };

        Self {
            start_ns,
            fds,
            counters,
            threads: BTreeMap::new(),
            thread_tgids,
            availability,
        }
    }

    /// Disable/read/close the events and turn the raw reads into a
    /// [`PmuCapture`].  `duration_ms` is measured with `mono_now_ns()`.
    pub fn finish(mut self) -> PmuCapture {
        let end_ns = mono_now_ns();
        let duration_ms = end_ns.saturating_sub(self.start_ns) as f64 / 1_000_000.0;

        for fd in &self.fds {
            let _ = ioctl_wait(fd.fd, PERF_EVENT_IOC_DISABLE);
        }

        for fd in &self.fds {
            let build = &mut self.counters[fd.counter];
            let mut value = PerfReadValue::default();
            // SAFETY: `value` is a 24-byte read_format buffer matching the
            // attr we opened; `fd.fd` is a live perf event descriptor.
            let read = unsafe {
                libc::read(
                    fd.fd,
                    &mut value as *mut PerfReadValue as *mut libc::c_void,
                    std::mem::size_of::<PerfReadValue>(),
                )
            };
            if read < std::mem::size_of::<PerfReadValue>() as isize {
                build.read_errors += 1;
                continue;
            }
            build.read_ok += 1;
            if value.time_running > 0 {
                build.scheduled = true;
                // `perf stat` scaling: value * time_enabled / time_running.
                let scaled = (u128::from(value.value) * u128::from(value.time_enabled)
                    + u128::from(value.time_running)
                    - 1)
                    / u128::from(value.time_running);
                build.scaled_value = build.scaled_value.saturating_add(scaled);
                let thread = self.threads.entry(fd.tid).or_default();
                let value = Some(scaled.min(u128::from(u64::MAX)) as u64);
                match PmuCounter::ALL[fd.counter] {
                    PmuCounter::Cycles => thread.cycles = value,
                    PmuCounter::Instructions => thread.instructions = value,
                    PmuCounter::LlcMisses => thread.llc_misses = value,
                    PmuCounter::BranchMisses => thread.branch_misses = value,
                    PmuCounter::DTlbLoads => thread.dtlb_loads = value,
                    PmuCounter::DTlbLoadMisses => thread.dtlb_load_misses = value,
                    PmuCounter::DTlbStoreMisses => thread.dtlb_store_misses = value,
                }
            }
        }
        // Close the fds now; the derived counters no longer need them.
        self.fds.clear();

        let mut statuses = BTreeMap::new();
        let mut counters = PmuCounters::default();
        for (index, counter) in PmuCounter::ALL.iter().enumerate() {
            let build = &self.counters[index];
            let available = build.opened > 0 && build.read_ok > 0 && build.scheduled;
            let mut reason = None;
            if !available {
                reason = Some(if build.opened == 0 {
                    build
                        .first_error
                        .clone()
                        .unwrap_or_else(|| "no event could be opened".to_string())
                } else if build.read_ok == 0 {
                    format!(
                        "{} events were opened but none could be read ({} read errors)",
                        build.opened, build.read_errors
                    )
                } else {
                    format!(
                        "{} events were opened but never scheduled (time_running=0)",
                        build.opened
                    )
                });
            }
            let value = if available {
                Some(build.scaled_value.min(u128::from(u64::MAX)) as u64)
            } else {
                None
            };
            // A counter can be present but legitimately zero; keep it.  The
            // all-zero fallback below handles a PMU that is silently absent.
            match counter {
                PmuCounter::Cycles => counters.cycles = value,
                PmuCounter::Instructions => counters.instructions = value,
                PmuCounter::LlcMisses => counters.llc_misses = value,
                PmuCounter::BranchMisses => counters.branch_misses = value,
                PmuCounter::DTlbLoads => counters.dtlb_loads = value,
                PmuCounter::DTlbLoadMisses => counters.dtlb_load_misses = value,
                PmuCounter::DTlbStoreMisses => counters.dtlb_store_misses = value,
            }
            statuses.insert(
                counter.key().to_string(),
                PmuCounterStatus {
                    available,
                    events_opened: build.opened,
                    events_failed: build.failed,
                    reason,
                },
            );
        }

        // QEMU TCG and many hypervisors expose perf events that open but never
        // count.  Treat an all-zero read as unavailable and store NULLs.
        let all_zero = counters.cycles == Some(0)
            && counters.instructions == Some(0)
            && counters.llc_misses == Some(0)
            && counters.branch_misses == Some(0)
            && counters.dtlb_loads == Some(0)
            && counters.dtlb_load_misses == Some(0)
            && counters.dtlb_store_misses == Some(0);
        if all_zero
            && self
                .counters
                .iter()
                .any(|build| build.opened > 0 && build.read_ok > 0)
        {
            for status in statuses.values_mut() {
                status.available = false;
                status.reason = Some(
                    "perf_event_open succeeded but every counter read 0; this CPU/guest exposes \
                     no working hardware PMU"
                        .to_string(),
                );
            }
            counters = PmuCounters::default();
            self.threads.clear();
        }

        // Partial PMU support is normal in VMs: e.g. KVM exposes cycles,
        // instructions and branch misses but not LLC cache events.  The
        // collection is usable when the two essential counters are real;
        // individual unsupported counters stay NULL with their own reason.
        let essential = counters.cycles.unwrap_or(0) > 0 && counters.instructions.unwrap_or(0) > 0;
        let available = essential;
        let reason = if available {
            let partial: Vec<String> = statuses
                .iter()
                .filter(|(_, status)| !status.available)
                .map(|(key, _)| key.clone())
                .collect();
            if partial.is_empty() {
                format!(
                    "hardware PMU counters collected for {} of {} target threads over {:.3} ms \
                     (ipc={:.3})",
                    self.availability.threads_opened,
                    self.availability.threads_targeted,
                    duration_ms,
                    counters.ipc().unwrap_or(0.0)
                )
            } else {
                format!(
                    "hardware PMU counters collected for {} of {} target threads over {:.3} ms \
                     (ipc={:.3}); unavailable counters: {} (see unavailable_counters for the \
                     per-counter reason)",
                    self.availability.threads_opened,
                    self.availability.threads_targeted,
                    duration_ms,
                    counters.ipc().unwrap_or(0.0),
                    partial.join(", ")
                )
            }
        } else {
            let missing: Vec<String> = statuses
                .iter()
                .filter(|(_, status)| !status.available)
                .map(|(key, status)| {
                    format!(
                        "{key}: {}",
                        status.reason.as_deref().unwrap_or("unavailable")
                    )
                })
                .collect();
            if missing.is_empty() {
                format!(
                    "hardware PMU counters are not usable (cycles={:?}, instructions={:?}); \
                     IPC is NULL",
                    counters.cycles, counters.instructions
                )
            } else {
                format!(
                    "hardware PMU counters unavailable: {} (perf_event_paranoid={:?}, \
                     virtualization={})",
                    missing.join("; "),
                    self.availability.perf_event_paranoid,
                    self.availability.virtualization
                )
            }
        };

        self.availability.available = available;
        self.availability.reason = reason;
        self.availability.counters = statuses;

        PmuCapture {
            availability: self.availability,
            counters,
            threads: self.threads,
            thread_tgids: self.thread_tgids,
            duration_ms,
        }
    }
}

fn open_counter(counter: PmuCounter, tid: u32) -> std::io::Result<i32> {
    let attr = counter.attr();
    // pid = tid, cpu = -1, group_fd = -1, flags = 0: per-thread counting event.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_perf_event_open,
            &attr as *const PerfEventAttr,
            tid as i32,
            -1i32,
            -1i32,
            0u64,
        )
    } as i32;
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(fd)
}

fn ioctl_wait(fd: i32, request: libc::c_ulong) -> std::io::Result<()> {
    let rc = unsafe { libc::ioctl(fd, request, 0) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn target_threads(pids: &[u32]) -> (Vec<(u32, u32)>, Vec<u32>) {
    let mut threads = BTreeSet::new();
    let mut missing = Vec::new();
    for pid in pids {
        let path = format!("/proc/{pid}/task");
        match fs::read_dir(&path) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    if let Some(name) = entry.file_name().to_str() {
                        if let Ok(tid) = name.parse::<u32>() {
                            threads.insert((tid, *pid));
                        }
                    }
                }
            }
            Err(_) => missing.push(*pid),
        }
    }
    (threads.into_iter().collect(), missing)
}

fn cpu_vendor() -> String {
    let Ok(cpuinfo) = fs::read_to_string("/proc/cpuinfo") else {
        return "unknown".to_string();
    };
    let arch = std::env::consts::ARCH;
    for line in cpuinfo.lines() {
        if let Some(value) = line.strip_prefix("vendor_id") {
            let value = value.trim_start_matches([':', '\t', ' ']).to_lowercase();
            if value.contains("intel") {
                return "intel".to_string();
            }
            if value.contains("amd") {
                return "amd".to_string();
            }
        }
    }
    if arch == "aarch64" {
        "arm".to_string()
    } else {
        "other".to_string()
    }
}

fn detect_virtualization() -> String {
    if let Ok(value) = fs::read_to_string("/sys/hypervisor/type") {
        let value = value.trim();
        if !value.is_empty() {
            return value.to_lowercase();
        }
    }
    if let Ok(cpuinfo) = fs::read_to_string("/proc/cpuinfo") {
        if cpuinfo
            .lines()
            .any(|line| line.to_ascii_lowercase().contains("hypervisor"))
        {
            return "hypervisor".to_string();
        }
    }
    if Path::new("/.dockerenv").exists() {
        return "container-docker".to_string();
    }
    "none".to_string()
}

fn read_i32(path: &str) -> Option<i32> {
    fs::read_to_string(path)
        .ok()
        .and_then(|value| value.trim().parse().ok())
}

/// One row of the `pmu_windows` table.  `None` means SQL `NULL`.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct PmuWindowRow {
    pub cycles: Option<i64>,
    pub instructions: Option<i64>,
    pub llc_misses: Option<i64>,
    pub branch_misses: Option<i64>,
    pub dtlb_loads: Option<i64>,
    pub dtlb_load_misses: Option<i64>,
    pub dtlb_store_misses: Option<i64>,
    pub ipc: Option<f64>,
}

impl PmuWindowRow {
    pub fn has_usable_policy_counters(&self) -> bool {
        self.cycles.unwrap_or(0) > 0
            && self.instructions.unwrap_or(0) > 0
            && self.llc_misses.is_some()
    }

    pub fn ipc_or_compute(&self) -> Option<f64> {
        self.ipc.or_else(|| match (self.cycles, self.instructions) {
            (Some(cycles), Some(instructions)) if cycles > 0 => {
                Some(instructions as f64 / cycles as f64)
            }
            _ => None,
        })
    }
}

/// Load the session's PMU row, if one exists.
///
/// A row whose columns are all `NULL` (the graceful VM/TCG fallback) is
/// returned as `Some(PmuWindowRow::default())` so callers can distinguish
/// "collection was attempted and failed" from "no capture window at all".
pub fn load_pmu_window(conn: &Connection, session_id: &str) -> Result<Option<PmuWindowRow>> {
    conn.query_row(
        "SELECT cycles, instructions, llc_misses, branch_misses,
                dtlb_loads, dtlb_load_misses, dtlb_store_misses, ipc
         FROM pmu_windows WHERE session_id = ?1 LIMIT 1",
        params![session_id],
        |row| {
            Ok(PmuWindowRow {
                cycles: row.get(0)?,
                instructions: row.get(1)?,
                llc_misses: row.get(2)?,
                branch_misses: row.get(3)?,
                dtlb_loads: row.get(4)?,
                dtlb_load_misses: row.get(5)?,
                dtlb_store_misses: row.get(6)?,
                ipc: row.get(7)?,
            })
        },
    )
    .optional()
    .with_context(|| format!("loading pmu_windows for session {session_id}"))
}

/// Persist exactly one `pmu_windows` row for a session.
///
/// Unavailable counters remain SQL `NULL`; `ipc` is only written when both
/// cycles and instructions are real non-zero reads.
pub fn persist_pmu_window(
    conn: &mut Connection,
    session_id: &str,
    capture: &PmuCapture,
) -> Result<()> {
    let tx = conn
        .transaction()
        .context("starting pmu_windows transaction")?;
    tx.execute(
        "DELETE FROM pmu_windows WHERE session_id = ?1",
        params![session_id],
    )
    .context("clearing previous pmu_windows row")?;
    tx.execute(
        "INSERT INTO pmu_windows
             (session_id, cycles, instructions, llc_misses, branch_misses,
              dtlb_loads, dtlb_load_misses, dtlb_store_misses, ipc)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            session_id,
            capture.counters.cycles.map(|value| value as i64),
            capture.counters.instructions.map(|value| value as i64),
            capture.counters.llc_misses.map(|value| value as i64),
            capture.counters.branch_misses.map(|value| value as i64),
            capture.counters.dtlb_loads.map(|value| value as i64),
            capture.counters.dtlb_load_misses.map(|value| value as i64),
            capture.counters.dtlb_store_misses.map(|value| value as i64),
            capture.ipc(),
        ],
    )
    .context("inserting pmu_windows row")?;
    tx.commit().context("committing pmu_windows")?;
    Ok(())
}

/// Read the `pmu` block from `sessions.config_json`, if present.
pub fn pmu_config_from_json(config_json: &str) -> Option<Value> {
    serde_json::from_str::<Value>(config_json)
        .ok()
        .and_then(|value| value.get("pmu").cloned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env_session(conn: &mut Connection) -> String {
        crate::db::init_schema(conn).unwrap();
        let session = crate::session::create_session(
            conn,
            4242,
            Some("pmu-test"),
            &json!({"command": "test"}),
            &crate::env::EnvSnapshot {
                kernel_release: "test".into(),
                cpu_topology_json: "{}".into(),
                block_devices_json: "[]".into(),
                cgroup_limits_json: "{}".into(),
                jvm_flags_text: "-XX:+UseG1GC".into(),
            },
        )
        .unwrap();
        session.id
    }

    #[test]
    fn ipc_is_only_computed_from_real_nonzero_counters() {
        let counters = PmuCounters {
            cycles: Some(1_000),
            instructions: Some(2_500),
            llc_misses: Some(50),
            branch_misses: Some(10),
            dtlb_loads: Some(1_000),
            dtlb_load_misses: Some(25),
            dtlb_store_misses: Some(5),
        };
        assert_eq!(counters.ipc(), Some(2.5));
        assert_eq!(counters.llc_misses_per_instruction(), Some(0.02));
        assert_eq!(counters.dtlb_load_miss_rate(), Some(0.025));
        assert_eq!(
            PmuCounters {
                cycles: Some(0),
                instructions: Some(1),
                ..PmuCounters::default()
            }
            .ipc(),
            None
        );
        assert_eq!(
            PmuCounters {
                cycles: None,
                instructions: Some(1),
                ..PmuCounters::default()
            }
            .ipc(),
            None
        );
        assert!(PmuCounters::default().is_empty());
    }

    #[test]
    fn llc_event_encoding_matches_linux_header() {
        // LL=2, OP_READ=0, RESULT_MISS=1 -> 0x00010002.
        assert_eq!(llc_load_miss_config(), 0x0001_0002);
        assert_eq!(PmuCounter::LlcMisses.attr().type_, PERF_TYPE_HW_CACHE);
        assert_eq!(PmuCounter::Cycles.attr().type_, PERF_TYPE_HARDWARE);
        assert_eq!(PmuCounter::Cycles.attr().config, PERF_COUNT_HW_CPU_CYCLES);
        assert_eq!(
            PmuCounter::Instructions.attr().config,
            PERF_COUNT_HW_INSTRUCTIONS
        );
        assert_eq!(
            PmuCounter::BranchMisses.attr().config,
            PERF_COUNT_HW_BRANCH_MISSES
        );
    }

    #[test]
    fn perf_event_attr_matches_kernel_header() {
        assert_eq!(std::mem::size_of::<PerfEventAttr>(), 144);
        assert_eq!(std::mem::offset_of!(PerfEventAttr, config1), 56);
        assert_eq!(std::mem::offset_of!(PerfEventAttr, config3), 128);
        assert_eq!(std::mem::offset_of!(PerfEventAttr, config4), 136);
        let attr = PmuCounter::Cycles.attr();
        assert_eq!(attr.size, 144);
        assert_eq!(
            attr.read_format,
            PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING
        );
    }

    #[test]
    fn unavailable_capture_has_null_columns_and_explicit_reason() {
        let capture = PmuCapture::unavailable("no CAP_PERFMON in this container", &[7]);
        assert!(!capture.availability.available);
        assert!(capture.availability.reason.contains("CAP_PERFMON"));
        assert!(capture.counters.is_empty());
        assert_eq!(capture.ipc(), None);
        let json = capture.to_json();
        assert_eq!(json["pmu_available"], false);
        assert_eq!(json["reason"], "no CAP_PERFMON in this container");
        assert_eq!(json["ipc"], Value::Null);
        assert_eq!(json["cycles"], Value::Null);
        assert_eq!(json["dtlb_load_misses"], Value::Null);
        assert!(json["unavailable_counters"]
            .as_object()
            .unwrap()
            .contains_key("llc_misses"));
    }

    #[test]
    fn persist_null_fallback_round_trips() {
        let mut conn = Connection::open_in_memory().unwrap();
        let session = env_session(&mut conn);
        let capture = PmuCapture::unavailable("guest has no PMU", &[4242]);
        persist_pmu_window(&mut conn, &session, &capture).unwrap();
        let row = load_pmu_window(&conn, &session)
            .unwrap()
            .expect("row exists");
        assert_eq!(row, PmuWindowRow::default());
        assert_eq!(row.ipc_or_compute(), None);
        assert!(!row.has_usable_policy_counters());
    }

    #[test]
    fn persist_real_counters_round_trips() {
        let mut conn = Connection::open_in_memory().unwrap();
        let session = env_session(&mut conn);
        let capture = PmuCapture {
            availability: PmuAvailability {
                available: true,
                reason: "collected".into(),
                vendor: "intel".into(),
                virtualization: "none".into(),
                perf_event_paranoid: Some(1),
                target_pids: vec![4242],
                threads_targeted: 10,
                threads_opened: 10,
                threads_failed: 0,
                counters: BTreeMap::new(),
            },
            counters: PmuCounters {
                cycles: Some(1_000),
                instructions: Some(1_500),
                llc_misses: Some(30),
                branch_misses: Some(5),
                dtlb_loads: Some(2_000),
                dtlb_load_misses: Some(40),
                dtlb_store_misses: Some(8),
            },
            threads: BTreeMap::new(),
            thread_tgids: BTreeMap::new(),
            duration_ms: 5_000.0,
        };
        persist_pmu_window(&mut conn, &session, &capture).unwrap();
        let row = load_pmu_window(&conn, &session)
            .unwrap()
            .expect("row exists");
        assert_eq!(row.cycles, Some(1_000));
        assert_eq!(row.instructions, Some(1_500));
        assert_eq!(row.llc_misses, Some(30));
        assert_eq!(row.branch_misses, Some(5));
        assert_eq!(row.dtlb_loads, Some(2_000));
        assert_eq!(row.dtlb_load_misses, Some(40));
        assert_eq!(row.dtlb_store_misses, Some(8));
        assert_eq!(row.ipc, Some(1.5));
        assert_eq!(row.ipc_or_compute(), Some(1.5));
        assert!(row.has_usable_policy_counters());
    }

    #[test]
    fn per_thread_counters_are_exposed_in_json() {
        let mut threads = BTreeMap::new();
        threads.insert(
            42,
            PmuCounters {
                cycles: Some(1_000),
                instructions: Some(2_000),
                llc_misses: None,
                branch_misses: Some(7),
                dtlb_loads: Some(300),
                dtlb_load_misses: Some(6),
                dtlb_store_misses: Some(3),
            },
        );
        let mut statuses = BTreeMap::new();
        statuses.insert(
            "llc_misses".to_string(),
            PmuCounterStatus {
                available: false,
                events_opened: 1,
                events_failed: 0,
                reason: Some("LLC-load-misses: ENOENT (AMD host)".into()),
            },
        );
        let capture = PmuCapture {
            availability: PmuAvailability {
                available: true,
                reason: "collected".into(),
                vendor: "amd".into(),
                virtualization: "none".into(),
                perf_event_paranoid: Some(-1),
                target_pids: vec![7],
                threads_targeted: 1,
                threads_opened: 1,
                threads_failed: 0,
                counters: statuses,
            },
            counters: PmuCounters {
                cycles: Some(1_000),
                instructions: Some(2_000),
                llc_misses: None,
                branch_misses: Some(7),
                dtlb_loads: Some(300),
                dtlb_load_misses: Some(6),
                dtlb_store_misses: Some(3),
            },
            threads,
            thread_tgids: BTreeMap::from([(42, 7)]),
            duration_ms: 1_000.0,
        };
        let json = capture.to_json();
        assert_eq!(json["threads"]["42"]["cycles"], 1_000);
        assert_eq!(json["threads"]["42"]["ipc"], 2.0);
        assert_eq!(json["threads"]["42"]["dtlb_load_misses"], 6);
        assert_eq!(json["threads"]["42"]["dtlb_load_miss_rate"], 0.02);
        assert_eq!(json["threads"]["42"]["tgid"], 7);
        assert_eq!(json["processes"]["7"]["dtlb_load_misses"], 6);
        assert_eq!(json["top_processes"][0]["tgid"], 7);
        assert_eq!(json["unavailable_counters"]["llc_misses"].is_string(), true);
        assert_eq!(json["top_threads"][0]["tid"], 42);
    }

    #[test]
    fn session_without_capture_has_no_pmu_row() {
        let mut conn = Connection::open_in_memory().unwrap();
        let session = env_session(&mut conn);
        assert!(load_pmu_window(&conn, &session).unwrap().is_none());
    }

    /// This does not require privileges.  On a normal host it may succeed; on
    /// the TCG/container it must fail closed with a reason rather than
    /// fabricating counters.
    #[test]
    fn live_collection_is_consistent_or_reports_why_not() {
        let session = PmuSession::start(&[std::process::id()]);
        let capture = session.finish();
        if capture.availability.available {
            assert!(capture.counters.cycles.unwrap_or(0) > 0);
            assert!(capture.counters.instructions.is_some());
            assert!(capture.ipc().is_some());
            assert!(!capture.availability.reason.is_empty());
        } else {
            assert!(!capture.availability.reason.is_empty());
        }
        let json = capture.to_json();
        for counter in PmuCounter::ALL {
            let status = capture
                .availability
                .counters
                .get(counter.key())
                .expect("counter status present");
            if !status.available {
                assert!(
                    status.reason.is_some(),
                    "{} unavailable without a reason",
                    counter.key()
                );
                assert!(
                    json["unavailable_counters"][counter.key()].is_string(),
                    "{} missing from the global unavailable_counters map",
                    counter.key()
                );
            }
            assert!(
                !json[counter.key()].is_null() || !status.available,
                "{} should be a real value when available",
                counter.key()
            );
        }
        // dTLB-loads and dTLB-load-misses are a pair: if loads is present the
        // misses counter is either present or has an explicit reason.
        if capture.counters.dtlb_loads.is_some() {
            assert!(capture.counters.dtlb_load_misses.is_some());
        }
    }
}
