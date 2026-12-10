//! Optional JFR (Java Flight Recorder) sidecar capture.
//!
//! The capture is bounded: every recording is started with a safety `duration`
//! slightly longer than the BPF window, and every `jcmd`/`jfr` invocation is
//! run under a hard timeout and killed on expiry.  The temporary `.jfc` and
//! `.jfr` files live in a private temporary directory and are removed after
//! the summary has been parsed.
//!
//! # Formats verified on disk (JDK 25.0.5.1, before writing this parser)
//!
//! ```text
//! jcmd <pid> JFR.start name=<n> settings=profile +jdk.SafepointEnd#enabled=true \
//!     +jdk.ExecutionSample#enabled=true +jdk.ExecutionSample#period=10ms \
//!     duration=10s filename=<f>
//! jcmd <pid> JFR.start ... method-timing='Class::method;Class2::method2'
//! jcmd <pid> JFR.stop name=<n> filename=<f>
//! jfr print --json --events jdk.GCPhasePause,jdk.SafepointBegin,jdk.SafepointEnd,jdk.ExecutionSample,jdk.ObjectAllocationSample,jdk.JavaMonitorEnter,jdk.VirtualThreadPinned <f>
//! jfr print --json --events jdk.MethodTiming <f>
//! ```
//!
//! The JSON envelope is `{"recording":{"events":[{"type":...,"values":{...}}]}}`.
//! `jdk.GCPhasePause` and `jdk.SafepointBegin`/`jdk.SafepointEnd` carry
//! `startTime` and an ISO-8601 `duration` such as `PT0.000082414S`.  JEP 520
//! (`jdk.MethodTiming`, JDK 25+) events are emitted at chunk end, so the
//! recording is stopped after the capture window (rather than only dumped) to
//! guarantee they are written.  A custom `.jfc` generated from `profile.jfc`
//! enables `jdk.SafepointEnd`, which `profile.jfc` leaves disabled.
//!
//! # Java execution sampling (`jdk.ExecutionSample`)
//!
//! The installed JDK 25.0.5.1 `profile.jfc` enables `jdk.ExecutionSample` with
//! `period = 10 ms`; the inline `+jdk.ExecutionSample#period=10ms` setting is
//! passed explicitly so the period is part of the capture configuration (and
//! is verified in `jfr print --json --events jdk.ActiveSetting`).  Each event
//! carries `sampledThread`, `state` (`STATE_RUNNABLE`, ...), and a
//! `stackTrace.frames` array ordered **innermost first**.  A frame looks like
//! `{"method":{"type":{"name":"java/io/FileInputStream"},"name":"readBytes"},
//! "lineNumber":-1,"bytecodeIndex":0,"type":"Native"}`; class names use `/`
//! separators and are normalized to `.`.  `type` is one of `JIT compiled`,
//! `Interpreted`, `Inlined`, or `Native`.  A missing/null `method` or a
//! negative `lineNumber` is handled without inventing a frame: unknown frames
//! become `[unknown]`, native frames get `[native]`, and inlined frames get
//! `[inlined]`.
//!
//! Aggregation is capped to [`MAX_JFR_EXECUTION_EVENTS`] parsed events and
//! [`MAX_JFR_EXECUTION_TOP`] methods/stacks per capture, so an 8 s window at
//! 10 ms is a bounded ~1 MiB of JSON rather than an unbounded sample dump.
//!
//! # Java-depth channels (`profile.jfc` defaults on JDK 21+)
//!
//! The same `jfr print` invocation also requests:
//!
//! * `jdk.ObjectAllocationSample` — `objectClass`, `weight` (sampled bytes),
//!   `eventThread`, `stackTrace`.  Aggregated by class, stack and thread;
//!   `weight` is a throttled estimate (default 300/s), never exact bytes.
//! * `jdk.JavaMonitorEnter` — `monitorClass`, `duration` (time blocked entering
//!   the monitor), `eventThread`, `stackTrace`.  Aggregated by monitor class,
//!   stack and thread.  `profile.jfc` emits only waits at/above 10 ms.
//! * `jdk.VirtualThreadPinned` — `pinnedReason`, `blockingOperation`,
//!   `carrierThread`, `duration`, `eventThread`, `stackTrace`.  Aggregated by
//!   reason, operation, carrier, stack and thread.  `profile.jfc` emits only
//!   pinning at/above 20 ms; JDK 24+ no longer pins on `synchronized`, so the
//!   remaining events usually come from native/VM frames or class init.
//!
//! Each channel has its own event cap (`MAX_JFR_ALLOCATION_EVENTS`,
//! `MAX_JFR_MONITOR_EVENTS`, `MAX_JFR_PINNED_EVENTS`) and top-row cap.  Zero
//! events is reported as `available: false` with a concrete reason; no
//! allocation weight, contention time or pinning time is synthesized.
//!
//! # Never fabricate pause totals
//!
//! If `jcmd`/`jfr` is missing, a target is not an attachable JVM, the JDK is
//! older than 25 when method timing was requested, or the recording cannot be
//! parsed, the corresponding block reports `available: false` with the exact
//! reason and the totals remain zero/NULL.  Method timing is capped at
//! [`MAX_JFR_METHODS`] filters per capture.  If execution sampling returns no
//! events, `execution_samples.available` is false with the concrete reason;
//! no sample counts are synthesized.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::clock::mono_now_ns;
use crate::jfr_custom::{
    merge_custom_event_maps, merge_custom_pair_maps, normalize_jfr_event_names,
    normalize_jfr_pair_specs, parse_jfr_custom_events, parse_jfr_custom_pairs,
    JfrCustomEventSummary, JfrPairSpec, JfrPairSummary, MAX_JFR_CUSTOM_EVENT_TYPES,
    MAX_JFR_CUSTOM_JSON_BYTES,
};
use crate::jfr_series::{
    merge_custom_series_maps, normalize_jfr_series_specs, parse_jfr_custom_series, JfrSeriesSpec,
    JfrSeriesSummary,
};

/// JEP 520 on-demand method timing is capped at five filters per capture.
pub const MAX_JFR_METHODS: usize = 5;

/// Java execution-sampling period requested from `profile.jfc` on every
/// capture.  Verified on JDK 25.0.5.1: `profile.jfc` already sets
/// `jdk.ExecutionSample#period = 10 ms`, and the inline setting is accepted by
/// `jcmd JFR.start`.
pub const JFR_EXECUTION_PERIOD: &str = "10ms";

/// JEP 509 CPU-time sampling events (JDK 25+, Linux only).
pub const JFR_CPUTIME_EVENT: &str = "jdk.CPUTimeSample";
pub const JFR_CPUTIME_LOST_EVENT: &str = "jdk.CPUTimeSamplesLost";
/// `profile.jfc`'s default CPU-time throttle on JDK 25.
pub const JFR_CPUTIME_THROTTLE: &str = "10ms";
/// Bounded CPU-time sample cap; 20k at 10 ms is over three minutes of one
/// fully busy thread, well above a normal jprof window.
pub const MAX_JFR_CPUTIME_EVENTS: u64 = 20_000;
pub const MAX_JFR_CPUTIME_TOP: usize = 20;

/// `JFR.start` inline settings for JEP 509, or an empty vector when the target
/// is not Linux/JDK 25+.
pub fn cputime_jfr_args(jdk_major: u32) -> Vec<String> {
    if cfg!(target_os = "linux") && jdk_major >= 25 {
        vec![
            format!("+{JFR_CPUTIME_EVENT}#enabled=true"),
            format!("+{JFR_CPUTIME_EVENT}#throttle={JFR_CPUTIME_THROTTLE}"),
            format!("+{JFR_CPUTIME_LOST_EVENT}#enabled=true"),
        ]
    } else {
        Vec::new()
    }
}

/// Events requested from `jfr print`.  The JEP 509 types are only added for a
/// JDK that can have them; asking an older JDK for an unknown type can fail the
/// whole print.
pub fn jfr_print_events(jdk_major: Option<u32>) -> String {
    let mut events = "jdk.GCPhasePause,jdk.SafepointBegin,jdk.SafepointEnd,\
                      jdk.ExecutionSample,jdk.ObjectAllocationSample,\
                      jdk.JavaMonitorEnter,jdk.VirtualThreadPinned,\
                      jdk.GCHeapMemoryUsage,jdk.GCHeapSummary,\
                      jdk.GCHeapConfiguration,jdk.OldObjectSample"
        .to_string();
    if cfg!(target_os = "linux") && jdk_major.is_some_and(|version| version >= 25) {
        events.push_str(",jdk.CPUTimeSample,jdk.CPUTimeSamplesLost");
    }
    events
}

/// Hard cap on parsed `jdk.ExecutionSample` events per capture.  A 60 s
/// window at 10 ms is 6000 events, so this only bounds a pathological JDK or a
/// settings change; the cap keeps `jfr print` JSON parsing and aggregation
/// memory bounded.
pub const MAX_JFR_EXECUTION_EVENTS: u64 = 20_000;

/// Maximum number of method/stack/thread rows emitted in the execution-sample
/// aggregate.  Full per-event stacks are never persisted.
pub const MAX_JFR_EXECUTION_TOP: usize = 20;

/// Hard cap on parsed `jdk.ObjectAllocationSample` events per capture.
/// `profile.jfc` throttles allocation sampling to 300/s, so this bounds a
/// pathological recording without changing the observed sampling policy.
pub const MAX_JFR_ALLOCATION_EVENTS: u64 = 20_000;

/// Maximum number of allocation class/stack/thread rows emitted.
pub const MAX_JFR_ALLOCATION_TOP: usize = 20;

/// Hard cap on parsed `jdk.JavaMonitorEnter` events per capture.
pub const MAX_JFR_MONITOR_EVENTS: u64 = 10_000;

/// Maximum number of monitor class/stack/thread rows emitted.
pub const MAX_JFR_MONITOR_TOP: usize = 20;

/// Hard cap on parsed `jdk.VirtualThreadPinned` events per capture.
pub const MAX_JFR_PINNED_EVENTS: u64 = 5_000;

/// Maximum number of pinning reason/stack/thread/carrier rows emitted.
pub const MAX_JFR_PINNED_TOP: usize = 20;

/// Hard cap on parsed `jdk.OldObjectSample` events per capture.
pub const MAX_JFR_OLD_OBJECT_EVENTS: u64 = 2_000;

/// Maximum number of old-object leak suspects emitted.
pub const MAX_JFR_OLD_OBJECT_TOP: usize = 20;

/// Maximum number of heap memory/GC timeline points retained per series.
pub const MAX_JFR_HEAP_SERIES: usize = 256;

/// Default `jdk.ObjectAllocationSample` throttle in JDK 21+ `profile.jfc`.
pub const JFR_ALLOCATION_THROTTLE: &str = "300/s";

/// Default `jdk.JavaMonitorEnter` threshold in JDK 21+ `profile.jfc`.
pub const JFR_MONITOR_THRESHOLD: &str = "10 ms";

/// Default `jdk.VirtualThreadPinned` threshold in JDK 21+ `profile.jfc`.
pub const JFR_PINNED_THRESHOLD: &str = "20 ms";

/// Safety margin added to the requested recording duration.  The recording is
/// stopped explicitly when the capture window ends; this only prevents an
/// orphaned recording if the profiler dies mid-window.  The margin must cover
/// the time `jcmd JFR.start` takes to return after the recording actually
/// begins: on a QEMU TCG guest that command can take several seconds, and a
/// 5 s margin together with a ~7 s BPF window overran the 10 s recording,
/// auto-stopping it and leaving a zero-byte dump.
const JFR_DURATION_MARGIN_SECS: u64 = 30;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Counters for one JFR event category, grouped by `values.name` when present.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrPauseStats {
    pub count: u64,
    pub total_ns: u64,
    pub max_ns: u64,
    pub by_name: BTreeMap<String, JfrPauseNameStats>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrPauseNameStats {
    pub count: u64,
    pub total_ns: u64,
    pub max_ns: u64,
}

impl JfrPauseStats {
    fn record(&mut self, name: Option<&str>, duration_ns: u64) {
        self.count += 1;
        self.total_ns = self.total_ns.saturating_add(duration_ns);
        self.max_ns = self.max_ns.max(duration_ns);
        if let Some(name) = name {
            let entry = self.by_name.entry(name.to_string()).or_default();
            entry.count += 1;
            entry.total_ns = entry.total_ns.saturating_add(duration_ns);
            entry.max_ns = entry.max_ns.max(duration_ns);
        }
    }

    fn merge(&mut self, other: &JfrPauseStats) {
        self.count += other.count;
        self.total_ns = self.total_ns.saturating_add(other.total_ns);
        self.max_ns = self.max_ns.max(other.max_ns);
        for (name, stats) in &other.by_name {
            let entry = self.by_name.entry(name.clone()).or_default();
            entry.count += stats.count;
            entry.total_ns = entry.total_ns.saturating_add(stats.total_ns);
            entry.max_ns = entry.max_ns.max(stats.max_ns);
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "count": self.count,
            "total_ns": self.total_ns,
            "total_ms": self.total_ns as f64 / 1_000_000.0,
            "max_ns": self.max_ns,
            "max_ms": self.max_ns as f64 / 1_000_000.0,
            "by_name": self.by_name,
        })
    }
}

/// One JEP 520 `jdk.MethodTiming` method aggregate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrMethodTiming {
    pub method: String,
    pub invocations: u64,
    pub min_ns: Option<u64>,
    pub avg_ns: Option<u64>,
    pub max_ns: Option<u64>,
}

impl JfrMethodTiming {
    fn merge(&mut self, other: &JfrMethodTiming) {
        let total_invocations = self.invocations.saturating_add(other.invocations);
        let combined_avg = match (self.avg_ns, other.avg_ns) {
            (Some(a), Some(b)) if total_invocations > 0 => Some(
                ((u128::from(a) * u128::from(self.invocations)
                    + u128::from(b) * u128::from(other.invocations))
                    / u128::from(total_invocations)) as u64,
            ),
            (Some(a), Some(_)) => Some(a),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        self.invocations = total_invocations;
        self.min_ns = match (self.min_ns, other.min_ns) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        self.max_ns = match (self.max_ns, other.max_ns) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        self.avg_ns = combined_avg;
    }

    pub fn to_json(&self) -> Value {
        json!({
            "method": self.method,
            "invocations": self.invocations,
            "min_ns": self.min_ns,
            "avg_ns": self.avg_ns,
            "max_ns": self.max_ns,
            "min_ms": self.min_ns.map(|ns| ns as f64 / 1_000_000.0),
            "avg_ms": self.avg_ns.map(|ns| ns as f64 / 1_000_000.0),
            "max_ms": self.max_ns.map(|ns| ns as f64 / 1_000_000.0),
        })
    }
}

/// One Java method observed in `jdk.ExecutionSample` stack traces.
///
/// `samples` counts *self* samples (the method was the innermost frame) and
/// `inclusive_samples` counts every sample whose stack contained the method.
/// The two views are both retained because a JUring submission thread is often
/// sampled in `JUring.submitAndWaitForBatchResult` (self) while the FFM
/// `DowncallStub`/dispatcher frames only appear inclusively.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrExecutionMethod {
    pub method: String,
    pub class_name: String,
    pub method_name: String,
    pub line: Option<u32>,
    pub samples: u64,
    pub inclusive_samples: u64,
    pub native_samples: u64,
    #[serde(default)]
    pub line_counts: BTreeMap<u32, u64>,
}

impl JfrExecutionMethod {
    fn new(class_name: &str, method_name: &str) -> Self {
        Self {
            method: format!("{class_name}.{method_name}"),
            class_name: class_name.to_string(),
            method_name: method_name.to_string(),
            line: None,
            samples: 0,
            inclusive_samples: 0,
            native_samples: 0,
            line_counts: BTreeMap::new(),
        }
    }

    fn representative_line(&self) -> Option<u32> {
        self.line
    }

    fn refresh_line(&mut self) {
        self.line = self
            .line_counts
            .iter()
            .max_by(|(line_a, count_a), (line_b, count_b)| {
                count_a.cmp(count_b).then(line_b.cmp(line_a))
            })
            .map(|(line, _)| *line);
    }

    fn merge(&mut self, other: &JfrExecutionMethod) {
        self.samples = self.samples.saturating_add(other.samples);
        self.inclusive_samples = self
            .inclusive_samples
            .saturating_add(other.inclusive_samples);
        self.native_samples = self.native_samples.saturating_add(other.native_samples);
        for (line, count) in &other.line_counts {
            *self.line_counts.entry(*line).or_insert(0) += count;
        }
        self.refresh_line();
    }

    fn to_json(&self, total_samples: u64) -> Value {
        let line = self.representative_line();
        json!({
            "method": self.method,
            "class": self.class_name,
            "method_name": self.method_name,
            "line": line,
            "samples": self.samples,
            "inclusive_samples": self.inclusive_samples,
            "native_samples": self.native_samples,
            "pct": pct(self.samples, total_samples),
            "inclusive_pct": pct(self.inclusive_samples, total_samples),
        })
    }
}

/// Aggregated `jdk.ExecutionSample` data for one JVM (or the union across
/// JVMs).  Only the bounded top lists are serialized by [`Self::to_json`];
/// the maps are kept in memory so multi-PID captures merge exactly before the
/// top-N is selected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrExecutionSummary {
    pub event_count: u64,
    #[serde(default)]
    pub methods: BTreeMap<String, JfrExecutionMethod>,
    #[serde(default)]
    pub stacks: BTreeMap<String, u64>,
    #[serde(default)]
    pub threads: BTreeMap<String, u64>,
    #[serde(default)]
    pub states: BTreeMap<String, u64>,
    pub native_frames: u64,
    pub unknown_frames: u64,
    pub inlined_frames: u64,
    pub truncated_stacks: u64,
    pub empty_stacks: u64,
    pub unknown_self_samples: u64,
    pub events_truncated: bool,
}

impl JfrExecutionSummary {
    fn merge(&mut self, other: &JfrExecutionSummary) {
        self.event_count = self.event_count.saturating_add(other.event_count);
        for (method, stats) in &other.methods {
            self.methods
                .entry(method.clone())
                .and_modify(|existing| existing.merge(stats))
                .or_insert_with(|| stats.clone());
        }
        merge_counts(&mut self.stacks, &other.stacks);
        merge_counts(&mut self.threads, &other.threads);
        merge_counts(&mut self.states, &other.states);
        self.native_frames = self.native_frames.saturating_add(other.native_frames);
        self.unknown_frames = self.unknown_frames.saturating_add(other.unknown_frames);
        self.inlined_frames = self.inlined_frames.saturating_add(other.inlined_frames);
        self.truncated_stacks = self.truncated_stacks.saturating_add(other.truncated_stacks);
        self.empty_stacks = self.empty_stacks.saturating_add(other.empty_stacks);
        self.unknown_self_samples = self
            .unknown_self_samples
            .saturating_add(other.unknown_self_samples);
        self.events_truncated |= other.events_truncated;
    }

    fn record_event(&mut self, values: &Value) {
        self.event_count += 1;

        let thread = sampled_thread_name(values);
        *self.threads.entry(thread).or_insert(0) += 1;
        let state = values
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("<unknown>")
            .to_string();
        *self.states.entry(state).or_insert(0) += 1;

        let stack = match values.get("stackTrace") {
            Some(stack) if stack.is_object() => stack,
            _ => {
                self.empty_stacks += 1;
                return;
            }
        };
        if stack
            .get("truncated")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            self.truncated_stacks += 1;
        }
        let Some(frames) = stack.get("frames").and_then(Value::as_array) else {
            self.empty_stacks += 1;
            return;
        };
        if frames.is_empty() {
            self.empty_stacks += 1;
            return;
        }

        let mut stack_parts = Vec::with_capacity(frames.len());
        let mut self_method: Option<String> = None;
        let mut seen_methods: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        for (index, frame) in frames.iter().enumerate() {
            let frame_type = frame.get("type").and_then(Value::as_str);
            let line = frame
                .get("lineNumber")
                .and_then(Value::as_i64)
                .filter(|line| *line >= 0)
                .and_then(|line| u32::try_from(line).ok());
            match execution_frame_method(frame) {
                Some((class_name, method_name)) => {
                    let class_name = normalize_class_name(&class_name);
                    let is_native = frame_type == Some("Native");
                    let is_inlined = frame_type == Some("Inlined");
                    if is_native {
                        self.native_frames += 1;
                    }
                    if is_inlined {
                        self.inlined_frames += 1;
                    }
                    let method = format!("{class_name}.{method_name}");
                    // Inclusive time is per *sample*, not per frame: recursive
                    // or repeated frames must not push the percentage above
                    // 100% of the sampled events.
                    let first_in_stack = seen_methods.insert(method.clone());
                    let entry = self
                        .methods
                        .entry(method.clone())
                        .or_insert_with(|| JfrExecutionMethod::new(&class_name, &method_name));
                    if first_in_stack {
                        entry.inclusive_samples += 1;
                        if is_native {
                            entry.native_samples += 1;
                        }
                    }
                    if let Some(line) = line {
                        *entry.line_counts.entry(line).or_insert(0) += 1;
                        entry.refresh_line();
                    }
                    if index == 0 {
                        self_method = Some(method);
                    }
                    stack_parts.push(format_execution_frame(
                        &class_name,
                        &method_name,
                        line,
                        frame_type,
                    ));
                }
                None => {
                    self.unknown_frames += 1;
                    if index == 0 {
                        self.unknown_self_samples += 1;
                    }
                    stack_parts.push("[unknown]".to_string());
                }
            }
        }
        if let Some(method) = self_method.and_then(|method| self.methods.get_mut(&method)) {
            method.samples += 1;
        }
        // JFR frames are innermost-first; jprof folded stacks are stored
        // root-first, so reverse before joining to keep both views comparable.
        stack_parts.reverse();
        *self.stacks.entry(stack_parts.join(";")).or_insert(0) += 1;
    }

    /// Stable, bounded JSON shape for `sessions.config_json.jfr` and
    /// `get_overview`.
    pub fn to_json(&self) -> Value {
        let total = self.event_count;
        let mut by_self: Vec<&JfrExecutionMethod> = self.methods.values().collect();
        by_self.sort_by(|a, b| {
            b.samples
                .cmp(&a.samples)
                .then(b.inclusive_samples.cmp(&a.inclusive_samples))
                .then(a.method.cmp(&b.method))
        });
        let top_methods: Vec<Value> = by_self
            .iter()
            .take(MAX_JFR_EXECUTION_TOP)
            .map(|method| method.to_json(total))
            .collect();

        let mut by_inclusive: Vec<&JfrExecutionMethod> = self.methods.values().collect();
        by_inclusive.sort_by(|a, b| {
            b.inclusive_samples
                .cmp(&a.inclusive_samples)
                .then(b.samples.cmp(&a.samples))
                .then(a.method.cmp(&b.method))
        });
        let top_inclusive_methods: Vec<Value> = by_inclusive
            .iter()
            .take(MAX_JFR_EXECUTION_TOP)
            .map(|method| method.to_json(total))
            .collect();

        let mut stacks: Vec<(&String, &u64)> = self.stacks.iter().collect();
        stacks.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        let top_stacks: Vec<Value> = stacks
            .iter()
            .take(MAX_JFR_EXECUTION_TOP)
            .map(|(stack, samples)| {
                json!({
                    "stack": stack,
                    "samples": samples,
                    "pct": pct(**samples, total),
                })
            })
            .collect();

        let mut threads: Vec<(&String, &u64)> = self.threads.iter().collect();
        threads.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        let top_threads: Vec<Value> = threads
            .iter()
            .take(MAX_JFR_EXECUTION_TOP)
            .map(|(thread, samples)| {
                json!({
                    "thread": thread,
                    "samples": samples,
                    "pct": pct(**samples, total),
                })
            })
            .collect();

        json!({
            "available": self.event_count > 0,
            "sample_count": self.event_count,
            "event_count": self.event_count,
            "top_methods": top_methods,
            "top_inclusive_methods": top_inclusive_methods,
            "top_stacks": top_stacks,
            "top_threads": top_threads,
            "state_counts": self.states,
            "native_frames": self.native_frames,
            "unknown_frames": self.unknown_frames,
            "unknown_self_samples": self.unknown_self_samples,
            "inlined_frames": self.inlined_frames,
            "truncated_stacks": self.truncated_stacks,
            "empty_stacks": self.empty_stacks,
            "events_truncated": self.events_truncated,
            "max_events": MAX_JFR_EXECUTION_EVENTS,
            "max_top_rows": MAX_JFR_EXECUTION_TOP,
            "period": JFR_EXECUTION_PERIOD,
            "top_methods_note": "samples = innermost-frame (self) samples; inclusive_samples = samples containing the method anywhere in the stack",
        })
    }
}

/// JEP 509 `jdk.CPUTimeSample` aggregation plus the companion
/// `jdk.CPUTimeSamplesLost` counter.
///
/// CPU-time samples are produced by the Linux CPU timer, so a stack can
/// include native FFM frames executed on the thread even though the existing
/// `jdk.ExecutionSample` sampler does not see them.  The sample count is the
/// weight; JFR does not attach a per-sample duration, so no synthetic
/// nanoseconds are invented here.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrCpuTimeSummary {
    #[serde(default)]
    pub samples: JfrExecutionSummary,
    #[serde(default)]
    pub lost_samples: u64,
    #[serde(default)]
    pub lost_events: u64,
    #[serde(default)]
    pub sampling_period: Option<String>,
    #[serde(default)]
    pub biased_samples: u64,
}

impl JfrCpuTimeSummary {
    fn merge(&mut self, other: &JfrCpuTimeSummary) {
        self.samples.merge(&other.samples);
        self.lost_samples = self.lost_samples.saturating_add(other.lost_samples);
        self.lost_events = self.lost_events.saturating_add(other.lost_events);
        self.biased_samples = self.biased_samples.saturating_add(other.biased_samples);
        if self.sampling_period.is_none() {
            self.sampling_period = other.sampling_period.clone();
        }
    }

    fn record_event(&mut self, values: &Value) {
        if self.sampling_period.is_none() {
            self.sampling_period = values
                .get("samplingPeriod")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
        }
        if values
            .get("biased")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            self.biased_samples = self.biased_samples.saturating_add(1);
        }
        self.samples.record_event(values);
    }

    fn to_json(&self) -> Value {
        let mut value = self.samples.to_json();
        if let Value::Object(object) = &mut value {
            object.insert(
                "event".to_string(),
                Value::String(JFR_CPUTIME_EVENT.to_string()),
            );
            object.insert("lost_samples".to_string(), json!(self.lost_samples));
            object.insert("lost_events".to_string(), json!(self.lost_events));
            object.insert(
                "sampling_period".to_string(),
                self.sampling_period
                    .clone()
                    .map(Value::String)
                    .unwrap_or(Value::Null),
            );
            object.insert("biased_samples".to_string(), json!(self.biased_samples));
            object.insert(
                "throttle".to_string(),
                Value::String(JFR_CPUTIME_THROTTLE.to_string()),
            );
            object.insert("max_events".to_string(), json!(MAX_JFR_CPUTIME_EVENTS));
            object.insert("max_top_rows".to_string(), json!(MAX_JFR_CPUTIME_TOP));
            object.insert(
                "note".to_string(),
                Value::String(
                    "JEP 509 CPU-time samples (Linux, JDK 25+); a stack includes native \
                     FFM frames executed on the sampled thread. sample_count is the weight; \
                     JFR does not attach a per-sample duration, so no nanoseconds are \
                     synthesized. lost_samples is the sum of jdk.CPUTimeSamplesLost.lostSamples."
                        .to_string(),
                ),
            );
        }
        value
    }
}

fn pct(value: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        value as f64 * 100.0 / total as f64
    }
}

fn merge_counts(target: &mut BTreeMap<String, u64>, other: &BTreeMap<String, u64>) {
    for (key, count) in other {
        let entry = target.entry(key.clone()).or_insert(0);
        *entry = entry.saturating_add(*count);
    }
}

fn sampled_thread_name(values: &Value) -> String {
    let sampled = thread_name(values, "sampledThread");
    if sampled == "<unknown>" {
        // jdk.CPUTimeSample (JEP 509) carries `eventThread` instead of
        // `sampledThread`; falling back keeps per-thread attribution real
        // rather than labelling every CPU-time sample "<unknown>".
        thread_name(values, "eventThread")
    } else {
        sampled
    }
}

/// Thread name from a JFR event field such as `eventThread`, `sampledThread`
/// or `carrierThread`.  JFR can omit `javaName` for a native carrier thread,
/// so `osName` is the fallback; a missing thread is explicitly `<unknown>`.
fn thread_name(values: &Value, field: &str) -> String {
    let Some(thread) = values.get(field) else {
        return "<unknown>".to_string();
    };
    let java_name = thread.get("javaName").and_then(Value::as_str);
    let os_name = thread.get("osName").and_then(Value::as_str);
    java_name
        .or(os_name)
        .filter(|name| !name.is_empty())
        .unwrap_or("<unknown>")
        .to_string()
}

/// Root-first stack string for an allocation/monitor/pinning event, with the
/// same `[inlined]`/`[native]`/`:line` annotations as execution samples.
/// Returns `None` when the event has no usable stack; `Some((stack, true))`
/// when JFR marked the stack truncated.
fn java_stack_string(values: &Value) -> Option<(String, bool)> {
    let stack = values.get("stackTrace")?;
    if !stack.is_object() {
        return None;
    }
    let truncated = stack
        .get("truncated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let frames = stack.get("frames").and_then(Value::as_array)?;
    if frames.is_empty() {
        return None;
    }
    let mut parts = Vec::with_capacity(frames.len());
    for frame in frames {
        let frame_type = frame.get("type").and_then(Value::as_str);
        let line = frame
            .get("lineNumber")
            .and_then(Value::as_i64)
            .filter(|line| *line >= 0)
            .and_then(|line| u32::try_from(line).ok());
        match execution_frame_method(frame) {
            Some((class_name, method_name)) => parts.push(format_execution_frame(
                &normalize_class_name(&class_name),
                &method_name,
                line,
                frame_type,
            )),
            None => parts.push("[unknown]".to_string()),
        }
    }
    parts.reverse();
    Some((parts.join(";"), truncated))
}

/// `class` and `method` names from a JFR stack frame.  A frame with a null
/// method (or a method without a declaring class) is unknown, not a fabricated
/// Java frame.
fn execution_frame_method(frame: &Value) -> Option<(String, String)> {
    let method = frame.get("method")?;
    if method.is_null() {
        return None;
    }
    let class_name = method
        .get("type")
        .and_then(|class| class.get("name"))
        .and_then(Value::as_str)?;
    let method_name = method.get("name").and_then(Value::as_str)?;
    if class_name.is_empty() || method_name.is_empty() {
        return None;
    }
    Some((class_name.to_string(), method_name.to_string()))
}

fn normalize_class_name(class_name: &str) -> String {
    class_name.replace('/', ".")
}

fn format_execution_frame(
    class_name: &str,
    method_name: &str,
    line: Option<u32>,
    frame_type: Option<&str>,
) -> String {
    let mut text = format!("{class_name}.{method_name}");
    if let Some(line) = line {
        text.push_str(&format!(":{line}"));
    }
    match frame_type {
        Some("Inlined") => text.push_str("[inlined]"),
        Some("Native") => text.push_str("[native]"),
        _ => {}
    }
    text
}

/// Counters for one sampled allocation class, stack or thread.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrAllocationBucket {
    pub samples: u64,
    pub weight_bytes: u64,
}

impl JfrAllocationBucket {
    fn record(&mut self, weight_bytes: u64) {
        self.samples = self.samples.saturating_add(1);
        self.weight_bytes = self.weight_bytes.saturating_add(weight_bytes);
    }

    fn merge(&mut self, other: &JfrAllocationBucket) {
        self.samples = self.samples.saturating_add(other.samples);
        self.weight_bytes = self.weight_bytes.saturating_add(other.weight_bytes);
    }

    fn to_json(&self, total_weight: u64) -> Value {
        json!({
            "samples": self.samples,
            "weight_bytes": self.weight_bytes,
            "weight_mib": self.weight_bytes as f64 / (1024.0 * 1024.0),
            "weight_pct": pct(self.weight_bytes, total_weight),
        })
    }
}

/// Aggregated `jdk.ObjectAllocationSample` data.
///
/// `weight_bytes` is JFR's *sampled* allocation estimate (the event's
/// `weight` field), not an exact accounting of every allocation.  The JDK
/// throttle in `profile.jfc` is recorded in [`JFR_ALLOCATION_THROTTLE`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrAllocationSummary {
    pub event_count: u64,
    pub sampled_weight_bytes: u64,
    #[serde(default)]
    pub classes: BTreeMap<String, JfrAllocationBucket>,
    #[serde(default)]
    pub stacks: BTreeMap<String, JfrAllocationBucket>,
    #[serde(default)]
    pub threads: BTreeMap<String, JfrAllocationBucket>,
    pub missing_weight_events: u64,
    pub unknown_class_events: u64,
    pub empty_stacks: u64,
    pub truncated_stacks: u64,
    pub events_truncated: bool,
}

impl JfrAllocationSummary {
    fn record_event(&mut self, values: &Value) {
        if self.event_count >= MAX_JFR_ALLOCATION_EVENTS {
            self.events_truncated = true;
            return;
        }
        self.event_count += 1;
        let weight = values.get("weight").and_then(Value::as_u64);
        let weight = match weight {
            Some(weight) => weight,
            None => {
                self.missing_weight_events += 1;
                0
            }
        };
        self.sampled_weight_bytes = self.sampled_weight_bytes.saturating_add(weight);

        let class_name = values
            .get("objectClass")
            .and_then(|class| class.get("name"))
            .and_then(Value::as_str)
            .map(normalize_class_name)
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| {
                self.unknown_class_events += 1;
                "<unknown>".to_string()
            });
        self.classes.entry(class_name).or_default().record(weight);

        let thread = thread_name(values, "eventThread");
        self.threads.entry(thread).or_default().record(weight);

        match java_stack_string(values) {
            Some((stack, truncated)) => {
                if truncated {
                    self.truncated_stacks += 1;
                }
                self.stacks.entry(stack).or_default().record(weight);
            }
            None => self.empty_stacks += 1,
        }
    }

    fn merge(&mut self, other: &JfrAllocationSummary) {
        self.event_count = self.event_count.saturating_add(other.event_count);
        self.sampled_weight_bytes = self
            .sampled_weight_bytes
            .saturating_add(other.sampled_weight_bytes);
        merge_allocation_buckets(&mut self.classes, &other.classes);
        merge_allocation_buckets(&mut self.stacks, &other.stacks);
        merge_allocation_buckets(&mut self.threads, &other.threads);
        self.missing_weight_events = self
            .missing_weight_events
            .saturating_add(other.missing_weight_events);
        self.unknown_class_events = self
            .unknown_class_events
            .saturating_add(other.unknown_class_events);
        self.empty_stacks = self.empty_stacks.saturating_add(other.empty_stacks);
        self.truncated_stacks = self.truncated_stacks.saturating_add(other.truncated_stacks);
        self.events_truncated |= other.events_truncated;
    }

    pub fn to_json(&self) -> Value {
        let total_weight = self.sampled_weight_bytes;
        let mut classes: Vec<(&String, &JfrAllocationBucket)> = self.classes.iter().collect();
        classes.sort_by(sort_allocation_buckets);
        let top_classes: Vec<Value> = classes
            .iter()
            .take(MAX_JFR_ALLOCATION_TOP)
            .map(|(class_name, bucket)| {
                let mut value = bucket.to_json(total_weight);
                if let Value::Object(map) = &mut value {
                    map.insert("class".to_string(), json!(class_name));
                }
                value
            })
            .collect();

        let mut stacks: Vec<(&String, &JfrAllocationBucket)> = self.stacks.iter().collect();
        stacks.sort_by(sort_allocation_buckets);
        let top_stacks: Vec<Value> = stacks
            .iter()
            .take(MAX_JFR_ALLOCATION_TOP)
            .map(|(stack, bucket)| {
                let mut value = bucket.to_json(total_weight);
                if let Value::Object(map) = &mut value {
                    map.insert("stack".to_string(), json!(stack));
                }
                value
            })
            .collect();

        let mut threads: Vec<(&String, &JfrAllocationBucket)> = self.threads.iter().collect();
        threads.sort_by(sort_allocation_buckets);
        let top_threads: Vec<Value> = threads
            .iter()
            .take(MAX_JFR_ALLOCATION_TOP)
            .map(|(thread, bucket)| {
                let mut value = bucket.to_json(total_weight);
                if let Value::Object(map) = &mut value {
                    map.insert("thread".to_string(), json!(thread));
                }
                value
            })
            .collect();

        json!({
            "available": self.event_count > 0,
            "event_count": self.event_count,
            "sample_count": self.event_count,
            "sampled_weight_bytes": total_weight,
            "sampled_weight_mib": total_weight as f64 / (1024.0 * 1024.0),
            "top_classes": top_classes,
            "top_stacks": top_stacks,
            "top_threads": top_threads,
            "missing_weight_events": self.missing_weight_events,
            "unknown_class_events": self.unknown_class_events,
            "empty_stacks": self.empty_stacks,
            "truncated_stacks": self.truncated_stacks,
            "events_truncated": self.events_truncated,
            "max_events": MAX_JFR_ALLOCATION_EVENTS,
            "max_top_rows": MAX_JFR_ALLOCATION_TOP,
            "throttle": JFR_ALLOCATION_THROTTLE,
            "note": "weight_bytes is the sum of JFR jdk.ObjectAllocationSample.weight estimates under the profile.jfc throttle; it is a sampled estimate, not exact allocated bytes",
        })
    }
}

fn sort_allocation_buckets(
    a: &(&String, &JfrAllocationBucket),
    b: &(&String, &JfrAllocationBucket),
) -> std::cmp::Ordering {
    b.1.weight_bytes
        .cmp(&a.1.weight_bytes)
        .then(b.1.samples.cmp(&a.1.samples))
        .then(a.0.cmp(b.0))
}

fn merge_allocation_buckets(
    target: &mut BTreeMap<String, JfrAllocationBucket>,
    other: &BTreeMap<String, JfrAllocationBucket>,
) {
    for (key, bucket) in other {
        target.entry(key.clone()).or_default().merge(bucket);
    }
}

/// Count and duration for one monitor class, stack or thread.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrDurationBucket {
    pub count: u64,
    pub total_ns: u64,
    pub max_ns: u64,
}

impl JfrDurationBucket {
    fn record(&mut self, duration_ns: u64) {
        self.count = self.count.saturating_add(1);
        self.total_ns = self.total_ns.saturating_add(duration_ns);
        self.max_ns = self.max_ns.max(duration_ns);
    }

    fn merge(&mut self, other: &JfrDurationBucket) {
        self.count = self.count.saturating_add(other.count);
        self.total_ns = self.total_ns.saturating_add(other.total_ns);
        self.max_ns = self.max_ns.max(other.max_ns);
    }

    fn to_json(&self) -> Value {
        json!({
            "count": self.count,
            "total_ns": self.total_ns,
            "total_ms": self.total_ns as f64 / 1_000_000.0,
            "max_ns": self.max_ns,
            "max_ms": self.max_ns as f64 / 1_000_000.0,
        })
    }
}

/// Aggregated `jdk.JavaMonitorEnter` (monitor contention) data.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrMonitorSummary {
    pub event_count: u64,
    pub total_ns: u64,
    pub max_ns: u64,
    #[serde(default)]
    pub by_monitor_class: BTreeMap<String, JfrDurationBucket>,
    #[serde(default)]
    pub stacks: BTreeMap<String, JfrDurationBucket>,
    #[serde(default)]
    pub threads: BTreeMap<String, JfrDurationBucket>,
    pub missing_duration_events: u64,
    pub empty_stacks: u64,
    pub truncated_stacks: u64,
    pub events_truncated: bool,
}

impl JfrMonitorSummary {
    fn record_event(&mut self, values: &Value) {
        if self.event_count >= MAX_JFR_MONITOR_EVENTS {
            self.events_truncated = true;
            return;
        }
        self.event_count += 1;
        let duration_ns = values
            .get("duration")
            .and_then(Value::as_str)
            .and_then(|value| parse_iso_duration_ns(value).ok());
        let duration_ns = match duration_ns {
            Some(duration_ns) => duration_ns,
            None => {
                self.missing_duration_events += 1;
                0
            }
        };
        self.total_ns = self.total_ns.saturating_add(duration_ns);
        self.max_ns = self.max_ns.max(duration_ns);

        let monitor_class = values
            .get("monitorClass")
            .and_then(|class| class.get("name"))
            .and_then(Value::as_str)
            .map(normalize_class_name)
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| "<unknown>".to_string());
        self.by_monitor_class
            .entry(monitor_class)
            .or_default()
            .record(duration_ns);

        let thread = thread_name(values, "eventThread");
        self.threads.entry(thread).or_default().record(duration_ns);

        match java_stack_string(values) {
            Some((stack, truncated)) => {
                if truncated {
                    self.truncated_stacks += 1;
                }
                self.stacks.entry(stack).or_default().record(duration_ns);
            }
            None => self.empty_stacks += 1,
        }
    }

    fn merge(&mut self, other: &JfrMonitorSummary) {
        self.event_count = self.event_count.saturating_add(other.event_count);
        self.total_ns = self.total_ns.saturating_add(other.total_ns);
        self.max_ns = self.max_ns.max(other.max_ns);
        merge_duration_buckets(&mut self.by_monitor_class, &other.by_monitor_class);
        merge_duration_buckets(&mut self.stacks, &other.stacks);
        merge_duration_buckets(&mut self.threads, &other.threads);
        self.missing_duration_events = self
            .missing_duration_events
            .saturating_add(other.missing_duration_events);
        self.empty_stacks = self.empty_stacks.saturating_add(other.empty_stacks);
        self.truncated_stacks = self.truncated_stacks.saturating_add(other.truncated_stacks);
        self.events_truncated |= other.events_truncated;
    }

    pub fn to_json(&self) -> Value {
        let top_monitor_classes =
            duration_rows(&self.by_monitor_class, MAX_JFR_MONITOR_TOP, "monitor_class");
        let top_stacks = duration_rows(&self.stacks, MAX_JFR_MONITOR_TOP, "stack");
        let top_threads = duration_rows(&self.threads, MAX_JFR_MONITOR_TOP, "thread");
        json!({
            "available": self.event_count > 0,
            "event_count": self.event_count,
            "total_ns": self.total_ns,
            "total_ms": self.total_ns as f64 / 1_000_000.0,
            "max_ns": self.max_ns,
            "max_ms": self.max_ns as f64 / 1_000_000.0,
            "top_monitor_classes": top_monitor_classes,
            "top_stacks": top_stacks,
            "top_threads": top_threads,
            "missing_duration_events": self.missing_duration_events,
            "empty_stacks": self.empty_stacks,
            "truncated_stacks": self.truncated_stacks,
            "events_truncated": self.events_truncated,
            "max_events": MAX_JFR_MONITOR_EVENTS,
            "max_top_rows": MAX_JFR_MONITOR_TOP,
            "threshold": JFR_MONITOR_THRESHOLD,
            "note": "jdk.JavaMonitorEnter duration is the time a Java thread spent blocked entering a monitor; profile.jfc only emits events at or above the locking threshold",
        })
    }
}

fn merge_duration_buckets(
    target: &mut BTreeMap<String, JfrDurationBucket>,
    other: &BTreeMap<String, JfrDurationBucket>,
) {
    for (key, bucket) in other {
        target.entry(key.clone()).or_default().merge(bucket);
    }
}

fn duration_rows(
    buckets: &BTreeMap<String, JfrDurationBucket>,
    limit: usize,
    label: &str,
) -> Vec<Value> {
    let mut rows: Vec<(&String, &JfrDurationBucket)> = buckets.iter().collect();
    rows.sort_by(|a, b| {
        b.1.total_ns
            .cmp(&a.1.total_ns)
            .then(b.1.count.cmp(&a.1.count))
            .then(b.1.max_ns.cmp(&a.1.max_ns))
            .then(a.0.cmp(b.0))
    });
    rows.iter()
        .take(limit)
        .map(|(name, bucket)| {
            let mut value = bucket.to_json();
            if let Value::Object(map) = &mut value {
                map.insert(label.to_string(), json!(name));
            }
            value
        })
        .collect()
}

/// Aggregated `jdk.VirtualThreadPinned` data.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrPinnedSummary {
    pub event_count: u64,
    pub total_ns: u64,
    pub max_ns: u64,
    #[serde(default)]
    pub reasons: BTreeMap<String, u64>,
    #[serde(default)]
    pub blocking_operations: BTreeMap<String, u64>,
    #[serde(default)]
    pub carriers: BTreeMap<String, JfrDurationBucket>,
    #[serde(default)]
    pub stacks: BTreeMap<String, JfrDurationBucket>,
    #[serde(default)]
    pub threads: BTreeMap<String, JfrDurationBucket>,
    pub missing_duration_events: u64,
    pub empty_stacks: u64,
    pub truncated_stacks: u64,
    pub events_truncated: bool,
}

impl JfrPinnedSummary {
    fn record_event(&mut self, values: &Value) {
        if self.event_count >= MAX_JFR_PINNED_EVENTS {
            self.events_truncated = true;
            return;
        }
        self.event_count += 1;
        let duration_ns = values
            .get("duration")
            .and_then(Value::as_str)
            .and_then(|value| parse_iso_duration_ns(value).ok());
        let duration_ns = match duration_ns {
            Some(duration_ns) => duration_ns,
            None => {
                self.missing_duration_events += 1;
                0
            }
        };
        self.total_ns = self.total_ns.saturating_add(duration_ns);
        self.max_ns = self.max_ns.max(duration_ns);

        let reason = values
            .get("pinnedReason")
            .and_then(Value::as_str)
            .filter(|reason| !reason.is_empty())
            .unwrap_or("<unknown>");
        *self.reasons.entry(reason.to_string()).or_insert(0) += 1;
        let operation = values
            .get("blockingOperation")
            .and_then(Value::as_str)
            .filter(|operation| !operation.is_empty())
            .unwrap_or("<unknown>");
        *self
            .blocking_operations
            .entry(operation.to_string())
            .or_insert(0) += 1;

        let carrier = thread_name(values, "carrierThread");
        self.carriers
            .entry(carrier)
            .or_default()
            .record(duration_ns);
        let thread = thread_name(values, "eventThread");
        self.threads.entry(thread).or_default().record(duration_ns);

        match java_stack_string(values) {
            Some((stack, truncated)) => {
                if truncated {
                    self.truncated_stacks += 1;
                }
                self.stacks.entry(stack).or_default().record(duration_ns);
            }
            None => self.empty_stacks += 1,
        }
    }

    fn merge(&mut self, other: &JfrPinnedSummary) {
        self.event_count = self.event_count.saturating_add(other.event_count);
        self.total_ns = self.total_ns.saturating_add(other.total_ns);
        self.max_ns = self.max_ns.max(other.max_ns);
        merge_counts(&mut self.reasons, &other.reasons);
        merge_counts(&mut self.blocking_operations, &other.blocking_operations);
        merge_duration_buckets(&mut self.carriers, &other.carriers);
        merge_duration_buckets(&mut self.stacks, &other.stacks);
        merge_duration_buckets(&mut self.threads, &other.threads);
        self.missing_duration_events = self
            .missing_duration_events
            .saturating_add(other.missing_duration_events);
        self.empty_stacks = self.empty_stacks.saturating_add(other.empty_stacks);
        self.truncated_stacks = self.truncated_stacks.saturating_add(other.truncated_stacks);
        self.events_truncated |= other.events_truncated;
    }

    pub fn to_json(&self) -> Value {
        json!({
            "available": self.event_count > 0,
            "event_count": self.event_count,
            "total_ns": self.total_ns,
            "total_ms": self.total_ns as f64 / 1_000_000.0,
            "max_ns": self.max_ns,
            "max_ms": self.max_ns as f64 / 1_000_000.0,
            "reasons": self.reasons,
            "blocking_operations": self.blocking_operations,
            "top_carriers": duration_rows(&self.carriers, MAX_JFR_PINNED_TOP, "carrier"),
            "top_stacks": duration_rows(&self.stacks, MAX_JFR_PINNED_TOP, "stack"),
            "top_threads": duration_rows(&self.threads, MAX_JFR_PINNED_TOP, "thread"),
            "missing_duration_events": self.missing_duration_events,
            "empty_stacks": self.empty_stacks,
            "truncated_stacks": self.truncated_stacks,
            "events_truncated": self.events_truncated,
            "max_events": MAX_JFR_PINNED_EVENTS,
            "max_top_rows": MAX_JFR_PINNED_TOP,
            "threshold": JFR_PINNED_THRESHOLD,
            "note": "a virtual thread pinned its carrier while blocking; JDK 24+ no longer pins on synchronized, so remaining events usually come from native/VM frames or class initialization",
        })
    }
}

/// One sampled old object that survived GC, with its allocation stack.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrOldObjectSample {
    pub object_class: String,
    pub object_size: u64,
    pub array_elements: Option<u64>,
    pub age_ns: Option<u64>,
    pub allocation_time: Option<String>,
    pub allocation_time_ns: Option<i64>,
    pub last_known_heap_usage: Option<u64>,
    pub stack: Option<String>,
    pub stack_truncated: bool,
}

impl JfrOldObjectSample {
    fn record_event(&mut self, values: &Value) {
        self.object_class = values
            .pointer("/object/type/name")
            .and_then(Value::as_str)
            .map(normalize_class_name)
            .filter(|class| !class.is_empty())
            .unwrap_or_else(|| "<unknown>".to_string());
        self.object_size = values
            .get("objectSize")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        self.array_elements = values.get("arrayElements").and_then(Value::as_u64);
        self.age_ns = values
            .get("objectAge")
            .and_then(Value::as_str)
            .and_then(|value| parse_iso_duration_ns(value).ok());
        self.allocation_time = values
            .get("allocationTime")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        self.allocation_time_ns = self
            .allocation_time
            .as_deref()
            .and_then(|value| crate::jfr_custom::parse_jfr_timestamp_ns(value).ok());
        self.last_known_heap_usage = values.get("lastKnownHeapUsage").and_then(Value::as_u64);
        if let Some((stack, truncated)) = java_stack_string(values) {
            self.stack = Some(stack);
            self.stack_truncated = truncated;
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "class": self.object_class,
            "object_size": self.object_size,
            "object_size_mib": self.object_size as f64 / (1024.0 * 1024.0),
            "array_elements": self.array_elements,
            "age_ns": self.age_ns,
            "age_ms": self.age_ns.map(|ns| ns as f64 / 1_000_000.0),
            "allocation_time": self.allocation_time,
            "allocation_time_ns": self.allocation_time_ns,
            "last_known_heap_usage": self.last_known_heap_usage,
            "stack": self.stack,
            "stack_truncated": self.stack_truncated,
        })
    }
}

/// One periodic `jdk.GCHeapMemoryUsage` point for the heap timeline.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrHeapMemoryPoint {
    pub ts_ns: Option<i64>,
    pub start_time: Option<String>,
    pub used: u64,
    pub committed: Option<u64>,
    pub max: Option<u64>,
}

/// One `jdk.GCHeapSummary` point for the heap timeline.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrHeapGcPoint {
    pub ts_ns: Option<i64>,
    pub start_time: Option<String>,
    pub gc_id: Option<u64>,
    pub when: String,
    pub heap_used: u64,
}

/// Heap memory/GC summary and bounded leak suspects (`jdk.OldObjectSample`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrHeapSummary {
    pub memory_samples: u64,
    pub used_last: Option<u64>,
    pub committed_last: Option<u64>,
    pub max_last: Option<u64>,
    pub used_min: Option<u64>,
    pub used_max: Option<u64>,
    pub gc_summary_events: u64,
    pub before_gc_last: Option<u64>,
    pub after_gc_last: Option<u64>,
    pub after_gc_min: Option<u64>,
    pub after_gc_max: Option<u64>,
    pub max_heap_bytes: Option<u64>,
    pub min_heap_bytes: Option<u64>,
    pub initial_heap_bytes: Option<u64>,
    pub old_object_events: u64,
    pub old_objects_truncated: bool,
    pub old_objects: Vec<JfrOldObjectSample>,
    pub memory_series: Vec<JfrHeapMemoryPoint>,
    pub gc_series: Vec<JfrHeapGcPoint>,
    pub series_truncated: bool,
}

impl JfrHeapSummary {
    fn record_memory(&mut self, values: &Value) {
        self.memory_samples = self.memory_samples.saturating_add(1);
        let used = values.get("used").and_then(Value::as_u64);
        let committed = values.get("committed").and_then(Value::as_u64);
        let max = values.get("max").and_then(Value::as_u64);
        self.used_last = used.or(self.used_last);
        self.committed_last = committed.or(self.committed_last);
        self.max_last = max.or(self.max_last);
        if let Some(used) = used {
            self.used_min = Some(self.used_min.map_or(used, |current| current.min(used)));
            self.used_max = Some(self.used_max.map_or(used, |current| current.max(used)));
            self.memory_series.push(JfrHeapMemoryPoint {
                ts_ns: event_timestamp_ns(values),
                start_time: values
                    .get("startTime")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                used,
                committed,
                max,
            });
            self.trim_series();
        }
    }

    fn record_gc_summary(&mut self, values: &Value) {
        self.gc_summary_events = self.gc_summary_events.saturating_add(1);
        let used = values.get("heapUsed").and_then(Value::as_u64);
        let Some(used) = used else {
            return;
        };
        let when = values
            .get("when")
            .and_then(Value::as_str)
            .unwrap_or("<unknown>")
            .to_string();
        match when.as_str() {
            "Before GC" => self.before_gc_last = Some(used),
            "After GC" => {
                self.after_gc_last = Some(used);
                self.after_gc_min =
                    Some(self.after_gc_min.map_or(used, |current| current.min(used)));
                self.after_gc_max =
                    Some(self.after_gc_max.map_or(used, |current| current.max(used)));
            }
            _ => {}
        }
        self.gc_series.push(JfrHeapGcPoint {
            ts_ns: event_timestamp_ns(values),
            start_time: values
                .get("startTime")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            gc_id: values.get("gcId").and_then(Value::as_u64),
            when,
            heap_used: used,
        });
        self.trim_series();
    }

    fn trim_series(&mut self) {
        if self.memory_series.len() > MAX_JFR_HEAP_SERIES {
            let excess = self.memory_series.len() - MAX_JFR_HEAP_SERIES;
            self.memory_series.drain(0..excess);
            self.series_truncated = true;
        }
        if self.gc_series.len() > MAX_JFR_HEAP_SERIES {
            let excess = self.gc_series.len() - MAX_JFR_HEAP_SERIES;
            self.gc_series.drain(0..excess);
            self.series_truncated = true;
        }
    }

    fn record_configuration(&mut self, values: &Value) {
        self.max_heap_bytes = values
            .get("maxSize")
            .and_then(Value::as_u64)
            .or(self.max_heap_bytes);
        self.min_heap_bytes = values
            .get("minSize")
            .and_then(Value::as_u64)
            .or(self.min_heap_bytes);
        self.initial_heap_bytes = values
            .get("initialSize")
            .and_then(Value::as_u64)
            .or(self.initial_heap_bytes);
    }

    fn record_old_object(&mut self, values: &Value) {
        if self.old_object_events >= MAX_JFR_OLD_OBJECT_EVENTS {
            self.old_objects_truncated = true;
            return;
        }
        self.old_object_events = self.old_object_events.saturating_add(1);
        let mut sample = JfrOldObjectSample::default();
        sample.record_event(values);
        self.old_objects.push(sample);
        if self.old_objects.len() >= MAX_JFR_OLD_OBJECT_TOP * 2 {
            self.trim_old_objects();
        }
    }

    fn trim_old_objects(&mut self) {
        self.old_objects.sort_by(|a, b| {
            b.object_size
                .cmp(&a.object_size)
                .then_with(|| a.object_class.cmp(&b.object_class))
        });
        self.old_objects.truncate(MAX_JFR_OLD_OBJECT_TOP);
    }

    fn merge(&mut self, other: &Self) {
        self.memory_samples = self.memory_samples.saturating_add(other.memory_samples);
        self.gc_summary_events = self
            .gc_summary_events
            .saturating_add(other.gc_summary_events);
        self.old_object_events = self
            .old_object_events
            .saturating_add(other.old_object_events);
        self.old_objects_truncated |= other.old_objects_truncated;
        self.used_last = other.used_last.or(self.used_last);
        self.committed_last = other.committed_last.or(self.committed_last);
        self.max_last = other.max_last.or(self.max_last);
        self.before_gc_last = other.before_gc_last.or(self.before_gc_last);
        self.after_gc_last = other.after_gc_last.or(self.after_gc_last);
        self.max_heap_bytes = match (self.max_heap_bytes, other.max_heap_bytes) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        self.min_heap_bytes = match (self.min_heap_bytes, other.min_heap_bytes) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        self.initial_heap_bytes = other.initial_heap_bytes.or(self.initial_heap_bytes);
        self.used_min = min_option(self.used_min, other.used_min);
        self.used_max = max_option(self.used_max, other.used_max);
        self.after_gc_min = min_option(self.after_gc_min, other.after_gc_min);
        self.after_gc_max = max_option(self.after_gc_max, other.after_gc_max);
        self.old_objects.extend(other.old_objects.iter().cloned());
        self.trim_old_objects();
        self.memory_series
            .extend(other.memory_series.iter().cloned());
        self.memory_series
            .sort_by_key(|point| point.ts_ns.unwrap_or(i64::MIN));
        self.gc_series.extend(other.gc_series.iter().cloned());
        self.gc_series
            .sort_by_key(|point| point.ts_ns.unwrap_or(i64::MIN));
        self.series_truncated |= other.series_truncated;
        self.trim_series();
    }

    fn available(&self) -> bool {
        self.memory_samples > 0
            || self.gc_summary_events > 0
            || self.max_heap_bytes.is_some()
            || self.old_object_events > 0
    }

    fn old_object_reason(&self) -> String {
        if self.old_object_events == 0 {
            "jfr print returned 0 jdk.OldObjectSample events; only old-generation objects that survive GC are sampled, so a short/young workload can legitimately report none"
                .to_string()
        } else {
            format!(
                "parsed {} jdk.OldObjectSample event(s); top {} by shallow object size",
                self.old_object_events,
                self.old_objects.len()
            )
        }
    }

    fn to_json(&self) -> Value {
        let mut sorted_old_objects = self.old_objects.clone();
        sorted_old_objects.sort_by(|a, b| {
            b.object_size
                .cmp(&a.object_size)
                .then_with(|| a.object_class.cmp(&b.object_class))
        });
        let old_objects: Vec<Value> = sorted_old_objects
            .iter()
            .take(MAX_JFR_OLD_OBJECT_TOP)
            .map(JfrOldObjectSample::to_json)
            .collect();
        let memory_series: Vec<Value> = self
            .memory_series
            .iter()
            .map(|point| {
                json!({
                    "ts_ns": point.ts_ns,
                    "start_time": point.start_time,
                    "used": point.used,
                    "used_mib": point.used as f64 / (1024.0 * 1024.0),
                    "committed": point.committed,
                    "max": point.max,
                })
            })
            .collect();
        let gc_series: Vec<Value> = self
            .gc_series
            .iter()
            .map(|point| {
                json!({
                    "ts_ns": point.ts_ns,
                    "start_time": point.start_time,
                    "gc_id": point.gc_id,
                    "when": point.when,
                    "heap_used": point.heap_used,
                    "heap_used_mib": point.heap_used as f64 / (1024.0 * 1024.0),
                })
            })
            .collect();
        json!({
            "available": self.available(),
            "reason": if self.available() {
                format!(
                    "parsed {} GCHeapMemoryUsage, {} GCHeapSummary and {} OldObjectSample event(s)",
                    self.memory_samples, self.gc_summary_events, self.old_object_events
                )
            } else {
                "jfr print returned no heap events; GCHeapMemoryUsage/GCHeapSummary/OldObjectSample may be disabled or no GC occurred during the window".to_string()
            },
            "max_heap_bytes": self.max_heap_bytes,
            "max_heap_mib": self.max_heap_bytes.map(|v| v as f64 / (1024.0 * 1024.0)),
            "min_heap_bytes": self.min_heap_bytes,
            "initial_heap_bytes": self.initial_heap_bytes,
            "memory_usage": {
                "samples": self.memory_samples,
                "used_last": self.used_last,
                "committed_last": self.committed_last,
                "max_last": self.max_last,
                "used_min": self.used_min,
                "used_max": self.used_max,
                "note": "last values are from the last parsed GCHeapMemoryUsage in the aggregate; per_jvm is authoritative for multi-JVM captures",
            },
            "gc_summary": {
                "events": self.gc_summary_events,
                "before_gc_last": self.before_gc_last,
                "after_gc_last": self.after_gc_last,
                "after_gc_min": self.after_gc_min,
                "after_gc_max": self.after_gc_max,
            },
            "series_truncated": self.series_truncated,
            "memory_series": memory_series,
            "gc_series": gc_series,
            "old_object_samples": {
                "available": self.old_object_events > 0,
                "reason": self.old_object_reason(),
                "event_count": self.old_object_events,
                "events_truncated": self.old_objects_truncated,
                "max_events": MAX_JFR_OLD_OBJECT_EVENTS,
                "max_rows": MAX_JFR_OLD_OBJECT_TOP,
                "note": "OldObjectSample is a sampled leak-suspect view; object_size is shallow size, not retained size",
                "top": old_objects,
            },
        })
    }
}

fn event_timestamp_ns(values: &Value) -> Option<i64> {
    values
        .get("startTime")
        .and_then(Value::as_str)
        .and_then(|value| crate::jfr_custom::parse_jfr_timestamp_ns(value).ok())
}

fn min_option(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

fn max_option(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    }
}

/// Parsed JFR summary for one target JVM (or the union across JVMs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrSummary {
    pub gc_phase_pause: JfrPauseStats,
    pub safepoint_begin: JfrPauseStats,
    pub safepoint_end: JfrPauseStats,
    pub method_timing: Vec<JfrMethodTiming>,
    #[serde(default)]
    pub execution: JfrExecutionSummary,
    #[serde(default)]
    pub allocation: JfrAllocationSummary,
    #[serde(default)]
    pub monitor: JfrMonitorSummary,
    #[serde(default)]
    pub pinned: JfrPinnedSummary,
    #[serde(default)]
    pub heap: JfrHeapSummary,
    /// JEP 509 `jdk.CPUTimeSample` stacks and lost-sample counter (JDK 25+
    /// on Linux).  Kept separate from `execution` because the sampling
    /// mechanism, weight and lost-sample accounting differ.
    #[serde(default)]
    pub cputime: JfrCpuTimeSummary,
    /// Arbitrary application JFR events requested by the caller.  The map is
    /// keyed by the exact event type and contains bounded field aggregates.
    #[serde(default)]
    pub custom: BTreeMap<String, JfrCustomEventSummary>,
    /// Paired start/end application events (queue residence).
    #[serde(default)]
    pub custom_pairs: BTreeMap<String, JfrPairSummary>,
    /// Bounded per-group, per-bucket series for numeric application fields.
    #[serde(default)]
    pub custom_series: BTreeMap<String, JfrSeriesSummary>,
}

impl JfrSummary {
    fn merge(&mut self, other: &JfrSummary) {
        self.gc_phase_pause.merge(&other.gc_phase_pause);
        self.safepoint_begin.merge(&other.safepoint_begin);
        self.safepoint_end.merge(&other.safepoint_end);
        self.execution.merge(&other.execution);
        self.allocation.merge(&other.allocation);
        self.monitor.merge(&other.monitor);
        self.pinned.merge(&other.pinned);
        self.heap.merge(&other.heap);
        self.cputime.merge(&other.cputime);
        merge_custom_event_maps(&mut self.custom, &other.custom);
        merge_custom_pair_maps(&mut self.custom_pairs, &other.custom_pairs);
        merge_custom_series_maps(&mut self.custom_series, &other.custom_series);
        for method in &other.method_timing {
            if let Some(existing) = self
                .method_timing
                .iter_mut()
                .find(|existing| existing.method == method.method)
            {
                existing.merge(method);
            } else {
                self.method_timing.push(method.clone());
            }
        }
        self.method_timing.sort_by(|a, b| {
            b.invocations
                .cmp(&a.invocations)
                .then(a.method.cmp(&b.method))
        });
    }

    /// Safepoint pause time.  `jdk.SafepointBegin.duration` spans the whole
    /// safepoint; `jdk.SafepointEnd` is reported separately and is not added
    /// (that would double count).
    pub fn safepoint_pause_total_ns(&self) -> u64 {
        self.safepoint_begin.total_ns
    }

    pub fn to_json(&self) -> Value {
        json!({
            "gc_phase_pause": self.gc_phase_pause.to_json(),
            "safepoint": {
                "begin": self.safepoint_begin.to_json(),
                "end": self.safepoint_end.to_json(),
                "pause_total_ns": self.safepoint_pause_total_ns(),
                "pause_total_ms": self.safepoint_pause_total_ns() as f64 / 1_000_000.0,
                "pause_source": "sum(jdk.SafepointBegin.duration); jdk.SafepointEnd is reported separately and not added",
            },
            "method_timing": self.method_timing.iter().map(JfrMethodTiming::to_json).collect::<Vec<_>>(),
            "execution_samples": self.execution.to_json(),
            "allocation_samples": self.allocation.to_json(),
            "monitor_enter": self.monitor.to_json(),
            "virtual_thread_pinned": self.pinned.to_json(),
            "heap": self.heap.to_json(),
            "cputime": self.cputime.to_json(),
            "custom_events": self.custom.iter().map(|(event, summary)| {
                (event.clone(), summary.to_json())
            }).collect::<serde_json::Map<String, Value>>(),
            "custom_pairs": self.custom_pairs.iter().map(|(name, summary)| {
                (name.clone(), summary.to_json())
            }).collect::<serde_json::Map<String, Value>>(),
        })
    }
}

/// One successfully captured target JVM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrPidCapture {
    pub pid: u32,
    pub jdk_major: Option<u32>,
    pub file_bytes: u64,
    pub summary: JfrSummary,
}

/// One target that was skipped, with the exact reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrSkipped {
    pub pid: u32,
    pub reason: String,
}

/// Result of one optional JFR sidecar capture.
#[derive(Debug, Clone)]
pub struct JfrCapture {
    pub enabled: bool,
    pub available: bool,
    pub reason: String,
    pub jcmd_path: Option<String>,
    pub jfr_path: Option<String>,
    pub target_pids: Vec<u32>,
    pub captured_pids: Vec<u32>,
    pub skipped: Vec<JfrSkipped>,
    pub per_jvm: Vec<JfrPidCapture>,
    pub summary: JfrSummary,
    pub duration_ms: f64,
    pub method_timing_requested: Vec<String>,
    pub method_timing_available: bool,
    pub method_timing_reason: Option<String>,
    pub execution_available: bool,
    pub execution_reason: Option<String>,
    pub execution_period: String,
    pub execution_settings: Vec<String>,
    pub custom_events_requested: Vec<String>,
    pub custom_events_available: bool,
    pub custom_events_reason: Option<String>,
    pub custom_pairs_requested: Vec<JfrPairSpec>,
    pub custom_pairs_available: bool,
    pub custom_pairs_reason: Option<String>,
    pub custom_series_requested: Vec<JfrSeriesSpec>,
    pub custom_series_available: bool,
    pub custom_series_reason: Option<String>,
    pub jdk_versions: BTreeMap<u32, u32>,
}

impl JfrCapture {
    /// JFR was not requested for this session.
    pub fn not_requested(target_pids: &[u32]) -> Self {
        Self {
            enabled: false,
            available: false,
            reason: "JFR capture was not enabled for this session (pass enable_jfr=true / --jfr)"
                .to_string(),
            jcmd_path: None,
            jfr_path: None,
            target_pids: target_pids.to_vec(),
            captured_pids: Vec::new(),
            skipped: Vec::new(),
            per_jvm: Vec::new(),
            summary: JfrSummary::default(),
            duration_ms: 0.0,
            method_timing_requested: Vec::new(),
            method_timing_available: false,
            method_timing_reason: Some("not requested".to_string()),
            execution_available: false,
            execution_reason: Some(
                "JFR capture was not enabled for this session; Java execution samples need \
                 enable_jfr=true / --jfr"
                    .to_string(),
            ),
            execution_period: JFR_EXECUTION_PERIOD.to_string(),
            execution_settings: Vec::new(),
            custom_events_requested: Vec::new(),
            custom_events_available: false,
            custom_events_reason: Some(
                "no custom JFR events were requested; pass jfr_events / --jfr-event".to_string(),
            ),
            custom_pairs_requested: Vec::new(),
            custom_pairs_available: false,
            custom_pairs_reason: Some(
                "no custom JFR pairs were requested; pass jfr_pairs / --jfr-pair-spec".to_string(),
            ),
            custom_series_requested: Vec::new(),
            custom_series_available: false,
            custom_series_reason: Some(
                "no custom JFR series were requested; pass jfr_series / --jfr-series".to_string(),
            ),
            jdk_versions: BTreeMap::new(),
        }
    }

    /// JFR could not be captured; the reason is always concrete.
    pub fn unavailable(
        reason: impl Into<String>,
        target_pids: &[u32],
        methods: &[String],
        events: &[String],
        pairs: &[JfrPairSpec],
        series: &[JfrSeriesSpec],
    ) -> Self {
        let reason = reason.into();
        Self {
            enabled: true,
            available: false,
            reason: reason.clone(),
            jcmd_path: None,
            jfr_path: None,
            target_pids: target_pids.to_vec(),
            captured_pids: Vec::new(),
            skipped: target_pids
                .iter()
                .map(|pid| JfrSkipped {
                    pid: *pid,
                    reason: "JFR capture was not attempted".to_string(),
                })
                .collect(),
            per_jvm: Vec::new(),
            summary: JfrSummary::default(),
            duration_ms: 0.0,
            method_timing_requested: methods.to_vec(),
            method_timing_available: false,
            method_timing_reason: Some("JFR capture was unavailable".to_string()),
            execution_available: false,
            execution_reason: Some(format!(
                "JFR capture was unavailable, so no jdk.ExecutionSample events could be parsed: \
                 {}",
                reason
            )),
            execution_period: JFR_EXECUTION_PERIOD.to_string(),
            execution_settings: Vec::new(),
            custom_events_requested: events.to_vec(),
            custom_events_available: false,
            custom_events_reason: Some(format!(
                "custom JFR events are unavailable because JFR capture did not succeed: {reason}"
            )),
            custom_pairs_requested: pairs.to_vec(),
            custom_pairs_available: false,
            custom_pairs_reason: Some(format!(
                "custom JFR pairs are unavailable because JFR capture did not succeed: {reason}"
            )),
            custom_series_requested: series.to_vec(),
            custom_series_available: false,
            custom_series_reason: Some(format!(
                "custom JFR series are unavailable because JFR capture did not succeed: {reason}"
            )),
            jdk_versions: BTreeMap::new(),
        }
    }

    /// Concrete availability reason for one Java-depth channel.  The channel is
    /// available only when at least one event was parsed; zero events is a
    /// valid observation (no sampled allocation, no monitor wait at the
    /// threshold, no pinning), not an invented zero.
    fn java_depth_reason(&self, count: u64, event: &str, zero_hint: &str) -> String {
        if !self.enabled {
            return format!(
                "{event} was not captured because JFR was not enabled for this session \
                 (pass enable_jfr=true / --jfr)"
            );
        }
        if !self.available {
            return format!(
                "{event} is unavailable because JFR capture did not succeed: {}",
                self.reason
            );
        }
        if count == 0 {
            format!(
                "jfr print returned 0 {event} events from {} parsed JVM(s); {zero_hint}",
                self.per_jvm.len()
            )
        } else {
            format!(
                "parsed {count} {event} event(s) from {} JVM(s) over {:.3} ms",
                self.per_jvm.len(),
                self.duration_ms
            )
        }
    }

    /// Stable JSON shape stored in `sessions.config_json.jfr` and returned by
    /// `get_overview`.
    pub fn to_json(&self) -> Value {
        let allocation_reason = self.java_depth_reason(
            self.summary.allocation.event_count,
            "jdk.ObjectAllocationSample",
            "the profile.jfc allocation throttle or the workload produced no sampled \
             allocations during the window",
        );
        let monitor_reason = self.java_depth_reason(
            self.summary.monitor.event_count,
            "jdk.JavaMonitorEnter",
            "no Java thread was blocked entering a monitor for at least the profile.jfc \
             locking threshold during the window",
        );
        let pinned_reason = self.java_depth_reason(
            self.summary.pinned.event_count,
            "jdk.VirtualThreadPinned",
            "no virtual thread blocked while pinned for at least the profile.jfc threshold; \
             JDK 24+ also no longer pins on synchronized",
        );

        let mut allocation_obj = self
            .summary
            .allocation
            .to_json()
            .as_object()
            .cloned()
            .unwrap_or_default();
        allocation_obj.insert(
            "reason".to_string(),
            Value::String(allocation_reason.clone()),
        );
        allocation_obj.insert(
            "settings_source".to_string(),
            Value::String(
                "profile.jfc defaults on JDK 21+: jdk.ObjectAllocationSample enabled with \
                 throttle=300/s"
                    .to_string(),
            ),
        );
        let allocation = Value::Object(allocation_obj);

        let mut monitor_obj = self
            .summary
            .monitor
            .to_json()
            .as_object()
            .cloned()
            .unwrap_or_default();
        monitor_obj.insert("reason".to_string(), Value::String(monitor_reason.clone()));
        monitor_obj.insert(
            "settings_source".to_string(),
            Value::String(
                "profile.jfc defaults on JDK 21+: jdk.JavaMonitorEnter enabled with a 10 ms \
                 locking threshold"
                    .to_string(),
            ),
        );
        let monitor = Value::Object(monitor_obj);

        let mut pinned_obj = self
            .summary
            .pinned
            .to_json()
            .as_object()
            .cloned()
            .unwrap_or_default();
        pinned_obj.insert("reason".to_string(), Value::String(pinned_reason.clone()));
        pinned_obj.insert(
            "settings_source".to_string(),
            Value::String(
                "profile.jfc defaults on JDK 21+: jdk.VirtualThreadPinned enabled with a 20 ms \
                 threshold"
                    .to_string(),
            ),
        );
        let pinned = Value::Object(pinned_obj);

        let mut heap = self.summary.heap.to_json();
        if let Value::Object(heap_obj) = &mut heap {
            if !self.enabled {
                heap_obj.insert("available".to_string(), Value::Bool(false));
                heap_obj.insert(
                    "reason".to_string(),
                    Value::String(
                        "JFR capture was not enabled for this session (pass enable_jfr=true / --jfr)"
                            .to_string(),
                    ),
                );
            } else if !self.available {
                heap_obj.insert("available".to_string(), Value::Bool(false));
                heap_obj.insert(
                    "reason".to_string(),
                    Value::String(format!(
                        "JFR heap events are unavailable because JFR capture did not succeed: {}",
                        self.reason
                    )),
                );
            }
        }

        let cputime_reason = if !self.enabled {
            "JFR capture was not enabled for this session; JEP 509 CPU-time samples need \
             enable_jfr=true / --jfr"
                .to_string()
        } else if !self.available {
            format!(
                "jdk.CPUTimeSample is unavailable because JFR capture did not succeed: {}",
                self.reason
            )
        } else if self.summary.cputime.samples.event_count == 0 {
            let jdk25 = self
                .jdk_versions
                .values()
                .filter(|version| **version >= 25)
                .count();
            if jdk25 == 0 {
                format!(
                    "jdk.CPUTimeSample requires JDK 25+ on Linux; parsed JVM version(s) are \
                     {}",
                    self.jdk_versions
                        .values()
                        .map(u32::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                )
            } else {
                format!(
                    "jfr print returned 0 jdk.CPUTimeSample events from {jdk25} JDK 25+ JVM(s); \
                     the Linux CPU timer only emits samples for threads that actually consume \
                     CPU time during the window (and the event must be supported by the JDK build)"
                )
            }
        } else {
            format!(
                "parsed {} jdk.CPUTimeSample event(s) plus {} lost-sample event(s) from {} \
                 parsed JVM(s)",
                self.summary.cputime.samples.event_count,
                self.summary.cputime.lost_events,
                self.per_jvm.len()
            )
        };
        let mut cputime = self.summary.cputime.to_json();
        if let Value::Object(object) = &mut cputime {
            object.insert(
                "available".to_string(),
                Value::Bool(self.summary.cputime.samples.event_count > 0),
            );
            object.insert("reason".to_string(), Value::String(cputime_reason));
            object.insert("experimental".to_string(), Value::Bool(true));
            object.insert(
                "requires".to_string(),
                Value::String("Linux + JDK 25+ (JEP 509)".to_string()),
            );
        }

        let execution = self.summary.execution.to_json();
        let mut execution_obj = execution.as_object().cloned().unwrap_or_default();
        execution_obj.insert(
            "available".to_string(),
            Value::Bool(self.execution_available),
        );
        execution_obj.insert(
            "reason".to_string(),
            self.execution_reason
                .clone()
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        execution_obj.insert(
            "period".to_string(),
            Value::String(self.execution_period.clone()),
        );
        execution_obj.insert("settings".to_string(), json!(self.execution_settings));
        let execution = Value::Object(execution_obj);
        // Convenience aliases: the same arrays are reachable as
        // `jfr.execution_samples.top_methods` and `jfr.top_methods`.
        let top_methods = execution.get("top_methods").cloned().unwrap_or(Value::Null);
        let top_stacks = execution.get("top_stacks").cloned().unwrap_or(Value::Null);

        let custom_pairs = json!({
            "available": self.custom_pairs_available,
            "reason": self.custom_pairs_reason,
            "requested": self.custom_pairs_requested,
            "max_pairs": crate::jfr_custom::MAX_JFR_PAIR_SPECS,
            "max_key_fields": crate::jfr_custom::MAX_JFR_PAIR_KEY_FIELDS,
            "max_inflight_per_pair": crate::jfr_custom::MAX_JFR_PAIR_INFLIGHT,
            "max_outliers_per_pair": crate::jfr_custom::MAX_JFR_PAIR_OUTLIERS,
            "note": "pairing matches the supplied start/end event types by the supplied key fields; latency is end timestamp minus start timestamp (default JFR startTime), bounded by the in-flight and outlier caps",
            "pairs": self.summary.custom_pairs.iter().map(|(name, summary)| {
                (name.clone(), summary.to_json())
            }).collect::<serde_json::Map<String, Value>>(),
        });

        let custom_series = json!({
            "available": self.custom_series_available,
            "reason": self.custom_series_reason,
            "requested": self.custom_series_requested,
            "max_specs": crate::jfr_series::MAX_JFR_SERIES_SPECS,
            "max_events": crate::jfr_series::MAX_JFR_SERIES_EVENTS,
            "max_groups": crate::jfr_series::MAX_JFR_SERIES_GROUPS,
            "max_buckets_per_group": crate::jfr_series::MAX_JFR_SERIES_BUCKETS,
            "note": "buckets are absolute epoch-nanosecond ranges and only exist when a sample \
                     landed in them; a gap is missing data, not zero. Integer fields only; \
                     nulls/floats/strings are counted separately.",
            "series": self.summary.custom_series.iter().map(|(name, summary)| {
                (name.clone(), summary.to_json())
            }).collect::<serde_json::Map<String, Value>>(),
        });

        let custom_events = json!({
            "available": self.custom_events_available,
            "reason": self.custom_events_reason,
            "requested": self.custom_events_requested,
            "max_event_types": crate::jfr_custom::MAX_JFR_CUSTOM_EVENT_TYPES,
            "max_events_per_type": crate::jfr_custom::MAX_JFR_CUSTOM_EVENTS_PER_TYPE,
            "max_fields_per_type": crate::jfr_custom::MAX_JFR_CUSTOM_FIELDS,
            "max_top_values_per_field": crate::jfr_custom::MAX_JFR_CUSTOM_TOP_VALUES,
            "note": "top_values is a bounded first-seen sample, not a guaranteed global top N; \
                     object/array fields retain type counts and conventional labels only, and \
                     stack traces are not persisted",
            "event_types": self.summary.custom.iter().map(|(event, summary)| {
                (event.clone(), summary.to_json())
            }).collect::<serde_json::Map<String, Value>>(),
        });

        json!({
            "location": "sessions.config_json.jfr",
            "enabled": self.enabled,
            "available": self.available,
            "reason": self.reason,
            "jcmd_path": self.jcmd_path,
            "jfr_path": self.jfr_path,
            "target_pids": self.target_pids,
            "captured_pids": self.captured_pids,
            "skipped": self.skipped,
            "duration_ms": self.duration_ms,
            "jdk_versions": self.jdk_versions,
            "gc_phase_pause": self.summary.gc_phase_pause.to_json(),
            "safepoint": {
                "begin": self.summary.safepoint_begin.to_json(),
                "end": self.summary.safepoint_end.to_json(),
                "pause_total_ns": self.summary.safepoint_pause_total_ns(),
                "pause_total_ms": self.summary.safepoint_pause_total_ns() as f64 / 1_000_000.0,
                "pause_source": "sum(jdk.SafepointBegin.duration); jdk.SafepointEnd is reported separately and not added",
            },
            "method_timing": {
                "available": self.method_timing_available,
                "reason": self.method_timing_reason,
                "max_methods": MAX_JFR_METHODS,
                "requested": self.method_timing_requested,
                "methods": self.summary.method_timing.iter().map(JfrMethodTiming::to_json).collect::<Vec<_>>(),
            },
            "execution_samples": execution,
            "allocation_samples": allocation,
            "monitor_enter": monitor,
            "virtual_thread_pinned": pinned,
            "heap": heap,
            "cputime": cputime,
            "custom_events": custom_events,
            "custom_pairs": custom_pairs,
            "custom_series": custom_series,
            "top_methods": top_methods,
            "top_stacks": top_stacks,
            "per_jvm": self.per_jvm.iter().map(|jvm| json!({
                "pid": jvm.pid,
                "jdk_major": jvm.jdk_major,
                "file_bytes": jvm.file_bytes,
                "gc_phase_pause": jvm.summary.gc_phase_pause.to_json(),
                "safepoint_begin": jvm.summary.safepoint_begin.to_json(),
                "safepoint_end": jvm.summary.safepoint_end.to_json(),
                "execution_samples": jvm.summary.execution.to_json(),
                "allocation_samples": jvm.summary.allocation.to_json(),
                "monitor_enter": jvm.summary.monitor.to_json(),
                "virtual_thread_pinned": jvm.summary.pinned.to_json(),
                "heap": jvm.summary.heap.to_json(),
                "cputime": jvm.summary.cputime.to_json(),
                "custom_events": jvm.summary.custom.iter().map(|(event, summary)| {
                    (event.clone(), summary.to_json())
                }).collect::<serde_json::Map<String, Value>>(),
                "custom_pairs": jvm.summary.custom_pairs.iter().map(|(name, summary)| {
                    (name.clone(), summary.to_json())
                }).collect::<serde_json::Map<String, Value>>(),
                "custom_series": jvm.summary.custom_series.iter().map(|(name, summary)| {
                    (name.clone(), summary.to_json())
                }).collect::<serde_json::Map<String, Value>>(),
            })).collect::<Vec<_>>(),
        })
    }
}

/// Active JFR recordings for one capture window.  Call [`JfrSession::finish`]
/// after the window; dropping without finishing only removes temp files.
pub struct JfrSession {
    start_ns: i64,
    window_duration: Duration,
    methods: Vec<String>,
    events: Vec<String>,
    pairs: Vec<JfrPairSpec>,
    series: Vec<JfrSeriesSpec>,
    custom_events_reason: Option<String>,
    custom_pairs_reason: Option<String>,
    custom_series_reason: Option<String>,
    workdir: Option<PathBuf>,
    jcmd: Option<PathBuf>,
    jfr: Option<PathBuf>,
    recordings: Vec<Recording>,
    skipped: Vec<JfrSkipped>,
    target_pids: Vec<u32>,
    jdk_versions: BTreeMap<u32, u32>,
    method_timing_available: bool,
    method_timing_reason: Option<String>,
    execution_period: String,
    execution_setting_fallback: Option<String>,
    failure: Option<String>,
}

struct Recording {
    pid: u32,
    name: String,
    file: PathBuf,
    jdk_major: Option<u32>,
    method_timing: bool,
}

impl JfrSession {
    /// Start optional JFR recordings for every target JVM.  This never
    /// returns an error: discovery / attach problems are reported through the
    /// [`JfrCapture`] returned by [`finish`].
    pub fn start(
        target_pids: &[u32],
        duration: Duration,
        methods: &[String],
        events: &[String],
        pairs: &[JfrPairSpec],
        series: &[JfrSeriesSpec],
    ) -> Self {
        match Self::try_start(target_pids, duration, methods, events, pairs, series) {
            Ok(session) => session,
            Err(err) => Self {
                start_ns: mono_now_ns(),
                window_duration: duration,
                methods: methods.to_vec(),
                events: events.to_vec(),
                pairs: pairs.to_vec(),
                series: series.to_vec(),
                custom_events_reason: Some(format!("{err:#}")),
                custom_pairs_reason: Some(format!("{err:#}")),
                custom_series_reason: Some(format!("{err:#}")),
                workdir: None,
                jcmd: None,
                jfr: None,
                recordings: Vec::new(),
                skipped: target_pids
                    .iter()
                    .map(|pid| JfrSkipped {
                        pid: *pid,
                        reason: format!("{err:#}"),
                    })
                    .collect(),
                target_pids: target_pids.to_vec(),
                jdk_versions: BTreeMap::new(),
                method_timing_available: false,
                method_timing_reason: Some(format!("{err:#}")),
                execution_period: JFR_EXECUTION_PERIOD.to_string(),
                execution_setting_fallback: Some(format!("{err:#}")),
                failure: Some(format!("{err:#}")),
            },
        }
    }

    fn try_start(
        target_pids: &[u32],
        duration: Duration,
        methods: &[String],
        events: &[String],
        pairs: &[JfrPairSpec],
        series: &[JfrSeriesSpec],
    ) -> Result<Self> {
        if target_pids.is_empty() {
            bail!("no target pids for JFR capture");
        }
        let mut events = normalize_jfr_event_names(events)?;
        let pairs = normalize_jfr_pair_specs(pairs)?;
        let series = normalize_jfr_series_specs(series)?;
        for pair in &pairs {
            for event in [&pair.start_event, &pair.end_event] {
                if !events.contains(event) {
                    events.push(event.clone());
                }
            }
        }
        for spec in &series {
            if !events.contains(&spec.event) {
                events.push(spec.event.clone());
            }
        }
        if events.len() > MAX_JFR_CUSTOM_EVENT_TYPES {
            bail!(
                "jfr pairing/series events plus jfr_events exceed the \
                 {MAX_JFR_CUSTOM_EVENT_TYPES} custom event type cap"
            );
        }
        if methods.len() > MAX_JFR_METHODS {
            bail!(
                "JFR method timing is capped at {MAX_JFR_METHODS} methods per capture; got {}",
                methods.len()
            );
        }
        for method in methods {
            if method.trim().is_empty() || method.contains(';') {
                bail!(
                    "invalid JFR method filter {method:?}: each filter must be non-empty and \
                     must not contain ';' (filters are joined with ';')"
                );
            }
        }

        let start_ns = mono_now_ns();
        let workdir = temp_workdir()?;
        let jcmd = find_tool("jcmd", "JPROF_JCMD", target_pids);
        let jfr = find_tool("jfr", "JPROF_JFR", target_pids);
        let Some(jcmd) = jcmd else {
            bail!(
                "jcmd was not found (set JPROF_JCMD, JAVA_HOME, PATH, or run against a JDK \
                 installation)"
            );
        };
        let Some(jfr) = jfr else {
            bail!("jfr was not found next to jcmd / in PATH / JAVA_HOME (set JPROF_JFR)");
        };

        let safety_secs = duration
            .as_secs()
            .saturating_add(JFR_DURATION_MARGIN_SECS)
            .max(2);
        let mut recordings = Vec::new();
        let mut skipped = Vec::new();
        let mut jdk_versions = BTreeMap::new();
        let mut method_timing_available = !methods.is_empty();
        let mut method_timing_reason: Option<String> = if methods.is_empty() {
            Some("no JFR method filters were requested".to_string())
        } else {
            None
        };
        // The profile.jfc default on JDK 25 is already 10 ms; the inline
        // setting makes the period explicit and is verified in the recording's
        // jdk.ActiveSetting events.  If an older/patched JDK rejects it, the
        // recording is retried with the profile default and the exact reason is
        // recorded instead of failing the whole capture.
        let mut execution_period = JFR_EXECUTION_PERIOD.to_string();
        let mut execution_setting_fallback: Option<String> = None;
        // JEP 509 is Linux-only and available from JDK 25.  The events are
        // experimental but do not require -XX:+UnlockExperimentalVMOptions.
        let mut cputime_setting_fallback: Option<String> = None;

        for pid in target_pids {
            if !Path::new(&format!("/proc/{pid}")).exists() {
                skipped.push(JfrSkipped {
                    pid: *pid,
                    reason: format!("process {pid} does not exist"),
                });
                continue;
            }

            let version = run_bounded(
                &jcmd,
                &[pid.to_string(), "VM.version".to_string()],
                Duration::from_secs(10),
                &workdir,
                "version",
            )?;
            let version_text = format!("{}\n{}", version.stdout, version.stderr);
            let Some(jdk_major) = parse_jdk_major(&version_text) else {
                skipped.push(JfrSkipped {
                    pid: *pid,
                    reason: format!(
                        "not an attachable JVM: jcmd VM.version failed ({}): {}",
                        version.status,
                        first_detail(&version.stderr)
                            .unwrap_or_else(|| "<no diagnostic>".to_string())
                    ),
                });
                continue;
            };
            jdk_versions.insert(*pid, jdk_major);

            let name = format!("jprof-{pid}-{}", mono_now_ns());
            let pid_workdir = prepare_pid_workdir(&workdir, *pid)?;
            let file = pid_workdir.join("capture.jfr");
            let mut args = vec![
                pid.to_string(),
                "JFR.start".to_string(),
                format!("name={name}"),
                // `profile` leaves jdk.SafepointEnd disabled; the inline
                // event setting enables it without a generated .jfc file.
                "settings=profile".to_string(),
                "+jdk.SafepointEnd#enabled=true".to_string(),
                "+jdk.ExecutionSample#enabled=true".to_string(),
                format!("+jdk.ExecutionSample#period={JFR_EXECUTION_PERIOD}"),
                "+jdk.GCHeapConfiguration#enabled=true".to_string(),
                "+jdk.GCHeapMemoryUsage#enabled=true".to_string(),
                "+jdk.GCHeapSummary#enabled=true".to_string(),
                "+jdk.OldObjectSample#enabled=true".to_string(),
                "+jdk.OldObjectSample#stackTrace=true".to_string(),
                format!("duration={safety_secs}s"),
                format!("filename={}", file.display()),
            ];
            // Enabling an event type that is not registered yet is accepted by
            // the JDK; it simply produces no events.  The application must load
            // its event class before this call for events to be recorded.
            for event in &events {
                args.push(format!("+{event}#enabled=true"));
            }
            // JEP 509 CPU-time profiling: Linux + JDK 25+ only.  `profile.jfc`
            // already sets a 10 ms throttle on JDK 25; making it explicit keeps
            // the attribution independent of a user-supplied settings file.
            // jdk.CPUTimeSamplesLost is enabled by default but named explicitly
            // so the lost-sample counter is always part of the print set.
            args.extend(cputime_jfr_args(jdk_major));
            let mut use_method_timing = false;
            if !methods.is_empty() {
                if jdk_major >= 25 {
                    args.push(format!("method-timing={}", methods.join(";")));
                    use_method_timing = true;
                } else {
                    method_timing_available = false;
                    method_timing_reason = Some(format!(
                        "target JDK {jdk_major} < 25; JEP 520 jdk.MethodTiming requires JDK 25+"
                    ));
                }
            }

            let mut start = run_bounded(&jcmd, &args, Duration::from_secs(60), &workdir, "start")?;
            if !start.success && use_method_timing {
                // Guarded fallback: retry without the JEP 520 option and
                // report exactly why method timing is unavailable.
                method_timing_available = false;
                method_timing_reason = Some(format!(
                    "jcmd JFR.start rejected method-timing: {}",
                    first_detail(&start.stderr)
                        .or_else(|| first_detail(&start.stdout))
                        .unwrap_or_else(|| start.status.clone())
                ));
                args.retain(|arg| !arg.starts_with("method-timing="));
                use_method_timing = false;
                start = run_bounded(
                    &jcmd,
                    &args,
                    Duration::from_secs(60),
                    &workdir,
                    "start-retry",
                )?;
            }
            if !start.success
                && args
                    .iter()
                    .any(|arg| arg.starts_with("+jdk.ExecutionSample#"))
            {
                // Do not lose GC/safepoint data just because a JDK rejects the
                // execution-sampling setting.  profile.jfc still enables
                // jdk.ExecutionSample at its default 10 ms.
                let detail = first_detail(&start.stderr)
                    .or_else(|| first_detail(&start.stdout))
                    .unwrap_or_else(|| start.status.clone());
                execution_setting_fallback = Some(format!(
                    "jcmd JFR.start rejected the explicit execution-sample settings ({detail}); \
                     retried with profile.jfc defaults (jdk.ExecutionSample period = 10 ms)"
                ));
                execution_period = "profile.jfc default (10 ms)".to_string();
                args.retain(|arg| !arg.starts_with("+jdk.ExecutionSample#"));
                start = run_bounded(
                    &jcmd,
                    &args,
                    Duration::from_secs(60),
                    &workdir,
                    "start-retry-exec",
                )?;
            }
            if !start.success
                && args
                    .iter()
                    .any(|arg| arg.starts_with(&format!("+{JFR_CPUTIME_EVENT}#")))
            {
                // An older/patched build can advertise JDK 25 but reject the
                // experimental CPU-time settings.  Retry without them and keep
                // the rest of the recording; the concrete reason is surfaced by
                // cputime.reason (zero events) instead of failing the capture.
                let detail = first_detail(&start.stderr)
                    .or_else(|| first_detail(&start.stdout))
                    .unwrap_or_else(|| start.status.clone());
                cputime_setting_fallback = Some(format!(
                    "jcmd JFR.start rejected the JEP 509 CPU-time settings ({detail}); \
                     retried without jdk.CPUTimeSample"
                ));
                args.retain(|arg| !arg.starts_with(&format!("+{JFR_CPUTIME_EVENT}#")));
                args.retain(|arg| !arg.starts_with(&format!("+{JFR_CPUTIME_LOST_EVENT}#")));
                start = run_bounded(
                    &jcmd,
                    &args,
                    Duration::from_secs(60),
                    &workdir,
                    "start-retry-cputime",
                )?;
            }
            if !start.success {
                skipped.push(JfrSkipped {
                    pid: *pid,
                    reason: format!(
                        "jcmd JFR.start failed ({}): {}",
                        start.status,
                        first_detail(&start.stderr)
                            .or_else(|| first_detail(&start.stdout))
                            .unwrap_or_else(|| "<no diagnostic>".to_string())
                    ),
                });
                continue;
            }

            eprintln!(
                "jprof jfr: started recording {name} for pid {pid} (jdk={jdk_major}, \
                 method_timing={use_method_timing}, safety={safety_secs}s, file={})",
                file.display()
            );
            recordings.push(Recording {
                pid: *pid,
                name,
                file,
                jdk_major: Some(jdk_major),
                method_timing: use_method_timing,
            });
        }

        if let Some(fallback) = &cputime_setting_fallback {
            eprintln!("jprof jfr: {fallback}");
        }

        Ok(Self {
            start_ns,
            window_duration: duration,
            methods: methods.to_vec(),
            events,
            pairs,
            series,
            custom_events_reason: None,
            custom_pairs_reason: None,
            custom_series_reason: None,
            workdir: Some(workdir),
            jcmd: Some(jcmd),
            jfr: Some(jfr),
            recordings,
            skipped,
            target_pids: target_pids.to_vec(),
            jdk_versions,
            method_timing_available,
            method_timing_reason,
            execution_period,
            execution_setting_fallback,
            failure: None,
        })
    }

    /// Stop the recordings, parse the bounded `.jfr` files, remove all temp
    /// files, and return the structured summary.
    pub fn finish(mut self) -> JfrCapture {
        // The JFR recording covers the capture window; do not include the
        // (potentially long in TCG) `jfr print` parsing time in this KPI.
        let duration_ms = self.window_duration.as_secs_f64() * 1_000.0;
        let _ = self.start_ns;
        if let Some(reason) = self.failure.take() {
            let jcmd_path = self.jcmd.as_ref().map(|path| path.display().to_string());
            let jfr_path = self.jfr.as_ref().map(|path| path.display().to_string());
            let target_pids = std::mem::take(&mut self.target_pids);
            let skipped = std::mem::take(&mut self.skipped);
            let methods = std::mem::take(&mut self.methods);
            let events = std::mem::take(&mut self.events);
            let pairs = std::mem::take(&mut self.pairs);
            let series = std::mem::take(&mut self.series);
            let method_timing_reason = self.method_timing_reason.take();
            let jdk_versions = std::mem::take(&mut self.jdk_versions);
            self.cleanup();
            return JfrCapture {
                enabled: true,
                available: false,
                reason: reason.clone(),
                jcmd_path,
                jfr_path,
                target_pids,
                captured_pids: Vec::new(),
                skipped,
                per_jvm: Vec::new(),
                summary: JfrSummary::default(),
                duration_ms,
                method_timing_requested: methods,
                method_timing_available: false,
                method_timing_reason,
                execution_available: false,
                execution_reason: Some(format!(
                    "JFR recording could not be started, so no jdk.ExecutionSample events were \
                     collected: {reason}"
                )),
                execution_period: self.execution_period.clone(),
                execution_settings: vec![
                    "+jdk.ExecutionSample#enabled=true".to_string(),
                    format!("+jdk.ExecutionSample#period={JFR_EXECUTION_PERIOD}"),
                ],
                custom_events_requested: events,
                custom_events_available: false,
                custom_events_reason: Some(format!(
                    "JFR recording could not be started, so no custom events were collected: \
                     {reason}"
                )),
                custom_pairs_requested: pairs,
                custom_pairs_available: false,
                custom_pairs_reason: Some(format!(
                    "JFR recording could not be started, so no custom pairs were collected: \
                     {reason}"
                )),
                custom_series_requested: series,
                custom_series_available: false,
                custom_series_reason: Some(format!(
                    "JFR recording could not be started, so no custom series were collected: \
                     {reason}"
                )),
                jdk_versions,
            };
        }

        let Some(jcmd) = self.jcmd.clone() else {
            self.cleanup();
            return JfrCapture::unavailable(
                "jcmd disappeared",
                &self.target_pids,
                &self.methods,
                &self.events,
                &self.pairs,
                &self.series,
            );
        };
        let Some(jfr) = self.jfr.clone() else {
            self.cleanup();
            return JfrCapture::unavailable(
                "jfr disappeared",
                &self.target_pids,
                &self.methods,
                &self.events,
                &self.pairs,
                &self.series,
            );
        };
        let Some(workdir) = self.workdir.clone() else {
            return JfrCapture::unavailable(
                "JFR temporary directory was not created",
                &self.target_pids,
                &self.methods,
                &self.events,
                &self.pairs,
                &self.series,
            );
        };

        let mut per_jvm = Vec::new();
        let mut summary = JfrSummary::default();
        let mut method_timing_reason = self.method_timing_reason.clone();
        let mut custom_failure: Option<String> = self.custom_events_reason.clone();
        let mut custom_pairs_failure: Option<String> = self.custom_pairs_reason.clone();
        let mut custom_series_failure: Option<String> = self.custom_series_reason.clone();
        let requested_events = self.events.clone();
        let requested_pairs = self.pairs.clone();
        let requested_series = self.series.clone();
        let window_ns = self.window_duration.as_nanos().min(u128::from(u64::MAX)) as u64;
        let mut skipped = std::mem::take(&mut self.skipped);
        let recordings = std::mem::take(&mut self.recordings);
        let mut stopped: Vec<(Recording, u64)> = Vec::new();

        // Phase 1: stop every recording first.  Parsing `jfr print` can be
        // slow, and with several target JVMs we must not leave later
        // recordings running beyond the requested window while earlier files
        // are parsed.
        for recording in recordings {
            let stop = run_bounded(
                &jcmd,
                &[
                    recording.pid.to_string(),
                    "JFR.stop".to_string(),
                    format!("name={}", recording.name),
                    format!("filename={}", recording.file.display()),
                ],
                Duration::from_secs(30),
                &workdir,
                "stop",
            );
            let mut stop_ok = stop.as_ref().map(|result| result.success).unwrap_or(false);
            if !stop_ok {
                // The safety duration may have elapsed on a slow/overloaded
                // guest.  If the auto-stop wrote the file, use it.
                if recording.file.is_file()
                    && recording
                        .file
                        .metadata()
                        .map(|meta| meta.len())
                        .unwrap_or(0)
                        > 0
                {
                    stop_ok = true;
                } else {
                    let dump = run_bounded(
                        &jcmd,
                        &[
                            recording.pid.to_string(),
                            "JFR.dump".to_string(),
                            format!("name={}", recording.name),
                            format!("filename={}", recording.file.display()),
                        ],
                        Duration::from_secs(30),
                        &workdir,
                        "dump",
                    );
                    if dump.as_ref().map(|result| result.success).unwrap_or(false)
                        && recording.file.is_file()
                    {
                        stop_ok = true;
                    }
                }
            }
            if !stop_ok {
                let reason = stop
                    .map(|result| {
                        format!(
                            "JFR.stop failed ({}): {}",
                            result.status,
                            first_detail(&result.stderr)
                                .or_else(|| first_detail(&result.stdout))
                                .unwrap_or_else(|| "<no diagnostic>".to_string())
                        )
                    })
                    .unwrap_or_else(|err| format!("JFR.stop failed: {err:#}"));
                skipped.push(JfrSkipped {
                    pid: recording.pid,
                    reason,
                });
                continue;
            }

            // On a slow (TCG) guest the target JVM can finalize the recording
            // file asynchronously after JFR.stop returns; give it a bounded
            // moment to flush before declaring the capture empty.
            let mut waited_ms = 0u64;
            let mut file_bytes = recording
                .file
                .metadata()
                .map(|meta| meta.len())
                .unwrap_or(0);
            while file_bytes == 0 && waited_ms < 5_000 {
                std::thread::sleep(Duration::from_millis(200));
                waited_ms += 200;
                file_bytes = recording
                    .file
                    .metadata()
                    .map(|meta| meta.len())
                    .unwrap_or(0);
            }
            eprintln!(
                "jprof jfr: stopped pid={} name={} file_bytes={} waited_ms={} file={}",
                recording.pid,
                recording.name,
                file_bytes,
                waited_ms,
                recording.file.display()
            );
            if file_bytes == 0 {
                skipped.push(JfrSkipped {
                    pid: recording.pid,
                    reason: "JFR recording file is empty after stop".to_string(),
                });
                continue;
            }

            stopped.push((recording, file_bytes));
        }

        // Phase 2: parse the stopped recordings and clean their files.
        for (recording, file_bytes) in stopped {
            let print_events = jfr_print_events(recording.jdk_major);
            let events = run_bounded(
                &jfr,
                &[
                    "print".to_string(),
                    "--json".to_string(),
                    "--events".to_string(),
                    print_events,
                    recording.file.display().to_string(),
                ],
                Duration::from_secs(60),
                &workdir,
                "print",
            );
            let events = match events {
                Ok(result) if result.success => result,
                Ok(result) => {
                    skipped.push(JfrSkipped {
                        pid: recording.pid,
                        reason: format!(
                            "jfr print failed ({}): {}",
                            result.status,
                            first_detail(&result.stderr)
                                .or_else(|| first_detail(&result.stdout))
                                .unwrap_or_else(|| "<no diagnostic>".to_string())
                        ),
                    });
                    continue;
                }
                Err(err) => {
                    skipped.push(JfrSkipped {
                        pid: recording.pid,
                        reason: format!("jfr print failed: {err:#}"),
                    });
                    continue;
                }
            };

            // Custom events, pairs and series are printed separately from the
            // standard set.  A failure here must not discard the
            // GC/safepoint/execution data; the exact reason is reported in
            // custom_events/custom_pairs/custom_series.
            let (custom_events, custom_pairs, custom_series) = if requested_events.is_empty() {
                (None, None, None)
            } else {
                let result = run_bounded(
                    &jfr,
                    &[
                        "print".to_string(),
                        "--json".to_string(),
                        "--stack-depth".to_string(),
                        "0".to_string(),
                        "--events".to_string(),
                        requested_events.join(","),
                        recording.file.display().to_string(),
                    ],
                    Duration::from_secs(60),
                    &workdir,
                    "print-custom",
                );
                match result {
                    Ok(result) if result.success => {
                        if result.stdout.len() > MAX_JFR_CUSTOM_JSON_BYTES {
                            let reason = format!(
                                "custom jfr print output for pid {} was {} bytes, above the \
                                     {} byte limit; lower the event rate or use a sampled event",
                                recording.pid,
                                result.stdout.len(),
                                MAX_JFR_CUSTOM_JSON_BYTES
                            );
                            custom_failure = Some(reason.clone());
                            custom_pairs_failure = Some(reason.clone());
                            custom_series_failure = Some(reason);
                            (None, None, None)
                        } else {
                            let parsed_events =
                                match parse_jfr_custom_events(&result.stdout, &requested_events) {
                                    Ok(parsed) => Some(parsed),
                                    Err(err) => {
                                        custom_failure = Some(format!(
                                            "parsing custom JFR events for pid {} failed: \
                                             {err:#}",
                                            recording.pid
                                        ));
                                        None
                                    }
                                };
                            let parsed_pairs = if requested_pairs.is_empty() {
                                None
                            } else {
                                match parse_jfr_custom_pairs(&result.stdout, &requested_pairs) {
                                    Ok(parsed) => Some(parsed),
                                    Err(err) => {
                                        custom_pairs_failure = Some(format!(
                                            "parsing custom JFR pairs for pid {} failed: \
                                                 {err:#}",
                                            recording.pid
                                        ));
                                        None
                                    }
                                }
                            };
                            let parsed_series = if requested_series.is_empty() {
                                None
                            } else {
                                match parse_jfr_custom_series(
                                    &result.stdout,
                                    &requested_series,
                                    window_ns,
                                ) {
                                    Ok(parsed) => Some(parsed),
                                    Err(err) => {
                                        custom_series_failure = Some(format!(
                                            "parsing custom JFR series for pid {} failed: \
                                                 {err:#}",
                                            recording.pid
                                        ));
                                        None
                                    }
                                }
                            };
                            (parsed_events, parsed_pairs, parsed_series)
                        }
                    }
                    Ok(result) => {
                        let reason = format!(
                            "jfr print custom events/pairs/series for pid {} failed ({}): {}",
                            recording.pid,
                            result.status,
                            first_detail(&result.stderr)
                                .or_else(|| first_detail(&result.stdout))
                                .unwrap_or_else(|| "<no diagnostic>".to_string())
                        );
                        custom_failure = Some(reason.clone());
                        custom_pairs_failure = Some(reason.clone());
                        custom_series_failure = Some(reason);
                        (None, None, None)
                    }
                    Err(err) => {
                        let reason = format!(
                            "jfr print custom events/pairs/series for pid {} failed: {err:#}",
                            recording.pid
                        );
                        custom_failure = Some(reason.clone());
                        custom_pairs_failure = Some(reason.clone());
                        custom_series_failure = Some(reason);
                        (None, None, None)
                    }
                }
            };

            let method_json = if recording.method_timing {
                let result = run_bounded(
                    &jfr,
                    &[
                        "print".to_string(),
                        "--json".to_string(),
                        "--events".to_string(),
                        "jdk.MethodTiming".to_string(),
                        recording.file.display().to_string(),
                    ],
                    Duration::from_secs(60),
                    &workdir,
                    "print-methods",
                );
                match result {
                    Ok(result) if result.success => Some(result.stdout),
                    Ok(result) => {
                        method_timing_reason = Some(format!(
                            "jfr print jdk.MethodTiming failed ({}): {}",
                            result.status,
                            first_detail(&result.stderr)
                                .unwrap_or_else(|| "<no diagnostic>".to_string())
                        ));
                        None
                    }
                    Err(err) => {
                        method_timing_reason =
                            Some(format!("jfr print jdk.MethodTiming failed: {err:#}"));
                        None
                    }
                }
            } else {
                None
            };

            match parse_jfr_summary_with_execution(
                &events.stdout,
                method_json.as_deref(),
                Some(&events.stdout),
            ) {
                Ok(mut parsed) => {
                    if let Some(custom) = custom_events {
                        parsed.custom = custom;
                    }
                    if let Some(pairs) = custom_pairs {
                        parsed.custom_pairs = pairs;
                    }
                    if let Some(series) = custom_series {
                        parsed.custom_series = series;
                    }
                    summary.merge(&parsed);
                    per_jvm.push(JfrPidCapture {
                        pid: recording.pid,
                        jdk_major: recording.jdk_major,
                        file_bytes,
                        summary: parsed,
                    });
                }
                Err(err) => {
                    skipped.push(JfrSkipped {
                        pid: recording.pid,
                        reason: format!("parsing JFR JSON failed: {err:#}"),
                    });
                }
            }
        }

        for series in summary.custom_series.values_mut() {
            series.coalesce();
        }
        for jvm in &mut per_jvm {
            for series in jvm.summary.custom_series.values_mut() {
                series.coalesce();
            }
        }

        if !self.methods.is_empty() && summary.method_timing.is_empty() && per_jvm.is_empty() {
            self.method_timing_available = false;
        }
        if !self.methods.is_empty()
            && summary.method_timing.is_empty()
            && method_timing_reason.is_none()
        {
            method_timing_reason = Some(
                "no jdk.MethodTiming events were emitted; the filtered methods may not have \
                 been invoked during the window"
                    .to_string(),
            );
        }

        let captured_pids: Vec<u32> = per_jvm.iter().map(|jvm| jvm.pid).collect();
        let available = !per_jvm.is_empty();
        let mut reason = if available {
            format!(
                "JFR captured {} of {} target JVM(s) over {:.3} ms: gc_phase_pause_events={}, \
                 safepoint_begin_events={}, safepoint_end_events={}, execution_sample_events={}, \
                 allocation_sample_events={}, monitor_enter_events={}, \
                 virtual_thread_pinned_events={}",
                per_jvm.len(),
                self.target_pids.len(),
                duration_ms,
                summary.gc_phase_pause.count,
                summary.safepoint_begin.count,
                summary.safepoint_end.count,
                summary.execution.event_count,
                summary.allocation.event_count,
                summary.monitor.event_count,
                summary.pinned.event_count
            )
        } else if skipped.is_empty() {
            "JFR capture produced no target JVM recording (no attachable JVM found)".to_string()
        } else {
            format!(
                "JFR capture failed for every target JVM: {}",
                skipped
                    .iter()
                    .map(|skip| format!("pid {}: {}", skip.pid, skip.reason))
                    .collect::<Vec<_>>()
                    .join("; ")
            )
        };

        let execution_available = summary.execution.event_count > 0;
        let mut execution_reason = if execution_available {
            format!(
                "parsed {} jdk.ExecutionSample event(s) from {} JVM(s) at {}",
                summary.execution.event_count,
                per_jvm.len(),
                self.execution_period
            )
        } else if per_jvm.is_empty() {
            "no target JVM recording was parsed, so no jdk.ExecutionSample events are available"
                .to_string()
        } else {
            format!(
                "jfr print returned 0 jdk.ExecutionSample events at {} (jdk.ExecutionSample may \
                 be disabled or the sampled threads may have been idle/native-only during the \
                 window); the GC/safepoint channels are unaffected",
                self.execution_period
            )
        };
        if let Some(fallback) = &self.execution_setting_fallback {
            execution_reason.push_str("; ");
            execution_reason.push_str(fallback);
        }
        if let Some(fallback) = &self.execution_setting_fallback {
            reason.push_str("; ");
            reason.push_str(fallback);
        }

        let custom_event_count: u64 = summary.custom.values().map(|event| event.event_count).sum();
        let custom_events_available = available && custom_event_count > 0;
        let mut custom_events_reason = if self.events.is_empty() {
            "no custom JFR events were requested; pass jfr_events / --jfr-event".to_string()
        } else if !available {
            format!(
                "no target JVM recording was parsed, so custom JFR events are unavailable: \
                 {reason}"
            )
        } else if custom_event_count == 0 {
            custom_failure.clone().unwrap_or_else(|| {
                format!(
                    "custom jfr print returned 0 events for {} requested type(s); ensure the \
                     event class is loaded before JFR.start and the application calls commit() \
                     during the window",
                    self.events.len()
                )
            })
        } else {
            format!(
                "parsed {custom_event_count} custom JFR event(s) for {} requested type(s) from \
                 {} JVM(s)",
                self.events.len(),
                per_jvm.len()
            )
        };
        if custom_events_available {
            if let Some(failure) = &custom_failure {
                custom_events_reason.push_str("; partial failure: ");
                custom_events_reason.push_str(failure);
            }
        }

        let pair_matches: u64 = summary.custom_pairs.values().map(|pair| pair.matched).sum();
        let custom_pairs_available = available && pair_matches > 0;
        let custom_pairs_reason = if requested_pairs.is_empty() {
            "no custom JFR pairs were requested; pass jfr_pairs / --jfr-pair-spec".to_string()
        } else if !available {
            format!(
                "no target JVM recording was parsed, so custom JFR pairs are unavailable: \
                 {reason}"
            )
        } else if pair_matches == 0 {
            custom_pairs_failure.clone().unwrap_or_else(|| {
                format!(
                    "custom pairing returned 0 matched pairs for {} spec(s); check the event                      types, key fields, timestamps and that the start/end events were emitted                      during the window",
                    requested_pairs.len()
                )
            })
        } else {
            let unmatched_starts: u64 = summary
                .custom_pairs
                .values()
                .map(|pair| pair.unmatched_starts)
                .sum();
            let unmatched_ends: u64 = summary
                .custom_pairs
                .values()
                .map(|pair| pair.unmatched_ends)
                .sum();
            format!(
                "matched {pair_matches} custom JFR pair(s) across {} spec(s) from {} JVM(s); unmatched_starts={unmatched_starts}, unmatched_ends={unmatched_ends}",
                requested_pairs.len(),
                per_jvm.len()
            )
        };
        let mut custom_pairs_reason = custom_pairs_reason;
        if custom_pairs_available {
            if let Some(failure) = &custom_pairs_failure {
                custom_pairs_reason.push_str("; partial failure: ");
                custom_pairs_reason.push_str(failure);
            }
        }

        let series_samples: u64 = summary.custom_series.values().map(|s| s.events).sum();
        let custom_series_available = available && series_samples > 0;
        let mut custom_series_reason = if requested_series.is_empty() {
            "no custom JFR series were requested; pass jfr_series / --jfr-series".to_string()
        } else if !available {
            format!(
                "no target JVM recording was parsed, so custom JFR series are unavailable: \
                 {reason}"
            )
        } else if series_samples == 0 {
            custom_series_failure.clone().unwrap_or_else(|| {
                format!(
                    "custom JFR series produced 0 numeric samples for {} spec(s); check the \
                     event type and field, and ensure events with a valid startTime were emitted \
                     during the window",
                    requested_series.len()
                )
            })
        } else {
            let groups: usize = summary
                .custom_series
                .values()
                .map(|series| series.groups.len())
                .sum();
            format!(
                "parsed {series_samples} series sample(s) across {} spec(s) and {groups} \
                 group(s) from {} JVM(s)",
                requested_series.len(),
                per_jvm.len()
            )
        };
        if custom_series_available {
            if let Some(failure) = &custom_series_failure {
                custom_series_reason.push_str("; partial failure: ");
                custom_series_reason.push_str(failure);
            }
        }

        let capture = JfrCapture {
            enabled: true,
            available,
            reason,
            jcmd_path: Some(jcmd.display().to_string()),
            jfr_path: Some(jfr.display().to_string()),
            target_pids: self.target_pids.clone(),
            captured_pids,
            skipped,
            per_jvm,
            summary,
            duration_ms,
            method_timing_requested: self.methods.clone(),
            method_timing_available: self.method_timing_available,
            method_timing_reason,
            execution_available,
            execution_reason: Some(execution_reason),
            execution_period: self.execution_period.clone(),
            execution_settings: vec![
                "+jdk.ExecutionSample#enabled=true".to_string(),
                format!("+jdk.ExecutionSample#period={JFR_EXECUTION_PERIOD}"),
            ],
            custom_events_requested: self.events.clone(),
            custom_events_available,
            custom_events_reason: Some(custom_events_reason),
            custom_pairs_requested: requested_pairs,
            custom_pairs_available,
            custom_pairs_reason: Some(custom_pairs_reason),
            custom_series_requested: requested_series,
            custom_series_available,
            custom_series_reason: Some(custom_series_reason),
            jdk_versions: self.jdk_versions.clone(),
        };

        for recording in &self.recordings {
            let _ = fs::remove_file(&recording.file);
        }
        self.cleanup();
        capture
    }

    fn cleanup(&mut self) {
        if let Some(workdir) = self.workdir.take() {
            let _ = fs::remove_dir_all(workdir);
        }
    }
}

impl Drop for JfrSession {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Parse an ISO-8601 duration as emitted by `jfr print --json` (for example
/// `PT0.000082414S`, `PT1M2.5S`, `PT1.5S`).  Returns nanoseconds.
pub fn parse_iso_duration_ns(value: &str) -> Result<u64> {
    let value = value.trim();
    let Some(rest) = value.strip_prefix('P') else {
        bail!("invalid ISO-8601 duration {value:?}: missing 'P'");
    };
    let (date_part, time_part) = match rest.find('T') {
        Some(index) => (&rest[..index], &rest[index + 1..]),
        None => (rest, ""),
    };
    let mut seconds = 0.0f64;
    if !date_part.is_empty() {
        let Some(days) = date_part.strip_suffix('D') else {
            bail!("invalid ISO-8601 duration {value:?}: unsupported date component");
        };
        seconds += days
            .parse::<f64>()
            .with_context(|| format!("invalid day count in {value:?}"))?
            * 86_400.0;
    }
    let mut number = String::new();
    for ch in time_part.chars() {
        if ch.is_ascii_digit() || ch == '.' {
            number.push(ch);
            continue;
        }
        if number.is_empty() {
            bail!("invalid ISO-8601 duration {value:?}: empty component before {ch:?}");
        }
        let component: f64 = number
            .parse()
            .with_context(|| format!("invalid duration component {number:?} in {value:?}"))?;
        number.clear();
        seconds += match ch {
            'H' => component * 3_600.0,
            'M' => component * 60.0,
            'S' => component,
            other => bail!("invalid ISO-8601 duration {value:?}: unsupported designator {other:?}"),
        };
    }
    if !number.is_empty() {
        bail!("invalid ISO-8601 duration {value:?}: component without designator");
    }
    Ok((seconds * 1_000_000_000.0).round() as u64)
}

/// Parse the JSON emitted by `jfr print --json` for GC/safepoint events and
/// (optionally) `jdk.MethodTiming`.  Exposed for fixture-based unit tests.
pub fn parse_jfr_summary(gc_safepoint_json: &str, method_json: Option<&str>) -> Result<JfrSummary> {
    parse_jfr_summary_with_execution(gc_safepoint_json, method_json, None)
}

/// Parse GC/safepoint + method timing and, when supplied, the
/// `jdk.ExecutionSample` events (which may be in the same `jfr print` output
/// as the GC events).
pub fn parse_jfr_summary_with_execution(
    gc_safepoint_json: &str,
    method_json: Option<&str>,
    execution_json: Option<&str>,
) -> Result<JfrSummary> {
    let mut summary = JfrSummary::default();
    for event in jfr_events(gc_safepoint_json)? {
        let event_type = event
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let values = event.get("values").cloned().unwrap_or(Value::Null);
        let duration = values
            .get("duration")
            .and_then(Value::as_str)
            .and_then(|value| parse_iso_duration_ns(value).ok())
            .unwrap_or(0);
        let name = values.get("name").and_then(Value::as_str);
        match event_type {
            "jdk.GCPhasePause" => summary.gc_phase_pause.record(name, duration),
            "jdk.SafepointBegin" => summary.safepoint_begin.record(name, duration),
            "jdk.SafepointEnd" => summary.safepoint_end.record(name, duration),
            "jdk.ObjectAllocationSample" => summary.allocation.record_event(&values),
            "jdk.JavaMonitorEnter" => summary.monitor.record_event(&values),
            "jdk.VirtualThreadPinned" => summary.pinned.record_event(&values),
            "jdk.GCHeapMemoryUsage" => summary.heap.record_memory(&values),
            "jdk.GCHeapSummary" => summary.heap.record_gc_summary(&values),
            "jdk.GCHeapConfiguration" => summary.heap.record_configuration(&values),
            "jdk.OldObjectSample" => summary.heap.record_old_object(&values),
            "jdk.CPUTimeSample" => {
                if summary.cputime.samples.event_count >= MAX_JFR_CPUTIME_EVENTS {
                    summary.cputime.samples.events_truncated = true;
                } else {
                    summary.cputime.record_event(&values);
                }
            }
            "jdk.CPUTimeSamplesLost" => {
                summary.cputime.lost_events = summary.cputime.lost_events.saturating_add(1);
                summary.cputime.lost_samples = summary.cputime.lost_samples.saturating_add(
                    values
                        .get("lostSamples")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                );
            }
            // `jfr print --events` returns exactly the requested events; an
            // unexpected type here is ignored rather than guessed into a KPI.
            _ => {}
        }
    }

    if let Some(method_json) = method_json {
        if !method_json.trim().is_empty() {
            for event in jfr_events(method_json)? {
                if event.get("type").and_then(Value::as_str) != Some("jdk.MethodTiming") {
                    continue;
                }
                let values = event.get("values").cloned().unwrap_or(Value::Null);
                let Some(method) = values.get("method") else {
                    continue;
                };
                let class_name = method
                    .get("type")
                    .and_then(|class| class.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("<unknown>");
                let method_name = method
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("<unknown>");
                let invocations = values
                    .get("invocations")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let min_ns = values
                    .get("minimum")
                    .and_then(Value::as_str)
                    .and_then(|value| parse_iso_duration_ns(value).ok());
                let avg_ns = values
                    .get("average")
                    .and_then(Value::as_str)
                    .and_then(|value| parse_iso_duration_ns(value).ok());
                let max_ns = values
                    .get("maximum")
                    .and_then(Value::as_str)
                    .and_then(|value| parse_iso_duration_ns(value).ok());
                let entry = JfrMethodTiming {
                    method: format!("{class_name}::{method_name}"),
                    invocations,
                    min_ns,
                    avg_ns,
                    max_ns,
                };
                if let Some(existing) = summary
                    .method_timing
                    .iter_mut()
                    .find(|existing| existing.method == entry.method)
                {
                    existing.merge(&entry);
                } else {
                    summary.method_timing.push(entry);
                }
            }
        }
    }
    summary.method_timing.sort_by(|a, b| {
        b.invocations
            .cmp(&a.invocations)
            .then(a.method.cmp(&b.method))
    });
    if let Some(execution_json) = execution_json {
        if !execution_json.trim().is_empty() {
            summary.execution = parse_jfr_execution_samples(execution_json)?;
        }
    }
    Ok(summary)
}

/// Parse `jdk.ExecutionSample` events from `jfr print --json` output.  The
/// event type is ignored rather than guessed when it is absent; a frame with a
/// null/unknown method becomes `[unknown]`, and a native/inlined frame is
/// annotated rather than discarded.
pub fn parse_jfr_execution_samples(json: &str) -> Result<JfrExecutionSummary> {
    let mut summary = JfrExecutionSummary::default();
    for event in jfr_events(json)? {
        if event.get("type").and_then(Value::as_str) != Some("jdk.ExecutionSample") {
            continue;
        }
        if summary.event_count >= MAX_JFR_EXECUTION_EVENTS {
            summary.events_truncated = true;
            break;
        }
        let values = event.get("values").cloned().unwrap_or(Value::Null);
        summary.record_event(&values);
    }
    Ok(summary)
}

/// Parse `jdk.CPUTimeSample` and `jdk.CPUTimeSamplesLost` events (JEP 509).
/// Exposed for fixture-based unit tests and for callers that print the two
/// event types separately.
pub fn parse_jfr_cputime_samples(json: &str) -> Result<JfrCpuTimeSummary> {
    let mut summary = JfrCpuTimeSummary::default();
    for event in jfr_events(json)? {
        let event_type = event
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let values = event.get("values").cloned().unwrap_or(Value::Null);
        match event_type {
            JFR_CPUTIME_EVENT => {
                if summary.samples.event_count >= MAX_JFR_CPUTIME_EVENTS {
                    summary.samples.events_truncated = true;
                    continue;
                }
                summary.record_event(&values);
            }
            JFR_CPUTIME_LOST_EVENT => {
                summary.lost_events = summary.lost_events.saturating_add(1);
                summary.lost_samples = summary.lost_samples.saturating_add(
                    values
                        .get("lostSamples")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                );
            }
            _ => {}
        }
    }
    Ok(summary)
}

/// Parse only `jdk.ObjectAllocationSample` events from `jfr print --json`
/// output.  Exposed for fixture-based tests.
pub fn parse_jfr_allocation_samples(json: &str) -> Result<JfrAllocationSummary> {
    let mut summary = JfrAllocationSummary::default();
    for event in jfr_events(json)? {
        if event.get("type").and_then(Value::as_str) != Some("jdk.ObjectAllocationSample") {
            continue;
        }
        let values = event.get("values").cloned().unwrap_or(Value::Null);
        summary.record_event(&values);
    }
    Ok(summary)
}

/// Parse only `jdk.JavaMonitorEnter` events from `jfr print --json` output.
pub fn parse_jfr_monitor_enter(json: &str) -> Result<JfrMonitorSummary> {
    let mut summary = JfrMonitorSummary::default();
    for event in jfr_events(json)? {
        if event.get("type").and_then(Value::as_str) != Some("jdk.JavaMonitorEnter") {
            continue;
        }
        let values = event.get("values").cloned().unwrap_or(Value::Null);
        summary.record_event(&values);
    }
    Ok(summary)
}

/// Parse only `jdk.VirtualThreadPinned` events from `jfr print --json` output.
pub fn parse_jfr_virtual_thread_pinned(json: &str) -> Result<JfrPinnedSummary> {
    let mut summary = JfrPinnedSummary::default();
    for event in jfr_events(json)? {
        if event.get("type").and_then(Value::as_str) != Some("jdk.VirtualThreadPinned") {
            continue;
        }
        let values = event.get("values").cloned().unwrap_or(Value::Null);
        summary.record_event(&values);
    }
    Ok(summary)
}

fn jfr_events(json: &str) -> Result<Vec<Value>> {
    let value: Value = serde_json::from_str(json).context("parsing jfr print --json output")?;
    let events = value
        .get("recording")
        .and_then(|recording| recording.get("events"))
        .and_then(Value::as_array)
        .context("jfr print --json output has no recording.events array")?;
    Ok(events.clone())
}

/// Parse the major JDK version from `jcmd <pid> VM.version` output.
pub fn parse_jdk_major(text: &str) -> Option<u32> {
    for marker in ["version ", "JDK "] {
        if let Some(index) = text.find(marker) {
            let rest = &text[index + marker.len()..];
            let digits: String = rest.chars().take_while(|ch| ch.is_ascii_digit()).collect();
            if let Ok(value) = digits.parse::<u32>() {
                return Some(value);
            }
        }
    }
    None
}

/// Load the `jfr` block from `sessions.config_json`, if present.
pub fn jfr_config_from_json(config_json: &str) -> Option<Value> {
    serde_json::from_str::<Value>(config_json)
        .ok()
        .and_then(|value| value.get("jfr").cloned())
}

/// Make a per-target JFR directory writable by the target process.
///
/// `jcmd JFR.start filename=...` is executed by the target JVM, not by the
/// profiler.  When jprof runs as root against a user-owned JVM, a root-owned
/// 0755 temp directory leaves the target unable to create the recording, and
/// the stop/dump path reports a zero-byte file.  Chown the per-PID directory to
/// the target's real uid/gid so the target can write it; root-owned targets are
/// left alone.  A target that is already the same user keeps the normal 0755
/// path.
fn prepare_pid_workdir(workdir: &Path, pid: u32) -> Result<PathBuf> {
    let dir = workdir.join(format!("pid-{pid}"));
    fs::create_dir_all(&dir)
        .with_context(|| format!("creating JFR directory {}", dir.display()))?;
    if unsafe { libc::geteuid() } == 0 {
        if let Some((uid, gid)) = target_uid_gid(pid) {
            if uid != 0 {
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o775))
                    .with_context(|| format!("making {} writable by target", dir.display()))?;
                if let Err(err) = std::os::unix::fs::chown(&dir, Some(uid), Some(gid)) {
                    eprintln!(
                        "jprof jfr: could not chown {} to {uid}:{gid} for pid {pid}: {err}; \
                         JFR may fail to write the recording",
                        dir.display()
                    );
                }
            }
        }
    }
    Ok(dir)
}

/// Real uid/gid of a target from `/proc/<pid>/status`.
fn target_uid_gid(pid: u32) -> Option<(u32, u32)> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let value = |key: &str| -> Option<u32> {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|value| value.parse().ok())
    };
    Some((value("Uid:")?, value("Gid:")?))
}

fn temp_workdir() -> Result<PathBuf> {
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "jprof-jfr-{}-{}-{}",
        std::process::id(),
        mono_now_ns(),
        counter
    ));
    fs::create_dir_all(&path)
        .with_context(|| format!("creating JFR temporary directory {}", path.display()))?;
    Ok(path)
}

fn find_tool(name: &str, env_var: &str, target_pids: &[u32]) -> Option<PathBuf> {
    if let Some(path) = std::env::var_os(env_var) {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Some(path);
        }
    }
    // Prefer the JDK that owns each target process: /proc/<pid>/exe is the
    // java launcher; jcmd/jfr are its siblings.
    for pid in target_pids {
        if let Ok(exe) = fs::read_link(format!("/proc/{pid}/exe")) {
            if let Some(dir) = exe.parent() {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    if let Some(java_home) = std::env::var_os("JAVA_HOME") {
        let candidate = PathBuf::from(java_home).join("bin").join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

struct CommandResult {
    success: bool,
    status: String,
    stdout: String,
    stderr: String,
    #[allow(dead_code)]
    timed_out: bool,
}

/// Run a command with a hard wall-clock limit.  stdout/stderr are redirected to
/// files in `workdir` so a large `jfr print --json` output can never deadlock
/// on a full pipe.
fn run_bounded(
    program: &Path,
    args: &[String],
    timeout: Duration,
    workdir: &Path,
    tag: &str,
) -> Result<CommandResult> {
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let stdout_path = workdir.join(format!("{tag}-{counter}.out"));
    let stderr_path = workdir.join(format!("{tag}-{counter}.err"));
    let stdout_file = File::create(&stdout_path)
        .with_context(|| format!("creating {}", stdout_path.display()))?;
    let stderr_file = File::create(&stderr_path)
        .with_context(|| format!("creating {}", stderr_path.display()))?;
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .with_context(|| format!("spawning {}", program.display()))?;
    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait().context("waiting for child process")? {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let status = child.wait().context("reaping timed-out child")?;
                timed_out = true;
                break status;
            }
            None => std::thread::sleep(Duration::from_millis(25)),
        }
    };
    let stdout = fs::read_to_string(&stdout_path).unwrap_or_default();
    let stderr = fs::read_to_string(&stderr_path).unwrap_or_default();
    let _ = fs::remove_file(&stdout_path);
    let _ = fs::remove_file(&stderr_path);
    Ok(CommandResult {
        success: status.success() && !timed_out,
        status: if timed_out {
            format!("timed out after {timeout:?}")
        } else {
            status.to_string()
        },
        stdout,
        stderr,
        timed_out,
    })
}

/// First meaningful diagnostic lines, skipping jcmd's bare `<pid>:` header.
/// Keeping a few lines (not just the first) is important: `jcmd` prints the
/// pid header before the Java exception that explains a rejected option.
fn first_detail(text: &str) -> Option<String> {
    let mut selected = Vec::new();
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if selected.is_empty()
            && line
                .trim_end_matches(':')
                .chars()
                .all(|ch| ch.is_ascii_digit())
        {
            continue;
        }
        selected.push(line.to_string());
        if selected.len() == 3 {
            break;
        }
    }
    if selected.is_empty() {
        return None;
    }
    let mut detail = selected.join(" | ");
    if detail.chars().count() > 1000 {
        detail = detail.chars().take(1000).collect::<String>();
        detail.push_str("...");
    }
    Some(detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_durations_parse_exactly() {
        assert_eq!(parse_iso_duration_ns("PT0S").unwrap(), 0);
        assert_eq!(parse_iso_duration_ns("PT0.000082414S").unwrap(), 82_414);
        assert_eq!(parse_iso_duration_ns("PT1.5S").unwrap(), 1_500_000_000);
        assert_eq!(parse_iso_duration_ns("PT1M2.5S").unwrap(), 62_500_000_000);
        assert_eq!(
            parse_iso_duration_ns("PT1H2M3S").unwrap(),
            3_723_000_000_000
        );
        assert_eq!(parse_iso_duration_ns("P1DT1S").unwrap(), 86_401_000_000_000);
        assert!(parse_iso_duration_ns("1.5s").is_err());
        assert!(parse_iso_duration_ns("PTbogusS").is_err());
    }

    #[test]
    fn gc_and_safepoint_fixture_parses() {
        let fixture = include_str!("../tests/fixtures/jfr-gc-safepoint.json");
        let summary = parse_jfr_summary(fixture, None).unwrap();
        assert!(summary.gc_phase_pause.count >= 3, "{summary:?}");
        assert!(summary.gc_phase_pause.total_ns > 0);
        assert!(summary.gc_phase_pause.by_name.contains_key("GC Pause"));
        assert!(summary.safepoint_begin.count >= 1);
        assert!(summary.safepoint_begin.total_ns > 0);
        assert!(summary.safepoint_end.count >= 1);
        assert!(summary.safepoint_pause_total_ns() > 0);
    }

    #[test]
    fn method_timing_fixture_parses_and_merges() {
        let fixture = include_str!("../tests/fixtures/jfr-method-timing.json");
        let summary = parse_jfr_summary("{\"recording\":{\"events\":[]}}", Some(fixture)).unwrap();
        assert_eq!(summary.method_timing.len(), 2);
        let chain = summary
            .method_timing
            .iter()
            .find(|method| method.method.contains("chainA"))
            .expect("chainA timing present");
        assert!(chain.invocations > 0);
        assert!(chain.avg_ns.unwrap_or(0) > 0);
        assert!(chain.min_ns.unwrap_or(0) <= chain.max_ns.unwrap_or(0));
        assert!(summary
            .method_timing
            .iter()
            .any(|method| method.method.contains("chainJ")));
    }

    #[test]
    fn per_pid_workdir_is_created_for_target_owner() {
        let root = temp_workdir().unwrap();
        let pid = std::process::id();
        let dir = prepare_pid_workdir(&root, pid).unwrap();
        assert!(dir.is_dir(), "missing {}", dir.display());
        assert!(dir.starts_with(&root));
        let (uid, gid) = target_uid_gid(pid).expect("current process uid/gid");
        assert_eq!(uid, unsafe { libc::geteuid() });
        assert_eq!(gid, unsafe { libc::getegid() });
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cputime_settings_are_linux_jdk25_only() {
        assert!(cputime_jfr_args(21).is_empty());
        assert!(cputime_jfr_args(17).is_empty());
        let events21 = jfr_print_events(Some(21));
        assert!(!events21.contains("jdk.CPUTimeSample"));
        assert!(!events21.contains("jdk.CPUTimeSamplesLost"));
        assert!(events21.contains("jdk.ExecutionSample"));
        let events_none = jfr_print_events(None);
        assert!(!events_none.contains("jdk.CPUTimeSample"));

        if cfg!(target_os = "linux") {
            let args = cputime_jfr_args(25);
            assert_eq!(args.len(), 3, "{args:?}");
            assert!(args
                .iter()
                .any(|arg| arg.contains("jdk.CPUTimeSample#enabled=true")));
            assert!(args.iter().any(|arg| arg.contains("throttle=10ms")));
            assert!(args
                .iter()
                .any(|arg| arg.contains("jdk.CPUTimeSamplesLost#enabled=true")));
            let events25 = jfr_print_events(Some(25));
            assert!(events25.contains("jdk.CPUTimeSample"));
            assert!(events25.contains("jdk.CPUTimeSamplesLost"));
        }
    }

    #[test]
    fn cputime_samples_parse_stacks_and_lost_counts() {
        // Shape of `jfr print --json --events jdk.CPUTimeSample,jdk.CPUTimeSamplesLost`
        // on JDK 25.  Native FFM frames are type "Native" but keep the Java
        // caller; samplingPeriod/biased are CPU-time-specific fields.
        let json = r#"{
          "recording": {"events": [
            {"type": "jdk.CPUTimeSample", "values": {
              "startTime": "2026-12-10T10:00:00.000000000Z",
              "samplingPeriod": "10 ms",
              "biased": false,
              "eventThread": {"javaName": "worker-1", "osName": "worker-1"},
              "stackTrace": {"truncated": false, "frames": [
                {"type": "Native", "method": {"type": {"name": "libc"}, "name": "sendmsg"}, "lineNumber": -1},
                {"type": "Java", "method": {"type": {"name": "pkg.NativeIo"}, "name": "write"}, "lineNumber": 42}
              ]}
            }},
            {"type": "jdk.CPUTimeSample", "values": {
              "samplingPeriod": "10 ms",
              "biased": true,
              "eventThread": {"javaName": "worker-2"},
              "stackTrace": {"truncated": false, "frames": [
                {"type": "Java", "method": {"type": {"name": "pkg.Hot"}, "name": "run"}, "lineNumber": 7}
              ]}
            }},
            {"type": "jdk.CPUTimeSamplesLost", "values": {
              "lostSamples": 3,
              "eventThread": {"javaName": "worker-1"}
            }},
            {"type": "jdk.CPUTimeSamplesLost", "values": {"lostSamples": 5}}
          ]}
        }"#;
        let summary = parse_jfr_cputime_samples(json).unwrap();
        assert_eq!(summary.samples.event_count, 2);
        assert_eq!(summary.lost_samples, 8);
        assert_eq!(summary.lost_events, 2);
        assert_eq!(summary.sampling_period.as_deref(), Some("10 ms"));
        assert_eq!(summary.biased_samples, 1);
        assert_eq!(summary.samples.native_frames, 1);
        // eventThread is the CPUTimeSample thread field (there is no
        // sampledThread), so the thread map must not be "<unknown>".
        assert_eq!(summary.samples.threads.get("worker-1"), Some(&1));
        assert_eq!(summary.samples.threads.get("worker-2"), Some(&1));
        // Stacks are folded root-first and keep the native frame annotation.
        assert_eq!(summary.samples.stacks.len(), 2);
        assert!(summary
            .samples
            .stacks
            .keys()
            .any(|stack| { stack.contains("pkg.NativeIo.write") && stack.contains("sendmsg") }));

        let value = summary.to_json();
        assert_eq!(value["event"], "jdk.CPUTimeSample");
        assert_eq!(value["lost_samples"], 8);
        assert_eq!(value["sample_count"], 2);
        assert_eq!(value["biased_samples"], 1);
        assert_eq!(value["throttle"], "10ms");

        // The same events are merged by the full summary parser (the daemon
        // prints them together with the GC/safepoint events).
        let merged = parse_jfr_summary_with_execution(json, None, None).unwrap();
        assert_eq!(merged.cputime.samples.event_count, 2);
        assert_eq!(merged.cputime.lost_samples, 8);
        assert_eq!(merged.to_json()["cputime"]["lost_samples"], 8);
    }

    #[test]
    fn jdk_major_parser_handles_jcmd_vm_version_output() {
        let text = "42:\nOpenJDK 64-Bit Server VM version 25.0.5.1+2-LTS\nJDK 25.0.5.1\n";
        assert_eq!(parse_jdk_major(text), Some(25));
        assert_eq!(
            parse_jdk_major("OpenJDK 64-Bit Server VM version 21.0.2+13"),
            Some(21)
        );
        assert_eq!(parse_jdk_major("no version here"), None);
    }

    #[test]
    fn config_json_exposes_gc_safepoint_and_method_timing() {
        let mut summary = JfrSummary::default();
        summary
            .gc_phase_pause
            .record(Some("Pause Young"), 1_000_000);
        summary.safepoint_begin.record(None, 250_000);
        summary.safepoint_end.record(None, 10_000);
        summary.method_timing.push(JfrMethodTiming {
            method: "Bench::work".into(),
            invocations: 10,
            min_ns: Some(100),
            avg_ns: Some(200),
            max_ns: Some(500),
        });
        summary.custom = parse_jfr_custom_events(
            include_str!("../tests/fixtures/jfr-custom-events.json"),
            &["com.example.QueueEnqueue".to_string()],
        )
        .unwrap();
        summary.heap = parse_jfr_summary(include_str!("../tests/fixtures/jfr-heap.json"), None)
            .unwrap()
            .heap;
        let pair_spec = JfrPairSpec {
            name: "ring".into(),
            start_event: "com.example.QueueEnqueue".into(),
            end_event: "com.example.QueueDequeue".into(),
            key_fields: vec!["queue".into(), "seq".into()],
            timestamp_field: None,
        };
        summary.custom_pairs = crate::jfr_custom::parse_jfr_custom_pairs(
            r#"{"recording":{"events":[
                {"type":"com.example.QueueEnqueue","values":{"startTime":"2026-12-10T13:05:05.000000000+01:00","queue":"ring-0","seq":1}},
                {"type":"com.example.QueueDequeue","values":{"startTime":"2026-12-10T13:05:05.000010000+01:00","queue":"ring-0","seq":1}}
            ]}}"#,
            std::slice::from_ref(&pair_spec),
        )
        .unwrap();
        let series_spec = JfrSeriesSpec {
            name: "occupancy".into(),
            event: "com.example.QueueEnqueue".into(),
            field: "occupancy".into(),
            group_by: Some("queue".into()),
            bucket_ms: Some(100),
        };
        summary.custom_series = parse_jfr_custom_series(
            include_str!("../tests/fixtures/jfr-custom-events.json"),
            std::slice::from_ref(&series_spec),
            1_000_000_000,
        )
        .unwrap();
        let capture = JfrCapture {
            enabled: true,
            available: true,
            reason: "captured".into(),
            jcmd_path: Some("/jdk/bin/jcmd".into()),
            jfr_path: Some("/jdk/bin/jfr".into()),
            target_pids: vec![7],
            captured_pids: vec![7],
            skipped: Vec::new(),
            per_jvm: Vec::new(),
            summary,
            duration_ms: 1000.0,
            method_timing_requested: vec!["Bench::work".into()],
            method_timing_available: true,
            method_timing_reason: None,
            execution_available: true,
            execution_reason: Some("parsed 1 execution sample".into()),
            execution_period: JFR_EXECUTION_PERIOD.to_string(),
            execution_settings: vec!["+jdk.ExecutionSample#enabled=true".into()],
            custom_events_requested: vec!["com.example.QueueEnqueue".into()],
            custom_events_available: true,
            custom_events_reason: Some("parsed 3 custom JFR event(s)".into()),
            custom_pairs_requested: vec![pair_spec],
            custom_pairs_available: true,
            custom_pairs_reason: Some("matched 1 custom JFR pair".into()),
            custom_series_requested: vec![series_spec],
            custom_series_available: true,
            custom_series_reason: Some("parsed 2 series samples".into()),
            jdk_versions: BTreeMap::from([(7, 25)]),
        };
        let json = capture.to_json();
        assert_eq!(json["available"], true);
        assert_eq!(json["custom_series"]["available"], true);
        assert_eq!(json["custom_series"]["series"]["occupancy"]["events"], 2);
        assert_eq!(
            json["custom_series"]["series"]["occupancy"]["groups"]["ring-0"]["max"],
            4
        );
        assert_eq!(
            json["custom_series"]["series"]["occupancy"]["requested_bucket_ms"],
            100.0
        );
        assert_eq!(json["gc_phase_pause"]["count"], 1);
        assert_eq!(json["gc_phase_pause"]["total_ns"], 1_000_000);
        assert_eq!(json["safepoint"]["begin"]["count"], 1);
        assert_eq!(json["safepoint"]["end"]["count"], 1);
        assert_eq!(json["safepoint"]["pause_total_ns"], 250_000);
        assert_eq!(json["method_timing"]["available"], true);
        assert_eq!(json["method_timing"]["max_methods"], MAX_JFR_METHODS);
        assert_eq!(json["method_timing"]["methods"][0]["method"], "Bench::work");
        assert_eq!(json["jdk_versions"]["7"], 25);
        assert_eq!(json["custom_events"]["available"], true);
        assert_eq!(
            json["custom_events"]["requested"][0],
            "com.example.QueueEnqueue"
        );
        assert_eq!(
            json["custom_events"]["event_types"]["com.example.QueueEnqueue"]["event_count"],
            3
        );
        assert_eq!(
            json["custom_events"]["event_types"]["com.example.QueueEnqueue"]["fields"]["seq"]
                ["numeric"]["sum"],
            6
        );
        assert_eq!(json["custom_pairs"]["available"], true);
        assert_eq!(json["custom_pairs"]["pairs"]["ring"]["matched"], 1);
        assert_eq!(json["custom_pairs"]["pairs"]["ring"]["max_ns"], 10_000);
        assert_eq!(json["heap"]["available"], true);
        assert_eq!(json["heap"]["max_heap_bytes"], 268_435_456);
        assert_eq!(
            json["heap"]["old_object_samples"]["top"][0]["class"],
            "com.example.Leak"
        );
    }

    #[test]
    fn not_requested_and_unavailable_are_explicit() {
        let capture = JfrCapture::not_requested(&[1]);
        assert!(!capture.enabled);
        assert!(!capture.available);
        assert!(capture.reason.contains("not enabled"));
        let json = capture.to_json();
        assert!(json["gc_phase_pause"]["count"] == 0);
        assert_eq!(json["execution_samples"]["available"], false);
        assert_eq!(json["heap"]["available"], false);
        assert!(json["heap"]["reason"]
            .as_str()
            .unwrap()
            .contains("not enabled"));
        assert!(json["execution_samples"]["reason"]
            .as_str()
            .unwrap()
            .contains("enable_jfr"));
        assert!(json["top_methods"].as_array().unwrap().is_empty());

        let capture =
            JfrCapture::unavailable("jcmd not found", &[1], &["A::b".into()], &[], &[], &[]);
        assert!(capture.enabled);
        assert!(!capture.available);
        assert_eq!(capture.reason, "jcmd not found");
        assert!(!capture.method_timing_available);
        assert_eq!(capture.method_timing_requested, vec!["A::b"]);
        let json = capture.to_json();
        assert_eq!(json["execution_samples"]["available"], false);
        assert!(json["execution_samples"]["reason"]
            .as_str()
            .unwrap()
            .contains("jcmd not found"));
    }

    #[test]
    fn method_filter_validation_rejects_more_than_five() {
        let methods: Vec<String> = (0..6).map(|index| format!("A::m{index}")).collect();
        let session = JfrSession::start(
            &[std::process::id()],
            Duration::from_secs(1),
            &methods,
            &[],
            &[],
            &[],
        );
        let capture = session.finish();
        assert!(!capture.available);
        assert!(capture.reason.contains("capped at"));
    }

    #[test]
    fn heap_fixture_aggregates_memory_gc_and_old_objects() {
        let summary =
            parse_jfr_summary(include_str!("../tests/fixtures/jfr-heap.json"), None).unwrap();
        assert_eq!(summary.heap.memory_samples, 2);
        assert_eq!(summary.heap.used_min, Some(11_974_768));
        assert_eq!(summary.heap.used_max, Some(14_751_568));
        assert_eq!(summary.heap.used_last, Some(11_974_768));
        assert_eq!(summary.heap.max_heap_bytes, Some(268_435_456));
        assert_eq!(summary.heap.gc_summary_events, 2);
        assert_eq!(summary.heap.before_gc_last, Some(14_751_568));
        assert_eq!(summary.heap.after_gc_last, Some(11_974_768));
        assert_eq!(summary.heap.memory_series.len(), 2);
        assert_eq!(summary.heap.gc_series.len(), 2);
        assert!(summary.heap.memory_series[0].ts_ns.is_some());
        assert_eq!(summary.heap.memory_series[0].used, 14_751_568);
        assert_eq!(summary.heap.gc_series[0].when, "Before GC");
        assert_eq!(summary.heap.gc_series[1].when, "After GC");
        assert_eq!(summary.heap.old_object_events, 1);
        assert_eq!(summary.heap.old_objects[0].object_class, "com.example.Leak");
        assert_eq!(summary.heap.old_objects[0].object_size, 262_160);
        assert_eq!(summary.heap.old_objects[0].age_ns, Some(4_269_264_742));
        assert!(summary.heap.old_objects[0]
            .stack
            .as_deref()
            .unwrap()
            .contains("com.example.Leak.retain:42"));

        let json = summary.to_json();
        assert_eq!(json["heap"]["available"], true);
        assert_eq!(
            json["heap"]["old_object_samples"]["top"][0]["class"],
            "com.example.Leak"
        );
        assert_eq!(
            json["heap"]["old_object_samples"]["top"][0]["object_size"],
            262_160
        );
        assert_eq!(json["heap"]["memory_series"].as_array().unwrap().len(), 2);
        assert_eq!(json["heap"]["gc_series"].as_array().unwrap().len(), 2);
        assert_eq!(json["heap"]["memory_series"][0]["used"], 14_751_568);
    }

    #[test]
    fn execution_sample_fixture_aggregates_methods_and_stacks() {
        // Real `jfr print --json --events jdk.ExecutionSample` output from
        // JDK 25.0.5.1, subset of 12 of the 380 events (see fixture header
        // context in the parser docs).
        let fixture = include_str!("../tests/fixtures/jfr-execution-samples.json");
        let summary = parse_jfr_execution_samples(fixture).unwrap();
        assert_eq!(summary.event_count, 12);
        assert_eq!(summary.states.get("STATE_RUNNABLE"), Some(&12));
        assert_eq!(summary.threads.get("main"), Some(&12));
        assert!(summary.unknown_frames == 0, "{summary:?}");
        assert!(summary.native_frames == 0);
        assert!(summary.inlined_frames > 0);
        assert!(summary
            .stacks
            .keys()
            .any(|stack| stack.contains("[inlined]")));

        let json = summary.to_json();
        assert_eq!(json["available"], true);
        assert_eq!(json["event_count"], 12);
        let top_methods = json["top_methods"].as_array().unwrap();
        assert_eq!(top_methods[0]["method"], "ExecBench.chainB");
        assert_eq!(top_methods[0]["samples"], 8);
        assert_eq!(top_methods[0]["line"], 4);
        assert_eq!(top_methods[0]["inclusive_samples"], 8);
        // Inclusive view retains the caller chain even when it is never the
        // innermost sampled frame.
        let inclusive = json["top_inclusive_methods"].as_array().unwrap();
        assert!(inclusive
            .iter()
            .any(|method| method["method"] == "ExecBench.nested"
                && method["samples"] == 0
                && method["inclusive_samples"] == 12));
        let top_stacks = json["top_stacks"].as_array().unwrap();
        assert!(!top_stacks.is_empty());
        let top_stack = top_stacks[0]["stack"].as_str().unwrap();
        assert!(top_stack.starts_with("ExecBench.main:9;ExecBench.nested:5"));
        assert!(top_stack.contains("ExecBench.chainB:4"));
        assert_eq!(json["max_events"], MAX_JFR_EXECUTION_EVENTS);
        assert_eq!(json["period"], JFR_EXECUTION_PERIOD);
    }

    #[test]
    fn native_and_unknown_execution_frames_are_graceful() {
        // Deliberately malformed / native-shaped frames: null method, Native
        // frame with lineNumber -1, Inlined frame, truncated stack, and a
        // sample with no stackTrace at all.  The parser must not panic or
        // invent a Java method for the unknown frame.
        let json = r#"{"recording":{"events":[
            {"type":"jdk.ExecutionSample","values":{
                "sampledThread":{"javaName":"worker","osName":"worker","osThreadId":9},
                "state":"STATE_RUNNABLE",
                "stackTrace":{"truncated":true,"frames":[
                    {"method":null,"lineNumber":-1,"bytecodeIndex":0,"type":"Native"},
                    {"method":{"type":{"name":"java/io/FileInputStream"},"name":"readBytes"},
                     "lineNumber":-1,"bytecodeIndex":0,"type":"Native"},
                    {"method":{"type":{"name":"pkg/Cls"},"name":"run"},
                     "lineNumber":42,"bytecodeIndex":3,"type":"Inlined"}
                ]}
            }},
            {"type":"jdk.ExecutionSample","values":{
                "sampledThread":{"javaName":"worker"},
                "state":"STATE_WAITING"
            }},
            {"type":"jdk.GCPhasePause","values":{"duration":"PT0.001S","name":"GC Pause"}}
        ]}}"#;
        let summary = parse_jfr_execution_samples(json).unwrap();
        assert_eq!(summary.event_count, 2);
        assert_eq!(summary.unknown_frames, 1);
        assert_eq!(summary.unknown_self_samples, 1);
        assert_eq!(summary.native_frames, 1);
        assert_eq!(summary.inlined_frames, 1);
        assert_eq!(summary.truncated_stacks, 1);
        assert_eq!(summary.empty_stacks, 1);
        let json = summary.to_json();
        assert_eq!(json["unknown_frames"], 1);
        assert_eq!(
            json["top_methods"][0]["method"],
            "java.io.FileInputStream.readBytes"
        );
        assert_eq!(json["top_methods"][0]["line"], Value::Null);
        assert_eq!(json["top_methods"][0]["native_samples"], 1);
        // Root-first and annotated exactly where the frame type says so.
        let stack = json["top_stacks"][0]["stack"].as_str().unwrap();
        assert_eq!(
            stack,
            "pkg.Cls.run:42[inlined];java.io.FileInputStream.readBytes[native];[unknown]"
        );
        assert!(json["top_inclusive_methods"]
            .as_array()
            .unwrap()
            .iter()
            .any(|method| method["method"] == "pkg.Cls.run"));
    }

    #[test]
    fn inclusive_samples_count_events_not_repeated_frames() {
        let json = r#"{"recording":{"events":[
            {"type":"jdk.ExecutionSample","values":{
                "sampledThread":{"javaName":"main"},
                "state":"STATE_RUNNABLE",
                "stackTrace":{"truncated":false,"frames":[
                    {"method":{"type":{"name":"pkg/Rec"},"name":"recurse"},"lineNumber":7,"type":"JIT compiled"},
                    {"method":{"type":{"name":"pkg/Rec"},"name":"recurse"},"lineNumber":6,"type":"JIT compiled"},
                    {"method":{"type":{"name":"pkg/Rec"},"name":"recurse"},"lineNumber":5,"type":"JIT compiled"},
                    {"method":{"type":{"name":"pkg/Main"},"name":"run"},"lineNumber":3,"type":"JIT compiled"}
                ]}
            }}
        ]}}"#;
        let summary = parse_jfr_execution_samples(json).unwrap();
        assert_eq!(summary.event_count, 1);
        let output = summary.to_json();
        let recurse = output["top_inclusive_methods"]
            .as_array()
            .unwrap()
            .iter()
            .find(|method| method["method"] == "pkg.Rec.recurse")
            .unwrap();
        assert_eq!(recurse["inclusive_samples"], 1);
        assert_eq!(recurse["inclusive_pct"], 100.0);
        assert_eq!(recurse["samples"], 1);
    }

    #[test]
    fn allocation_fixture_aggregates_sampled_weight_and_stacks() {
        // Real `jfr print --json` output from JDK 25.0.5.1; 12 of the 180
        // jdk.ObjectAllocationSample events from JavaDepthProbe.alloc.
        let fixture = include_str!("../tests/fixtures/jfr-java-depth.json");
        let summary = parse_jfr_allocation_samples(fixture).unwrap();
        assert_eq!(summary.event_count, 12);
        assert_eq!(summary.sampled_weight_bytes, 7_283_440);
        assert_eq!(summary.missing_weight_events, 0);
        assert_eq!(summary.unknown_class_events, 0);
        let bucket = summary.classes.get("[B").expect("byte[] allocation class");
        assert_eq!(bucket.samples, 12);
        assert_eq!(bucket.weight_bytes, 7_283_440);
        assert!(summary
            .stacks
            .keys()
            .any(|stack| stack == "JavaDepthProbe.main:42;JavaDepthProbe.alloc:9"));
        assert_eq!(summary.threads.get("main").map(|t| t.samples), Some(12));

        let json = summary.to_json();
        assert_eq!(json["available"], true);
        assert_eq!(json["event_count"], 12);
        assert_eq!(json["sampled_weight_bytes"], 7_283_440);
        assert_eq!(json["top_classes"][0]["class"], "[B");
        assert_eq!(json["top_classes"][0]["samples"], 12);
        assert_eq!(json["top_classes"][0]["weight_pct"], 100.0);
        assert!(json["top_stacks"][0]["stack"]
            .as_str()
            .unwrap()
            .contains("JavaDepthProbe.alloc:9"));
        assert_eq!(json["max_events"], MAX_JFR_ALLOCATION_EVENTS);
        assert_eq!(json["throttle"], JFR_ALLOCATION_THROTTLE);
        assert!(json["note"].as_str().unwrap().contains("sampled estimate"));
    }

    #[test]
    fn monitor_fixture_aggregates_contention_duration() {
        let fixture = include_str!("../tests/fixtures/jfr-java-depth.json");
        let summary = parse_jfr_monitor_enter(fixture).unwrap();
        assert_eq!(summary.event_count, 1);
        assert_eq!(summary.total_ns, 202_449_163);
        assert_eq!(summary.max_ns, 202_449_163);
        let bucket = summary
            .by_monitor_class
            .get("java.lang.Object")
            .expect("monitor class");
        assert_eq!(bucket.count, 1);
        assert_eq!(bucket.total_ns, 202_449_163);
        assert!(summary
            .stacks
            .keys()
            .any(|stack| stack.contains("JavaDepthProbe.lambda$contend$1:25")));
        assert!(summary.threads.contains_key("java-depth-lock-waiter"));

        let json = summary.to_json();
        assert_eq!(json["available"], true);
        assert_eq!(json["event_count"], 1);
        assert_eq!(json["total_ms"], 202.449163);
        assert_eq!(
            json["top_monitor_classes"][0]["monitor_class"],
            "java.lang.Object"
        );
        assert_eq!(json["top_monitor_classes"][0]["count"], 1);
        assert_eq!(json["threshold"], JFR_MONITOR_THRESHOLD);
        assert!(json["top_stacks"][0]["stack"]
            .as_str()
            .unwrap()
            .contains("JavaDepthProbe.lambda$contend$1:25"));
    }

    #[test]
    fn pinning_fixture_captures_reason_operation_and_carrier() {
        // Real jdk.VirtualThreadPinned event from JDK 25.0.5.1: a virtual
        // thread parked in LockSupport.park from a JNI frame while holding a
        // monitor, so the carrier was pinned.
        let fixture = include_str!("../tests/fixtures/jfr-virtual-thread-pinned.json");
        let summary = parse_jfr_virtual_thread_pinned(fixture).unwrap();
        assert_eq!(summary.event_count, 1);
        assert_eq!(summary.total_ns, 150_185_705);
        assert_eq!(summary.max_ns, 150_185_705);
        assert_eq!(summary.reasons.get("Native or VM frame on stack"), Some(&1));
        assert_eq!(
            summary.blocking_operations.get("LockSupport.park"),
            Some(&1)
        );
        assert!(summary.carriers.contains_key("ForkJoinPool-1-worker-1"));
        assert!(summary.threads.contains_key("pin-jni"));
        assert!(summary.stacks.keys().any(|stack| {
            stack.contains("java.util.concurrent.locks.LockSupport.park:367")
                && stack.contains("java.lang.VirtualThread.postPinnedEvent")
                && stack.find("LockSupport.park").unwrap() < stack.find("postPinnedEvent").unwrap()
        }));

        let json = summary.to_json();
        assert_eq!(json["available"], true);
        assert_eq!(json["event_count"], 1);
        assert_eq!(json["total_ms"], 150.185705);
        assert_eq!(json["reasons"]["Native or VM frame on stack"], 1);
        assert_eq!(json["blocking_operations"]["LockSupport.park"], 1);
        assert_eq!(
            json["top_carriers"][0]["carrier"],
            "ForkJoinPool-1-worker-1"
        );
        assert_eq!(json["threshold"], JFR_PINNED_THRESHOLD);
        assert!(json["note"].as_str().unwrap().contains("JDK 24+"));
    }

    #[test]
    fn combined_print_parses_java_depth_with_gc_and_execution() {
        let fixture = include_str!("../tests/fixtures/jfr-java-depth.json");
        let summary = parse_jfr_summary_with_execution(fixture, None, None).unwrap();
        assert_eq!(summary.allocation.event_count, 12);
        assert_eq!(summary.monitor.event_count, 1);
        assert_eq!(summary.pinned.event_count, 0);
        let json = summary.to_json();
        assert_eq!(json["allocation_samples"]["event_count"], 12);
        assert_eq!(json["monitor_enter"]["event_count"], 1);
        assert_eq!(json["virtual_thread_pinned"]["available"], false);
    }

    #[test]
    fn combined_print_parses_gc_and_execution_channels_together() {
        let gc = include_str!("../tests/fixtures/jfr-gc-safepoint.json");
        let execution = include_str!("../tests/fixtures/jfr-execution-samples.json");
        let summary = parse_jfr_summary_with_execution(gc, None, Some(execution)).unwrap();
        assert!(summary.gc_phase_pause.count >= 3);
        assert_eq!(summary.execution.event_count, 12);
        assert!(!summary.execution.methods.is_empty());
        // The old two-argument entry point still parses GC only.
        let gc_only = parse_jfr_summary(gc, None).unwrap();
        assert_eq!(gc_only.execution.event_count, 0);
    }

    #[test]
    fn execution_samples_are_exposed_by_capture_json() {
        let fixture = include_str!("../tests/fixtures/jfr-execution-samples.json");
        let execution = parse_jfr_execution_samples(fixture).unwrap();
        let mut summary = JfrSummary::default();
        summary.execution = execution;
        let capture = JfrCapture {
            enabled: true,
            available: true,
            reason: "captured".into(),
            jcmd_path: Some("/jdk/bin/jcmd".into()),
            jfr_path: Some("/jdk/bin/jfr".into()),
            target_pids: vec![7],
            captured_pids: vec![7],
            skipped: Vec::new(),
            per_jvm: Vec::new(),
            summary,
            duration_ms: 1000.0,
            method_timing_requested: Vec::new(),
            method_timing_available: false,
            method_timing_reason: Some("no JFR method filters were requested".into()),
            execution_available: true,
            execution_reason: Some("parsed 12 execution samples".into()),
            execution_period: JFR_EXECUTION_PERIOD.to_string(),
            execution_settings: vec![
                "+jdk.ExecutionSample#enabled=true".into(),
                "+jdk.ExecutionSample#period=10ms".into(),
            ],
            custom_events_requested: Vec::new(),
            custom_events_available: false,
            custom_events_reason: Some("no custom JFR events requested".into()),
            custom_pairs_requested: Vec::new(),
            custom_pairs_available: false,
            custom_pairs_reason: Some("no custom JFR pairs requested".into()),
            custom_series_requested: Vec::new(),
            custom_series_available: false,
            custom_series_reason: Some("no custom JFR series requested".into()),
            jdk_versions: BTreeMap::from([(7, 25)]),
        };
        let json = capture.to_json();
        assert_eq!(json["execution_samples"]["available"], true);
        assert_eq!(json["execution_samples"]["event_count"], 12);
        assert_eq!(json["execution_samples"]["period"], JFR_EXECUTION_PERIOD);
        assert_eq!(
            json["execution_samples"]["top_methods"][0]["method"],
            "ExecBench.chainB"
        );
        // Convenience aliases at the jfr block level.
        assert_eq!(
            json["top_methods"],
            json["execution_samples"]["top_methods"]
        );
        assert_eq!(json["top_stacks"], json["execution_samples"]["top_stacks"]);
        // Java-depth channels are always present; with no events they carry
        // available=false and a concrete reason rather than a fabricated zero.
        assert_eq!(json["allocation_samples"]["available"], false);
        assert_eq!(json["monitor_enter"]["available"], false);
        assert_eq!(json["virtual_thread_pinned"]["available"], false);
        assert!(json["allocation_samples"]["reason"]
            .as_str()
            .unwrap()
            .contains("0 jdk.ObjectAllocationSample"));
        assert!(json["monitor_enter"]["reason"]
            .as_str()
            .unwrap()
            .contains("0 jdk.JavaMonitorEnter"));
        assert!(json["virtual_thread_pinned"]["reason"]
            .as_str()
            .unwrap()
            .contains("JDK 24+"));
    }
}
