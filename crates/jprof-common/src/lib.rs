//! `jprof-common` — shared data contracts for the jprof collector.
//!
//! This crate owns:
//! * the one clock used across the whole tool (`CLOCK_MONOTONIC`),
//! * the SQLite session schema (WAL mode),
//! * the environment snapshot collector, and
//! * session creation / read-back helpers.
//!
//! Wire formats (the JVMTI binary log and daemon IPC) are deliberately not
//! `#[repr(C)]` transmutations; they are encoded explicitly, byte by byte.

pub mod c2c;
pub mod clock;
pub mod custom_probe;
pub mod db;
pub mod diff;
pub mod env;
pub mod handoff;
pub mod jfr;
pub mod pmu;
pub mod session;
pub mod targets;
pub mod uring;

pub use c2c::{
    c2c_config_json, c2c_config_value, capture_c2c, detect_c2c_availability, detect_c2c_with,
    insert_c2c_hotspots, load_c2c_hotspots, parse_c2c_report, replace_c2c_hotspots,
    session_target_pids, update_session_c2c_config, C2cAvailability, C2cCapture, C2cHotspotRow,
    C2cReport, C2cReportSummary, DEFAULT_C2C_CAPTURE_SECS, DEFAULT_C2C_HOTSPOTS,
    MAX_C2C_CAPTURE_SECS, MAX_C2C_HOTSPOTS, MAX_C2C_HOTSPOTS_RETURNED,
};
pub use clock::{mono_now_ns, wall_iso8601_now};
pub use custom_probe::{
    custom_bucket_index, insert_custom_probe_rows, load_custom_probe_histograms,
    load_custom_probe_latency, load_custom_probe_outliers, load_custom_probe_stacks,
    load_custom_probes, CustomArgKind, CustomArgSource, CustomFilterOp, CustomProbeArg,
    CustomProbeFilter, CustomProbeHistogramRow, CustomProbeKind, CustomProbeLatencyRow,
    CustomProbeOutlierRow, CustomProbePair, CustomProbePlan, CustomProbeRow, CustomProbeRows,
    CustomProbeSpec, CustomProbeStackRow, PairRole, PairScope, PlannedCustomPair,
    PlannedCustomProbe, ResolvedFilter, ResolvedTraceField, CUSTOM_HIST_BUCKETS,
    DEFAULT_PAIR_THRESHOLD_NS, MAX_CUSTOM_OUTLIERS, MAX_CUSTOM_PAIRS, MAX_CUSTOM_PROBES,
    MAX_CUSTOM_PROBE_ARGS, MAX_CUSTOM_PROBE_FILTERS, MAX_PAIR_THRESHOLD_NS,
};
pub use db::{init_schema, open_db};
pub use diff::{diff_sessions, STACK_KINDS};
pub use env::EnvSnapshot;
pub use handoff::{
    bucket_bounds as handoff_bucket_bounds, bucket_index as handoff_bucket_index,
    insert_handoff_latency, load_handoff_latency, percentile_ns as handoff_percentile_ns,
    HandoffLatencyRow, HANDOFF_BUCKETS,
};
pub use jfr::{
    jfr_config_from_json, parse_iso_duration_ns, parse_jfr_allocation_samples,
    parse_jfr_execution_samples, parse_jfr_monitor_enter, parse_jfr_summary,
    parse_jfr_summary_with_execution, parse_jfr_virtual_thread_pinned, JfrAllocationBucket,
    JfrAllocationSummary, JfrCapture, JfrDurationBucket, JfrExecutionMethod, JfrExecutionSummary,
    JfrMethodTiming, JfrMonitorSummary, JfrPauseNameStats, JfrPauseStats, JfrPidCapture,
    JfrPinnedSummary, JfrSession, JfrSkipped, JfrSummary, JFR_ALLOCATION_THROTTLE,
    JFR_EXECUTION_PERIOD, JFR_MONITOR_THRESHOLD, JFR_PINNED_THRESHOLD, MAX_JFR_ALLOCATION_EVENTS,
    MAX_JFR_ALLOCATION_TOP, MAX_JFR_EXECUTION_EVENTS, MAX_JFR_EXECUTION_TOP, MAX_JFR_METHODS,
    MAX_JFR_MONITOR_EVENTS, MAX_JFR_MONITOR_TOP, MAX_JFR_PINNED_EVENTS, MAX_JFR_PINNED_TOP,
};
pub use pmu::{
    load_pmu_window, persist_pmu_window, pmu_config_from_json, PerfEventAttr, PmuAvailability,
    PmuCapture, PmuCounter, PmuCounterStatus, PmuCounters, PmuSession, PmuWindowRow,
};
pub use session::{
    create_session, create_session_at, finish_session, insert_folded_stacks, insert_methods,
    load_env_snapshot, load_folded_stacks, load_session, FoldedStackRow, MethodRow, SessionRecord,
};
pub use targets::{
    expand_process_group, normalize_target_pids, parse_proc_stat_pgrp, process_alive,
    require_alive, MAX_TARGET_PIDS,
};
pub use uring::{
    aggregate_uring_outlier_stacks, aggregate_uring_outlier_stacks_top, async_wq_fallback_count,
    bucket_us_for_latency_ns, histogram_max_us, histogram_opcodes, histogram_total,
    insert_uring_histograms, insert_uring_outliers, java_method_from_frame, load_uring_histograms,
    load_uring_outliers, load_uring_outliers_page, percentile_us, UringHistogramRow,
    UringOutlierAggregate, UringOutlierFrameCount, UringOutlierRow, MAX_OUTLIER_TOP_FRAMES,
};
