#![recursion_limit = "256"]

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

pub mod asm;
pub mod c2c;
pub mod clock;
pub mod cpu_accounting;
pub mod custom_probe;
pub mod db;
pub mod diff;
pub mod env;
pub mod handoff;
pub mod instrumentation;
pub mod jfr;
pub mod jfr_custom;
pub mod jfr_series;
pub mod pmu;
pub mod series;
pub mod session;
pub mod targets;
pub mod uring;

pub use asm::{
    count_method_asm, insert_method_asm, load_method_asm, load_method_asm_summaries,
    normalize_method_key, session_has_method_asm, MethodAsmRow, MAX_ASM_INSTRUCTIONS_PERSISTED,
    MAX_METHOD_ASM_ROWS,
};
pub use c2c::{
    annotate_mappings, c2c_config_json, c2c_config_value, c2c_mapping_groups, c2c_repeat_summary,
    capture_c2c, detect_c2c_availability, detect_c2c_with, insert_c2c_hotspots, load_c2c_hotspots,
    mapping_kind, merge_c2c_captures, parse_c2c_report, replace_c2c_hotspots, session_target_pids,
    update_session_c2c_config, C2cAvailability, C2cCapture, C2cHotspotRow, C2cReport,
    C2cReportSummary, DEFAULT_C2C_CAPTURE_SECS, DEFAULT_C2C_HOTSPOTS, MAX_C2C_CAPTURE_SECS,
    MAX_C2C_HOTSPOTS, MAX_C2C_HOTSPOTS_RETURNED, MAX_C2C_REPEATS,
};
pub use clock::{mono_now_ns, wall_iso8601_now};
pub use cpu_accounting::{
    count_thread_cpu, insert_thread_cpu, load_thread_cpu, parse_proc_stat, parse_proc_status,
    thread_cpu_per_process, thread_cpu_totals, ticks_to_ns, CpuAccountingCapture, CpuAccountingRow,
    CpuAccountingSession, CpuAccountingTotals, ProcessCpuAccounting, ThreadCpuSample,
    DEFAULT_CPU_ACCOUNTING_LIMIT, MAX_CPU_ACCOUNTING_LIMIT, MAX_CPU_ACCOUNTING_THREADS,
};
pub use custom_probe::{
    build_syscall_probe_specs, count_custom_probe_pair_threads, custom_bucket_index,
    insert_custom_probe_rows, load_custom_probe_histograms, load_custom_probe_latency,
    load_custom_probe_outliers, load_custom_probe_pair_threads, load_custom_probe_stacks,
    load_custom_probes, load_syscall_pair_threads, CustomArgKind, CustomArgSource, CustomFilterOp,
    CustomProbeArg, CustomProbeFilter, CustomProbeHistogramRow, CustomProbeKind,
    CustomProbeLatencyRow, CustomProbeOutlierRow, CustomProbePair, CustomProbePairThreadRow,
    CustomProbePlan, CustomProbeRow, CustomProbeRows, CustomProbeSpec, CustomProbeStackRow,
    PairRole, PairScope, PlannedCustomPair, PlannedCustomProbe, ResolvedFilter, ResolvedTraceField,
    CUSTOM_HIST_BUCKETS, DEFAULT_PAIR_THRESHOLD_NS, DEFAULT_SYSCALL_THRESHOLD_NS,
    MAX_CUSTOM_OUTLIERS, MAX_CUSTOM_PAIRS, MAX_CUSTOM_PAIR_THREADS, MAX_CUSTOM_PROBES,
    MAX_CUSTOM_PROBE_ARGS, MAX_CUSTOM_PROBE_FILTERS, MAX_PAIR_THRESHOLD_NS, MAX_SYSCALLS,
};
pub use db::{init_schema, open_db};
pub use diff::{diff_sessions, STACK_KINDS};
pub use env::{parse_cpu_list, read_affinity, EnvSnapshot, HardwareSnapshot};
pub use handoff::{
    bucket_bounds as handoff_bucket_bounds, bucket_index as handoff_bucket_index,
    insert_handoff_latency, load_handoff_latency, percentile_ns as handoff_percentile_ns,
    HandoffLatencyRow, HANDOFF_BUCKETS,
};
pub use instrumentation::instrumentation_status;
pub use jfr::{
    jfr_config_from_json, parse_iso_duration_ns, parse_jfr_allocation_samples,
    parse_jfr_execution_samples, parse_jfr_monitor_enter, parse_jfr_summary,
    parse_jfr_summary_with_execution, parse_jfr_virtual_thread_pinned, JfrAllocationBucket,
    JfrAllocationSummary, JfrCapture, JfrDurationBucket, JfrExecutionMethod, JfrExecutionSummary,
    JfrHeapGcPoint, JfrHeapMemoryPoint, JfrHeapSummary, JfrMethodTiming, JfrMonitorSummary,
    JfrOldObjectSample, JfrPauseNameStats, JfrPauseStats, JfrPidCapture, JfrPinnedSummary,
    JfrSession, JfrSkipped, JfrSummary, JFR_ALLOCATION_THROTTLE, JFR_EXECUTION_PERIOD,
    JFR_MONITOR_THRESHOLD, JFR_PINNED_THRESHOLD, MAX_JFR_ALLOCATION_EVENTS, MAX_JFR_ALLOCATION_TOP,
    MAX_JFR_EXECUTION_EVENTS, MAX_JFR_EXECUTION_TOP, MAX_JFR_HEAP_SERIES, MAX_JFR_METHODS,
    MAX_JFR_MONITOR_EVENTS, MAX_JFR_MONITOR_TOP, MAX_JFR_OLD_OBJECT_EVENTS, MAX_JFR_OLD_OBJECT_TOP,
    MAX_JFR_PINNED_EVENTS, MAX_JFR_PINNED_TOP,
};
pub use jfr_custom::{
    normalize_jfr_event_names, normalize_jfr_pair_specs, parse_jfr_custom_events,
    parse_jfr_custom_pairs, parse_jfr_timestamp_ns, JfrCustomEventSummary, JfrCustomFieldSummary,
    JfrCustomNumericSummary, JfrPairOutlier, JfrPairSpec, JfrPairSummary,
    MAX_JFR_CUSTOM_EVENTS_PER_TYPE, MAX_JFR_CUSTOM_EVENT_TYPES, MAX_JFR_CUSTOM_FIELDS,
    MAX_JFR_CUSTOM_JSON_BYTES, MAX_JFR_CUSTOM_TOP_VALUES, MAX_JFR_CUSTOM_VALUE_CHARS,
    MAX_JFR_PAIR_EVENTS, MAX_JFR_PAIR_INFLIGHT, MAX_JFR_PAIR_KEY_FIELDS, MAX_JFR_PAIR_OUTLIERS,
    MAX_JFR_PAIR_SPECS,
};
pub use jfr_series::{
    normalize_jfr_series_specs, parse_jfr_custom_series, JfrSeriesBucket, JfrSeriesGroup,
    JfrSeriesSpec, JfrSeriesSummary, DEFAULT_JFR_SERIES_BUCKET_MS, MAX_JFR_SERIES_BUCKETS,
    MAX_JFR_SERIES_BUCKET_MS, MAX_JFR_SERIES_EVENTS, MAX_JFR_SERIES_GROUPS, MAX_JFR_SERIES_SPECS,
    MIN_JFR_SERIES_BUCKET_MS, OTHER_GROUP,
};
pub use pmu::{
    load_pmu_window, persist_pmu_window, pmu_config_from_json, PerfEventAttr, PmuAvailability,
    PmuCapture, PmuCounter, PmuCounterStatus, PmuCounters, PmuSession, PmuWindowRow,
};
pub use series::{
    insert_series, series_summary, SeriesIngest, SeriesSample, DEFAULT_SERIES_LIMIT,
    MAX_SERIES_BUCKETS, MAX_SERIES_BUCKET_MS, MAX_SERIES_GROUPS, MAX_SERIES_LIMIT,
    MAX_SERIES_NAMES_PER_SESSION, MAX_SERIES_ROWS_PER_SESSION, MAX_SERIES_SAMPLES_PER_CALL,
};
pub use session::{
    create_session, create_session_at, finish_session, insert_folded_stacks, insert_methods,
    load_env_snapshot, load_folded_stacks, load_session, load_session_metadata,
    load_session_metadata_value, upsert_session_metadata, FoldedStackRow, MethodRow, SessionRecord,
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
