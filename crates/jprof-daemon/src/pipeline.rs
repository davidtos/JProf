//! Shared capture-to-session persistence helpers.
//!
//! `jprof record` and the daemon's `capture_window` must produce exactly the
//! same `methods` / `folded_stacks` / `handoff_latency` rows, so the
//! aggregation and symbolization code lives here and is used by both.
//!
//! Symbolization is keyed by the sample's owning process (`tgid`).  Address
//! spaces are per process, so a PC from one target must never be looked up in
//! another target's JVMTI log.

use std::collections::{BTreeMap, HashMap};

use anyhow::{Context, Result};

use jprof_bpf::collector::CaptureWindow;
use jprof_common::custom_probe::{
    CustomProbeHistogramRow, CustomProbeLatencyRow, CustomProbeOutlierRow,
    CustomProbePairThreadRow, CustomProbeRow, CustomProbeRows, CustomProbeStackRow,
};
use jprof_common::{
    FoldedStackRow, HandoffLatencyRow, MethodAsmRow, MethodRow, HANDOFF_BUCKETS,
    MAX_ASM_INSTRUCTIONS_PERSISTED, MAX_METHOD_ASM_ROWS,
};
use jprof_symbolizer::{JitLog, Symbolizer};

/// Build a symbolizer for one target.
///
/// A missing `/tmp/jprof-<pid>.jitbin` is allowed (non-JVM targets are
/// symbolized with blazesym only); a corrupt existing log is still an error.
pub fn load_symbolizer(pid: u32) -> Result<Symbolizer> {
    Symbolizer::for_target(pid).with_context(|| {
        format!(
            "building symbolizer for pid {pid} (a missing /tmp/jprof-{pid}.jitbin \
             is allowed for non-JVM targets; launch JVMs with \
             -agentpath:$PWD/agent-jvmti/build/libjprof_agent.so)"
        )
    })
}

/// Build one symbolizer per target process.
pub fn load_symbolizers(pids: &[u32]) -> Result<HashMap<u32, Symbolizer>> {
    let mut symbolizers = HashMap::with_capacity(pids.len());
    for pid in pids {
        symbolizers.insert(*pid, load_symbolizer(*pid)?);
    }
    Ok(symbolizers)
}

/// Collect the `methods` rows for every method definition in one JIT log.
pub fn methods_from_jit(jit: &JitLog) -> Vec<MethodRow> {
    jit.methods
        .values()
        .map(|method| MethodRow {
            method_id: method.method_id as i64,
            class_name: method.class_name.clone(),
            method_name: method.method_name.clone(),
            signature: method.signature.clone(),
            source_file: method.source_file.clone(),
        })
        .collect()
}

/// Collect method definitions from every target's JIT log.
///
/// `method_id` is a pointer-sized identifier that is only meaningful inside a
/// process.  The schema's primary key is `(session_id, method_id)`, so two JVMs
/// that happen to reuse the same address collide; last write wins.  Folded
/// stack text is unaffected because it is resolved per process before this
/// union is built.
pub fn methods_from_symbolizers(symbolizers: &HashMap<u32, Symbolizer>) -> Vec<MethodRow> {
    let mut methods: BTreeMap<i64, MethodRow> = BTreeMap::new();
    for symbolizer in symbolizers.values() {
        for row in methods_from_jit(&symbolizer.jit) {
            methods.insert(row.method_id, row);
        }
    }
    methods.into_values().collect()
}

/// Extract the hot Java methods from folded CPU stacks.
///
/// Frames are counted once per stack, weighted by the stack's sample count, so
/// a recursive method does not dominate purely because it appears repeatedly
/// in one stack.  Non-Java frames (`[unknown]`, native symbols without a
/// package, kernel frames) are skipped.
pub fn hot_methods_from_folded(folded: &[FoldedStackRow], limit: usize) -> Vec<(String, u64)> {
    use std::collections::BTreeSet;
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    for row in folded.iter().filter(|row| row.kind == "cpu") {
        let mut seen = BTreeSet::new();
        for frame in row.stack_text.split(';') {
            let Some(method) = folded_frame_method(frame) else {
                continue;
            };
            if seen.insert(method.clone()) {
                let entry = counts.entry(method).or_insert(0);
                *entry = entry.saturating_add(row.sample_count.max(0) as u64);
            }
        }
    }
    let mut methods: Vec<(String, u64)> = counts.into_iter().collect();
    methods.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    methods.truncate(limit.max(1));
    methods
}

fn folded_frame_method(frame: &str) -> Option<String> {
    let text = frame.trim();
    let text = text.strip_suffix("[inlined]").unwrap_or(text).trim();
    let base = text.split('(').next()?.trim();
    if base.is_empty()
        || base.starts_with('[')
        || base.contains(' ')
        || base.contains('+')
        || !base.contains('.')
    {
        return None;
    }
    Some(base.to_string())
}

/// Disassemble the hot methods that have compiled code in any target's JIT
/// log.  Rows are bounded by [`MAX_METHOD_ASM_ROWS`] and each instruction list
/// by [`MAX_ASM_INSTRUCTIONS_PERSISTED`]; the key-feature counts cover the whole
/// decoded region.
pub fn build_method_asm_rows(
    symbolizers: &HashMap<u32, Symbolizer>,
    folded: &[FoldedStackRow],
    at_ts: u64,
) -> Vec<MethodAsmRow> {
    let hot = hot_methods_from_folded(folded, MAX_METHOD_ASM_ROWS);
    let mut rows = Vec::new();
    for (method, samples) in hot {
        for symbolizer in symbolizers.values() {
            let Some(asm) = symbolizer.jit.disassemble_method(&method, at_ts) else {
                continue;
            };
            let instructions: Vec<&jprof_symbolizer::AsmInstruction> = asm
                .instructions
                .iter()
                .take(MAX_ASM_INSTRUCTIONS_PERSISTED)
                .collect();
            let instructions_json =
                serde_json::to_string(&instructions).unwrap_or_else(|_| "[]".to_string());
            let key: Vec<serde_json::Value> = instructions
                .iter()
                .filter(|instruction| instruction.kind.is_some())
                .take(256)
                .map(|instruction| {
                    serde_json::json!({
                        "kind": instruction.kind,
                        "text": instruction.text,
                        "address": instruction.address,
                    })
                })
                .collect();
            let key_json = serde_json::to_string(&key).unwrap_or_else(|_| "[]".to_string());
            rows.push(MethodAsmRow {
                method: asm.method,
                code_addr: asm.code_addr,
                code_size: asm.code_size,
                load_ts_ns: asm.load_ts_ns,
                instruction_count: asm.available.then_some(asm.instruction_count),
                bounds_checks: asm.available.then_some(asm.bounds_checks),
                memory_barriers: asm.available.then_some(asm.memory_barriers),
                safepoint_polls: asm.available.then_some(asm.safepoint_polls),
                null_checks: asm.available.then_some(asm.null_checks),
                available: asm.available,
                bytes_available: asm.bytes_available,
                samples,
                instruction_limit: MAX_ASM_INSTRUCTIONS_PERSISTED as u64,
                instructions_json,
                key_json,
                reason: asm.reason,
            });
            break;
        }
    }
    rows
}

/// Aggregate a raw multi-process capture into folded-stack rows.
pub fn build_folded_rows(
    window: &CaptureWindow,
    symbolizers: &HashMap<u32, Symbolizer>,
    sample_hz: u32,
) -> Vec<FoldedStackRow> {
    let sample_period_ns = 1_000_000_000u64 / u64::from(sample_hz.max(1));
    let mut aggregated: BTreeMap<(String, i64, String), (i64, i64)> = BTreeMap::new();

    for sample in &window.cpu_samples {
        let Some(symbolizer) = symbolizers.get(&sample.tgid) else {
            continue;
        };
        let text = folded_text(
            symbolizer,
            &sample.user_pcs,
            &sample.kernel_pcs,
            sample.last_ts_ns,
        );
        let count = i64::try_from(sample.count).unwrap_or(i64::MAX);
        let total_ns =
            i64::try_from(sample.count.saturating_mul(sample_period_ns)).unwrap_or(i64::MAX);
        let entry = aggregated
            .entry(("cpu".to_string(), i64::from(sample.tid), text))
            .or_insert((0, 0));
        entry.0 = entry.0.saturating_add(count);
        entry.1 = entry.1.saturating_add(total_ns);
    }

    for sample in &window.off_cpu_samples {
        let Some(symbolizer) = symbolizers.get(&sample.tgid) else {
            continue;
        };
        let text = folded_text(
            symbolizer,
            &sample.user_pcs,
            &sample.kernel_pcs,
            sample.start_ts_ns,
        );
        let count = i64::try_from(sample.count).unwrap_or(i64::MAX);
        let total_ns = i64::try_from(sample.total_ns).unwrap_or(i64::MAX);
        let entry = aggregated
            .entry(("off_cpu".to_string(), i64::from(sample.tid), text))
            .or_insert((0, 0));
        entry.0 = entry.0.saturating_add(count);
        entry.1 = entry.1.saturating_add(total_ns);
    }

    // Phase 4: futex blocked waits.  `sample_count` is the number of waits and
    // `total_ns` the summed wait duration, so overview/summarize can rank
    // lock sites by both frequency and contention time.
    for sample in &window.futex_samples {
        let Some(symbolizer) = symbolizers.get(&sample.tgid) else {
            continue;
        };
        let ts = sample.last_ts_ns.max(sample.start_ts_ns);
        let text = folded_text(symbolizer, &sample.user_pcs, &sample.kernel_pcs, ts);
        let count = i64::try_from(sample.count).unwrap_or(i64::MAX);
        let total_ns = i64::try_from(sample.total_ns).unwrap_or(i64::MAX);
        let entry = aggregated
            .entry(("futex".to_string(), i64::from(sample.tid), text))
            .or_insert((0, 0));
        entry.0 = entry.0.saturating_add(count);
        entry.1 = entry.1.saturating_add(total_ns);
    }

    // The aggregation key above is (kind, tid, stack_text); build rows and keep
    // the thread name for each tid.
    let mut thread_names: BTreeMap<i64, String> = BTreeMap::new();
    for sample in window
        .cpu_samples
        .iter()
        .map(|s| s.tid)
        .chain(window.off_cpu_samples.iter().map(|s| s.tid))
        .chain(window.futex_samples.iter().map(|s| s.tid))
    {
        thread_names
            .entry(i64::from(sample))
            .or_insert_with(|| thread_name(sample));
    }

    let mut rows: Vec<FoldedStackRow> = aggregated
        .into_iter()
        .map(
            |((kind, tid, stack_text), (sample_count, total_ns))| FoldedStackRow {
                kind,
                tid,
                thread_name: thread_names
                    .get(&tid)
                    .cloned()
                    .unwrap_or_else(|| format!("tid-{tid}")),
                stack_text,
                sample_count,
                total_ns,
            },
        )
        .collect();
    rows.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| b.sample_count.cmp(&a.sample_count))
            .then_with(|| b.total_ns.cmp(&a.total_ns))
    });
    rows
}

fn folded_text(
    symbolizer: &Symbolizer,
    user_pcs: &[u64],
    kernel_pcs: &[u64],
    ts_ns: u64,
) -> String {
    let mut frames = symbolizer.symbolize_kernel_stack(kernel_pcs);
    frames.extend(symbolizer.symbolize_user_stack(user_pcs, ts_ns));
    if frames.is_empty() {
        frames.push("[unknown]".to_string());
    }
    Symbolizer::folded_stack_text(&frames)
}

/// `/proc/<tid>/comm` names a thread even when its process is a non-JVM
/// native target; fall back to a stable synthetic name if the task exited.
fn thread_name(tid: u32) -> String {
    std::fs::read_to_string(format!("/proc/{tid}/comm"))
        .map(|name| name.trim().to_string())
        .unwrap_or_else(|_| format!("tid-{tid}"))
}

/// Resolve the owning process and a display name for a tid that may have
/// already exited by the time the session is persisted.
fn thread_identity(tid: u32) -> (Option<u32>, String) {
    resolve_thread_identity(tid).unwrap_or_else(|| (None, thread_name(tid)))
}

/// Resolve live `/proc` identity, or `None` when the thread is already gone.
fn resolve_thread_identity(tid: u32) -> Option<(Option<u32>, String)> {
    let status = std::fs::read_to_string(format!("/proc/{tid}/status")).ok()?;
    let mut tgid = None;
    let mut name = None;
    for line in status.lines() {
        if let Some(value) = line.strip_prefix("Tgid:") {
            tgid = value.trim().parse::<u32>().ok();
        } else if let Some(value) = line.strip_prefix("Name:") {
            let value = value.trim();
            if !value.is_empty() {
                name = Some(value.to_string());
            }
        }
    }
    if let Some(name) = name {
        return Some((tgid, name));
    }
    tgid.map(|tgid| (Some(tgid), thread_name(tid)))
}

/// Convert the BPF histogram aggregate into `uring_histograms` rows.
pub fn build_uring_histogram_rows(window: &CaptureWindow) -> Vec<jprof_common::UringHistogramRow> {
    window
        .uring_histograms
        .iter()
        .map(|row| jprof_common::UringHistogramRow {
            opcode: i64::from(row.opcode),
            bucket_us: i64::from(row.bucket_us),
            count: i64::try_from(row.count).unwrap_or(i64::MAX),
            async_worker_count: i64::from(row.async_worker_count),
        })
        .collect()
}

/// Symbolize the latency-gated outliers and convert them to SQLite rows.
///
/// The submission stack is symbolized with the owning process's timestamped
/// JVMTI/native symbolizer, using the submission timestamp (never the
/// completion timestamp) for code-cache identity.
pub fn build_uring_outlier_rows(
    window: &CaptureWindow,
    symbolizers: &HashMap<u32, Symbolizer>,
) -> Vec<jprof_common::UringOutlierRow> {
    let mut outliers = window.uring_outliers.clone();
    jprof_bpf::collector::symbolize_uring_outlier_stacks(symbolizers, &mut outliers);
    outliers
        .into_iter()
        .map(|row| jprof_common::UringOutlierRow {
            submit_ts_ns: i64::try_from(row.submit_ts_ns).unwrap_or(i64::MAX),
            complete_ts_ns: i64::try_from(row.complete_ts_ns).unwrap_or(i64::MAX),
            latency_ns: i64::try_from(row.latency_ns).unwrap_or(i64::MAX),
            opcode: i64::from(row.opcode),
            // SQLite INTEGER is signed; preserve the exact bit pattern.
            user_data: row.user_data as i64,
            submit_tid: i64::from(row.submit_tid),
            went_async_wq: row.went_async_wq,
            block_latency_ns: row
                .block_latency_ns
                .map(|ns| i64::try_from(ns).unwrap_or(i64::MAX)),
            submit_stack_text: row.submit_stack_text,
            submit_stack_source: row.submit_stack_source,
            res: i64::from(row.res),
        })
        .collect()
}

/// Convert raw BPF handoff aggregates into `handoff_latency` rows.
pub fn build_handoff_rows(window: &CaptureWindow) -> Vec<HandoffLatencyRow> {
    let mut rows: Vec<HandoffLatencyRow> = window
        .handoffs
        .iter()
        .map(|handoff| {
            let mut histogram = handoff.histogram.clone();
            histogram.resize(HANDOFF_BUCKETS, 0);
            HandoffLatencyRow {
                producer_tgid: i64::from(handoff.producer_tgid),
                consumer_tgid: i64::from(handoff.consumer_tgid),
                producer_tid: i64::from(handoff.producer_tid),
                consumer_tid: i64::from(handoff.consumer_tid),
                count: i64::try_from(handoff.count).unwrap_or(i64::MAX),
                total_ns: i64::try_from(handoff.total_ns).unwrap_or(i64::MAX),
                max_ns: i64::try_from(handoff.max_ns).unwrap_or(i64::MAX),
                histogram: histogram
                    .into_iter()
                    .map(|count| i64::try_from(count).unwrap_or(i64::MAX))
                    .collect(),
            }
        })
        .collect();
    rows.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| b.total_ns.cmp(&a.total_ns))
    });
    rows
}

/// Futex probe diagnostics stored in `sessions.config_json.futex`.
///
/// These counters make it possible to distinguish "no contention" from "the
/// probe could not run / lost events": entries, completed waits, immediate
/// non-blocking returns (EAGAIN/EINTR), missing start records, map-full drops
/// and stack-capture failures are all separate.
pub fn futex_summary_json(window: &CaptureWindow) -> serde_json::Value {
    let count: u64 = window.futex_samples.iter().map(|row| row.count).sum();
    let total_ns: u64 = window.futex_samples.iter().map(|row| row.total_ns).sum();
    let max_ns = window
        .futex_samples
        .iter()
        .map(|row| row.max_ns)
        .max()
        .unwrap_or(0);
    let timeouts: u64 = window.futex_samples.iter().map(|row| row.timeouts).sum();
    serde_json::json!({
        "location": "sessions.config_json.futex",
        "tool": "locks.bpf.c",
        "tracepoints": ["syscalls:sys_enter_futex", "syscalls:sys_exit_futex"],
        "filter": "FUTEX_WAIT and FUTEX_WAIT_BITSET only; completions are return 0 or -ETIMEDOUT",
        "entries": window.futex_entries,
        "completions": window.futex_completions,
        "skipped_returns": window.futex_skipped_returns,
        "missing_starts": window.futex_missing_starts,
        "inflight_leftover": window.futex_inflight_leftover,
        "dropped_events": window.futex_dropped_events,
        "stack_user_failures": window.futex_stack_user_failures,
        "stack_kernel_failures": window.futex_stack_kernel_failures,
        "rows": window.futex_samples.len(),
        "count": count,
        "total_ns": total_ns,
        "max_ns": max_ns,
        "timeouts": timeouts,
    })
}

/// Page-cache vs block-I/O summary counters.
///
/// The schema in SPEC.md §4.3 has no summary table and `sessions` has no
/// counter columns.  Rather than silently inventing schema columns, the
/// counters are stored in `sessions.config_json` under `io_uring_summary`.
/// `get_overview` and `diff_sessions` read them back from there.
pub fn uring_summary_json(window: &CaptureWindow) -> serde_json::Value {
    let counters = &window.uring_counters;
    serde_json::json!({
        "counters_location": "sessions.config_json.io_uring_summary",
        "submits": counters.submits,
        "page_cache_completions": counters.page_cache_completions,
        "block_io_completions": counters.block_io_completions,
        "async_wq_completions": counters.async_wq_completions,
        "block_issues": counters.block_issues,
        "block_completions": counters.block_completions,
        "block_total_latency_ns": counters.block_total_latency_ns,
        "unmatched_completions": counters.unmatched_completions,
        "unmatched_block_completions": counters.unmatched_block_completions,
        "uring_dropped_events": window.uring_dropped_events,
        "uring_stack_failures": window.uring_stack_failures,
        "uring_stack_lookup_missing": window.uring_stack_lookup_missing,
        "uring_inflight_leftover": window.uring_inflight_leftover,
        "histogram_rows": window.uring_histograms.len(),
        "outlier_rows": window.uring_outliers.len(),
    })
}

/// Convert a declarative-probe capture into persisted SQLite rows.
///
/// Stack symbolization is per `tgid` and uses the event timestamp, exactly like
/// the CPU/off-CPU path.  A target that disappeared before drain produces
/// explicit `[unresolved]` text rather than a guessed stack.
pub fn build_custom_probe_rows(
    window: &CaptureWindow,
    symbolizers: &HashMap<u32, Symbolizer>,
    fallback_identities: &BTreeMap<u32, (u32, String)>,
) -> CustomProbeRows {
    let Some(capture) = window.custom.as_ref() else {
        return CustomProbeRows::default();
    };
    let mut rows = CustomProbeRows::default();
    let mut pair_names: HashMap<u32, String> = HashMap::new();
    for pair in &capture.plan.pairs {
        pair_names.insert(pair.pair_id, pair.name.clone());
    }

    for planned in &capture.plan.probes {
        let Some(raw) = capture
            .probes
            .iter()
            .find(|probe| probe.probe_id == planned.probe_id)
        else {
            continue;
        };
        let spec_json = serde_json::to_string(&planned.spec).unwrap_or_else(|_| "{}".into());
        let mut stack_rows = Vec::with_capacity(raw.stacks.len());
        for stack in &raw.stacks {
            let text = custom_stack_text(
                symbolizers,
                stack.tgid,
                &stack.user_pcs,
                &stack.kernel_pcs,
                stack.last_ts_ns,
            );
            stack_rows.push(CustomProbeStackRow {
                probe_id: i64::from(planned.probe_id),
                tid: i64::from(stack.tid),
                tgid: i64::from(stack.tgid),
                thread_name: thread_name(stack.tid),
                stack_text: text,
                count: i64::try_from(stack.count).unwrap_or(i64::MAX),
                last_ts_ns: i64::try_from(stack.last_ts_ns).unwrap_or(i64::MAX),
            });
        }
        stack_rows.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| b.last_ts_ns.cmp(&a.last_ts_ns))
        });
        let stack_row_count = stack_rows.len();
        rows.stacks.extend(stack_rows);

        for hist in &raw.histograms {
            let arg_name = planned
                .spec
                .args
                .get(hist.arg_slot as usize)
                .map(|arg| arg.name.clone())
                .unwrap_or_else(|| format!("arg-{}", hist.arg_slot));
            rows.histograms.push(CustomProbeHistogramRow {
                probe_id: i64::from(planned.probe_id),
                arg_name,
                arg_index: i64::from(hist.arg_slot),
                bucket: i64::from(hist.bucket),
                count: i64::try_from(hist.count).unwrap_or(i64::MAX),
            });
        }
        rows.probes.push(CustomProbeRow {
            probe_id: i64::from(planned.probe_id),
            name: planned.spec.name.clone(),
            kind: planned.spec.kind.as_str().to_string(),
            spec_json,
            count: i64::try_from(raw.recorded).unwrap_or(i64::MAX),
            seen: i64::try_from(raw.seen).unwrap_or(i64::MAX),
            filtered: i64::try_from(raw.filtered).unwrap_or(i64::MAX),
            hist_count: i64::try_from(raw.hist_count).unwrap_or(i64::MAX),
            hist_sum: i64::try_from(raw.hist_sum).unwrap_or(i64::MAX),
            stack_rows: i64::try_from(stack_row_count).unwrap_or(i64::MAX),
            dropped_events: i64::try_from(raw.dropped).unwrap_or(i64::MAX),
        });
    }
    rows.histograms.sort_by(|a, b| {
        a.probe_id
            .cmp(&b.probe_id)
            .then_with(|| a.arg_index.cmp(&b.arg_index))
            .then_with(|| a.bucket.cmp(&b.bucket))
    });

    for pair in &capture.pairs {
        let name = pair_names
            .get(&pair.pair_id)
            .cloned()
            .unwrap_or_else(|| format!("pair-{}", pair.pair_id));
        rows.latency.push(CustomProbeLatencyRow {
            pair_id: i64::from(pair.pair_id),
            pair_name: name,
            count: i64::try_from(pair.matched).unwrap_or(i64::MAX),
            total_ns: i64::try_from(pair.total_ns).unwrap_or(i64::MAX),
            max_ns: i64::try_from(pair.max_ns).unwrap_or(i64::MAX),
            histogram: pair
                .histogram
                .iter()
                .map(|count| i64::try_from(*count).unwrap_or(i64::MAX))
                .collect(),
            orphan_ends: i64::try_from(pair.orphan_ends).unwrap_or(i64::MAX),
            overwrites: i64::try_from(pair.overwrites).unwrap_or(i64::MAX),
            dropped_events: i64::try_from(pair.dropped).unwrap_or(i64::MAX),
        });
    }

    // Per-(pair, thread) slices.  tgid/name are resolved now, while the target
    // threads are usually still alive; an exited thread keeps its tid and a
    // NULL tgid rather than being dropped or misattributed.
    for slice in &capture.pair_threads {
        let pair_name = pair_names
            .get(&slice.pair_id)
            .cloned()
            .unwrap_or_else(|| format!("pair-{}", slice.pair_id));
        let (tgid, name) = resolve_thread_identity(slice.tid)
            .or_else(|| {
                fallback_identities
                    .get(&slice.tid)
                    .map(|(tgid, name)| (Some(*tgid), name.clone()))
            })
            .unwrap_or_else(|| (None, format!("tid-{}", slice.tid)));
        rows.pair_threads.push(CustomProbePairThreadRow {
            pair_id: i64::from(slice.pair_id),
            pair_name,
            tid: i64::from(slice.tid),
            tgid: tgid.map(i64::from),
            thread_name: name,
            count: i64::try_from(slice.matched).unwrap_or(i64::MAX),
            total_ns: i64::try_from(slice.total_ns).unwrap_or(i64::MAX),
            max_ns: i64::try_from(slice.max_ns).unwrap_or(i64::MAX),
        });
    }

    for outlier in &capture.outliers {
        rows.outliers.push(CustomProbeOutlierRow {
            pair_id: i64::from(outlier.pair_id),
            start_ts_ns: i64::try_from(outlier.start_ts_ns).unwrap_or(i64::MAX),
            end_ts_ns: i64::try_from(outlier.end_ts_ns).unwrap_or(i64::MAX),
            latency_ns: i64::try_from(outlier.latency_ns).unwrap_or(i64::MAX),
            key: outlier.key as i64,
            start_tid: i64::from(outlier.start_tid),
            start_tgid: i64::from(outlier.start_tgid),
            end_tid: i64::from(outlier.end_tid),
            end_tgid: i64::from(outlier.end_tgid),
            start_stack_text: custom_stack_text_opt(
                symbolizers,
                outlier.start_tgid,
                &outlier.start_user_pcs,
                &outlier.start_kernel_pcs,
                outlier.start_ts_ns,
            ),
            end_stack_text: custom_stack_text_opt(
                symbolizers,
                outlier.end_tgid,
                &outlier.end_user_pcs,
                &outlier.end_kernel_pcs,
                outlier.end_ts_ns,
            ),
        });
    }
    rows.outliers.sort_by(|a, b| {
        b.latency_ns
            .cmp(&a.latency_ns)
            .then_with(|| a.start_ts_ns.cmp(&b.start_ts_ns))
    });
    rows.outliers.truncate(jprof_common::MAX_CUSTOM_OUTLIERS);
    rows
}

fn custom_stack_text(
    symbolizers: &HashMap<u32, Symbolizer>,
    tgid: u32,
    user_pcs: &[u64],
    kernel_pcs: &[u64],
    ts_ns: u64,
) -> String {
    custom_stack_text_opt(symbolizers, tgid, user_pcs, kernel_pcs, ts_ns)
        .unwrap_or_else(|| "[unresolved]".to_string())
}

fn custom_stack_text_opt(
    symbolizers: &HashMap<u32, Symbolizer>,
    tgid: u32,
    user_pcs: &[u64],
    kernel_pcs: &[u64],
    ts_ns: u64,
) -> Option<String> {
    let symbolizer = symbolizers.get(&tgid)?;
    Some(folded_text(symbolizer, user_pcs, kernel_pcs, ts_ns))
}

#[cfg(test)]
mod tests {
    use super::*;
    use jprof_bpf::collector::{
        RawCpuSample, RawFutexSample, RawHandoffAggregate, RawOffCpuSample,
    };
    use jprof_symbolizer::{CompiledRegion, InlineFrame, JavaMethod, LineEntry, PcEntry};

    #[test]
    fn resolves_current_process_and_thread_names() {
        let pid = std::process::id();
        let (tgid, name) = thread_identity(pid);
        assert_eq!(tgid, Some(pid), "main thread tgid");
        assert!(!name.starts_with("tid-"), "main thread name: {name}");
    }

    #[test]
    fn exited_pair_threads_fall_back_to_start_identities() {
        use jprof_bpf::custom_collector::{CustomProbeCapture, RawCustomPairThread};
        use jprof_common::{CustomProbePlan, PairScope, PlannedCustomPair};

        // Far above any real pid_max, so the live /proc lookup must fail.
        let dead_tid = 4_000_000_000u32;
        let capture = CustomProbeCapture {
            plan: CustomProbePlan {
                probes: Vec::new(),
                pairs: vec![PlannedCustomPair {
                    pair_id: 0,
                    name: "syscall_futex".into(),
                    key_slot: None,
                    scope: PairScope::Thread,
                    threshold_ns: 0,
                }],
            },
            pair_threads: vec![RawCustomPairThread {
                pair_id: 0,
                tid: dead_tid,
                matched: 3,
                total_ns: 3_000,
                max_ns: 1_500,
            }],
            ..CustomProbeCapture::default()
        };
        let window = CaptureWindow {
            custom: Some(capture),
            ..CaptureWindow::default()
        };
        let mut identities = BTreeMap::new();
        identities.insert(dead_tid, (1234u32, "producer".to_string()));
        let rows = build_custom_probe_rows(&window, &HashMap::new(), &identities);
        assert_eq!(rows.pair_threads.len(), 1);
        assert_eq!(rows.pair_threads[0].tgid, Some(1234));
        assert_eq!(rows.pair_threads[0].thread_name, "producer");
        assert_eq!(rows.pair_threads[0].pair_name, "syscall_futex");
        assert_eq!(rows.pair_threads[0].count, 3);
    }

    fn synthetic_log(class_name: &str, method_id: u64) -> JitLog {
        let root = JavaMethod {
            method_id,
            class_name: class_name.into(),
            method_name: "run".into(),
            signature: "()V".into(),
            source_file: Some("Outer.java".into()),
            lines: vec![LineEntry {
                start_bci: 0,
                line_number: 20,
            }],
        };
        let helper = JavaMethod {
            method_id: method_id + 1,
            class_name: class_name.into(),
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
            root_method_id: method_id,
            code: None,
            pcs: vec![PcEntry {
                pc: 0x1010,
                frames: vec![
                    InlineFrame {
                        method_id: method_id + 1,
                        bci: 0,
                    },
                    InlineFrame { method_id, bci: 0 },
                ],
            }],
        });
        log
    }

    fn synthetic_symbolizer() -> Symbolizer {
        Symbolizer::with_jit(1, synthetic_log("pkg.Outer", 100))
    }

    fn one_symbolizer(pid: u32) -> HashMap<u32, Symbolizer> {
        let mut map = HashMap::new();
        map.insert(pid, synthetic_symbolizer());
        map
    }

    #[test]
    fn folded_rows_aggregate_cpu_and_offcpu_with_inline_tags() {
        let symbolizers = one_symbolizer(1);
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

    #[test]
    fn per_pid_symbolization_never_crosses_address_spaces() {
        // Both processes map the same PC, but to different Java methods.
        let mut symbolizers = HashMap::new();
        symbolizers.insert(
            100,
            Symbolizer::with_jit(100, synthetic_log("pkg.ProcA", 100)),
        );
        symbolizers.insert(
            200,
            Symbolizer::with_jit(200, synthetic_log("pkg.ProcB", 900)),
        );
        let window = CaptureWindow {
            cpu_samples: vec![
                RawCpuSample {
                    tid: 101,
                    tgid: 100,
                    count: 5,
                    last_ts_ns: 2_000,
                    user_pcs: vec![0x1015],
                    kernel_pcs: vec![],
                },
                RawCpuSample {
                    tid: 201,
                    tgid: 200,
                    count: 7,
                    last_ts_ns: 2_000,
                    user_pcs: vec![0x1015],
                    kernel_pcs: vec![],
                },
            ],
            ..CaptureWindow::default()
        };
        let rows = build_folded_rows(&window, &symbolizers, 1_000);
        let a = rows.iter().find(|row| row.tid == 101).unwrap();
        let b = rows.iter().find(|row| row.tid == 201).unwrap();
        assert!(a.stack_text.contains("pkg.ProcA.run"));
        assert!(!a.stack_text.contains("ProcB"));
        assert!(b.stack_text.contains("pkg.ProcB.run"));
        assert!(!b.stack_text.contains("ProcA"));
    }

    #[test]
    fn futex_rows_are_aggregated_and_summarized() {
        let symbolizers = one_symbolizer(1);
        let window = CaptureWindow {
            futex_samples: vec![RawFutexSample {
                tid: 42,
                tgid: 1,
                count: 4,
                total_ns: 8_000_000,
                max_ns: 3_000_000,
                timeouts: 1,
                start_ts_ns: 1_500,
                last_ts_ns: 2_000,
                user_pcs: vec![0x1015],
                kernel_pcs: vec![],
            }],
            futex_entries: 5,
            futex_completions: 4,
            futex_skipped_returns: 1,
            futex_missing_starts: 0,
            futex_stack_user_failures: 0,
            futex_stack_kernel_failures: 0,
            ..CaptureWindow::default()
        };
        let rows = build_folded_rows(&window, &symbolizers, 1_000);
        let futex = rows.iter().find(|row| row.kind == "futex").unwrap();
        assert_eq!(futex.sample_count, 4);
        assert_eq!(futex.total_ns, 8_000_000);
        assert!(futex.stack_text.contains("pkg.Outer.helper"));
        assert!(futex.stack_text.contains("[inlined]"));
        let summary = futex_summary_json(&window);
        assert_eq!(summary["entries"], 5);
        assert_eq!(summary["completions"], 4);
        assert_eq!(summary["skipped_returns"], 1);
        assert_eq!(summary["count"], 4);
        assert_eq!(summary["total_ns"], 8_000_000);
        assert_eq!(summary["max_ns"], 3_000_000);
        assert_eq!(summary["timeouts"], 1);
        assert_eq!(summary["rows"], 1);
    }

    #[test]
    fn handoff_rows_preserve_pairs_and_histogram() {
        let window = CaptureWindow {
            handoffs: vec![RawHandoffAggregate {
                producer_tgid: 100,
                consumer_tgid: 200,
                producer_tid: 101,
                consumer_tid: 200,
                count: 9,
                total_ns: 9_000,
                max_ns: 3_000,
                histogram: vec![0, 9],
            }],
            ..CaptureWindow::default()
        };
        let rows = build_handoff_rows(&window);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].producer_tgid, 100);
        assert_eq!(rows[0].consumer_tgid, 200);
        assert_eq!(rows[0].producer_tid, 101);
        assert_eq!(rows[0].consumer_tid, 200);
        assert_eq!(rows[0].count, 9);
        assert_eq!(rows[0].histogram.len(), HANDOFF_BUCKETS);
        assert_eq!(rows[0].histogram[1], 9);
    }

    #[test]
    fn methods_from_jit_carries_source_files() {
        let symbolizer = synthetic_symbolizer();
        let methods = methods_from_jit(&symbolizer.jit);
        assert_eq!(methods.len(), 2);
        assert!(methods
            .iter()
            .all(|row| row.source_file.as_deref() == Some("Outer.java")));
    }
}

#[cfg(test)]
mod uring_tests {
    use super::*;
    use jprof_bpf::collector::{RawUringHistogram, RawUringOutlier, UringCounters};
    use jprof_symbolizer::{
        CompiledRegion, InlineFrame, JavaMethod, LineEntry, MethodEnter, PcEntry,
    };

    fn symbolizer(pid: u32) -> Symbolizer {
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
        let mut log = JitLog::default();
        log.methods.insert(root.method_id, root);
        log.regions.push(CompiledRegion {
            code_addr: 0x1000,
            code_size: 0x100,
            load_ts_ns: 0,
            unload_ts_ns: u64::MAX,
            root_method_id: 100,
            code: None,
            pcs: vec![PcEntry {
                pc: 0x1010,
                frames: vec![InlineFrame {
                    method_id: 100,
                    bci: 0,
                }],
            }],
        });
        Symbolizer::with_jit(pid, log)
    }

    #[test]
    fn uring_rows_and_summary_capture_page_cache_and_block_counters() {
        let window = CaptureWindow {
            uring_histograms: vec![
                RawUringHistogram {
                    opcode: 22,
                    bucket_us: 8,
                    count: 100,
                    async_worker_count: 0,
                },
                RawUringHistogram {
                    opcode: 3,
                    bucket_us: 1024,
                    count: 2,
                    async_worker_count: 1,
                },
            ],
            uring_outliers: vec![RawUringOutlier {
                submit_ts_ns: 10,
                complete_ts_ns: 20,
                latency_ns: 10,
                user_data: 7,
                opcode: 3,
                submit_tid: 9,
                submit_tgid: 1,
                went_async_wq: true,
                block_latency_ns: Some(8),
                res: 0,
                submit_stack_id: 5,
                submit_user_pcs: vec![0x1015],
                submit_stack_text: None,
                submit_stack_source: None,
            }],
            uring_counters: UringCounters {
                submits: 102,
                page_cache_completions: 100,
                block_io_completions: 2,
                async_wq_completions: 2,
                block_issues: 2,
                block_completions: 2,
                block_total_latency_ns: 16,
                unmatched_completions: 0,
                unmatched_block_completions: 0,
            },
            uring_dropped_events: 4,
            ..CaptureWindow::default()
        };
        let hist = build_uring_histogram_rows(&window);
        assert_eq!(hist.len(), 2);
        assert_eq!(hist[1].opcode, 3);
        let mut symbolizers = HashMap::new();
        symbolizers.insert(1, symbolizer(1));
        let outliers = build_uring_outlier_rows(&window, &symbolizers);
        assert_eq!(
            outliers[0].submit_stack_text.as_deref(),
            Some("pkg.Outer.run(Outer.java:20)")
        );
        assert_eq!(
            outliers[0].submit_stack_source.as_deref(),
            Some("bpf-ffm-unwind")
        );
        let summary = uring_summary_json(&window);
        assert_eq!(summary["page_cache_completions"], 100);
        assert_eq!(summary["block_io_completions"], 2);
        assert_eq!(summary["async_wq_completions"], 2);
        assert_eq!(summary["uring_dropped_events"], 4);
        assert_eq!(summary["outlier_rows"], 1);
    }

    #[test]
    fn uring_outlier_stack_uses_method_enter_only_inside_the_window() {
        let root = JavaMethod {
            method_id: 200,
            class_name: "bench.juring.JUringFileBench$Job".into(),
            method_name: "fill".into(),
            signature: "()V".into(),
            source_file: Some("JUringFileBench.java".into()),
            lines: vec![LineEntry {
                start_bci: 0,
                line_number: 1723,
            }],
        };
        let submit = JavaMethod {
            method_id: 201,
            class_name: "com.davidvlijmincx.lio.api.JUring".into(),
            method_name: "submitAndWaitForBatchResult".into(),
            signature: "(I)V".into(),
            source_file: Some("JUring.java".into()),
            lines: vec![LineEntry {
                start_bci: 0,
                line_number: 2499,
            }],
        };
        let mut log = JitLog::default();
        log.methods.insert(root.method_id, root);
        log.methods.insert(submit.method_id, submit);
        // JVMTI GetStackTrace order: top-first (submit, then its caller).
        log.method_enters.push(MethodEnter {
            ts_mono_ns: 1_000_000,
            tid: 9,
            frames: vec![
                InlineFrame {
                    method_id: 201,
                    bci: 0,
                },
                InlineFrame {
                    method_id: 200,
                    bci: 0,
                },
            ],
        });
        let mut symbolizers = HashMap::new();
        symbolizers.insert(1, Symbolizer::with_jit(1, log));

        let outlier = |submit_ts_ns: u64| RawUringOutlier {
            submit_ts_ns,
            complete_ts_ns: submit_ts_ns + 1,
            latency_ns: 10,
            user_data: 0,
            opcode: 4,
            submit_tid: 9,
            submit_tgid: 1,
            went_async_wq: false,
            block_latency_ns: None,
            res: 0,
            submit_stack_id: 0,
            // Deliberately empty: the breakpoint capture alone must supply the
            // stack, proving the fallback is not needed.
            submit_user_pcs: Vec::new(),
            submit_stack_text: None,
            submit_stack_source: None,
        };
        let window = CaptureWindow {
            // 10 us after the capture is inside the 20 ms window; 20,000,001 ns
            // after it is outside.
            uring_outliers: vec![outlier(1_010_000), outlier(21_000_001)],
            ..CaptureWindow::default()
        };
        let rows = build_uring_outlier_rows(&window, &symbolizers);
        assert_eq!(
            rows[0].submit_stack_text.as_deref(),
            Some(
                "bench.juring.JUringFileBench$Job.fill(JUringFileBench.java:1723);\
                 com.davidvlijmincx.lio.api.JUring.submitAndWaitForBatchResult(JUring.java:2499)"
            )
        );
        assert_eq!(rows[0].submit_stack_source.as_deref(), Some("jvmti-entry"));
        // Outside the 20 ms window: no stack is invented.
        assert_eq!(rows[1].submit_stack_text, None);
        assert_eq!(rows[1].submit_stack_source, None);
    }
}
