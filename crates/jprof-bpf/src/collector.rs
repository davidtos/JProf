//! Loading, configuring and draining the eBPF probes.
//!
//! The collector is deliberately aggregate-only: BPF maintains per-`(tid,
//! user_stack_id, kernel_stack_id)` counters and a log2 `io_uring` latency
//! histogram, and userspace reads them once at window end.  Only latency-gated
//! `io_uring` outliers cross the ring buffer.  Nothing high-frequency crosses
//! into SQLite.

use std::collections::HashMap;
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{MapCore, MapFlags, RingBuffer, RingBufferBuilder, TracepointCategory};

use jprof_common::custom_probe::{CustomProbePlan, CustomProbeSpec};
use jprof_common::pmu::PerfEventAttr;
use jprof_symbolizer::Symbolizer;

use crate::custom::CustomSkelBuilder;
use crate::custom_collector::{
    self, attach_custom_probes, read_custom_window, write_custom_config, CustomProbeCapture,
};
use crate::locks::LocksSkelBuilder;
use crate::sampler::SamplerSkelBuilder;
use crate::uring::UringSkelBuilder;

/// Guardrail constants from SPEC.md §4.4.
pub const MAX_SAMPLE_HZ: u32 = 1999;
pub const MAX_CAPTURE_SECS: u64 = 60;
pub const MAX_TID_FILTER: usize = 1024;
/// Maximum number of target processes in one capture window. Mirrors
/// `JPROF_MAX_TARGET_TGIDS` in `config.h`.
pub const MAX_TARGET_PIDS: usize = 16;

pub const NO_STACK: u32 = 0xffff_ffff;

/// Runtime probe configuration (mirrors `struct jprof_config` in config.h).
///
/// `target_pids` is the target *process* set (tgids).  All processes in the set
/// are recorded on the same `CLOCK_MONOTONIC` timeline so both sides of an IPC
/// channel can be analyzed together.  Use [`ProbeConfig::for_pid`] for the
/// single-PID case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeConfig {
    pub target_pids: Vec<u32>,
    pub sample_hz: u32,
    pub tids: Vec<u32>,
    pub enable_offcpu: bool,
    pub enable_uring: bool,
    pub enable_block_io: bool,
    /// Attach the Phase 4 futex wait entry/exit syscall tracepoints.
    pub enable_futex: bool,
    pub uring_min_latency_us: u32,
    /// Declarative uprobe/kprobe/tracepoint/USDT probes, if any.
    pub custom_probes: Vec<CustomProbeSpec>,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            target_pids: Vec::new(),
            sample_hz: 999,
            tids: Vec::new(),
            enable_offcpu: true,
            enable_uring: false,
            enable_block_io: false,
            enable_futex: true,
            uring_min_latency_us: 1000,
            custom_probes: Vec::new(),
        }
    }
}

impl ProbeConfig {
    /// Single-PID constructor (the pre-multi-PID call shape).
    pub fn for_pid(pid: u32) -> Self {
        Self {
            target_pids: vec![pid],
            ..Self::default()
        }
    }

    /// Primary target: the first PID in the target set.
    ///
    /// `sessions.pid` stores this value; the full set lives in
    /// `sessions.config_json.target_pids`.
    pub fn primary_pid(&self) -> Option<u32> {
        self.target_pids.first().copied()
    }

    /// Canonical key for the target set (sorted, deduplicated).
    pub fn target_key(&self) -> Vec<u32> {
        let mut key = self.target_pids.clone();
        key.sort_unstable();
        key.dedup();
        key
    }

    pub fn validate(&self) -> Result<()> {
        if self.target_pids.is_empty() {
            bail!("at least one target pid is required");
        }
        if self.target_pids.len() > MAX_TARGET_PIDS {
            bail!(
                "target set has {} pids; at most {MAX_TARGET_PIDS} are allowed",
                self.target_pids.len()
            );
        }
        if self.target_pids.iter().any(|pid| *pid == 0) {
            bail!("target pids must be non-zero");
        }
        let mut unique = self.target_pids.clone();
        unique.sort_unstable();
        unique.dedup();
        if unique.len() != self.target_pids.len() {
            bail!("target pids must not contain duplicates");
        }
        if self.sample_hz == 0 || self.sample_hz > MAX_SAMPLE_HZ {
            bail!(
                "sample_hz {} is outside the allowed range 1..={MAX_SAMPLE_HZ}",
                self.sample_hz
            );
        }
        if self.tids.len() > MAX_TID_FILTER {
            bail!(
                "tid filter has {} entries; at most {MAX_TID_FILTER} are allowed",
                self.tids.len()
            );
        }
        if self.uring_min_latency_us == 0 {
            bail!("uring_min_latency_us must be at least 1 microsecond");
        }
        CustomProbePlan::resolve(&self.custom_probes, &self.target_pids)?;
        Ok(())
    }

    /// Serialized `struct jprof_config` value (seven 32-bit fields, no padding).
    fn bpf_config_value(&self) -> Vec<u8> {
        let mut value = Vec::with_capacity(28);
        value.extend_from_slice(&(self.target_pids.len() as u32).to_ne_bytes());
        value.extend_from_slice(&u32::from(!self.tids.is_empty()).to_ne_bytes());
        value.extend_from_slice(&u32::from(self.enable_offcpu).to_ne_bytes());
        value.extend_from_slice(&u32::from(self.enable_uring).to_ne_bytes());
        value.extend_from_slice(&u32::from(self.enable_block_io).to_ne_bytes());
        value.extend_from_slice(&self.uring_min_latency_us.to_ne_bytes());
        value.extend_from_slice(&u32::from(self.enable_futex).to_ne_bytes());
        value
    }
}

#[derive(Debug, Clone, Default)]
pub struct RawCpuSample {
    pub tid: u32,
    /// Owning process (address space). Samples from different targets must
    /// never share a JVMTI log during symbolization.
    pub tgid: u32,
    pub count: u64,
    pub last_ts_ns: u64,
    pub user_pcs: Vec<u64>,
    pub kernel_pcs: Vec<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct RawOffCpuSample {
    pub tid: u32,
    pub tgid: u32,
    pub count: u64,
    pub total_ns: u64,
    /// Monotonic timestamp of the earliest sampled block start. Off-CPU stacks
    /// are captured at switch-out, so this is the timestamp to use for
    /// code-region identity (not the wakeup time).
    pub start_ts_ns: u64,
    pub user_pcs: Vec<u64>,
    pub kernel_pcs: Vec<u64>,
}

/// One futex wait aggregate read from the Phase 4 BPF map.
///
/// The key is `(tid, tgid, user_stack_id, kern_stack_id)`; `count` is the
/// number of completed blocking waits and `total_ns` their summed duration.
/// `start_ts_ns` is the earliest wait start, used for timestamped JVMTI region
/// lookup when symbolizing the user stack.
#[derive(Debug, Clone, Default)]
pub struct RawFutexSample {
    pub tid: u32,
    pub tgid: u32,
    pub count: u64,
    pub total_ns: u64,
    pub max_ns: u64,
    pub timeouts: u64,
    pub start_ts_ns: u64,
    /// Most recent wait start; used for timestamped JVMTI lookup so code
    /// compiled after the first wait still resolves.
    pub last_ts_ns: u64,
    pub user_pcs: Vec<u64>,
    pub kernel_pcs: Vec<u64>,
}

/// One producer -> consumer handoff aggregate read out of the BPF map.
///
/// The BPF map is keyed by `(producer_tgid, consumer_tid)`; `consumer_tgid` is
/// resolved from `/proc/<consumer_tid>/status` while the task still exists (or
/// falls back to the tid when it has already exited).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawHandoffAggregate {
    pub producer_tgid: u32,
    pub consumer_tgid: u32,
    pub producer_tid: u32,
    pub consumer_tid: u32,
    pub count: u64,
    pub total_ns: u64,
    pub max_ns: u64,
    /// log2(ns) buckets: bucket `i` covers `[2^i, 2^(i+1))` nanoseconds.
    pub histogram: Vec<u64>,
}

/// One `uring_histograms` aggregate read out of the BPF map.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawUringHistogram {
    pub opcode: u32,
    pub bucket_us: u32,
    pub count: u64,
    pub async_worker_count: u32,
}

/// One latency-gated `io_uring` completion read from the ring buffer.
#[derive(Debug, Clone, Default)]
pub struct RawUringOutlier {
    pub submit_ts_ns: u64,
    pub complete_ts_ns: u64,
    pub latency_ns: u64,
    pub user_data: u64,
    pub opcode: u32,
    pub submit_tid: u32,
    pub submit_tgid: u32,
    pub went_async_wq: bool,
    pub block_latency_ns: Option<u64>,
    pub res: i32,
    pub submit_stack_id: u32,
    pub submit_user_pcs: Vec<u64>,
    /// Filled by [`symbolize_uring_outlier_stacks`] (directly or via the
    /// daemon pipeline).
    pub submit_stack_text: Option<String>,
    /// `jvmti-entry` when a METHOD_ENTER breakpoint capture replaced the
    /// FFM-unwound stack, `bpf-ffm-unwind` for the normal path, `None` when
    /// no stack was available.
    pub submit_stack_source: Option<String>,
}

/// Aggregate counters shared by the io_uring and block programs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UringCounters {
    pub submits: u64,
    pub page_cache_completions: u64,
    pub block_io_completions: u64,
    pub async_wq_completions: u64,
    pub block_issues: u64,
    pub block_completions: u64,
    pub block_total_latency_ns: u64,
    pub unmatched_completions: u64,
    pub unmatched_block_completions: u64,
}

#[derive(Debug, Clone, Default)]
pub struct CaptureWindow {
    pub cpu_samples: Vec<RawCpuSample>,
    pub off_cpu_samples: Vec<RawOffCpuSample>,
    /// Futex blocked-wait aggregates (`folded_stacks.kind = 'futex'`).
    pub futex_samples: Vec<RawFutexSample>,
    pub futex_entries: u64,
    pub futex_completions: u64,
    pub futex_skipped_returns: u64,
    pub futex_missing_starts: u64,
    pub futex_dropped_events: u64,
    pub futex_stack_user_failures: u64,
    pub futex_stack_kernel_failures: u64,
    /// Waits still in flight when the probes detached (diagnostic only).
    pub futex_inflight_leftover: u64,
    /// Producer -> consumer handoff latency aggregates, highest count first.
    pub handoffs: Vec<RawHandoffAggregate>,
    /// Wakeups that passed the producer/wakee target filter.
    pub handoff_candidates: u64,
    /// Wakeups that reached `sched_switch` and produced a measurement.
    pub handoff_matches: u64,
    /// Lost handoff measurements (map full, overwritten wakeup, update failure).
    /// Also included in `dropped_events`.
    pub handoff_dropped_events: u64,
    /// Events lost because an aggregation/stitching map was full or a
    /// ring-buffer record could not be reserved.
    pub dropped_events: u64,
    /// Samples counted without a user stack (diagnostic, not a lost event).
    pub stack_user_failures: u64,
    /// Samples counted without a kernel stack (diagnostic, not a lost event).
    pub stack_kernel_failures: u64,
    /// Set when the capture stopped early because the caller cancelled it
    /// (for example, the daemon's client disconnected mid-window).
    pub cancelled: bool,

    /// Aggregated `io_uring` latency histogram (all completions).
    pub uring_histograms: Vec<RawUringHistogram>,
    /// Latency-gated completion outliers, slowest first.
    pub uring_outliers: Vec<RawUringOutlier>,
    pub uring_counters: UringCounters,
    /// Events lost in the io_uring/block programs (already included in
    /// `dropped_events`; split out for evidence).
    pub uring_dropped_events: u64,
    /// Completions submitted by the target but not tracked in `inflight`
    /// (e.g. submitted before the probes attached).
    pub uring_stack_failures: u64,
    /// Ring-buffer records whose stack id had already been evicted.
    pub uring_stack_lookup_missing: u64,
    /// Requests still in flight when the probes detached (diagnostic only).
    pub uring_inflight_leftover: u64,

    /// Declarative custom-probe capture, when `custom_probes` was non-empty.
    pub custom: Option<CustomProbeCapture>,
}

/// Run one bounded capture. Attaches probes, sleeps, drains maps, detaches.
///
/// This requires `CAP_BPF` + `CAP_PERFMON` (or root). Failure to load or
/// attach is reported with the capability requirement instead of being
/// silently degraded.
pub fn capture(config: &ProbeConfig, duration: Duration) -> Result<CaptureWindow> {
    let never = AtomicBool::new(false);
    capture_with_cancel(config, duration, &never)
}

/// Like [`capture`], but stops early and detaches when `cancel` becomes true.
///
/// The sleep is sliced so cancellation is observed within roughly 100 ms.
/// Links, perf fds and the skeletons are dropped before this function returns,
/// so a cancelled capture never leaves probes attached to the target.
pub fn capture_with_cancel(
    config: &ProbeConfig,
    duration: Duration,
    cancel: &AtomicBool,
) -> Result<CaptureWindow> {
    config.validate()?;
    let duration_secs = duration.as_secs();
    if !(1..=MAX_CAPTURE_SECS).contains(&duration_secs) {
        bail!(
            "capture duration {duration_secs}s is outside the allowed range 1..={MAX_CAPTURE_SECS}s"
        );
    }

    if cancel.load(Ordering::SeqCst) {
        return Ok(CaptureWindow {
            cancelled: true,
            ..CaptureWindow::default()
        });
    }

    let mut open_object = MaybeUninit::uninit();
    let open = SamplerSkelBuilder::default()
        .open(&mut open_object)
        .context("opening BPF sampler object")?;

    // The io_uring/block object is loaded only when the caller asked for it.
    let uring_requested = config.enable_uring || config.enable_block_io;
    let mut uring_open_object = MaybeUninit::uninit();
    let uring_open = if uring_requested {
        Some(
            UringSkelBuilder::default()
                .open(&mut uring_open_object)
                .context("opening BPF io_uring object")?,
        )
    } else {
        None
    };

    // The Phase 4 futex object is loaded only when futex tracking is enabled.
    let mut locks_open_object = MaybeUninit::uninit();
    let locks_open = if config.enable_futex {
        Some(
            LocksSkelBuilder::default()
                .open(&mut locks_open_object)
                .context("opening BPF futex lock object")?,
        )
    } else {
        None
    };

    // Resolve custom probes before loading anything: a bad tracepoint field or
    // missing binary should not leave a half-loaded BPF object behind.
    let custom_plan = if config.custom_probes.is_empty() {
        None
    } else {
        Some(
            CustomProbePlan::resolve(&config.custom_probes, &config.target_pids)
                .context("resolving custom probes")?,
        )
    };
    let mut custom_open_object = MaybeUninit::uninit();
    let custom_open = if custom_plan.is_some() {
        Some(
            CustomSkelBuilder::default()
                .open(&mut custom_open_object)
                .context("opening BPF custom probe object")?,
        )
    } else {
        None
    };

    let mut skel = open.load().context(
        "loading BPF sampler (requires CAP_BPF/CAP_PERFMON, or root; \
         check kernel.unprivileged_bpf_disabled and RLIMIT_MEMLOCK)",
    )?;
    let mut uring_skel = match uring_open {
        Some(open) => Some(open.load().context(
            "loading BPF io_uring/block stitcher (requires CAP_BPF/CAP_PERFMON, or root)",
        )?),
        None => None,
    };
    let mut locks_skel = match locks_open {
        Some(open) => Some(open.load().context(
            "loading BPF futex contention tracker (requires CAP_BPF; \
             check that syscalls:sys_enter_futex/sys_exit_futex tracepoints exist)",
        )?),
        None => None,
    };
    let mut custom_skel = match custom_open {
        Some(open) => Some(
            open.load()
                .context("loading BPF custom probe object (requires CAP_BPF/CAP_PERFMON)")?,
        ),
        None => None,
    };

    write_config(&mut skel, config)?;
    if let Some(uring) = uring_skel.as_mut() {
        write_uring_config(uring, config)?;
    }
    if let Some(locks) = locks_skel.as_mut() {
        write_locks_config(locks, config)?;
    }
    if let (Some(custom), Some(plan)) = (custom_skel.as_mut(), custom_plan.as_ref()) {
        write_custom_config(custom, plan, &config.target_pids, &config.tids)?;
    }

    if cancel.load(Ordering::SeqCst) {
        return Ok(CaptureWindow {
            cancelled: true,
            ..CaptureWindow::default()
        });
    }

    let cpus = online_cpus().context("reading online CPUs")?;
    let mut perf_fds = Vec::with_capacity(cpus.len());
    for &cpu in &cpus {
        let fd = perf_event_open(cpu, config.sample_hz).with_context(|| {
            format!(
                "perf_event_open(cpu={cpu}, hz={}) failed (requires CAP_PERFMON or \
                 perf_event_paranoid <= 1)",
                config.sample_hz
            )
        })?;
        perf_fds.push(PerfFd { fd });
        if cancel.load(Ordering::SeqCst) {
            break;
        }
    }

    let mut cpu_links = Vec::with_capacity(perf_fds.len());
    for perf in &perf_fds {
        cpu_links.push(
            skel.progs
                .jprof_on_cpu_sample
                .attach_perf_event(perf.fd)
                .with_context(|| format!("attaching CPU sampler to perf fd {}", perf.fd))?,
        );
        if cancel.load(Ordering::SeqCst) {
            break;
        }
    }

    let mut tp_links = Vec::new();
    if config.enable_offcpu && !cancel.load(Ordering::SeqCst) {
        tp_links.push(
            skel.progs
                .jprof_on_sched_switch
                .attach_tracepoint(TracepointCategory::Sched, "sched_switch")
                .context("attaching sched:sched_switch")?,
        );
        tp_links.push(
            skel.progs
                .jprof_on_sched_wakeup
                .attach_tracepoint(TracepointCategory::Sched, "sched_wakeup")
                .context("attaching sched:sched_wakeup")?,
        );
        tp_links.push(
            skel.progs
                .jprof_on_sched_process_exit
                .attach_tracepoint(TracepointCategory::Sched, "sched_process_exit")
                .context("attaching sched:sched_process_exit")?,
        );
    }

    let mut uring_links = Vec::new();
    if let Some(uring) = uring_skel.as_ref() {
        if config.enable_uring {
            uring_links.push(
                uring
                    .progs
                    .jprof_on_uring_submit_req
                    .attach_tracepoint(TracepointCategory::IoUring, "io_uring_submit_req")
                    .context("attaching io_uring:io_uring_submit_req")?,
            );
            uring_links.push(
                uring
                    .progs
                    .jprof_on_uring_queue_async_work
                    .attach_tracepoint(TracepointCategory::IoUring, "io_uring_queue_async_work")
                    .context("attaching io_uring:io_uring_queue_async_work")?,
            );
            uring_links.push(
                uring
                    .progs
                    .jprof_on_uring_complete
                    .attach_tracepoint(TracepointCategory::IoUring, "io_uring_complete")
                    .context("attaching io_uring:io_uring_complete")?,
            );
        }
        if config.enable_block_io {
            uring_links.push(
                uring
                    .progs
                    .jprof_on_block_rq_issue
                    .attach_tracepoint(TracepointCategory::Block, "block_rq_issue")
                    .context("attaching block:block_rq_issue")?,
            );
            uring_links.push(
                uring
                    .progs
                    .jprof_on_block_rq_complete
                    .attach_tracepoint(TracepointCategory::Block, "block_rq_complete")
                    .context("attaching block:block_rq_complete")?,
            );
        }
    }

    let mut custom_links = Vec::new();
    if let (Some(custom), Some(plan)) = (custom_skel.as_ref(), custom_plan.as_ref()) {
        if !cancel.load(Ordering::SeqCst) {
            custom_links = attach_custom_probes(custom, plan)?;
        }
    }

    let mut locks_links = Vec::new();
    if config.enable_futex && !cancel.load(Ordering::SeqCst) {
        let locks = locks_skel
            .as_ref()
            .context("futex skeleton missing while enable_futex is set")?;
        locks_links.push(
            locks
                .progs
                .jprof_on_futex_enter
                .attach_tracepoint(TracepointCategory::Syscalls, "sys_enter_futex")
                .context("attaching syscalls:sys_enter_futex")?,
        );
        locks_links.push(
            locks
                .progs
                .jprof_on_futex_exit
                .attach_tracepoint(TracepointCategory::Syscalls, "sys_exit_futex")
                .context("attaching syscalls:sys_exit_futex")?,
        );
    }

    // Collect latency-gated outliers while the window runs.  The ring buffer is
    // polled from this thread, so no extra thread (or long-lived process) is
    // needed and cancellation stays within one 100 ms poll interval.
    let outlier_sink = Arc::new(Mutex::new(Vec::new()));
    let custom_sink = Arc::new(Mutex::new(Vec::new()));
    let mut have_ring = false;
    let mut ring_builder = RingBufferBuilder::new();
    if config.enable_uring {
        let uring = uring_skel
            .as_ref()
            .context("io_uring skeleton missing while enable_uring is set")?;
        let sink = Arc::clone(&outlier_sink);
        ring_builder
            .add(&uring.maps.uring_outliers, move |data| {
                if let Some(record) = decode_uring_outlier(data) {
                    if let Ok(mut records) = sink.lock() {
                        records.push(record);
                    }
                }
                0
            })
            .context("registering io_uring outlier ring buffer")?;
        have_ring = true;
    }
    if let Some(custom) = custom_skel.as_ref() {
        let sink = Arc::clone(&custom_sink);
        ring_builder
            .add(&custom.maps.custom_outliers, move |data| {
                if let Some(record) = custom_collector::decode_custom_outlier(data) {
                    if let Ok(mut records) = sink.lock() {
                        records.push(record);
                    }
                }
                0
            })
            .context("registering custom probe outlier ring buffer")?;
        have_ring = true;
    }
    let ringbuf = if have_ring {
        Some(
            ring_builder
                .build()
                .context("building outlier ring buffer")?,
        )
    } else {
        None
    };

    let cancelled = cancel.load(Ordering::SeqCst);
    if !cancelled {
        for perf in &perf_fds {
            perf.enable().context("enabling perf event")?;
        }
    }

    let cancelled = if cancelled {
        true
    } else if let Some(ringbuf) = ringbuf.as_ref() {
        poll_ringbuf(ringbuf, duration, cancel)?
    } else {
        sleep_cancellable(duration, cancel)
    };

    // Detach before draining so no new samples race the read-out. Dropping the
    // links/perf fds happens here even on the cancelled path.
    drop(custom_links);
    drop(locks_links);
    drop(uring_links);
    drop(tp_links);
    drop(cpu_links);
    for perf in &perf_fds {
        perf.disable().ok();
    }
    drop(perf_fds);
    // Final drain (and release the ring buffer callback) before reading maps.
    if let Some(ringbuf) = ringbuf.as_ref() {
        ringbuf.poll(Duration::ZERO).ok();
    }
    drop(ringbuf);

    let mut window = read_window(&skel).context("draining BPF sampler maps")?;
    window.cancelled = cancelled;

    if let Some(uring) = uring_skel.as_ref() {
        let outliers = outlier_sink
            .lock()
            .map(|mut guard| std::mem::take(&mut *guard))
            .unwrap_or_default();
        read_uring_window(uring, &mut window, outliers)
            .context("draining BPF io_uring/block maps")?;
    }
    if let Some(locks) = locks_skel.as_ref() {
        read_locks_window(locks, &mut window).context("draining BPF futex maps")?;
    }
    if let Some(custom) = custom_skel.as_ref() {
        let outliers = custom_sink
            .lock()
            .map(|mut guard| std::mem::take(&mut *guard))
            .unwrap_or_default();
        let plan = custom_plan
            .as_ref()
            .context("custom probe plan missing during drain")?;
        let capture =
            read_custom_window(custom, plan, outliers).context("draining BPF custom probe maps")?;
        window.dropped_events = window.dropped_events.saturating_add(capture.dropped_events);
        window.custom = Some(capture);
    }
    Ok(window)
}

/// Sleep for `duration`, waking every 100 ms to observe `cancel`.
///
/// Returns `true` when the sleep was cut short by cancellation.
pub fn sleep_cancellable(duration: Duration, cancel: &AtomicBool) -> bool {
    let start = Instant::now();
    loop {
        if cancel.load(Ordering::SeqCst) {
            return true;
        }
        let remaining = duration.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return false;
        }
        std::thread::sleep(remaining.min(Duration::from_millis(100)));
    }
}

/// Poll the ring buffer for `duration`, observing cancellation between polls.
fn poll_ringbuf(ringbuf: &RingBuffer<'_>, duration: Duration, cancel: &AtomicBool) -> Result<bool> {
    let start = Instant::now();
    loop {
        if cancel.load(Ordering::SeqCst) {
            ringbuf
                .poll(Duration::ZERO)
                .context("draining ring buffer")?;
            return Ok(true);
        }
        let remaining = duration.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            ringbuf
                .poll(Duration::ZERO)
                .context("draining ring buffer at window end")?;
            return Ok(false);
        }
        if let Err(err) = ringbuf.poll(remaining.min(Duration::from_millis(100))) {
            let err = anyhow::Error::new(err).context("polling io_uring outlier ring buffer");
            return Err(err);
        }
    }
}

fn online_cpus() -> Result<Vec<u32>> {
    let online = std::fs::read_to_string("/sys/devices/system/cpu/online")
        .context("reading /sys/devices/system/cpu/online")?;
    jprof_common::env::parse_cpu_list(online.trim())
}

fn write_config(skel: &mut crate::sampler::SamplerSkel<'_>, config: &ProbeConfig) -> Result<()> {
    write_target_tgids(&skel.maps.target_tgids, &config.target_pids)?;
    write_tid_to_tgid(&skel.maps.tid_to_tgid, &config.target_pids)?;
    write_jprof_config(&skel.maps.jprof_config, config)?;
    write_tid_filter(&skel.maps.tid_filter, &config.tids)
}

fn write_uring_config(skel: &mut crate::uring::UringSkel<'_>, config: &ProbeConfig) -> Result<()> {
    write_target_tgids(&skel.maps.target_tgids, &config.target_pids)?;
    write_jprof_config(&skel.maps.jprof_config, config)?;
    write_tid_filter(&skel.maps.tid_filter, &config.tids)
}

fn write_locks_config(skel: &mut crate::locks::LocksSkel<'_>, config: &ProbeConfig) -> Result<()> {
    write_target_tgids(&skel.maps.target_tgids, &config.target_pids)?;
    write_jprof_config(&skel.maps.jprof_config, config)?;
    write_tid_filter(&skel.maps.tid_filter, &config.tids)
}

fn write_jprof_config(map: &dyn MapCore, config: &ProbeConfig) -> Result<()> {
    let key = 0u32.to_ne_bytes();
    let value = config.bpf_config_value();
    map.update(&key, &value, MapFlags::ANY)
        .context("updating jprof_config BPF map")
}

fn write_target_tgids(map: &dyn MapCore, pids: &[u32]) -> Result<()> {
    let old_keys: Vec<Vec<u8>> = map.keys().collect();
    for old in old_keys {
        map.delete(&old).context("clearing target_tgids entry")?;
    }
    for pid in pids {
        if *pid == 0 {
            bail!("target pid 0 is not a valid process id");
        }
        map.update(&pid.to_ne_bytes(), &[1u8], MapFlags::ANY)
            .with_context(|| format!("inserting target tgid {pid}"))?;
    }
    Ok(())
}

/// Pre-populate `tid_to_tgid` for every thread of every target process.
///
/// The JVM's Java `main` frequently runs on a *thread* whose tid differs from
/// the process tgid; the BPF wakeup filter needs the real owning tgid to
/// classify a wakee correctly.
fn write_tid_to_tgid(map: &dyn MapCore, pids: &[u32]) -> Result<()> {
    let old_keys: Vec<Vec<u8>> = map.keys().collect();
    for old in old_keys {
        map.delete(&old).context("clearing tid_to_tgid entry")?;
    }
    for pid in pids {
        let task_dir = format!("/proc/{pid}/task");
        let entries = match std::fs::read_dir(&task_dir) {
            Ok(entries) => entries,
            Err(err) => {
                // The target may have exited between validation and capture;
                // the BPF programs will simply see no threads for it.
                eprintln!("jprof collector: cannot enumerate {task_dir}: {err}");
                continue;
            }
        };
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(ToOwned::to_owned) else {
                continue;
            };
            let Ok(tid) = name.parse::<u32>() else {
                continue;
            };
            map.update(&tid.to_ne_bytes(), &pid.to_ne_bytes(), MapFlags::ANY)
                .with_context(|| format!("inserting tid_to_tgid {tid} -> {pid}"))?;
        }
    }
    Ok(())
}

fn write_tid_filter(map: &dyn MapCore, tids: &[u32]) -> Result<()> {
    // Replace the tid filter wholesale.
    let old_keys: Vec<Vec<u8>> = map.keys().collect();
    for old in old_keys {
        map.delete(&old).context("clearing tid_filter entry")?;
    }
    for tid in tids {
        map.update(&tid.to_ne_bytes(), &[1u8], MapFlags::ANY)
            .with_context(|| format!("inserting tid {tid} into tid_filter"))?;
    }
    Ok(())
}

fn read_window(skel: &crate::sampler::SamplerSkel<'_>) -> Result<CaptureWindow> {
    let mut stack_cache: HashMap<u32, Vec<u64>> = HashMap::new();
    let mut window = CaptureWindow::default();

    for key in skel.maps.cpu_samples.keys() {
        if key.len() != 16 {
            bail!("unexpected cpu_samples key size {}", key.len());
        }
        let (tid, tgid, user_id, kern_id) = decode_sample_key(&key);
        let value = skel
            .maps
            .cpu_samples
            .lookup(&key, MapFlags::ANY)?
            .context("cpu_samples key vanished during drain")?;
        let count = read_u64(&value, 0)?;
        let last_ts_ns = read_u64(&value, 8)?;
        window.cpu_samples.push(RawCpuSample {
            tid,
            tgid,
            count,
            last_ts_ns,
            user_pcs: read_stack(&skel.maps.stacks, user_id, &mut stack_cache)?,
            kernel_pcs: read_stack(&skel.maps.stacks, kern_id, &mut stack_cache)?,
        });
    }

    for key in skel.maps.offcpu_samples.keys() {
        if key.len() != 16 {
            bail!("unexpected offcpu_samples key size {}", key.len());
        }
        let (tid, tgid, user_id, kern_id) = decode_sample_key(&key);
        let value = skel
            .maps
            .offcpu_samples
            .lookup(&key, MapFlags::ANY)?
            .context("offcpu_samples key vanished during drain")?;
        window.off_cpu_samples.push(RawOffCpuSample {
            tid,
            tgid,
            count: read_u64(&value, 0)?,
            total_ns: read_u64(&value, 8)?,
            start_ts_ns: read_u64(&value, 16)?,
            user_pcs: read_stack(&skel.maps.stacks, user_id, &mut stack_cache)?,
            kernel_pcs: read_stack(&skel.maps.stacks, kern_id, &mut stack_cache)?,
        });
    }

    for key in skel.maps.handoff_latency.keys() {
        if key.len() != 8 {
            bail!("unexpected handoff_latency key size {}", key.len());
        }
        let producer_tgid = read_u32(&key, 0)?;
        let consumer_tid = read_u32(&key, 4)?;
        let value = skel
            .maps
            .handoff_latency
            .lookup(&key, MapFlags::ANY)?
            .context("handoff_latency key vanished during drain")?;
        let mut histogram = Vec::with_capacity(jprof_common::handoff::HANDOFF_BUCKETS);
        for bucket in 0..jprof_common::handoff::HANDOFF_BUCKETS {
            histogram.push(u64::from(read_u32(&value, 32 + bucket * 4)?));
        }
        let consumer_tgid = resolve_consumer_tgid(consumer_tid).unwrap_or(consumer_tid);
        window.handoffs.push(RawHandoffAggregate {
            producer_tgid,
            consumer_tgid,
            producer_tid: read_u32(&value, 24)?,
            consumer_tid,
            count: read_u64(&value, 0)?,
            total_ns: read_u64(&value, 8)?,
            max_ns: read_u64(&value, 16)?,
            histogram,
        });
    }

    window
        .cpu_samples
        .sort_by_key(|sample| std::cmp::Reverse(sample.count));
    window
        .off_cpu_samples
        .sort_by_key(|sample| std::cmp::Reverse(sample.total_ns));
    window.handoffs.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| b.total_ns.cmp(&a.total_ns))
    });

    if let Some(value) = skel
        .maps
        .dropped_events
        .lookup(&0u32.to_ne_bytes(), MapFlags::ANY)?
    {
        window.dropped_events = read_u64(&value, 0)?;
    }
    if let Some(value) = skel
        .maps
        .stack_failures
        .lookup(&0u32.to_ne_bytes(), MapFlags::ANY)?
    {
        window.stack_user_failures = read_u64(&value, 0)?;
    }
    if let Some(value) = skel
        .maps
        .stack_failures
        .lookup(&1u32.to_ne_bytes(), MapFlags::ANY)?
    {
        window.stack_kernel_failures = read_u64(&value, 0)?;
    }
    window.handoff_candidates = read_counter(&skel.maps.handoff_counters, 0)?;
    window.handoff_matches = read_counter(&skel.maps.handoff_counters, 1)?;
    window.handoff_dropped_events = read_counter(&skel.maps.handoff_counters, 2)?;
    Ok(window)
}

fn read_locks_window(skel: &crate::locks::LocksSkel<'_>, window: &mut CaptureWindow) -> Result<()> {
    let mut stack_cache: HashMap<u32, Vec<u64>> = HashMap::new();
    for key in skel.maps.futex_samples.keys() {
        if key.len() != 16 {
            bail!("unexpected futex_samples key size {}", key.len());
        }
        let (tid, tgid, user_id, kern_id) = decode_sample_key(&key);
        let value = skel
            .maps
            .futex_samples
            .lookup(&key, MapFlags::ANY)?
            .context("futex_samples key vanished during drain")?;
        window.futex_samples.push(RawFutexSample {
            tid,
            tgid,
            count: read_u64(&value, 0)?,
            total_ns: read_u64(&value, 8)?,
            max_ns: read_u64(&value, 16)?,
            start_ts_ns: read_u64(&value, 24)?,
            timeouts: read_u64(&value, 32)?,
            last_ts_ns: read_u64(&value, 40)?,
            user_pcs: read_stack(&skel.maps.stacks, user_id, &mut stack_cache)?,
            kernel_pcs: read_stack(&skel.maps.stacks, kern_id, &mut stack_cache)?,
        });
    }
    window.futex_samples.sort_by(|a, b| {
        b.total_ns
            .cmp(&a.total_ns)
            .then_with(|| b.count.cmp(&a.count))
    });

    window.futex_entries = read_counter(&skel.maps.futex_counters, 0)?;
    window.futex_completions = read_counter(&skel.maps.futex_counters, 1)?;
    window.futex_skipped_returns = read_counter(&skel.maps.futex_counters, 2)?;
    window.futex_missing_starts = read_counter(&skel.maps.futex_counters, 3)?;
    window.futex_dropped_events = read_counter(&skel.maps.dropped_events, 0)?;
    window.dropped_events = window
        .dropped_events
        .saturating_add(window.futex_dropped_events);
    window.futex_stack_user_failures = read_counter(&skel.maps.stack_failures, 0)?;
    window.futex_stack_kernel_failures = read_counter(&skel.maps.stack_failures, 1)?;
    window.futex_inflight_leftover = skel.maps.futex_start.keys().count() as u64;
    Ok(())
}

fn read_uring_window(
    skel: &crate::uring::UringSkel<'_>,
    window: &mut CaptureWindow,
    mut outliers: Vec<RawUringOutlier>,
) -> Result<()> {
    for key in skel.maps.uring_hist.keys() {
        if key.len() != 16 {
            bail!("unexpected uring_hist key size {}", key.len());
        }
        let value = skel
            .maps
            .uring_hist
            .lookup(&key, MapFlags::ANY)?
            .context("uring_hist key vanished during drain")?;
        window.uring_histograms.push(RawUringHistogram {
            opcode: read_u32(&key, 0)?,
            bucket_us: read_u32(&key, 4)?,
            async_worker_count: read_u32(&key, 8)?,
            count: read_u64(&value, 0)?,
        });
    }
    window.uring_histograms.sort_by(|a, b| {
        a.bucket_us
            .cmp(&b.bucket_us)
            .then_with(|| a.opcode.cmp(&b.opcode))
            .then_with(|| a.async_worker_count.cmp(&b.async_worker_count))
    });

    let counters = &mut window.uring_counters;
    counters.submits = read_counter(&skel.maps.uring_counters, 0)?;
    counters.page_cache_completions = read_counter(&skel.maps.uring_counters, 1)?;
    counters.block_io_completions = read_counter(&skel.maps.uring_counters, 2)?;
    counters.async_wq_completions = read_counter(&skel.maps.uring_counters, 3)?;
    counters.block_issues = read_counter(&skel.maps.uring_counters, 4)?;
    counters.block_completions = read_counter(&skel.maps.uring_counters, 5)?;
    counters.block_total_latency_ns = read_counter(&skel.maps.uring_counters, 6)?;
    counters.unmatched_completions = read_counter(&skel.maps.uring_counters, 7)?;
    counters.unmatched_block_completions = read_counter(&skel.maps.uring_counters, 8)?;

    let uring_dropped = read_counter(&skel.maps.dropped_events, 0)?;
    window.uring_dropped_events = uring_dropped;
    window.dropped_events = window.dropped_events.saturating_add(uring_dropped);
    window.uring_stack_failures = read_counter(&skel.maps.stack_failures, 0)?;
    window.uring_inflight_leftover = skel.maps.inflight.keys().count() as u64;

    let mut stack_cache: HashMap<u32, Vec<u64>> = HashMap::new();
    for outlier in &mut outliers {
        match read_stack_optional(&skel.maps.stacks, outlier.submit_stack_id, &mut stack_cache)? {
            Some(pcs) => outlier.submit_user_pcs = pcs,
            None => window.uring_stack_lookup_missing += 1,
        }
    }
    outliers.sort_by(|a, b| {
        b.latency_ns
            .cmp(&a.latency_ns)
            .then_with(|| a.submit_ts_ns.cmp(&b.submit_ts_ns))
    });
    window.uring_outliers = outliers;
    Ok(())
}

/// Symbolize the submission stacks of latency-gated outliers in place.
///
/// The raw PC arrays stay on the record, so callers that want the raw data can
/// still use them; `submit_stack_text` is the folded bottom->top text stored in
/// `uring_outliers.submit_stack_text`.
///
/// First the normal frame-pointer/FFM-unwound stack is resolved.  Then, if the
/// JVMTI agent captured a `METHOD_ENTER` stack for the same submitting thread
/// at (or just before) the io_uring submission timestamp, that Java stack
/// replaces the unwound one and `submit_stack_source` is set to
/// `jvmti-entry`.  The substitution is one-directional: a missing or
/// out-of-window capture leaves the BPF stack in place and never invents Java
/// frames.
pub fn symbolize_uring_outlier_stacks(
    symbolizers: &HashMap<u32, Symbolizer>,
    outliers: &mut [RawUringOutlier],
) -> usize {
    let mut symbolized = 0;
    for outlier in outliers {
        outlier.submit_stack_text = None;
        outlier.submit_stack_source = None;
        // Address spaces are per process: never symbolize with another PID's
        // JVMTI log.  A missing symbolizer (target died before drain) leaves
        // the outlier with raw PCs rather than a misleading stack.
        let Some(symbolizer) = symbolizers.get(&outlier.submit_tgid) else {
            continue;
        };

        let mut had_stack = false;
        if !outlier.submit_user_pcs.is_empty() {
            let frames =
                symbolizer.symbolize_user_stack(&outlier.submit_user_pcs, outlier.submit_ts_ns);
            if !frames.is_empty() {
                outlier.submit_stack_text = Some(Symbolizer::folded_stack_text(&frames));
                outlier.submit_stack_source = Some("bpf-ffm-unwind".to_string());
                had_stack = true;
            }
        }

        if let Some(enter) = symbolizer.jit.latest_enter(
            outlier.submit_tid,
            outlier.submit_ts_ns,
            jprof_symbolizer::DEFAULT_METHOD_ENTER_MAX_AGE_NS,
        ) {
            let frames = symbolizer.jit.method_enter_frames(enter);
            if !frames.is_empty() {
                outlier.submit_stack_text = Some(Symbolizer::folded_stack_text(&frames));
                outlier.submit_stack_source = Some("jvmti-entry".to_string());
                had_stack = true;
            }
        }

        if had_stack {
            symbolized += 1;
        }
    }
    symbolized
}

fn read_counter(map: &dyn MapCore, index: u32) -> Result<u64> {
    match map.lookup(&index.to_ne_bytes(), MapFlags::ANY)? {
        Some(value) => read_u64(&value, 0),
        None => Ok(0),
    }
}

fn read_stack(
    map: &dyn MapCore,
    stack_id: u32,
    cache: &mut HashMap<u32, Vec<u64>>,
) -> Result<Vec<u64>> {
    read_stack_optional(map, stack_id, cache)?
        .with_context(|| format!("stack id {stack_id} missing from stacks map"))
}

fn read_stack_optional(
    map: &dyn MapCore,
    stack_id: u32,
    cache: &mut HashMap<u32, Vec<u64>>,
) -> Result<Option<Vec<u64>>> {
    if stack_id == NO_STACK {
        return Ok(Some(Vec::new()));
    }
    if let Some(cached) = cache.get(&stack_id) {
        return Ok(Some(cached.clone()));
    }
    let Some(value) = map.lookup(&stack_id.to_ne_bytes(), MapFlags::ANY)? else {
        return Ok(None);
    };
    let pcs = decode_stack(&value);
    cache.insert(stack_id, pcs.clone());
    Ok(Some(pcs))
}

fn decode_sample_key(key: &[u8]) -> (u32, u32, u32, u32) {
    let tid = u32::from_ne_bytes([key[0], key[1], key[2], key[3]]);
    let tgid = u32::from_ne_bytes([key[4], key[5], key[6], key[7]]);
    let user = u32::from_ne_bytes([key[8], key[9], key[10], key[11]]);
    let kern = u32::from_ne_bytes([key[12], key[13], key[14], key[15]]);
    (tid, tgid, user, kern)
}

/// Resolve a thread id to its owning process while `/proc/<tid>` still exists.
///
/// This runs at window drain time.  If the task already exited there is no
/// `/proc` entry and the caller falls back to the thread id, which keeps the
/// row usable (the pair is still meaningful) without inventing a process.
pub fn resolve_consumer_tgid(tid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{tid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Tgid:") {
            return rest.trim().parse().ok();
        }
    }
    None
}

/// Decode one ring-buffer record written by `struct jprof_uring_outlier`.
fn decode_uring_outlier(data: &[u8]) -> Option<RawUringOutlier> {
    if data.len() < 64 {
        return None;
    }
    let block_latency_ns = read_u64(data, 32).ok()?;
    Some(RawUringOutlier {
        submit_ts_ns: read_u64(data, 0).ok()?,
        complete_ts_ns: read_u64(data, 8).ok()?,
        latency_ns: read_u64(data, 16).ok()?,
        user_data: read_u64(data, 24).ok()?,
        block_latency_ns: (block_latency_ns != 0).then_some(block_latency_ns),
        opcode: read_u32(data, 40).ok()?,
        submit_tid: read_u32(data, 44).ok()?,
        went_async_wq: read_u32(data, 48).ok()? != 0,
        res: read_u32(data, 52).ok()? as i32,
        submit_stack_id: read_u32(data, 56).ok()?,
        submit_tgid: read_u32(data, 60).ok()?,
        submit_user_pcs: Vec::new(),
        submit_stack_text: None,
        submit_stack_source: None,
    })
}

/// Stack map values are a zero-terminated array of u64 addresses.
fn decode_stack(value: &[u8]) -> Vec<u64> {
    let mut pcs = Vec::new();
    for chunk in value.chunks_exact(8) {
        let pc = u64::from_ne_bytes(chunk.try_into().expect("8-byte chunk"));
        if pc == 0 {
            break;
        }
        pcs.push(pc);
    }
    pcs
}

fn read_u64(value: &[u8], offset: usize) -> Result<u64> {
    let bytes = value
        .get(offset..offset + 8)
        .with_context(|| format!("BPF map value too short for u64 at offset {offset}"))?;
    Ok(u64::from_ne_bytes(bytes.try_into().expect("8 bytes")))
}

fn read_u32(value: &[u8], offset: usize) -> Result<u32> {
    let bytes = value
        .get(offset..offset + 4)
        .with_context(|| format!("BPF map value too short for u32 at offset {offset}"))?;
    Ok(u32::from_ne_bytes(bytes.try_into().expect("4 bytes")))
}

fn perf_event_open(cpu: u32, sample_hz: u32) -> Result<i32> {
    let mut attr = PerfEventAttr::default();
    attr.type_ = PERF_TYPE_SOFTWARE;
    attr.size = std::mem::size_of::<PerfEventAttr>() as u32;
    attr.config = PERF_COUNT_SW_CPU_CLOCK;
    attr.sample_period = (1_000_000_000u64 / u64::from(sample_hz)).max(1);
    attr.sample_type = 0;
    attr.read_format = 0;
    attr.flags = FLAG_DISABLED | FLAG_EXCLUDE_HV | FLAG_EXCLUDE_IDLE;
    attr.wakeup_events = 1;

    // pid = -1, cpu = cpu, group_fd = -1, flags = 0: per-CPU system-wide event.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_perf_event_open,
            &attr as *const PerfEventAttr,
            -1i32,
            cpu as i32,
            -1i32,
            0u64,
        )
    } as i32;
    if fd < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("perf_event_open cpu {cpu}"));
    }
    Ok(fd)
}

struct PerfFd {
    fd: i32,
}

impl PerfFd {
    fn enable(&self) -> Result<()> {
        ioctl_perf(self.fd, PERF_EVENT_IOC_ENABLE)
    }

    fn disable(&self) -> Result<()> {
        ioctl_perf(self.fd, PERF_EVENT_IOC_DISABLE)
    }
}

impl Drop for PerfFd {
    fn drop(&mut self) {
        let _ = ioctl_perf(self.fd, PERF_EVENT_IOC_DISABLE);
        unsafe {
            libc::close(self.fd);
        }
    }
}

fn ioctl_perf(fd: i32, request: libc::c_ulong) -> Result<()> {
    let rc = unsafe { libc::ioctl(fd, request, 0) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error()).context("perf_event ioctl");
    }
    Ok(())
}

const PERF_TYPE_SOFTWARE: u32 = 1;
const PERF_COUNT_SW_CPU_CLOCK: u64 = 0;
const FLAG_DISABLED: u64 = 1 << 0;
const FLAG_EXCLUDE_HV: u64 = 1 << 6;
const FLAG_EXCLUDE_IDLE: u64 = 1 << 7;

// _IO('$', 0) and _IO('$', 1) from <linux/perf_event.h> (asm-generic/ioctl.h:
// _IOC_NONE=0, type at bits 8..15, nr at bits 0..7).
const PERF_EVENT_IOC_ENABLE: libc::c_ulong = 0x2400;
const PERF_EVENT_IOC_DISABLE: libc::c_ulong = 0x2401;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_target_pids_matches_common_constant() {
        assert_eq!(MAX_TARGET_PIDS, jprof_common::MAX_TARGET_PIDS);
    }

    #[test]
    fn config_guardrails() {
        let mut config = ProbeConfig::for_pid(42);
        assert_eq!(config.primary_pid(), Some(42));
        assert!(config.validate().is_ok());
        config.sample_hz = 0;
        assert!(config.validate().is_err());
        config.sample_hz = 2000;
        assert!(config.validate().is_err());
        config.sample_hz = 999;
        config.tids = vec![1; 1025];
        assert!(config.validate().is_err());
        config.tids.clear();
        config.uring_min_latency_us = 0;
        assert!(config.validate().is_err());
        config.uring_min_latency_us = 1000;
        config.target_pids.clear();
        assert!(config.validate().is_err());
        config.target_pids = vec![1, 1];
        assert!(config.validate().is_err());
        config.target_pids = vec![0];
        assert!(config.validate().is_err());
        config.target_pids = (1..=(MAX_TARGET_PIDS as u32 + 1)).collect();
        assert!(config.validate().is_err());
    }

    #[test]
    fn bpf_config_encodes_target_count_and_flags() {
        let config = ProbeConfig {
            target_pids: vec![0x11223344, 0x55667788],
            sample_hz: 999,
            tids: vec![7],
            enable_offcpu: true,
            enable_uring: true,
            enable_block_io: true,
            enable_futex: true,
            uring_min_latency_us: 2500,
            custom_probes: Vec::new(),
        };
        let value = config.bpf_config_value();
        assert_eq!(value.len(), 28);
        assert_eq!(read_u32(&value, 0).unwrap(), 2);
        assert_eq!(read_u32(&value, 4).unwrap(), 1);
        assert_eq!(read_u32(&value, 8).unwrap(), 1);
        assert_eq!(read_u32(&value, 12).unwrap(), 1);
        assert_eq!(read_u32(&value, 16).unwrap(), 1);
        assert_eq!(read_u32(&value, 20).unwrap(), 2500);
        assert_eq!(read_u32(&value, 24).unwrap(), 1);
        assert_eq!(config.target_key(), vec![0x11223344, 0x55667788]);
    }

    #[test]
    fn sample_key_decoding_includes_tgid() {
        let mut key = Vec::new();
        key.extend_from_slice(&7u32.to_ne_bytes()); // tid
        key.extend_from_slice(&6u32.to_ne_bytes()); // tgid
        key.extend_from_slice(&8u32.to_ne_bytes()); // user stack
        key.extend_from_slice(&9u32.to_ne_bytes()); // kernel stack
        assert_eq!(decode_sample_key(&key), (7, 6, 8, 9));
    }

    #[test]
    fn stacks_stop_at_first_zero() {
        let mut value = Vec::new();
        for pc in [0x1000u64, 0x2000, 0, 0x3000] {
            value.extend_from_slice(&pc.to_ne_bytes());
        }
        assert_eq!(decode_stack(&value), vec![0x1000, 0x2000]);
    }

    #[test]
    fn ringbuf_outlier_decoding_matches_bpf_layout() {
        let mut data = Vec::new();
        for value in [100u64, 900, 800, 0xdead_beef, 700] {
            data.extend_from_slice(&value.to_ne_bytes());
        }
        for value in [23u32, 42, 1, 0] {
            data.extend_from_slice(&value.to_ne_bytes());
        }
        data.extend_from_slice(&NO_STACK.to_ne_bytes());
        data.extend_from_slice(&0u32.to_ne_bytes());
        assert_eq!(data.len(), 64);
        let record = decode_uring_outlier(&data).expect("record decodes");
        assert_eq!(record.submit_ts_ns, 100);
        assert_eq!(record.complete_ts_ns, 900);
        assert_eq!(record.latency_ns, 800);
        assert_eq!(record.user_data, 0xdead_beef);
        assert_eq!(record.block_latency_ns, Some(700));
        assert_eq!(record.opcode, 23);
        assert_eq!(record.submit_tid, 42);
        assert!(record.went_async_wq);
        assert_eq!(record.res, 0);
        assert_eq!(record.submit_stack_id, NO_STACK);
        assert_eq!(record.submit_tgid, 0);
        assert!(decode_uring_outlier(&data[..63]).is_none());
    }

    #[test]
    fn duration_guardrail_is_enforced() {
        let config = ProbeConfig::for_pid(1);
        assert!(capture(&config, Duration::from_secs(0)).is_err());
        assert!(capture(&config, Duration::from_secs(61)).is_err());
    }

    #[test]
    fn cancellable_sleep_wakes_early() {
        use std::sync::Arc;

        let cancel = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&cancel);
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            flag.store(true, Ordering::SeqCst);
        });
        let start = Instant::now();
        let cancelled = sleep_cancellable(Duration::from_secs(60), &cancel);
        handle.join().unwrap();
        assert!(cancelled);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "cancellable sleep did not wake promptly: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn cancellable_sleep_completes_without_cancel() {
        let cancel = AtomicBool::new(false);
        let start = Instant::now();
        assert!(!sleep_cancellable(Duration::from_millis(150), &cancel));
        assert!(start.elapsed() >= Duration::from_millis(140));
    }

    #[test]
    fn already_cancelled_capture_returns_without_bpf_load() {
        let cancel = AtomicBool::new(true);
        let config = ProbeConfig::for_pid(1);
        let window = capture_with_cancel(&config, Duration::from_secs(1), &cancel)
            .expect("an already-cancelled capture must not touch BPF");
        assert!(window.cancelled);
        assert!(window.cpu_samples.is_empty());
        assert!(window.uring_histograms.is_empty());
        assert_eq!(cancel.load(Ordering::SeqCst), true);
    }
}
