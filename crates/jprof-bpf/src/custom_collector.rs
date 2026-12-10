//! Runtime half of the declarative custom-probe layer.
//!
//! Configuration encoding mirrors `src/bpf/custom_config.h`; attachment uses
//! the fixed generic programs in `src/bpf/custom.bpf.c`.  All high-frequency
//! data stays in BPF maps.  Only latency-gated pair outliers cross the ring
//! buffer.

use std::collections::HashMap;
use std::ffi::CString;
use std::mem::size_of;
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::ptr::NonNull;

use anyhow::{bail, Context, Result};
use libbpf_rs::libbpf_sys;
use libbpf_rs::{AsRawLibbpf, KprobeOpts, MapCore, MapFlags, UprobeOpts, UsdtOpts};

use jprof_common::custom_probe::{
    CustomProbePlan, PairScope, PlannedCustomProbe, CUSTOM_HIST_BUCKETS, MAX_CUSTOM_PAIRS,
    MAX_CUSTOM_PROBES, MAX_CUSTOM_PROBE_ARGS, MAX_CUSTOM_PROBE_FILTERS,
};

use crate::collector::NO_STACK;
use crate::custom::CustomSkel;

const CUSTOM_CFG_SIZE: usize = 400;
const CUSTOM_OUTLIER_SIZE: usize = 72;
const CUSTOM_PAIR_CFG_SLOTS: usize = MAX_CUSTOM_PAIRS;

/// One probe's in-kernel counters and stack/hist aggregates.
#[derive(Debug, Clone, Default)]
pub struct RawCustomProbe {
    pub probe_id: u32,
    pub seen: u64,
    pub recorded: u64,
    pub filtered: u64,
    pub dropped: u64,
    pub hist_count: u64,
    pub hist_sum: u64,
    pub stacks: Vec<RawCustomStack>,
    pub histograms: Vec<RawCustomHistogram>,
    pub pair: Option<RawCustomPair>,
}

#[derive(Debug, Clone, Default)]
pub struct RawCustomStack {
    pub probe_id: u32,
    pub tid: u32,
    pub tgid: u32,
    pub count: u64,
    pub last_ts_ns: u64,
    pub user_pcs: Vec<u64>,
    pub kernel_pcs: Vec<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct RawCustomHistogram {
    pub probe_id: u32,
    pub arg_slot: u32,
    pub bucket: u32,
    pub count: u64,
}

#[derive(Debug, Clone, Default)]
pub struct RawCustomPair {
    pub pair_id: u32,
    pub starts: u64,
    pub ends: u64,
    pub matched: u64,
    pub orphan_ends: u64,
    pub overwrites: u64,
    pub dropped: u64,
    pub total_ns: u64,
    pub max_ns: u64,
    pub histogram: Vec<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct RawCustomPairThread {
    pub pair_id: u32,
    pub tid: u32,
    pub matched: u64,
    pub total_ns: u64,
    pub max_ns: u64,
}

#[derive(Debug, Clone, Default)]
pub struct RawCustomOutlier {
    pub pair_id: u32,
    pub start_ts_ns: u64,
    pub end_ts_ns: u64,
    pub latency_ns: u64,
    pub key: u64,
    pub start_tid: u32,
    pub start_tgid: u32,
    pub end_tid: u32,
    pub end_tgid: u32,
    pub start_user_stack_id: u32,
    pub start_kernel_stack_id: u32,
    pub end_user_stack_id: u32,
    pub end_kernel_stack_id: u32,
    pub start_user_pcs: Vec<u64>,
    pub start_kernel_pcs: Vec<u64>,
    pub end_user_pcs: Vec<u64>,
    pub end_kernel_pcs: Vec<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct CustomProbeCapture {
    pub plan: CustomProbePlan,
    pub probes: Vec<RawCustomProbe>,
    pub pairs: Vec<RawCustomPair>,
    pub pair_threads: Vec<RawCustomPairThread>,
    pub outliers: Vec<RawCustomOutlier>,
    pub dropped_events: u64,
    pub pair_thread_dropped: u64,
    pub stack_user_failures: u64,
    pub stack_kernel_failures: u64,
    pub pair_inflight_leftover: u64,
}

/// Write the fixed-size per-probe configuration array and target filters.
pub fn write_custom_config(
    skel: &CustomSkel<'_>,
    plan: &CustomProbePlan,
    target_pids: &[u32],
    tids: &[u32],
) -> Result<()> {
    let mut configs: Vec<Vec<u8>> = vec![vec![0u8; CUSTOM_CFG_SIZE]; MAX_CUSTOM_PROBES];
    for probe in &plan.probes {
        configs[probe.probe_id as usize] = encode_probe_cfg(probe);
    }
    for (index, value) in configs.iter().enumerate() {
        skel.maps
            .custom_probe_configs
            .update(&(index as u32).to_ne_bytes(), value, MapFlags::ANY)
            .with_context(|| format!("writing custom probe config {index}"))?;
    }

    let raw_probe = plan.raw_probe_id();
    let runtime = {
        let mut value = Vec::with_capacity(16);
        value.extend_from_slice(&u32::from(!tids.is_empty()).to_ne_bytes());
        value.extend_from_slice(&raw_probe.unwrap_or(0).to_ne_bytes());
        value.extend_from_slice(&u32::from(raw_probe.is_some()).to_ne_bytes());
        value.extend_from_slice(&0u32.to_ne_bytes());
        value
    };
    skel.maps
        .custom_runtime
        .update(&0u32.to_ne_bytes(), &runtime, MapFlags::ANY)
        .context("writing custom runtime config")?;

    for key in skel.maps.target_tgids.keys() {
        skel.maps
            .target_tgids
            .delete(&key)
            .context("clearing custom target_tgids")?;
    }
    for pid in target_pids {
        if *pid == 0 {
            bail!("target pid 0 is not a valid process id");
        }
        skel.maps
            .target_tgids
            .update(&pid.to_ne_bytes(), &[1u8], MapFlags::ANY)
            .with_context(|| format!("inserting custom target tgid {pid}"))?;
    }
    for key in skel.maps.tid_filter.keys() {
        skel.maps
            .tid_filter
            .delete(&key)
            .context("clearing custom tid_filter")?;
    }
    for tid in tids {
        skel.maps
            .tid_filter
            .update(&tid.to_ne_bytes(), &[1u8], MapFlags::ANY)
            .with_context(|| format!("inserting custom tid {tid}"))?;
    }

    for pair in &plan.pairs {
        let mut value = Vec::with_capacity(16);
        value.extend_from_slice(&pair.threshold_ns.to_ne_bytes());
        value.extend_from_slice(&pair_scope_u32(pair.scope).to_ne_bytes());
        value.extend_from_slice(&0u32.to_ne_bytes());
        if pair.pair_id as usize >= CUSTOM_PAIR_CFG_SLOTS {
            bail!("pair id {} exceeds the BPF pair slot count", pair.pair_id);
        }
        skel.maps
            .custom_pair_configs
            .update(&pair.pair_id.to_ne_bytes(), &value, MapFlags::ANY)
            .with_context(|| format!("writing custom pair config {}", pair.pair_id))?;
    }
    Ok(())
}

fn pair_scope_u32(scope: PairScope) -> u32 {
    match scope {
        PairScope::Thread => 0,
        PairScope::Global => 1,
    }
}

pub fn encode_probe_cfg(probe: &PlannedCustomProbe) -> Vec<u8> {
    let spec = &probe.spec;
    let (role, pair_scope, pair_id) = match (&spec.pair, probe.pair_id) {
        (Some(pair), Some(pair_id)) => {
            let role = match pair.role {
                jprof_common::PairRole::Start => 1,
                jprof_common::PairRole::End => 2,
            };
            (role, pair_scope_u32(probe.pair_scope), pair_id)
        }
        _ => (0, 0, 0),
    };
    let hist_slot = probe.hist_slot.map(u32::from).unwrap_or(u32::MAX & 0xff);
    let mut value = Vec::with_capacity(CUSTOM_CFG_SIZE);
    for field in [
        1u32,
        role,
        pair_id,
        pair_scope,
        u32::try_from(spec.args.len()).unwrap_or(u32::MAX),
        hist_slot,
        u32::try_from(probe.filters.len()).unwrap_or(u32::MAX),
        spec.sample_period,
        u32::from(spec.stacks),
        u32::from(spec.stacks),
    ] {
        value.extend_from_slice(&field.to_ne_bytes());
    }
    for index in 0..MAX_CUSTOM_PROBE_ARGS {
        let arg = spec.args.get(index);
        let (source, arg_index, kind, tp_offset, tp_size, tp_signed, tp_valid) = match arg {
            Some(arg) => {
                let field = probe.trace_fields[index];
                (
                    match arg.source {
                        jprof_common::CustomArgSource::Arg => 0u32,
                        jprof_common::CustomArgSource::Ret => 1u32,
                    },
                    u32::from(arg.index),
                    arg_kind_u32(arg.kind),
                    field.offset,
                    field.size,
                    u32::from(field.signed),
                    u32::from(field.valid),
                )
            }
            None => (0, 0, 0, 0, 0, 0, 0),
        };
        for field in [
            source, arg_index, kind, tp_offset, tp_size, tp_signed, tp_valid, 0,
        ] {
            value.extend_from_slice(&field.to_ne_bytes());
        }
    }
    for index in 0..MAX_CUSTOM_PROBE_FILTERS {
        let filter = probe.filters.get(index);
        let (slot, op, filter_value, mask) = match filter {
            Some(filter) => (
                u32::from(filter.slot),
                filter.op.as_u32(),
                filter.value,
                filter.mask,
            ),
            None => (0, 0, 0, 0),
        };
        value.extend_from_slice(&slot.to_ne_bytes());
        value.extend_from_slice(&op.to_ne_bytes());
        value.extend_from_slice(&filter_value.to_ne_bytes());
        value.extend_from_slice(&mask.to_ne_bytes());
    }
    let key_slot = probe.pair_key_slot.map(u32::from).unwrap_or(0xff);
    value.extend_from_slice(&key_slot.to_ne_bytes());
    value.extend_from_slice(&0u32.to_ne_bytes());
    debug_assert_eq!(value.len(), CUSTOM_CFG_SIZE);
    value
}

fn arg_kind_u32(kind: jprof_common::CustomArgKind) -> u32 {
    match kind {
        jprof_common::CustomArgKind::U64 => 0,
        jprof_common::CustomArgKind::U32 => 1,
        jprof_common::CustomArgKind::U16 => 2,
        jprof_common::CustomArgKind::U8 => 3,
        jprof_common::CustomArgKind::I64 => 4,
        jprof_common::CustomArgKind::I32 => 5,
        jprof_common::CustomArgKind::I16 => 6,
        jprof_common::CustomArgKind::I8 => 7,
        jprof_common::CustomArgKind::Ptr => 8,
        jprof_common::CustomArgKind::Bool => 9,
    }
}

/// An attached custom probe.  Raw tracepoints return a file descriptor rather
/// than a libbpf link on kernels that reject the cookie opts path; both are
/// detached when this value drops.
pub enum CustomLink {
    Link(libbpf_rs::Link),
    RawFd(RawFd),
}

impl Drop for CustomLink {
    fn drop(&mut self) {
        if let Self::RawFd(fd) = self {
            // SAFETY: the fd is owned by this wrapper and not used elsewhere.
            unsafe {
                libc::close(*fd);
            }
        }
    }
}

/// Attach every planned probe.  The returned links must stay alive for the
/// capture window; dropping them detaches all probes.
pub fn attach_custom_probes(
    skel: &CustomSkel<'_>,
    plan: &CustomProbePlan,
) -> Result<Vec<CustomLink>> {
    let mut links = Vec::with_capacity(plan.probes.len());
    for probe in &plan.probes {
        let link = attach_one(skel, probe).with_context(|| {
            format!(
                "attaching custom probe {:?} ({})",
                probe.spec.name,
                probe.spec.kind.as_str()
            )
        })?;
        links.push(link);
    }
    Ok(links)
}

fn attach_one(skel: &CustomSkel<'_>, probe: &PlannedCustomProbe) -> Result<CustomLink> {
    let spec = &probe.spec;
    let cookie = u64::from(probe.probe_id) + 1;
    let pid = spec.pid.map(|pid| pid as i32).unwrap_or(-1);
    match spec.kind {
        jprof_common::CustomProbeKind::Uprobe | jprof_common::CustomProbeKind::Uretprobe => {
            let binary = probe
                .binary_path
                .as_deref()
                .context("uprobe binary path is missing")?;
            let symbol = spec.symbol.as_deref().context("uprobe symbol is missing")?;
            let opts = UprobeOpts {
                cookie,
                retprobe: spec.kind == jprof_common::CustomProbeKind::Uretprobe,
                func_name: Some(symbol.to_string()),
                ..UprobeOpts::default()
            };
            skel.progs
                .custom_uprobe
                .attach_uprobe_with_opts(pid, binary, spec.offset.unwrap_or(0) as usize, opts)
                .context("attach_uprobe_with_opts")
                .map(CustomLink::Link)
        }
        jprof_common::CustomProbeKind::Kprobe | jprof_common::CustomProbeKind::Kretprobe => {
            let symbol = spec.symbol.as_deref().context("kprobe symbol is missing")?;
            let opts = KprobeOpts {
                cookie,
                ..KprobeOpts::default()
            };
            skel.progs
                .custom_kprobe
                .attach_kprobe_with_opts(
                    spec.kind == jprof_common::CustomProbeKind::Kretprobe,
                    symbol,
                    opts,
                )
                .context("attach_kprobe_with_opts")
                .map(CustomLink::Link)
        }
        jprof_common::CustomProbeKind::Tracepoint => {
            let category = spec
                .category
                .as_deref()
                .context("tracepoint category is missing")?;
            let event = spec
                .event
                .as_deref()
                .context("tracepoint event is missing")?;
            attach_tracepoint(&skel.progs.custom_tracepoint, category, event, cookie)
                .map(CustomLink::Link)
        }
        jprof_common::CustomProbeKind::RawTracepoint => {
            let event = spec
                .event
                .as_deref()
                .context("raw tracepoint event is missing")?;
            let _ = cookie;
            let event = CString::new(event).context("raw tracepoint name contains NUL")?;
            // Use the legacy syscall directly: the opts path is rejected with
            // EINVAL on some kernels even when the cookie is zero.
            let fd = unsafe {
                libbpf_sys::bpf_raw_tracepoint_open(
                    event.as_ptr(),
                    skel.progs.custom_raw_tracepoint.as_fd().as_raw_fd(),
                )
            };
            if fd < 0 {
                return Err(std::io::Error::last_os_error()).context("bpf_raw_tracepoint_open");
            }
            Ok(CustomLink::RawFd(fd))
        }
        jprof_common::CustomProbeKind::Usdt => {
            let binary = probe
                .binary_path
                .as_deref()
                .context("USDT binary path is missing")?;
            let provider = spec
                .provider
                .as_deref()
                .context("USDT provider is missing")?;
            let name = spec
                .probe
                .as_deref()
                .context("USDT probe name is missing")?;
            skel.progs
                .custom_usdt
                .attach_usdt_with_opts(
                    pid,
                    binary,
                    provider,
                    name,
                    UsdtOpts {
                        cookie,
                        ..UsdtOpts::default()
                    },
                )
                .context("attach_usdt_with_opts")
                .map(CustomLink::Link)
        }
    }
}

fn attach_tracepoint(
    program: &libbpf_rs::Program<'_>,
    category: &str,
    event: &str,
    cookie: u64,
) -> Result<libbpf_rs::Link> {
    let category = CString::new(category).context("tracepoint category contains NUL")?;
    let event = CString::new(event).context("tracepoint event contains NUL")?;
    let opts = libbpf_sys::bpf_tracepoint_opts {
        sz: size_of::<libbpf_sys::bpf_tracepoint_opts>() as u64,
        bpf_cookie: cookie,
    };
    // SAFETY: the Program owns the libbpf object for the duration of this call;
    // libbpf copies the category/event strings and returns an owned link.
    let ptr = unsafe {
        libbpf_sys::bpf_program__attach_tracepoint_opts(
            program.as_libbpf_object().as_ptr(),
            category.as_ptr(),
            event.as_ptr(),
            &opts,
        )
    };
    let ptr = NonNull::new(ptr).context("bpf_program__attach_tracepoint_opts returned NULL")?;
    // SAFETY: non-null pointer is a fresh libbpf link owned by us.
    Ok(unsafe { libbpf_rs::Link::from_ptr(ptr) })
}

/// Ring-buffer sink used while the window runs.
pub fn decode_custom_outlier(data: &[u8]) -> Option<RawCustomOutlier> {
    if data.len() < CUSTOM_OUTLIER_SIZE {
        return None;
    }
    let u64_at = |offset: usize| -> Option<u64> {
        data.get(offset..offset + 8)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u64::from_ne_bytes)
    };
    let u32_at = |offset: usize| -> Option<u32> {
        data.get(offset..offset + 4)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u32::from_ne_bytes)
    };
    Some(RawCustomOutlier {
        start_ts_ns: u64_at(0)?,
        end_ts_ns: u64_at(8)?,
        latency_ns: u64_at(16)?,
        key: u64_at(24)?,
        pair_id: u32_at(32)?,
        start_tid: u32_at(36)?,
        start_tgid: u32_at(40)?,
        end_tid: u32_at(44)?,
        end_tgid: u32_at(48)?,
        start_user_stack_id: u32_at(52)?,
        start_kernel_stack_id: u32_at(56)?,
        end_user_stack_id: u32_at(60)?,
        end_kernel_stack_id: u32_at(64)?,
        start_user_pcs: vec![],
        start_kernel_pcs: vec![],
        end_user_pcs: vec![],
        end_kernel_pcs: vec![],
    })
}

/// Drain all custom-probe maps into a bounded userspace snapshot.
pub fn read_custom_window(
    skel: &CustomSkel<'_>,
    plan: &CustomProbePlan,
    mut outliers: Vec<RawCustomOutlier>,
) -> Result<CustomProbeCapture> {
    let mut capture = CustomProbeCapture {
        plan: plan.clone(),
        ..CustomProbeCapture::default()
    };
    let mut stack_cache: HashMap<u32, Vec<u64>> = HashMap::new();
    let mut probes: Vec<RawCustomProbe> = (0..plan.probes.len())
        .map(|index| RawCustomProbe {
            probe_id: index as u32,
            ..RawCustomProbe::default()
        })
        .collect();

    for probe in &mut probes {
        if let Some(value) = skel
            .maps
            .custom_probe_stats
            .lookup(&probe.probe_id.to_ne_bytes(), MapFlags::ANY)?
        {
            probe.seen = read_u64(&value, 0)?;
            probe.recorded = read_u64(&value, 8)?;
            probe.filtered = read_u64(&value, 16)?;
            probe.dropped = read_u64(&value, 24)?;
        }
        if let Some(value) = skel
            .maps
            .custom_probe_hist_stats
            .lookup(&probe.probe_id.to_ne_bytes(), MapFlags::ANY)?
        {
            probe.hist_count = read_u64(&value, 0)?;
            probe.hist_sum = read_u64(&value, 8)?;
        }
    }

    for key in skel.maps.custom_probe_stacks.keys() {
        if key.len() != 24 {
            bail!("unexpected custom_probe_stacks key size {}", key.len());
        }
        let probe_id = read_u32(&key, 0)?;
        let tgid = read_u32(&key, 4)?;
        let tid = read_u32(&key, 8)?;
        let user_id = read_u32(&key, 12)?;
        let kern_id = read_u32(&key, 16)?;
        let value = skel
            .maps
            .custom_probe_stacks
            .lookup(&key, MapFlags::ANY)?
            .context("custom_probe_stacks key vanished during drain")?;
        let count = read_u64(&value, 0)?;
        let last_ts_ns = read_u64(&value, 8)?;
        let stack = RawCustomStack {
            probe_id,
            tid,
            tgid,
            count,
            last_ts_ns,
            user_pcs: read_stack(&skel.maps.custom_stacks, user_id, &mut stack_cache)?,
            kernel_pcs: read_stack(&skel.maps.custom_stacks, kern_id, &mut stack_cache)?,
        };
        if let Some(probe) = probes.get_mut(probe_id as usize) {
            probe.stacks.push(stack);
        }
    }

    for key in skel.maps.custom_probe_hist.keys() {
        if key.len() != 16 {
            bail!("unexpected custom_probe_hist key size {}", key.len());
        }
        let probe_id = read_u32(&key, 0)?;
        let bucket = read_u32(&key, 8)?;
        let value = skel
            .maps
            .custom_probe_hist
            .lookup(&key, MapFlags::ANY)?
            .context("custom_probe_hist key vanished during drain")?;
        if let Some(probe) = probes.get_mut(probe_id as usize) {
            probe.histograms.push(RawCustomHistogram {
                probe_id,
                arg_slot: read_u32(&key, 4)?,
                bucket,
                count: read_u64(&value, 0)?,
            });
        }
    }

    let mut pair_hist: HashMap<u32, Vec<u64>> = HashMap::new();
    for key in skel.maps.custom_pair_hist.keys() {
        if key.len() != 8 {
            bail!("unexpected custom_pair_hist key size {}", key.len());
        }
        let pair_id = read_u32(&key, 0)?;
        let bucket = read_u32(&key, 4)? as usize;
        let value = skel
            .maps
            .custom_pair_hist
            .lookup(&key, MapFlags::ANY)?
            .context("custom_pair_hist key vanished during drain")?;
        let count = read_u64(&value, 0)?;
        let histogram = pair_hist
            .entry(pair_id)
            .or_insert_with(|| vec![0u64; CUSTOM_HIST_BUCKETS]);
        if bucket < histogram.len() {
            histogram[bucket] = count;
        }
    }
    for pair in &plan.pairs {
        let mut stats = RawCustomPair {
            pair_id: pair.pair_id,
            histogram: pair_hist
                .remove(&pair.pair_id)
                .unwrap_or_else(|| vec![0u64; CUSTOM_HIST_BUCKETS]),
            ..RawCustomPair::default()
        };
        if let Some(value) = skel
            .maps
            .custom_pair_stats
            .lookup(&pair.pair_id.to_ne_bytes(), MapFlags::ANY)?
        {
            stats.starts = read_u64(&value, 0)?;
            stats.ends = read_u64(&value, 8)?;
            stats.matched = read_u64(&value, 16)?;
            stats.orphan_ends = read_u64(&value, 24)?;
            stats.overwrites = read_u64(&value, 32)?;
            stats.dropped = read_u64(&value, 40)?;
            stats.total_ns = read_u64(&value, 48)?;
            stats.max_ns = read_u64(&value, 56)?;
        }
        capture.pairs.push(stats);
    }
    for probe in &mut probes {
        if let Some(pair_id) = plan.probes[probe.probe_id as usize].pair_id {
            probe.pair = capture
                .pairs
                .iter()
                .find(|pair| pair.pair_id == pair_id)
                .cloned();
        }
    }

    // Per-(pair, thread) slices.  The map is bounded at 8192 entries; new
    // combinations are dropped (and counted) rather than overwriting another
    // thread's counters.
    let mut pair_threads = Vec::new();
    for key in skel.maps.custom_pair_thread_stats.keys() {
        if key.len() != 8 {
            bail!("unexpected custom_pair_thread_stats key size {}", key.len());
        }
        let pair_id = read_u32(&key, 0)?;
        if !plan.pairs.iter().any(|pair| pair.pair_id == pair_id) {
            continue;
        }
        let tid = read_u32(&key, 4)?;
        let Some(value) = skel
            .maps
            .custom_pair_thread_stats
            .lookup(&key, MapFlags::ANY)?
        else {
            continue;
        };
        pair_threads.push(RawCustomPairThread {
            pair_id,
            tid,
            matched: read_u64(&value, 0)?,
            total_ns: read_u64(&value, 8)?,
            max_ns: read_u64(&value, 16)?,
        });
    }
    pair_threads.sort_by(|a, b| b.total_ns.cmp(&a.total_ns).then_with(|| a.tid.cmp(&b.tid)));
    let mut pair_thread_dropped = read_counter(&skel.maps.custom_pair_thread_dropped, 0)?;
    if pair_threads.len() > jprof_common::MAX_CUSTOM_PAIR_THREADS {
        pair_thread_dropped = pair_thread_dropped
            .saturating_add((pair_threads.len() - jprof_common::MAX_CUSTOM_PAIR_THREADS) as u64);
        pair_threads.truncate(jprof_common::MAX_CUSTOM_PAIR_THREADS);
    }
    capture.pair_threads = pair_threads;
    capture.pair_thread_dropped = pair_thread_dropped;

    for outlier in &mut outliers {
        outlier.start_user_pcs = read_stack(
            &skel.maps.custom_stacks,
            outlier.start_user_stack_id,
            &mut stack_cache,
        )?;
        outlier.start_kernel_pcs = read_stack(
            &skel.maps.custom_stacks,
            outlier.start_kernel_stack_id,
            &mut stack_cache,
        )?;
        outlier.end_user_pcs = read_stack(
            &skel.maps.custom_stacks,
            outlier.end_user_stack_id,
            &mut stack_cache,
        )?;
        outlier.end_kernel_pcs = read_stack(
            &skel.maps.custom_stacks,
            outlier.end_kernel_stack_id,
            &mut stack_cache,
        )?;
    }
    outliers.sort_by(|a, b| {
        b.latency_ns
            .cmp(&a.latency_ns)
            .then_with(|| a.start_ts_ns.cmp(&b.start_ts_ns))
    });
    outliers.truncate(jprof_common::MAX_CUSTOM_OUTLIERS);
    capture.outliers = outliers;
    capture.probes = probes;
    capture.dropped_events = read_counter(&skel.maps.custom_dropped_events, 0)?;
    capture.stack_user_failures = read_counter(&skel.maps.custom_stack_failures, 0)?;
    capture.stack_kernel_failures = read_counter(&skel.maps.custom_stack_failures, 1)?;
    capture.pair_inflight_leftover = skel.maps.custom_pair_starts.keys().count() as u64;
    Ok(capture)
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
    if stack_id == NO_STACK {
        return Ok(Vec::new());
    }
    if let Some(cached) = cache.get(&stack_id) {
        return Ok(cached.clone());
    }
    let Some(value) = map.lookup(&stack_id.to_ne_bytes(), MapFlags::ANY)? else {
        return Ok(Vec::new());
    };
    let pcs = decode_stack(&value);
    cache.insert(stack_id, pcs.clone());
    Ok(pcs)
}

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
        .with_context(|| format!("BPF custom map value too short for u64 at {offset}"))?;
    Ok(u64::from_ne_bytes(bytes.try_into().expect("8 bytes")))
}

fn read_u32(value: &[u8], offset: usize) -> Result<u32> {
    let bytes = value
        .get(offset..offset + 4)
        .with_context(|| format!("BPF custom map value too short for u32 at {offset}"))?;
    Ok(u32::from_ne_bytes(bytes.try_into().expect("4 bytes")))
}

/// Exposed for tests and diagnostics.
pub fn custom_cfg_size() -> usize {
    CUSTOM_CFG_SIZE
}

#[cfg(test)]
mod tests {
    use super::*;
    use jprof_common::custom_probe::{
        CustomArgKind, CustomArgSource, CustomFilterOp, CustomProbeArg, CustomProbeFilter,
        CustomProbeKind, CustomProbePair, CustomProbeSpec, PairRole,
    };

    fn base(name: &str, kind: CustomProbeKind) -> CustomProbeSpec {
        CustomProbeSpec {
            name: name.into(),
            kind,
            binary: Some("/bin/true".into()),
            symbol: Some("main".into()),
            offset: None,
            category: None,
            event: None,
            provider: None,
            probe: None,
            pid: None,
            args: vec![],
            stacks: true,
            sample_period: 1,
            arg_histogram: None,
            pair: None,
            filters: vec![],
        }
    }

    #[test]
    fn encoded_probe_config_is_fixed_size_and_has_expected_fields() {
        let mut spec = base("p", CustomProbeKind::Uprobe);
        spec.args.push(CustomProbeArg {
            name: "seq".into(),
            source: CustomArgSource::Arg,
            index: 1,
            field: None,
            kind: CustomArgKind::U32,
        });
        spec.arg_histogram = Some("seq".into());
        spec.filters.push(CustomProbeFilter {
            arg: "seq".into(),
            op: CustomFilterOp::Ge,
            value: 7,
            mask: None,
        });
        let plan = CustomProbePlan::resolve(&[spec], &[]).unwrap();
        let value = encode_probe_cfg(&plan.probes[0]);
        assert_eq!(value.len(), 400);
        assert_eq!(read_u32(&value, 0).unwrap(), 1);
        assert_eq!(read_u32(&value, 4).unwrap(), 0);
        assert_eq!(read_u32(&value, 16).unwrap(), 1);
        assert_eq!(read_u32(&value, 20).unwrap(), 0);
        assert_eq!(read_u32(&value, 24).unwrap(), 1);
        assert_eq!(read_u32(&value, 40).unwrap(), 0); // source arg
        assert_eq!(read_u32(&value, 44).unwrap(), 1); // index
        assert_eq!(read_u32(&value, 48).unwrap(), 1); // u32
    }

    #[test]
    fn encoded_pair_config_carries_key_slot_and_threshold() {
        let mut start = base("start", CustomProbeKind::Uprobe);
        start.args.push(CustomProbeArg {
            name: "seq".into(),
            source: CustomArgSource::Arg,
            index: 0,
            field: None,
            kind: CustomArgKind::U64,
        });
        start.pair = Some(CustomProbePair {
            name: "ring".into(),
            role: PairRole::Start,
            key: Some("seq".into()),
            scope: None,
            threshold_ns: 1234,
        });
        let mut end = start.clone();
        end.name = "end".into();
        end.pair.as_mut().unwrap().role = PairRole::End;
        let plan = CustomProbePlan::resolve(&[start, end], &[]).unwrap();
        let value = encode_probe_cfg(&plan.probes[0]);
        assert_eq!(read_u32(&value, 4).unwrap(), 1); // role start
        assert_eq!(read_u32(&value, 8).unwrap(), 0); // pair id
        assert_eq!(read_u32(&value, 12).unwrap(), 1); // global
        assert_eq!(read_u32(&value, 392).unwrap(), 0); // key slot
        assert_eq!(plan.pairs[0].threshold_ns, 1234);
    }

    #[test]
    fn outlier_decoder_matches_c_layout() {
        let mut data = Vec::new();
        for value in [10u64, 20, 10, 0xabc] {
            data.extend_from_slice(&value.to_ne_bytes());
        }
        for value in [3u32, 11, 12, 13, 14] {
            data.extend_from_slice(&value.to_ne_bytes());
        }
        data.resize(CUSTOM_OUTLIER_SIZE, 0);
        let record = decode_custom_outlier(&data).unwrap();
        assert_eq!(record.start_ts_ns, 10);
        assert_eq!(record.end_ts_ns, 20);
        assert_eq!(record.latency_ns, 10);
        assert_eq!(record.key, 0xabc);
        assert_eq!(record.pair_id, 3);
        assert_eq!(record.start_tid, 11);
        assert_eq!(record.end_tgid, 14);
    }

    #[test]
    fn config_size_is_stable() {
        assert_eq!(custom_cfg_size(), 400);
    }

    #[test]
    fn plan_uses_expected_binary() {
        let spec = base("p", CustomProbeKind::Uprobe);
        let plan = CustomProbePlan::resolve(&[spec], &[]).unwrap();
        assert!(plan.probes[0].binary_path.is_some());
    }

    // Keep `CString`/`Write` imports used on all feature combinations.
}
