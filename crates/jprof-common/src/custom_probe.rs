//! Declarative custom probes.
//!
//! The daemon never executes AI-authored BPF.  Instead a probe is described as
//! data: a kind (`uprobe`, `kretprobe`, `tracepoint`, `usdt`, ...), a target,
//! optional typed arguments, filters, an optional argument histogram and an
//! optional start/end latency pair.  This module validates that description,
//! resolves tracepoint field offsets, and converts the raw collector results
//! into bounded SQLite rows.
//!
//! The eBPF side is a fixed set of generic programs in
//! `crates/jprof-bpf/src/bpf/custom.bpf.c`; only the configuration map changes
//! at runtime.  That keeps the privileged surface small and auditable.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

use crate::handoff::{histogram_json, parse_histogram_json};

pub const MAX_CUSTOM_PROBES: usize = 32;
pub const MAX_CUSTOM_PROBE_ARGS: usize = 8;
pub const MAX_CUSTOM_PROBE_FILTERS: usize = 4;
pub const MAX_CUSTOM_PAIRS: usize = 16;
/// Hard cap on persisted per-(pair, thread) slices per capture.
pub const MAX_CUSTOM_PAIR_THREADS: usize = 4096;
pub const CUSTOM_HIST_BUCKETS: usize = 32;
/// Default number of latency-gated pair outliers kept in userspace per
/// session.  The BPF ring is larger; this is the persistence/reporting cap.
pub const MAX_CUSTOM_OUTLIERS: usize = 5_000;
pub const DEFAULT_PAIR_THRESHOLD_NS: u64 = 100_000;
/// Maximum number of syscall names in one built-in syscall profile.
pub const MAX_SYSCALLS: usize = 16;
/// Default outlier threshold for the built-in syscall profile.
pub const DEFAULT_SYSCALL_THRESHOLD_NS: u64 = 10_000;
pub const MAX_PAIR_THRESHOLD_NS: u64 = 60_000_000_000;

/// One declarative probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomProbeSpec {
    /// Stable identifier used in MCP/CLI output.  Must be unique in a capture.
    pub name: String,
    pub kind: CustomProbeKind,
    /// Userspace binary for `uprobe`/`uretprobe`/`usdt`.
    #[serde(default)]
    pub binary: Option<String>,
    /// Function symbol for `uprobe`/`kprobe` (and the `ret` variants).
    #[serde(default)]
    pub symbol: Option<String>,
    /// Optional function-relative offset for a uprobe.
    #[serde(default)]
    pub offset: Option<u64>,
    /// Tracepoint category, e.g. `sched` or `syscalls`.
    #[serde(default)]
    pub category: Option<String>,
    /// Tracepoint event name, e.g. `sched_switch` or `sys_enter_getpid`.
    #[serde(default)]
    pub event: Option<String>,
    /// USDT provider.
    #[serde(default)]
    pub provider: Option<String>,
    /// USDT probe name.
    #[serde(default)]
    pub probe: Option<String>,
    /// Attach only to this process.  By default the probe is global and the
    /// BPF target-tgid filter applies.
    #[serde(default)]
    pub pid: Option<u32>,
    /// Typed arguments.  At most [`MAX_CUSTOM_PROBE_ARGS`].
    #[serde(default)]
    pub args: Vec<CustomProbeArg>,
    /// Capture user and kernel stacks for each event (default true).
    #[serde(default = "default_true")]
    pub stacks: bool,
    /// Record one out of every N events for count/stack aggregation.
    /// Pair probes require 1.  The raw `seen` count is still reported.
    #[serde(default = "default_sample_period")]
    pub sample_period: u32,
    /// Name of one argument to bucket into a log2 histogram.
    #[serde(default)]
    pub arg_histogram: Option<String>,
    /// Optional entry -> exit latency pairing.
    #[serde(default)]
    pub pair: Option<CustomProbePair>,
    /// Up to four ANDed argument filters.
    #[serde(default)]
    pub filters: Vec<CustomProbeFilter>,
}

fn default_true() -> bool {
    true
}

fn default_sample_period() -> u32 {
    1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomProbeKind {
    Uprobe,
    Uretprobe,
    Kprobe,
    Kretprobe,
    Tracepoint,
    RawTracepoint,
    Usdt,
}

impl CustomProbeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Uprobe => "uprobe",
            Self::Uretprobe => "uretprobe",
            Self::Kprobe => "kprobe",
            Self::Kretprobe => "kretprobe",
            Self::Tracepoint => "tracepoint",
            Self::RawTracepoint => "raw_tracepoint",
            Self::Usdt => "usdt",
        }
    }

    pub fn is_return(self) -> bool {
        matches!(self, Self::Uretprobe | Self::Kretprobe)
    }

    pub fn is_userspace(self) -> bool {
        matches!(self, Self::Uprobe | Self::Uretprobe | Self::Usdt)
    }
}

/// Where an argument value comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CustomArgSource {
    /// Function argument / tracepoint field / raw tracepoint slot / USDT arg.
    #[default]
    Arg,
    /// Function return value; only valid for `kretprobe`/`uretprobe`.
    Ret,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CustomArgKind {
    #[default]
    U64,
    U32,
    U16,
    U8,
    I64,
    I32,
    I16,
    I8,
    Ptr,
    Bool,
}

impl CustomArgKind {
    /// `(width_bytes, signed)`.
    pub fn layout(self) -> (u32, bool) {
        match self {
            Self::U64 | Self::I64 | Self::Ptr => (8, matches!(self, Self::I64)),
            Self::U32 | Self::I32 => (4, matches!(self, Self::I32)),
            Self::U16 | Self::I16 => (2, matches!(self, Self::I16)),
            Self::U8 | Self::I8 | Self::Bool => (1, matches!(self, Self::I8)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomProbeArg {
    pub name: String,
    #[serde(default)]
    pub source: CustomArgSource,
    /// Register / raw-tracepoint / USDT argument index.  Ignored for typed
    /// tracepoints, which use `field`.
    #[serde(default)]
    pub index: u8,
    /// Tracepoint format field name.  Defaults to `name` for tracepoints.
    #[serde(default)]
    pub field: Option<String>,
    #[serde(default)]
    pub kind: CustomArgKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomFilterOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    MaskEq,
    MaskNe,
}

impl CustomFilterOp {
    pub fn as_u32(self) -> u32 {
        match self {
            Self::Eq => 0,
            Self::Ne => 1,
            Self::Lt => 2,
            Self::Le => 3,
            Self::Gt => 4,
            Self::Ge => 5,
            Self::MaskEq => 6,
            Self::MaskNe => 7,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomProbeFilter {
    /// Argument name from `args`, or `ret`.
    pub arg: String,
    pub op: CustomFilterOp,
    pub value: u64,
    #[serde(default)]
    pub mask: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairRole {
    Start,
    End,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PairScope {
    /// Pair start/end on the same thread (key is the tid).
    #[default]
    Thread,
    /// Pair across threads/processes by an explicit argument value.
    Global,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomProbePair {
    /// Pair group name; a start and an end probe in the same capture share it.
    pub name: String,
    pub role: PairRole,
    /// Argument name used as the correlation key.  Without it, the pair is
    /// scoped to the thread.
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub scope: Option<PairScope>,
    /// Emit an outlier record only at/above this latency.  0 disables outliers.
    #[serde(default = "default_pair_threshold")]
    pub threshold_ns: u64,
}

fn default_pair_threshold() -> u64 {
    DEFAULT_PAIR_THRESHOLD_NS
}

/// A tracepoint field resolved from `/sys/kernel/tracing/events/.../format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResolvedTraceField {
    pub offset: u32,
    pub size: u32,
    pub signed: bool,
    pub valid: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedFilter {
    /// 0..7 = argument slot, 8 = return value.
    pub slot: u8,
    pub op: CustomFilterOp,
    pub value: u64,
    pub mask: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedCustomProbe {
    pub probe_id: u32,
    pub spec: CustomProbeSpec,
    /// Canonical binary path for uprobe/USDT attachment.
    pub binary_path: Option<PathBuf>,
    pub pair_id: Option<u32>,
    pub pair_scope: PairScope,
    pub pair_key_slot: Option<u8>,
    pub trace_fields: Vec<ResolvedTraceField>,
    pub hist_slot: Option<u8>,
    pub filters: Vec<ResolvedFilter>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedCustomPair {
    pub pair_id: u32,
    pub name: String,
    pub key_slot: Option<u8>,
    pub scope: PairScope,
    pub threshold_ns: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CustomProbePlan {
    pub probes: Vec<PlannedCustomProbe>,
    pub pairs: Vec<PlannedCustomPair>,
}

impl CustomProbePlan {
    /// The single raw tracepoint probe, if any.  Raw tracepoint links cannot
    /// carry a probe-id cookie reliably, so the BPF program uses this default.
    pub fn raw_probe_id(&self) -> Option<u32> {
        self.probes
            .iter()
            .find(|probe| probe.spec.kind == CustomProbeKind::RawTracepoint)
            .map(|probe| probe.probe_id)
    }

    pub fn resolve(specs: &[CustomProbeSpec], target_pids: &[u32]) -> Result<Self> {
        if specs.len() > MAX_CUSTOM_PROBES {
            bail!(
                "custom_probes has {} entries; at most {MAX_CUSTOM_PROBES} are allowed",
                specs.len()
            );
        }
        let mut names = HashSet::new();
        let mut raw_tracepoints = 0usize;
        for spec in specs {
            validate_probe_spec(spec, target_pids)?;
            if spec.kind == CustomProbeKind::RawTracepoint {
                raw_tracepoints += 1;
            }
            if !names.insert(spec.name.as_str()) {
                bail!("duplicate custom probe name {:?}", spec.name);
            }
        }
        if raw_tracepoints > 1 {
            bail!(
                "at most one raw_tracepoint probe is supported per capture                  (raw tracepoint links have no per-attachment BPF cookie on all kernels);                  use typed tracepoint probes for additional events"
            );
        }

        // Resolve pair groups first so every probe gets its stable pair id.
        let mut pair_groups: BTreeMap<String, PairGroup> = BTreeMap::new();
        for spec in specs {
            let Some(pair) = &spec.pair else {
                continue;
            };
            let group = pair_groups.entry(pair.name.clone()).or_default();
            if group.starts + group.ends > 0 {
                if group.key.as_ref() != Some(&pair.key) {
                    bail!(
                        "latency pair {:?}: all probes must use the same key",
                        pair.name
                    );
                }
                if group.scope != Some(resolve_pair_scope(pair)) {
                    bail!(
                        "latency pair {:?}: all probes must use the same scope",
                        pair.name
                    );
                }
                if group.threshold_ns != pair.threshold_ns {
                    bail!(
                        "latency pair {:?}: all probes must use the same threshold_ns",
                        pair.name
                    );
                }
            }
            match pair.role {
                PairRole::Start => group.starts += 1,
                PairRole::End => group.ends += 1,
            }
            group.key = Some(pair.key.clone());
            group.scope = Some(resolve_pair_scope(pair));
            group.threshold_ns = pair.threshold_ns;
        }
        if pair_groups.len() > MAX_CUSTOM_PAIRS {
            bail!(
                "custom probes define {} latency pairs; at most {MAX_CUSTOM_PAIRS} are allowed",
                pair_groups.len()
            );
        }
        for (name, group) in &pair_groups {
            if group.starts == 0 || group.ends == 0 {
                bail!(
                    "latency pair {name:?} needs at least one start and one end probe \
                     (got {} start / {} end)",
                    group.starts,
                    group.ends
                );
            }
            if group.threshold_ns > MAX_PAIR_THRESHOLD_NS {
                bail!(
                    "latency pair {name:?} threshold {} ns exceeds the {} ns limit",
                    group.threshold_ns,
                    MAX_PAIR_THRESHOLD_NS
                );
            }
        }
        let pair_ids: HashMap<String, u32> = pair_groups
            .keys()
            .enumerate()
            .map(|(index, name)| (name.clone(), index as u32))
            .collect();

        let mut probes = Vec::with_capacity(specs.len());
        for (index, spec) in specs.iter().enumerate() {
            let pair_id = spec.pair.as_ref().map(|pair| pair_ids[pair.name.as_str()]);
            let pair_scope = spec
                .pair
                .as_ref()
                .map(|pair| resolve_pair_scope(pair))
                .unwrap_or_default();
            let pair_key_slot = spec
                .pair
                .as_ref()
                .and_then(|pair| pair.key.as_ref())
                .map(|key| {
                    arg_slots(spec).get(key.as_str()).copied().ok_or_else(|| {
                        anyhow::anyhow!(
                            "probe {:?}: pair key references unknown argument {key:?}",
                            spec.name
                        )
                    })
                })
                .transpose()?;
            let binary_path = spec
                .binary
                .as_ref()
                .map(|path| canonical_binary(path))
                .transpose()?;
            let trace_fields = resolve_trace_fields(spec)?;
            let arg_slots = arg_slots(spec);
            let hist_slot = spec
                .arg_histogram
                .as_ref()
                .map(|name| {
                    arg_slots.get(name.as_str()).copied().ok_or_else(|| {
                        anyhow::anyhow!(
                            "probe {:?}: arg_histogram references unknown argument {name:?}",
                            spec.name
                        )
                    })
                })
                .transpose()?;
            let mut filters = Vec::with_capacity(spec.filters.len());
            for filter in &spec.filters {
                let slot = if filter.arg == "ret" {
                    8
                } else {
                    *arg_slots.get(filter.arg.as_str()).ok_or_else(|| {
                        anyhow::anyhow!(
                            "probe {:?}: filter references unknown argument {:?}",
                            spec.name,
                            filter.arg
                        )
                    })?
                };
                filters.push(ResolvedFilter {
                    slot,
                    op: filter.op,
                    value: filter.value,
                    mask: filter.mask.unwrap_or(0),
                });
            }
            probes.push(PlannedCustomProbe {
                probe_id: index as u32,
                spec: spec.clone(),
                binary_path,
                pair_id,
                pair_scope,
                pair_key_slot,
                trace_fields,
                hist_slot,
                filters,
            });
        }

        let mut pairs = Vec::with_capacity(pair_groups.len());
        for (name, group) in pair_groups {
            let pair_id = pair_ids[name.as_str()];
            let scope = group.scope.unwrap_or_default();
            let key = group.key.as_ref().and_then(|key| key.as_ref());
            let key_slot = key
                .filter(|key| key.as_str() != "tid")
                .map(|key| {
                    let spec = specs
                        .iter()
                        .find(|spec| spec.pair.as_ref().is_some_and(|p| p.name == name))
                        .expect("pair group has at least one probe");
                    arg_slots(spec).get(key.as_str()).copied().ok_or_else(|| {
                        anyhow::anyhow!(
                            "latency pair {name:?}: key references unknown argument {key:?}"
                        )
                    })
                })
                .transpose()?;
            pairs.push(PlannedCustomPair {
                pair_id,
                name,
                key_slot,
                scope,
                threshold_ns: group.threshold_ns,
            });
        }

        Ok(Self { probes, pairs })
    }
}

#[derive(Debug, Clone, Default)]
struct PairGroup {
    starts: usize,
    ends: usize,
    key: Option<Option<String>>,
    scope: Option<PairScope>,
    threshold_ns: u64,
}

fn resolve_pair_scope(pair: &CustomProbePair) -> PairScope {
    pair.scope.unwrap_or(if pair.key.is_some() {
        PairScope::Global
    } else {
        PairScope::Thread
    })
}

fn arg_slots(spec: &CustomProbeSpec) -> HashMap<&str, u8> {
    spec.args
        .iter()
        .enumerate()
        .map(|(index, arg)| (arg.name.as_str(), index as u8))
        .collect()
}

fn canonical_binary(raw: &str) -> Result<PathBuf> {
    let path = Path::new(raw);
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .context("reading current directory for relative custom-probe binary")?
            .join(path)
    };
    if !path.exists() {
        bail!("custom-probe binary {} does not exist", path.display());
    }
    std::fs::canonicalize(&path)
        .with_context(|| format!("canonicalizing custom-probe binary {}", path.display()))
}

fn validate_probe_spec(spec: &CustomProbeSpec, target_pids: &[u32]) -> Result<()> {
    if spec.name.trim().is_empty() {
        bail!("custom probe name must not be empty");
    }
    if spec.name.len() > 64 {
        bail!("custom probe name {:?} is longer than 64 bytes", spec.name);
    }
    if spec.name.contains(';') || spec.name.chars().any(char::is_whitespace) {
        bail!(
            "custom probe name {:?} must be a single token without ';' or whitespace",
            spec.name
        );
    }
    if let Some(pid) = spec.pid {
        if pid == 0 {
            bail!("custom probe {:?}: pid must be non-zero", spec.name);
        }
        if !target_pids.is_empty() && !target_pids.contains(&pid) {
            bail!(
                "custom probe {:?}: pid {} is not in the capture target set {:?}",
                spec.name,
                pid,
                target_pids
            );
        }
    }
    if spec.args.len() > MAX_CUSTOM_PROBE_ARGS {
        bail!(
            "custom probe {:?}: {} args exceeds the {MAX_CUSTOM_PROBE_ARGS} limit",
            spec.name,
            spec.args.len()
        );
    }
    if spec.filters.len() > MAX_CUSTOM_PROBE_FILTERS {
        bail!(
            "custom probe {:?}: {} filters exceeds the {MAX_CUSTOM_PROBE_FILTERS} limit",
            spec.name,
            spec.filters.len()
        );
    }
    if spec.sample_period == 0 {
        bail!(
            "custom probe {:?}: sample_period must be at least 1",
            spec.name
        );
    }
    if spec.pair.is_some() && spec.sample_period != 1 {
        bail!(
            "custom probe {:?}: pair probes require sample_period=1",
            spec.name
        );
    }

    let mut arg_names = HashSet::new();
    for arg in &spec.args {
        if arg.name.trim().is_empty() {
            bail!(
                "custom probe {:?}: argument names must not be empty",
                spec.name
            );
        }
        if !arg_names.insert(arg.name.as_str()) {
            bail!(
                "custom probe {:?}: duplicate argument name {:?}",
                spec.name,
                arg.name
            );
        }
        match spec.kind {
            CustomProbeKind::Uprobe
            | CustomProbeKind::Kprobe
            | CustomProbeKind::Uretprobe
            | CustomProbeKind::Kretprobe => {
                if spec.kind.is_return() {
                    if arg.source != CustomArgSource::Ret {
                        bail!(
                            "custom probe {:?}: return probes can only capture source=\"ret\"",
                            spec.name
                        );
                    }
                } else if arg.source != CustomArgSource::Arg {
                    bail!(
                        "custom probe {:?}: entry probes can only capture source=\"arg\"",
                        spec.name
                    );
                }
                if arg.source == CustomArgSource::Arg && arg.index > 5 {
                    bail!(
                        "custom probe {:?}: argument {:?} index {} is outside 0..=5",
                        spec.name,
                        arg.name,
                        arg.index
                    );
                }
            }
            CustomProbeKind::Tracepoint => {
                if arg.source != CustomArgSource::Arg {
                    bail!(
                        "custom probe {:?}: tracepoints only support source=\"arg\"",
                        spec.name
                    );
                }
                if arg.field.as_deref().unwrap_or(&arg.name).is_empty() {
                    bail!(
                        "custom probe {:?}: argument {:?} needs a tracepoint field",
                        spec.name,
                        arg.name
                    );
                }
            }
            CustomProbeKind::RawTracepoint | CustomProbeKind::Usdt => {
                if arg.source != CustomArgSource::Arg {
                    bail!(
                        "custom probe {:?}: {} only supports source=\"arg\"",
                        spec.name,
                        spec.kind.as_str()
                    );
                }
                if arg.index > 7 {
                    bail!(
                        "custom probe {:?}: argument {:?} index {} is outside 0..=7",
                        spec.name,
                        arg.name,
                        arg.index
                    );
                }
            }
        }
    }

    match spec.kind {
        CustomProbeKind::Uprobe | CustomProbeKind::Uretprobe => {
            require(&spec.name, "binary", spec.binary.as_deref())?;
            require(&spec.name, "symbol", spec.symbol.as_deref())?;
            reject(&spec.name, "category", spec.category.as_deref())?;
            reject(&spec.name, "event", spec.event.as_deref())?;
            reject(&spec.name, "provider", spec.provider.as_deref())?;
            reject(&spec.name, "probe", spec.probe.as_deref())?;
        }
        CustomProbeKind::Kprobe | CustomProbeKind::Kretprobe => {
            require(&spec.name, "symbol", spec.symbol.as_deref())?;
            reject(&spec.name, "binary", spec.binary.as_deref())?;
            reject(&spec.name, "category", spec.category.as_deref())?;
            reject(&spec.name, "event", spec.event.as_deref())?;
            reject(&spec.name, "provider", spec.provider.as_deref())?;
            reject(&spec.name, "probe", spec.probe.as_deref())?;
        }
        CustomProbeKind::Tracepoint => {
            require(&spec.name, "category", spec.category.as_deref())?;
            require(&spec.name, "event", spec.event.as_deref())?;
            reject(&spec.name, "binary", spec.binary.as_deref())?;
            reject(&spec.name, "symbol", spec.symbol.as_deref())?;
            reject(&spec.name, "provider", spec.provider.as_deref())?;
            reject(&spec.name, "probe", spec.probe.as_deref())?;
        }
        CustomProbeKind::RawTracepoint => {
            require(&spec.name, "event", spec.event.as_deref())?;
            reject(&spec.name, "binary", spec.binary.as_deref())?;
            reject(&spec.name, "symbol", spec.symbol.as_deref())?;
            reject(&spec.name, "category", spec.category.as_deref())?;
            reject(&spec.name, "provider", spec.provider.as_deref())?;
            reject(&spec.name, "probe", spec.probe.as_deref())?;
        }
        CustomProbeKind::Usdt => {
            require(&spec.name, "binary", spec.binary.as_deref())?;
            require(&spec.name, "provider", spec.provider.as_deref())?;
            require(&spec.name, "probe", spec.probe.as_deref())?;
            reject(&spec.name, "symbol", spec.symbol.as_deref())?;
            reject(&spec.name, "category", spec.category.as_deref())?;
            reject(&spec.name, "event", spec.event.as_deref())?;
        }
    }

    if let Some(name) = &spec.arg_histogram {
        if !arg_names.contains(name.as_str()) {
            bail!(
                "custom probe {:?}: arg_histogram references unknown argument {name:?}",
                spec.name
            );
        }
    }
    for filter in &spec.filters {
        if filter.arg != "ret" && !arg_names.contains(filter.arg.as_str()) {
            bail!(
                "custom probe {:?}: filter references unknown argument {:?}",
                spec.name,
                filter.arg
            );
        }
        if matches!(filter.op, CustomFilterOp::MaskEq | CustomFilterOp::MaskNe) {
            if filter.mask.unwrap_or(0) == 0 {
                bail!(
                    "custom probe {:?}: mask filter on {:?} needs a non-zero mask",
                    spec.name,
                    filter.arg
                );
            }
        } else if filter.mask.is_some() {
            bail!(
                "custom probe {:?}: mask is only valid for mask_eq/mask_ne filters",
                spec.name
            );
        }
    }
    if let Some(pair) = &spec.pair {
        if pair.name.trim().is_empty() {
            bail!("custom probe {:?}: pair name must not be empty", spec.name);
        }
        if pair.key.is_some() && resolve_pair_scope(pair) == PairScope::Thread {
            bail!(
                "custom probe {:?}: pair key requires scope=\"global\" (thread scope uses tid)",
                spec.name
            );
        }
        if pair.key.is_none() && resolve_pair_scope(pair) == PairScope::Global {
            bail!(
                "custom probe {:?}: global pair scope requires a key argument",
                spec.name
            );
        }
        if let Some(key) = &pair.key {
            if !arg_names.contains(key.as_str()) {
                bail!(
                    "custom probe {:?}: pair key references unknown argument {key:?}",
                    spec.name
                );
            }
        }
    }
    Ok(())
}

fn require(probe: &str, field: &str, value: Option<&str>) -> Result<()> {
    if value.is_some_and(|value| !value.trim().is_empty()) {
        Ok(())
    } else {
        bail!("custom probe {probe:?}: {field} is required for this probe kind")
    }
}

fn reject(probe: &str, field: &str, value: Option<&str>) -> Result<()> {
    if value.is_none() {
        Ok(())
    } else {
        bail!("custom probe {probe:?}: {field} is not valid for this probe kind")
    }
}

fn resolve_trace_fields(spec: &CustomProbeSpec) -> Result<Vec<ResolvedTraceField>> {
    let mut fields = vec![ResolvedTraceField::default(); spec.args.len()];
    if spec.kind != CustomProbeKind::Tracepoint {
        return Ok(fields);
    }
    let category = spec
        .category
        .as_deref()
        .context("tracepoint category is missing")?;
    let event = spec
        .event
        .as_deref()
        .context("tracepoint event is missing")?;
    let available = read_tracepoint_fields(category, event)
        .with_context(|| format!("reading tracepoint format {category}:{event}"))?;
    for (index, arg) in spec.args.iter().enumerate() {
        let name = arg.field.as_deref().unwrap_or(&arg.name);
        let field = available.get(name).with_context(|| {
            format!(
                "tracepoint {category}:{event} has no scalar field {name:?}; available: {}",
                available.keys().cloned().collect::<Vec<_>>().join(", ")
            )
        })?;
        let (width, signed) = arg.kind.layout();
        if width > field.size {
            bail!(
                "tracepoint field {name:?} is {} bytes but argument {:?} requests {} bytes",
                field.size,
                arg.name,
                width
            );
        }
        fields[index] = ResolvedTraceField {
            offset: field.offset,
            size: width,
            signed,
            valid: true,
        };
    }
    Ok(fields)
}

#[derive(Debug, Clone, Copy)]
struct TraceField {
    offset: u32,
    size: u32,
}

fn read_tracepoint_fields(category: &str, event: &str) -> Result<HashMap<String, TraceField>> {
    if category.contains('/') || event.contains('/') {
        bail!("tracepoint category/event must not contain '/'");
    }
    let candidates = [
        format!("/sys/kernel/tracing/events/{category}/{event}/format"),
        format!("/sys/kernel/debug/tracing/events/{category}/{event}/format"),
    ];
    let Some(text) = candidates
        .iter()
        .find_map(|path| std::fs::read_to_string(path).ok())
    else {
        bail!(
            "tracepoint format not found for {category}:{event}; looked at {}",
            candidates.join(", ")
        );
    };
    let mut fields = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("field:") else {
            continue;
        };
        let mut parts = rest.split(';');
        let Some(decl) = parts.next() else {
            continue;
        };
        let Some((ty, name)) = decl.trim().rsplit_once(char::is_whitespace) else {
            continue;
        };
        if ty.contains('[') || name.contains('[') || ty.contains("__data_loc") {
            continue;
        }
        let mut offset = None;
        let mut size = None;
        for part in parts {
            let part = part.trim();
            if let Some(value) = part.strip_prefix("offset:") {
                offset = value.trim().parse::<u32>().ok();
            } else if let Some(value) = part.strip_prefix("size:") {
                size = value.trim().parse::<u32>().ok();
            }
        }
        let (Some(offset), Some(size)) = (offset, size) else {
            continue;
        };
        if !matches!(size, 1 | 2 | 4 | 8) {
            continue;
        }
        fields.insert(name.to_string(), TraceField { offset, size });
    }
    if fields.is_empty() {
        bail!("tracepoint {category}:{event} has no scalar fields");
    }
    Ok(fields)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CustomProbeRows {
    pub probes: Vec<CustomProbeRow>,
    pub stacks: Vec<CustomProbeStackRow>,
    pub histograms: Vec<CustomProbeHistogramRow>,
    pub latency: Vec<CustomProbeLatencyRow>,
    pub pair_threads: Vec<CustomProbePairThreadRow>,
    pub outliers: Vec<CustomProbeOutlierRow>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomProbeRow {
    pub probe_id: i64,
    pub name: String,
    pub kind: String,
    pub spec_json: String,
    pub count: i64,
    pub seen: i64,
    pub filtered: i64,
    pub hist_count: i64,
    pub hist_sum: i64,
    pub stack_rows: i64,
    pub dropped_events: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomProbeStackRow {
    pub probe_id: i64,
    pub tid: i64,
    pub tgid: i64,
    pub thread_name: String,
    pub stack_text: String,
    pub count: i64,
    pub last_ts_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomProbeHistogramRow {
    pub probe_id: i64,
    pub arg_name: String,
    pub arg_index: i64,
    pub bucket: i64,
    pub count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomProbeLatencyRow {
    pub pair_id: i64,
    pub pair_name: String,
    pub count: i64,
    pub total_ns: i64,
    pub max_ns: i64,
    pub histogram: Vec<i64>,
    pub orphan_ends: i64,
    pub overwrites: i64,
    pub dropped_events: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomProbeOutlierRow {
    pub pair_id: i64,
    pub start_ts_ns: i64,
    pub end_ts_ns: i64,
    pub latency_ns: i64,
    pub key: i64,
    pub start_tid: i64,
    pub start_tgid: i64,
    pub end_tid: i64,
    pub end_tgid: i64,
    pub start_stack_text: Option<String>,
    pub end_stack_text: Option<String>,
}

/// Per-(pair, thread) latency slice.  `count`/`total_ns`/`max_ns` are the
/// matched pairs charged to `tid` (the thread that completed the pair).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomProbePairThreadRow {
    pub pair_id: i64,
    pub pair_name: String,
    pub tid: i64,
    /// Process id resolved from `/proc/<tid>/status` at collection time;
    /// `None` when the thread had already exited.
    pub tgid: Option<i64>,
    pub thread_name: String,
    pub count: i64,
    pub total_ns: i64,
    pub max_ns: i64,
}

/// Build the fixed custom-probe pair set for a built-in syscall profile.
///
/// Each syscall gets a `syscalls:sys_enter_<name>` start probe and a
/// `syscalls:sys_exit_<name>` end probe.  Pairing is thread-scoped (the
/// custom-probe layer uses the tid as the key), so no application or kernel
/// argument is required.  The existing generic custom-probe BPF programs are
/// reused; this function only materializes their declarative specs.
pub fn build_syscall_probe_specs(
    syscalls: &[String],
    stacks: bool,
    threshold_ns: u64,
) -> Result<Vec<CustomProbeSpec>> {
    if syscalls.len() > MAX_SYSCALLS {
        bail!(
            "syscalls has {} entries; at most {MAX_SYSCALLS} are supported",
            syscalls.len()
        );
    }
    let mut seen = HashSet::new();
    let mut specs = Vec::with_capacity(syscalls.len() * 2);
    for raw in syscalls {
        let syscall = raw.trim();
        if syscall.is_empty()
            || syscall.len() > 64
            || !syscall
                .chars()
                .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_')
        {
            bail!("invalid syscall name {raw:?}: use lowercase ASCII letters, digits and '_'");
        }
        if !seen.insert(syscall.to_string()) {
            bail!("duplicate syscall {syscall:?}");
        }
        for (role, event, suffix) in [
            (PairRole::Start, format!("sys_enter_{syscall}"), "enter"),
            (PairRole::End, format!("sys_exit_{syscall}"), "exit"),
        ] {
            specs.push(CustomProbeSpec {
                name: format!("syscall_{syscall}_{suffix}"),
                kind: CustomProbeKind::Tracepoint,
                binary: None,
                symbol: None,
                offset: None,
                category: Some("syscalls".to_string()),
                event: Some(event),
                provider: None,
                probe: None,
                pid: None,
                args: Vec::new(),
                stacks,
                sample_period: 1,
                arg_histogram: None,
                pair: Some(CustomProbePair {
                    name: format!("syscall_{syscall}"),
                    role,
                    key: None,
                    scope: Some(PairScope::Thread),
                    threshold_ns,
                }),
                filters: Vec::new(),
            });
        }
    }
    Ok(specs)
}

pub fn insert_custom_probe_rows(
    conn: &mut Connection,
    session_id: &str,
    rows: &CustomProbeRows,
) -> Result<()> {
    let tx = conn
        .transaction()
        .context("starting custom probe transaction")?;
    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT OR REPLACE INTO custom_probes
                     (session_id, probe_id, name, kind, spec_json, count, seen, filtered,
                      hist_count, hist_sum, stack_rows, dropped_events)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            )
            .context("preparing custom_probes insert")?;
        for row in &rows.probes {
            stmt.execute(params![
                session_id,
                row.probe_id,
                row.name,
                row.kind,
                row.spec_json,
                row.count,
                row.seen,
                row.filtered,
                row.hist_count,
                row.hist_sum,
                row.stack_rows,
                row.dropped_events,
            ])
            .with_context(|| format!("inserting custom probe {}", row.name))?;
        }
    }
    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO custom_probe_stacks
                     (session_id, probe_id, tid, tgid, thread_name, stack_text, count, last_ts_ns)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )
            .context("preparing custom_probe_stacks insert")?;
        for row in &rows.stacks {
            stmt.execute(params![
                session_id,
                row.probe_id,
                row.tid,
                row.tgid,
                row.thread_name,
                row.stack_text,
                row.count,
                row.last_ts_ns,
            ])
            .with_context(|| format!("inserting custom probe stack for probe {}", row.probe_id))?;
        }
    }
    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO custom_probe_arg_histograms
                     (session_id, probe_id, arg_name, arg_index, bucket, count)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )
            .context("preparing custom_probe_arg_histograms insert")?;
        for row in &rows.histograms {
            stmt.execute(params![
                session_id,
                row.probe_id,
                row.arg_name,
                row.arg_index,
                row.bucket,
                row.count,
            ])
            .with_context(|| {
                format!(
                    "inserting custom probe histogram for probe {}",
                    row.probe_id
                )
            })?;
        }
    }
    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT OR REPLACE INTO custom_probe_latency
                     (session_id, pair_id, pair_name, count, total_ns, max_ns,
                      histogram_json, orphan_ends, overwrites, dropped_events)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )
            .context("preparing custom_probe_latency insert")?;
        for row in &rows.latency {
            stmt.execute(params![
                session_id,
                row.pair_id,
                row.pair_name,
                row.count,
                row.total_ns,
                row.max_ns,
                histogram_json(&row.histogram),
                row.orphan_ends,
                row.overwrites,
                row.dropped_events,
            ])
            .with_context(|| format!("inserting custom latency pair {}", row.pair_name))?;
        }
    }
    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT OR REPLACE INTO custom_probe_pair_threads
                     (session_id, pair_id, pair_name, tid, tgid, thread_name,
                      count, total_ns, max_ns)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )
            .context("preparing custom_probe_pair_threads insert")?;
        for row in &rows.pair_threads {
            stmt.execute(params![
                session_id,
                row.pair_id,
                row.pair_name,
                row.tid,
                row.tgid,
                row.thread_name,
                row.count,
                row.total_ns,
                row.max_ns,
            ])
            .with_context(|| {
                format!(
                    "inserting per-thread latency for pair {} tid {}",
                    row.pair_name, row.tid
                )
            })?;
        }
    }
    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO custom_probe_outliers
                     (session_id, pair_id, start_ts_ns, end_ts_ns, latency_ns, key,
                      start_tid, start_tgid, end_tid, end_tgid,
                      start_stack_text, end_stack_text)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            )
            .context("preparing custom_probe_outliers insert")?;
        for row in &rows.outliers {
            stmt.execute(params![
                session_id,
                row.pair_id,
                row.start_ts_ns,
                row.end_ts_ns,
                row.latency_ns,
                row.key,
                row.start_tid,
                row.start_tgid,
                row.end_tid,
                row.end_tgid,
                row.start_stack_text,
                row.end_stack_text,
            ])
            .with_context(|| format!("inserting custom probe outlier for pair {}", row.pair_id))?;
        }
    }
    tx.commit().context("committing custom probe rows")?;
    Ok(())
}

pub fn load_custom_probes(conn: &Connection, session_id: &str) -> Result<Vec<CustomProbeRow>> {
    let mut stmt = conn
        .prepare(
            "SELECT probe_id, name, kind, spec_json, count, seen, filtered,
                    hist_count, hist_sum, stack_rows, dropped_events
             FROM custom_probes WHERE session_id = ?1 ORDER BY probe_id",
        )
        .context("preparing custom_probes query")?;
    let rows = stmt
        .query_map(params![session_id], |row| {
            Ok(CustomProbeRow {
                probe_id: row.get(0)?,
                name: row.get(1)?,
                kind: row.get(2)?,
                spec_json: row.get(3)?,
                count: row.get(4)?,
                seen: row.get(5)?,
                filtered: row.get(6)?,
                hist_count: row.get(7)?,
                hist_sum: row.get(8)?,
                stack_rows: row.get(9)?,
                dropped_events: row.get(10)?,
            })
        })
        .context("querying custom_probes")?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("reading custom_probes")?;
    Ok(rows)
}

pub fn load_custom_probe_stacks(
    conn: &Connection,
    session_id: &str,
    probe_id: Option<i64>,
    limit: usize,
) -> Result<Vec<CustomProbeStackRow>> {
    let mut stmt = conn
        .prepare(
            "SELECT probe_id, tid, tgid, thread_name, stack_text, count, last_ts_ns
             FROM custom_probe_stacks
             WHERE session_id = ?1 AND (?2 IS NULL OR probe_id = ?2)
             ORDER BY count DESC, last_ts_ns DESC LIMIT ?3",
        )
        .context("preparing custom_probe_stacks query")?;
    let rows = stmt
        .query_map(params![session_id, probe_id, limit as i64], |row| {
            Ok(CustomProbeStackRow {
                probe_id: row.get(0)?,
                tid: row.get(1)?,
                tgid: row.get(2)?,
                thread_name: row.get(3)?,
                stack_text: row.get(4)?,
                count: row.get(5)?,
                last_ts_ns: row.get(6)?,
            })
        })
        .context("querying custom_probe_stacks")?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("reading custom_probe_stacks")?;
    Ok(rows)
}

pub fn load_custom_probe_histograms(
    conn: &Connection,
    session_id: &str,
    probe_id: Option<i64>,
) -> Result<Vec<CustomProbeHistogramRow>> {
    let mut stmt = conn
        .prepare(
            "SELECT probe_id, arg_name, arg_index, bucket, count
             FROM custom_probe_arg_histograms
             WHERE session_id = ?1 AND (?2 IS NULL OR probe_id = ?2)
             ORDER BY probe_id, arg_index, bucket",
        )
        .context("preparing custom_probe_arg_histograms query")?;
    let rows = stmt
        .query_map(params![session_id, probe_id], |row| {
            Ok(CustomProbeHistogramRow {
                probe_id: row.get(0)?,
                arg_name: row.get(1)?,
                arg_index: row.get(2)?,
                bucket: row.get(3)?,
                count: row.get(4)?,
            })
        })
        .context("querying custom_probe_arg_histograms")?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("reading custom_probe_arg_histograms")?;
    Ok(rows)
}

pub fn load_custom_probe_latency(
    conn: &Connection,
    session_id: &str,
    pair_id: Option<i64>,
) -> Result<Vec<CustomProbeLatencyRow>> {
    let mut stmt = conn
        .prepare(
            "SELECT pair_id, pair_name, count, total_ns, max_ns, histogram_json,
                    orphan_ends, overwrites, dropped_events
             FROM custom_probe_latency
             WHERE session_id = ?1 AND (?2 IS NULL OR pair_id = ?2)
             ORDER BY pair_id",
        )
        .context("preparing custom_probe_latency query")?;
    let rows = stmt
        .query_map(params![session_id, pair_id], |row| {
            Ok(CustomProbeLatencyRow {
                pair_id: row.get(0)?,
                pair_name: row.get(1)?,
                count: row.get(2)?,
                total_ns: row.get(3)?,
                max_ns: row.get(4)?,
                histogram: parse_histogram_json(&row.get::<_, String>(5)?),
                orphan_ends: row.get(6)?,
                overwrites: row.get(7)?,
                dropped_events: row.get(8)?,
            })
        })
        .context("querying custom_probe_latency")?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("reading custom_probe_latency")?;
    Ok(rows)
}

fn pair_thread_from_sql(row: &rusqlite::Row<'_>) -> rusqlite::Result<CustomProbePairThreadRow> {
    Ok(CustomProbePairThreadRow {
        pair_id: row.get(0)?,
        pair_name: row.get(1)?,
        tid: row.get(2)?,
        tgid: row.get::<_, Option<i64>>(3)?,
        thread_name: row.get(4)?,
        count: row.get(5)?,
        total_ns: row.get(6)?,
        max_ns: row.get(7)?,
    })
}

/// Per-thread latency slices for one pair (or all pairs), largest total first.
pub fn load_custom_probe_pair_threads(
    conn: &Connection,
    session_id: &str,
    pair_id: Option<i64>,
    limit: u32,
) -> Result<Vec<CustomProbePairThreadRow>> {
    let mut stmt = conn
        .prepare(
            "SELECT pair_id, pair_name, tid, tgid, thread_name, count, total_ns, max_ns
             FROM custom_probe_pair_threads
             WHERE session_id = ?1 AND (?2 IS NULL OR pair_id = ?2)
             ORDER BY total_ns DESC, tid ASC
             LIMIT ?3",
        )
        .context("preparing custom_probe_pair_threads query")?;
    let rows = stmt
        .query_map(
            params![session_id, pair_id, limit as i64],
            pair_thread_from_sql,
        )
        .context("querying custom_probe_pair_threads")?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("reading custom_probe_pair_threads")?;
    Ok(rows)
}

pub fn count_custom_probe_pair_threads(
    conn: &Connection,
    session_id: &str,
    pair_id: Option<i64>,
) -> Result<u64> {
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM custom_probe_pair_threads
             WHERE session_id = ?1 AND (?2 IS NULL OR pair_id = ?2)",
            params![session_id, pair_id],
            |row| row.get(0),
        )
        .context("counting custom_probe_pair_threads")?;
    Ok(count.max(0) as u64)
}

/// Per-thread slices for every configured syscall preset: the largest
/// `per_pair` threads of each pair (window function), not a global cut.
pub fn load_syscall_pair_threads(
    conn: &Connection,
    session_id: &str,
    per_pair: u32,
) -> Result<Vec<CustomProbePairThreadRow>> {
    let mut stmt = conn
        .prepare(
            "SELECT pair_id, pair_name, tid, tgid, thread_name, count, total_ns, max_ns
             FROM (
                 SELECT pair_id, pair_name, tid, tgid, thread_name, count, total_ns, max_ns,
                        ROW_NUMBER() OVER (
                            PARTITION BY pair_id ORDER BY total_ns DESC, tid ASC
                        ) AS rn
                 FROM custom_probe_pair_threads
                 WHERE session_id = ?1 AND substr(pair_name, 1, 8) = 'syscall_'
             )
             WHERE rn <= ?2
             ORDER BY total_ns DESC, pair_name ASC, tid ASC",
        )
        .context("preparing syscall per-thread query")?;
    let rows = stmt
        .query_map(params![session_id, per_pair as i64], pair_thread_from_sql)
        .context("querying syscall per-thread slices")?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("reading syscall per-thread slices")?;
    Ok(rows)
}

pub fn load_custom_probe_outliers(
    conn: &Connection,
    session_id: &str,
    pair_id: Option<i64>,
    limit: usize,
    offset: usize,
) -> Result<Vec<CustomProbeOutlierRow>> {
    let mut stmt = conn
        .prepare(
            "SELECT pair_id, start_ts_ns, end_ts_ns, latency_ns, key,
                    start_tid, start_tgid, end_tid, end_tgid,
                    start_stack_text, end_stack_text
             FROM custom_probe_outliers
             WHERE session_id = ?1 AND (?2 IS NULL OR pair_id = ?2)
             ORDER BY latency_ns DESC, start_ts_ns ASC LIMIT ?3 OFFSET ?4",
        )
        .context("preparing custom_probe_outliers query")?;
    let rows = stmt
        .query_map(
            params![session_id, pair_id, limit as i64, offset as i64],
            |row| {
                Ok(CustomProbeOutlierRow {
                    pair_id: row.get(0)?,
                    start_ts_ns: row.get(1)?,
                    end_ts_ns: row.get(2)?,
                    latency_ns: row.get(3)?,
                    key: row.get(4)?,
                    start_tid: row.get(5)?,
                    start_tgid: row.get(6)?,
                    end_tid: row.get(7)?,
                    end_tgid: row.get(8)?,
                    start_stack_text: row.get(9)?,
                    end_stack_text: row.get(10)?,
                })
            },
        )
        .context("querying custom_probe_outliers")?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("reading custom_probe_outliers")?;
    Ok(rows)
}

/// Mirror of the in-kernel log2 bucket used by `custom.bpf.c`.
pub fn custom_bucket_index(value: u64) -> usize {
    if value <= 1 {
        0
    } else {
        (63 - value.leading_zeros() as usize).min(CUSTOM_HIST_BUCKETS - 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(name: &str, kind: CustomProbeKind) -> CustomProbeSpec {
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
    fn rejects_duplicate_names_and_bad_arg_indices() {
        let mut a = spec("a", CustomProbeKind::Uprobe);
        let b = spec("a", CustomProbeKind::Uprobe);
        let err = CustomProbePlan::resolve(&[a.clone(), b], &[1]).unwrap_err();
        assert!(err.to_string().contains("duplicate"), "{err}");
        a.args.push(CustomProbeArg {
            name: "x".into(),
            source: CustomArgSource::Arg,
            index: 6,
            field: None,
            kind: CustomArgKind::U64,
        });
        let err = CustomProbePlan::resolve(&[a], &[1]).unwrap_err();
        assert!(err.to_string().contains("outside 0..=5"), "{err}");
    }

    #[test]
    fn syscall_profile_materializes_thread_scoped_pairs() {
        let specs =
            build_syscall_probe_specs(&["futex".into(), "sched_yield".into()], false, 10_000)
                .unwrap();
        assert_eq!(specs.len(), 4);
        assert_eq!(specs[0].name, "syscall_futex_enter");
        assert_eq!(specs[0].event.as_deref(), Some("sys_enter_futex"));
        assert_eq!(specs[1].event.as_deref(), Some("sys_exit_futex"));
        assert_eq!(specs[0].pair.as_ref().unwrap().role, PairRole::Start);
        assert_eq!(specs[1].pair.as_ref().unwrap().role, PairRole::End);
        assert_eq!(
            specs[0].pair.as_ref().unwrap().scope,
            Some(PairScope::Thread)
        );
        assert_eq!(specs[0].pair.as_ref().unwrap().name, "syscall_futex");
        assert!(!specs[0].stacks);
        assert!(build_syscall_probe_specs(&["futex".into(), "futex".into()], false, 1).is_err());
        assert!(build_syscall_probe_specs(&["not-a-syscall".into()], false, 1).is_err());
        let too_many: Vec<String> = (0..=MAX_SYSCALLS)
            .map(|index| format!("sys{index}"))
            .collect();
        assert!(build_syscall_probe_specs(&too_many, false, 1).is_err());
    }

    #[test]
    fn resolves_pair_ids_and_key_slots() {
        let mut start = spec("start", CustomProbeKind::Uprobe);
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
            threshold_ns: 1_000,
        });
        let mut end = start.clone();
        end.name = "end".into();
        end.pair.as_mut().unwrap().role = PairRole::End;
        let plan = CustomProbePlan::resolve(&[start, end], &[]).unwrap();
        assert_eq!(plan.pairs.len(), 1);
        assert_eq!(plan.pairs[0].pair_id, 0);
        assert_eq!(plan.pairs[0].key_slot, Some(0));
        assert_eq!(plan.pairs[0].scope, PairScope::Global);
        assert_eq!(plan.probes[0].pair_id, Some(0));
    }

    #[test]
    fn requires_matching_pair_halves() {
        let mut start = spec("start", CustomProbeKind::Uprobe);
        start.pair = Some(CustomProbePair {
            name: "ring".into(),
            role: PairRole::Start,
            key: None,
            scope: None,
            threshold_ns: 1_000,
        });
        let err = CustomProbePlan::resolve(&[start], &[]).unwrap_err();
        assert!(
            err.to_string().contains("needs at least one start"),
            "{err}"
        );
    }

    #[test]
    fn log2_buckets_match_bpf() {
        assert_eq!(custom_bucket_index(0), 0);
        assert_eq!(custom_bucket_index(1), 0);
        assert_eq!(custom_bucket_index(2), 1);
        assert_eq!(custom_bucket_index(3), 1);
        assert_eq!(custom_bucket_index(1024), 10);
        assert_eq!(custom_bucket_index(u64::MAX), CUSTOM_HIST_BUCKETS - 1);
    }

    #[test]
    fn inserts_and_loads_round_trip() {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::db::init_schema(&conn).unwrap();
        conn.execute(
            "INSERT INTO sessions (id, pid, label, start_mono_ns, start_wall_iso, config_json, dropped_events)
             VALUES ('s1', 100, NULL, 0, 'now', '{}', 0)",
            [],
        )
        .unwrap();
        let rows = CustomProbeRows {
            probes: vec![CustomProbeRow {
                probe_id: 0,
                name: "p".into(),
                kind: "uprobe".into(),
                spec_json: "{}".into(),
                count: 3,
                seen: 4,
                filtered: 1,
                hist_count: 3,
                hist_sum: 42,
                stack_rows: 1,
                dropped_events: 0,
            }],
            stacks: vec![CustomProbeStackRow {
                probe_id: 0,
                tid: 42,
                tgid: 41,
                thread_name: "worker".into(),
                stack_text: "a;b".into(),
                count: 3,
                last_ts_ns: 9,
            }],
            histograms: vec![CustomProbeHistogramRow {
                probe_id: 0,
                arg_name: "seq".into(),
                arg_index: 0,
                bucket: 4,
                count: 3,
            }],
            latency: vec![CustomProbeLatencyRow {
                pair_id: 0,
                pair_name: "ring".into(),
                count: 2,
                total_ns: 10,
                max_ns: 7,
                histogram: vec![0, 2],
                orphan_ends: 1,
                overwrites: 0,
                dropped_events: 0,
            }],
            pair_threads: vec![CustomProbePairThreadRow {
                pair_id: 0,
                pair_name: "ring".into(),
                tid: 42,
                tgid: Some(41),
                thread_name: "worker".into(),
                count: 2,
                total_ns: 10,
                max_ns: 7,
            }],
            outliers: vec![CustomProbeOutlierRow {
                pair_id: 0,
                start_ts_ns: 1,
                end_ts_ns: 8,
                latency_ns: 7,
                key: 99,
                start_tid: 1,
                start_tgid: 1,
                end_tid: 2,
                end_tgid: 2,
                start_stack_text: Some("a".into()),
                end_stack_text: Some("b".into()),
            }],
        };
        insert_custom_probe_rows(&mut conn, "s1", &rows).unwrap();
        assert_eq!(load_custom_probes(&conn, "s1").unwrap().len(), 1);
        assert_eq!(
            load_custom_probe_stacks(&conn, "s1", Some(0), 10)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            load_custom_probe_histograms(&conn, "s1", None)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            load_custom_probe_latency(&conn, "s1", None).unwrap()[0].max_ns,
            7
        );
        let threads = load_custom_probe_pair_threads(&conn, "s1", Some(0), 10).unwrap();
        assert_eq!(threads.len(), 1);
        assert_eq!(threads[0].tid, 42);
        assert_eq!(threads[0].tgid, Some(41));
        assert_eq!(threads[0].pair_name, "ring");
        assert_eq!(
            count_custom_probe_pair_threads(&conn, "s1", None).unwrap(),
            1
        );
        assert!(
            load_syscall_pair_threads(&conn, "s1", 10)
                .unwrap()
                .is_empty(),
            "non-syscall pairs must not leak into the syscall per-thread view"
        );
        assert_eq!(
            load_custom_probe_outliers(&conn, "s1", None, 10, 0).unwrap()[0].key,
            99
        );
    }
}
