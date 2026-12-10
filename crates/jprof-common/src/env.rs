//! Environment snapshot collector (SPEC.md Phase 0).
//!
//! The snapshot is captured once per session and stored verbatim in
//! `env_snapshot`.  Every JSON column is a canonical `serde_json` object; the
//! collector degrades to `null` for individual values that the kernel/cgroup
//! hierarchy does not expose, but it fails loudly when a hard prerequisite
//! (e.g. `jcmd`) is missing.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::clock::mono_now_ns;

/// A single environment snapshot row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvSnapshot {
    pub kernel_release: String,
    pub cpu_topology_json: String,
    pub block_devices_json: String,
    pub cgroup_limits_json: String,
    pub jvm_flags_text: String,
}

impl EnvSnapshot {
    /// Collect the environment of `pid` (which must be a live JVM).
    ///
    /// Hard dependency: `jcmd <pid> VM.flags`.  It is located via
    /// `$JPROF_JCMD`, then `$JAVA_HOME/bin/jcmd`, then `$PATH`.
    pub fn collect(pid: u32) -> Result<Self> {
        if pid == 0 {
            bail!("invalid pid 0");
        }
        if !Path::new(&format!("/proc/{pid}")).exists() {
            bail!("process {pid} does not exist (no /proc/{pid})");
        }

        let kernel_release = read_trim(&PathBuf::from("/proc/sys/kernel/osrelease"))
            .context("reading kernel release from /proc/sys/kernel/osrelease")?;
        let cpu_topology_json = collect_cpu_topology()?;
        let block_devices_json = collect_block_devices()?;
        let cgroup_limits_json = collect_cgroup_limits(pid)?;
        let jvm_flags_text = collect_jvm_flags(pid)?;

        Ok(Self {
            kernel_release,
            cpu_topology_json,
            block_devices_json,
            cgroup_limits_json,
            jvm_flags_text,
        })
    }

    /// Collect an environment snapshot for a target that may be a native
    /// (non-JVM) process, such as a C or DPDK/AF_XDP false-sharing harness.
    ///
    /// Identical to [`EnvSnapshot::collect`] except that a missing `jcmd` or a
    /// failed `jcmd <pid> VM.flags` is recorded as a diagnostic string instead
    /// of failing the whole capture.  The c2c-only session path uses this; a
    /// native target has no JVM flags to report, and that must not prevent the
    /// cache-line analysis from being persisted.
    pub fn collect_allow_non_jvm(pid: u32) -> Result<Self> {
        if pid == 0 {
            bail!("invalid pid 0");
        }
        if !Path::new(&format!("/proc/{pid}")).exists() {
            bail!("process {pid} does not exist (no /proc/{pid})");
        }

        let kernel_release = read_trim(&PathBuf::from("/proc/sys/kernel/osrelease"))
            .context("reading kernel release from /proc/sys/kernel/osrelease")?;
        let cpu_topology_json = collect_cpu_topology()?;
        let block_devices_json = collect_block_devices()?;
        let cgroup_limits_json = collect_cgroup_limits(pid)?;
        let jvm_flags_text = match collect_jvm_flags(pid) {
            Ok(flags) => flags,
            Err(err) => format!("<unavailable for native/non-JVM target: {err:#}>"),
        };

        Ok(Self {
            kernel_release,
            cpu_topology_json,
            block_devices_json,
            cgroup_limits_json,
            jvm_flags_text,
        })
    }
}

fn collect_cpu_topology() -> Result<String> {
    let online = read_trim(Path::new("/sys/devices/system/cpu/online"))
        .context("reading /sys/devices/system/cpu/online")?;
    let cpus =
        parse_cpu_list(&online).with_context(|| format!("parsing online CPU list {online:?}"))?;
    let model_name = cpu_model_name();

    let mut rows = Vec::with_capacity(cpus.len());
    for cpu in &cpus {
        let base = PathBuf::from(format!("/sys/devices/system/cpu/cpu{cpu}/topology"));
        rows.push(json!({
            "cpu": cpu,
            "core_id": read_u64(base.join("core_id")),
            "package_id": read_u64(base.join("physical_package_id")),
            "die_id": read_u64(base.join("die_id")),
            "core_cpus_list": read_trim_opt(base.join("core_cpus_list")),
        }));
    }

    let topology = json!({
        "online_cpus": online,
        "logical_cpus": cpus.len(),
        "model_name": model_name,
        "cpus": rows,
    });
    Ok(topology.to_string())
}

fn cpu_model_name() -> Option<String> {
    let text = fs::read_to_string("/proc/cpuinfo").ok()?;
    for key in ["model name", "Hardware", "cpu model"] {
        if let Some(line) = text.lines().find(|l| l.starts_with(key)) {
            if let Some((_, value)) = line.split_once(':') {
                let value = value.trim();
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
    }
    None
}

fn collect_block_devices() -> Result<String> {
    let entries = fs::read_dir("/sys/block").context("reading /sys/block")?;
    let mut devices = Vec::new();
    for entry in entries {
        let entry = entry.context("iterating /sys/block")?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let dev = entry.path();
        let queue = dev.join("queue");
        devices.push(json!({
            "name": name,
            "size_sectors": read_u64(dev.join("size")),
            "model": read_trim_opt(dev.join("device/model")),
            "rotational": read_u64(queue.join("rotational")).map(|v| v != 0),
            "scheduler": read_trim_opt(queue.join("scheduler")),
            "nr_requests": read_u64(queue.join("nr_requests")),
            "read_ahead_kb": read_u64(queue.join("read_ahead_kb")),
            "logical_block_size": read_u64(queue.join("logical_block_size")),
            "physical_block_size": read_u64(queue.join("physical_block_size")),
            "optimal_io_size": read_u64(queue.join("optimal_io_size")),
            "write_cache": read_trim_opt(queue.join("write_cache")),
            "discard_max_bytes": read_u64(queue.join("discard_max_bytes")),
        }));
    }
    devices.sort_by(|a, b| {
        a.get("name")
            .and_then(Value::as_str)
            .cmp(&b.get("name").and_then(Value::as_str))
    });
    Ok(Value::Array(devices).to_string())
}

fn collect_cgroup_limits(pid: u32) -> Result<String> {
    let raw = fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .with_context(|| format!("reading /proc/{pid}/cgroup"))?;
    let mut obj = Map::new();
    obj.insert("raw".to_string(), json!(raw.trim()));

    if let Some(path) = raw.lines().find_map(|line| line.strip_prefix("0::")) {
        // cgroup v2 unified hierarchy.
        obj.insert("version".to_string(), json!(2));
        obj.insert("path".to_string(), json!(path));
        let dir = Path::new("/sys/fs/cgroup").join(path.trim_start_matches('/'));
        let cpu_max_raw = read_trim_opt(dir.join("cpu.max"));
        obj.insert("cpu_max".to_string(), parse_cpu_max(cpu_max_raw.as_deref()));
        obj.insert(
            "cpu_weight".to_string(),
            read_trim_opt(dir.join("cpu.weight"))
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        obj.insert(
            "memory_max".to_string(),
            read_trim_opt(dir.join("memory.max"))
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        obj.insert(
            "memory_high".to_string(),
            read_trim_opt(dir.join("memory.high"))
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        obj.insert(
            "memory_current".to_string(),
            read_trim_opt(dir.join("memory.current"))
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
    } else {
        // cgroup v1 fallback: resolve the cpu and memory controller mount
        // points from /proc/<pid>/cgroup controller lists.
        obj.insert("version".to_string(), json!(1));
        if let Some((controllers, path)) = cgroup_v1_controller(&raw, "cpu") {
            obj.insert("version".to_string(), json!(1));
            obj.insert("cpu_controllers".to_string(), json!(controllers));
            let dir = Path::new("/sys/fs/cgroup/cpu").join(path.trim_start_matches('/'));
            obj.insert(
                "cpu_max".to_string(),
                json!({
                    "quota_us": read_i64(dir.join("cpu.cfs_quota_us")),
                    "period_us": read_i64(dir.join("cpu.cfs_period_us")),
                }),
            );
            obj.insert(
                "cpu_shares".to_string(),
                read_i64(dir.join("cpu.shares"))
                    .map(Value::from)
                    .unwrap_or(Value::Null),
            );
        }
        if let Some((_controllers, path)) = cgroup_v1_controller(&raw, "memory") {
            let dir = Path::new("/sys/fs/cgroup/memory").join(path.trim_start_matches('/'));
            obj.insert(
                "memory_max".to_string(),
                read_trim_opt(dir.join("memory.limit_in_bytes"))
                    .map(Value::String)
                    .unwrap_or(Value::Null),
            );
        }
    }

    Ok(Value::Object(obj).to_string())
}

fn cgroup_v1_controller<'a>(raw: &'a str, wanted: &str) -> Option<(String, &'a str)> {
    for line in raw.lines() {
        let mut parts = line.splitn(3, ':');
        let _hierarchy = parts.next()?;
        let controllers = parts.next()?;
        let path = parts.next()?;
        if controllers.split(',').any(|c| c == wanted) {
            return Some((controllers.to_string(), path));
        }
    }
    None
}

fn parse_cpu_max(raw: Option<&str>) -> Value {
    let Some(raw) = raw else {
        return Value::Null;
    };
    let mut fields = raw.split_whitespace();
    let quota = fields.next().unwrap_or("max");
    let period = fields.next().and_then(|p| p.parse::<i64>().ok());
    let quota_us = if quota == "max" {
        None
    } else {
        quota.parse::<i64>().ok()
    };
    json!({
        "raw": raw,
        "quota_us": quota_us,
        "period_us": period,
    })
}

/// Locate and run `jcmd <pid> VM.flags`, returning its trimmed stdout.
pub fn collect_jvm_flags(pid: u32) -> Result<String> {
    let jcmd = find_jcmd()?;
    let output = Command::new(&jcmd)
        .arg(pid.to_string())
        .arg("VM.flags")
        .output()
        .with_context(|| format!("running {} {pid} VM.flags", jcmd.display()))?;
    if !output.status.success() {
        bail!(
            "`{} {pid} VM.flags` failed ({}): {}",
            jcmd.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() {
        bail!("`{} {pid} VM.flags` produced no output", jcmd.display());
    }
    Ok(text)
}

fn find_jcmd() -> Result<PathBuf> {
    if let Some(path) = env::var_os("JPROF_JCMD") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Ok(path);
        }
        bail!(
            "JPROF_JCMD points to {}, which is not a file",
            path.display()
        );
    }
    if let Some(home) = env::var_os("JAVA_HOME") {
        let path = PathBuf::from(home).join("bin/jcmd");
        if path.is_file() {
            return Ok(path);
        }
    }
    if let Some(paths) = env::var_os("PATH") {
        for dir in env::split_paths(&paths) {
            let candidate = dir.join("jcmd");
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    bail!(
        "jcmd not found: install a JDK 21+ and set JAVA_HOME, or set JPROF_JCMD to the jcmd binary"
    )
}

fn read_trim(path: &Path) -> Result<String> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    Ok(text.trim().to_string())
}

fn read_trim_opt(path: impl AsRef<Path>) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn read_u64(path: impl AsRef<Path>) -> Option<u64> {
    read_trim_opt(path)?.parse().ok()
}

fn read_i64(path: impl AsRef<Path>) -> Option<i64> {
    read_trim_opt(path)?.parse().ok()
}

/// Hardware/clock hygiene snapshot captured at the start of a capture window.
///
/// This is deliberately separate from [`EnvSnapshot`]: it is cheap to collect,
/// must be sampled *before* the BPF window starts, and is additive metadata
/// rather than a hard prerequisite.  Every unavailable value is `None` together
/// with a concrete `*_reason`; nothing is zero-filled or guessed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareSnapshot {
    pub captured_mono_ns: i64,
    /// `/sys/devices/system/clocksource/clocksource0/current_clocksource`.
    pub clocksource: Option<String>,
    pub clocksource_reason: Option<String>,
    pub online_cpus: Vec<u32>,
    /// Per-CPU `scaling_governor`; `None` means the cpufreq file was absent.
    pub cpu_governors: BTreeMap<u32, Option<String>>,
    pub governor_reason: Option<String>,
    /// CPU affinity masks keyed `pid:<pid>` and `tid:<tid>`.
    pub affinity: BTreeMap<String, Vec<u32>>,
    pub affinity_reason: Option<String>,
    /// NUMA node id per CPU (from `/sys/devices/system/node/node*/cpulist`).
    pub numa_nodes: BTreeMap<u32, Option<u32>>,
    pub numa_reason: Option<String>,
}

impl HardwareSnapshot {
    /// Snapshot the host clocksource/governors plus the affinity and NUMA
    /// placement of every target process and thread.
    ///
    /// Collection never fails: an unreadable sysfs/procfs entry becomes a
    /// missing value with a reason so the session still records that the guard
    /// rail could not be evaluated.
    pub fn collect(pids: &[u32], tids: &[u32]) -> Self {
        let mut snapshot = Self {
            captured_mono_ns: mono_now_ns(),
            ..Self::default()
        };

        match read_trim(Path::new(
            "/sys/devices/system/clocksource/clocksource0/current_clocksource",
        )) {
            Ok(value) => snapshot.clocksource = Some(value),
            Err(err) => {
                snapshot.clocksource_reason =
                    Some(format!("reading current_clocksource failed: {err:#}"))
            }
        }

        snapshot.online_cpus = read_trim(Path::new("/sys/devices/system/cpu/online"))
            .ok()
            .and_then(|list| parse_cpu_list(&list).ok())
            .unwrap_or_default();

        let mut missing_governors = Vec::new();
        for cpu in &snapshot.online_cpus {
            let path = format!("/sys/devices/system/cpu/cpu{cpu}/cpufreq/scaling_governor");
            match read_trim(Path::new(&path)) {
                Ok(value) => {
                    snapshot.cpu_governors.insert(*cpu, Some(value));
                }
                Err(_) => {
                    snapshot.cpu_governors.insert(*cpu, None);
                    missing_governors.push(*cpu);
                }
            }
        }
        if !snapshot.cpu_governors.is_empty()
            && missing_governors.len() == snapshot.cpu_governors.len()
        {
            snapshot.governor_reason = Some(format!(
                "scaling_governor is unavailable for every online CPU ({})",
                summarize_cpus(&missing_governors)
            ));
        } else if !missing_governors.is_empty() {
            snapshot.governor_reason = Some(format!(
                "scaling_governor is unavailable for CPU(s) {}",
                summarize_cpus(&missing_governors)
            ));
        }

        let mut failed_affinity = Vec::new();
        for pid in pids {
            match read_affinity(*pid) {
                Ok(cpus) => {
                    snapshot.affinity.insert(format!("pid:{pid}"), cpus);
                }
                Err(err) => failed_affinity.push(format!("pid {pid}: {err}")),
            }
        }
        for tid in tids {
            if pids.contains(tid) {
                continue;
            }
            match read_affinity(*tid) {
                Ok(cpus) => {
                    snapshot.affinity.insert(format!("tid:{tid}"), cpus);
                }
                Err(err) => failed_affinity.push(format!("tid {tid}: {err}")),
            }
        }
        if !failed_affinity.is_empty() {
            snapshot.affinity_reason = Some(format!(
                "sched_getaffinity failed for {}",
                failed_affinity.join(", ")
            ));
        }

        match collect_numa_nodes() {
            Ok(nodes) => snapshot.numa_nodes = nodes,
            Err(err) => snapshot.numa_reason = Some(format!("{err:#}")),
        }

        snapshot
    }

    /// NUMA nodes covered by each affinity mask, derived from `numa_nodes`.
    pub fn affinity_nodes(&self) -> BTreeMap<String, Vec<u32>> {
        let mut result = BTreeMap::new();
        for (key, cpus) in &self.affinity {
            let mut nodes: Vec<u32> = cpus
                .iter()
                .filter_map(|cpu| self.numa_nodes.get(cpu).copied().flatten())
                .collect();
            nodes.sort_unstable();
            nodes.dedup();
            result.insert(key.clone(), nodes);
        }
        result
    }

    /// CPUs that actually took part in this session: the union of every
    /// recorded affinity mask, falling back to the online CPU set.
    pub fn active_cpus(&self) -> Vec<u32> {
        let mut cpus: Vec<u32> = self.affinity.values().flatten().copied().collect();
        if cpus.is_empty() {
            cpus = self.online_cpus.clone();
        }
        if cpus.is_empty() {
            cpus = self.cpu_governors.keys().copied().collect();
        }
        cpus.sort_unstable();
        cpus.dedup();
        cpus
    }

    /// Stable JSON shape stored under `session_metadata.hardware`.
    pub fn to_json(&self) -> Value {
        json!({
            "captured_mono_ns": self.captured_mono_ns,
            "clocksource": self.clocksource,
            "clocksource_reason": self.clocksource_reason,
            "online_cpus": self.online_cpus,
            "cpu_governors": self.cpu_governors,
            "governor_reason": self.governor_reason,
            "affinity": self.affinity,
            "affinity_nodes": self.affinity_nodes(),
            "affinity_reason": self.affinity_reason,
            "numa_nodes": self.numa_nodes,
            "numa_reason": self.numa_reason,
            "active_cpus": self.active_cpus(),
        })
    }
}

fn summarize_cpus(cpus: &[u32]) -> String {
    if cpus.len() <= 8 {
        cpus.iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",")
    } else {
        format!(
            "{} ({} CPUs)",
            cpus.iter()
                .take(8)
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(","),
            cpus.len()
        )
    }
}

/// Read a task's CPU affinity mask with `sched_getaffinity(2)`.
///
/// `libc::cpu_set_t` has private fields, so the mask is passed as a zeroed
/// byte buffer and decoded as little-endian 64-bit words.  The kernel fills at
/// most `size_of::<cpu_set_t>()` bytes; CPUs beyond that cannot be addressed by
/// the current libc ABI and are simply absent from the mask.
pub fn read_affinity(pid: u32) -> std::result::Result<Vec<u32>, String> {
    const MAX_WORDS: usize = 32;
    let mut words = [0u64; MAX_WORDS];
    let size = std::mem::size_of::<libc::cpu_set_t>();
    let ret = unsafe {
        libc::syscall(
            libc::SYS_sched_getaffinity,
            libc::pid_t::try_from(pid).map_err(|_| format!("invalid pid {pid}"))?,
            size,
            words.as_mut_ptr(),
        )
    };
    if ret < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let mut cpus = Vec::new();
    let addressable_bits = size * 8;
    for (word_index, word) in words.iter().enumerate() {
        for bit in 0..64 {
            if word & (1u64 << bit) != 0 {
                let cpu = (word_index * 64 + bit) as u32;
                if (cpu as usize) < addressable_bits {
                    cpus.push(cpu);
                }
            }
        }
    }
    Ok(cpus)
}

fn collect_numa_nodes() -> Result<BTreeMap<u32, Option<u32>>> {
    let entries =
        fs::read_dir("/sys/devices/system/node").context("reading /sys/devices/system/node")?;
    let mut nodes = BTreeMap::new();
    let mut found_node = false;
    for entry in entries {
        let entry = entry.context("iterating /sys/devices/system/node")?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(id) = name
            .strip_prefix("node")
            .and_then(|id| id.parse::<u32>().ok())
        else {
            continue;
        };
        found_node = true;
        // A memoryless node can omit cpulist; skip it rather than discarding
        // the nodes that are readable.
        let Some(cpulist) = read_trim_opt(entry.path().join("cpulist")) else {
            continue;
        };
        for cpu in parse_cpu_list(&cpulist)? {
            nodes.insert(cpu, Some(id));
        }
    }
    if !found_node {
        bail!("no NUMA node directories under /sys/devices/system/node");
    }
    Ok(nodes)
}

/// Expand a Linux CPU list such as `0-3,5,7-8` into sorted unique CPU ids.
pub fn parse_cpu_list(list: &str) -> Result<Vec<u32>> {
    let mut cpus = Vec::new();
    for part in list.trim().split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        match part.split_once('-') {
            Some((start, end)) => {
                let start: u32 = start
                    .parse()
                    .with_context(|| format!("invalid CPU range {part:?}"))?;
                let end: u32 = end
                    .parse()
                    .with_context(|| format!("invalid CPU range {part:?}"))?;
                if end < start {
                    bail!("invalid descending CPU range {part:?}");
                }
                cpus.extend(start..=end);
            }
            None => cpus.push(
                part.parse::<u32>()
                    .with_context(|| format!("invalid CPU id {part:?}"))?,
            ),
        }
    }
    cpus.sort_unstable();
    cpus.dedup();
    Ok(cpus)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_list_expands_ranges() {
        assert_eq!(
            parse_cpu_list("0-3,5,7-8\n").unwrap(),
            vec![0, 1, 2, 3, 5, 7, 8]
        );
    }

    #[test]
    fn cpu_list_rejects_garbage() {
        assert!(parse_cpu_list("0-3,x").is_err());
        assert!(parse_cpu_list("5-3").is_err());
    }

    #[test]
    fn cpu_max_parsing() {
        let unlimited = parse_cpu_max(Some("max 100000"));
        assert_eq!(unlimited["quota_us"], Value::Null);
        assert_eq!(unlimited["period_us"], json!(100000));
        let limited = parse_cpu_max(Some("20000 100000"));
        assert_eq!(limited["quota_us"], json!(20000));
        assert_eq!(parse_cpu_max(None), Value::Null);
    }

    #[test]
    fn hardware_snapshot_reports_affinity_and_reasons() {
        let pid = std::process::id();
        let cpus = read_affinity(pid).expect("sched_getaffinity for self");
        assert!(!cpus.is_empty(), "the current process must have a CPU mask");
        let snapshot = HardwareSnapshot::collect(&[pid], &[]);
        assert_eq!(
            snapshot.affinity.get(&format!("pid:{pid}")),
            Some(&cpus),
            "the pid mask must be recorded verbatim"
        );
        assert!(
            snapshot.clocksource.is_some() || snapshot.clocksource_reason.is_some(),
            "clocksource must be a value or a reason"
        );
        assert!(
            snapshot.numa_reason.is_some() || !snapshot.numa_nodes.is_empty(),
            "NUMA placement must be a value or a reason"
        );
        let json = snapshot.to_json();
        assert!(json["active_cpus"].is_array());
        // Missing governor entries are explicit nulls, never invented strings.
        for governor in snapshot.cpu_governors.values() {
            assert!(governor.as_deref().is_none_or(|g| !g.is_empty()));
        }
    }

    #[test]
    fn cgroup_v1_line_lookup() {
        let raw = "12:memory:/foo\n4:cpu,cpuacct:/bar\n0::/unified";
        let (controllers, path) = cgroup_v1_controller(raw, "cpu").unwrap();
        assert_eq!(controllers, "cpu,cpuacct");
        assert_eq!(path, "/bar");
        assert!(cgroup_v1_controller(raw, "pids").is_none());
    }
}
