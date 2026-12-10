//! Environment snapshot collector (SPEC.md Phase 0).
//!
//! The snapshot is captured once per session and stored verbatim in
//! `env_snapshot`.  Every JSON column is a canonical `serde_json` object; the
//! collector degrades to `null` for individual values that the kernel/cgroup
//! hierarchy does not expose, but it fails loudly when a hard prerequisite
//! (e.g. `jcmd`) is missing.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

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
    fn cgroup_v1_line_lookup() {
        let raw = "12:memory:/foo\n4:cpu,cpuacct:/bar\n0::/unified";
        let (controllers, path) = cgroup_v1_controller(raw, "cpu").unwrap();
        assert_eq!(controllers, "cpu,cpuacct");
        assert_eq!(path, "/bar");
        assert!(cgroup_v1_controller(raw, "pids").is_none());
    }
}
