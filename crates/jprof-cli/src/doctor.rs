//! `jprof doctor` — bare-metal readiness diagnostics.
//!
//! Every check reads real kernel/procfs/sysfs state or performs a bounded real
//! syscall/probe.  Nothing is inferred from a previous run and no value is
//! fabricated: an unavailable PMU or `perf c2c` mechanism is reported with the
//! concrete errno/reason returned by the kernel or `perf`.
//!
//! The module is deliberately independent of the daemon so it can run as the
//! unprivileged MCP user as well as root.  Some checks (capabilities, path
//! writability) then describe the *caller*, not a future systemd service; the
//! human output says so explicitly.

use std::env;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::Serialize;
use serde_json::{json, Value};

use jprof_common::pmu::PmuSession;
use jprof_common::{detect_c2c_availability, wall_iso8601_now};

/// Severity of one doctor check, ordered `Pass < Warn < Fail`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Warn,
    Fail,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Pass => "PASS",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
        }
    }
}

/// One diagnostic result.  `detail` is always concrete evidence.
#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub id: String,
    pub section: String,
    pub status: Status,
    pub detail: String,
}

impl Check {
    fn new(section: &str, id: &str, status: Status, detail: impl Into<String>) -> Self {
        Self {
            id: id.to_string(),
            section: section.to_string(),
            status,
            detail: detail.into(),
        }
    }
}

/// Options accepted by the `doctor` subcommand (also used by the smoke test).
#[derive(Debug, Clone, Default)]
pub struct DoctorOptions {
    pub socket: PathBuf,
    pub db: PathBuf,
    pub agent: Option<PathBuf>,
    pub java_home: Option<PathBuf>,
    pub java: Option<PathBuf>,
    pub jcmd: Option<PathBuf>,
}

/// Complete result of a doctor run.
#[derive(Debug, Clone)]
pub struct DoctorReport {
    pub overall: Status,
    pub checks: Vec<Check>,
    pub sections: Value,
}

impl DoctorReport {
    /// Conventional exit code: `0` for PASS/WARN, `1` for FAIL.
    pub fn exit_code(&self) -> i32 {
        if self.overall == Status::Fail {
            1
        } else {
            0
        }
    }

    pub fn counts(&self) -> (usize, usize, usize) {
        let mut pass = 0;
        let mut warn = 0;
        let mut fail = 0;
        for check in &self.checks {
            match check.status {
                Status::Pass => pass += 1,
                Status::Warn => warn += 1,
                Status::Fail => fail += 1,
            }
        }
        (pass, warn, fail)
    }

    pub fn to_json(&self) -> Value {
        let (pass, warn, fail) = self.counts();
        json!({
            "command": "doctor",
            "spec_version": 1,
            "generated_at": wall_iso8601_now(),
            "overall": self.overall.as_str(),
            "exit_code": self.exit_code(),
            "counts": {"pass": pass, "warn": warn, "fail": fail},
            "checks": self.checks,
            "sections": self.sections,
        })
    }
}

/// Capability numbers used by this project (from `<linux/capability.h>`).
const CAP_SYS_PTRACE: u32 = 19;
const CAP_SYS_ADMIN: u32 = 21;
const CAP_PERFMON: u32 = 38;
const CAP_BPF: u32 = 39;

struct RequiredCapability {
    name: &'static str,
    bit: u32,
    required: bool,
}

const CAPABILITIES: [RequiredCapability; 4] = [
    RequiredCapability {
        name: "CAP_BPF",
        bit: CAP_BPF,
        required: true,
    },
    RequiredCapability {
        name: "CAP_PERFMON",
        bit: CAP_PERFMON,
        required: true,
    },
    RequiredCapability {
        name: "CAP_SYS_PTRACE",
        bit: CAP_SYS_PTRACE,
        required: true,
    },
    RequiredCapability {
        name: "CAP_SYS_ADMIN",
        bit: CAP_SYS_ADMIN,
        required: false,
    },
];

/// Parse the `CapEff:` hexadecimal mask out of `/proc/self/status` content.
pub fn parse_effective_caps(status: &str) -> Option<u64> {
    for line in status.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("CapEff:") else {
            continue;
        };
        let hex = rest.trim();
        if hex.is_empty() {
            return None;
        }
        return u64::from_str_radix(hex, 16).ok();
    }
    None
}

/// Names of capabilities present in `caps`, in the canonical order.
pub fn present_capabilities(caps: u64) -> Vec<&'static str> {
    CAPABILITIES
        .iter()
        .filter(|cap| caps & (1u64 << cap.bit) != 0)
        .map(|cap| cap.name)
        .collect()
}

/// Required capabilities that are absent from `caps`.
pub fn missing_capabilities(caps: u64) -> Vec<&'static str> {
    CAPABILITIES
        .iter()
        .filter(|cap| cap.required && caps & (1u64 << cap.bit) == 0)
        .map(|cap| cap.name)
        .collect()
}

/// Optional capabilities that are absent from `caps`.
pub fn missing_optional_capabilities(caps: u64) -> Vec<&'static str> {
    CAPABILITIES
        .iter()
        .filter(|cap| !cap.required && caps & (1u64 << cap.bit) == 0)
        .map(|cap| cap.name)
        .collect()
}

/// Find the tracefs mount point in `/proc/mounts` content.
pub fn parse_tracefs_mount(mounts: &str) -> Option<PathBuf> {
    for line in mounts.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 3 && fields[2] == "tracefs" {
            return Some(PathBuf::from(fields[1]));
        }
    }
    None
}

/// First non-empty line of `java -version` output (stderr or stdout).
pub fn parse_version_line(output: &str) -> Option<String> {
    output
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_string)
}

fn read_trim(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|value| value.trim().to_string())
}

fn read_i32(path: &Path) -> Option<i32> {
    read_trim(path).and_then(|value| value.parse().ok())
}

fn tracepoint_id(tracefs: &Path, category: &str, name: &str) -> bool {
    tracefs
        .join("events")
        .join(category)
        .join(name)
        .join("id")
        .is_file()
}

fn tracepoint_detail(tracefs: &Path, category: &str, names: &[&str]) -> (bool, String) {
    let mut missing = Vec::new();
    for name in names {
        if !tracepoint_id(tracefs, category, name) {
            missing.push(*name);
        }
    }
    if missing.is_empty() {
        (
            true,
            format!(
                "{category}: {} present under {}",
                names.join(", "),
                tracefs.display()
            ),
        )
    } else {
        (
            false,
            format!(
                "{category}: missing {} under {}",
                missing.join(", "),
                tracefs.display()
            ),
        )
    }
}

/// Run every check and aggregate the result.  This never fails: individual
/// probes turn into FAIL/WARN checks with the underlying error text.
pub fn collect(options: &DoctorOptions) -> Result<DoctorReport> {
    let mut checks = Vec::new();
    let mut sections = serde_json::Map::new();

    // ---- kernel -----------------------------------------------------------
    let kernel_release = read_trim(Path::new("/proc/sys/kernel/osrelease"))
        .or_else(|| read_trim(Path::new("/proc/version")).map(|v| v.to_string()))
        .unwrap_or_else(|| "unknown".to_string());
    checks.push(Check::new(
        "kernel",
        "kernel.release",
        Status::Pass,
        kernel_release.clone(),
    ));

    let btf_path = Path::new("/sys/kernel/btf/vmlinux");
    let btf_ok = btf_path.is_file();
    checks.push(Check::new(
        "kernel",
        "kernel.btf",
        if btf_ok { Status::Pass } else { Status::Fail },
        if btf_ok {
            format!("{} is present", btf_path.display())
        } else {
            format!(
                "{} is missing; libbpf CO-RE skeletons cannot attach",
                btf_path.display()
            )
        },
    ));

    let mounts = fs::read_to_string("/proc/mounts").unwrap_or_default();
    let tracefs = parse_tracefs_mount(&mounts);
    let tracefs_fallback = Path::new("/sys/kernel/debug/tracing");
    let (tracefs_path, tracefs_status, tracefs_detail) = match &tracefs {
        Some(path) => (
            Some(path.clone()),
            Status::Pass,
            format!("tracefs mounted at {}", path.display()),
        ),
        None if tracefs_fallback.join("events").is_dir() => (
            Some(tracefs_fallback.to_path_buf()),
            Status::Warn,
            "tracefs not mounted; using debugfs /sys/kernel/debug/tracing fallback".to_string(),
        ),
        None => (
            None,
            Status::Fail,
            "tracefs is not mounted (checked /proc/mounts and /sys/kernel/debug/tracing)"
                .to_string(),
        ),
    };
    checks.push(Check::new(
        "kernel",
        "kernel.tracefs",
        tracefs_status,
        tracefs_detail.clone(),
    ));

    let mut tracepoints_json = json!({});
    if let Some(root) = &tracefs_path {
        let (sched_ok, sched_detail) = tracepoint_detail(
            root,
            "sched",
            &["sched_switch", "sched_wakeup", "sched_process_exit"],
        );
        checks.push(Check::new(
            "kernel",
            "tracepoints.sched",
            if sched_ok { Status::Pass } else { Status::Fail },
            sched_detail.clone(),
        ));

        let (uring_ok, uring_detail) = tracepoint_detail(
            root,
            "io_uring",
            &[
                "io_uring_submit_req",
                "io_uring_queue_async_work",
                "io_uring_complete",
            ],
        );
        checks.push(Check::new(
            "kernel",
            "tracepoints.io_uring",
            if uring_ok { Status::Pass } else { Status::Warn },
            uring_detail.clone(),
        ));

        let (block_ok, block_detail) =
            tracepoint_detail(root, "block", &["block_rq_issue", "block_rq_complete"]);
        checks.push(Check::new(
            "kernel",
            "tracepoints.block",
            if block_ok { Status::Pass } else { Status::Warn },
            block_detail.clone(),
        ));

        let (futex_ok, futex_detail) =
            tracepoint_detail(root, "syscalls", &["sys_enter_futex", "sys_exit_futex"]);
        checks.push(Check::new(
            "kernel",
            "tracepoints.futex",
            if futex_ok { Status::Pass } else { Status::Warn },
            futex_detail.clone(),
        ));

        tracepoints_json = json!({
            "root": root.display().to_string(),
            "sched": {"ok": sched_ok, "detail": sched_detail},
            "io_uring": {"ok": uring_ok, "detail": uring_detail},
            "block": {"ok": block_ok, "detail": block_detail},
            "futex": {"ok": futex_ok, "detail": futex_detail},
        });
    } else {
        checks.push(Check::new(
            "kernel",
            "tracepoints.sched",
            Status::Fail,
            "not checked: tracefs unavailable",
        ));
        checks.push(Check::new(
            "kernel",
            "tracepoints.io_uring",
            Status::Warn,
            "not checked: tracefs unavailable",
        ));
        checks.push(Check::new(
            "kernel",
            "tracepoints.block",
            Status::Warn,
            "not checked: tracefs unavailable",
        ));
        checks.push(Check::new(
            "kernel",
            "tracepoints.futex",
            Status::Warn,
            "not checked: tracefs unavailable",
        ));
    }

    // ---- capabilities -----------------------------------------------------
    let status_text = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let effective_caps = parse_effective_caps(&status_text);
    let is_root = unsafe { libc::geteuid() } == 0;
    let (caps_status, caps_detail, caps_json) = match effective_caps {
        Some(caps) => {
            let missing = missing_capabilities(caps);
            let missing_optional = missing_optional_capabilities(caps);
            let optional_note = if missing_optional.is_empty() {
                String::new()
            } else {
                format!("; optional missing: {}", missing_optional.join(", "))
            };
            let detail = if missing.is_empty() {
                format!(
                    "CapEff=0x{caps:016x}; {} present{optional_note} (root={is_root})",
                    present_capabilities(caps).join(", ")
                )
            } else {
                format!(
                    "CapEff=0x{caps:016x}; missing required: {}{optional_note} (root={is_root})",
                    missing.join(", ")
                )
            };
            (
                if missing.is_empty() {
                    Status::Pass
                } else {
                    Status::Fail
                },
                detail,
                json!({
                    "effective_hex": format!("0x{caps:016x}"),
                    "effective": caps,
                    "present": present_capabilities(caps),
                    "missing_required": missing,
                    "missing_optional": missing_optional,
                    "root": is_root,
                    "source": "/proc/self/status:CapEff",
                }),
            )
        }
        None => (
            Status::Fail,
            "could not parse CapEff from /proc/self/status".to_string(),
            json!({
                "effective_hex": Value::Null,
                "effective": Value::Null,
                "present": [],
                "missing_required": ["CAP_BPF", "CAP_PERFMON", "CAP_SYS_PTRACE"],
                "missing_optional": ["CAP_SYS_ADMIN"],
                "root": is_root,
                "source": "/proc/self/status:CapEff",
            }),
        ),
    };
    checks.push(Check::new(
        "capabilities",
        "capabilities.required",
        caps_status,
        caps_detail,
    ));

    // ---- sysctls ----------------------------------------------------------
    let io_uring_disabled = read_i32(Path::new("/proc/sys/kernel/io_uring_disabled"));
    let unprivileged_bpf_disabled =
        read_i32(Path::new("/proc/sys/kernel/unprivileged_bpf_disabled"));
    let perf_event_paranoid = read_i32(Path::new("/proc/sys/kernel/perf_event_paranoid"));

    let (io_uring_status, io_uring_detail) = match io_uring_disabled {
        Some(0) => (
            Status::Pass,
            "kernel.io_uring_disabled=0 (enabled)".to_string(),
        ),
        Some(1) => (
            Status::Warn,
            "kernel.io_uring_disabled=1 (new rings restricted to CAP_SYS_ADMIN)".to_string(),
        ),
        Some(value) => (
            Status::Fail,
            format!("kernel.io_uring_disabled={value} (io_uring setup disabled)"),
        ),
        None => (
            Status::Warn,
            "/proc/sys/kernel/io_uring_disabled is not exposed by this kernel".to_string(),
        ),
    };
    checks.push(Check::new(
        "kernel",
        "sysctl.io_uring_disabled",
        io_uring_status,
        io_uring_detail,
    ));

    let has_bpf = effective_caps
        .map(|caps| caps & (1u64 << CAP_BPF) != 0)
        .unwrap_or(false);
    let (bpf_status, bpf_detail) = match unprivileged_bpf_disabled {
        Some(0) => (
            Status::Pass,
            "kernel.unprivileged_bpf_disabled=0 (BPF unrestricted)".to_string(),
        ),
        Some(1) if has_bpf => (
            Status::Pass,
            "kernel.unprivileged_bpf_disabled=1 and CAP_BPF is effective; daemon can load BPF"
                .to_string(),
        ),
        Some(1) => (
            Status::Warn,
            "kernel.unprivileged_bpf_disabled=1 (BPF requires CAP_BPF); daemon needs CAP_BPF"
                .to_string(),
        ),
        Some(2) if has_bpf => (
            Status::Pass,
            "kernel.unprivileged_bpf_disabled=2 and CAP_BPF is effective; daemon can load BPF"
                .to_string(),
        ),
        Some(value) => (
            Status::Fail,
            format!(
                "kernel.unprivileged_bpf_disabled={value} and the caller has no CAP_BPF; \
                 BPF_PROG_LOAD will fail"
            ),
        ),
        None => (
            Status::Warn,
            "/proc/sys/kernel/unprivileged_bpf_disabled is not exposed by this kernel".to_string(),
        ),
    };
    checks.push(Check::new(
        "kernel",
        "sysctl.unprivileged_bpf_disabled",
        bpf_status,
        bpf_detail,
    ));

    let has_perfmon = effective_caps
        .map(|caps| caps & (1u64 << CAP_PERFMON) != 0)
        .unwrap_or(false);
    let (paranoid_status, paranoid_detail) = match perf_event_paranoid {
        Some(value) if has_perfmon => (
            Status::Pass,
            format!("kernel.perf_event_paranoid={value} and CAP_PERFMON is effective"),
        ),
        Some(value) if value <= 1 => (
            Status::Pass,
            format!("kernel.perf_event_paranoid={value} (unprivileged perf allowed)"),
        ),
        Some(value) => (
            Status::Fail,
            format!(
                "kernel.perf_event_paranoid={value} blocks unprivileged perf and the caller has \
                 no CAP_PERFMON; set it to <=1 or grant CAP_PERFMON"
            ),
        ),
        None => (
            Status::Warn,
            "/proc/sys/kernel/perf_event_paranoid is not exposed".to_string(),
        ),
    };
    checks.push(Check::new(
        "kernel",
        "sysctl.perf_event_paranoid",
        paranoid_status,
        paranoid_detail,
    ));

    sections.insert(
        "kernel".into(),
        json!({
            "release": kernel_release,
            "btf": {"path": btf_path.display().to_string(), "present": btf_ok},
            "tracefs": {
                "mount": tracefs_path.as_ref().map(|p| p.display().to_string()),
                "mounted": tracefs.is_some(),
                "detail": tracefs_detail,
            },
            "tracepoints": tracepoints_json,
            "sysctls": {
                "io_uring_disabled": io_uring_disabled,
                "unprivileged_bpf_disabled": unprivileged_bpf_disabled,
                "perf_event_paranoid": perf_event_paranoid,
            },
        }),
    );
    sections.insert("capabilities".into(), caps_json);

    // ---- CPU / PMU / c2c --------------------------------------------------
    // The probe targets this very process with the existing real
    // perf_event_open-based PMU session, then immediately disables/closes it.
    let probe_pid = std::process::id();
    let pmu_probe = PmuSession::start(&[probe_pid]);
    std::thread::sleep(Duration::from_millis(200));
    let pmu_capture = pmu_probe.finish();
    let pmu_json = pmu_capture.to_json();
    let vendor = pmu_capture.availability.vendor.clone();
    let virtualization = pmu_capture.availability.virtualization.clone();
    let cpu_model = read_cpu_model().unwrap_or_else(|| "unknown".to_string());
    let online_cpus = read_trim(Path::new("/sys/devices/system/cpu/online"))
        .unwrap_or_else(|| "unknown".to_string());

    checks.push(Check::new(
        "cpu",
        "cpu.vendor",
        Status::Pass,
        format!("vendor={vendor} model={cpu_model} virtualization={virtualization} online_cpus={online_cpus}"),
    ));
    checks.push(Check::new(
        "cpu",
        "cpu.pmu",
        if pmu_capture.availability.available {
            Status::Pass
        } else {
            Status::Warn
        },
        format!(
            "available={} ipc={:?} reason={}",
            pmu_capture.availability.available,
            pmu_capture.ipc(),
            pmu_capture.availability.reason
        ),
    ));

    let c2c_availability = detect_c2c_availability();
    checks.push(Check::new(
        "cpu",
        "cpu.c2c",
        if c2c_availability.available {
            Status::Pass
        } else {
            Status::Warn
        },
        format!(
            "available={} events={:?} reason={}",
            c2c_availability.available, c2c_availability.events, c2c_availability.reason
        ),
    ));

    sections.insert(
        "cpu".into(),
        json!({
            "vendor": vendor,
            "model_name": cpu_model,
            "virtualization": virtualization,
            "online_cpus": online_cpus,
            "pmu": pmu_json,
            "c2c": c2c_availability.to_json(),
        }),
    );

    // ---- JVM --------------------------------------------------------------
    let java_home = options
        .java_home
        .clone()
        .or_else(|| env::var_os("JAVA_HOME").map(PathBuf::from));
    let java_home_exists = java_home.as_ref().map(|path| path.is_dir());
    let (java_home_status, java_home_detail) = match (&java_home, java_home_exists) {
        (Some(path), Some(true)) => (Status::Pass, format!("JAVA_HOME={}", path.display())),
        (Some(path), _) => (
            Status::Warn,
            format!("JAVA_HOME={} does not exist", path.display()),
        ),
        (None, _) => (
            Status::Warn,
            "JAVA_HOME is not set; falling back to java/jcmd on PATH".to_string(),
        ),
    };
    checks.push(Check::new(
        "jvm",
        "jvm.java_home",
        java_home_status,
        java_home_detail,
    ));

    let java = options
        .java
        .clone()
        .or_else(|| {
            java_home
                .as_ref()
                .map(|home| home.join("bin/java"))
                .filter(|p| p.is_file())
        })
        .or_else(|| find_on_path("java"));
    let (java_version, java_status, java_detail) = match &java {
        Some(path) => match run_version(path, &["-version"]) {
            Ok(version) => (
                Some(version.clone()),
                Status::Pass,
                format!("{} -> {}", path.display(), version),
            ),
            Err(err) => (
                None,
                Status::Fail,
                format!("{} could not run: {err}", path.display()),
            ),
        },
        None => (
            None,
            Status::Fail,
            "java not found via --java, JAVA_HOME/bin/java or PATH".to_string(),
        ),
    };
    checks.push(Check::new("jvm", "jvm.java", java_status, java_detail));

    let jcmd = options
        .jcmd
        .clone()
        .or_else(|| {
            env::var_os("JPROF_JCMD")
                .map(PathBuf::from)
                .filter(|p| p.is_file())
        })
        .or_else(|| {
            java_home
                .as_ref()
                .map(|home| home.join("bin/jcmd"))
                .filter(|p| p.is_file())
        })
        .or_else(|| find_on_path("jcmd"));
    // `jcmd` has no `-version` flag (it treats it as a pid), so probe it with
    // `-h` and pair it with the JDK's own `release` file for a version.
    let (jcmd_version, jcmd_help, jcmd_path_json) = match &jcmd {
        Some(path) => {
            let help = run_help(path).ok();
            let release_version = java_home
                .as_ref()
                .and_then(|home| read_java_release_version(home));
            let version = release_version
                .map(|value| format!("{value} (from JAVA_HOME/release)"))
                .or_else(|| {
                    help.as_ref()
                        .map(|_| "jcmd -h OK (no standalone version flag)".to_string())
                });
            let detail = match (&version, &help) {
                (Some(version), Some(_)) => {
                    format!("{} -> {version}", path.display())
                }
                _ => format!("{} found but `jcmd -h` failed", path.display()),
            };
            checks.push(Check::new(
                "jvm",
                "jvm.jcmd",
                if help.is_some() {
                    Status::Pass
                } else {
                    Status::Warn
                },
                detail,
            ));
            (version, help, json!(path.display().to_string()))
        }
        None => {
            checks.push(Check::new(
                "jvm",
                "jvm.jcmd",
                Status::Warn,
                "jcmd not found (JFR sidecar and `jprof env` need it; set JPROF_JCMD/JAVA_HOME)"
                    .to_string(),
            ));
            (None, None, Value::Null)
        }
    };

    let jvmti_headers = java_home.as_ref().map(|home| {
        let include = home.join("include");
        json!({
            "jvmti_h": include.join("jvmti.h").display().to_string(),
            "jvmti_md_h": include.join("linux").join("jvmti_md.h").display().to_string(),
            "jvmti_h_present": include.join("jvmti.h").is_file(),
            "jvmti_md_h_present": include.join("linux").join("jvmti_md.h").is_file(),
        })
    });
    let headers_ok = jvmti_headers
        .as_ref()
        .and_then(|value| value.get("jvmti_h_present"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
        && jvmti_headers
            .as_ref()
            .and_then(|value| value.get("jvmti_md_h_present"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let headers_status = if headers_ok {
        Status::Pass
    } else {
        Status::Warn
    };
    let headers_detail = match (&java_home, headers_ok) {
        (Some(home), true) => format!("JVMTI headers found under {}", home.join("include").display()),
        (Some(home), false) => format!(
            "JVMTI headers missing under {} (install a JDK to rebuild the agent; a prebuilt .so still works)",
            home.join("include").display()
        ),
        (None, _) => "JVMTI headers cannot be checked without JAVA_HOME".to_string(),
    };
    checks.push(Check::new(
        "jvm",
        "jvm.jvmti_headers",
        headers_status,
        headers_detail,
    ));

    let (agent, agent_candidates) = resolve_agent(options.agent.as_deref());
    let (agent_status, agent_detail) = match &agent {
        Some(path) => (Status::Pass, format!("agent {}", path.display())),
        None => (
            Status::Fail,
            format!(
                "libjprof_agent.so not found; pass --agent PATH or set JPROF_AGENT. Tried: {}",
                agent_candidates
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ),
    };
    checks.push(Check::new("jvm", "jvm.agent", agent_status, agent_detail));

    sections.insert(
        "jvm".into(),
        json!({
            "java_home": java_home.as_ref().map(|p| p.display().to_string()),
            "java_home_exists": java_home_exists,
            "java": java.as_ref().map(|p| p.display().to_string()),
            "java_version": java_version,
            "jcmd": jcmd_path_json,
            "jcmd_version": jcmd_version,
            "jcmd_help": jcmd_help,
            "jvmti_headers": jvmti_headers,
            "agent": agent.as_ref().map(|p| p.display().to_string()),
            "agent_candidates": agent_candidates
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>(),
        }),
    );

    // ---- io_uring_setup syscall ------------------------------------------
    let io_uring_probe = probe_io_uring_setup();
    checks.push(Check::new(
        "io_uring",
        "io_uring.setup",
        io_uring_probe.0,
        io_uring_probe.1.clone(),
    ));
    sections.insert(
        "io_uring".into(),
        json!({
            "setup": {
                "ok": io_uring_probe.0 == Status::Pass,
                "detail": io_uring_probe.1,
                "errno": io_uring_probe.2,
            }
        }),
    );

    // ---- writable paths ---------------------------------------------------
    let socket_check = classify_socket_path(&options.socket);
    checks.push(Check::new(
        "paths",
        "paths.socket",
        socket_check.0,
        socket_check.1.clone(),
    ));
    let db_check = classify_db_path(&options.db);
    checks.push(Check::new(
        "paths",
        "paths.db",
        db_check.0,
        db_check.1.clone(),
    ));
    sections.insert(
        "paths".into(),
        json!({
            "socket": {
                "path": options.socket.display().to_string(),
                "status": socket_check.0.as_str(),
                "detail": socket_check.1,
            },
            "db": {
                "path": options.db.display().to_string(),
                "status": db_check.0.as_str(),
                "detail": db_check.1,
            },
            "note": "paths are checked as the current user (euid), not as the future systemd user",
        }),
    );

    let overall = checks
        .iter()
        .map(|check| check.status)
        .max()
        .unwrap_or(Status::Pass);

    Ok(DoctorReport {
        overall,
        checks,
        sections: Value::Object(sections),
    })
}

fn read_cpu_model() -> Option<String> {
    let cpuinfo = fs::read_to_string("/proc/cpuinfo").ok()?;
    for line in cpuinfo.lines() {
        if let Some((key, value)) = line.split_once(':') {
            if key.trim() == "model name" {
                return Some(value.trim().to_string());
            }
        }
    }
    None
}

fn run_help(program: &Path) -> Result<String> {
    let output = Command::new(program)
        .arg("-h")
        .output()
        .with_context(|| format!("running {} -h", program.display()))?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let combined = if stdout.trim().is_empty() {
        stderr.to_string()
    } else {
        format!("{stdout}\n{stderr}")
    };
    if !output.status.success() {
        bail!(
            "{} -h exited with {}: {}",
            program.display(),
            output.status,
            parse_version_line(&combined).unwrap_or_else(|| "<no output>".to_string())
        );
    }
    parse_version_line(&combined)
        .with_context(|| format!("{} -h produced no output", program.display()))
}

fn read_java_release_version(home: &Path) -> Option<String> {
    let release = fs::read_to_string(home.join("release")).ok()?;
    for line in release.lines() {
        if let Some(value) = line.strip_prefix("JAVA_VERSION=") {
            return Some(value.trim_matches('"').to_string());
        }
    }
    None
}

fn run_version(program: &Path, args: &[&str]) -> Result<String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("running {}", program.display()))?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let combined = if stderr.trim().is_empty() {
        stdout.to_string()
    } else {
        format!("{stderr}\n{stdout}")
    };
    parse_version_line(&combined)
        .with_context(|| format!("{} produced no version output", program.display()))
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    let paths = env::var_os("PATH")?;
    for dir in env::split_paths(&paths) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn resolve_agent(explicit: Option<&Path>) -> (Option<PathBuf>, Vec<PathBuf>) {
    let mut candidates = Vec::new();
    if let Some(path) = explicit {
        candidates.push(path.to_path_buf());
    }
    if let Some(path) = env::var_os("JPROF_AGENT") {
        candidates.push(PathBuf::from(path));
    }
    if let Ok(cwd) = env::current_dir() {
        candidates.push(cwd.join("agent-jvmti/build/libjprof_agent.so"));
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("libjprof_agent.so"));
            candidates.push(dir.join("../lib/jprof/libjprof_agent.so"));
        }
    }
    candidates.push(PathBuf::from("/usr/local/lib/jprof/libjprof_agent.so"));
    candidates.push(PathBuf::from("/usr/lib/jprof/libjprof_agent.so"));
    candidates.push(PathBuf::from("/opt/jprof/libjprof_agent.so"));

    let found = candidates.iter().find(|path| path.is_file()).cloned();
    (found, candidates)
}

fn probe_io_uring_setup() -> (Status, String, Option<i32>) {
    // `struct io_uring_params` is 120 bytes (30 x u32) on every Linux ABI.
    let mut params = [0u32; 30];
    let fd = unsafe {
        libc::syscall(
            libc::SYS_io_uring_setup,
            2u32,
            params.as_mut_ptr() as *mut libc::c_void,
        )
    } as i32;
    if fd >= 0 {
        unsafe {
            libc::close(fd);
        }
        return (
            Status::Pass,
            "io_uring_setup(entries=2) returned a ring fd and close(2) succeeded".to_string(),
            None,
        );
    }
    let err = io::Error::last_os_error();
    let errno = err.raw_os_error();
    let status = match errno {
        Some(libc::ENOSYS) => Status::Warn,
        Some(libc::EPERM) | Some(libc::EACCES) => Status::Warn,
        _ => Status::Warn,
    };
    (
        status,
        format!(
            "io_uring_setup(entries=2) failed: {err} (errno={errno:?}); \
             io_uring capture will be unavailable"
        ),
        errno,
    )
}

/// `(status, detail)` for a path whose parent must be writable.
fn classify_socket_path(path: &Path) -> (Status, String) {
    if path.exists() {
        let metadata = match fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(err) => {
                return (
                    Status::Fail,
                    format!("cannot stat existing socket path {}: {err}", path.display()),
                )
            }
        };
        if !metadata.file_type().is_socket() {
            return (
                Status::Warn,
                format!(
                    "{} exists but is not a Unix socket; the daemon will try to remove it",
                    path.display()
                ),
            );
        }
    }
    match writable_parent(path) {
        ParentWritability::Writable(dir) => (
            Status::Pass,
            format!("parent {} is writable by this user", dir.display()),
        ),
        ParentWritability::Creatable(dir) => (
            Status::Warn,
            format!(
                "parent {} is missing but ancestor {} is writable; the daemon can create it",
                path.parent().unwrap_or(Path::new(".")).display(),
                dir.display()
            ),
        ),
        ParentWritability::NotWritable(dir) => (
            Status::Fail,
            format!(
                "parent/ancestor {} is not writable by this user",
                dir.display()
            ),
        ),
    }
}

fn classify_db_path(path: &Path) -> (Status, String) {
    if path.exists() {
        match fs::OpenOptions::new().write(true).open(path) {
            Ok(_) => {}
            Err(err) => {
                return (
                    Status::Fail,
                    format!(
                        "existing database {} is not writable: {err}",
                        path.display()
                    ),
                )
            }
        }
    }
    match writable_parent(path) {
        ParentWritability::Writable(dir) => (
            Status::Pass,
            format!(
                "database path is writable (parent {})",
                dir.display()
            ),
        ),
        ParentWritability::Creatable(dir) => (
            Status::Warn,
            format!(
                "database parent {} is missing but ancestor {} is writable; the daemon can create it",
                path.parent().unwrap_or(Path::new(".")).display(),
                dir.display()
            ),
        ),
        ParentWritability::NotWritable(dir) => (
            Status::Fail,
            format!(
                "database parent/ancestor {} is not writable by this user",
                dir.display()
            ),
        ),
    }
}

enum ParentWritability {
    Writable(PathBuf),
    Creatable(PathBuf),
    NotWritable(PathBuf),
}

fn writable_parent(path: &Path) -> ParentWritability {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if parent.exists() {
        return if can_write(parent) {
            ParentWritability::Writable(parent.to_path_buf())
        } else {
            ParentWritability::NotWritable(parent.to_path_buf())
        };
    }
    let mut ancestor = parent;
    loop {
        match ancestor.parent() {
            Some(next) if !next.as_os_str().is_empty() => ancestor = next,
            _ => break,
        }
        if ancestor.exists() {
            return if can_write(ancestor) {
                ParentWritability::Creatable(ancestor.to_path_buf())
            } else {
                ParentWritability::NotWritable(ancestor.to_path_buf())
            };
        }
    }
    ParentWritability::NotWritable(parent.to_path_buf())
}

fn can_write(path: &Path) -> bool {
    let bytes = path.as_os_str().as_bytes();
    let Ok(cpath) = std::ffi::CString::new(bytes) else {
        return false;
    };
    unsafe { libc::access(cpath.as_ptr(), libc::W_OK | libc::X_OK) == 0 }
}

/// Render the human PASS/WARN/FAIL report.  The final line is always
/// `DOCTOR: <STATUS>` so scripts can grep it without parsing prose.
pub fn format_human(report: &DoctorReport, socket: &Path, db: &Path) -> String {
    let mut out = String::new();
    out.push_str("jprof doctor — bare-metal readiness\n");
    out.push_str(&format!(
        "socket: {}   db: {}\n\n",
        socket.display(),
        db.display()
    ));
    let mut sections: Vec<&str> = Vec::new();
    for check in &report.checks {
        if !sections.contains(&check.section.as_str()) {
            sections.push(check.section.as_str());
        }
    }
    for section in sections {
        out.push_str(&format!("== {section} ==\n"));
        for check in report
            .checks
            .iter()
            .filter(|check| check.section == section)
        {
            out.push_str(&format!(
                "[{}] {}: {}\n",
                check.status.as_str(),
                check.id,
                check.detail
            ));
        }
    }
    let (pass, warn, fail) = report.counts();
    out.push('\n');
    out.push_str(&format!(
        "summary: {pass} pass, {warn} warn, {fail} fail — capability/path checks describe the \
         current user (euid), not the future systemd user\n"
    ));
    out.push_str(&format!("DOCTOR: {}\n", report.overall.as_str()));
    out
}

/// Print the human PASS/WARN/FAIL report.
pub fn print_human(report: &DoctorReport, socket: &Path, db: &Path) {
    print!("{}", format_human(report, socket, db));
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str = "\
Name:\tjprof
Uid:\t1000\t1000\t1000\t1000
CapInh:\t0000000000000000
CapPrm:\t0000000000000000
CapEff:\t000001ffffffffff
CapBnd:\t000001ffffffffff
";

    #[test]
    fn parses_capeff_hex_and_lists_missing_caps() {
        let caps = parse_effective_caps(STATUS).expect("CapEff present");
        assert_eq!(caps, 0x1ff_ffff_ffff);
        assert!(missing_capabilities(caps).is_empty());
        assert!(missing_optional_capabilities(caps).is_empty());

        let none = parse_effective_caps("Name:\tx\nCapEff:\t0000000000000000\n").unwrap();
        assert_eq!(
            missing_capabilities(none),
            vec!["CAP_BPF", "CAP_PERFMON", "CAP_SYS_PTRACE"]
        );
        assert_eq!(missing_optional_capabilities(none), vec!["CAP_SYS_ADMIN"]);
        assert!(present_capabilities(none).is_empty());
    }

    #[test]
    fn missing_capeff_is_none_not_zero() {
        assert_eq!(parse_effective_caps("Name:\tjprof\n"), None);
        assert_eq!(parse_effective_caps("CapEff:\n"), None);
        assert_eq!(parse_effective_caps("CapEff:\tzzzz\n"), None);
    }

    #[test]
    fn parses_tracefs_mount_and_prefers_it_over_debugfs() {
        let mounts = "\
proc /proc proc rw 0 0
debugfs /sys/kernel/debug debugfs rw 0 0
tracefs /sys/kernel/tracing tracefs rw 0 0
";
        assert_eq!(
            parse_tracefs_mount(mounts),
            Some(PathBuf::from("/sys/kernel/tracing"))
        );
        assert_eq!(parse_tracefs_mount("proc /proc proc rw 0 0\n"), None);
    }

    #[test]
    fn version_parser_uses_first_non_empty_line() {
        assert_eq!(
            parse_version_line("\nopenjdk version \"25.0.2\" 2026-01-20\nOpenJDK Runtime\n"),
            Some("openjdk version \"25.0.2\" 2026-01-20".to_string())
        );
        assert_eq!(parse_version_line("\n \n"), None);
    }

    #[test]
    fn overall_status_is_the_max_severity() {
        let report = DoctorReport {
            overall: [Status::Pass, Status::Warn, Status::Fail]
                .into_iter()
                .max()
                .unwrap(),
            checks: vec![
                Check::new("a", "pass", Status::Pass, "ok"),
                Check::new("a", "warn", Status::Warn, "meh"),
                Check::new("a", "fail", Status::Fail, "bad"),
            ],
            sections: json!({}),
        };
        assert_eq!(report.overall, Status::Fail);
        assert_eq!(report.counts(), (1, 1, 1));
        assert_eq!(report.exit_code(), 1);
        let json = report.to_json();
        assert_eq!(json["overall"], "FAIL");
        assert_eq!(json["checks"][2]["status"], "fail");
    }

    #[test]
    fn writable_parent_accepts_an_existing_writable_directory_and_rejects_missing() {
        let dir = std::env::temp_dir().join(format!(
            "jprof-doctor-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let (status, _) = classify_socket_path(&dir.join("daemon.sock"));
        assert_eq!(status, Status::Pass);
        let (status, _) = classify_db_path(&dir.join("sessions.db"));
        assert_eq!(status, Status::Pass);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn agent_resolution_prefers_an_explicit_existing_path() {
        let dir = std::env::temp_dir().join(format!(
            "jprof-doctor-agent-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let agent = dir.join("libjprof_agent.so");
        fs::write(&agent, b"not a real agent").unwrap();
        let (found, candidates) = resolve_agent(Some(&agent));
        assert_eq!(found, Some(agent.clone()));
        assert_eq!(candidates.first(), Some(&agent));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn human_report_groups_sections_and_ends_with_the_doctor_line() {
        let report = DoctorReport {
            overall: Status::Warn,
            checks: vec![
                Check::new("kernel", "kernel.release", Status::Pass, "6.0"),
                Check::new("jvm", "jvm.agent", Status::Warn, "missing"),
                Check::new("kernel", "kernel.btf", Status::Pass, "present"),
            ],
            sections: json!({}),
        };
        let text = format_human(
            &report,
            Path::new("/run/jprof/daemon.sock"),
            Path::new("/tmp/s.db"),
        );
        assert!(text.contains("== kernel =="));
        assert!(text.contains("== jvm =="));
        assert_eq!(text.matches("== kernel ==").count(), 1);
        assert!(text.ends_with("DOCTOR: WARN\n"));
    }

    #[test]
    fn io_uring_setup_probe_is_a_real_syscall_call() {
        // The result is host-dependent; the probe must never panic and must
        // report a concrete errno or a real fd/close success.
        let (status, detail, errno) = probe_io_uring_setup();
        assert!(matches!(status, Status::Pass | Status::Warn));
        assert!(!detail.is_empty());
        if status == Status::Pass {
            assert_eq!(errno, None);
        } else {
            assert!(errno.is_some());
        }
    }
}
