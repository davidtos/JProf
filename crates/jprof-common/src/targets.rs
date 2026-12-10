//! Target process set helpers shared by the CLI and the daemon.
//!
//! A capture can target up to [`MAX_TARGET_PIDS`] processes at once (both sides
//! of an IPC channel, for example).  The CLI accepts repeated `--pid`, a
//! comma-separated `--pids`, and `--pgid`; the daemon accepts `pid`, `pids` and
//! `pgid`.  Process-group expansion happens here, at configure time, against
//! `/proc/<pid>/stat`.

use std::collections::HashSet;
use std::path::Path;

use anyhow::{bail, Context, Result};

/// Maximum number of target processes in one capture window.
///
/// Mirrors `JPROF_MAX_TARGET_TGIDS` in `crates/jprof-bpf/src/bpf/config.h`.
pub const MAX_TARGET_PIDS: usize = 16;

/// Parse the process-group id (field 5) from a `/proc/<pid>/stat` line.
///
/// The comm field is parenthesized and may itself contain spaces or
/// parentheses, so parsing starts at the *last* `)` in the line.
pub fn parse_proc_stat_pgrp(line: &str) -> Option<u32> {
    let close = line.rfind(')')?;
    let rest = line.get(close + 1..)?;
    let mut fields = rest.split_whitespace();
    let _state = fields.next()?;
    let _ppid = fields.next()?;
    fields.next()?.parse().ok()
}

/// Expand a process-group id to the concrete live PIDs in that group.
pub fn expand_process_group(pgid: u32) -> Result<Vec<u32>> {
    if pgid == 0 {
        bail!("pgid must be a non-zero process-group id");
    }
    let mut pids = Vec::new();
    let entries = std::fs::read_dir("/proc").context("reading /proc to expand --pgid")?;
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => continue,
        };
        let Some(name) = entry.file_name().to_str().map(ToOwned::to_owned) else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        let stat = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat,
            Err(_) => continue,
        };
        if parse_proc_stat_pgrp(&stat) == Some(pgid) {
            pids.push(pid);
        }
    }
    pids.sort_unstable();
    if pids.is_empty() {
        bail!("process group {pgid} has no live processes");
    }
    Ok(pids)
}

/// Validate, deduplicate and bound a target set.
///
/// Order is preserved (the first PID becomes the session's primary pid);
/// duplicates are removed in first-seen order.
pub fn normalize_target_pids<I>(pids: I) -> Result<Vec<u32>>
where
    I: IntoIterator<Item = u32>,
{
    let mut seen = HashSet::new();
    let mut targets = Vec::new();
    for pid in pids {
        if pid == 0 {
            bail!("target pids must be non-zero");
        }
        if seen.insert(pid) {
            targets.push(pid);
        }
    }
    if targets.is_empty() {
        bail!("at least one target pid or --pgid is required");
    }
    if targets.len() > MAX_TARGET_PIDS {
        bail!(
            "target set has {} pids; at most {MAX_TARGET_PIDS} are allowed",
            targets.len()
        );
    }
    Ok(targets)
}

/// Does `/proc/<pid>` exist?
pub fn process_alive(pid: u32) -> bool {
    pid != 0 && Path::new(&format!("/proc/{pid}")).exists()
}

/// Validate that every target process still exists.
pub fn require_alive(pids: &[u32]) -> Result<()> {
    for pid in pids {
        if !process_alive(*pid) {
            bail!("process {pid} does not exist");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pgrp_with_spaces_and_parentheses_in_comm() {
        let line = "4242 (my (odd) prog) S 1 987 987 0 -1 4194560 100 0 0 0";
        assert_eq!(parse_proc_stat_pgrp(line), Some(987));
        let line = "1 (systemd) S 0 1 1 0 -1 4194560 0 0 0 0";
        assert_eq!(parse_proc_stat_pgrp(line), Some(1));
    }

    #[test]
    fn normalize_dedupes_preserving_order_and_rejects_bad_sets() {
        assert_eq!(
            normalize_target_pids([7, 3, 7, 9, 3]).unwrap(),
            vec![7, 3, 9]
        );
        assert!(normalize_target_pids(Vec::<u32>::new()).is_err());
        assert!(normalize_target_pids([0]).is_err());
        let too_many: Vec<u32> = (1..=(MAX_TARGET_PIDS as u32 + 1)).collect();
        assert!(normalize_target_pids(too_many).is_err());
    }

    #[test]
    fn expands_a_live_process_group_to_its_concrete_pids() {
        use std::os::unix::process::CommandExt;

        // Put a short-lived child into its own process group so the test is
        // independent of the harness's own pgrp (which can be 0 in a sandbox).
        let mut command = std::process::Command::new("/bin/sleep");
        command.arg("30");
        // SAFETY: setpgid is async-signal-safe and only uses the child pid 0.
        unsafe {
            command.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().expect("spawn sleep in a new process group");
        let pgid = child.id();
        let pids = expand_process_group(pgid).expect("child process group expands");
        assert!(
            pids.contains(&pgid),
            "expected child pid {pgid} in {pids:?}"
        );
        let _ = child.kill();
        let _ = child.wait();
        assert!(expand_process_group(0).is_err());
    }

    #[test]
    fn process_alive_checks_proc() {
        assert!(process_alive(std::process::id()));
        assert!(!process_alive(0));
        assert!(!process_alive(999_999_999));
    }
}
