//! Read-side cache-line contention queries and the c2c auto-trigger decision.
//!
//! The decision is deliberately data-driven: it only fires when a Phase 4 PMU
//! window with real cycles/instructions/LLC counters exists for the session.
//! When PMU collection was unavailable (a NULL `pmu_windows` row), the daemon
//! reports the exact collection reason instead of running `perf c2c`
//! speculatively.

use std::collections::HashMap;

use anyhow::{bail, Result};
use rusqlite::{params, Connection};
use serde_json::{json, Value};

use jprof_common::{
    c2c_config_json, load_c2c_hotspots, C2cHotspotRow, DEFAULT_C2C_HOTSPOTS,
    MAX_C2C_HOTSPOTS_RETURNED,
};
use jprof_symbolizer::{java_frames_for_pc, JitLog};

/// Resolve the Pareto `Code address` of each c2c hotspot through the target
/// JVMTI JIT log.  A missing/unreadable JIT log leaves `java_method` as
/// `None` (the native `[JIT] tid` symbol is retained) rather than failing the
/// c2c capture.  Returns the number of rows resolved.
pub fn annotate_java_methods(rows: &mut [C2cHotspotRow], sample_ts_ns: u64) -> usize {
    let mut logs: HashMap<u32, JitLog> = HashMap::new();
    let mut mapped = 0;
    for row in rows.iter_mut().filter(|row| row.java_method.is_none()) {
        let (Some(pid), Some(pc)) = (row.pid, row.code_addr) else {
            continue;
        };
        let Ok(pid) = u32::try_from(pid) else {
            continue;
        };
        let log = logs.entry(pid).or_insert_with(|| {
            JitLog::from_pid(pid).unwrap_or_else(|err| {
                eprintln!(
                    "jprof daemon: c2c Java method mapping unavailable for pid {pid}: {err:#}; \
                     data-address mapping groups remain valid"
                );
                JitLog::default()
            })
        });
        if let Some(method) = java_frames_for_pc(log, pc, sample_ts_ns) {
            row.java_method = Some(method);
            mapped += 1;
        }
    }
    mapped
}

/// One hardware PMU window, as Phase 4 persists it.
pub use jprof_common::PmuWindowRow as PmuWindow;

/// Result of the auto-trigger policy evaluation.
#[derive(Debug, Clone, PartialEq)]
pub struct AutoC2cDecision {
    pub trigger: bool,
    pub reason: String,
    pub ipc: Option<f64>,
    pub llc_misses_per_instruction: Option<f64>,
}

impl AutoC2cDecision {
    pub fn to_json(&self, enabled: bool) -> Value {
        json!({
            "enabled": enabled,
            "triggered": self.trigger,
            "reason": self.reason,
            "ipc": self.ipc,
            "llc_misses_per_instruction": self.llc_misses_per_instruction,
        })
    }
}

/// Load the first PMU window for a session, if any.
pub fn load_pmu_window(conn: &Connection, session_id: &str) -> Result<Option<PmuWindow>> {
    jprof_common::load_pmu_window(conn, session_id)
}

/// The structured PMU unavailability reason recorded at capture time, used
/// verbatim in the auto-c2c skip reason.
pub fn load_pmu_reason(conn: &Connection, session_id: &str) -> Result<Option<String>> {
    let config_json: String = conn
        .query_row(
            "SELECT config_json FROM sessions WHERE id = ?1",
            params![session_id],
            |row| row.get(0),
        )
        .or_else(|err| {
            if matches!(err, rusqlite::Error::QueryReturnedNoRows) {
                Ok(String::new())
            } else {
                Err(err)
            }
        })?;
    if config_json.is_empty() {
        return Ok(None);
    }
    Ok(
        jprof_common::pmu_config_from_json(&config_json).and_then(|value| {
            value
                .get("reason")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        }),
    )
}

/// Decide whether the window's PMU counters justify a short `perf c2c` capture.
///
/// Trigger condition: `IPC < ipc_max` **and** `LLC misses / instruction >
/// llc_misses_per_instruction_min`.  Both thresholds are explicit so callers
/// can document and override them.
pub fn evaluate_auto_c2c(
    pmu: Option<&PmuWindow>,
    ipc_max: f64,
    llc_misses_per_instruction_min: f64,
    pmu_reason: Option<&str>,
) -> AutoC2cDecision {
    let detail = pmu_reason.unwrap_or("pmu_available=false but no reason was recorded");
    let Some(pmu) = pmu else {
        return AutoC2cDecision {
            trigger: false,
            reason: format!(
                "PMU counters are unavailable for this session: no pmu_windows row (pmu_available=false: {detail}); c2c was not auto-triggered"
            ),
            ipc: None,
            llc_misses_per_instruction: None,
        };
    };
    if !pmu.has_usable_policy_counters() {
        let cycles_ok = pmu.cycles.unwrap_or(0) > 0;
        let instructions_ok = pmu.instructions.unwrap_or(0) > 0;
        let reason = if cycles_ok && instructions_ok {
            format!(
                "PMU counters are available (ipc={:?}) but LLC misses are unavailable (llc_misses={:?}); auto-c2c needs LLC misses/instruction, so it was not triggered. PMU: {detail}",
                pmu.ipc_or_compute(),
                pmu.llc_misses
            )
        } else {
            format!(
                "PMU counters are unavailable for this session: the pmu_windows row has NULL/non-positive cycles={:?} or instructions={:?} (PMU: {detail}); c2c was not auto-triggered",
                pmu.cycles, pmu.instructions
            )
        };
        return AutoC2cDecision {
            trigger: false,
            reason,
            ipc: pmu.ipc_or_compute(),
            llc_misses_per_instruction: None,
        };
    }
    let cycles = pmu.cycles.unwrap_or(0);
    let instructions = pmu.instructions.unwrap_or(0);
    let llc_misses = pmu.llc_misses.unwrap_or(0);
    if cycles <= 0 || instructions <= 0 {
        return AutoC2cDecision {
            trigger: false,
            reason: format!(
                "PMU counters are unusable (cycles={cycles}, instructions={instructions});                  c2c was not auto-triggered"
            ),
            ipc: pmu.ipc_or_compute(),
            llc_misses_per_instruction: None,
        };
    }
    let ipc = instructions as f64 / cycles as f64;
    let llc_ratio = llc_misses as f64 / instructions as f64;
    if ipc < ipc_max && llc_ratio > llc_misses_per_instruction_min {
        AutoC2cDecision {
            trigger: true,
            reason: format!(
                "IPC {ipc:.3} < {ipc_max:.3} and LLC misses/instruction                  {llc_ratio:.6} > {llc_misses_per_instruction_min:.6}"
            ),
            ipc: Some(ipc),
            llc_misses_per_instruction: Some(llc_ratio),
        }
    } else {
        AutoC2cDecision {
            trigger: false,
            reason: format!(
                "thresholds not met: IPC {ipc:.3} (max {ipc_max:.3}), LLC                  misses/instruction {llc_ratio:.6} (min {llc_misses_per_instruction_min:.6})"
            ),
            ipc: Some(ipc),
            llc_misses_per_instruction: Some(llc_ratio),
        }
    }
}

fn hotspot_json(row: &C2cHotspotRow) -> Value {
    row.to_json()
}

fn availability_field(config: &Value, name: &str) -> Value {
    config.get(name).cloned().unwrap_or(Value::Null)
}

fn java_mapping_status(config: &Value) -> Value {
    let mapped = config
        .get("java_methods_mapped")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let total = config
        .get("hotspot_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if total == 0 {
        return json!({
            "available": false,
            "mapped": 0,
            "reason": "no c2c hotspots were captured",
        });
    }
    if mapped > 0 {
        json!({
            "available": true,
            "mapped": mapped,
            "reason": format!("{mapped} of {total} hotspot row(s) resolved to a Java method through the JVMTI .jitbin"),
        })
    } else {
        json!({
            "available": false,
            "mapped": 0,
            "reason": "no c2c row resolved to a Java method; the target's /tmp/jprof-<pid>.jitbin was missing/unreadable or the code addresses were outside live JIT regions. HITM counts remain valid and mapping_groups still attributes the data address to ring shared memory / JVM heap / native libraries.",
        })
    }
}

/// Build the `get_c2c_hotspots` response.
pub fn c2c_hotspots(conn: &Connection, session_id: &str, limit: u32) -> Result<Value> {
    crate::overview::ensure_session(conn, session_id)?;
    if limit == 0 || limit > MAX_C2C_HOTSPOTS_RETURNED {
        bail!("limit must be between 1 and {MAX_C2C_HOTSPOTS_RETURNED}");
    }
    let config = c2c_config_json(conn, session_id)?;
    let total: i64 = conn.query_row(
        "SELECT COUNT(*) FROM c2c_hotspots WHERE session_id = ?1",
        params![session_id],
        |row| row.get(0),
    )?;
    let rows = load_c2c_hotspots(conn, session_id, limit)?;
    let all_rows = load_c2c_hotspots(conn, session_id, MAX_C2C_HOTSPOTS_RETURNED)?;
    let mapping_groups = jprof_common::c2c_mapping_groups(&all_rows, 20);
    let hotspots: Vec<Value> = rows.iter().map(hotspot_json).collect();
    match config {
        Some(config) => Ok(json!({
            "session_id": session_id,
            "captured": true,
            "available": availability_field(&config, "available"),
            "reason": availability_field(&config, "reason"),
            "vendor": availability_field(&config, "vendor"),
            "virtualization": availability_field(&config, "virtualization"),
            "perf_path": availability_field(&config, "perf_path"),
            "events": availability_field(&config, "events"),
            "java_methods_mapped": availability_field(&config, "java_methods_mapped"),
            "mappings_resolved": availability_field(&config, "mappings_resolved"),
            "java_mapping": java_mapping_status(&config),
            "mapping_groups": mapping_groups,
            "duration_sec": availability_field(&config, "duration_sec"),
            "trigger": availability_field(&config, "trigger"),
            "repeat": availability_field(&config, "repeat"),
            "limit": limit,
            "count": hotspots.len(),
            "total_hotspots": total,
            "hotspots": hotspots,
        })),
        None => Ok(json!({
            "session_id": session_id,
            "captured": false,
            "available": Value::Null,
            "reason": "no c2c capture recorded for this session",
            "vendor": Value::Null,
            "virtualization": Value::Null,
            "perf_path": Value::Null,
            "events": Value::Null,
            "java_mapping": Value::Null,
            "mapping_groups": jprof_common::c2c_mapping_groups(
                &load_c2c_hotspots(conn, session_id, MAX_C2C_HOTSPOTS_RETURNED)?,
                20,
            ),
            "duration_sec": Value::Null,
            "trigger": Value::Null,
            "repeat": Value::Null,
            "limit": limit,
            "count": 0,
            "total_hotspots": total,
            "hotspots": [],
        })),
    }
}

/// Compact c2c block embedded in `get_overview`.
pub fn c2c_overview(conn: &Connection, session_id: &str) -> Result<Value> {
    let config = c2c_config_json(conn, session_id)?;
    let total: i64 = conn.query_row(
        "SELECT COUNT(*) FROM c2c_hotspots WHERE session_id = ?1",
        params![session_id],
        |row| row.get(0),
    )?;
    let rows = load_c2c_hotspots(conn, session_id, 5)?;
    let all_rows = load_c2c_hotspots(conn, session_id, MAX_C2C_HOTSPOTS_RETURNED)?;
    let mapping_groups = jprof_common::c2c_mapping_groups(&all_rows, 12);
    let top: Vec<Value> = rows.iter().map(hotspot_json).collect();
    match config {
        Some(config) => Ok(json!({
            "captured": true,
            "available": availability_field(&config, "available"),
            "reason": availability_field(&config, "reason"),
            "vendor": availability_field(&config, "vendor"),
            "virtualization": availability_field(&config, "virtualization"),
            "perf_path": availability_field(&config, "perf_path"),
            "events": availability_field(&config, "events"),
            "java_methods_mapped": availability_field(&config, "java_methods_mapped"),
            "mappings_resolved": availability_field(&config, "mappings_resolved"),
            "java_mapping": java_mapping_status(&config),
            "mapping_groups": mapping_groups,
            "duration_sec": availability_field(&config, "duration_sec"),
            "trigger": availability_field(&config, "trigger"),
            "repeat": availability_field(&config, "repeat"),
            "hotspot_count": total,
            "top_hotspots": top,
        })),
        None => Ok(json!({
            "captured": false,
            "available": Value::Null,
            "reason": "no c2c capture recorded for this session",
            "vendor": Value::Null,
            "virtualization": Value::Null,
            "perf_path": Value::Null,
            "events": Value::Null,
            "java_mapping": Value::Null,
            "mapping_groups": jprof_common::c2c_mapping_groups(
                &load_c2c_hotspots(conn, session_id, MAX_C2C_HOTSPOTS_RETURNED)?,
                12,
            ),
            "duration_sec": Value::Null,
            "trigger": Value::Null,
            "repeat": Value::Null,
            "hotspot_count": 0,
            "top_hotspots": [],
        })),
    }
}

/// Default limit used by the daemon when `get_c2c_hotspots` omits one.
pub const DEFAULT_LIMIT: u32 = DEFAULT_C2C_HOTSPOTS;

#[cfg(test)]
mod tests {
    use super::*;
    use jprof_common::{
        create_session, init_schema, insert_c2c_hotspots, update_session_c2c_config, C2cHotspotRow,
        EnvSnapshot,
    };
    use rusqlite::Connection;

    fn env() -> EnvSnapshot {
        EnvSnapshot {
            kernel_release: "test".into(),
            cpu_topology_json: "{}".into(),
            block_devices_json: "[]".into(),
            cgroup_limits_json: "{}".into(),
            jvm_flags_text: "-XX:+UseG1GC".into(),
        }
    }

    fn session_with_c2c(config: Value) -> (Connection, String) {
        let mut conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        let session = create_session(
            &mut conn,
            4242,
            Some("c2c"),
            &serde_json::json!({"command": "capture_c2c"}),
            &env(),
        )
        .unwrap();
        update_session_c2c_config(&conn, &session.id, &config).unwrap();
        (conn, session.id)
    }

    fn pmu(cycles: i64, instructions: i64, llc_misses: i64) -> PmuWindow {
        PmuWindow {
            cycles: Some(cycles),
            instructions: Some(instructions),
            llc_misses: Some(llc_misses),
            branch_misses: Some(1),
            dtlb_loads: Some(10),
            dtlb_load_misses: Some(1),
            dtlb_store_misses: Some(0),
            ipc: None,
        }
    }

    #[test]
    fn java_mapping_status_warns_when_no_method_resolved() {
        let missing = java_mapping_status(&json!({
            "hotspot_count": 10,
            "java_methods_mapped": 0,
        }));
        assert_eq!(missing["available"], false);
        assert!(missing["reason"].as_str().unwrap().contains("jitbin"));
        assert!(missing["reason"]
            .as_str()
            .unwrap()
            .contains("mapping_groups"));

        let partial = java_mapping_status(&json!({
            "hotspot_count": 10,
            "java_methods_mapped": 3,
        }));
        assert_eq!(partial["available"], true);
        assert_eq!(partial["mapped"], 3);

        let empty = java_mapping_status(&json!({"hotspot_count": 0}));
        assert_eq!(empty["available"], false);
        assert!(empty["reason"]
            .as_str()
            .unwrap()
            .contains("no c2c hotspots"));
    }

    #[test]
    fn auto_policy_does_not_fire_without_pmu() {
        let decision = evaluate_auto_c2c(None, 1.0, 0.02, None);
        assert!(!decision.trigger);
        assert!(decision.reason.contains("PMU counters are unavailable"));
        assert!(decision.reason.contains("pmu_windows"));
        assert_eq!(decision.ipc, None);
        assert_eq!(decision.llc_misses_per_instruction, None);

        // A NULL fallback row (PMU collection attempted but unavailable) must
        // carry the exact recorded reason.
        let null_row = PmuWindow::default();
        let decision = evaluate_auto_c2c(
            Some(&null_row),
            1.0,
            0.02,
            Some("perf_event_open failed: EACCES (no CAP_PERFMON)"),
        );
        assert!(!decision.trigger);
        assert!(decision.reason.contains("pmu_windows"));
        assert!(decision.reason.contains("no CAP_PERFMON"));
    }

    #[test]
    fn auto_policy_fires_only_when_both_thresholds_are_crossed() {
        let low_ipc_high_llc = pmu(1_000, 500, 100);
        let decision = evaluate_auto_c2c(Some(&low_ipc_high_llc), 1.0, 0.02, None);
        assert!(decision.trigger, "{}", decision.reason);
        assert_eq!(decision.ipc, Some(0.5));
        assert_eq!(decision.llc_misses_per_instruction, Some(0.2));

        let high_ipc = pmu(1_000, 2_000, 100);
        let decision = evaluate_auto_c2c(Some(&high_ipc), 1.0, 0.02, None);
        assert!(!decision.trigger);
        assert!(decision.reason.contains("thresholds not met"));

        let low_llc = pmu(1_000, 500, 1);
        let decision = evaluate_auto_c2c(Some(&low_llc), 1.0, 0.02, None);
        assert!(!decision.trigger);
    }

    #[test]
    fn auto_policy_reports_partial_pmu_without_llc() {
        // Real host case: cycles/instructions work but the AMD CPU does not
        // expose per-thread LLC-load-misses.  The skip reason must distinguish
        // that from a completely unavailable PMU.
        let partial = PmuWindow {
            cycles: Some(1_000),
            instructions: Some(500),
            llc_misses: None,
            branch_misses: Some(7),
            dtlb_loads: Some(10),
            dtlb_load_misses: Some(1),
            dtlb_store_misses: Some(0),
            ipc: Some(0.5),
        };
        let decision = evaluate_auto_c2c(
            Some(&partial),
            1.0,
            0.02,
            Some("unavailable counters: llc_misses: LLC-load-misses not supported"),
        );
        assert!(!decision.trigger);
        assert!(decision.reason.contains("PMU counters are available"));
        assert!(decision.reason.contains("LLC misses are unavailable"));
        assert!(decision.reason.contains("LLC-load-misses not supported"));
        assert_eq!(decision.ipc, Some(0.5));
        assert_eq!(decision.llc_misses_per_instruction, None);
    }

    #[test]
    fn auto_policy_handles_invalid_counters() {
        let zero = pmu(0, 0, 0);
        let decision = evaluate_auto_c2c(Some(&zero), 1.0, 0.02, None);
        assert!(!decision.trigger);
        assert!(decision.reason.contains("unavailable"));
    }

    #[test]
    fn unavailable_session_reports_no_rows_and_exact_reason() {
        let reason = "perf c2c record failed: no IBS/PEBS memory sampling in this TCG guest";
        let (conn, session_id) = session_with_c2c(serde_json::json!({
            "available": false,
            "reason": reason,
            "vendor": "amd",
            "virtualization": "hypervisor",
            "perf_path": "/usr/bin/perf",
            "hotspot_count": 0
        }));
        let result = c2c_hotspots(&conn, &session_id, 20).unwrap();
        assert_eq!(result["captured"], true);
        assert_eq!(result["available"], false);
        assert_eq!(result["reason"], reason);
        assert_eq!(result["vendor"], "amd");
        assert_eq!(result["count"], 0);
        assert_eq!(result["total_hotspots"], 0);
        assert_eq!(result["hotspots"], serde_json::json!([]));
        let overview = c2c_overview(&conn, &session_id).unwrap();
        assert_eq!(overview["available"], false);
        assert_eq!(overview["reason"], reason);
        assert_eq!(overview["hotspot_count"], 0);
    }

    #[test]
    fn session_without_c2c_config_is_empty_not_fabricated() {
        let (conn, session_id) = session_with_c2c(serde_json::Value::Null);
        // Remove the c2c key entirely (session_with_c2c inserted null).
        conn.execute(
            "UPDATE sessions SET config_json = '{\"command\":\"capture_window\"}' WHERE id = ?1",
            params![session_id],
        )
        .unwrap();
        let result = c2c_hotspots(&conn, &session_id, 20).unwrap();
        assert_eq!(result["captured"], false);
        assert_eq!(result["available"], Value::Null);
        assert_eq!(result["count"], 0);
        assert!(result["reason"]
            .as_str()
            .unwrap()
            .contains("no c2c capture recorded"));
    }

    #[test]
    fn c2c_hotspots_are_ranked_and_overview_shows_top_rows() {
        let (mut conn, session_id) = session_with_c2c(serde_json::json!({
            "available": true,
            "reason": "probe ok",
            "vendor": "amd",
            "virtualization": "none",
            "perf_path": "/usr/bin/perf",
            "hotspot_count": 2,
            "repeat": {
                "requested": 3,
                "completed": 3,
                "failed": 0,
                "groups": [{"mapping": "/dev/shm/ring", "consistent": true}]
            }
        }));
        insert_c2c_hotspots(
            &mut conn,
            &session_id,
            &[
                C2cHotspotRow {
                    cacheline: 0x1000,
                    pid: Some(1),
                    tid: Some(2),
                    symbol: Some("low".into()),
                    module: Some("bench".into()),
                    code_addr: Some(0x401000),
                    java_method: Some("pkg.Low.run(Low.java:1)".into()),
                    local_hitm: 1,
                    remote_hitm: 2,
                    loads: Some(10),
                    stores: Some(1),
                    source: "perf_c2c_report".into(),
                    mapping: None,
                    mapping_offset: None,
                },
                C2cHotspotRow {
                    cacheline: 0x2000,
                    pid: Some(3),
                    tid: Some(4),
                    symbol: Some("high".into()),
                    module: Some("bench".into()),
                    code_addr: None,
                    java_method: None,
                    local_hitm: 100,
                    remote_hitm: 200,
                    loads: None,
                    stores: None,
                    source: "perf_c2c_report:offset_pct".into(),
                    mapping: None,
                    mapping_offset: None,
                },
            ],
        )
        .unwrap();
        let result = c2c_hotspots(&conn, &session_id, 2).unwrap();
        assert_eq!(result["total_hotspots"], 2);
        assert_eq!(result["count"], 2);
        assert_eq!(result["hotspots"][0]["cacheline"], "0x2000");
        assert_eq!(result["hotspots"][0]["remote_hitm"], 200);
        assert_eq!(result["hotspots"][0]["loads"], Value::Null);
        assert_eq!(result["hotspots"][1]["code_addr"], "0x401000");
        assert_eq!(
            result["hotspots"][1]["java_method"],
            "pkg.Low.run(Low.java:1)"
        );
        assert_eq!(result["repeat"]["completed"], 3);
        assert_eq!(result["repeat"]["groups"][0]["consistent"], true);
        let overview = c2c_overview(&conn, &session_id).unwrap();
        assert_eq!(overview["hotspot_count"], 2);
        assert_eq!(overview["top_hotspots"][0]["cacheline"], "0x2000");
        assert_eq!(overview["repeat"]["completed"], 3);
        assert!(c2c_hotspots(&conn, &session_id, 0).is_err());
        assert!(c2c_hotspots(&conn, &session_id, 201).is_err());
    }

    #[test]
    fn auto_decision_json_shape_is_stable() {
        let decision = evaluate_auto_c2c(None, 1.0, 0.02, None);
        let json = decision.to_json(true);
        assert_eq!(json["enabled"], true);
        assert_eq!(json["triggered"], false);
        assert!(json["reason"].as_str().unwrap().len() > 20);
        assert_eq!(json["ipc"], Value::Null);
    }
}
