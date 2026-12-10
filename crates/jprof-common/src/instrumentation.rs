//! Whether a capture is safe to quote as a clean throughput/PMU measurement.
//!
//! The JFR sidecar and especially JEP 520 method timing instrument the target
//! JVM.  The feedback from a real IPC benchmark showed throughput halving and
//! IPC collapsing when `--jfr-method` was enabled, so the PMU/throughput rows
//! must be labelled as instrumented instead of being compared with a clean
//! run as if nothing had changed.

use serde_json::{json, Value};

/// Derive the instrumentation status from a session's `config_json`.
///
/// Recognizes both the daemon (`enable_jfr`, `jfr_methods`) and the CLI
/// (`jfr.method_timing.requested`) shapes.  Missing keys mean "not enabled".
pub fn instrumentation_status(config: &Value) -> Value {
    let jfr_enabled = config
        .get("enable_jfr")
        .and_then(Value::as_bool)
        .or_else(|| {
            config
                .get("jfr")
                .and_then(|jfr| jfr.get("enabled"))
                .and_then(Value::as_bool)
        })
        .unwrap_or(false);
    let method_timing_requested = config
        .get("jfr_methods")
        .and_then(Value::as_array)
        .is_some_and(|methods| !methods.is_empty())
        || config
            .get("jfr")
            .and_then(|jfr| jfr.pointer("/method_timing/requested"))
            .and_then(Value::as_array)
            .is_some_and(|methods| !methods.is_empty());
    let pmu_instrumented = jfr_enabled || method_timing_requested;
    let reason = if method_timing_requested {
        Some(
            "JEP 520 method timing instruments method entries and adds clock_gettime/transition \
             overhead; PMU counters and throughput from this run are not representative"
                .to_string(),
        )
    } else if jfr_enabled {
        Some(
            "the JFR sidecar adds sampler/recording overhead to the target JVM; PMU counters and \
             throughput are instrumented, not a clean baseline"
                .to_string(),
        )
    } else {
        None
    };
    json!({
        "jfr_enabled": jfr_enabled,
        "method_timing_enabled": method_timing_requested,
        "pmu_instrumented": pmu_instrumented,
        "throughput_instrumented": pmu_instrumented,
        "reason": reason,
        "note": "compare PMU/throughput rows only with a run that has the same instrumentation; keep a clean PMU-only run for headline numbers",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn method_timing_is_reported_as_instrumented() {
        let status = instrumentation_status(&json!({
            "enable_jfr": true,
            "jfr_methods": ["pkg.Bench::work"],
        }));
        assert_eq!(status["jfr_enabled"], true);
        assert_eq!(status["method_timing_enabled"], true);
        assert_eq!(status["pmu_instrumented"], true);
        assert_eq!(status["throughput_instrumented"], true);
        assert!(status["reason"].as_str().unwrap().contains("method timing"));
    }

    #[test]
    fn jfr_only_is_still_marked_instrumented() {
        let status = instrumentation_status(&json!({
            "jfr": {"enabled": true, "method_timing": {"requested": []}},
        }));
        assert_eq!(status["jfr_enabled"], true);
        assert_eq!(status["method_timing_enabled"], false);
        assert_eq!(status["pmu_instrumented"], true);
        assert!(status["reason"].as_str().unwrap().contains("JFR"));
    }

    #[test]
    fn clean_capture_has_no_warning() {
        let status = instrumentation_status(&json!({"enable_jfr": false, "jfr_methods": []}));
        assert_eq!(status["pmu_instrumented"], false);
        assert_eq!(status["reason"], Value::Null);
    }
}
