//! Bounded time series for arbitrary custom JFR events.
//!
//! [`crate::jfr_custom`] aggregates an application event type into a flat
//! schema-free summary.  That is enough to discover fields and ranges, but it
//! cannot answer "how did this metric move over the window" or "what was the
//! occupancy of queue A versus queue B".  This module adds that missing layer:
//! the caller names an event, a numeric field, an optional scalar grouping
//! field and a bucket width, and gets a bounded per-group, per-bucket series.
//!
//! The contract is deliberately small and lossy in explicit ways:
//!
//! * at most [`MAX_JFR_SERIES_SPECS`] series per capture,
//! * at most [`MAX_JFR_SERIES_EVENTS`] matching events considered per spec,
//! * at most [`MAX_JFR_SERIES_GROUPS`] groups per spec; overflow folds into
//!   [`OTHER_GROUP`] and sets `groups_truncated`,
//! * at most [`MAX_JFR_SERIES_BUCKETS`] buckets per group; wider spans are
//!   coalesced by doubling the effective bucket width and `bucket_ns` reports
//!   the width actually used,
//! * only integer numeric values are aggregated.  Nulls, floats, strings and
//!   booleans are counted separately and never coerced into a number.
//!
//! Buckets are absolute epoch-nanosecond ranges (`floor(startTime / bucket_ns)
//! * bucket_ns`), so two JVMs on the same host merge on the same grid.  A
//! bucket is emitted only when at least one sample landed in it; the gap is
//! real missing data, not a zero.

use std::collections::BTreeMap;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::jfr_custom::{
    extract_timestamp, normalize_field_name, normalize_jfr_event_names, truncate_value,
};

/// Maximum number of series specs in one capture.
pub const MAX_JFR_SERIES_SPECS: usize = 8;
/// Maximum number of distinct groups retained per series.
pub const MAX_JFR_SERIES_GROUPS: usize = 16;
/// Maximum number of buckets retained per group before coalescing.
pub const MAX_JFR_SERIES_BUCKETS: usize = 256;
/// Maximum number of matching events considered per series.
pub const MAX_JFR_SERIES_EVENTS: u64 = 20_000;
/// Default bucket width when the caller does not choose one.
pub const DEFAULT_JFR_SERIES_BUCKET_MS: u64 = 100;
pub const MIN_JFR_SERIES_BUCKET_MS: u64 = 1;
pub const MAX_JFR_SERIES_BUCKET_MS: u64 = 3_600_000;
/// Reserved group key for queues/groups beyond the retained cap.
pub const OTHER_GROUP: &str = "__other__";

/// One caller-supplied time-series recipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JfrSeriesSpec {
    /// Stable identifier used by MCP/CLI output.  Must be unique.
    pub name: String,
    /// Exact JFR event type, for example `ipcring.ProducerStats`.
    pub event: String,
    /// Scalar event field to aggregate, for example `backlogBytes`.
    pub field: String,
    /// Optional scalar field used to split the series (for example `queue`).
    #[serde(default)]
    pub group_by: Option<String>,
    /// Bucket width in milliseconds (default 100).
    #[serde(default)]
    pub bucket_ms: Option<u64>,
}

/// Aggregate of one group across the whole window.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrSeriesGroup {
    pub count: u64,
    pub min: i64,
    pub max: i64,
    pub sum: i64,
    #[serde(default)]
    pub last: i64,
    #[serde(skip)]
    pub last_ts_ns: i64,
    #[serde(default)]
    pub buckets: BTreeMap<i64, JfrSeriesBucket>,
}

/// One non-empty time bucket for one group.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrSeriesBucket {
    pub start_ts_ns: i64,
    pub count: u64,
    pub min: i64,
    pub max: i64,
    pub sum: i64,
    #[serde(default)]
    pub last: i64,
    #[serde(skip)]
    pub last_ts_ns: i64,
}

/// Bounded series result for one [`JfrSeriesSpec`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrSeriesSummary {
    pub event: String,
    pub field: String,
    #[serde(default)]
    pub group_by: Option<String>,
    /// Bucket width requested by the caller.
    pub requested_bucket_ns: u64,
    /// Bucket width actually used after window/point-budget adjustment.
    pub bucket_ns: u64,
    pub start_ts_ns: Option<i64>,
    pub end_ts_ns: Option<i64>,
    /// Matching events seen, including null/non-numeric/timestamp rejects.
    pub events_seen: u64,
    /// Samples actually placed into the series.
    pub events: u64,
    pub nulls: u64,
    pub non_numeric: u64,
    pub missing_timestamp: u64,
    pub null_groups: u64,
    pub non_scalar_groups: u64,
    pub events_truncated: bool,
    pub groups_truncated: bool,
    #[serde(default)]
    pub groups: BTreeMap<String, JfrSeriesGroup>,
}

impl JfrSeriesSummary {
    fn new(spec: &JfrSeriesSpec, requested_bucket_ns: u64, bucket_ns: u64) -> Self {
        Self {
            event: spec.event.clone(),
            field: spec.field.clone(),
            group_by: spec.group_by.clone(),
            requested_bucket_ns,
            bucket_ns,
            ..Self::default()
        }
    }

    /// Record one event's `values` object.  Events of other types are filtered
    /// by the caller.
    fn record_event(&mut self, values: &Value) {
        if self.events_seen >= MAX_JFR_SERIES_EVENTS {
            self.events_truncated = true;
            return;
        }
        self.events_seen = self.events_seen.saturating_add(1);

        let Some(object) = values.as_object() else {
            self.nulls = self.nulls.saturating_add(1);
            return;
        };
        let Some(ts_ns) = extract_timestamp(values, None) else {
            self.missing_timestamp = self.missing_timestamp.saturating_add(1);
            return;
        };
        let Some(raw) = object.get(&self.field) else {
            self.nulls = self.nulls.saturating_add(1);
            return;
        };
        if raw.is_null() {
            self.nulls = self.nulls.saturating_add(1);
            return;
        }
        let Some(value) = raw.as_i64() else {
            self.non_numeric = self.non_numeric.saturating_add(1);
            return;
        };
        let (mut key, null_group, non_scalar_group) =
            series_group_key(values, self.group_by.as_deref());
        if null_group {
            self.null_groups = self.null_groups.saturating_add(1);
        }
        if non_scalar_group {
            self.non_scalar_groups = self.non_scalar_groups.saturating_add(1);
        }
        if !self.groups.contains_key(&key)
            && self.groups.len() >= MAX_JFR_SERIES_GROUPS
            && key != OTHER_GROUP
        {
            self.groups_truncated = true;
            key = OTHER_GROUP.to_string();
        }

        self.events = self.events.saturating_add(1);
        self.start_ts_ns = Some(
            self.start_ts_ns
                .map(|current| current.min(ts_ns))
                .unwrap_or(ts_ns),
        );
        self.end_ts_ns = Some(
            self.end_ts_ns
                .map(|current| current.max(ts_ns))
                .unwrap_or(ts_ns),
        );
        self.groups
            .entry(key)
            .or_default()
            .record(ts_ns, value, self.bucket_ns);
    }

    /// Widen the bucket until every group fits the point budget.  Min/max/sum
    /// are associative, so this is lossless for the aggregate statistics; only
    /// the time resolution is reduced, and `bucket_ns` records the result.
    pub fn coalesce(&mut self) {
        loop {
            let max_points = self
                .groups
                .values()
                .map(|group| group.buckets.len())
                .max()
                .unwrap_or(0);
            if max_points <= MAX_JFR_SERIES_BUCKETS {
                break;
            }
            let next = self.bucket_ns.saturating_mul(2);
            if next == self.bucket_ns {
                break;
            }
            self.rebucket(next);
        }
    }

    fn rebucket(&mut self, new_bucket_ns: u64) {
        if new_bucket_ns <= self.bucket_ns {
            return;
        }
        for group in self.groups.values_mut() {
            group.rebucket(new_bucket_ns);
        }
        self.bucket_ns = new_bucket_ns;
    }

    fn merge(&mut self, other: &Self) {
        let width = self.bucket_ns.max(other.bucket_ns);
        self.rebucket(width);
        self.events_seen = self.events_seen.saturating_add(other.events_seen);
        self.events = self.events.saturating_add(other.events);
        self.nulls = self.nulls.saturating_add(other.nulls);
        self.non_numeric = self.non_numeric.saturating_add(other.non_numeric);
        self.missing_timestamp = self
            .missing_timestamp
            .saturating_add(other.missing_timestamp);
        self.null_groups = self.null_groups.saturating_add(other.null_groups);
        self.non_scalar_groups = self
            .non_scalar_groups
            .saturating_add(other.non_scalar_groups);
        self.events_truncated |= other.events_truncated;
        self.groups_truncated |= other.groups_truncated;
        self.start_ts_ns = merge_bound(self.start_ts_ns, other.start_ts_ns, i64::min);
        self.end_ts_ns = merge_bound(self.end_ts_ns, other.end_ts_ns, i64::max);
        for (key, group) in &other.groups {
            let mut target = key.clone();
            if !self.groups.contains_key(key)
                && self.groups.len() >= MAX_JFR_SERIES_GROUPS
                && key != OTHER_GROUP
            {
                self.groups_truncated = true;
                target = OTHER_GROUP.to_string();
            }
            self.groups.entry(target).or_default().merge(group, width);
        }
    }

    /// Stable JSON shape stored under `sessions.config_json.jfr.custom_series`.
    pub fn to_json(&self) -> Value {
        let groups: Map<String, Value> = self
            .groups
            .iter()
            .map(|(key, group)| (key.clone(), group.to_json()))
            .collect();
        json!({
            "event": self.event,
            "field": self.field,
            "group_by": self.group_by,
            "requested_bucket_ns": self.requested_bucket_ns,
            "requested_bucket_ms": self.requested_bucket_ns as f64 / 1_000_000.0,
            "bucket_ns": self.bucket_ns,
            "bucket_ms": self.bucket_ns as f64 / 1_000_000.0,
            "coalesced": self.bucket_ns != self.requested_bucket_ns,
            "start_ts_ns": self.start_ts_ns,
            "end_ts_ns": self.end_ts_ns,
            "events_seen": self.events_seen,
            "events": self.events,
            "nulls": self.nulls,
            "non_numeric": self.non_numeric,
            "missing_timestamp": self.missing_timestamp,
            "null_groups": self.null_groups,
            "non_scalar_groups": self.non_scalar_groups,
            "events_truncated": self.events_truncated,
            "groups_truncated": self.groups_truncated,
            "max_events": MAX_JFR_SERIES_EVENTS,
            "max_groups": MAX_JFR_SERIES_GROUPS,
            "max_buckets_per_group": MAX_JFR_SERIES_BUCKETS,
            "groups": groups,
        })
    }
}

impl JfrSeriesGroup {
    fn record(&mut self, ts_ns: i64, value: i64, bucket_ns: u64) {
        if self.count == 0 {
            self.min = value;
            self.max = value;
        } else {
            self.min = self.min.min(value);
            self.max = self.max.max(value);
        }
        self.count = self.count.saturating_add(1);
        self.sum = self.sum.saturating_add(value);
        if ts_ns >= self.last_ts_ns {
            self.last = value;
            self.last_ts_ns = ts_ns;
        }
        let start_ts_ns = bucket_start(ts_ns, bucket_ns);
        let bucket = self
            .buckets
            .entry(start_ts_ns)
            .or_insert_with(|| JfrSeriesBucket {
                start_ts_ns,
                min: value,
                max: value,
                ..JfrSeriesBucket::default()
            });
        bucket.record(ts_ns, value);
    }

    fn rebucket(&mut self, new_bucket_ns: u64) {
        let old = std::mem::take(&mut self.buckets);
        let mut merged: BTreeMap<i64, JfrSeriesBucket> = BTreeMap::new();
        for bucket in old.into_values() {
            let start_ts_ns = bucket_start(bucket.start_ts_ns, new_bucket_ns);
            match merged.get_mut(&start_ts_ns) {
                Some(target) => target.merge(&bucket),
                None => {
                    let mut bucket = bucket;
                    bucket.start_ts_ns = start_ts_ns;
                    merged.insert(start_ts_ns, bucket);
                }
            }
        }
        self.buckets = merged;
    }

    fn merge(&mut self, other: &Self, bucket_ns: u64) {
        if other.count == 0 {
            return;
        }
        if self.count == 0 {
            self.min = other.min;
            self.max = other.max;
        } else {
            self.min = self.min.min(other.min);
            self.max = self.max.max(other.max);
        }
        self.count = self.count.saturating_add(other.count);
        self.sum = self.sum.saturating_add(other.sum);
        if other.last_ts_ns >= self.last_ts_ns {
            self.last = other.last;
            self.last_ts_ns = other.last_ts_ns;
        }
        for bucket in other.buckets.values() {
            let start_ts_ns = bucket_start(bucket.start_ts_ns, bucket_ns);
            match self.buckets.get_mut(&start_ts_ns) {
                Some(target) => target.merge(bucket),
                None => {
                    let mut bucket = bucket.clone();
                    bucket.start_ts_ns = start_ts_ns;
                    self.buckets.insert(start_ts_ns, bucket);
                }
            }
        }
    }

    fn to_json(&self) -> Value {
        let avg = if self.count > 0 {
            self.sum as f64 / self.count as f64
        } else {
            0.0
        };
        json!({
            "count": self.count,
            "min": self.min,
            "max": self.max,
            "sum": self.sum,
            "avg": avg,
            "last": self.last,
            "points": self.buckets.len(),
            "buckets": self.buckets.values().map(JfrSeriesBucket::to_json).collect::<Vec<_>>(),
        })
    }
}

impl JfrSeriesBucket {
    fn record(&mut self, ts_ns: i64, value: i64) {
        if self.count == 0 {
            self.min = value;
            self.max = value;
        } else {
            self.min = self.min.min(value);
            self.max = self.max.max(value);
        }
        self.count = self.count.saturating_add(1);
        self.sum = self.sum.saturating_add(value);
        if ts_ns >= self.last_ts_ns {
            self.last = value;
            self.last_ts_ns = ts_ns;
        }
    }

    fn merge(&mut self, other: &Self) {
        if other.count == 0 {
            return;
        }
        if self.count == 0 {
            self.min = other.min;
            self.max = other.max;
        } else {
            self.min = self.min.min(other.min);
            self.max = self.max.max(other.max);
        }
        self.count = self.count.saturating_add(other.count);
        self.sum = self.sum.saturating_add(other.sum);
        if other.last_ts_ns >= self.last_ts_ns {
            self.last = other.last;
            self.last_ts_ns = other.last_ts_ns;
        }
    }

    fn to_json(&self) -> Value {
        let avg = if self.count > 0 {
            self.sum as f64 / self.count as f64
        } else {
            0.0
        };
        json!({
            "start_ts_ns": self.start_ts_ns,
            "count": self.count,
            "min": self.min,
            "max": self.max,
            "sum": self.sum,
            "avg": avg,
            "last": self.last,
        })
    }
}

fn bucket_start(ts_ns: i64, bucket_ns: u64) -> i64 {
    let width = bucket_ns.max(1) as i64;
    ts_ns.div_euclid(width) * width
}

fn merge_bound(current: Option<i64>, other: Option<i64>, pick: fn(i64, i64) -> i64) -> Option<i64> {
    match (current, other) {
        (Some(left), Some(right)) => Some(pick(left, right)),
        (Some(value), None) | (None, Some(value)) => Some(value),
        (None, None) => None,
    }
}

fn series_group_key(values: &Value, group_by: Option<&str>) -> (String, bool, bool) {
    let Some(field) = group_by else {
        return ("all".to_string(), false, false);
    };
    let Some(object) = values.as_object() else {
        return ("(null)".to_string(), true, false);
    };
    match object.get(field) {
        None | Some(Value::Null) => ("(null)".to_string(), true, false),
        Some(Value::String(text)) => (truncate_value(text), false, false),
        Some(Value::Number(number)) => (number.to_string(), false, false),
        Some(Value::Bool(flag)) => (flag.to_string(), false, false),
        Some(Value::Object(_)) => ("(object)".to_string(), false, true),
        Some(Value::Array(_)) => ("(array)".to_string(), false, true),
    }
}

/// Validate and normalize series specs.
pub fn normalize_jfr_series_specs(specs: &[JfrSeriesSpec]) -> Result<Vec<JfrSeriesSpec>> {
    if specs.len() > MAX_JFR_SERIES_SPECS {
        bail!(
            "jfr_series has {} entries; at most {MAX_JFR_SERIES_SPECS} series specs are supported",
            specs.len()
        );
    }
    let mut names = std::collections::BTreeSet::new();
    let mut normalized = Vec::with_capacity(specs.len());
    for raw in specs {
        let name = raw.name.trim();
        if name.is_empty() || name.chars().count() > 64 {
            bail!(
                "invalid jfr series name {:?}: use 1..=64 characters",
                raw.name
            );
        }
        if !names.insert(name.to_string()) {
            bail!("duplicate jfr series name {name:?}");
        }
        let event = normalize_jfr_event_names(std::slice::from_ref(&raw.event))?
            .into_iter()
            .next()
            .context("missing jfr series event")?;
        let field = normalize_field_name(&raw.field)
            .with_context(|| format!("jfr series {name:?}: invalid field"))?;
        let group_by = raw
            .group_by
            .as_deref()
            .map(normalize_field_name)
            .transpose()
            .with_context(|| format!("jfr series {name:?}: invalid group_by"))?;
        let bucket_ms = raw.bucket_ms.unwrap_or(DEFAULT_JFR_SERIES_BUCKET_MS);
        if !(MIN_JFR_SERIES_BUCKET_MS..=MAX_JFR_SERIES_BUCKET_MS).contains(&bucket_ms) {
            bail!(
                "jfr series {name:?}: bucket_ms must be in \
                 {MIN_JFR_SERIES_BUCKET_MS}..={MAX_JFR_SERIES_BUCKET_MS}"
            );
        }
        normalized.push(JfrSeriesSpec {
            name: name.to_string(),
            event,
            field,
            group_by,
            bucket_ms: Some(bucket_ms),
        });
    }
    Ok(normalized)
}

/// Parse per-group time series for `specs` from the same `jfr print --json`
/// output used for the custom-event aggregate.
///
/// `window_ns` is the capture duration.  It guarantees that a wide window does
/// not produce an unbounded point count: the effective bucket is widened to at
/// most [`MAX_JFR_SERIES_BUCKETS`] buckets across the window.  All JVMs in one
/// capture are parsed with the same window, so their buckets align.
pub fn parse_jfr_custom_series(
    json: &str,
    specs: &[JfrSeriesSpec],
    window_ns: u64,
) -> Result<BTreeMap<String, JfrSeriesSummary>> {
    let specs = normalize_jfr_series_specs(specs)?;
    let value: Value = serde_json::from_str(json).context("parsing custom JFR series JSON")?;
    let events = value
        .get("recording")
        .and_then(|recording| recording.get("events"))
        .and_then(Value::as_array)
        .context("custom JFR JSON has no recording.events array")?;

    let min_bucket_ns = minimum_bucket_ns(window_ns);
    let mut summaries: BTreeMap<String, JfrSeriesSummary> = specs
        .iter()
        .map(|spec| {
            let requested = spec.bucket_ms.unwrap_or(DEFAULT_JFR_SERIES_BUCKET_MS) * 1_000_000;
            (
                spec.name.clone(),
                JfrSeriesSummary::new(spec, requested, requested.max(min_bucket_ns)),
            )
        })
        .collect();

    for event in events {
        let Some(event_type) = event.get("type").and_then(Value::as_str) else {
            continue;
        };
        let Some(values) = event.get("values") else {
            continue;
        };
        for summary in summaries.values_mut() {
            if summary.event == event_type {
                summary.record_event(values);
            }
        }
    }
    for summary in summaries.values_mut() {
        summary.coalesce();
    }
    Ok(summaries)
}

fn minimum_bucket_ns(window_ns: u64) -> u64 {
    let raw =
        window_ns.saturating_add(MAX_JFR_SERIES_BUCKETS as u64 - 1) / MAX_JFR_SERIES_BUCKETS as u64;
    let rounded_ms = raw.saturating_add(999_999) / 1_000_000;
    rounded_ms.max(1) * 1_000_000
}

/// Merge another per-JVM series map into `target`.
pub(crate) fn merge_custom_series_maps(
    target: &mut BTreeMap<String, JfrSeriesSummary>,
    other: &BTreeMap<String, JfrSeriesSummary>,
) {
    for (name, summary) in other {
        match target.get_mut(name) {
            Some(existing) => existing.merge(summary),
            // Clone, do not default-and-merge: the metadata (event, field,
            // requested width) must survive the first merge into an empty map.
            None => {
                target.insert(name.clone(), summary.clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> &'static str {
        include_str!("../tests/fixtures/jfr-custom-events.json")
    }

    fn spec(name: &str, field: &str, group_by: Option<&str>, bucket_ms: u64) -> JfrSeriesSpec {
        JfrSeriesSpec {
            name: name.to_string(),
            event: "com.example.QueueEnqueue".to_string(),
            field: field.to_string(),
            group_by: group_by.map(str::to_string),
            bucket_ms: Some(bucket_ms),
        }
    }

    #[test]
    fn series_groups_and_counts_rejects() {
        let specs = [
            spec("occupancy", "occupancy", Some("queue"), 100),
            spec("seq", "seq", None, 100),
        ];
        let series = parse_jfr_custom_series(fixture(), &specs, 1_000_000_000).unwrap();
        assert_eq!(series.len(), 2);

        let occupancy = &series["occupancy"];
        assert_eq!(occupancy.events_seen, 3);
        assert_eq!(occupancy.events, 2);
        assert_eq!(occupancy.nulls, 1);
        assert_eq!(occupancy.groups.len(), 1);
        let ring = &occupancy.groups["ring-0"];
        assert_eq!(ring.count, 2);
        assert_eq!(ring.min, 2);
        assert_eq!(ring.max, 4);
        assert_eq!(ring.sum, 6);
        assert_eq!(ring.last, 4);

        let seq = &series["seq"];
        assert_eq!(seq.events, 3);
        assert_eq!(seq.groups["all"].count, 3);
        assert_eq!(seq.groups["all"].max, 3);
    }

    #[test]
    fn non_integer_values_are_not_coerced() {
        let json = r#"{"recording":{"events":[
          {"type":"app.Q","values":{"startTime":"2026-12-10T13:05:05.000000000+01:00","v":1}},
          {"type":"app.Q","values":{"startTime":"2026-12-10T13:05:05.001000000+01:00","v":null}},
          {"type":"app.Q","values":{"startTime":"2026-12-10T13:05:05.002000000+01:00","v":1.5}},
          {"type":"app.Q","values":{"startTime":"2026-12-10T13:05:05.003000000+01:00","v":"7"}},
          {"type":"app.Q","values":{"v":9}},
          {"type":"app.Q","values":{"startTime":"not-a-time","v":9}}
        ]}}"#;
        let specs = [JfrSeriesSpec {
            name: "v".into(),
            event: "app.Q".into(),
            field: "v".into(),
            group_by: None,
            bucket_ms: Some(10),
        }];
        let series = &parse_jfr_custom_series(json, &specs, 1_000_000_000).unwrap()["v"];
        assert_eq!(series.events, 1);
        assert_eq!(series.nulls, 1);
        assert_eq!(series.non_numeric, 2);
        assert_eq!(series.missing_timestamp, 2);
        assert_eq!(series.groups["all"].sum, 1);
    }

    #[test]
    fn group_overflow_is_explicit_and_merged() {
        let events: Vec<String> = (0..(MAX_JFR_SERIES_GROUPS + 4))
            .map(|index| {
                format!(
                    r#"{{"type":"app.Q","values":{{"startTime":"2026-12-10T13:05:05.{:09}+01:00","v":1,"q":"q{index}"}}}}"#,
                    index * 1_000_000
                )
            })
            .collect();
        let json = format!(r#"{{"recording":{{"events":[{}]}}}}"#, events.join(","));
        let specs = [JfrSeriesSpec {
            name: "v".into(),
            event: "app.Q".into(),
            field: "v".into(),
            group_by: Some("q".into()),
            bucket_ms: Some(100),
        }];
        let series = &parse_jfr_custom_series(&json, &specs, 1_000_000_000).unwrap()["v"];
        assert!(series.groups_truncated);
        assert_eq!(series.groups.len(), MAX_JFR_SERIES_GROUPS + 1);
        assert_eq!(series.groups[OTHER_GROUP].count, 4);
    }

    #[test]
    fn buckets_are_coalesced_not_truncated() {
        let events: Vec<String> = (0..(MAX_JFR_SERIES_BUCKETS + 20))
            .map(|index| {
                format!(
                    r#"{{"type":"app.Q","values":{{"startTime":"2026-12-10T13:05:05.{:09}+01:00","v":1}}}}"#,
                    index * 1_000_000
                )
            })
            .collect();
        let json = format!(r#"{{"recording":{{"events":[{}]}}}}"#, events.join(","));
        let specs = [JfrSeriesSpec {
            name: "v".into(),
            event: "app.Q".into(),
            field: "v".into(),
            group_by: None,
            bucket_ms: Some(1),
        }];
        let series = &parse_jfr_custom_series(&json, &specs, 0).unwrap()["v"];
        assert!(series.groups["all"].buckets.len() <= MAX_JFR_SERIES_BUCKETS);
        assert_eq!(
            series.groups["all"].count,
            (MAX_JFR_SERIES_BUCKETS + 20) as u64
        );
        assert!(series.bucket_ns > 1_000_000, "276 one-ms buckets coalesce");
    }

    #[test]
    fn merging_jvms_adds_counts_and_preserves_buckets() {
        let specs = [spec("occupancy", "occupancy", Some("queue"), 100)];
        let left = parse_jfr_custom_series(fixture(), &specs, 1_000_000_000).unwrap();
        let right = parse_jfr_custom_series(
            r#"{"recording":{"events":[
                {"type":"com.example.QueueEnqueue","values":{
                    "startTime":"2026-12-10T13:05:05.906882842+01:00",
                    "queue":"ring-0","occupancy":4
                }}
            ]}}"#,
            &specs,
            1_000_000_000,
        )
        .unwrap();
        let mut merged = BTreeMap::new();
        merge_custom_series_maps(&mut merged, &left);
        merge_custom_series_maps(&mut merged, &right);
        let series = &merged["occupancy"];
        assert_eq!(series.event, "com.example.QueueEnqueue");
        assert_eq!(series.field, "occupancy");
        assert_eq!(series.requested_bucket_ns, 100_000_000);
        assert_eq!(series.events, 3);
        assert_eq!(series.groups["ring-0"].count, 3);
        assert_eq!(series.groups["ring-0"].sum, 10);
        assert_eq!(series.groups["ring-0"].max, 4);
    }

    #[test]
    fn specs_are_validated() {
        let mut specs = [spec("s", "v", None, 100)];
        assert!(normalize_jfr_series_specs(&specs).is_ok());
        specs[0].bucket_ms = Some(0);
        assert!(normalize_jfr_series_specs(&specs).is_err());
        specs[0].bucket_ms = Some(100);
        let duplicate = [spec("s", "v", None, 100), spec("s", "w", None, 100)];
        assert!(normalize_jfr_series_specs(&duplicate).is_err());
        let mut bad_event = spec("s", "v", None, 100);
        bad_event.event = "a,b".into();
        assert!(normalize_jfr_series_specs(&[bad_event]).is_err());
    }

    #[test]
    fn minimum_bucket_is_derived_from_the_window() {
        assert_eq!(minimum_bucket_ns(0), 1_000_000);
        assert_eq!(minimum_bucket_ns(1_000_000_000), 4_000_000);
        assert!(minimum_bucket_ns(60_000_000_000) >= 235_000_000);
    }
}
