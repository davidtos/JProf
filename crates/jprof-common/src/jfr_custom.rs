//! Generic custom JFR event aggregation.
//!
//! The standard JFR sidecar in [`crate::jfr`] knows the JDK event types it
//! wants.  This module is the generic counterpart: the caller names any JFR
//! event type (for example `com.example.QueueEnqueue`) and gets a bounded,
//! schema-free aggregate of its `values` object.  There is no application
//! specific event name or field name in this module.
//!
//! The aggregate is deliberately lossy and bounded:
//!
//! * at most [`MAX_JFR_CUSTOM_EVENT_TYPES`] requested event types,
//! * at most [`MAX_JFR_CUSTOM_EVENTS_PER_TYPE`] parsed events per type,
//! * at most [`MAX_JFR_CUSTOM_FIELDS`] fields per type,
//! * at most [`MAX_JFR_CUSTOM_TOP_VALUES`] retained scalar values per field,
//! * scalar values longer than [`MAX_JFR_CUSTOM_VALUE_CHARS`] are truncated.
//!
//! It is meant for discovery and coarse distribution (counts, types, min/max,
//! top values), not for retaining every event.  A caller that needs exact
//! per-event rows should use a purpose-built probe or a stronger event
//! contract; silently pretending the bounded top list is the full population
//! would be wrong.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// Maximum number of custom JFR event types requested in one capture.
pub const MAX_JFR_CUSTOM_EVENT_TYPES: usize = 16;

/// Maximum number of events parsed for one custom event type.
pub const MAX_JFR_CUSTOM_EVENTS_PER_TYPE: u64 = 20_000;

/// Maximum number of distinct fields retained for one event type.
pub const MAX_JFR_CUSTOM_FIELDS: usize = 64;

/// Maximum number of scalar top values retained for one field.
pub const MAX_JFR_CUSTOM_TOP_VALUES: usize = 10;

/// Maximum characters retained for one scalar top value.
pub const MAX_JFR_CUSTOM_VALUE_CHARS: usize = 160;

/// Maximum `jfr print --json` output accepted for the custom-event pass.
pub const MAX_JFR_CUSTOM_JSON_BYTES: usize = 64 * 1024 * 1024;

/// Maximum number of start/end pairing specifications in one capture.
pub const MAX_JFR_PAIR_SPECS: usize = 8;

/// Maximum number of key fields in one pairing specification.
pub const MAX_JFR_PAIR_KEY_FIELDS: usize = 4;

/// Maximum number of unmatched starts retained per pairing specification.
pub const MAX_JFR_PAIR_INFLIGHT: usize = 10_000;

/// Maximum number of slow outliers retained per pairing specification.
pub const MAX_JFR_PAIR_OUTLIERS: usize = 10;

/// Maximum number of start/end events considered for one pairing spec.
pub const MAX_JFR_PAIR_EVENTS: u64 = 100_000;

/// Aggregate for one arbitrary JFR event type.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrCustomEventSummary {
    pub event_count: u64,
    pub events_truncated: bool,
    pub fields_truncated: bool,
    #[serde(default)]
    pub fields: BTreeMap<String, JfrCustomFieldSummary>,
}

/// Numeric range for integer-valued fields.  Floating-point values are counted
/// in `types` but do not contribute to this range, which keeps the summary
/// exact-integer and avoids pretending float min/max are exact.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrCustomNumericSummary {
    pub count: u64,
    pub min: Option<i64>,
    pub max: Option<i64>,
    pub sum: i64,
}

/// Aggregate for one field of one custom event type.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrCustomFieldSummary {
    pub observed: u64,
    pub nulls: u64,
    #[serde(default)]
    pub types: BTreeMap<String, u64>,
    /// A bounded, first-seen sample of scalar values.  It is not guaranteed to
    /// be the true global top N; `values_truncated` says values were dropped.
    #[serde(default)]
    pub top_values: BTreeMap<String, u64>,
    pub other_values: u64,
    pub values_truncated: bool,
    pub numeric: JfrCustomNumericSummary,
}

impl JfrCustomFieldSummary {
    fn record_value(&mut self, field: &str, value: &Value) {
        self.observed = self.observed.saturating_add(1);
        match value {
            Value::Null => {
                self.nulls = self.nulls.saturating_add(1);
            }
            Value::String(text) => {
                *self.types.entry("string".to_string()).or_insert(0) += 1;
                if field != "startTime" {
                    self.record_top_value(text);
                }
            }
            Value::Number(number) => {
                *self.types.entry("number".to_string()).or_insert(0) += 1;
                if let Some(integer) = number.as_i64() {
                    self.numeric.count = self.numeric.count.saturating_add(1);
                    self.numeric.min = Some(
                        self.numeric
                            .min
                            .map(|current| current.min(integer))
                            .unwrap_or(integer),
                    );
                    self.numeric.max = Some(
                        self.numeric
                            .max
                            .map(|current| current.max(integer))
                            .unwrap_or(integer),
                    );
                    self.numeric.sum = self.numeric.sum.saturating_add(integer);
                }
                self.record_top_value(&number.to_string());
            }
            Value::Bool(flag) => {
                *self.types.entry("boolean".to_string()).or_insert(0) += 1;
                self.record_top_value(if *flag { "true" } else { "false" });
            }
            Value::Object(object) => {
                *self.types.entry("object".to_string()).or_insert(0) += 1;
                if let Some(label) = object_label(object) {
                    self.record_top_value(&label);
                }
            }
            Value::Array(_) => {
                *self.types.entry("array".to_string()).or_insert(0) += 1;
            }
        }
    }

    fn record_top_value(&mut self, raw: &str) {
        let value = truncate_value(raw);
        if let Some(count) = self.top_values.get_mut(&value) {
            *count = count.saturating_add(1);
            return;
        }
        if self.top_values.len() < MAX_JFR_CUSTOM_TOP_VALUES {
            self.top_values.insert(value, 1);
        } else {
            self.other_values = self.other_values.saturating_add(1);
            self.values_truncated = true;
        }
    }

    fn merge(&mut self, other: &Self) {
        self.observed = self.observed.saturating_add(other.observed);
        self.nulls = self.nulls.saturating_add(other.nulls);
        merge_counts(&mut self.types, &other.types);
        self.other_values = self.other_values.saturating_add(other.other_values);
        self.values_truncated |= other.values_truncated;
        self.numeric.count = self.numeric.count.saturating_add(other.numeric.count);
        self.numeric.min = match (self.numeric.min, other.numeric.min) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        self.numeric.max = match (self.numeric.max, other.numeric.max) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        self.numeric.sum = self.numeric.sum.saturating_add(other.numeric.sum);
        merge_counts(&mut self.top_values, &other.top_values);
        self.trim_top_values();
    }

    fn trim_top_values(&mut self) {
        if self.top_values.len() <= MAX_JFR_CUSTOM_TOP_VALUES {
            return;
        }
        let mut entries: Vec<(String, u64)> = self
            .top_values
            .iter()
            .map(|(value, count)| (value.clone(), *count))
            .collect();
        entries.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let keep: BTreeMap<String, u64> = entries
            .iter()
            .take(MAX_JFR_CUSTOM_TOP_VALUES)
            .cloned()
            .collect();
        let dropped: u64 = entries
            .iter()
            .skip(MAX_JFR_CUSTOM_TOP_VALUES)
            .map(|(_, count)| *count)
            .sum();
        self.top_values = keep;
        if dropped > 0 {
            self.other_values = self.other_values.saturating_add(dropped);
            self.values_truncated = true;
        }
    }

    fn to_json(&self) -> Value {
        let mut top_values: Vec<Value> = self
            .top_values
            .iter()
            .map(|(value, count)| json!({"value": value, "count": count}))
            .collect();
        top_values.sort_by(|a, b| {
            b["count"]
                .as_u64()
                .cmp(&a["count"].as_u64())
                .then_with(|| a["value"].as_str().cmp(&b["value"].as_str()))
        });
        json!({
            "observed": self.observed,
            "nulls": self.nulls,
            "types": self.types,
            "top_values": top_values,
            "other_values": self.other_values,
            "values_truncated": self.values_truncated,
            "numeric": {
                "count": self.numeric.count,
                "min": self.numeric.min,
                "max": self.numeric.max,
                "sum": self.numeric.sum,
            },
        })
    }
}

impl JfrCustomEventSummary {
    fn record_event(&mut self, values: &Value) {
        if self.event_count >= MAX_JFR_CUSTOM_EVENTS_PER_TYPE {
            self.events_truncated = true;
            return;
        }
        self.event_count = self.event_count.saturating_add(1);
        let Some(values) = values.as_object() else {
            return;
        };
        for (field, value) in values {
            if !self.fields.contains_key(field) {
                if self.fields.len() >= MAX_JFR_CUSTOM_FIELDS {
                    self.fields_truncated = true;
                    continue;
                }
                self.fields
                    .insert(field.clone(), JfrCustomFieldSummary::default());
            }
            if let Some(summary) = self.fields.get_mut(field) {
                summary.record_value(field, value);
            }
        }
    }

    fn merge(&mut self, other: &Self) {
        self.event_count = self.event_count.saturating_add(other.event_count);
        self.events_truncated |= other.events_truncated;
        self.fields_truncated |= other.fields_truncated;
        for (field, summary) in &other.fields {
            if let Some(existing) = self.fields.get_mut(field) {
                existing.merge(summary);
            } else if self.fields.len() < MAX_JFR_CUSTOM_FIELDS {
                self.fields.insert(field.clone(), summary.clone());
            } else {
                self.fields_truncated = true;
            }
        }
    }

    /// Stable JSON shape stored under `sessions.config_json.jfr.custom_events`.
    pub fn to_json(&self) -> Value {
        let fields: Map<String, Value> = self
            .fields
            .iter()
            .map(|(field, summary)| (field.clone(), summary.to_json()))
            .collect();
        json!({
            "event_count": self.event_count,
            "events_truncated": self.events_truncated,
            "fields_truncated": self.fields_truncated,
            "fields": fields,
        })
    }
}

/// Caller-supplied recipe for pairing two application JFR event types.
///
/// This is deliberately schema-free with respect to the application: the
/// caller names the start/end event types and the key fields.  The default
/// timestamp is the event's standard JFR `startTime`; a `timestamp_field` can
/// select a numeric or ISO-8601 field instead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JfrPairSpec {
    pub name: String,
    pub start_event: String,
    pub end_event: String,
    pub key_fields: Vec<String>,
    #[serde(default)]
    pub timestamp_field: Option<String>,
}

/// One slow start/end pair retained as an outlier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrPairOutlier {
    pub key_values: BTreeMap<String, String>,
    pub start_ts_ns: i64,
    pub end_ts_ns: i64,
    pub latency_ns: i64,
}

/// Bounded pairing result for one [`JfrPairSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JfrPairSummary {
    pub start_event: String,
    pub end_event: String,
    pub matched: u64,
    pub unmatched_starts: u64,
    pub unmatched_ends: u64,
    pub negative_latency: u64,
    pub missing_key_fields: u64,
    pub non_scalar_key_fields: u64,
    pub missing_timestamp: u64,
    pub overwrites: u64,
    pub inflight_overflow: u64,
    pub events_truncated: bool,
    pub total_ns: u64,
    pub max_ns: u64,
    #[serde(default)]
    pub histogram: Vec<i64>,
    #[serde(default)]
    pub outliers: Vec<JfrPairOutlier>,
}

impl Default for JfrPairSummary {
    fn default() -> Self {
        Self {
            start_event: String::new(),
            end_event: String::new(),
            matched: 0,
            unmatched_starts: 0,
            unmatched_ends: 0,
            negative_latency: 0,
            missing_key_fields: 0,
            non_scalar_key_fields: 0,
            missing_timestamp: 0,
            overwrites: 0,
            inflight_overflow: 0,
            events_truncated: false,
            total_ns: 0,
            max_ns: 0,
            histogram: vec![0; crate::handoff::HANDOFF_BUCKETS],
            outliers: Vec::new(),
        }
    }
}

impl JfrPairSummary {
    fn new(spec: &JfrPairSpec) -> Self {
        Self {
            start_event: spec.start_event.clone(),
            end_event: spec.end_event.clone(),
            ..Self::default()
        }
    }

    fn record_latency(&mut self, latency_ns: i64, outlier: JfrPairOutlier) {
        self.matched = self.matched.saturating_add(1);
        self.total_ns = self.total_ns.saturating_add(latency_ns.max(0) as u64);
        self.max_ns = self.max_ns.max(latency_ns.max(0) as u64);
        let latency = latency_ns.max(0) as u64;
        if self.histogram.len() != crate::handoff::HANDOFF_BUCKETS {
            self.histogram = vec![0; crate::handoff::HANDOFF_BUCKETS];
        }
        self.histogram[crate::handoff::bucket_index(latency)] += 1;
        self.outliers.push(outlier);
        if self.outliers.len() >= MAX_JFR_PAIR_OUTLIERS * 2 {
            self.trim_outliers();
        }
    }

    fn trim_outliers(&mut self) {
        self.outliers
            .sort_by_key(|outlier| std::cmp::Reverse(outlier.latency_ns));
        self.outliers.truncate(MAX_JFR_PAIR_OUTLIERS);
    }

    fn merge(&mut self, other: &Self) {
        self.matched = self.matched.saturating_add(other.matched);
        self.unmatched_starts = self.unmatched_starts.saturating_add(other.unmatched_starts);
        self.unmatched_ends = self.unmatched_ends.saturating_add(other.unmatched_ends);
        self.negative_latency = self.negative_latency.saturating_add(other.negative_latency);
        self.missing_key_fields = self
            .missing_key_fields
            .saturating_add(other.missing_key_fields);
        self.non_scalar_key_fields = self
            .non_scalar_key_fields
            .saturating_add(other.non_scalar_key_fields);
        self.missing_timestamp = self
            .missing_timestamp
            .saturating_add(other.missing_timestamp);
        self.overwrites = self.overwrites.saturating_add(other.overwrites);
        self.inflight_overflow = self
            .inflight_overflow
            .saturating_add(other.inflight_overflow);
        self.events_truncated |= other.events_truncated;
        self.total_ns = self.total_ns.saturating_add(other.total_ns);
        self.max_ns = self.max_ns.max(other.max_ns);
        if self.histogram.len() != crate::handoff::HANDOFF_BUCKETS {
            self.histogram = vec![0; crate::handoff::HANDOFF_BUCKETS];
        }
        for (index, count) in other.histogram.iter().enumerate() {
            if let Some(target) = self.histogram.get_mut(index) {
                *target = target.saturating_add(*count);
            }
        }
        self.outliers.extend(other.outliers.iter().cloned());
        self.trim_outliers();
    }

    fn avg_ns(&self) -> Option<f64> {
        (self.matched > 0).then(|| self.total_ns as f64 / self.matched as f64)
    }

    fn p50_ns(&self) -> Option<f64> {
        crate::handoff::percentile_ns(&self.histogram, 50.0)
            .map(|value| value.min(self.max_ns as f64))
    }

    fn p99_ns(&self) -> Option<f64> {
        crate::handoff::percentile_ns(&self.histogram, 99.0)
            .map(|value| value.min(self.max_ns as f64))
    }

    /// Stable JSON shape stored under
    /// `sessions.config_json.jfr.custom_pairs.pairs.<name>`.
    pub fn to_json(&self) -> Value {
        let outliers: Vec<Value> = self
            .outliers
            .iter()
            .map(|outlier| {
                json!({
                    "key": key_label(&outlier.key_values),
                    "key_values": outlier.key_values,
                    "start_ts_ns": outlier.start_ts_ns,
                    "end_ts_ns": outlier.end_ts_ns,
                    "latency_ns": outlier.latency_ns,
                    "latency_us": outlier.latency_ns as f64 / 1_000.0,
                })
            })
            .collect();
        json!({
            "start_event": self.start_event,
            "end_event": self.end_event,
            "matched": self.matched,
            "unmatched_starts": self.unmatched_starts,
            "unmatched_ends": self.unmatched_ends,
            "negative_latency": self.negative_latency,
            "missing_key_fields": self.missing_key_fields,
            "non_scalar_key_fields": self.non_scalar_key_fields,
            "missing_timestamp": self.missing_timestamp,
            "overwrites": self.overwrites,
            "inflight_overflow": self.inflight_overflow,
            "events_truncated": self.events_truncated,
            "total_ns": self.total_ns,
            "max_ns": self.max_ns,
            "avg_ns": self.avg_ns(),
            "p50_ns": self.p50_ns(),
            "p99_ns": self.p99_ns(),
            "avg_us": self.avg_ns().map(|value| value / 1_000.0),
            "p50_us": self.p50_ns().map(|value| value / 1_000.0),
            "p99_us": self.p99_ns().map(|value| value / 1_000.0),
            "max_us": if self.matched > 0 { Some(self.max_ns as f64 / 1_000.0) } else { None },
            "histogram_buckets": crate::handoff::HANDOFF_BUCKETS,
            "max_outliers": MAX_JFR_PAIR_OUTLIERS,
            "outliers": outliers,
        })
    }
}

/// Parse an ISO-8601 timestamp as emitted by JFR (`startTime`), returning
/// nanoseconds since the Unix epoch.  This intentionally supports the subset
/// JFR emits (`YYYY-MM-DDTHH:MM:SS[.frac]Z` or `±HH:MM`); it does not replace a
/// general date-time library.
pub fn parse_jfr_timestamp_ns(value: &str) -> Result<i64> {
    let value = value.trim();
    let (date, rest) = value
        .split_once('T')
        .with_context(|| format!("invalid JFR timestamp {value:?}: missing 'T'"))?;
    let (time, offset) = if let Some(time) = rest.strip_suffix('Z') {
        (time, 0i64)
    } else {
        let mut split = None;
        for (index, ch) in rest.char_indices().skip(1) {
            if matches!(ch, '+' | '-') {
                split = Some(index);
                break;
            }
        }
        let Some(index) = split else {
            bail!("invalid JFR timestamp {value:?}: missing timezone");
        };
        let (time, zone) = rest.split_at(index);
        let sign = if zone.starts_with('-') { -1 } else { 1 };
        let zone = &zone[1..];
        let (hours, minutes) = zone
            .split_once(':')
            .or_else(|| {
                if zone.len() == 4 {
                    Some(zone.split_at(2))
                } else {
                    None
                }
            })
            .with_context(|| format!("invalid JFR timestamp {value:?}: bad offset"))?;
        let hours: i64 = hours
            .parse()
            .with_context(|| format!("invalid JFR timestamp {value:?}: bad offset hours"))?;
        let minutes: i64 = minutes
            .parse()
            .with_context(|| format!("invalid JFR timestamp {value:?}: bad offset minutes"))?;
        if hours > 23 || minutes > 59 {
            bail!("invalid JFR timestamp {value:?}: offset out of range");
        }
        (time, sign * (hours * 3_600 + minutes * 60))
    };

    let mut date_parts = date.split('-');
    let year: i64 = date_parts
        .next()
        .context("invalid JFR timestamp: missing year")?
        .parse()
        .context("invalid JFR timestamp: bad year")?;
    let month: u32 = date_parts
        .next()
        .context("invalid JFR timestamp: missing month")?
        .parse()
        .context("invalid JFR timestamp: bad month")?;
    let day: u32 = date_parts
        .next()
        .context("invalid JFR timestamp: missing day")?
        .parse()
        .context("invalid JFR timestamp: bad day")?;
    if date_parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        bail!("invalid JFR timestamp {value:?}: bad date");
    }

    let (clock, fraction) = time.split_once('.').unwrap_or((time, ""));
    let mut clock_parts = clock.split(':');
    let hour: i64 = clock_parts
        .next()
        .context("invalid JFR timestamp: missing hour")?
        .parse()
        .context("invalid JFR timestamp: bad hour")?;
    let minute: i64 = clock_parts
        .next()
        .context("invalid JFR timestamp: missing minute")?
        .parse()
        .context("invalid JFR timestamp: bad minute")?;
    let second: i64 = clock_parts
        .next()
        .context("invalid JFR timestamp: missing second")?
        .parse()
        .context("invalid JFR timestamp: bad second")?;
    if clock_parts.next().is_some() || hour > 23 || minute > 59 || second > 59 {
        bail!("invalid JFR timestamp {value:?}: bad time");
    }
    if fraction.len() > 9 || !fraction.chars().all(|ch| ch.is_ascii_digit()) {
        bail!("invalid JFR timestamp {value:?}: bad fractional seconds");
    }
    let fraction_ns: i64 = if fraction.is_empty() {
        0
    } else {
        format!("{fraction:0<9}")
            .parse()
            .context("invalid JFR timestamp: bad fractional seconds")?
    };

    let days = days_from_civil(year, month, day);
    let seconds = days
        .checked_mul(86_400)
        .and_then(|value| value.checked_add(hour * 3_600 + minute * 60 + second))
        .and_then(|value| value.checked_sub(offset))
        .context("JFR timestamp out of range")?;
    seconds
        .checked_mul(1_000_000_000)
        .and_then(|value| value.checked_add(fraction_ns))
        .context("JFR timestamp out of range")
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_index = (i64::from(month) + 9) % 12;
    let day_of_year = (153 * month_index + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// One in-flight start event while pairing.
struct InflightStart {
    ts_ns: i64,
    key_values: BTreeMap<String, String>,
}

struct PairState {
    spec: JfrPairSpec,
    summary: JfrPairSummary,
    inflight: BTreeMap<String, InflightStart>,
    events_seen: u64,
}

/// Validate and normalize start/end pairing specs.
pub fn normalize_jfr_pair_specs(specs: &[JfrPairSpec]) -> Result<Vec<JfrPairSpec>> {
    if specs.len() > MAX_JFR_PAIR_SPECS {
        bail!(
            "jfr_pairs has {} entries; at most {MAX_JFR_PAIR_SPECS} pairing specs are supported",
            specs.len()
        );
    }
    let mut names = BTreeSet::new();
    let mut normalized = Vec::with_capacity(specs.len());
    for raw in specs {
        let name = raw.name.trim();
        if name.is_empty() || name.chars().count() > 64 {
            bail!(
                "invalid jfr pairing name {:?}: use 1..=64 characters",
                raw.name
            );
        }
        if !names.insert(name.to_string()) {
            bail!("duplicate jfr pairing name {name:?}");
        }
        let start_event = normalize_jfr_event_names(std::slice::from_ref(&raw.start_event))?
            .into_iter()
            .next()
            .context("missing jfr pairing start event")?;
        let end_event = normalize_jfr_event_names(std::slice::from_ref(&raw.end_event))?
            .into_iter()
            .next()
            .context("missing jfr pairing end event")?;
        if start_event == end_event {
            bail!(
                "jfr pairing {name:?}: start_event and end_event must differ, both are                  {start_event:?}"
            );
        }
        if raw.key_fields.is_empty() || raw.key_fields.len() > MAX_JFR_PAIR_KEY_FIELDS {
            bail!(
                "jfr pairing {name:?}: key_fields must contain 1..={MAX_JFR_PAIR_KEY_FIELDS}                  field names"
            );
        }
        let mut key_fields = Vec::with_capacity(raw.key_fields.len());
        let mut seen_fields = BTreeSet::new();
        for raw_field in &raw.key_fields {
            let field = normalize_field_name(raw_field)
                .with_context(|| format!("jfr pairing {name:?}: invalid key field"))?;
            if !seen_fields.insert(field.clone()) {
                bail!("jfr pairing {name:?}: duplicate key field {field:?}");
            }
            key_fields.push(field);
        }
        let timestamp_field = raw
            .timestamp_field
            .as_deref()
            .map(normalize_field_name)
            .transpose()
            .with_context(|| format!("jfr pairing {name:?}: invalid timestamp_field"))?;
        normalized.push(JfrPairSpec {
            name: name.to_string(),
            start_event,
            end_event,
            key_fields,
            timestamp_field,
        });
    }
    Ok(normalized)
}

pub(crate) fn normalize_field_name(raw: &str) -> Result<String> {
    let field = raw.trim();
    if field.is_empty() || field.chars().count() > 128 {
        bail!("field name must be non-empty and at most 128 characters");
    }
    if !field
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '$' | '-' | '[' | ']'))
    {
        bail!(
            "field name {field:?} contains unsupported characters; use ASCII letters, digits,              '.', '_', '$', '-', '[' or ']'"
        );
    }
    Ok(field.to_string())
}

/// Parse start/end pairs for the supplied specs from the same `jfr print
/// --json` output used for the custom-event aggregate.
pub fn parse_jfr_custom_pairs(
    json: &str,
    specs: &[JfrPairSpec],
) -> Result<BTreeMap<String, JfrPairSummary>> {
    let specs = normalize_jfr_pair_specs(specs)?;
    let value: Value = serde_json::from_str(json).context("parsing custom JFR pair JSON")?;
    let events = value
        .get("recording")
        .and_then(|recording| recording.get("events"))
        .and_then(Value::as_array)
        .context("custom JFR JSON has no recording.events array")?;

    let mut states: Vec<PairState> = specs
        .iter()
        .map(|spec| PairState {
            spec: spec.clone(),
            summary: JfrPairSummary::new(spec),
            inflight: BTreeMap::new(),
            events_seen: 0,
        })
        .collect();

    for event in events {
        let Some(event_type) = event.get("type").and_then(Value::as_str) else {
            continue;
        };
        let values = event.get("values").cloned().unwrap_or(Value::Null);
        for state in &mut states {
            if event_type == state.spec.start_event {
                state.record_start(&values);
            } else if event_type == state.spec.end_event {
                state.record_end(&values);
            }
        }
    }

    let mut summaries = BTreeMap::new();
    for mut state in states {
        state.summary.unmatched_starts = state.inflight.len() as u64;
        state.summary.trim_outliers();
        summaries.insert(state.spec.name.clone(), state.summary);
    }
    Ok(summaries)
}

impl PairState {
    fn record_start(&mut self, values: &Value) {
        if self.events_seen >= MAX_JFR_PAIR_EVENTS {
            self.summary.events_truncated = true;
            return;
        }
        self.events_seen = self.events_seen.saturating_add(1);
        let key_values = match extract_key_values(values, &self.spec.key_fields) {
            Ok(values) => values,
            Err(KeyError::Missing) => {
                self.summary.missing_key_fields = self.summary.missing_key_fields.saturating_add(1);
                return;
            }
            Err(KeyError::NonScalar) => {
                self.summary.non_scalar_key_fields =
                    self.summary.non_scalar_key_fields.saturating_add(1);
                return;
            }
        };
        let Some(ts_ns) = extract_timestamp(values, self.spec.timestamp_field.as_deref()) else {
            self.summary.missing_timestamp = self.summary.missing_timestamp.saturating_add(1);
            return;
        };
        let key = key_string(&key_values);
        if !self.inflight.contains_key(&key) && self.inflight.len() >= MAX_JFR_PAIR_INFLIGHT {
            self.summary.inflight_overflow = self.summary.inflight_overflow.saturating_add(1);
            return;
        }
        if self
            .inflight
            .insert(key, InflightStart { ts_ns, key_values })
            .is_some()
        {
            self.summary.overwrites = self.summary.overwrites.saturating_add(1);
        }
    }

    fn record_end(&mut self, values: &Value) {
        if self.events_seen >= MAX_JFR_PAIR_EVENTS {
            self.summary.events_truncated = true;
            return;
        }
        self.events_seen = self.events_seen.saturating_add(1);
        let key_values = match extract_key_values(values, &self.spec.key_fields) {
            Ok(values) => values,
            Err(KeyError::Missing) => {
                self.summary.missing_key_fields = self.summary.missing_key_fields.saturating_add(1);
                return;
            }
            Err(KeyError::NonScalar) => {
                self.summary.non_scalar_key_fields =
                    self.summary.non_scalar_key_fields.saturating_add(1);
                return;
            }
        };
        let Some(ts_ns) = extract_timestamp(values, self.spec.timestamp_field.as_deref()) else {
            self.summary.missing_timestamp = self.summary.missing_timestamp.saturating_add(1);
            return;
        };
        let key = key_string(&key_values);
        let Some(start) = self.inflight.remove(&key) else {
            self.summary.unmatched_ends = self.summary.unmatched_ends.saturating_add(1);
            return;
        };
        let latency_ns = ts_ns.saturating_sub(start.ts_ns);
        if latency_ns < 0 {
            self.summary.negative_latency = self.summary.negative_latency.saturating_add(1);
            return;
        }
        self.summary.record_latency(
            latency_ns,
            JfrPairOutlier {
                key_values: start.key_values,
                start_ts_ns: start.ts_ns,
                end_ts_ns: ts_ns,
                latency_ns,
            },
        );
    }
}

enum KeyError {
    Missing,
    NonScalar,
}

fn extract_key_values(
    values: &Value,
    fields: &[String],
) -> std::result::Result<BTreeMap<String, String>, KeyError> {
    let Some(object) = values.as_object() else {
        return Err(KeyError::Missing);
    };
    let mut result = BTreeMap::new();
    for field in fields {
        let Some(value) = object.get(field) else {
            return Err(KeyError::Missing);
        };
        let text = match value {
            Value::String(text) => truncate_value(text),
            Value::Number(number) => number.to_string(),
            Value::Bool(flag) => flag.to_string(),
            Value::Null => return Err(KeyError::Missing),
            Value::Object(_) | Value::Array(_) => return Err(KeyError::NonScalar),
        };
        result.insert(field.clone(), text);
    }
    Ok(result)
}

fn key_string(values: &BTreeMap<String, String>) -> String {
    serde_json::to_string(values).unwrap_or_else(|_| format!("{values:?}"))
}

fn key_label(values: &BTreeMap<String, String>) -> String {
    values
        .iter()
        .map(|(field, value)| format!("{field}={value}"))
        .collect::<Vec<_>>()
        .join(";")
}

pub(crate) fn extract_timestamp(values: &Value, timestamp_field: Option<&str>) -> Option<i64> {
    let value = match timestamp_field {
        Some(field) => values.get(field)?,
        None => values.get("startTime")?,
    };
    if let Some(number) = value.as_i64() {
        return Some(number);
    }
    let text = value.as_str()?;
    text.parse::<i64>()
        .ok()
        .or_else(|| parse_jfr_timestamp_ns(text).ok())
}

/// Merge another per-JVM custom-pair map into `target`.
pub(crate) fn merge_custom_pair_maps(
    target: &mut BTreeMap<String, JfrPairSummary>,
    other: &BTreeMap<String, JfrPairSummary>,
) {
    for (name, summary) in other {
        target
            .entry(name.clone())
            .and_modify(|existing| existing.merge(summary))
            .or_insert_with(|| summary.clone());
    }
}

/// Validate and de-duplicate requested custom event names.
///
/// The names are passed to `jfr print --events` as a comma-separated filter and
/// to `JFR.start` as `+name#enabled=true`, so commas, semicolons, whitespace,
/// `#`, quotes and glob metacharacters are rejected rather than escaped.
pub fn normalize_jfr_event_names(events: &[String]) -> Result<Vec<String>> {
    if events.len() > MAX_JFR_CUSTOM_EVENT_TYPES {
        bail!(
            "jfr_events has {} entries; at most {MAX_JFR_CUSTOM_EVENT_TYPES} custom event \
             types are supported per capture",
            events.len()
        );
    }
    let mut seen = BTreeSet::new();
    let mut normalized = Vec::with_capacity(events.len());
    for raw in events {
        let name = raw.trim();
        if name.is_empty() {
            bail!("invalid jfr event name: names must be non-empty");
        }
        if name.chars().count() > 255 {
            bail!("invalid jfr event name {name:?}: names are capped at 255 characters");
        }
        if !name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '$' | '-'))
        {
            bail!(
                "invalid jfr event name {name:?}: use only ASCII letters, digits, '.', '_', '$' \
                 or '-' (commas, whitespace, '#', quotes and glob characters are reserved)"
            );
        }
        if !seen.insert(name.to_string()) {
            bail!("duplicate jfr event name {name:?}");
        }
        normalized.push(name.to_string());
    }
    Ok(normalized)
}

/// Parse the bounded aggregate of arbitrary custom JFR events.
///
/// `requested` is normalized first, so the returned map contains an entry for
/// every requested type even when it produced zero events.  Event types not in
/// `requested` are ignored; the caller explicitly chooses the set.
pub fn parse_jfr_custom_events(
    json: &str,
    requested: &[String],
) -> Result<BTreeMap<String, JfrCustomEventSummary>> {
    let requested = normalize_jfr_event_names(requested)?;
    let value: Value = serde_json::from_str(json).context("parsing custom JFR JSON")?;
    let events = value
        .get("recording")
        .and_then(|recording| recording.get("events"))
        .and_then(Value::as_array)
        .context("custom JFR JSON has no recording.events array")?;

    let mut summaries: BTreeMap<String, JfrCustomEventSummary> = requested
        .iter()
        .map(|name| (name.clone(), JfrCustomEventSummary::default()))
        .collect();
    for event in events {
        let Some(event_type) = event.get("type").and_then(Value::as_str) else {
            continue;
        };
        let Some(summary) = summaries.get_mut(event_type) else {
            continue;
        };
        let values = event.get("values").cloned().unwrap_or(Value::Null);
        summary.record_event(&values);
    }
    Ok(summaries)
}

/// Merge another per-JVM custom-event map into `target`.
pub(crate) fn merge_custom_event_maps(
    target: &mut BTreeMap<String, JfrCustomEventSummary>,
    other: &BTreeMap<String, JfrCustomEventSummary>,
) {
    for (event_type, summary) in other {
        target.entry(event_type.clone()).or_default().merge(summary);
    }
}

fn merge_counts(target: &mut BTreeMap<String, u64>, other: &BTreeMap<String, u64>) {
    for (key, count) in other {
        let current = target.get(key).copied().unwrap_or(0);
        target.insert(key.clone(), current.saturating_add(*count));
    }
}

fn object_label(object: &Map<String, Value>) -> Option<String> {
    // These are JFR's conventional thread/object labels, not application
    // fields.  Falling back to none keeps arbitrary nested objects bounded.
    object
        .get("javaName")
        .and_then(Value::as_str)
        .or_else(|| object.get("osName").and_then(Value::as_str))
        .or_else(|| object.get("name").and_then(Value::as_str))
        .map(truncate_value)
}

pub(crate) fn truncate_value(value: &str) -> String {
    let mut chars = value.chars();
    let truncated: String = chars.by_ref().take(MAX_JFR_CUSTOM_VALUE_CHARS).collect();
    if chars.next().is_some() {
        format!("{truncated}...")
    } else {
        truncated
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> &'static str {
        include_str!("../tests/fixtures/jfr-custom-events.json")
    }

    #[test]
    fn names_are_validated_and_deduplicated() {
        assert_eq!(
            normalize_jfr_event_names(&[
                "com.example.Queue".to_string(),
                "com.example.Queue$Inner".to_string()
            ])
            .unwrap(),
            vec!["com.example.Queue", "com.example.Queue$Inner"]
        );
        assert!(normalize_jfr_event_names(&["".to_string()]).is_err());
        assert!(normalize_jfr_event_names(&["a,b".to_string()]).is_err());
        assert!(normalize_jfr_event_names(&["a#b".to_string()]).is_err());
        assert!(normalize_jfr_event_names(&["a b".to_string()]).is_err());
        assert!(
            normalize_jfr_event_names(&["a".to_string(), "a".to_string()]).is_err(),
            "duplicates are not silently multiplied"
        );
        let too_many: Vec<String> = (0..=MAX_JFR_CUSTOM_EVENT_TYPES)
            .map(|index| format!("com.example.Event{index}"))
            .collect();
        assert!(normalize_jfr_event_names(&too_many).is_err());
    }

    #[test]
    fn arbitrary_event_fields_are_aggregated() {
        let requested = vec![
            "com.example.QueueEnqueue".to_string(),
            "com.example.QueueDequeue".to_string(),
            "com.example.Unobserved".to_string(),
        ];
        let summary = parse_jfr_custom_events(fixture(), &requested).unwrap();
        assert_eq!(summary.len(), 3);

        let enqueue = &summary["com.example.QueueEnqueue"];
        assert_eq!(enqueue.event_count, 3);
        assert!(!enqueue.events_truncated);
        assert_eq!(enqueue.fields["queue"].top_values["ring-0"], 3);
        assert_eq!(enqueue.fields["seq"].numeric.count, 3);
        assert_eq!(enqueue.fields["seq"].numeric.min, Some(1));
        assert_eq!(enqueue.fields["seq"].numeric.max, Some(3));
        assert_eq!(enqueue.fields["seq"].numeric.sum, 6);
        assert_eq!(enqueue.fields["occupancy"].types["number"], 2);
        assert_eq!(enqueue.fields["occupancy"].nulls, 1);
        assert_eq!(
            enqueue.fields["eventThread"].top_values["main"], 3,
            "conventional JFR object labels are retained"
        );

        let dequeue = &summary["com.example.QueueDequeue"];
        assert_eq!(dequeue.event_count, 1);
        assert_eq!(dequeue.fields["queue"].types["string"], 1);
        assert_eq!(dequeue.fields["seq"].numeric.max, Some(10));
        assert!(
            summary["com.example.Unobserved"].fields.is_empty(),
            "requested-but-unobserved types are explicit"
        );
    }

    #[test]
    fn unknown_events_are_ignored_and_missing_values_are_safe() {
        let requested = vec!["com.example.QueueEnqueue".to_string()];
        let json = r#"{"recording":{"events":[
            {"type":"com.example.Other","values":{"x":1}},
            {"type":"com.example.QueueEnqueue","values":{"queue":"a"}},
            {"type":"com.example.QueueEnqueue"},
            {"values":{"queue":"b"}}
        ]}}"#;
        let summary = parse_jfr_custom_events(json, &requested).unwrap();
        assert_eq!(summary["com.example.QueueEnqueue"].event_count, 2);
        assert_eq!(
            summary["com.example.QueueEnqueue"].fields["queue"].observed,
            1
        );
    }

    #[test]
    fn field_and_value_caps_are_explicit() {
        let requested = vec!["com.example.Big".to_string()];
        let events: Vec<Value> = (0..(MAX_JFR_CUSTOM_TOP_VALUES + 5))
            .map(|index| json!({"type":"com.example.Big","values":{"value":format!("v{index}")}}))
            .collect();
        let json = json!({"recording":{"events":events}}).to_string();
        let summary = parse_jfr_custom_events(&json, &requested).unwrap();
        let field = &summary["com.example.Big"].fields["value"];
        assert_eq!(field.observed, (MAX_JFR_CUSTOM_TOP_VALUES + 5) as u64);
        assert_eq!(field.top_values.len(), MAX_JFR_CUSTOM_TOP_VALUES);
        assert!(field.values_truncated);
        assert_eq!(field.other_values, 5);
    }

    #[test]
    fn jfr_timestamps_parse_to_epoch_nanos() {
        assert_eq!(parse_jfr_timestamp_ns("1970-01-01T00:00:00Z").unwrap(), 0);
        let offset = parse_jfr_timestamp_ns("2026-12-10T13:05:05.904882842+01:00").unwrap();
        let utc = parse_jfr_timestamp_ns("2026-12-10T12:05:05.904882842Z").unwrap();
        assert_eq!(offset, utc);
        assert_eq!(offset % 1_000_000_000, 904_882_842);
        assert_eq!(
            parse_jfr_timestamp_ns("2026-12-10T13:05:05.123Z").unwrap() % 1_000_000_000,
            123_000_000
        );
        assert!(parse_jfr_timestamp_ns("2026-12-10T13:05:05").is_err());
        assert!(parse_jfr_timestamp_ns("not-a-time").is_err());
    }

    #[test]
    fn pair_specs_are_validated() {
        let valid = JfrPairSpec {
            name: "ring".into(),
            start_event: "com.example.QueueEnqueue".into(),
            end_event: "com.example.QueueDequeue".into(),
            key_fields: vec!["queue".into(), "seq".into()],
            timestamp_field: None,
        };
        assert_eq!(
            normalize_jfr_pair_specs(std::slice::from_ref(&valid)).unwrap(),
            vec![valid.clone()]
        );
        let mut equal_events = valid.clone();
        equal_events.end_event = equal_events.start_event.clone();
        assert!(normalize_jfr_pair_specs(&[equal_events]).is_err());
        let mut duplicate_field = valid.clone();
        duplicate_field.key_fields = vec!["queue".into(), "queue".into()];
        assert!(normalize_jfr_pair_specs(&[duplicate_field]).is_err());
        let mut bad_timestamp = valid;
        bad_timestamp.timestamp_field = Some("not a field".into());
        assert!(normalize_jfr_pair_specs(&[bad_timestamp]).is_err());
    }

    #[test]
    fn pairs_match_by_configurable_key_and_report_bounded_latency() {
        let specs = [JfrPairSpec {
            name: "ring".into(),
            start_event: "com.example.QueueEnqueue".into(),
            end_event: "com.example.QueueDequeue".into(),
            key_fields: vec!["queue".into(), "seq".into()],
            timestamp_field: None,
        }];
        let json = r#"{"recording":{"events":[
          {"type":"com.example.QueueEnqueue","values":{"startTime":"2026-12-10T13:05:05.000000000+01:00","queue":"ring-0","seq":1}},
          {"type":"com.example.QueueDequeue","values":{"startTime":"2026-12-10T13:05:05.000010000+01:00","queue":"ring-0","seq":1}},
          {"type":"com.example.QueueEnqueue","values":{"startTime":"2026-12-10T13:05:05.000020000+01:00","queue":"ring-0","seq":2}},
          {"type":"com.example.QueueDequeue","values":{"startTime":"2026-12-10T13:05:05.000050000+01:00","queue":"ring-0","seq":2}},
          {"type":"com.example.QueueEnqueue","values":{"startTime":"2026-12-10T13:05:05.000060000+01:00","queue":"ring-0","seq":3}},
          {"type":"com.example.QueueDequeue","values":{"startTime":"2026-12-10T13:05:05.000070000+01:00","queue":"ring-0","seq":4}},
          {"type":"com.example.QueueEnqueue","values":{"startTime":"2026-12-10T13:05:05.000100000+01:00","queue":"ring-0","seq":5}},
          {"type":"com.example.QueueDequeue","values":{"startTime":"2026-12-10T13:05:05.000090000+01:00","queue":"ring-0","seq":5}},
          {"type":"com.example.QueueEnqueue","values":{"startTime":"2026-12-10T13:05:05.000110000+01:00","queue":"ring-0"}},
          {"type":"com.example.QueueEnqueue","values":{"queue":"ring-0","seq":6}}
        ]}}"#;
        let pairs = parse_jfr_custom_pairs(json, &specs).unwrap();
        let summary = &pairs["ring"];
        assert_eq!(summary.matched, 2);
        assert_eq!(summary.total_ns, 40_000);
        assert_eq!(summary.max_ns, 30_000);
        assert_eq!(summary.unmatched_starts, 1);
        assert_eq!(summary.unmatched_ends, 1);
        assert_eq!(summary.negative_latency, 1);
        assert_eq!(summary.missing_key_fields, 1);
        assert_eq!(summary.missing_timestamp, 1);
        assert_eq!(summary.outliers.len(), 2);
        assert_eq!(summary.outliers[0].latency_ns, 30_000);
        assert_eq!(summary.outliers[0].key_values["seq"], "2");
        let json = summary.to_json();
        assert_eq!(json["matched"], 2);
        assert!(json["p50_us"].as_f64().unwrap() > 10.0);
        assert!(json["p99_us"].as_f64().unwrap() > 20.0);
        assert!(json["p99_us"].as_f64().unwrap() <= json["max_us"].as_f64().unwrap());
    }

    #[test]
    fn pair_maps_merge_like_the_per_jvm_summary() {
        let specs = [JfrPairSpec {
            name: "ring".into(),
            start_event: "com.example.Start".into(),
            end_event: "com.example.End".into(),
            key_fields: vec!["id".into()],
            timestamp_field: Some("ts".into()),
        }];
        let left = parse_jfr_custom_pairs(
            r#"{"recording":{"events":[
                {"type":"com.example.Start","values":{"id":"a","ts":100}},
                {"type":"com.example.End","values":{"id":"a","ts":150}}
            ]}}"#,
            &specs,
        )
        .unwrap();
        let right = parse_jfr_custom_pairs(
            r#"{"recording":{"events":[
                {"type":"com.example.Start","values":{"id":"b","ts":200}},
                {"type":"com.example.End","values":{"id":"b","ts":500}}
            ]}}"#,
            &specs,
        )
        .unwrap();
        let mut merged = left;
        merge_custom_pair_maps(&mut merged, &right);
        let summary = &merged["ring"];
        assert_eq!(summary.matched, 2);
        assert_eq!(summary.total_ns, 350);
        assert_eq!(summary.max_ns, 300);
        assert_eq!(summary.outliers[0].latency_ns, 300);
    }

    #[test]
    fn pairs_support_an_explicit_numeric_timestamp_field() {
        let specs = [JfrPairSpec {
            name: "ring".into(),
            start_event: "com.example.Start".into(),
            end_event: "com.example.End".into(),
            key_fields: vec!["id".into()],
            timestamp_field: Some("ts".into()),
        }];
        let json = r#"{"recording":{"events":[
          {"type":"com.example.Start","values":{"id":"a","ts":1000}},
          {"type":"com.example.End","values":{"id":"a","ts":1500}},
          {"type":"com.example.Start","values":{"id":"b","ts":2000}},
          {"type":"com.example.End","values":{"id":"b","ts":1800}}
        ]}}"#;
        let summary = &parse_jfr_custom_pairs(json, &specs).unwrap()["ring"];
        assert_eq!(summary.matched, 1);
        assert_eq!(summary.max_ns, 500);
        assert_eq!(summary.negative_latency, 1);
    }

    #[test]
    fn merging_preserves_counts_and_ranges() {
        let requested = vec!["com.example.QueueEnqueue".to_string()];
        let mut left = parse_jfr_custom_events(fixture(), &requested).unwrap();
        let right = parse_jfr_custom_events(
            r#"{"recording":{"events":[
                {"type":"com.example.QueueEnqueue","values":{
                    "queue":"ring-1","seq":9,"occupancy":4,"kind":"enqueue"
                }}
            ]}}"#,
            &requested,
        )
        .unwrap();
        merge_custom_event_maps(&mut left, &right);
        let merged = &left["com.example.QueueEnqueue"];
        assert_eq!(merged.event_count, 4);
        assert_eq!(merged.fields["seq"].numeric.min, Some(1));
        assert_eq!(merged.fields["seq"].numeric.max, Some(9));
        assert_eq!(merged.fields["queue"].top_values["ring-1"], 1);
    }
}
