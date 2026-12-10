//! `jprof sample`: generic counter sampler for out-of-process collectors.
//!
//! Reads `u64` values at fixed offsets from a mapped file (a `/dev/shm` ring, a
//! stats file exported by another process, ...) on a fixed cadence, optionally
//! derives `(a - b) mod modulus` for free-running ring indices, and pushes the
//! samples to a live daemon session via `ingest_series`.
//!
//! The sampler knows nothing about rings, DPDK or io_uring: the spec file names
//! the counters and offsets.  That is the "plugin" payload — data, not code.

use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use clap::Args;
use jprof_common::{mono_now_ns, SeriesSample};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::DaemonRpc;

const MAX_COUNTERS: usize = 32;
const MAX_DERIVED: usize = 32;
const MAX_SAMPLE_MS: u64 = 1000;
const MAX_DURATION_SECS: u64 = 3600;
const MAX_NAME_LEN: usize = 64;
const FLUSH_SAMPLES: usize = 512;

#[derive(Debug, Args)]
pub struct SampleArgs {
    /// JSON spec describing the file and the counters to sample.
    #[arg(long, value_name = "PATH")]
    spec: PathBuf,

    /// Session id that the samples are attached to.
    #[arg(long)]
    session: String,

    /// Unix socket of a running jprof daemon.
    #[arg(long, default_value = jprof_daemon::DEFAULT_SOCKET, value_name = "PATH")]
    socket: PathBuf,

    /// How long to sample, in seconds (1..=3600).
    #[arg(long, default_value_t = 10)]
    duration: u64,

    /// Override the spec's `sample_ms` cadence.
    #[arg(long, value_name = "MS")]
    interval_ms: Option<u64>,

    /// Print the run summary as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Deserialize)]
struct SamplerSpec {
    /// Stable source name stored with every sample (defaults to the file stem).
    #[serde(default)]
    source: Option<String>,
    /// File holding the counters (a `/dev/shm` ring, a mapped stats file, ...).
    path: PathBuf,
    #[serde(default = "default_sample_ms")]
    sample_ms: u64,
    /// Optional group key applied to every sample (for example a ring name).
    #[serde(default)]
    group: Option<String>,
    counters: Vec<CounterSpec>,
    #[serde(default)]
    derived: Vec<DerivedSpec>,
}

fn default_sample_ms() -> u64 {
    10
}

#[derive(Debug, Deserialize)]
struct CounterSpec {
    name: String,
    /// Byte offset of a little-endian `u64`.
    offset: u64,
}

#[derive(Debug, Deserialize)]
struct DerivedSpec {
    name: String,
    a: String,
    b: String,
    /// `(a - b) mod modulus`; the SPSC free-running index case.
    modulus: u64,
}

impl SamplerSpec {
    fn validate(&self) -> Result<()> {
        if self.counters.is_empty() {
            bail!("spec has no counters");
        }
        if self.counters.len() > MAX_COUNTERS {
            bail!(
                "spec has {} counters; at most {MAX_COUNTERS} are allowed",
                self.counters.len()
            );
        }
        if self.derived.len() > MAX_DERIVED {
            bail!(
                "spec has {} derived series; at most {MAX_DERIVED} are allowed",
                self.derived.len()
            );
        }
        if self.sample_ms == 0 || self.sample_ms > MAX_SAMPLE_MS {
            bail!("spec sample_ms must be 1..={MAX_SAMPLE_MS}");
        }
        if let Some(group) = &self.group {
            if group.len() > 128 {
                bail!("spec group is longer than 128 characters");
            }
        }
        let mut names: BTreeSet<&str> = BTreeSet::new();
        for counter in &self.counters {
            if counter.name.trim().is_empty() || counter.name.len() > MAX_NAME_LEN {
                bail!(
                    "counter name {:?} must be 1..={MAX_NAME_LEN} characters",
                    counter.name
                );
            }
            if !names.insert(&counter.name) {
                bail!("duplicate counter name {:?}", counter.name);
            }
        }
        for derived in &self.derived {
            if derived.name.trim().is_empty() || derived.name.len() > MAX_NAME_LEN {
                bail!(
                    "derived name {:?} must be 1..={MAX_NAME_LEN} characters",
                    derived.name
                );
            }
            if !names.contains(derived.a.as_str()) {
                bail!(
                    "derived {:?} references unknown counter {:?}",
                    derived.name,
                    derived.a
                );
            }
            if !names.contains(derived.b.as_str()) {
                bail!(
                    "derived {:?} references unknown counter {:?}",
                    derived.name,
                    derived.b
                );
            }
            if derived.modulus == 0 {
                bail!(
                    "derived {:?} modulus must be greater than zero",
                    derived.name
                );
            }
            if !names.insert(&derived.name) {
                bail!("duplicate series name {:?}", derived.name);
            }
        }
        Ok(())
    }
}

pub fn run(args: SampleArgs) -> Result<()> {
    if !(1..=MAX_DURATION_SECS).contains(&args.duration) {
        bail!("--duration must be in 1..={MAX_DURATION_SECS} seconds");
    }
    let spec_text = std::fs::read_to_string(&args.spec)
        .with_context(|| format!("reading sampler spec {}", args.spec.display()))?;
    let spec: SamplerSpec = serde_json::from_str(&spec_text)
        .with_context(|| format!("parsing sampler spec {}", args.spec.display()))?;
    spec.validate()?;

    let interval_ms = args.interval_ms.unwrap_or(spec.sample_ms);
    if interval_ms == 0 || interval_ms > MAX_SAMPLE_MS {
        bail!("--interval-ms must be in 1..={MAX_SAMPLE_MS}");
    }

    let file = File::open(&spec.path)
        .with_context(|| format!("opening counter file {}", spec.path.display()))?;
    let len = file
        .metadata()
        .with_context(|| format!("reading metadata for {}", spec.path.display()))?
        .len();
    for counter in &spec.counters {
        // Reject a spec that cannot possibly be read before sampling starts;
        // a later short read is a hard error, never a silent zero.
        if counter.offset.saturating_add(8) > len {
            bail!(
                "counter {:?} at offset {} needs 8 bytes but {} is {} bytes",
                counter.name,
                counter.offset,
                spec.path.display(),
                len
            );
        }
    }

    let source = spec.source.clone().unwrap_or_else(|| {
        spec.path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or("collector")
            .to_string()
    });
    let mut rpc = DaemonRpc::connect(&args.socket)?;

    let group = spec.group.clone();
    let started = Instant::now();
    let deadline = started + Duration::from_secs(args.duration);
    let mut batch: Vec<SeriesSample> = Vec::with_capacity(FLUSH_SAMPLES);
    let mut sent = 0_usize;
    let mut evicted = 0_i64;
    let mut next = started;

    while Instant::now() < deadline {
        let ts_mono_ns = mono_now_ns();
        let mut values: HashMap<&str, u64> = HashMap::with_capacity(spec.counters.len());
        for counter in &spec.counters {
            values.insert(&counter.name, read_u64(&file, counter.offset)?);
        }
        for counter in &spec.counters {
            batch.push(SeriesSample {
                name: counter.name.clone(),
                group: group.clone(),
                ts_mono_ns,
                value: values[counter.name.as_str()] as f64,
            });
        }
        for derived in &spec.derived {
            let value = values[derived.a.as_str()].wrapping_sub(values[derived.b.as_str()])
                % derived.modulus;
            batch.push(SeriesSample {
                name: derived.name.clone(),
                group: group.clone(),
                ts_mono_ns,
                value: value as f64,
            });
        }
        if batch.len() >= FLUSH_SAMPLES {
            flush(
                &mut rpc,
                &args.session,
                &source,
                &mut batch,
                &mut sent,
                &mut evicted,
            )?;
        }

        next += Duration::from_millis(interval_ms);
        let now = Instant::now();
        if next > now {
            std::thread::sleep(next - now);
        } else {
            // Sampling fell behind (host pause, slow disk): resynchronise
            // instead of spinning through missed ticks.
            next = now;
        }
    }
    flush(
        &mut rpc,
        &args.session,
        &source,
        &mut batch,
        &mut sent,
        &mut evicted,
    )?;

    let summary = json!({
        "session_id": args.session,
        "source": source,
        "spec": args.spec,
        "path": spec.path,
        "duration_sec": args.duration,
        "interval_ms": interval_ms,
        "counters": spec.counters.len(),
        "derived": spec.derived.len(),
        "samples_sent": sent,
        "evicted": evicted,
    });
    if args.json {
        println!("{}", serde_json::to_string(&summary)?);
    } else {
        println!(
            "sample: source={source} session={} samples={sent} interval_ms={interval_ms} \
             duration={}s counters={} derived={} evicted={evicted}",
            args.session,
            args.duration,
            spec.counters.len(),
            spec.derived.len(),
        );
    }
    Ok(())
}

fn read_u64(file: &File, offset: u64) -> Result<u64> {
    let mut buffer = [0_u8; 8];
    file.read_exact_at(&mut buffer, offset)
        .with_context(|| format!("reading u64 at offset {offset}"))?;
    Ok(u64::from_le_bytes(buffer))
}

fn flush(
    rpc: &mut DaemonRpc,
    session_id: &str,
    source: &str,
    batch: &mut Vec<SeriesSample>,
    sent: &mut usize,
    evicted: &mut i64,
) -> Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    let samples: Vec<Value> = batch
        .iter()
        .map(|sample| {
            json!({
                "name": sample.name,
                "group": sample.group,
                "ts_mono_ns": sample.ts_mono_ns,
                "value": sample.value,
            })
        })
        .collect();
    let result = rpc.call(
        "ingest_series",
        json!({
            "session_id": session_id,
            "source": source,
            "samples": samples,
        }),
    )?;
    *sent += batch.len();
    *evicted += result.get("evicted").and_then(Value::as_i64).unwrap_or(0);
    batch.clear();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(value: Value) -> Result<SamplerSpec> {
        let spec: SamplerSpec = serde_json::from_value(value)?;
        spec.validate()?;
        Ok(spec)
    }

    #[test]
    fn spec_accepts_an_spsc_layout_and_rejects_bad_references() {
        let good = spec(json!({
            "source": "spsc",
            "path": "/dev/shm/ring",
            "sample_ms": 5,
            "group": "ring-0",
            "counters": [
                {"name": "tail", "offset": 128},
                {"name": "head", "offset": 136}
            ],
            "derived": [
                {"name": "occupancy", "a": "tail", "b": "head", "modulus": 65536}
            ]
        }))
        .unwrap();
        assert_eq!(good.counters.len(), 2);
        assert_eq!(good.derived.len(), 1);

        let unknown = spec(json!({
            "path": "/dev/shm/ring",
            "counters": [{"name": "tail", "offset": 0}],
            "derived": [{"name": "occupancy", "a": "tail", "b": "head", "modulus": 65536}]
        }));
        assert!(unknown.unwrap_err().to_string().contains("unknown counter"));

        let zero_modulus = spec(json!({
            "path": "/dev/shm/ring",
            "counters": [
                {"name": "tail", "offset": 0},
                {"name": "head", "offset": 8}
            ],
            "derived": [{"name": "occupancy", "a": "tail", "b": "head", "modulus": 0}]
        }));
        assert!(zero_modulus.unwrap_err().to_string().contains("modulus"));

        let empty = spec(json!({"path": "/dev/shm/ring", "counters": []}));
        assert!(empty.unwrap_err().to_string().contains("no counters"));
    }

    #[test]
    fn derived_free_running_indices_wrap_correctly() {
        // Producer index 7, consumer index 65_534 on a 65_536-slot ring: the
        // distance is 9, not a huge negative number.
        let tail = 7_u64;
        let head = 65_534_u64;
        let occupancy = tail.wrapping_sub(head) % 65_536;
        assert_eq!(occupancy, 9);
        // After the producer wraps past the consumer.
        assert_eq!(65_540_u64.wrapping_sub(65_534) % 65_536, 6);
    }
}
