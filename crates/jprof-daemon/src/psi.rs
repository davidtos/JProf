//! Linux Pressure Stall Information (`/proc/pressure/{cpu,memory,io}`) polling.
//!
//! PSI timestamps use `jprof_common::mono_now_ns()` — the same
//! `CLOCK_MONOTONIC` clock as the eBPF samples and capture window, never wall
//! clock.  The kernel's `total=` counters are cumulative microseconds, so a
//! window's stall delta is `last.total - first.total`.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

use jprof_common::mono_now_ns;

/// Resources exposed by `/proc/pressure/`.
pub const RESOURCES: [&str; 3] = ["cpu", "memory", "io"];

/// One parsed `some`/`full` line pair for a resource.
#[derive(Debug, Clone, PartialEq)]
pub struct PsiReading {
    pub resource: String,
    pub some_avg10: f64,
    pub full_avg10: Option<f64>,
    pub some_total_us: i64,
    pub full_total_us: Option<i64>,
}

/// One timestamped PSI observation (all three resources share the timestamp
/// of the poll that produced them).
#[derive(Debug, Clone, PartialEq)]
pub struct PsiSample {
    pub ts_mono_ns: i64,
    pub reading: PsiReading,
}

/// Read and parse `/proc/pressure/{cpu,memory,io}` at the current monotonic
/// time.  A missing resource is an error: the caller reports it instead of
/// inventing zeroes.
pub fn read_psi() -> Result<(i64, Vec<PsiReading>)> {
    read_psi_at(Path::new("/proc/pressure"), mono_now_ns())
}

/// Testable form of [`read_psi`] with an explicit pressure directory and
/// timestamp.
pub fn read_psi_at(dir: &Path, ts_mono_ns: i64) -> Result<(i64, Vec<PsiReading>)> {
    let mut readings = Vec::with_capacity(RESOURCES.len());
    for resource in RESOURCES {
        let path = dir.join(resource);
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading PSI file {}", path.display()))?;
        readings.push(parse_psi(resource, &text)?);
    }
    Ok((ts_mono_ns, readings))
}

/// Parse the two-line `some` / `full` PSI format.
///
/// ```text
/// some avg10=0.00 avg60=0.00 avg300=0.00 total=1234
/// full avg10=0.00 avg60=0.00 avg300=0.00 total=5678
/// ```
pub fn parse_psi(resource: &str, text: &str) -> Result<PsiReading> {
    let mut some = None;
    let mut full = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split_whitespace();
        match fields.next() {
            Some("some") => some = Some(parse_psi_fields(resource, "some", fields)?),
            Some("full") => full = Some(parse_psi_fields(resource, "full", fields)?),
            Some(other) => bail!("unexpected PSI line {other:?} for resource {resource}"),
            None => {}
        }
    }
    let some = some.with_context(|| format!("PSI resource {resource} has no `some` line"))?;
    Ok(PsiReading {
        resource: resource.to_string(),
        some_avg10: some.0,
        full_avg10: full.as_ref().map(|f| f.0),
        some_total_us: some.1,
        full_total_us: full.map(|f| f.1),
    })
}

fn parse_psi_fields<'a>(
    resource: &str,
    which: &str,
    fields: impl Iterator<Item = &'a str>,
) -> Result<(f64, i64)> {
    let mut avg10 = None;
    let mut total = None;
    for field in fields {
        let Some((key, value)) = field.split_once('=') else {
            bail!("malformed PSI field {field:?} for {resource}/{which}");
        };
        match key {
            "avg10" => {
                avg10 =
                    Some(value.parse::<f64>().with_context(|| {
                        format!("parsing {resource}/{which} avg10 value {value:?}")
                    })?)
            }
            "total" => {
                total =
                    Some(value.parse::<i64>().with_context(|| {
                        format!("parsing {resource}/{which} total value {value:?}")
                    })?)
            }
            // avg60/avg300 are not part of the stored contract.
            _ => {}
        }
    }
    let avg10 = avg10.with_context(|| format!("PSI {resource}/{which} has no avg10"))?;
    let total = total.with_context(|| format!("PSI {resource}/{which} has no total"))?;
    Ok((avg10, total))
}

/// Poll PSI once per second until `stop` is set, returning every sample.
///
/// The first sample is taken immediately.  A failure to read PSI is logged but
/// does not abort the profiling window; callers persist whatever was read.
pub fn spawn_poller(stop: Arc<AtomicBool>) -> std::thread::JoinHandle<Vec<PsiSample>> {
    std::thread::spawn(move || {
        let mut samples = Vec::new();
        loop {
            match read_psi() {
                Ok((ts, readings)) => {
                    for reading in readings {
                        samples.push(PsiSample {
                            ts_mono_ns: ts,
                            reading,
                        });
                    }
                }
                Err(err) => eprintln!("jprof daemon: PSI poll failed: {err:#}"),
            }
            if stop.load(Ordering::SeqCst) {
                break;
            }

            let deadline = Instant::now() + Duration::from_secs(1);
            while Instant::now() < deadline {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            if stop.load(Ordering::SeqCst) {
                break;
            }
        }
        samples
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_some_and_full_lines() {
        let reading = parse_psi(
            "io",
            "some avg10=1.25 avg60=0.50 avg300=0.10 total=123456\n\
             full avg10=0.75 avg60=0.25 avg300=0.05 total=234567\n",
        )
        .unwrap();
        assert_eq!(reading.resource, "io");
        assert_eq!(reading.some_avg10, 1.25);
        assert_eq!(reading.full_avg10, Some(0.75));
        assert_eq!(reading.some_total_us, 123_456);
        assert_eq!(reading.full_total_us, Some(234_567));
    }

    #[test]
    fn cpu_has_no_full_line() {
        let reading =
            parse_psi("cpu", "some avg10=0.00 avg60=0.00 avg300=0.00 total=42\n").unwrap();
        assert_eq!(reading.full_avg10, None);
        assert_eq!(reading.full_total_us, None);
        assert_eq!(reading.some_total_us, 42);
    }

    #[test]
    fn rejects_missing_or_malformed_lines() {
        assert!(parse_psi("cpu", "").is_err());
        assert!(parse_psi("cpu", "full avg10=1.0 total=1\n").is_err());
        assert!(parse_psi("cpu", "some avg10=x total=1\n").is_err());
        assert!(parse_psi("cpu", "some avg10=1.0 total=nope\n").is_err());
    }

    #[test]
    fn reads_the_live_pressure_files_when_present() {
        if !Path::new("/proc/pressure/cpu").exists() {
            eprintln!("skipping: /proc/pressure/cpu is unavailable");
            return;
        }
        let (ts, readings) = read_psi().unwrap();
        assert!(ts > 0);
        assert_eq!(readings.len(), 3);
        assert_eq!(readings[0].resource, "cpu");
        assert_eq!(readings[1].resource, "memory");
        assert_eq!(readings[2].resource, "io");
    }

    #[test]
    fn poller_stops_on_request() {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let handle = spawn_poller(flag);
        std::thread::sleep(Duration::from_millis(150));
        stop.store(true, Ordering::SeqCst);
        let samples = handle.join().unwrap();
        // Every live system has /proc/pressure; at least the immediate poll
        // should have produced three rows.
        assert!(samples.is_empty() || samples.len() >= 3);
    }
}
