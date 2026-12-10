//! Diagnostic: expand the deepest inline PC from a live /tmp/jprof-<pid>.jitbin.
//!
//! Usage: cargo run -p jprof-symbolizer --example expand_jitbin -- <pid>

use anyhow::{Context, Result};
use jprof_symbolizer::JitLog;

fn main() -> Result<()> {
    let pid: u32 = std::env::args()
        .nth(1)
        .context("usage: expand_jitbin <pid>")?
        .parse()
        .context("pid must be a number")?;
    let jit = JitLog::from_pid(pid)?;

    let mut best: Option<(u64, u64, u64)> = None; // (pc, ts, frame_count)
    for region in &jit.regions {
        let ts = region.load_ts_ns.saturating_add(1);
        for entry in &region.pcs {
            let better = best.is_none_or(|(_, _, frames)| entry.frames.len() as u64 > frames);
            if better && !entry.frames.is_empty() {
                best = Some((entry.pc, ts, entry.frames.len() as u64));
            }
        }
    }
    let (pc, ts, frame_count) = best.context("no PCStackInfo entries in the log")?;

    println!(
        "methods={} regions={} method_enters={}",
        jit.methods.len(),
        jit.regions.len(),
        jit.method_enters.len()
    );
    if let Some(entry) = jit.method_enters.last() {
        println!(
            "last METHOD_ENTER: ts={} tid={} frames={} (formatted bottom -> top)",
            entry.ts_mono_ns,
            entry.tid,
            entry.frames.len()
        );
        for frame in jit.method_enter_frames(entry) {
            println!("  {frame}");
        }
    }
    let region = jit.region_for(pc, ts).context("region lookup failed")?;
    println!(
        "pc={pc:#x} frames={frame_count} region=[{:#x},{:#x}) load_ts={}",
        region.code_addr,
        region.end(),
        region.load_ts_ns
    );
    let frames = jit
        .expand_java_frame(pc, ts)
        .context("expand_java_frame returned None")?;
    println!("expanded (innermost -> root):");
    for frame in frames {
        println!("  {frame}");
    }
    Ok(())
}
