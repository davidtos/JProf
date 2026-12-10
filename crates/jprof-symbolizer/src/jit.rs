//! JVMTI binary log (`/tmp/jprof-<pid>.jitbin`) parser and timestamped index.
//!
//! Wire format (SPEC.md §4.1): all integers little-endian, every record
//! explicitly decoded byte by byte (no C/Rust struct transmutation).

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

pub const MAGIC: [u8; 4] = *b"JPRF";
pub const VERSION: u32 = 1;
pub const REC_METHOD_DEF: u8 = 1;
pub const REC_METHOD_LOAD: u8 = 2;
pub const REC_METHOD_UNLOAD: u8 = 3;
/// Additive extension to the version-1 format: one Java stack captured on a
/// breakpoint at method entry (see `agent-jvmti/src/agent.cpp`).
pub const REC_METHOD_ENTER: u8 = 4;
/// Additive extension: the compiled machine-code bytes for the immediately
/// preceding `METHOD_LOAD` region (`code_addr`, `code_size`, bytes).
pub const REC_METHOD_CODE: u8 = 5;

/// Sentinel for a compiled region that has not been unloaded yet.
pub const LIVE: u64 = u64::MAX;

/// Window used by the daemon to correlate an io_uring submission with the
/// nearest preceding Java-boundary capture.  The breakpoint fires shortly
/// before `io_uring_enter`; 20 ms tolerates scheduler jitter without ever
/// borrowing a stack from an unrelated later batch.
pub const DEFAULT_METHOD_ENTER_MAX_AGE_NS: u64 = 20_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineEntry {
    pub start_bci: i32,
    pub line_number: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JavaMethod {
    pub method_id: u64,
    pub class_name: String,
    pub method_name: String,
    pub signature: String,
    pub source_file: Option<String>,
    pub lines: Vec<LineEntry>,
}

impl JavaMethod {
    /// Largest `start_bci <= bci` wins; returns `None` when no line covers it.
    pub fn line_for_bci(&self, bci: i32) -> Option<i32> {
        if bci < 0 {
            return None;
        }
        let idx = self.lines.partition_point(|entry| entry.start_bci <= bci);
        if idx == 0 {
            None
        } else {
            Some(self.lines[idx - 1].line_number)
        }
    }

    /// `pkg.Class.method(File.java:line)` (or without the file/line part when
    /// the JVM did not provide it).
    pub fn frame_text(&self, bci: i32, inlined: bool) -> String {
        let mut text = format!("{}.{}", self.class_name, self.method_name);
        if let Some(source) = self.source_file.as_deref().filter(|s| !s.is_empty()) {
            match self.line_for_bci(bci) {
                Some(line) => text.push_str(&format!("({source}:{line})")),
                None => text.push_str(&format!("({source})")),
            }
        }
        if inlined {
            text.push_str("[inlined]");
        }
        text
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineFrame {
    pub method_id: u64,
    pub bci: i32,
}

/// One METHOD_ENTER record: a Java stack captured at a configured method
/// entry on the submitting thread.  `frames` is in JVMTI `GetStackTrace`
/// order, i.e. top-first (the breakpoint method is `frames[0]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodEnter {
    pub ts_mono_ns: u64,
    pub tid: u32,
    pub frames: Vec<InlineFrame>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcEntry {
    pub pc: u64,
    /// Innermost inlined callee first, outermost root caller last (HotSpot's
    /// `PCStackInfo` order on JDK 25, verified with InlineBench).
    pub frames: Vec<InlineFrame>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledRegion {
    pub code_addr: u64,
    pub code_size: u32,
    pub load_ts_ns: u64,
    pub unload_ts_ns: u64,
    pub root_method_id: u64,
    pub pcs: Vec<PcEntry>,
    /// Compiled machine-code bytes from an optional `METHOD_CODE` record.
    /// `None` means the agent did not dump this region (default
    /// application-method filter, `include=` mismatch, or an older agent).
    pub code: Option<Vec<u8>>,
}

impl CompiledRegion {
    pub fn end(&self) -> u64 {
        self.code_addr.saturating_add(u64::from(self.code_size))
    }

    pub fn contains_pc(&self, pc: u64) -> bool {
        self.code_addr <= pc && pc < self.end()
    }

    pub fn is_live_at(&self, ts: u64) -> bool {
        self.load_ts_ns <= ts && ts < self.unload_ts_ns
    }

    /// Start-PC range semantics: the entry with the largest `pc <= target`.
    ///
    /// HotSpot emits one `PCStackInfo` per PcDesc; a descriptor is valid from
    /// its own pc up to the next descriptor. `scripts/inspect-jitbin.py`
    /// confirms the descriptors are sorted and start-PC based on JDK 25.
    pub fn pc_entry(&self, pc: u64) -> Option<&PcEntry> {
        let idx = self.pcs.partition_point(|entry| entry.pc <= pc);
        if idx == 0 {
            None
        } else {
            Some(&self.pcs[idx - 1])
        }
    }
}

/// Resolve one instruction address to a root-first Java frame chain.
///
/// Used by the `perf c2c` path: the Pareto `Code address` is a JIT code
/// address, and the JIT log expands it through inline PC metadata.  Returns
/// `None` when the address is not in a live compiled region, so callers keep
/// the native `[JIT]` symbol rather than inventing a Java method.
pub fn java_frames_for_pc(jit: &JitLog, pc: u64, sample_ts_ns: u64) -> Option<String> {
    let mut frames = jit.expand_java_frame(pc, sample_ts_ns)?;
    frames.reverse();
    Some(frames.join(";"))
}

/// A parsed JVMTI log plus the indices needed for timestamped lookup.
#[derive(Debug, Clone, Default)]
pub struct JitLog {
    pub methods: HashMap<u64, JavaMethod>,
    /// Sorted by `(code_addr, load_ts_ns)`.
    pub regions: Vec<CompiledRegion>,
    /// Java-boundary captures, sorted by `(tid, ts_mono_ns)` after
    /// [`JitLog::reindex`].
    pub method_enters: Vec<MethodEnter>,
    max_code_size: u64,
}

impl JitLog {
    /// Read `/tmp/jprof-<pid>.jitbin`.
    pub fn from_pid(pid: u32) -> Result<Self> {
        let path = PathBuf::from(format!("/tmp/jprof-{pid}.jitbin"));
        Self::from_path(&path)
    }

    pub fn from_path(path: &Path) -> Result<Self> {
        let bytes =
            std::fs::read(path).with_context(|| format!("reading JVMTI log {}", path.display()))?;
        Self::from_bytes(&bytes).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut parser = Parser::new(bytes);
        parser.parse()
    }

    /// Rebuild all indices (sorting + cached maximum region size).
    ///
    /// Parsing and [`crate::Symbolizer::with_jit`] call this automatically.
    /// Call it yourself if you mutate `methods`/`regions` directly.
    pub fn reindex(&mut self) {
        for method in self.methods.values_mut() {
            method.lines.sort_by_key(|entry| entry.start_bci);
        }
        for region in &mut self.regions {
            region.pcs.sort_by_key(|entry| entry.pc);
            // A duplicated pc descriptor would make the binary search
            // ambiguous; keep the last emitted one.
            region.pcs.dedup_by_key(|entry| entry.pc);
        }
        self.regions.sort_by_key(|r| (r.code_addr, r.load_ts_ns));
        self.method_enters
            .sort_by_key(|entry| (entry.tid, entry.ts_mono_ns));
        self.max_code_size = self
            .regions
            .iter()
            .map(|r| u64::from(r.code_size))
            .max()
            .unwrap_or(0);
    }

    /// Latest Java-boundary capture for `tid` at or before `before_ts`,
    /// provided it is no older than `max_age_ns`.
    ///
    /// This is the correlation step for io_uring submission stacks: the
    /// breakpoint fires on the submitting Java thread just before the FFM
    /// downcall, so the newest preceding entry is the stack that caused the
    /// submission.  A capture after `before_ts` is never used, and no entry
    /// means no stack (callers must not invent one).
    pub fn latest_enter(&self, tid: u32, before_ts: u64, max_age_ns: u64) -> Option<&MethodEnter> {
        let idx = self
            .method_enters
            .partition_point(|entry| (entry.tid, entry.ts_mono_ns) <= (tid, before_ts));
        if idx == 0 {
            return None;
        }
        let entry = &self.method_enters[idx - 1];
        if entry.tid != tid {
            return None;
        }
        if before_ts.saturating_sub(entry.ts_mono_ns) > max_age_ns {
            return None;
        }
        Some(entry)
    }

    /// Render a METHOD_ENTER capture as folded-stack frames bottom -> top.
    ///
    /// `GetStackTrace` returns top-first, so the frames are reversed.
    pub fn method_enter_frames(&self, enter: &MethodEnter) -> Vec<String> {
        enter
            .frames
            .iter()
            .rev()
            .map(|frame| match self.methods.get(&frame.method_id) {
                Some(method) => method.frame_text(frame.bci, false),
                None => unknown_method_text(frame.method_id, false),
            })
            .collect()
    }

    /// Region covering `pc` at `sample_ts`, honoring code-cache address reuse.
    ///
    /// Multiple regions may share the same address range after recompilation;
    /// the one with the newest `load_ts_ns` that is live at the sample time
    /// wins.
    pub fn region_for(&self, pc: u64, sample_ts: u64) -> Option<&CompiledRegion> {
        let mut idx = self.regions.partition_point(|r| r.code_addr <= pc);
        let mut best: Option<&CompiledRegion> = None;
        while idx > 0 {
            idx -= 1;
            let region = &self.regions[idx];
            // All earlier regions start no later than this one. Once even the
            // largest region cannot reach `pc`, no earlier one can either.
            if region.code_addr.saturating_add(self.max_code_size) <= pc {
                break;
            }
            if !region.contains_pc(pc) || !region.is_live_at(sample_ts) {
                continue;
            }
            if best.is_none_or(|current| region.load_ts_ns > current.load_ts_ns) {
                best = Some(region);
            }
        }
        best
    }

    /// Expand one sampled user PC into Java frames.
    ///
    /// Returns frames in **innermost-first** order (matching the wire format),
    /// each already annotated with `[inlined]` where appropriate.
    pub fn expand_java_frame(&self, pc: u64, sample_ts: u64) -> Option<Vec<String>> {
        let region = self.region_for(pc, sample_ts)?;
        let mut frames = Vec::new();

        if let Some(entry) = region.pc_entry(pc) {
            let count = entry.frames.len();
            for (index, frame) in entry.frames.iter().enumerate() {
                let method = self.methods.get(&frame.method_id);
                let inlined = index + 1 < count;
                frames.push(match method {
                    Some(method) => method.frame_text(frame.bci, inlined),
                    None => unknown_method_text(frame.method_id, inlined),
                });
            }
        } else {
            // No PCStackInfo (method compiled without inline info): the whole
            // region maps to the root method, with no bci/line.
            let inlined = false;
            frames.push(match self.methods.get(&region.root_method_id) {
                Some(method) => method.frame_text(-1, inlined),
                None => unknown_method_text(region.root_method_id, inlined),
            });
        }

        if frames.is_empty() {
            None
        } else {
            Some(frames)
        }
    }
}

fn unknown_method_text(method_id: u64, inlined: bool) -> String {
    let mut text = format!("<unknown-method {method_id:#x}>");
    if inlined {
        text.push_str("[inlined]");
    }
    text
}

struct Parser<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Parser<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    fn parse(&mut self) -> Result<JitLog> {
        if self.data.len() < 8 {
            bail!("truncated JVMTI log header ({} bytes)", self.data.len());
        }
        let magic = self.take(4)?;
        if magic != MAGIC {
            bail!("bad JVMTI log magic {magic:?}, expected {MAGIC:?}");
        }
        let version = self.read_u32()?;
        if version != VERSION {
            bail!("unsupported JVMTI log version {version}, expected {VERSION}");
        }

        let mut log = JitLog::default();
        while self.offset < self.data.len() {
            let rec_type = self.read_u8()?;
            let reserved = self.take(3)?;
            if reserved != [0, 0, 0] {
                bail!(
                    "record at offset {} has non-zero reserved bytes {:?}",
                    self.offset - 8,
                    reserved
                );
            }
            let payload_len = self.read_u32()? as usize;
            let payload = self.take(payload_len)?;

            match rec_type {
                REC_METHOD_DEF => {
                    let method = parse_method_def(payload)?;
                    log.methods.insert(method.method_id, method);
                }
                REC_METHOD_LOAD => {
                    log.regions.push(parse_method_load(payload)?);
                }
                REC_METHOD_UNLOAD => {
                    let (ts, code_addr, root_method_id) = parse_method_unload(payload)?;
                    apply_unload(&mut log.regions, ts, code_addr, root_method_id);
                }
                REC_METHOD_ENTER => {
                    log.method_enters.push(parse_method_enter(payload)?);
                }
                REC_METHOD_CODE => {
                    let (code_addr, code_size, bytes) = parse_method_code(payload)?;
                    apply_code(&mut log.regions, code_addr, code_size, bytes);
                }
                other => bail!("unknown record type {other} at offset {}", self.offset),
            }
        }

        log.reindex();
        Ok(log)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .offset
            .checked_add(len)
            .context("JVMTI log offset overflow")?;
        if end > self.data.len() {
            bail!(
                "truncated JVMTI log: need {len} bytes at offset {}, file length {}",
                self.offset,
                self.data.len()
            );
        }
        let slice = &self.data[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn read_u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(b);
        Ok(u64::from_le_bytes(bytes))
    }

    fn read_i32(&mut self) -> Result<i32> {
        Ok(self.read_u32()? as i32)
    }
}

fn parse_string(cursor: &mut Parser<'_>, len: u16) -> Result<String> {
    let bytes = cursor.take(usize::from(len))?;
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

fn parse_method_def(payload: &[u8]) -> Result<JavaMethod> {
    let mut cursor = Parser::new(payload);
    let method_id = cursor.read_u64()?;
    let class_len = cursor.read_u16()?;
    let name_len = cursor.read_u16()?;
    let sig_len = cursor.read_u16()?;
    let file_len = cursor.read_u16()?;
    let line_count = cursor.read_u32()? as usize;

    let class_name = parse_string(&mut cursor, class_len)?;
    let method_name = parse_string(&mut cursor, name_len)?;
    let signature = parse_string(&mut cursor, sig_len)?;
    let source_file = parse_string(&mut cursor, file_len)?;
    let source_file = if source_file.is_empty() {
        None
    } else {
        Some(source_file)
    };

    let mut lines = Vec::with_capacity(line_count);
    for _ in 0..line_count {
        lines.push(LineEntry {
            start_bci: cursor.read_i32()?,
            line_number: cursor.read_i32()?,
        });
    }
    if cursor.offset != payload.len() {
        bail!(
            "METHOD_DEF payload length mismatch: consumed {} of {}",
            cursor.offset,
            payload.len()
        );
    }
    Ok(JavaMethod {
        method_id,
        class_name,
        method_name,
        signature,
        source_file,
        lines,
    })
}

fn parse_method_load(payload: &[u8]) -> Result<CompiledRegion> {
    let mut cursor = Parser::new(payload);
    let load_ts_ns = cursor.read_u64()?;
    let code_addr = cursor.read_u64()?;
    let code_size = cursor.read_u32()?;
    let root_method_id = cursor.read_u64()?;
    let pc_count = cursor.read_u32()? as usize;

    let mut pcs = Vec::with_capacity(pc_count.min(4096));
    for _ in 0..pc_count {
        let pc = cursor.read_u64()?;
        let frame_count = cursor.read_u16()?;
        let mut frames = Vec::with_capacity(usize::from(frame_count));
        for _ in 0..frame_count {
            frames.push(InlineFrame {
                method_id: cursor.read_u64()?,
                bci: cursor.read_i32()?,
            });
        }
        pcs.push(PcEntry { pc, frames });
    }
    if cursor.offset != payload.len() {
        bail!(
            "METHOD_LOAD payload length mismatch: consumed {} of {}",
            cursor.offset,
            payload.len()
        );
    }
    Ok(CompiledRegion {
        code_addr,
        code_size,
        load_ts_ns,
        unload_ts_ns: LIVE,
        root_method_id,
        pcs,
        code: None,
    })
}

fn parse_method_code(payload: &[u8]) -> Result<(u64, u32, Vec<u8>)> {
    let mut cursor = Parser::new(payload);
    let code_addr = cursor.read_u64()?;
    let code_size = cursor.read_u32()?;
    let bytes = cursor.take(code_size as usize)?.to_vec();
    if cursor.offset != payload.len() {
        bail!(
            "METHOD_CODE payload length mismatch: consumed {} of {} (declared code_size {})",
            cursor.offset,
            payload.len(),
            code_size
        );
    }
    Ok((code_addr, code_size, bytes))
}

/// Attach code bytes to the newest matching live region.  The agent writes
/// `METHOD_LOAD` immediately before `METHOD_CODE`; matching on the address is
/// sufficient because HotSpot does not overlap two live code regions.
fn apply_code(regions: &mut [CompiledRegion], code_addr: u64, code_size: u32, bytes: Vec<u8>) {
    let mut best: Option<usize> = None;
    for (index, region) in regions.iter().enumerate() {
        if region.code_addr != code_addr || region.code_size != code_size {
            continue;
        }
        if best.is_none_or(|current| region.load_ts_ns >= regions[current].load_ts_ns) {
            best = Some(index);
        }
    }
    if let Some(index) = best {
        regions[index].code = Some(bytes);
    }
}

fn parse_method_unload(payload: &[u8]) -> Result<(u64, u64, u64)> {
    let mut cursor = Parser::new(payload);
    let ts = cursor.read_u64()?;
    let code_addr = cursor.read_u64()?;
    let root_method_id = cursor.read_u64()?;
    if cursor.offset != payload.len() {
        bail!(
            "METHOD_UNLOAD payload length mismatch: consumed {} of {}",
            cursor.offset,
            payload.len()
        );
    }
    Ok((ts, code_addr, root_method_id))
}

fn parse_method_enter(payload: &[u8]) -> Result<MethodEnter> {
    let mut cursor = Parser::new(payload);
    let ts_mono_ns = cursor.read_u64()?;
    let tid = cursor.read_u32()?;
    let frame_count = cursor.read_u32()? as usize;
    let mut frames = Vec::with_capacity(frame_count.min(64));
    for _ in 0..frame_count {
        frames.push(InlineFrame {
            method_id: cursor.read_u64()?,
            bci: cursor.read_i32()?,
        });
    }
    if cursor.offset != payload.len() {
        bail!(
            "METHOD_ENTER payload length mismatch: consumed {} of {}",
            cursor.offset,
            payload.len()
        );
    }
    Ok(MethodEnter {
        ts_mono_ns,
        tid,
        frames,
    })
}

fn apply_unload(regions: &mut [CompiledRegion], ts: u64, code_addr: u64, root_method_id: u64) {
    let mut best: Option<usize> = None;
    for (index, region) in regions.iter().enumerate() {
        if region.code_addr == code_addr
            && region.root_method_id == root_method_id
            && region.unload_ts_ns == LIVE
            && region.load_ts_ns <= ts
        {
            if best.is_none_or(|current| region.load_ts_ns >= regions[current].load_ts_ns) {
                best = Some(index);
            }
        }
    }
    if let Some(index) = best {
        regions[index].unload_ts_ns = ts;
    }
}

impl fmt::Display for JavaMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{}{}",
            self.class_name, self.method_name, self.signature
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn method_def_bytes(method: &JavaMethod) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&method.method_id.to_le_bytes());
        payload.extend_from_slice(&(method.class_name.len() as u16).to_le_bytes());
        payload.extend_from_slice(&(method.method_name.len() as u16).to_le_bytes());
        payload.extend_from_slice(&(method.signature.len() as u16).to_le_bytes());
        let source = method.source_file.as_deref().unwrap_or("");
        payload.extend_from_slice(&(source.len() as u16).to_le_bytes());
        payload.extend_from_slice(&(method.lines.len() as u32).to_le_bytes());
        payload.extend_from_slice(method.class_name.as_bytes());
        payload.extend_from_slice(method.method_name.as_bytes());
        payload.extend_from_slice(method.signature.as_bytes());
        payload.extend_from_slice(source.as_bytes());
        for line in &method.lines {
            payload.extend_from_slice(&line.start_bci.to_le_bytes());
            payload.extend_from_slice(&line.line_number.to_le_bytes());
        }
        envelope(REC_METHOD_DEF, &payload)
    }

    fn method_load_bytes(
        ts: u64,
        code_addr: u64,
        code_size: u32,
        root: u64,
        pcs: &[(u64, &[(u64, i32)])],
    ) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&ts.to_le_bytes());
        payload.extend_from_slice(&code_addr.to_le_bytes());
        payload.extend_from_slice(&code_size.to_le_bytes());
        payload.extend_from_slice(&root.to_le_bytes());
        payload.extend_from_slice(&(pcs.len() as u32).to_le_bytes());
        for (pc, frames) in pcs {
            payload.extend_from_slice(&pc.to_le_bytes());
            payload.extend_from_slice(&(frames.len() as u16).to_le_bytes());
            for (method_id, bci) in *frames {
                payload.extend_from_slice(&method_id.to_le_bytes());
                payload.extend_from_slice(&bci.to_le_bytes());
            }
        }
        envelope(REC_METHOD_LOAD, &payload)
    }

    fn method_unload_bytes(ts: u64, code_addr: u64, root: u64) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&ts.to_le_bytes());
        payload.extend_from_slice(&code_addr.to_le_bytes());
        payload.extend_from_slice(&root.to_le_bytes());
        envelope(REC_METHOD_UNLOAD, &payload)
    }

    fn method_enter_bytes(ts: u64, tid: u32, frames: &[(u64, i32)]) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&ts.to_le_bytes());
        payload.extend_from_slice(&tid.to_le_bytes());
        payload.extend_from_slice(&(frames.len() as u32).to_le_bytes());
        for (method_id, bci) in frames {
            payload.extend_from_slice(&method_id.to_le_bytes());
            payload.extend_from_slice(&bci.to_le_bytes());
        }
        envelope(REC_METHOD_ENTER, &payload)
    }

    fn method(id: u64, class_name: &str, method_name: &str, line: i32) -> JavaMethod {
        JavaMethod {
            method_id: id,
            class_name: class_name.into(),
            method_name: method_name.into(),
            signature: "()V".into(),
            source_file: Some("Bench.java".into()),
            lines: vec![LineEntry {
                start_bci: 0,
                line_number: line,
            }],
        }
    }

    fn envelope(rec_type: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(rec_type);
        out.extend_from_slice(&[0, 0, 0]);
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn rooted_log() -> Vec<u8> {
        let root = JavaMethod {
            method_id: 100,
            class_name: "pkg.Outer".into(),
            method_name: "run".into(),
            signature: "()V".into(),
            source_file: Some("Outer.java".into()),
            lines: vec![
                LineEntry {
                    start_bci: 0,
                    line_number: 10,
                },
                LineEntry {
                    start_bci: 10,
                    line_number: 20,
                },
            ],
        };
        let helper = JavaMethod {
            method_id: 101,
            class_name: "pkg.Outer".into(),
            method_name: "helper".into(),
            signature: "()V".into(),
            source_file: Some("Outer.java".into()),
            lines: vec![LineEntry {
                start_bci: 0,
                line_number: 40,
            }],
        };
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&VERSION.to_le_bytes());
        bytes.extend_from_slice(&method_def_bytes(&root));
        bytes.extend_from_slice(&method_def_bytes(&helper));
        bytes.extend_from_slice(&method_load_bytes(
            1_000,
            0x1000,
            0x100,
            100,
            &[(0x1010, &[(101, 4), (100, 12)])],
        ));
        bytes
    }

    #[test]
    fn parses_and_expands_inline_frames() {
        let log = JitLog::from_bytes(&rooted_log()).unwrap();
        let frames = log.expand_java_frame(0x1015, 2_000).unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0], "pkg.Outer.helper(Outer.java:40)[inlined]");
        assert_eq!(frames[1], "pkg.Outer.run(Outer.java:20)");
    }

    #[test]
    fn bci_to_line_uses_largest_start_bci() {
        let log = JitLog::from_bytes(&rooted_log()).unwrap();
        let root = log.methods.get(&100).unwrap();
        assert_eq!(root.line_for_bci(0), Some(10));
        assert_eq!(root.line_for_bci(5), Some(10));
        assert_eq!(root.line_for_bci(10), Some(20));
        assert_eq!(root.line_for_bci(11), Some(20));
        assert_eq!(root.line_for_bci(-1), None);
    }

    #[test]
    fn start_pc_range_lookup() {
        let log = JitLog::from_bytes(&rooted_log()).unwrap();
        // 0x1010 descriptor covers [0x1010, 0x1110): no later descriptor.
        assert_eq!(log.expand_java_frame(0x1010, 2_000).unwrap().len(), 2);
        assert_eq!(log.expand_java_frame(0x10ff, 2_000).unwrap().len(), 2);
        // Below the first descriptor: fall back to the root method.
        let before = log.expand_java_frame(0x1000, 2_000).unwrap();
        assert_eq!(before, vec!["pkg.Outer.run(Outer.java)".to_string()]);
        // Outside the region entirely.
        assert!(log.expand_java_frame(0x2000, 2_000).is_none());
    }

    #[test]
    fn address_reuse_respects_unload_and_load_timestamps() {
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&VERSION.to_le_bytes());
        let first = JavaMethod {
            method_id: 1,
            class_name: "pkg.A".into(),
            method_name: "first".into(),
            signature: "()V".into(),
            source_file: Some("A.java".into()),
            lines: vec![LineEntry {
                start_bci: 0,
                line_number: 1,
            }],
        };
        let second = JavaMethod {
            method_id: 2,
            class_name: "pkg.B".into(),
            method_name: "second".into(),
            signature: "()V".into(),
            source_file: Some("B.java".into()),
            lines: vec![LineEntry {
                start_bci: 0,
                line_number: 2,
            }],
        };
        bytes.extend_from_slice(&method_def_bytes(&first));
        bytes.extend_from_slice(&method_def_bytes(&second));
        bytes.extend_from_slice(&method_load_bytes(
            100,
            0x2000,
            0x100,
            1,
            &[(0x2000, &[(1, 0)])],
        ));
        bytes.extend_from_slice(&method_unload_bytes(200, 0x2000, 1));
        bytes.extend_from_slice(&method_load_bytes(
            300,
            0x2000,
            0x100,
            2,
            &[(0x2000, &[(2, 0)])],
        ));

        let log = JitLog::from_bytes(&bytes).unwrap();
        assert_eq!(
            log.expand_java_frame(0x2010, 150).unwrap()[0],
            "pkg.A.first(A.java:1)"
        );
        assert!(log.expand_java_frame(0x2010, 250).is_none());
        assert_eq!(
            log.expand_java_frame(0x2010, 350).unwrap()[0],
            "pkg.B.second(B.java:2)"
        );
    }

    #[test]
    fn region_without_pc_info_falls_back_to_root_method() {
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&VERSION.to_le_bytes());
        let method = JavaMethod {
            method_id: 7,
            class_name: "pkg.C".into(),
            method_name: "plain".into(),
            signature: "()V".into(),
            source_file: Some("C.java".into()),
            lines: vec![],
        };
        bytes.extend_from_slice(&method_def_bytes(&method));
        bytes.extend_from_slice(&method_load_bytes(10, 0x3000, 0x10, 7, &[]));
        let log = JitLog::from_bytes(&bytes).unwrap();
        assert_eq!(
            log.expand_java_frame(0x3008, 20).unwrap(),
            vec!["pkg.C.plain(C.java)".to_string()]
        );
    }

    #[test]
    fn parses_method_code_and_attaches_it_to_the_matching_region() {
        let method = method(7, "pkg.C", "hot", 1);
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&VERSION.to_le_bytes());
        bytes.extend_from_slice(&method_def_bytes(&method));
        bytes.extend_from_slice(&method_load_bytes(10, 0x3000, 4, 7, &[]));
        let mut payload = Vec::new();
        payload.extend_from_slice(&0x3000u64.to_le_bytes());
        payload.extend_from_slice(&4u32.to_le_bytes());
        payload.extend_from_slice(&[0x48, 0x89, 0xe5, 0xc3]);
        bytes.extend_from_slice(&envelope(REC_METHOD_CODE, &payload));

        let log = JitLog::from_bytes(&bytes).unwrap();
        assert_eq!(
            log.regions[0].code.as_deref(),
            Some(&[0x48, 0x89, 0xe5, 0xc3][..])
        );

        // A malformed METHOD_CODE payload (declared size larger than the
        // record) is a hard parse error, not a silently truncated method.
        let mut payload = Vec::new();
        payload.extend_from_slice(&0x3000u64.to_le_bytes());
        payload.extend_from_slice(&8u32.to_le_bytes());
        payload.extend_from_slice(&[0xc3]);
        let mut bad = MAGIC.to_vec();
        bad.extend_from_slice(&VERSION.to_le_bytes());
        bad.extend_from_slice(&envelope(REC_METHOD_CODE, &payload));
        assert!(JitLog::from_bytes(&bad).is_err());
    }

    #[test]
    fn parses_method_enter_records_and_orders_by_tid_then_ts() {
        let root = method(300, "pkg.Bench", "run", 10);
        let helper = method(301, "pkg.JUring", "submit", 42);
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&VERSION.to_le_bytes());
        bytes.extend_from_slice(&method_def_bytes(&root));
        bytes.extend_from_slice(&method_def_bytes(&helper));
        // Deliberately out of order: tid 7 has entries at 200 then 100; tid 9
        // has an earlier entry.  reindex must sort by (tid, ts).
        bytes.extend_from_slice(&method_enter_bytes(200, 7, &[(301, 4), (300, 12)]));
        bytes.extend_from_slice(&method_enter_bytes(100, 7, &[(301, 2), (300, 10)]));
        bytes.extend_from_slice(&method_enter_bytes(50, 9, &[(300, 1)]));

        let log = JitLog::from_bytes(&bytes).unwrap();
        assert_eq!(log.method_enters.len(), 3);
        let order: Vec<(u32, u64)> = log
            .method_enters
            .iter()
            .map(|entry| (entry.tid, entry.ts_mono_ns))
            .collect();
        assert_eq!(order, vec![(7, 100), (7, 200), (9, 50)]);
        assert_eq!(log.method_enters[1].frames.len(), 2);
        assert_eq!(log.method_enters[1].frames[0].method_id, 301);
        assert_eq!(log.method_enters[1].frames[0].bci, 4);
    }

    #[test]
    fn latest_enter_honors_tid_age_and_never_uses_the_future() {
        let root = method(300, "pkg.Bench", "run", 10);
        let helper = method(301, "pkg.JUring", "submit", 42);
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&VERSION.to_le_bytes());
        bytes.extend_from_slice(&method_def_bytes(&root));
        bytes.extend_from_slice(&method_def_bytes(&helper));
        bytes.extend_from_slice(&method_enter_bytes(100, 7, &[(301, 0), (300, 9)]));
        bytes.extend_from_slice(&method_enter_bytes(200, 7, &[(301, 0), (300, 11)]));
        bytes.extend_from_slice(&method_enter_bytes(500, 7, &[(301, 0)]));
        let log = JitLog::from_bytes(&bytes).unwrap();

        // Exactly at an entry: that entry wins.
        let entry = log.latest_enter(7, 200, 20).expect("entry at before_ts");
        assert_eq!(entry.ts_mono_ns, 200);
        // Just after: newest preceding entry.
        assert_eq!(log.latest_enter(7, 219, 20).unwrap().ts_mono_ns, 200);
        // Outside the 20 ns window: reported as absent, not substituted.
        assert!(log.latest_enter(7, 221, 20).is_none());
        // Before the first entry.
        assert!(log.latest_enter(7, 99, 20).is_none());
        // A future entry must never be borrowed: with a wide window the
        // result is still the newest entry before `before_ts`.
        assert_eq!(log.latest_enter(7, 499, 400).unwrap().ts_mono_ns, 200);
        // Wrong thread: no entry even though timestamps look valid.
        assert!(log.latest_enter(8, 200, 20).is_none());
        // Zero window only accepts an exact timestamp.
        assert!(log.latest_enter(7, 201, 0).is_none());
        assert_eq!(log.latest_enter(7, 200, 0).unwrap().ts_mono_ns, 200);
    }

    #[test]
    fn method_enter_frames_format_bottom_to_top() {
        let root = method(300, "pkg.Bench", "run", 10);
        let helper = method(301, "pkg.JUring", "submit", 42);
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&VERSION.to_le_bytes());
        bytes.extend_from_slice(&method_def_bytes(&root));
        bytes.extend_from_slice(&method_def_bytes(&helper));
        // GetStackTrace order: breakpoint method first, caller last.
        bytes.extend_from_slice(&method_enter_bytes(100, 7, &[(301, 4), (300, 12)]));
        let log = JitLog::from_bytes(&bytes).unwrap();
        let entry = &log.method_enters[0];
        assert_eq!(
            log.method_enter_frames(entry),
            vec![
                "pkg.Bench.run(Bench.java:10)".to_string(),
                "pkg.JUring.submit(Bench.java:42)".to_string(),
            ]
        );
        // A method id without a METHOD_DEF is reported as unknown, not dropped
        // and not silently attributed to a neighbouring method.
        let unknown = MethodEnter {
            ts_mono_ns: 100,
            tid: 7,
            frames: vec![InlineFrame {
                method_id: 999,
                bci: 0,
            }],
        };
        let rendered = log.method_enter_frames(&unknown);
        assert_eq!(rendered.len(), 1);
        assert!(rendered[0].starts_with("<unknown-method 0x3e7>"));
    }

    #[test]
    fn rejects_malformed_method_enter_payload() {
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&VERSION.to_le_bytes());
        let mut payload = Vec::new();
        payload.extend_from_slice(&1u64.to_le_bytes());
        payload.extend_from_slice(&2u32.to_le_bytes());
        // Claims one frame but provides none.
        payload.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&envelope(REC_METHOD_ENTER, &payload));
        assert!(JitLog::from_bytes(&bytes).is_err());
    }

    #[test]
    fn rejects_truncated_and_unknown_records() {
        assert!(JitLog::from_bytes(b"JPR").is_err());
        let mut bad_magic = b"XXXX".to_vec();
        bad_magic.extend_from_slice(&VERSION.to_le_bytes());
        assert!(JitLog::from_bytes(&bad_magic).is_err());

        let mut truncated = MAGIC.to_vec();
        truncated.extend_from_slice(&VERSION.to_le_bytes());
        truncated.push(REC_METHOD_DEF);
        assert!(JitLog::from_bytes(&truncated).is_err());

        let mut unknown = MAGIC.to_vec();
        unknown.extend_from_slice(&VERSION.to_le_bytes());
        unknown.extend_from_slice(&envelope(99, &[]));
        assert!(JitLog::from_bytes(&unknown).is_err());
    }
}

#[cfg(test)]
mod java_frame_tests {
    use super::*;

    #[test]
    fn c2c_code_address_resolves_to_root_first_java_method() {
        let mut jit = JitLog::default();
        jit.methods.insert(
            1,
            JavaMethod {
                method_id: 1,
                class_name: "pkg.Worker".to_string(),
                method_name: "run".to_string(),
                signature: "()V".to_string(),
                source_file: Some("Worker.java".to_string()),
                lines: vec![LineEntry {
                    start_bci: 0,
                    line_number: 42,
                }],
            },
        );
        jit.regions.push(CompiledRegion {
            code_addr: 0x401000,
            code_size: 0x100,
            load_ts_ns: 1,
            unload_ts_ns: LIVE,
            root_method_id: 1,
            code: None,
            pcs: vec![PcEntry {
                pc: 0x401000,
                frames: vec![InlineFrame {
                    method_id: 1,
                    bci: 0,
                }],
            }],
        });
        jit.reindex();
        assert_eq!(
            java_frames_for_pc(&jit, 0x401020, 10),
            Some("pkg.Worker.run(Worker.java:42)".to_string())
        );
        assert_eq!(java_frames_for_pc(&jit, 0x500000, 10), None);
    }
}
