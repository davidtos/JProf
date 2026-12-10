//! `jprof-symbolizer` — timestamped JVMTI inline expansion + native/kernel
//! symbolization.
//!
//! The key problem: HotSpot reuses code-cache addresses. A PC is only
//! meaningful together with the sample timestamp, so every lookup goes through
//! [`JitLog::region_for`] which checks `load_ts <= sample_ts < unload_ts` and
//! picks the newest matching region.
//!
//! PC stack ordering: both the wire format and this crate's per-PC expansions
//! are **innermost first**. [`Symbolizer::symbolize_user_stack`] accepts the
//! innermost-first PC array returned by libbpf's stack-trace map and returns
//! frames in bottom-to-top order for folded-stack storage.

pub mod disasm;
pub mod jit;
pub mod native;

use anyhow::Result;

pub use disasm::{
    normalize_method_name, AsmInstruction, AsmJavaFrame, MethodAsm, MAX_DECODE_INSTRUCTIONS,
    MAX_DISASM_INSTRUCTIONS, MAX_KEY_INSTRUCTIONS,
};
pub use jit::{
    java_frames_for_pc, CompiledRegion, InlineFrame, JavaMethod, JitLog, LineEntry, MethodEnter,
    PcEntry, DEFAULT_METHOD_ENTER_MAX_AGE_NS, REC_METHOD_CODE,
};
pub use native::NativeSymbolizer;

/// Combined Java + native symbolizer for one target process.
pub struct Symbolizer {
    pub pid: u32,
    pub jit: JitLog,
    native: NativeSymbolizer,
}

impl Symbolizer {
    /// Load `/tmp/jprof-<pid>.jitbin` and prepare native symbolization.
    pub fn from_pid(pid: u32) -> Result<Self> {
        Ok(Self::with_jit(pid, JitLog::from_pid(pid)?))
    }

    /// Build a symbolizer for a target process.
    ///
    /// A missing `/tmp/jprof-<pid>.jitbin` is **not** fatal: non-JVM targets
    /// (native producers/consumers, helper processes) are symbolized with
    /// blazesym only.  An existing but unreadable/corrupt log is still an
    /// error, so a JVM with a broken agent log is never silently misreported.
    pub fn for_target(pid: u32) -> Result<Self> {
        let path = std::path::PathBuf::from(format!("/tmp/jprof-{pid}.jitbin"));
        if path.exists() {
            Self::from_pid(pid)
        } else {
            Ok(Self::with_jit(pid, JitLog::default()))
        }
    }

    /// `true` when a JVMTI log with at least one compiled region was loaded.
    pub fn has_jit(&self) -> bool {
        !self.jit.regions.is_empty()
    }

    pub fn with_jit(pid: u32, mut jit: JitLog) -> Self {
        jit.reindex();
        Self {
            pid,
            jit,
            native: NativeSymbolizer::new(),
        }
    }

    /// Expand a sampled user stack into folded-stack frames (bottom -> top).
    ///
    /// `pcs` must be in libbpf stack-trace order (innermost/leaf first).
    /// Java regions are expanded with `[inlined]` annotations; everything else
    /// goes through blazesym.
    pub fn symbolize_user_stack(&self, pcs: &[u64], sample_ts_ns: u64) -> Vec<String> {
        let mut per_pc: Vec<Option<Vec<String>>> = vec![None; pcs.len()];
        let mut native_indices = Vec::new();
        let mut native_addrs = Vec::new();

        for (index, &pc) in pcs.iter().enumerate() {
            match self.jit.expand_java_frame(pc, sample_ts_ns) {
                Some(mut frames) => {
                    // Wire order is innermost-first; per-PC output for the
                    // stack builder is outermost-first.
                    frames.reverse();
                    per_pc[index] = Some(frames);
                }
                None => {
                    native_indices.push(index);
                    native_addrs.push(pc);
                }
            }
        }

        if !native_addrs.is_empty() {
            let native_frames = self.native.process_frames(self.pid, &native_addrs);
            for (index, frames) in native_indices.into_iter().zip(native_frames) {
                per_pc[index] = Some(frames);
            }
        }

        let mut stack = Vec::new();
        for frames in per_pc.into_iter().rev() {
            if let Some(frames) = frames {
                stack.extend(frames);
            }
        }
        stack
    }

    /// Symbolize a kernel stack (bottom -> top). Input is innermost-first.
    pub fn symbolize_kernel_stack(&self, pcs: &[u64]) -> Vec<String> {
        let addrs: Vec<u64> = pcs.iter().rev().copied().collect();
        let mut stack = Vec::new();
        for frames in self.native.kernel_frames(&addrs) {
            stack.extend(frames);
        }
        stack
    }

    /// Fold bottom-to-top frames into the `folded_stacks.stack_text` format.
    pub fn folded_stack_text(frames: &[String]) -> String {
        frames.join(";")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jit::{JavaMethod, LineEntry};

    fn synthetic_log() -> JitLog {
        let root = JavaMethod {
            method_id: 100,
            class_name: "pkg.Outer".into(),
            method_name: "run".into(),
            signature: "()V".into(),
            source_file: Some("Outer.java".into()),
            lines: vec![LineEntry {
                start_bci: 0,
                line_number: 20,
            }],
        };
        let helper = JavaMethod {
            method_id: 101,
            class_name: "pkg.Outer".into(),
            method_name: "helper".into(),
            signature: "()V".into(),
            source_file: Some("Outer.java".into()),
            lines: vec![LineEntry {
                start_bci: 0,
                line_number: 42,
            }],
        };
        let mut log = JitLog::default();
        log.methods.insert(root.method_id, root);
        log.methods.insert(helper.method_id, helper);
        log.regions.push(CompiledRegion {
            code_addr: 0x1000,
            code_size: 0x100,
            load_ts_ns: 1_000,
            unload_ts_ns: jit::LIVE,
            root_method_id: 100,
            code: None,
            pcs: vec![PcEntry {
                pc: 0x1010,
                frames: vec![
                    InlineFrame {
                        method_id: 101,
                        bci: 0,
                    },
                    InlineFrame {
                        method_id: 100,
                        bci: 0,
                    },
                ],
            }],
        });
        log
    }

    #[test]
    fn missing_jitbin_is_not_fatal_for_native_targets() {
        // Pick a pid that cannot have a JVMTI log in practice.
        let pid = u32::MAX - 7;
        let symbolizer = Symbolizer::for_target(pid).expect("missing jitbin falls back to native");
        assert_eq!(symbolizer.pid, pid);
        assert!(!symbolizer.has_jit());
        assert!(symbolizer.jit.regions.is_empty());
    }

    #[test]
    fn folded_stack_puts_root_before_inlined_frames() {
        let symbolizer = Symbolizer::with_jit(1, synthetic_log());
        let frames = symbolizer.symbolize_user_stack(&[0x1015], 2_000);
        assert_eq!(
            frames,
            vec![
                "pkg.Outer.run(Outer.java:20)".to_string(),
                "pkg.Outer.helper(Outer.java:42)[inlined]".to_string(),
            ]
        );
        assert_eq!(
            Symbolizer::folded_stack_text(&frames),
            "pkg.Outer.run(Outer.java:20);pkg.Outer.helper(Outer.java:42)[inlined]"
        );
    }
}
