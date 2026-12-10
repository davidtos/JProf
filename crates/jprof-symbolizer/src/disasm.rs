//! x86_64 JIT machine-code disassembly with JVMTI inline annotations.
//!
//! The JVMTI agent writes the compiled bytes alongside the
//! `CompiledMethodLoad` PC map ([`crate::jit::CompiledRegion`]).  This module
//! decodes those bytes with `iced-x86` and annotates every instruction with the
//! innermost Java method + bytecode index that the JVMTI PC map attributes to
//! that address.
//!
//! A region without code bytes is reported as *unavailable* with a reason; it
//! is never rendered as an empty or zero-instruction method, because an empty
//! disassembly is a measurement that was not taken.

use serde::{Deserialize, Serialize};

use iced_x86::{
    Decoder, DecoderOptions, Formatter, Instruction, IntelFormatter, Mnemonic, OpKind, Register,
};

use crate::jit::{CompiledRegion, JitLog};

/// Maximum decoded instructions retained for one method.  The feature counts
/// still cover the whole region when the list is truncated.
pub const MAX_DISASM_INSTRUCTIONS: usize = 4096;
/// Hard cap on instructions decoded from one region, so a corrupt code_size
/// cannot spin the decoder forever.
pub const MAX_DECODE_INSTRUCTIONS: usize = 200_000;
/// Maximum classified key instructions retained for the assembly diff.
pub const MAX_KEY_INSTRUCTIONS: usize = 256;

/// One Java frame annotation attached to an instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsmJavaFrame {
    pub class_name: String,
    pub method_name: String,
    /// `pkg.Class.method`
    pub method: String,
    /// Bytecode index from the JVMTI PC map (`-1` when the map has no entry).
    pub bci: Option<i32>,
    pub line: Option<i32>,
    pub inlined: bool,
    /// `pkg.Class.method(File.java:line)` with `[inlined]` when applicable.
    pub text: String,
}

/// One decoded instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsmInstruction {
    pub address: u64,
    pub offset: u64,
    pub length: u32,
    /// Hex bytes, lowercase, no separators.
    pub bytes: String,
    /// Intel-syntax assembly text.
    pub text: String,
    /// Innermost Java frame first (same order as the JVMTI PC map).
    pub java: Vec<AsmJavaFrame>,
    /// `bounds_check` | `memory_barrier` | `safepoint_poll` | `null_check`.
    pub kind: Option<String>,
}

/// Result of disassembling one compiled method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MethodAsm {
    pub method: String,
    pub code_addr: u64,
    pub code_size: u32,
    pub load_ts_ns: u64,
    /// False when the method was found but its machine code was not written to
    /// the `.jitbin` (or could not be decoded); `reason` then says why.
    pub available: bool,
    pub bytes_available: bool,
    pub instruction_count: u64,
    pub bounds_checks: u64,
    pub memory_barriers: u64,
    pub safepoint_polls: u64,
    pub null_checks: u64,
    pub truncated: bool,
    pub instructions: Vec<AsmInstruction>,
    pub reason: Option<String>,
}

impl MethodAsm {
    pub fn unavailable(
        method: impl Into<String>,
        code_addr: u64,
        code_size: u32,
        load_ts_ns: u64,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            method: method.into(),
            code_addr,
            code_size,
            load_ts_ns,
            available: false,
            bytes_available: false,
            instruction_count: 0,
            bounds_checks: 0,
            memory_barriers: 0,
            safepoint_polls: 0,
            null_checks: 0,
            truncated: false,
            instructions: Vec::new(),
            reason: Some(reason.into()),
        }
    }
}

impl JitLog {
    /// Disassemble the compiled region that contains `method` at `at_ts`.
    ///
    /// Returns `None` when the JVMTI log has no method definition/region for
    /// the requested name.  A found region without code bytes returns a
    /// [`MethodAsm`] with `available = false` and a concrete reason.
    pub fn disassemble_method(&self, method: &str, at_ts: u64) -> Option<MethodAsm> {
        let method_ids = self.resolve_method_ids(method);
        if method_ids.is_empty() {
            return None;
        }
        let (region, matched_method_id) = self.region_for_method_ids(&method_ids, at_ts)?;
        let canonical = self
            .methods
            .get(&matched_method_id)
            .map(|method| format!("{}.{}", method.class_name, method.method_name))
            .unwrap_or_else(|| normalize_method_name(method));

        let Some(code) = region.code.as_deref() else {
            return Some(MethodAsm::unavailable(
                canonical,
                region.code_addr,
                region.code_size,
                region.load_ts_ns,
                "compiled machine-code bytes were not written to the .jitbin for this region; \
                 the agent include=/default application-method filter can omit it, or the \
                 .jitbin was produced by an agent before code capture existed",
            ));
        };
        if code.is_empty() {
            return Some(MethodAsm::unavailable(
                canonical,
                region.code_addr,
                region.code_size,
                region.load_ts_ns,
                "the .jitbin contains an empty METHOD_CODE payload for this region",
            ));
        }

        Some(self.disassemble_region(region, code, canonical))
    }

    /// Method ids matching a user-supplied method specifier.
    ///
    /// Accepts `pkg.Class.method`, `pkg.Class::method`,
    /// `pkg.Class.method(File.java:12)`, a bare method name, and a bare
    /// `Class.method` suffix.
    pub fn resolve_method_ids(&self, wanted: &str) -> Vec<u64> {
        let wanted = normalize_method_name(wanted);
        if wanted.is_empty() {
            return Vec::new();
        }
        let mut exact = Vec::new();
        let mut suffix = Vec::new();
        let mut bare = Vec::new();
        for (id, method) in &self.methods {
            let canonical = format!("{}.{}", method.class_name, method.method_name);
            if canonical == wanted {
                exact.push(*id);
            } else if canonical.ends_with(&format!(".{wanted}")) {
                suffix.push(*id);
            } else if method.method_name == wanted {
                bare.push(*id);
            }
        }
        if !exact.is_empty() {
            exact.sort_unstable();
            exact
        } else if !suffix.is_empty() {
            suffix.sort_unstable();
            suffix
        } else {
            bare.sort_unstable();
            bare
        }
    }

    fn region_for_method_ids(
        &self,
        method_ids: &[u64],
        at_ts: u64,
    ) -> Option<(&CompiledRegion, u64)> {
        let mut best: Option<(&CompiledRegion, u64)> = None;
        // Only a region whose *root* method is the requested method is that
        // method's own code.  A method that exists only as an inlined callee
        // has no standalone region; returning its caller's whole region would
        // attribute unrelated instructions to it, so the caller gets `None`.
        for region in &self.regions {
            if !region.is_live_at(at_ts) || !method_ids.contains(&region.root_method_id) {
                continue;
            }
            let better = match best {
                None => true,
                Some((current, _)) => {
                    (region.load_ts_ns, region.code_size) > (current.load_ts_ns, current.code_size)
                }
            };
            if better {
                best = Some((region, region.root_method_id));
            }
        }
        best
    }

    fn disassemble_region(
        &self,
        region: &CompiledRegion,
        code: &[u8],
        canonical_method: String,
    ) -> MethodAsm {
        let mut decoder = Decoder::with_ip(64, code, region.code_addr, DecoderOptions::NONE);
        let mut formatter = IntelFormatter::new();
        formatter.options_mut().set_uppercase_hex(false);

        // Decode first, then classify with a small look-ahead (bounds/null
        // checks are compare+jump pairs).  `decoded` is capped so a corrupt
        // code_size cannot exhaust memory; the counts cover the decoded prefix.
        let mut decoded: Vec<(Instruction, String, usize, usize)> = Vec::new();
        while decoder.can_decode() && decoded.len() < MAX_DECODE_INSTRUCTIONS {
            let position = decoder.position();
            let instruction = decoder.decode();
            let next_position = decoder.position().max(position + 1);
            let mut text = String::new();
            formatter.format(&instruction, &mut text);
            decoded.push((instruction, text, position, next_position));
        }
        let decoded_all = decoded.len();
        let truncated = decoded_all > MAX_DISASM_INSTRUCTIONS || decoder.can_decode();

        let mut instructions = Vec::with_capacity(decoded_all.min(MAX_DISASM_INSTRUCTIONS));
        let mut bounds_checks = 0u64;
        let mut memory_barriers = 0u64;
        let mut safepoint_polls = 0u64;
        let mut null_checks = 0u64;

        for (index, (instruction, text, position, next_position)) in decoded.iter().enumerate() {
            let kind = classify(
                instruction,
                text,
                decoded
                    .get(index + 1)
                    .map(|(instruction, text, _, _)| (instruction, text)),
                decoded
                    .get(index + 2)
                    .map(|(instruction, text, _, _)| (instruction, text)),
            );
            match kind {
                Some("bounds_check") => bounds_checks += 1,
                Some("memory_barrier") => memory_barriers += 1,
                Some("safepoint_poll") => safepoint_polls += 1,
                Some("null_check") => null_checks += 1,
                _ => {}
            }
            if index >= MAX_DISASM_INSTRUCTIONS {
                continue;
            }
            let address = instruction.ip();
            let bytes_end = (*next_position).min(code.len());
            let bytes = code
                .get(*position..bytes_end)
                .map(hex_bytes)
                .unwrap_or_default();
            instructions.push(AsmInstruction {
                address,
                offset: address.saturating_sub(region.code_addr),
                length: instruction.len() as u32,
                bytes,
                text: text.clone(),
                java: java_frames_at(self, region, address),
                kind: kind.map(ToOwned::to_owned),
            });
        }

        MethodAsm {
            method: canonical_method,
            code_addr: region.code_addr,
            code_size: region.code_size,
            load_ts_ns: region.load_ts_ns,
            available: true,
            bytes_available: true,
            instruction_count: decoded_all as u64,
            bounds_checks,
            memory_barriers,
            safepoint_polls,
            null_checks,
            truncated,
            instructions,
            reason: None,
        }
    }
}

fn classify(
    instruction: &Instruction,
    text: &str,
    next: Option<(&Instruction, &String)>,
    next2: Option<(&Instruction, &String)>,
) -> Option<&'static str> {
    let mnemonic = instruction.mnemonic();
    if instruction.has_lock_prefix()
        || matches!(
            mnemonic,
            Mnemonic::Mfence | Mnemonic::Lfence | Mnemonic::Sfence
        )
        || text.contains("lock ")
    {
        return Some("memory_barrier");
    }
    // HotSpot's exception-check poll reads a field off the current JavaThread
    // register (r15 on x86_64): test dword ptr [r15+...], eax.
    if matches!(mnemonic, Mnemonic::Test | Mnemonic::Cmp)
        && has_memory_operand(instruction)
        && instruction.memory_base() == Register::R15
    {
        return Some("safepoint_poll");
    }
    if matches!(mnemonic, Mnemonic::Cmp | Mnemonic::Test) {
        let is_array_cmp = matches!(mnemonic, Mnemonic::Cmp) && has_memory_operand(instruction);
        for candidate in [next, next2].into_iter().flatten() {
            let jump = candidate.0.mnemonic();
            if is_array_cmp
                && matches!(
                    jump,
                    Mnemonic::Jae | Mnemonic::Jb | Mnemonic::Jbe | Mnemonic::Ja
                )
            {
                return Some("bounds_check");
            }
            if matches!(jump, Mnemonic::Je | Mnemonic::Jne) {
                return Some("null_check");
            }
        }
    }
    None
}

fn has_memory_operand(instruction: &Instruction) -> bool {
    instruction
        .op_kinds()
        .any(|kind| matches!(kind, OpKind::Memory))
}

fn java_frames_at(jit: &JitLog, region: &CompiledRegion, address: u64) -> Vec<AsmJavaFrame> {
    let frames = if let Some(entry) = region.pc_entry(address) {
        entry.frames.clone()
    } else if let Some(method) = jit.methods.get(&region.root_method_id) {
        return vec![AsmJavaFrame {
            class_name: method.class_name.clone(),
            method_name: method.method_name.clone(),
            method: format!("{}.{}", method.class_name, method.method_name),
            bci: None,
            line: None,
            inlined: false,
            text: method.frame_text(-1, false),
        }];
    } else {
        return Vec::new();
    };

    frames
        .iter()
        .enumerate()
        .map(|(index, frame)| {
            let inlined = index + 1 < frames.len();
            match jit.methods.get(&frame.method_id) {
                Some(method) => AsmJavaFrame {
                    class_name: method.class_name.clone(),
                    method_name: method.method_name.clone(),
                    method: format!("{}.{}", method.class_name, method.method_name),
                    bci: Some(frame.bci),
                    line: method.line_for_bci(frame.bci),
                    inlined,
                    text: method.frame_text(frame.bci, inlined),
                },
                None => AsmJavaFrame {
                    class_name: "<unknown>".to_string(),
                    method_name: format!("{:#x}", frame.method_id),
                    method: format!("<unknown-method {:#x}>", frame.method_id),
                    bci: Some(frame.bci),
                    line: None,
                    inlined,
                    text: format!("<unknown-method {:#x}>(bci={})", frame.method_id, frame.bci),
                },
            }
        })
        .collect()
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

/// Normalize a method specifier the same way the persisted `method_asm` keys
/// are matched: drop `(File.java:line)` / `[inlined]`, and treat `::` as `.`.
pub fn normalize_method_name(method: &str) -> String {
    let mut text = method.trim();
    if let Some(open) = text.find('(') {
        text = &text[..open];
    }
    text.trim_end_matches("[inlined]").trim().replace("::", ".")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jit::{InlineFrame, JavaMethod, LineEntry, PcEntry, LIVE};

    fn method(id: u64, class_name: &str, method_name: &str) -> JavaMethod {
        JavaMethod {
            method_id: id,
            class_name: class_name.into(),
            method_name: method_name.into(),
            signature: "()V".into(),
            source_file: Some("Bench.java".into()),
            lines: vec![LineEntry {
                start_bci: 0,
                line_number: 42,
            }],
        }
    }

    fn log_with_code(code: &[u8]) -> JitLog {
        let mut log = JitLog::default();
        log.methods.insert(1, method(1, "pkg.Bench", "hot"));
        log.methods.insert(2, method(2, "pkg.Bench", "inlined"));
        log.regions.push(CompiledRegion {
            code_addr: 0x401000,
            code_size: code.len() as u32,
            load_ts_ns: 10,
            unload_ts_ns: LIVE,
            root_method_id: 1,
            pcs: vec![PcEntry {
                pc: 0x401000,
                frames: vec![
                    InlineFrame {
                        method_id: 2,
                        bci: 7,
                    },
                    InlineFrame {
                        method_id: 1,
                        bci: 21,
                    },
                ],
            }],
            code: Some(code.to_vec()),
        });
        log.reindex();
        log
    }

    #[test]
    fn disassembles_and_annotates_each_instruction() {
        // mov rax, qword ptr [rsi+0x10]; cmp rdx, rax; jae +2; test rax, rax; je +2;
        // mov eax, dword ptr [r15+0x20]; lock add qword ptr [rdi], 1; ret
        let code = [
            // mov rax,[rsi+0x10]; cmp rdx,[rax+0x10]; jae +2;
            0x48, 0x8b, 0x46, 0x10, 0x48, 0x3b, 0x50, 0x10, 0x73, 0x02,
            // test rax,rax; je +2; test dword ptr [r15+0x20],eax;
            0x48, 0x85, 0xc0, 0x74, 0x02, 0x41, 0x85, 0x47, 0x20,
            // lock add qword ptr [rdi],1; ret
            0xf0, 0x48, 0x83, 0x07, 0x01, 0xc3,
        ];
        let log = log_with_code(&code);
        let asm = log
            .disassemble_method("pkg.Bench.hot", 100)
            .expect("method");
        assert!(asm.available);
        assert_eq!(asm.instruction_count as usize, asm.instructions.len());
        assert!(asm.instruction_count >= 8, "{asm:?}");
        assert_eq!(asm.bounds_checks, 1);
        assert_eq!(asm.safepoint_polls, 1);
        assert_eq!(asm.memory_barriers, 1);
        assert_eq!(asm.null_checks, 1);
        assert!(asm
            .instructions
            .iter()
            .any(|instruction| { instruction.kind.as_deref() == Some("bounds_check") }));
        let first = &asm.instructions[0];
        assert_eq!(first.address, 0x401000);
        assert_eq!(first.bytes, "488b4610");
        assert!(!first.java.is_empty());
        // Innermost inlined callee first, matching the wire order.
        assert_eq!(first.java[0].method, "pkg.Bench.inlined");
        assert_eq!(first.java[0].bci, Some(7));
        assert!(first.java[0].inlined);
        assert!(first.java[0].text.contains("[inlined]"));
        assert_eq!(first.java[1].method, "pkg.Bench.hot");
        assert_eq!(first.java[1].bci, Some(21));
        assert!(first.java[1].line.is_some());
    }

    #[test]
    fn missing_code_bytes_are_unavailable_with_a_reason() {
        let mut log = JitLog::default();
        log.methods.insert(1, method(1, "pkg.Bench", "hot"));
        log.regions.push(CompiledRegion {
            code_addr: 0x401000,
            code_size: 0x20,
            load_ts_ns: 10,
            unload_ts_ns: LIVE,
            root_method_id: 1,
            pcs: vec![],
            code: None,
        });
        log.reindex();
        let asm = log.disassemble_method("hot", 100).expect("method found");
        assert!(!asm.available);
        assert!(!asm.bytes_available);
        assert!(asm.reason.unwrap().contains("not written"));
        // A method that is not in the log is not invented.
        assert!(log.disassemble_method("pkg.Missing.method", 100).is_none());
    }

    #[test]
    fn resolves_class_suffix_and_aliases() {
        let log = log_with_code(&[0xc3]);
        assert_eq!(log.resolve_method_ids("pkg.Bench.hot"), vec![1]);
        assert_eq!(log.resolve_method_ids("pkg.Bench::hot"), vec![1]);
        assert_eq!(
            log.resolve_method_ids("pkg.Bench.hot(Bench.java:42)"),
            vec![1]
        );
        assert_eq!(log.resolve_method_ids("Bench.hot"), vec![1]);
        assert_eq!(log.resolve_method_ids("hot"), vec![1]);
        assert!(log.resolve_method_ids("").is_empty());
    }

    #[test]
    fn honors_timestamped_liveness_and_newest_region() {
        let code = [0xc3];
        let mut log = log_with_code(&code);
        // A newer recompilation at the same address must win.
        log.regions.push(CompiledRegion {
            code_addr: 0x401000,
            code_size: 2,
            load_ts_ns: 500,
            unload_ts_ns: LIVE,
            root_method_id: 1,
            pcs: vec![],
            code: Some(vec![0x90, 0xc3]),
        });
        log.reindex();
        let asm = log.disassemble_method("hot", 600).unwrap();
        assert_eq!(asm.load_ts_ns, 500);
        assert_eq!(asm.code_size, 2);
        assert!(log.disassemble_method("hot", 5).is_none());
    }
}
