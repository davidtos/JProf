//! Native ELF/DWARF (process) and kernel symbolization via blazesym.

use std::ffi::OsStr;
use std::path::Path;

use blazesym::symbolize::source::{Kernel, Process, Source};
use blazesym::symbolize::{CodeInfo, Input, Symbolized, Symbolizer as BlazeSymbolizer};

/// Thin wrapper around blazesym that always returns owned, folded-stack-ready
/// frame strings (outermost -> innermost for each PC).
pub struct NativeSymbolizer {
    inner: BlazeSymbolizer,
}

impl Default for NativeSymbolizer {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeSymbolizer {
    pub fn new() -> Self {
        Self {
            inner: BlazeSymbolizer::new(),
        }
    }

    /// Symbolize user PCs in `pid`, one frame list per input PC.
    pub fn process_frames(&self, pid: u32, addrs: &[u64]) -> Vec<Vec<String>> {
        if addrs.is_empty() {
            return Vec::new();
        }
        let mut process = Process::new(pid.into());
        // map_files requires CAP_SYS_ADMIN in many configurations; symbolic
        // /proc/<pid>/maps paths are sufficient for same-user targets.
        process.map_files = false;
        let source = Source::Process(process);
        match self.inner.symbolize(&source, Input::AbsAddr(addrs)) {
            Ok(results) if results.len() == addrs.len() => results
                .into_iter()
                .zip(addrs)
                .map(|(symbolized, addr)| symbolize_one(symbolized, *addr, false))
                .collect(),
            _ => addrs
                .iter()
                .map(|addr| vec![format!("[unknown]@0x{addr:x}")])
                .collect(),
        }
    }

    /// Symbolize kernel PCs using kallsyms/vmlinux, one frame list per input PC.
    pub fn kernel_frames(&self, addrs: &[u64]) -> Vec<Vec<String>> {
        if addrs.is_empty() {
            return Vec::new();
        }
        let source = Source::Kernel(Kernel::default());
        match self.inner.symbolize(&source, Input::AbsAddr(addrs)) {
            Ok(results) if results.len() == addrs.len() => results
                .into_iter()
                .zip(addrs)
                .map(|(symbolized, addr)| symbolize_one(symbolized, *addr, true))
                .collect(),
            _ => addrs
                .iter()
                .map(|addr| vec![format!("[kernel]@0x{addr:x}")])
                .collect(),
        }
    }
}

fn symbolize_one(symbolized: Symbolized<'_>, input_addr: u64, kernel: bool) -> Vec<String> {
    match symbolized {
        Symbolized::Sym(sym) => {
            let mut frames = Vec::with_capacity(1 + sym.inlined.len());
            frames.push(format_native_frame(
                &sym.name,
                sym.code_info.as_deref(),
                sym.module.as_deref(),
                false,
            ));
            for inlined in sym.inlined.iter() {
                frames.push(format_native_frame(
                    &inlined.name,
                    inlined.code_info.as_ref(),
                    None,
                    true,
                ));
            }
            frames
        }
        Symbolized::Unknown(_) => {
            let prefix = if kernel { "[kernel]" } else { "[unknown]" };
            vec![format!("{prefix}@0x{input_addr:x}")]
        }
    }
}

fn format_native_frame(
    name: &str,
    code_info: Option<&CodeInfo<'_>>,
    module: Option<&OsStr>,
    inlined: bool,
) -> String {
    let mut text = String::from(name);
    if let Some(info) = code_info {
        let path = info.to_path();
        match info.line {
            Some(line) => text.push_str(&format!("({}:{line})", path.display())),
            None => text.push_str(&format!("({})", path.display())),
        }
    } else if let Some(module) = module {
        let path = Path::new(module);
        let basename = path.file_name().unwrap_or_else(|| path.as_os_str());
        text.push_str(&format!("({})", basename.to_string_lossy()));
    }
    if inlined {
        text.push_str("[inlined]");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_address_is_labelled() {
        let native = NativeSymbolizer::new();
        // An address that cannot belong to any mapped module.
        let frames = native.process_frames(std::process::id(), &[0xdead_beef_dead_beef]);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].len(), 1);
        assert!(frames[0][0].starts_with("[unknown]@0x"));
    }

    #[test]
    fn kernel_symbolization_never_panics() {
        let native = NativeSymbolizer::new();
        let frames = native.kernel_frames(&[0xffff_ffff_8100_0000]);
        assert_eq!(frames.len(), 1);
        assert!(!frames[0].is_empty());
    }

    #[test]
    fn symbolizes_a_function_in_our_own_process() {
        let native = NativeSymbolizer::new();
        let addr = symbolizes_a_function_in_our_own_process as *const () as u64;
        let frames = native.process_frames(std::process::id(), &[addr]);
        assert_eq!(frames.len(), 1);
        assert!(
            frames[0][0].contains("symbolizes_a_function_in_our_own_process"),
            "unexpected native symbolization: {:?}",
            frames[0]
        );
    }
}
