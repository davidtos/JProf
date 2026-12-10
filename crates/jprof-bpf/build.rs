//! Build script for `jprof-bpf`.
//!
//! 1. Generates `vmlinux.h` from the running kernel's BTF with `bpftool`
//!    (cached in `OUT_DIR`).
//! 2. Compiles `<name>.bpf.c` to `<name>.bpf.o` and generates a Rust
//!    skeleton via `libbpf-cargo`.
//!
//! Required tools: `bpftool` (override with `JPROF_BPFTOOL`), `clang`
//! (override with `JPROF_CLANG`), and kernel BTF (override with `JPROF_BTF`).

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};

fn main() {
    if let Err(err) = run() {
        eprintln!("jprof-bpf build error: {err:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let manifest_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").context("CARGO_MANIFEST_DIR is not set")?);
    let out_dir = PathBuf::from(env::var("OUT_DIR").context("OUT_DIR is not set")?);

    let btf = env::var_os("JPROF_BTF")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/sys/kernel/btf/vmlinux"));
    if !btf.exists() {
        bail!(
            "kernel BTF is missing at {}; jprof requires CONFIG_DEBUG_INFO_BTF=y \
             (set JPROF_BTF to an alternate BTF file)",
            btf.display()
        );
    }

    println!("cargo:rerun-if-env-changed=JPROF_BTF");
    println!("cargo:rerun-if-env-changed=JPROF_BPFTOOL");
    println!("cargo:rerun-if-env-changed=JPROF_CLANG");

    let vmlinux = out_dir.join("vmlinux.h");
    generate_vmlinux(&btf, &vmlinux)?;

    let clang = env::var_os("JPROF_CLANG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("clang"));
    let mut clang_args = vec![format!("-I{}", out_dir.display())];
    if let Some(include) = env::var_os("JPROF_BPF_INCLUDE") {
        clang_args.push(format!("-I{}", PathBuf::from(include).display()));
    }

    for name in ["placeholder", "sampler", "uring", "locks", "custom"] {
        let source = manifest_dir.join(format!("src/bpf/{name}.bpf.c"));
        println!("cargo:rerun-if-changed={}", source.display());
        libbpf_cargo::SkeletonBuilder::new()
            .source(&source)
            .clang(&clang)
            .clang_args(clang_args.clone())
            .build_and_generate(out_dir.join(format!("{name}.skel.rs")))
            .with_context(|| format!("building BPF skeleton from {}", source.display()))?;
    }
    for header in ["config.h", "custom_config.h"] {
        println!(
            "cargo:rerun-if-changed={}",
            manifest_dir.join(format!("src/bpf/{header}")).display()
        );
    }

    Ok(())
}

fn generate_vmlinux(btf: &Path, vmlinux: &Path) -> Result<()> {
    // The header depends only on the kernel's BTF; keep it cached in OUT_DIR
    // so incremental builds do not re-dump 170k+ lines.
    if vmlinux.exists() {
        return Ok(());
    }
    let bpftool = env::var_os("JPROF_BPFTOOL")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("bpftool"));
    let output = Command::new(&bpftool)
        .arg("btf")
        .arg("dump")
        .arg("file")
        .arg(btf)
        .arg("format")
        .arg("c")
        .output()
        .with_context(|| {
            format!(
                "running `{} btf dump file {} format c` (install bpftool or set JPROF_BPFTOOL)",
                bpftool.display(),
                btf.display()
            )
        })?;
    if !output.status.success() {
        bail!(
            "bpftool failed to dump BTF from {} ({}): {}",
            btf.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    if output.stdout.is_empty() {
        bail!("bpftool produced an empty vmlinux.h for {}", btf.display());
    }
    std::fs::write(vmlinux, &output.stdout)
        .with_context(|| format!("writing {}", vmlinux.display()))?;
    Ok(())
}
