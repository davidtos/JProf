#!/bin/sh
# Reproduce the project-local toolchain used for this workspace.
#
# Why this script exists: the development container has no root, no Rust, no
# C/C++ compiler, no bpftool/cmake, and only a JRE (no JVMTI headers/javac/
# jcmd).  Everything is installed unprivileged into .toolchain/ inside the
# workspace, which is the only writable persistent location.
#
# Usage:
#   sh scripts/bootstrap-toolchain.sh
#   . scripts/env.sh
#
# Tested on Fedora 45 x86_64; the package list is Fedora-specific.  On a normal
# distribution install rustup, clang, cmake, bpftool and a full JDK 21+ with
# your package manager instead, then point JAVA_HOME/JPROF_* at them.

set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
TC="$ROOT/.toolchain"
mkdir -p "$TC/logs" "$TC/rpms" "$TC/rpmroot" "$TC/jdk" "$TC/cargo" "$TC/rustup"

JDK_URL="https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5.1%2B2/OpenJDK25U-jdk_x64_linux_hotspot_25.0.5.1_2.tar.gz"

echo "== Rust (rustup, stable) =="
if [ ! -x "$TC/cargo/bin/rustc" ]; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o "$TC/rustup-init.sh"
    CARGO_HOME="$TC/cargo" RUSTUP_HOME="$TC/rustup" \
        sh "$TC/rustup-init.sh" -y --default-toolchain stable --profile default --no-modify-path \
        >"$TC/logs/rustup.log" 2>&1
fi

echo "== JDK 25 (Temurin, full JDK with JVMTI headers) =="
if [ ! -f "$TC/jdk/include/jvmti.h" ]; then
    curl -L -o "$TC/jdk25.tar.gz" "$JDK_URL"
    tar -xzf "$TC/jdk25.tar.gz" -C "$TC/jdk" --strip-components=1
    rm -f "$TC/jdk25.tar.gz"
fi

echo "== clang / cmake / bpftool / libstdc++ headers (Fedora RPMs) =="
if [ ! -x "$TC/rpmroot/usr/bin/clang" ]; then
    dnf download --destdir="$TC/rpms" --setopt="cachedir=$TC/dnf-cache" \
        --setopt="logdir=$TC/logs" --skip-unavailable \
        bpftool cmake cmake-data clang clang-libs llvm-libs compiler-rt \
        clang-resource-filesystem gcc-c++ libstdc++-devel libbpf-devel \
        jsoncpp libarchive libuv librhash rhash >/dev/null 2>&1 || true
    ( cd "$TC/rpms"
      for f in *.rpm; do
          case "$f" in *.i686.rpm) continue ;; esac
          rpm2cpio "$f" | ( cd "$TC/rpmroot" && cpio -idm --no-absolute-filenames --quiet )
      done )
    # libstdc++-devel ships only a symlink that points at the system runtime;
    # recreate it as an absolute link inside the extracted prefix.
    ln -sf /usr/lib64/libstdc++.so.6 "$TC/rpmroot/usr/lib64/libstdc++.so" 2>/dev/null || true
    ln -sf /usr/lib64/libstdc++.so.6 "$TC/rpmroot/usr/lib64/libstdc++.so.6" 2>/dev/null || true
fi

echo "== Verify =="
. "$ROOT/scripts/env.sh"
echo "rustc:   $(rustc --version)"
echo "cargo:   $(cargo --version)"
echo "clang:   $(clang --version | head -1)"
echo "cmake:   $(cmake --version | head -1)"
echo "bpftool: $(bpftool --version | head -1)"
echo "javac:   $(javac -version 2>&1)"
echo "jcmd:    ${JAVA_HOME}/bin/jcmd"
echo "BTF:     ${JPROF_BTF}"
echo
echo "Now run: . scripts/env.sh"
