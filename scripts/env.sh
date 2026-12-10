#!/bin/sh
# Source this file to use the project-local toolchain installed by
# scripts/bootstrap-toolchain.sh (or an equivalent system toolchain).
#
#   . scripts/env.sh
#
# Why a project-local toolchain: the development container used for this
# workspace has no root, no Rust, no C++ compiler and a JRE-only Java.
# The toolchain lives under .toolchain/ and is excluded from git.

if [ -n "${BASH_SOURCE:-}" ]; then
    _jprof_env_src=${BASH_SOURCE[0]}
else
    _jprof_env_src=$0
fi
ROOT=$(CDPATH= cd -- "$(dirname -- "$_jprof_env_src")/.." && pwd -P)
TC="$ROOT/.toolchain"
unset _jprof_env_src

if [ -d "$TC/jdk" ]; then
    export JAVA_HOME="$TC/jdk"
fi
if [ -d "$TC/cargo" ]; then
    export CARGO_HOME="$TC/cargo"
    export RUSTUP_HOME="$TC/rustup"
fi
if [ -d "$TC/rpmroot/usr/bin" ]; then
    export PATH="$TC/rpmroot/usr/bin:$PATH"
    export LD_LIBRARY_PATH="$TC/rpmroot/usr/lib64${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    export LIBRARY_PATH="$TC/rpmroot/usr/lib64${LIBRARY_PATH:+:$LIBRARY_PATH}"
    export PKG_CONFIG_PATH="$TC/rpmroot/usr/lib64/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
    export CPLUS_INCLUDE_PATH="$TC/rpmroot/usr/include/c++/16:$TC/rpmroot/usr/include/c++/16/x86_64-redhat-linux${CPLUS_INCLUDE_PATH:+:$CPLUS_INCLUDE_PATH}"
fi
if [ -d "$TC/cargo/bin" ]; then
    export PATH="$TC/cargo/bin:$PATH"
fi
if [ -n "${JAVA_HOME:-}" ]; then
    export PATH="$JAVA_HOME/bin:$PATH"
fi

# clang from the Fedora RPM looks for its resource directory relative to the
# executable, which works from $TC/rpmroot/usr/bin/clang.  Keep CC/CXX explicit
# so CMake does not pick up a compiler that cannot find its own headers.
if [ -x "$TC/rpmroot/usr/bin/clang" ]; then
    export CC="$TC/rpmroot/usr/bin/clang"
    export CXX="$TC/rpmroot/usr/bin/clang++"
    export JPROF_CLANG="$TC/rpmroot/usr/bin/clang"
fi

# The kernel's BTF is the source of truth for CO-RE programs.
export JPROF_BTF="${JPROF_BTF:-/sys/kernel/btf/vmlinux}"
export JPROF_BPFTOOL="${JPROF_BPFTOOL:-$TC/rpmroot/usr/bin/bpftool}"

# Keep cargo/rustup from writing outside the workspace.
export CARGO_NET_GIT_FETCH_WITH_CLI=false
