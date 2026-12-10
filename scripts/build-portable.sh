#!/bin/bash
# Build a glibc-portable jprof binary in a Debian bookworm container.
#
# The host Fedora toolchain produces a binary that requires glibc 2.38+.
# Bookworm's glibc 2.36 (and the linker's actual floor, 2.34) covers Debian 12,
# Ubuntu 22.04+, Fedora 36+ and RHEL 9, which is a better default for an
# unknown benchmark host.  BPF objects are still compiled with CO-RE against
# the running kernel's BTF, so the target host needs BTF/tracefs.
#
# Usage:
#   bash scripts/build-portable.sh
#   JPROF_PORTABLE_IMAGE=debian:bookworm-slim bash scripts/build-portable.sh
#
# Output: target-bookworm/release/jprof
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$ROOT"

IMAGE=${JPROF_PORTABLE_IMAGE:-debian:bookworm-slim}
TARGET_DIR=${JPROF_PORTABLE_TARGET:-"$ROOT/target-bookworm"}
BTF=${JPROF_BTF:-/sys/kernel/btf/vmlinux}

if ! command -v podman >/dev/null 2>&1; then
    echo "podman is required for the portable build" >&2
    exit 1
fi
if [ ! -f "$BTF" ]; then
    echo "kernel BTF not found at $BTF; set JPROF_BTF" >&2
    exit 1
fi
mkdir -p "$TARGET_DIR"

echo "== building jprof in $IMAGE (glibc-portable) =="
podman run --rm \
    -v "$ROOT:/src:Z" \
    -v "$BTF:/sys/kernel/btf/vmlinux:ro" \
    -w /src \
    -e CARGO_TARGET_DIR=/src/$(basename "$TARGET_DIR") \
    -e JPROF_BTF=/sys/kernel/btf/vmlinux \
    "$IMAGE" bash -lc '
set -e
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    build-essential clang llvm libelf-dev zlib1g-dev libzstd-dev \
    linux-libc-dev pkg-config cmake curl ca-certificates bpftool \
    >/tmp/jprof-apt.log 2>&1
curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs |
    sh -s -- -y --profile minimal --default-toolchain 1.89.0 >/tmp/jprof-rustup.log 2>&1
. "$HOME/.cargo/env"
rustup component add rustfmt >/tmp/jprof-rustfmt.log 2>&1
export JPROF_BPFTOOL=/usr/sbin/bpftool
export JPROF_CLANG=/usr/bin/clang
export JPROF_BPF_INCLUDE=/usr/include/x86_64-linux-gnu
cargo build --release -p jprof-cli
'

BIN="$TARGET_DIR/release/jprof"
if [ ! -x "$BIN" ]; then
    echo "portable build did not produce $BIN" >&2
    exit 1
fi
echo
echo "portable binary: $BIN"
objdump -T "$BIN" | grep -o "GLIBC_[0-9.]*" | sort -V | tail -1 | \
    sed 's/^/maximum required symbol: /'
