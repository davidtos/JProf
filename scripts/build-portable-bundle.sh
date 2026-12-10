#!/bin/bash
# Build the release bundle against Debian bookworm's older glibc.
#
# The development host's toolchain links a much newer glibc, which makes a
# "portable" bundle unusable on RHEL 9 / Debian 12 / Ubuntu 22.04.  This script
# builds the CLI and the JVMTI agent inside a bookworm container (podman) and
# packages the result, so the binary's floor is GLIBC_2.34.
#
# Usage:
#   bash scripts/build-portable-bundle.sh
#   JPROF_PORTABLE_IMAGE=debian:bookworm bash scripts/build-portable-bundle.sh
#
# Output:
#   dist/jprof-<version>-<arch>-linux.tar.gz
#   dist/jprof-<version>-<arch>-linux.tar.gz.sha256
#
# Requirements: podman, kernel BTF at /sys/kernel/btf/vmlinux (for the eBPF
# skeletons), and network access inside the container for apt/crates.io/rustup.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$ROOT"

IMAGE=${JPROF_PORTABLE_IMAGE:-debian:bookworm}
STAGE=${JPROF_PORTABLE_STAGE:-"$ROOT/target/portable-stage"}
# Cache rust/crates in podman volumes: bind-mounted host directories are not
# writable from inside the container under SELinux.
CARGO_VOLUME=${JPROF_PORTABLE_CARGO_VOLUME:-jprof-portable-cargo}
RUSTUP_VOLUME=${JPROF_PORTABLE_RUSTUP_VOLUME:-jprof-portable-rustup}
VERSION=$(awk -F'"' '/^version = "/ { print $2; exit }' Cargo.toml)

if [ -z "$VERSION" ]; then
    echo "could not read the workspace version from Cargo.toml" >&2
    exit 1
fi
if ! command -v podman >/dev/null 2>&1; then
    echo "podman is required for the portable build" >&2
    exit 1
fi
if [ ! -f /sys/kernel/btf/vmlinux ]; then
    echo "kernel BTF not found at /sys/kernel/btf/vmlinux" >&2
    exit 1
fi

echo "== stage a clean HEAD tree =="
rm -rf "$STAGE"
mkdir -p "$STAGE"
podman volume create "$CARGO_VOLUME" >/dev/null 2>&1 || true
podman volume create "$RUSTUP_VOLUME" >/dev/null 2>&1 || true
git archive HEAD | tar -x -C "$STAGE"

echo "== build jprof $VERSION in $IMAGE =="
podman run --rm \
    -v "$STAGE:/src:Z" \
    -v "$CARGO_VOLUME:/opt/cargo" \
    -v "$RUSTUP_VOLUME:/opt/rustup" \
    -w /src \
    -e CARGO_HOME=/opt/cargo \
    -e RUSTUP_HOME=/opt/rustup \
    "$IMAGE" bash -euxo pipefail -c '
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y -qq --no-install-recommends \
            build-essential clang llvm libelf-dev zlib1g-dev pkg-config \
            cmake openjdk-17-jdk-headless bpftool curl ca-certificates \
            linux-libc-dev >/dev/null
        # Debian puts <asm/*.h> under the multiarch directory; clang -target bpf
        # does not search it, and the BPF headers include <asm/errno.h>.
        ln -sfn /usr/include/x86_64-linux-gnu/asm /usr/include/asm

        if [ ! -x /opt/cargo/bin/cargo ]; then
            curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs \
                | sh -s -- -y --profile minimal --default-toolchain 1.89.0
        fi
        . /opt/cargo/env
        rustup toolchain install 1.89.0 --profile minimal >/dev/null
        rustup default 1.89.0 >/dev/null
        # libbpf-cargo formats the generated skeleton.
        rustup component add rustfmt >/dev/null 2>&1 || true

        export JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64
        cargo build --release -p jprof-cli

        cmake -S agent-jvmti -B agent-jvmti/build \
            -DCMAKE_BUILD_TYPE=Release -DJAVA_HOME="$JAVA_HOME" >/dev/null
        cmake --build agent-jvmti/build --parallel

        JPROF_SKIP_BUILD=1 \
        JPROF_CLI_SRC=target/release/jprof \
        JPROF_AGENT_SRC=agent-jvmti/build/libjprof_agent.so \
        bash scripts/package-release.sh
    '

echo "== publish bundle into dist/ =="
mkdir -p "$ROOT/dist"
cp "$STAGE"/dist/jprof-*-linux.tar.gz "$ROOT/dist/"
cp "$STAGE"/dist/jprof-*-linux.tar.gz.sha256 "$ROOT/dist/"
( cd "$ROOT/dist" && sha256sum -c jprof-"$VERSION"-*-linux.tar.gz.sha256 )
