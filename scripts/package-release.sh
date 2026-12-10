#!/bin/bash
# Build a self-contained jprof bundle for another Linux host.
#
# The bundle contains the release CLI, the JVMTI agent, the systemd unit and
# the installer.  It does not contain a Rust/CMake toolchain or a session DB:
# the target host only needs a kernel with BTF/tracefs and the runtime
# libraries listed by `ldd`.
#
# Usage:
#   bash scripts/package-release.sh
#   JPROF_SKIP_BUILD=1 bash scripts/package-release.sh
#   JPROF_DIST_DIR=/tmp/dist bash scripts/package-release.sh
#
# Output:
#   dist/jprof-<version>-<arch>-linux.tar.gz
#   dist/jprof-<version>-<arch>-linux.tar.gz.sha256
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$ROOT"
# shellcheck disable=SC1091
. scripts/env.sh

SKIP_BUILD=${JPROF_SKIP_BUILD:-0}
DIST=${JPROF_DIST_DIR:-"$ROOT/dist"}
VERSION=$(awk -F'"' '/^version = "/ { print $2; exit }' Cargo.toml)
ARCH=$(uname -m)
NAME="jprof-${VERSION}-${ARCH}-linux"
STAGE="$DIST/$NAME"
CLI=${JPROF_CLI_SRC:-}
if [ -z "$CLI" ]; then
    if [ -x "$ROOT/target-bookworm/release/jprof" ]; then
        CLI="$ROOT/target-bookworm/release/jprof"
        echo "using glibc-portable binary: $CLI"
    else
        CLI="$ROOT/target/release/jprof"
    fi
fi
AGENT=${JPROF_AGENT_SRC:-"$ROOT/agent-jvmti/build/libjprof_agent.so"}

if [ -z "$VERSION" ]; then
    echo "could not read the workspace version from Cargo.toml" >&2
    exit 1
fi

if [ "$SKIP_BUILD" != "1" ]; then
    echo "== building release CLI =="
    cargo build --release -p jprof-cli
    if [ ! -f "$AGENT" ]; then
        echo "== building JVMTI agent =="
        cmake -S agent-jvmti -B agent-jvmti/build -DCMAKE_BUILD_TYPE=Release >/dev/null
        cmake --build agent-jvmti/build --parallel
    fi
fi

for required in "$CLI" "$AGENT" scripts/install-systemd.sh scripts/env.sh \
                packaging/jprof-daemon.service packaging/jprof.sysusers.conf \
                packaging/jprof.tmpfiles.conf; do
    if [ ! -e "$required" ]; then
        echo "missing required artifact: $required" >&2
        exit 1
    fi
done

rm -rf "$STAGE"
mkdir -p "$STAGE/bin" "$STAGE/lib/jprof" "$STAGE/share/doc/jprof/docs" \
         "$STAGE/scripts" "$STAGE/packaging"

echo "== staging $NAME =="
install -m 0755 "$CLI" "$STAGE/bin/jprof"
# Keep the target host's download small; the binary is built with debug info.
if command -v strip >/dev/null 2>&1; then
    strip --strip-unneeded "$STAGE/bin/jprof"
fi
install -m 0644 "$AGENT" "$STAGE/lib/jprof/libjprof_agent.so"
install -m 0755 scripts/install-systemd.sh "$STAGE/scripts/install-systemd.sh"
install -m 0755 scripts/host-preflight.sh "$STAGE/scripts/host-preflight.sh"
install -m 0644 scripts/env.sh "$STAGE/scripts/env.sh"
install -m 0644 packaging/jprof-daemon.service "$STAGE/packaging/jprof-daemon.service"
install -m 0644 packaging/jprof.sysusers.conf "$STAGE/packaging/jprof.sysusers.conf"
install -m 0644 packaging/jprof.tmpfiles.conf "$STAGE/packaging/jprof.tmpfiles.conf"
install -m 0644 docs/*.md "$STAGE/share/doc/jprof/docs/"
install -m 0644 README.md "$STAGE/share/doc/jprof/README.md"
install -m 0644 REFERENCE.md "$STAGE/share/doc/jprof/REFERENCE.md"
install -m 0644 SPEC.md "$STAGE/share/doc/jprof/SPEC.md"
install -m 0644 AGENTS.md "$STAGE/share/doc/jprof/AGENTS.md"
install -D -m 0644 .dsh/skills/jprof/SKILL.md \
    "$STAGE/share/doc/jprof/.dsh/skills/jprof/SKILL.md"
printf '%s\n' "$VERSION" > "$STAGE/VERSION"

cat > "$STAGE/install.sh" <<'EOF'
#!/bin/bash
# Install this jprof bundle on a benchmark host.
#
#   sudo ./install.sh
#   sudo ./install.sh --service-user "$USER"   # daemon runs as the JVM user
#   sudo ./install.sh --no-start
#
# The systemd unit keeps CAP_BPF/CAP_PERFMON/CAP_SYS_PTRACE as ambient
# capabilities, so the daemon itself does not run as root.
set -euo pipefail
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
export JPROF_CLI_SRC="$HERE/bin/jprof"
export JPROF_AGENT_SRC="$HERE/lib/jprof/libjprof_agent.so"
export JPROF_DOC_DIR="$HERE/share/doc/jprof"
exec "$HERE/scripts/install-systemd.sh" --no-build "$@"
EOF
chmod 0755 "$STAGE/install.sh"

echo "== runtime dependencies =="
GLIBC_FLOOR=unknown
if command -v objdump >/dev/null 2>&1; then
    GLIBC_FLOOR=$(objdump -T "$STAGE/bin/jprof" 2>/dev/null \
        | grep -o 'GLIBC_[0-9.]*' | sort -Vu | tail -1 || true)
    GLIBC_FLOOR=${GLIBC_FLOOR:-unknown}
fi
if command -v ldd >/dev/null 2>&1; then
    ldd "$STAGE/bin/jprof" || true
fi

# Tell the user what the binary actually needs instead of implying that every
# bundle is equally portable.
{
    echo "jprof_version=$VERSION"
    echo "arch=$ARCH"
    echo "glibc_floor=$GLIBC_FLOOR"
    echo "built_at_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "built_on=$(uname -srm)"
    echo "portable_build=$([ "$GLIBC_FLOOR" = "GLIBC_2.34" ] && echo yes || echo no)"
} > "$STAGE/BUILD-INFO"
cat "$STAGE/BUILD-INFO"

if [ "$GLIBC_FLOOR" != "GLIBC_2.34" ] && [ "${JPROF_ALLOW_NEW_GLIBC:-0}" != "1" ]; then
    echo "WARNING: $NAME requires $GLIBC_FLOOR, not the bookworm floor (GLIBC_2.34)." >&2
    echo "         This bundle only runs on hosts with that glibc or newer." >&2
    echo "         Build on Debian bookworm (scripts/build-portable.sh) for a portable" >&2
    echo "         bundle, or set JPROF_ALLOW_NEW_GLIBC=1 to package anyway." >&2
fi

echo "== creating archive =="
mkdir -p "$DIST"
tar -C "$DIST" -czf "$DIST/$NAME.tar.gz" "$NAME"
( cd "$DIST" && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256" )

echo
echo "bundle: $DIST/$NAME.tar.gz"
echo "sha256: $(cut -d' ' -f1 "$DIST/$NAME.tar.gz.sha256")"
echo
echo "On the benchmark host:"
echo "  tar xzf $NAME.tar.gz"
echo "  cd $NAME"
echo "  bash scripts/host-preflight.sh"
echo "  sudo ./install.sh --service-user \"\$USER\""
echo "  jprof doctor --socket /run/jprof/daemon.sock --db /var/lib/jprof/sessions.db"
