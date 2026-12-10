#!/bin/bash
# Install jprof as a systemd service with a dedicated unprivileged user.
#
# The daemon keeps only CAP_BPF, CAP_PERFMON and CAP_SYS_PTRACE via
# AmbientCapabilities.  The socket is /run/jprof/daemon.sock, group jprof,
# mode 0660, so unprivileged MCP clients can connect after joining the group.
#
# Usage (as root):
#   scripts/install-systemd.sh                 # build, install, enable, start
#   scripts/install-systemd.sh --no-start      # install but do not start
#   scripts/install-systemd.sh --no-build      # use existing release artifacts
#   scripts/install-systemd.sh --add-user alice
#   scripts/install-systemd.sh --uninstall     # keep /var/lib/jprof data
#   scripts/install-systemd.sh --uninstall --purge
#
# Environment:
#   JPROF_PREFIX=/usr/local   install prefix (bin/, lib/jprof/, share/doc/jprof/)
#   JPROF_CLI_SRC=PATH        jprof binary to install
#   JPROF_AGENT_SRC=PATH      JVMTI agent .so to install
#   JPROF_DOC_DIR=PATH        directory containing DEPLOYMENT.md
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$ROOT"

PREFIX=${JPROF_PREFIX:-/usr/local}
BUILD=1
START=1
UNINSTALL=0
PURGE=0
ADD_USER=""
AGENT_SRC=${JPROF_AGENT_SRC:-"$ROOT/agent-jvmti/build/libjprof_agent.so"}
CLI_SRC=${JPROF_CLI_SRC:-"$ROOT/target/release/jprof"}
DOC_DIR=${JPROF_DOC_DIR:-"$ROOT/docs"}
SERVICE_USER=jprof
SERVICE_GROUP=""

usage() {
    cat <<'EOF'
Install jprof as a systemd service with a dedicated unprivileged user.

The daemon keeps only CAP_BPF, CAP_PERFMON and CAP_SYS_PTRACE via
AmbientCapabilities.  The socket is /run/jprof/daemon.sock, group jprof,
mode 0660, so unprivileged MCP clients can connect after joining the group.

Usage (as root):
  scripts/install-systemd.sh                 # build, install, enable, start
  scripts/install-systemd.sh --no-start      # install but do not start
  scripts/install-systemd.sh --no-build      # use existing release artifacts
  scripts/install-systemd.sh --add-user alice
  scripts/install-systemd.sh --service-user alice   # run daemon as benchmark user
  scripts/install-systemd.sh --uninstall     # keep /var/lib/jprof data
  scripts/install-systemd.sh --uninstall --purge

Environment:
  JPROF_PREFIX=/usr/local   install prefix (bin/, lib/jprof/, share/doc/jprof/)
  JPROF_CLI_SRC=PATH        jprof binary to install
  JPROF_AGENT_SRC=PATH      JVMTI agent .so to install
  JPROF_DOC_DIR=PATH        directory containing DEPLOYMENT.md
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) PREFIX=${2:?--prefix needs a path}; shift 2 ;;
        --prefix=*) PREFIX=${1#*=}; shift ;;
        --no-build) BUILD=0; shift ;;
        --no-start) START=0; shift ;;
        --agent) AGENT_SRC=${2:?--agent needs a path}; shift 2 ;;
        --add-user) ADD_USER=${2:?--add-user needs a username}; shift 2 ;;
        --service-user) SERVICE_USER=${2:?--service-user needs a username}; shift 2 ;;
        --service-group) SERVICE_GROUP=${2:?--service-group needs a group}; shift 2 ;;
        --uninstall) UNINSTALL=1; shift ;;
        --purge) PURGE=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    echo "install-systemd.sh must run as root" >&2
    exit 1
fi

UNIT=/etc/systemd/system/jprof-daemon.service
SYSUSERS=/usr/lib/sysusers.d/jprof.conf
TMPFILES=/usr/lib/tmpfiles.d/jprof.conf

if [ "$UNINSTALL" -eq 1 ]; then
    echo "== stopping and disabling jprof-daemon =="
    systemctl disable --now jprof-daemon.service 2>/dev/null || true
    rm -f "$UNIT" "$SYSUSERS" "$TMPFILES"
    rm -f "$PREFIX/bin/jprof" "$PREFIX/lib/jprof/libjprof_agent.so"
    rmdir "$PREFIX/lib/jprof" 2>/dev/null || true
    systemctl daemon-reload
    if [ "$PURGE" -eq 1 ]; then
        echo "== purging /var/lib/jprof and /run/jprof =="
        rm -rf /var/lib/jprof /run/jprof
        if command -v systemd-sysusers >/dev/null 2>&1; then
            # Removing a sysusers user is not a supported sysusers operation;
            # use userdel/groupdel when available.
            userdel jprof 2>/dev/null || true
            groupdel jprof 2>/dev/null || true
        fi
    else
        echo "kept /var/lib/jprof (pass --purge to delete it)"
    fi
    echo "jprof uninstalled"
    exit 0
fi

# shellcheck disable=SC1091
. scripts/env.sh

if [ "$BUILD" -eq 1 ]; then
    echo "== building release CLI =="
    cargo build --release -p jprof-cli
    if [ ! -f "$AGENT_SRC" ]; then
        echo "== building JVMTI agent =="
        cmake -S agent-jvmti -B agent-jvmti/build -DCMAKE_BUILD_TYPE=Release
        cmake --build agent-jvmti/build --parallel
    fi
fi

for required in "$CLI_SRC" "$AGENT_SRC" "$ROOT/packaging/jprof-daemon.service"; do
    if [ ! -f "$required" ]; then
        echo "missing required artifact: $required" >&2
        exit 1
    fi
done

if ! "$CLI_SRC" --version >/dev/null 2>&1; then
    echo "the jprof binary cannot run on this host; loader diagnostics:" >&2
    ldd "$CLI_SRC" >&2 || true
    "$CLI_SRC" --version >&2 || true
    echo "rebuild the bundle on this host (or on an older-glibc build host)" >&2
    exit 1
fi

if ! id "$SERVICE_USER" >/dev/null 2>&1; then
    echo "service user $SERVICE_USER does not exist" >&2
    exit 1
fi
if [ -z "$SERVICE_GROUP" ]; then
    SERVICE_GROUP=$(id -gn "$SERVICE_USER")
fi
if ! getent group "$SERVICE_GROUP" >/dev/null 2>&1; then
    echo "service group $SERVICE_GROUP does not exist" >&2
    exit 1
fi

echo "== installing binaries under $PREFIX =="
install -d -m 0755 "$PREFIX/bin" "$PREFIX/lib/jprof" "$PREFIX/share/doc/jprof"
install -m 0755 "$CLI_SRC" "$PREFIX/bin/jprof"
if [ -f "$ROOT/scripts/host-preflight.sh" ]; then
    install -m 0755 "$ROOT/scripts/host-preflight.sh" "$PREFIX/bin/jprof-host-preflight"
fi
install -m 0644 "$AGENT_SRC" "$PREFIX/lib/jprof/libjprof_agent.so"
install -d -m 0755 "$PREFIX/share/doc/jprof/docs"
# Bundle layout: DOC_DIR contains README.md/REFERENCE.md/AGENTS.md/SPEC.md plus
# docs/*.md.  Source layout: DOC_DIR is the repo docs directory and the root
# docs live at $ROOT.  Support both without breaking old flat bundles.
for doc in README.md REFERENCE.md AGENTS.md SPEC.md; do
    if [ -f "$DOC_DIR/$doc" ]; then
        install -m 0644 "$DOC_DIR/$doc" "$PREFIX/share/doc/jprof/$doc"
    elif [ -f "$ROOT/$doc" ]; then
        install -m 0644 "$ROOT/$doc" "$PREFIX/share/doc/jprof/$doc"
    fi
done
for doc in DEPLOYMENT.md USAGE.md REMOTE.md WORKLOADS.md CUSTOM_PROBES.md; do
    if [ -f "$DOC_DIR/docs/$doc" ]; then
        install -m 0644 "$DOC_DIR/docs/$doc" "$PREFIX/share/doc/jprof/docs/$doc"
    elif [ -f "$DOC_DIR/$doc" ]; then
        install -m 0644 "$DOC_DIR/$doc" "$PREFIX/share/doc/jprof/docs/$doc"
    fi
done
if [ -f "$DOC_DIR/.dsh/skills/jprof/SKILL.md" ]; then
    install -D -m 0644 "$DOC_DIR/.dsh/skills/jprof/SKILL.md" \
        "$PREFIX/share/doc/jprof/.dsh/skills/jprof/SKILL.md"
elif [ -f "$ROOT/.dsh/skills/jprof/SKILL.md" ]; then
    install -D -m 0644 "$ROOT/.dsh/skills/jprof/SKILL.md" \
        "$PREFIX/share/doc/jprof/.dsh/skills/jprof/SKILL.md"
fi

echo "== installing system user/group and tmpfiles =="
install -d -m 0755 /usr/lib/sysusers.d /usr/lib/tmpfiles.d
install -m 0644 "$ROOT/packaging/jprof.sysusers.conf" "$SYSUSERS"
install -m 0644 "$ROOT/packaging/jprof.tmpfiles.conf" "$TMPFILES"
if command -v systemd-sysusers >/dev/null 2>&1; then
    systemd-sysusers "$SYSUSERS"
else
    getent group jprof >/dev/null || groupadd -r jprof
    getent passwd jprof >/dev/null || \
        useradd -r -g jprof -d /var/lib/jprof -s /usr/sbin/nologin jprof
fi
if command -v systemd-tmpfiles >/dev/null 2>&1; then
    systemd-tmpfiles --create "$TMPFILES"
else
    install -d -o jprof -g jprof -m 0750 /run/jprof /var/lib/jprof
fi

if ! getent group jprof >/dev/null 2>&1; then
    echo "the jprof group was not created (systemd-sysusers failed?)" >&2
    exit 1
fi

# The daemon must be able to read the target JVM's /tmp/jprof-<pid>.jitbin
# and attach JFR/jcmd.  Running as the benchmark user is the simplest way to
# guarantee that; a dedicated jprof user only sees /tmp files that are
# world-readable and cannot attach to another user's JVM.
if [ "$SERVICE_USER" != "jprof" ]; then
    if ! id -nG "$SERVICE_USER" | tr ' ' '\n' | grep -qx jprof; then
        echo "== adding service user $SERVICE_USER to group jprof (socket access) =="
        if command -v usermod >/dev/null 2>&1; then
            usermod -aG jprof "$SERVICE_USER"
        elif command -v gpasswd >/dev/null 2>&1; then
            gpasswd -a "$SERVICE_USER" jprof
        else
            echo "warning: add $SERVICE_USER to group jprof manually" >&2
        fi
    fi
fi

echo "== installing systemd unit =="
# Honour a non-default prefix in ExecStart/Documentation while leaving the
# runtime/database paths fixed at /run/jprof and /var/lib/jprof.
sed -e "s#/usr/local#$PREFIX#g" \
    -e "s/^User=.*/User=$SERVICE_USER/" \
    -e "s/^Group=.*/Group=$SERVICE_GROUP/" \
    "$ROOT/packaging/jprof-daemon.service" > "$UNIT"
chmod 0644 "$UNIT"

systemctl daemon-reload
systemctl enable jprof-daemon.service

if [ "$START" -eq 1 ]; then
    echo "== starting jprof-daemon =="
    systemctl restart jprof-daemon.service
    for _ in $(seq 1 100); do
        [ -S /run/jprof/daemon.sock ] && break
        sleep 0.1
    done
    if ! systemctl is-active --quiet jprof-daemon.service; then
        echo "jprof-daemon failed to start; recent journal:" >&2
        journalctl -u jprof-daemon.service -n 50 --no-pager >&2 || true
        exit 1
    fi
    if [ ! -S /run/jprof/daemon.sock ]; then
        echo "warning: service is active but /run/jprof/daemon.sock is missing" >&2
    else
        echo "daemon socket: $(stat -c '%A %U:%G %n' /run/jprof/daemon.sock)"
    fi
fi

if [ -n "$ADD_USER" ]; then
    if ! id "$ADD_USER" >/dev/null 2>&1; then
        echo "user $ADD_USER does not exist" >&2
        exit 1
    fi
    echo "== adding $ADD_USER to the jprof group =="
    usermod -aG jprof "$ADD_USER"
fi

cat <<EOF

jprof installed.

  binary:        $PREFIX/bin/jprof
  JVMTI agent:   $PREFIX/lib/jprof/libjprof_agent.so
  service user:  $SERVICE_USER:$SERVICE_GROUP
  socket:        /run/jprof/daemon.sock (jprof:jprof, mode 0660)
  database:      /var/lib/jprof/sessions.db
  service:       systemctl status jprof-daemon.service

Unprivileged MCP clients must be in the jprof group:

  usermod -aG jprof <user>
  # log out and back in (or use 'newgrp jprof') so the group is effective

JFR and /tmp/jprof-<pid>.jitbin attach require the daemon to run as the
same user as the benchmark JVM.  If it does not, reinstall with:

  sudo scripts/install-systemd.sh --no-build --service-user <benchmark-user>

Then configure the MCP client with:

  { "command": "$PREFIX/bin/jprof", "args": ["mcp", "--socket", "/run/jprof/daemon.sock"] }

Check readiness with:

  $PREFIX/bin/jprof doctor --socket /run/jprof/daemon.sock --db /var/lib/jprof/sessions.db

EOF
