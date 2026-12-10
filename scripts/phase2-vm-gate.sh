#!/bin/bash
# Run the complete Phase 2 gate inside a root QEMU guest.
#
# The development container has no capabilities (CapEff=0,
# kernel.unprivileged_bpf_disabled=2), so the daemon cannot attach eBPF there.
# This boots the host kernel on the ext4 image built by
# scripts/build-vm-rootfs.sh with full guest capabilities and runs:
#
#   * InlineBench with libjprof_agent.so,
#   * `jprof daemon --socket /work/daemon.sock --db /work/phase2.db`,
#   * the phase2_vm_client example, which spawns `jprof mcp` and drives real
#     newline-delimited JSON-RPC over stdio (initialize, tools/list,
#     configure_probes, capture_window, get_overview, get_folded_stacks,
#     query_sql), rejects DROP/INSERT, and kills the MCP client mid-capture.
#
# Usage: bash scripts/phase2-vm-gate.sh
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$ROOT"
. scripts/env.sh

VM="$ROOT/.toolchain/vm"
CONSOLE="$VM/console-phase2.log"
KERNEL=${JPROF_VM_KERNEL:-/boot/vmlinuz-7.3.6-300.fc45.x86_64}

echo "== build jprof CLI, daemon/MCP client and agent =="
cargo build -p jprof-cli
cargo build -p jprof-mcp --example phase2_vm_client
if [ ! -f agent-jvmti/build/libjprof_agent.so ]; then
    cmake -S agent-jvmti -B agent-jvmti/build -DCMAKE_BUILD_TYPE=Release >/dev/null
    cmake --build agent-jvmti/build --parallel
fi

if [ ! -x "$VM/busybox" ] || [ ! -f "$VM/root.img" ] || \
   [ "$ROOT/target/debug/jprof" -nt "$VM/root.img" ] || \
   [ "$ROOT/target/debug/examples/phase2_vm_client" -nt "$VM/root.img" ] || \
   [ "$ROOT/agent-jvmti/build/libjprof_agent.so" -nt "$VM/root.img" ]; then
    bash scripts/build-vm-rootfs.sh
fi
if [ ! -x "$VM/root/opt/jprof/phase2-vm-client" ]; then
    echo "phase2-vm-client missing from the rootfs; rebuilding it" >&2
    bash scripts/build-vm-rootfs.sh
fi

echo "== boot root VM (TCG) =="
rm -f "$CONSOLE"
set +e
timeout 600 qemu-system-x86_64 \
    -accel tcg,thread=multi -cpu max -smp 2 -m 4096 \
    -kernel "$KERNEL" \
    -append "console=ttyS0 root=/dev/vda rootfstype=ext4 rw rootwait init=/init panic=-1 loglevel=6 jprof.gate=phase2" \
    -drive file="$VM/root.img",if=virtio,format=raw,cache=unsafe \
    -display none -serial stdio -monitor none -no-reboot \
    >"$CONSOLE" 2>&1
QEMU_RC=$?
set -e
echo "qemu-exit=$QEMU_RC (console: $CONSOLE)"

fail() {
    echo "PHASE2-GATE: FAIL: $1" >&2
    echo "---- guest console tail ----" >&2
    tail -80 "$CONSOLE" >&2 || true
    exit 1
}

grep -aq "GUEST-PHASE2-CLIENT-EXIT: 0" "$CONSOLE" || fail "phase2-vm-client exited non-zero"
grep -aq "PHASE2-CLIENT: PASS" "$CONSOLE" || fail "client did not report PASS"
grep -aq "INITIALIZE: PASS" "$CONSOLE" || fail "initialize failed"
TOOLS_LINE=$(grep -ao "TOOLS-LIST: PASS tools=[0-9]*" "$CONSOLE" | head -1 || true)
TOOLS_COUNT=${TOOLS_LINE##*=}
[ -n "$TOOLS_LINE" ] && [ "${TOOLS_COUNT:-0}" -ge 17 ] || fail "tools/list did not expose at least 17 tools (got: ${TOOLS_LINE:-no tools/list line})"
grep -aq "CONFIGURE-PROBES: PASS" "$CONSOLE" || fail "configure_probes failed"
grep -aq "PHASE3-FLAGS: PASS" "$CONSOLE" || fail "Phase 3 configure flags were not accepted"
grep -aq "CAPTURE: PASS" "$CONSOLE" || fail "capture_window failed"
grep -aq "SESSION-ID: " "$CONSOLE" || fail "no real session id"
grep -aq "OVERVIEW: PASS" "$CONSOLE" || fail "get_overview failed"
grep -aq "DROPPED-EVENTS: " "$CONSOLE" || fail "overview did not report dropped_events"
grep -aq "FOLDED-STACKS: PASS" "$CONSOLE" || fail "get_folded_stacks failed"
grep -aq "QUERY-SQL: PASS" "$CONSOLE" || fail "query_sql SELECT failed"
grep -aq "QUERY-SQL-PRAGMA: PASS" "$CONSOLE" || fail "table-valued PRAGMA failed"
grep -aq "DROP-REJECTED: PASS" "$CONSOLE" || fail "DROP TABLE was not rejected"
grep -aq "INSERT-REJECTED: PASS" "$CONSOLE" || fail "INSERT was not rejected"
grep -aq "MULTI-STATEMENT-REJECTED: PASS" "$CONSOLE" || fail "multi-statement SQL was not rejected"
grep -aq "MID-CAPTURE-DETACH: PASS" "$CONSOLE" || fail "mid-capture detach assertion failed"
grep -aq "PARTIAL-SESSION-PERSISTED: PASS" "$CONSOLE" || fail "partial session was not persisted after the disconnect"
grep -aq "DAEMON-RESPONSIVE: PASS" "$CONSOLE" || fail "daemon was not responsive after the kill"
grep -aq "GUEST-SUMMARIZE-EXIT: 0" "$CONSOLE" || fail "summarize of the captured session failed"
grep -aq "GUEST-PHASE2-GATE: OK" "$CONSOLE" || fail "guest gate did not report OK"

echo "== key guest output =="
grep -aE "GUEST-CAPS|GUEST-PSI|INITIALIZE:|TOOLS-LIST:|CONFIGURE-PROBES:|PHASE3-FLAGS:|SESSION-ID:|CAPTURE:|OVERVIEW:|DROPPED-EVENTS:|FOLDED-STACKS:|QUERY-SQL|DROP-REJECTED:|INSERT-REJECTED:|MULTI-STATEMENT-REJECTED:|MID-CAPTURE|PARTIAL-SESSION-PERSISTED:|DAEMON-RESPONSIVE:|PHASE2-CLIENT: PASS|GUEST-SUMMARIZE-EXIT:|GUEST-PHASE2-GATE:" "$CONSOLE" | head -40
echo "== daemon detach evidence =="
grep -aE "client disconnected while capture active|client disconnected mid-capture|probes detached|persisted partial session" "$CONSOLE" | head -10
echo "PHASE2-GATE: PASS (root VM)"
