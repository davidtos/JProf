#!/bin/bash
# Boot the root QEMU guest and drive one real MCP profiling session per
# workload mode with jprof's daemon.  Results and the generated summary are
# written under bench-java/blind/results/ and bench-java/blind/.
#
# Usage: bash scripts/blind-vm.sh
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$ROOT"
. scripts/env.sh

VM="$ROOT/.toolchain/vm"
IMG="$VM/root.img"
CONSOLE="$VM/console-blind.log"
APP="$ROOT/bench-java/blind"
STAGE="$ROOT/.toolchain/blind-stage"
RESULTS="$APP/results"
MODES="part1 part2 part3 part4 part5 part6"

echo "== build jprof, probe and agent =="
cargo build -p jprof-cli
cargo build -p jprof-mcp --example blind_probe
if [ ! -f "$ROOT/agent-jvmti/build/libjprof_agent.so" ]; then
    cmake -S "$ROOT/agent-jvmti" -B "$ROOT/agent-jvmti/build" \
        -DCMAKE_BUILD_TYPE=Release >/dev/null
    cmake --build "$ROOT/agent-jvmti/build" --parallel
fi

echo "== compile workload =="
rm -rf "$STAGE"
mkdir -p "$STAGE"
javac -g -d "$STAGE" "$APP/BlindApp.java"
cp "$ROOT/target/debug/examples/blind_probe" "$STAGE/blind-probe"
chmod +x "$STAGE/blind-probe"
cat > "$STAGE/jprof-jcmd" <<'EOF'
#!/bin/sh
exec /opt/jdk/bin/jcmd -J-XX:TieredStopAtLevel=1 -J-Xmx64m -J-XX:+UseSerialGC -J-Xshare:on "$@"
EOF
chmod +x "$STAGE/jprof-jcmd"

need_rootfs=0
[ -f "$IMG" ] || need_rootfs=1
[ -x "$VM/busybox" ] || need_rootfs=1
for artifact in "$STAGE/BlindApp.class" "$STAGE/blind-probe" \
                "$STAGE/jprof-jcmd" \
                "$ROOT/target/debug/jprof" \
                "$ROOT/agent-jvmti/build/libjprof_agent.so" \
                "$ROOT/scripts/build-vm-rootfs.sh" \
                "$ROOT/scripts/blind-guest.sh"; do
    if [ -e "$artifact" ] && [ "$artifact" -nt "$IMG" ]; then
        need_rootfs=1
    fi
done
if [ "$need_rootfs" -eq 1 ]; then
    echo "== rebuild rootfs with blind extras =="
    JPROF_BLIND_EXTRAS="$STAGE" bash scripts/build-vm-rootfs.sh
fi
if [ ! -f "$VM/root/work/blind/blind-probe" ] || \
   [ ! -f "$VM/root/work/blind/BlindApp.class" ] || \
   [ ! -f "$VM/root/work/blind-guest.sh" ]; then
    echo "== blind payload missing from rootfs; rebuilding =="
    JPROF_BLIND_EXTRAS="$STAGE" bash scripts/build-vm-rootfs.sh
fi

echo "== boot root VM (TCG) =="
rm -f "$CONSOLE"
KERNEL=${JPROF_VM_KERNEL:-/boot/vmlinuz-7.3.6-300.fc45.x86_64}
set +e
timeout 900 qemu-system-x86_64 \
    -accel tcg,thread=multi -cpu max -smp 4 -m 4096 \
    -kernel "$KERNEL" \
    -append "console=ttyS0 root=/dev/vda rootfstype=ext4 rw rootwait init=/init panic=-1 loglevel=6 jprof.gate=blind" \
    -drive file="$IMG",if=virtio,format=raw,cache=unsafe \
    -display none -serial stdio -monitor none -no-reboot \
    >"$CONSOLE" 2>&1
QEMU_RC=$?
set -e
echo "qemu-exit=$QEMU_RC (console: $CONSOLE)"

fail() {
    echo "BLIND-VM: FAIL: $1" >&2
    echo "---- guest console tail ----" >&2
    tail -160 "$CONSOLE" >&2 || true
    exit 1
}

[ "$QEMU_RC" -eq 0 ] || fail "qemu exited $QEMU_RC"
grep -aq "GUEST-BLIND-GATE: OK" "$CONSOLE" || fail "guest gate did not report OK"
for mode in $MODES; do
    grep -aq "GUEST-MODE\[$mode\]-PROBE-EXIT: 0" "$CONSOLE" || \
        fail "mode $mode probe failed"
done

echo "== extract artifacts from guest image =="
rm -rf "$RESULTS"
mkdir -p "$RESULTS"
debugfs -R "rdump /work/blind/results $RESULTS" "$IMG" >/dev/null 2>&1 || true
if [ -d "$RESULTS/results" ]; then
    mv "$RESULTS"/results/* "$RESULTS"/ 2>/dev/null || true
    rmdir "$RESULTS/results" 2>/dev/null || true
fi
for extra in /work/blind.db /work/blind.db-wal /work/blind-daemon.log; do
    name=$(basename "$extra")
    debugfs -R "dump $extra $RESULTS/$name" "$IMG" >/dev/null 2>&1 || true
done
for mode in $MODES; do
    [ -f "$RESULTS/$mode.json" ] || fail "missing result artifact for $mode"
done
[ -f "$RESULTS/daemon.log" ] || [ -f "$RESULTS/blind-daemon.log" ] || \
    fail "missing daemon log"

echo "== summarize artifacts =="
python3 scripts/blind-summary.py "$RESULTS" "$APP/profile-summary.txt"

grep -aE "GUEST-KERNEL|GUEST-JAVA|GUEST-FUTEX-EVENTS|GUEST-DAEMON-PID|GUEST-MODE\[.*\]-(READY|PROBE-EXIT|SESSION)|GUEST-BLIND-GATE" \
    "$CONSOLE" | tail -80
echo "BLIND-VM: PASS results=$RESULTS summary=$APP/profile-summary.txt"
exit 0
