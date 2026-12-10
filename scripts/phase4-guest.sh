#!/bin/sh
# Guest-side Phase 4 gate (runs as root inside the QEMU guest).
#
# Booted by scripts/phase4-vm-gate.sh via `jprof.gate=phase4`.  It starts the
# daemon and LockBench (fair ReentrantLock + synchronized + allocation/GC),
# then runs the Phase 4 MCP client.  TCG exposes no hardware PMU, so the gate
# requires either real counters/IPC or NULL columns with a concrete reason.
export JAVA_HOME=/opt/jdk
export PATH=/opt/jprof:/opt/jdk/bin:/bin
export LD_LIBRARY_PATH=/usr/lib64
cd /work
rm -f /work/phase4.db /work/phase4.db-wal /work/phase4.db-shm
rm -f /work/daemon.log /work/phase4-client.out /work/daemon.sock
rm -f /work/lockbench.log

echo "GUEST-KERNEL: $(uname -r)"
echo "GUEST-CAPS: $(grep CapEff /proc/self/status)"
echo "GUEST-BTF: $(ls -l /sys/kernel/btf/vmlinux 2>&1)"
echo "GUEST-JAVA: $(/opt/jdk/bin/java -version 2>&1 | head -1)"
echo "GUEST-JCMD: $(command -v jcmd 2>&1)"
echo "GUEST-JFR: $(command -v jfr 2>&1)"
echo "GUEST-PARANOID: $(cat /proc/sys/kernel/perf_event_paranoid 2>&1)"
echo "GUEST-FUTEX-EVENTS: enter=$(ls /sys/kernel/tracing/events/syscalls/sys_enter_futex/id 2>/dev/null | wc -l) exit=$(ls /sys/kernel/tracing/events/syscalls/sys_exit_futex/id 2>/dev/null | wc -l)"
echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null
echo -1 > /proc/sys/kernel/perf_event_paranoid 2>/dev/null

if [ ! -x /opt/jprof/phase4-vm-client ]; then
    echo "GUEST-PHASE4-CLIENT: MISSING"
    poweroff -f
fi
if [ ! -f /work/LockBench.class ]; then
    echo "GUEST-LOCKBENCH: MISSING"
    poweroff -f
fi
if [ ! -f /opt/jprof/libjprof_agent.so ]; then
    echo "GUEST-AGENT: MISSING"
    poweroff -f
fi

/opt/jprof/jprof daemon --socket /work/daemon.sock --db /work/phase4.db \
    > /work/daemon.log 2>&1 &
DPID=$!
i=0
while [ ! -e /work/daemon.sock ] && [ "$i" -lt 100 ]; do
    sleep 0.1
    i=$((i + 1))
done
if [ ! -e /work/daemon.sock ]; then
    echo "GUEST-DAEMON-SOCKET: FAIL"
    cat /work/daemon.log
fi

/opt/jdk/bin/java -Xmx256m -Xms256m -XX:+PreserveFramePointer \
    -XX:+UnlockDiagnosticVMOptions -XX:+DebugNonSafepoints \
    -agentpath:/opt/jprof/libjprof_agent.so \
    -cp /work LockBench 300 4 > /work/lockbench.log 2>&1 &
BPID=$!
echo "GUEST-LOCKBENCH-PID: $BPID"
i=0
while [ ! -s "/tmp/jprof-$BPID.jitbin" ] && [ "$i" -lt 300 ]; do
    sleep 0.1
    i=$((i + 1))
done
if [ ! -s "/tmp/jprof-$BPID.jitbin" ]; then
    echo "GUEST-JITBIN: TIMEOUT"
    cat /work/lockbench.log
fi
sleep 2

/opt/jprof/phase4-vm-client --socket /work/daemon.sock \
    --jprof /opt/jprof/jprof --db /work/phase4.db \
    --java /opt/jdk/bin/java --agent /opt/jprof/libjprof_agent.so \
    --classpath /work --daemon-log /work/daemon.log --pid "$BPID" \
    > /work/phase4-client.out 2>&1
CLIENT=$?
echo "GUEST-PHASE4-CLIENT-EXIT: $CLIENT"
cat /work/phase4-client.out

echo "GUEST-DAEMON-LOG-TAIL:"
tail -100 /work/daemon.log
echo "GUEST-LOCKBENCH-LOG:"
head -5 /work/lockbench.log

echo "GUEST-MAPS:"
grep -E 'libc\.so|libjvm\.so|libjli|LockBench' "/proc/$BPID/maps" 2>/dev/null | head -20
kill "$BPID" 2>/dev/null
kill "$DPID" 2>/dev/null
sync
if [ "$CLIENT" -eq 0 ]; then
    echo "GUEST-PHASE4-GATE: OK"
else
    echo "GUEST-PHASE4-GATE: FAIL"
fi
poweroff -f
