#!/bin/sh
# Guest-side multi-PID / handoff-latency gate (runs as root inside QEMU).
#
# Booted by scripts/multipid-vm-gate.sh via `jprof.gate=multipid`.  The client
# spawns a producer and a consumer JVM on a FIFO, runs `jprof record` with both
# PIDs (and a single-PID control capture), then verifies CPU/off-CPU samples
# for both processes plus handoff_latency rows in one session.
export JAVA_HOME=/opt/jdk
export PATH=/opt/jdk/bin:/bin
export LD_LIBRARY_PATH=/usr/lib64
cd /work
rm -f /work/multipid.db /work/multipid.db-wal /work/multipid.db-shm
rm -f /work/multipid.producer.log /work/multipid.consumer.log
rm -f /work/ipc.fifo /work/multipid-client.out
echo "GUEST-KERNEL: $(uname -r)"
echo "GUEST-CAPS: $(grep CapEff /proc/self/status)"
echo "GUEST-BTF: $(ls -l /sys/kernel/btf/vmlinux 2>&1)"
echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null
echo -1 > /proc/sys/kernel/perf_event_paranoid 2>/dev/null

if [ ! -x /opt/jprof/multipid-vm-client ]; then
    echo "GUEST-MULTIPID-CLIENT: MISSING"
    poweroff -f
fi
if [ ! -f /work/IpcBench.class ]; then
    echo "GUEST-IPCBENCH: MISSING"
    poweroff -f
fi

/opt/jprof/multipid-vm-client \
    --db /work/multipid.db \
    --jprof /opt/jprof/jprof \
    --java /opt/jdk/bin/java \
    --agent /opt/jprof/libjprof_agent.so \
    --classpath /work \
    --fifo /work/ipc.fifo \
    > /work/multipid-client.out 2>&1
CLIENT=$?
echo "GUEST-MULTIPID-CLIENT-EXIT: $CLIENT"
cat /work/multipid-client.out
echo "GUEST-IPC-PRODUCER-LOG:"
tail -5 /work/multipid.producer.log 2>/dev/null
echo "GUEST-IPC-CONSUMER-LOG:"
tail -5 /work/multipid.consumer.log 2>/dev/null

if [ -n "$(sed -n 's/^MULTIPID-SESSION: //p' /work/multipid-client.out | head -1)" ]; then
    SID=$(sed -n 's/^MULTIPID-SESSION: //p' /work/multipid-client.out | head -1)
    /opt/jprof/jprof summarize --db /work/multipid.db --session "$SID" \
        > /work/multipid-summary.txt 2>&1
    echo "GUEST-SUMMARIZE-EXIT: $?"
    head -60 /work/multipid-summary.txt
fi

sync
if [ "$CLIENT" -eq 0 ]; then
    echo "GUEST-MULTIPID-GATE: OK"
else
    echo "GUEST-MULTIPID-GATE: FAIL"
fi
poweroff -f
