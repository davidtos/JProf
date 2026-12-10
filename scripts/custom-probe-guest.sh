#!/bin/sh
# Root-VM gate for declarative custom probes (uprobe + pair + kprobe +
# tracepoint + raw tracepoint).  Runs a real native ring benchmark and
# verifies persisted rows, not just attachment.
set -u
export PATH=/opt/jprof:/bin
export LD_LIBRARY_PATH=/usr/lib64
cd /work
rm -f /work/custom.db /work/custom.db-wal /work/custom.db-shm
rm -f /work/custom-bench.log /work/custom-record.out /work/custom-record.err
rm -f /work/custom-summary.txt

echo "GUEST-KERNEL: $(uname -r)"
echo "GUEST-CAPS: $(grep CapEff /proc/self/status)"
echo "GUEST-BTF: $(ls -l /sys/kernel/btf/vmlinux 2>&1)"
echo "GUEST-TRACEFS: $(ls /sys/kernel/tracing/events/syscalls/sys_enter_getpid/id 2>&1)"
echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null || true
echo -1 > /proc/sys/kernel/perf_event_paranoid 2>/dev/null || true

/opt/jprof/custom-ring-bench >/work/custom-bench.log 2>&1 &
BPID=$!
echo "GUEST-CUSTOM-BENCH-PID: $BPID"

export JAVA_HOME=/opt/jdk
/opt/jdk/bin/java -Xmx128m -XX:+UseSerialGC -cp /work GcBench 30 \
    >/work/custom-gc.log 2>&1 &
GPID=$!
echo "GUEST-CUSTOM-GC-PID: $GPID"
for _ in $(seq 1 100); do
    /opt/jdk/bin/jcmd "$GPID" VM.flags >/dev/null 2>&1 && break
    sleep 0.1
done
sleep 2
echo "GUEST-CUSTOM-GC-LOG:"
cat /work/custom-gc.log 2>/dev/null || true

/opt/jprof/jprof record --pid "$BPID" --pid "$GPID" --duration 5 \
    --db /work/custom.db --label custom-gate \
    --probe-spec /work/custom-probes.json --no-futex \
    --syscall clock_gettime --syscall futex \
    >/work/custom-record.out 2>/work/custom-record.err
REC=$?
echo "GUEST-CUSTOM-RECORD-EXIT: $REC"
cat /work/custom-record.out
cat /work/custom-record.err
SID=$(sed -n 's/^session: //p' /work/custom-record.out | head -1)
echo "GUEST-CUSTOM-SESSION: $SID"
if [ -n "$SID" ]; then
    /opt/jprof/jprof summarize --db /work/custom.db --session "$SID" \
        >/work/custom-summary.txt 2>&1
    echo "GUEST-CUSTOM-SUMMARIZE-EXIT: $?"
    sed -n '/\[syscalls\]/,/\[custom_probes\]/p' /work/custom-summary.txt
    sed -n '/\[custom_probes\]/,/\[pmu\]/p' /work/custom-summary.txt
fi

# MCP query gate against the just-persisted session.
if [ -n "$SID" ] && [ -x /opt/jprof/custom-probe-vm-client ]; then
    /opt/jprof/jprof daemon --socket /work/custom-daemon.sock --db /work/custom.db \
        >/work/custom-daemon.log 2>&1 &
    DPID=$!
    i=0
    while [ ! -e /work/custom-daemon.sock ] && [ "$i" -lt 100 ]; do
        sleep 0.1
        i=$((i + 1))
    done
    if [ -e /work/custom-daemon.sock ]; then
        /opt/jprof/custom-probe-vm-client --socket /work/custom-daemon.sock \
            --session "$SID" --jprof /opt/jprof/jprof --pid "$BPID" \
            >/work/custom-mcp.out 2>&1
        echo "GUEST-CUSTOM-MCP-EXIT: $?"
        cat /work/custom-mcp.out
    else
        echo "GUEST-CUSTOM-MCP-EXIT: 1 (no socket)"
        cat /work/custom-daemon.log
    fi
    kill "$DPID" 2>/dev/null || true
    wait "$DPID" 2>/dev/null || true
fi

kill "$BPID" "$GPID" 2>/dev/null || true
wait "$BPID" 2>/dev/null || true
wait "$GPID" 2>/dev/null || true
sync
if [ "$REC" -eq 0 ] && [ -n "$SID" ]; then
    echo "GUEST-CUSTOM-GATE: OK"
else
    echo "GUEST-CUSTOM-GATE: FAIL"
fi
poweroff -f
