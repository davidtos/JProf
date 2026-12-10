#!/bin/sh
# Guest-side driver for the blind profiling harness.
#
# Booted by scripts/blind-vm.sh via `jprof.gate=blind`.  It starts the real
# jprof daemon, then for each mode launches the target JVM with the JVMTI
# agent, waits for the JIT map and the workload READY line, and runs the real
# MCP probe (initialize, tools/list, configure_probes, capture_window,
# get_overview, get_folded_stacks for cpu/off_cpu/futex, optional
# diff_sessions against the first session).
export JAVA_HOME=/opt/jdk
export PATH=/opt/jprof:/opt/jdk/bin:/bin
export LD_LIBRARY_PATH=/usr/lib64
cd /work || exit 1

DB=/work/blind.db
SOCK=/work/daemon.sock
OUT=/work/blind/results
PROBE=/work/blind/blind-probe
APP=/work/blind
MODES="part1 part2 part3 part4 part5 part6"
JFR_MODES="part4 part6"
DURATION=6
export JPROF_JCMD=/work/blind/jprof-jcmd
FAIL=0
BASE=""

rm -rf "$OUT"
mkdir -p "$OUT"
rm -f "$DB" "$DB-wal" "$DB-shm" "$SOCK" /work/blind-daemon.log

echo "GUEST-KERNEL: $(uname -r)"
echo "GUEST-CAPS: $(grep CapEff /proc/self/status)"
echo "GUEST-JAVA: $(/opt/jdk/bin/java -version 2>&1 | head -1)"
echo "GUEST-BTF: $(ls -l /sys/kernel/btf/vmlinux 2>&1)"
echo "GUEST-JFR: $(command -v jfr 2>&1)"
echo "GUEST-PARANOID: $(cat /proc/sys/kernel/perf_event_paranoid 2>&1)"
echo "GUEST-FUTEX-EVENTS: enter=$(ls /sys/kernel/tracing/events/syscalls/sys_enter_futex/id 2>/dev/null | wc -l) exit=$(ls /sys/kernel/tracing/events/syscalls/sys_exit_futex/id 2>/dev/null | wc -l)"
ifconfig lo up 2>/dev/null || ip link set lo up 2>/dev/null
echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null
echo -1 > /proc/sys/kernel/perf_event_paranoid 2>/dev/null

for f in "$PROBE" "$APP/BlindApp.class" /opt/jprof/jprof /opt/jprof/libjprof_agent.so; do
    if [ ! -e "$f" ]; then
        echo "GUEST-ARTIFACT: MISSING $f"
        echo "GUEST-BLIND-GATE: FAIL"
        poweroff -f
    fi
done

/opt/jprof/jprof daemon --socket "$SOCK" --db "$DB" > /work/blind-daemon.log 2>&1 &
DPID=$!
i=0
while [ ! -e "$SOCK" ] && [ "$i" -lt 200 ]; do
    sleep 0.1
    i=$((i + 1))
done
if [ ! -e "$SOCK" ]; then
    echo "GUEST-DAEMON-SOCKET: FAIL"
    cat /work/blind-daemon.log
    echo "GUEST-BLIND-GATE: FAIL"
    poweroff -f
fi
echo "GUEST-DAEMON-PID: $DPID"

for MODE in $MODES; do
    LOG="$OUT/$MODE.log"
    PLOG="$OUT/$MODE.probe.log"
    rm -f "$LOG" "$PLOG" "/tmp/blind-file-1.bin" "/tmp/blind-file-2.bin"
    echo "GUEST-MODE[$MODE]: starting epoch=$(date +%s)"

    /opt/jdk/bin/java -Xms32m -Xmx256m -XX:+PreserveFramePointer \
        -XX:+UnlockDiagnosticVMOptions -XX:+DebugNonSafepoints \
        -agentpath:/opt/jprof/libjprof_agent.so \
        -cp "$APP" BlindApp "$MODE" 0 > "$LOG" 2>&1 &
    JPID=$!
    echo "GUEST-MODE[$MODE]-PID: $JPID"

    i=0
    WARM=0
    while [ "$i" -lt 900 ]; do
        if ! kill -0 "$JPID" 2>/dev/null; then
            break
        fi
        if [ -s "/tmp/jprof-$JPID.jitbin" ] && \
           grep -qa "^READY mode=$MODE" "$LOG"; then
            WARM=1
            break
        fi
        sleep 0.1
        i=$((i + 1))
    done
    if [ "$WARM" -ne 1 ]; then
        echo "GUEST-MODE[$MODE]-READY: FAIL jitbin=$(ls -l "/tmp/jprof-$JPID.jitbin" 2>/dev/null)"
        tail -20 "$LOG"
        kill -9 "$JPID" 2>/dev/null
        wait "$JPID" 2>/dev/null
        FAIL=1
        continue
    fi
    echo "GUEST-MODE[$MODE]-READY: PASS jitbin=$(stat -c %s "/tmp/jprof-$JPID.jitbin" 2>/dev/null)"
    sleep 3
    echo "GUEST-MODE[$MODE]-CAPTURE-START: $(date +%s)"

    case " $JFR_MODES " in
        *" $MODE "*) JFR_FLAG="--jfr" ;;
        *) JFR_FLAG="--no-jfr" ;;
    esac
    if [ -n "$BASE" ] && [ "$MODE" != "part1" ]; then
        "$PROBE" --socket "$SOCK" --pid "$JPID" --label "$MODE" \
            --duration "$DURATION" --out "$OUT/$MODE.json" \
            --baseline "$BASE" "$JFR_FLAG" > "$PLOG" 2>&1
    else
        "$PROBE" --socket "$SOCK" --pid "$JPID" --label "$MODE" \
            --duration "$DURATION" --out "$OUT/$MODE.json" \
            "$JFR_FLAG" > "$PLOG" 2>&1
    fi
    RC=$?
    echo "GUEST-MODE[$MODE]-CAPTURE-END: $(date +%s)"
    cat "$PLOG"
    echo "GUEST-MODE[$MODE]-PROBE-EXIT: $RC"

    if [ -f "$OUT/$MODE.json" ] && [ -z "$BASE" ]; then
        BASE=$(sed -n 's/.*"session_id": "\([^"]*\)".*/\1/p' "$OUT/$MODE.json" | head -1)
    fi
    if [ -n "$BASE" ]; then
        SID=$(sed -n 's/.*"session_id": "\([^"]*\)".*/\1/p' "$OUT/$MODE.json" 2>/dev/null | head -1)
        echo "GUEST-MODE[$MODE]-SESSION: ${SID:-missing} baseline=$BASE"
        echo "$MODE ${SID:-missing} $(grep -a 'MODE\[' "$PLOG" | sed -n 's/.*OVERVIEW: //p' | head -1)" >> "$OUT/sessions.txt"
    fi

    kill "$JPID" 2>/dev/null
    sleep 0.5
    kill -9 "$JPID" 2>/dev/null
    wait "$JPID" 2>/dev/null
    if [ "$RC" -ne 0 ]; then
        FAIL=1
    fi
    sync
done

cp /work/blind-daemon.log "$OUT/daemon.log" 2>/dev/null

kill "$DPID" 2>/dev/null
wait "$DPID" 2>/dev/null
sync
if [ "$FAIL" -eq 0 ]; then
    echo "GUEST-BLIND-GATE: OK"
else
    echo "GUEST-BLIND-GATE: FAIL"
fi
poweroff -f
