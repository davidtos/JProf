#!/bin/sh
# Guest-side JMH demo (runs as root inside the QEMU guest).
#
# Booted by scripts/jmh-demo-vm.sh via `jprof.gate=jmh`.  Starts the real
# jprof daemon, then for each JMH workload:
#   * launches the JMH JVM with the JVMTI agent (fork 0: this JVM is the target),
#   * waits for JIT warmup and a few seconds of JIT before sampling,
#   * runs crates/jprof-mcp/examples/jmh_probe.rs over real stdio JSON-RPC
#     (configure_probes -> capture_window(+JFR) -> overview -> folded stacks ->
#     query_sql -> optional diff_sessions),
#   * waits for JMH to finish and records its ops/s,
#   * compares baseline vs imperfect sessions and prints PASS/FAIL assertions.
#
# No samples are synthesized here: every number comes from the daemon/BPF/JFR
# capture or JMH's own result file.
export JAVA_HOME=/opt/jdk
export PATH=/opt/jprof:/opt/jdk/bin:/bin
export LD_LIBRARY_PATH=/usr/lib64
cd /work || exit 1

DB=/work/jmh.db
SOCK=/work/daemon.sock
PROBE=/opt/jprof/jmh-probe
CP=/opt/jmh/jmh-bench.jar:/opt/jmh/jmh-core-1.37.jar:/opt/jmh/jopt-simple-5.0.4.jar:/opt/jmh/commons-math3-3.6.1.jar
DURATION=5
FAIL=0

rm -f "$DB" "$DB-wal" "$DB-shm" "$SOCK" /work/daemon.log
rm -f /work/jmh-*.log /work/jmh-*.csv /work/jmh-*.probe.txt /work/jmh-*.json

echo "GUEST-KERNEL: $(uname -r)"
echo "GUEST-CAPS: $(grep CapEff /proc/self/status)"
echo "GUEST-JAVA: $(/opt/jdk/bin/java -version 2>&1 | head -1)"
echo "GUEST-BTF: $(ls -l /sys/kernel/btf/vmlinux 2>&1)"
echo "GUEST-PARANOID: $(cat /proc/sys/kernel/perf_event_paranoid 2>&1)"
echo "GUEST-FUTEX-EVENTS: enter=$(ls /sys/kernel/tracing/events/syscalls/sys_enter_futex/id 2>/dev/null | wc -l) exit=$(ls /sys/kernel/tracing/events/syscalls/sys_exit_futex/id 2>/dev/null | wc -l)"
echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null
echo -1 > /proc/sys/kernel/perf_event_paranoid 2>/dev/null

for f in "$PROBE" /opt/jprof/jprof /opt/jprof/libjprof_agent.so \
         /opt/jmh/jmh-bench.jar /opt/jmh/jmh-core-1.37.jar \
         /opt/jmh/jopt-simple-5.0.4.jar /opt/jmh/commons-math3-3.6.1.jar; do
    if [ ! -e "$f" ]; then
        echo "GUEST-ARTIFACT: MISSING $f"
        echo "JMH-DEMO: FAIL"
        poweroff -f
    fi
done

# ---------------------------------------------------------------------------
# daemon
# ---------------------------------------------------------------------------
/opt/jprof/jprof daemon --socket "$SOCK" --db "$DB" > /work/daemon.log 2>&1 &
DPID=$!
i=0
while [ ! -e "$SOCK" ] && [ "$i" -lt 200 ]; do
    sleep 0.1
    i=$((i + 1))
done
if [ ! -e "$SOCK" ]; then
    echo "GUEST-DAEMON-SOCKET: FAIL"
    cat /work/daemon.log
    echo "JMH-DEMO: FAIL"
    poweroff -f
fi
echo "GUEST-DAEMON-PID: $DPID"

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
jmh_score() {
    # JMH text/CSV export: find the Score column by header name, then print the
    # first data row's value.  Group benchmarks still produce one row.
    awk -F, '
        NR == 1 {
            for (i = 1; i <= NF; i++) {
                v = $i; gsub(/"/, "", v)
                if (v == "Score") col = i
            }
        }
        NR == 2 && col {
            v = $col; gsub(/"/, "", v); print v; exit
        }
    ' "$1" 2>/dev/null
}

probe_field() {
    # probe_field <file> <label> <field> -> first numeric field value
    sed -n "s/.*MCP-OVERVIEW\\[$2\\]:.*$3=\\([0-9.][0-9.]*\\).*/\\1/p" "$1" | head -1
}

probe_cpu_ms() {
    probe_field "$1" "$2" cpu_total_ms
}

score_of() {
    jmh_score "/work/jmh-$1.csv"
}

require() {
    # require <label> <description> <shell expression string>
    if eval "$3"; then
        echo "ASSERT[$1]: PASS $2"
    else
        echo "ASSERT[$1]: FAIL $2"
        FAIL=1
    fi
}

run_bench() {
    label=$1
    regex=$2
    shift 2
    log=/work/jmh-$label.log
    csv=/work/jmh-$label.csv
    pout=/work/jmh-$label.probe.txt
    json=/work/jmh-$label.json
    rm -f "$log" "$csv" "$pout" "$json"

    echo "JMH-START[$label]: regex=$regex epoch=$(date +%s)"
    # Leave one vCPU free for the daemon's JFR helpers: four lock-contention
    # JMH threads otherwise saturate every vCPU and `jcmd JFR.start` can time
    # out before the recording exists.
    taskset -c 0-2 /opt/jdk/bin/java -Xms256m -Xmx256m \
        -XX:+PreserveFramePointer -XX:+UnlockDiagnosticVMOptions \
        -XX:+DebugNonSafepoints \
        -agentpath:/opt/jprof/libjprof_agent.so \
        -cp "$CP" bench.JmhKeepAlive "$regex" \
        -f 0 -wi 2 -i 60 -w 1s -r 1s -rf csv -rff "$csv" \
        > "$log" 2>&1 &
    jpid=$!
    echo "JMH-PID[$label]: $jpid"

    # Wait for the JVMTI JIT map and for JMH's worker threads to exist.  We do
    # not gate on JMH's stdout: Java may buffer it when redirected to a file,
    # so waiting for "Warmup Iteration" can only complete when the JVM is
    # already exiting.  /proc/<pid>/task/*/comm exposes the JMH worker threads
    # (thread names are truncated to 15 chars, e.g. "bench.JmhBench.") as soon
    # as the benchmark starts, which is a reliable "benchmark is running" signal.
    i=0
    warm=0
    while [ "$i" -lt 900 ]; do
        if ! kill -0 "$jpid" 2>/dev/null; then
            break
        fi
        if [ -s "/tmp/jprof-$jpid.jitbin" ] && \
           grep -qa 'JmhBench' /proc/"$jpid"/task/*/comm 2>/dev/null; then
            warm=1
            break
        fi
        sleep 0.1
        i=$((i + 1))
    done
    if [ "$warm" -ne 1 ]; then
        echo "JMH-READY[$label]: FAIL (jitbin=$(ls -l "/tmp/jprof-$jpid.jitbin" 2>/dev/null))"
        tail -60 "$log"
        FAIL=1
        kill "$jpid" 2>/dev/null
        wait "$jpid" 2>/dev/null
        return 1
    fi
    echo "JMH-READY[$label]: PASS pid=$jpid jitbin_bytes=$(wc -c < "/tmp/jprof-$jpid.jitbin") epoch=$(date +%s) workers=$(grep -ha 'JmhBench' /proc/"$jpid"/task/*/comm 2>/dev/null | sort -u | tr '\n' ',')"
    # One more second of warmup/JIT before the 5 s capture window.
    # `-i 60` (instead of the annotation's 6) keeps the target JVM alive while
    # the JFR sidecar is started and stopped.  Under TCG each jcmd/jfr helper is
    # a full JVM launch: the 5 s BPF window is bracketed by ~20-25 s of JFR
    # startup/teardown, so a 6- or 16-iteration run exits mid-capture.
    sleep 1

    echo "MCP-PROBE-START[$label]: duration=${DURATION}s epoch=$(date +%s)"
    "$PROBE" --socket "$SOCK" --pid "$jpid" \
        --label "$label" --duration "$DURATION" --enable-jfr \
        --out "$json" "$@" > "$pout" 2>&1
    prc=$?
    if kill -0 "$jpid" 2>/dev/null; then
        echo "TARGET-ALIVE-DURING-CAPTURE[$label]: PASS"
    else
        echo "TARGET-ALIVE-DURING-CAPTURE[$label]: FAIL"
        FAIL=1
    fi
    cat "$pout"
    echo "MCP-PROBE-EXIT[$label]: $prc epoch=$(date +%s)"
    if [ "$prc" -ne 0 ]; then
        FAIL=1
    fi

    # JmhKeepAlive holds the profiled PID after JMH writes its result file.
    # Wait for that file (JMH is done) rather than for process exit, then reap
    # the keep-alive JVM.  This keeps the target alive across the slow JFR
    # teardown under TCG and still yields JMH's real CSV/ops-per-second.
    i=0
    while [ ! -s "$csv" ] && kill -0 "$jpid" 2>/dev/null && [ "$i" -lt 240 ]; do
        sleep 1
        i=$((i + 1))
    done
    if [ ! -s "$csv" ]; then
        echo "JMH-FINISH[$label]: TIMEOUT waiting for CSV (killing)"
        kill "$jpid" 2>/dev/null
        FAIL=1
    else
        echo "JMH-RUN-COMPLETE[$label]: PASS epoch=$(date +%s) csv=$csv"
    fi
    kill "$jpid" 2>/dev/null
    wait "$jpid" 2>/dev/null
    echo "JMH-FINISH[$label]: keepalive reaped epoch=$(date +%s) log_tail=$(tail -1 "$log" 2>/dev/null)"

    score=$(jmh_score "$csv")
    if [ -z "$score" ]; then
        echo "JMH-SCORE[$label]: UNAVAILABLE (csv=$(ls -l "$csv" 2>&1))"
        tail -40 "$log"
        FAIL=1
    else
        echo "JMH-SCORE[$label]: $score ops/s"
    fi
    return 0
}

# ---------------------------------------------------------------------------
# workload 1: baseline arithmetic (reference session)
# ---------------------------------------------------------------------------
run_bench baseline 'bench\.JmhBench\.baseline' --require-jfr
BASE=$(sed -n 's/.*MCP-PROBE\[baseline\]: PASS session=\([^ ]*\).*/\1/p' \
    /work/jmh-baseline.probe.txt | head -1)
if [ -z "$BASE" ]; then
    echo "BASELINE-SESSION: FAIL (probe output:)"
    cat /work/jmh-baseline.probe.txt
    echo "GUEST-DAEMON-LOG:"
    cat /work/daemon.log
    echo "JMH-DEMO: FAIL"
    poweroff -f
fi
echo "BASELINE-SESSION: $BASE"

# ---------------------------------------------------------------------------
# workload 2: false sharing (group, two threads, same cache line)
# ---------------------------------------------------------------------------
run_bench falseSharing 'bench\.JmhBench\.falseSharing.*' \
    --expect-cpu JmhBench.falseSharing --min-threads 2 --require-jfr \
    --diff-baseline "$BASE" --require-diff cpu

# ---------------------------------------------------------------------------
# workload 3: lock contention (4 threads, fair ReentrantLock)
# ---------------------------------------------------------------------------
run_bench lockContention 'bench\.JmhBench\.lockContention' \
    --require-futex --require-jfr --diff-baseline "$BASE" --require-diff futex

# ---------------------------------------------------------------------------
# workload 4: allocation / GC pressure (8 KiB per op, 2 threads)
# ---------------------------------------------------------------------------
run_bench allocation 'bench\.JmhBench\.allocation' \
    --expect-cpu JmhBench.allocation --require-jfr --require-jfr-gc \
    --diff-baseline "$BASE" --require-diff cpu

# ---------------------------------------------------------------------------
# evidence assertions
# ---------------------------------------------------------------------------
BASE_POUT=/work/jmh-baseline.probe.txt
FS_POUT=/work/jmh-falseSharing.probe.txt
LOCK_POUT=/work/jmh-lockContention.probe.txt
ALLOC_POUT=/work/jmh-allocation.probe.txt

require mcp "initialize/tools/capture on every workload" \
    "[ \"$(grep -c 'MCP-INITIALIZE\[.*\]: PASS' "$BASE_POUT" "$FS_POUT" "$LOCK_POUT" "$ALLOC_POUT" | awk -F: '{s+=$2} END{print s}')\" -eq 4 ] && [ \"$(grep -c 'MCP-TOOLS\[.*\]: PASS count=' "$BASE_POUT" "$FS_POUT" "$LOCK_POUT" "$ALLOC_POUT" | awk -F: '{s+=$2} END{print s}')\" -eq 4 ] && [ \"$(grep -c 'MCP-CAPTURE\[.*\]: PASS' "$BASE_POUT" "$FS_POUT" "$LOCK_POUT" "$ALLOC_POUT" | awk -F: '{s+=$2} END{print s}')\" -eq 4 ]"
require baseline "capture + overview + cpu stacks" \
    "grep -q 'MCP-CAPTURE\\[baseline\\]: PASS' '$BASE_POUT' && grep -q 'MCP-OVERVIEW\\[baseline\\]:' '$BASE_POUT' && grep -q 'MCP-SQL\\[baseline\\]: PASS' '$BASE_POUT'"

FS_THREADS=$(sed -n 's/.*MCP-EXPECT\[falseSharing\]: PASS .*matching_threads=\([0-9]*\).*/\1/p' "$FS_POUT" | head -1)
FS_SAMPLES=$(sed -n 's/.*MCP-EXPECT\[falseSharing\]: PASS .*matching_samples=\([0-9]*\).*/\1/p' "$FS_POUT" | head -1)
require falseSharing "CPU stacks contain JmhBench.falseSharing on both group threads" \
    "grep -q 'MCP-EXPECT\\[falseSharing\\]: PASS substr=JmhBench.falseSharing' '$FS_POUT' && [ \"${FS_THREADS:-0}\" -ge 2 ] && [ \"${FS_SAMPLES:-0}\" -gt 0 ] && grep -q 'MCP-CPU-STACK\\[falseSharing\\]: .*JmhBench\\.falseSharing' '$FS_POUT'"
require falseSharing "diff_sessions baseline->falseSharing has positive CPU stacks" \
    "grep -q 'MCP-DIFF\\[falseSharing\\]: PASS kind=cpu .*positive_stacks=[1-9]' '$FS_POUT'"

LOCK_FUTEX=$(sed -n 's/.*MCP-OVERVIEW\[lockContention\]: .*futex_count=\([0-9]*\).*/\1/p' "$LOCK_POUT" | head -1)
BASE_FUTEX=$(sed -n 's/.*MCP-OVERVIEW\[baseline\]: .*futex_count=\([0-9]*\).*/\1/p' "$BASE_POUT" | head -1)
BASE_FUTEX=${BASE_FUTEX:-0}
LOCK_FUTEX=${LOCK_FUTEX:-0}
LOCK_MARKERS=$(sed -n 's/.*MCP-FUTEX-MARKERS\[lockContention\]: PASS count=[0-9]* markers=\(.*\)/\1/p' "$LOCK_POUT" | head -1)
require lockContention "futex waits > 0 with ReentrantLock/LockSupport/Parker markers" \
    "grep -q 'MCP-OVERVIEW\\[lockContention\\]: .*futex_count=[1-9]' '$LOCK_POUT' && grep -Eq 'MCP-FUTEX-MARKERS\\[lockContention\\]: PASS .*markers=.*(ReentrantLock|LockSupport\\.park|Parker::park|Unsafe\\.park)' '$LOCK_POUT' && grep -q 'MCP-FUTEX-STACK\\[lockContention\\]:' '$LOCK_POUT'"
require lockContention "futex waits exceed baseline and show the ReentrantLock lock site" \
    "awk -v a='$LOCK_FUTEX' -v b='$BASE_FUTEX' 'BEGIN{exit !(a>b)}' && grep -Eq 'MCP-FUTEX-SITE.lockContention.: thread=.*lockContention' '$LOCK_POUT' && grep -Eq 'MCP-FUTEX-SITE.lockContention.: .*stack=.*(ReentrantLock|AbstractQueuedSynchronizer|LockSupport\.park|Unsafe\.park|Parker::park)' '$LOCK_POUT'"
require lockContention "diff_sessions baseline->lockContention has positive futex stacks" \
    "grep -q 'MCP-DIFF\[lockContention\]: PASS kind=futex .*positive_stacks=[1-9]' '$LOCK_POUT'"

ALLOC_GC=$(sed -n 's/.*MCP-OVERVIEW\[allocation\]: .*jfr_gc_total_ms=\([0-9.]*\).*/\1/p' "$ALLOC_POUT" | head -1)
BASE_GC=$(sed -n 's/.*MCP-OVERVIEW\[baseline\]: .*jfr_gc_total_ms=\([0-9.]*\).*/\1/p' "$BASE_POUT" | head -1)
ALLOC_GC=${ALLOC_GC:-0}
BASE_GC=${BASE_GC:-0}
require allocation "JFR GC pause totals > 0 and exceed baseline" \
    "grep -q 'MCP-JFR\\[allocation\\]: PASS available=true gc_count=[1-9]' '$ALLOC_POUT' && grep -q 'MCP-EXPECT\\[allocation\\]: PASS substr=JmhBench.allocation' '$ALLOC_POUT' && awk -v a='$ALLOC_GC' -v b='$BASE_GC' 'BEGIN{exit !(a>b)}'"
require allocation "diff_sessions baseline->allocation has positive CPU stacks" \
    "grep -q 'MCP-DIFF\\[allocation\\]: PASS kind=cpu .*positive_stacks=[1-9]' '$ALLOC_POUT'"
require allocation "overview reports JFR GC/safepoint data for the allocation run" \
    "grep -q 'MCP-OVERVIEW\\[allocation\\]: .*jfr_available=true .*jfr_safepoint_count=[1-9]' '$ALLOC_POUT'"

# PMU/c2c in TCG: the honest expected outcome is unavailable=true reason=<...>.
require pmu "overview reports an explicit PMU availability/reason (no fabricated IPC)" \
    "grep -q 'MCP-PMU\\[baseline\\]: available=' '$BASE_POUT' && grep -q 'MCP-C2C\\[baseline\\]: captured=' '$BASE_POUT'"

# ---------------------------------------------------------------------------
# results table
# ---------------------------------------------------------------------------
S_BASE=$(score_of baseline)
S_FS=$(score_of falseSharing)
S_LOCK=$(score_of lockContention)
S_ALLOC=$(score_of allocation)
CPU_BASE=$(probe_cpu_ms "$BASE_POUT" baseline)
CPU_FS=$(probe_cpu_ms "$FS_POUT" falseSharing)
CPU_LOCK=$(probe_cpu_ms "$LOCK_POUT" lockContention)
CPU_ALLOC=$(probe_cpu_ms "$ALLOC_POUT" allocation)
FS_GC=$(probe_field "$ALLOC_POUT" allocation jfr_gc_total_ms)
SP_ALLOC=$(probe_field "$ALLOC_POUT" allocation jfr_safepoint_total_ms)

echo "JMH-RESULTS-TABLE:"
printf '%-16s %18s %14s %14s %12s %12s\n' \
    workload "JMH ops/s" "cpu_total_ms" "futex_waits" "futex_ms" "gc_ms"
printf '%-16s %18s %14s %14s %12s %12s\n' \
    baseline "${S_BASE:-NA}" "${CPU_BASE:-NA}" "$(probe_field "$BASE_POUT" baseline futex_count)" "$(probe_field "$BASE_POUT" baseline futex_total_ms)" "$(probe_field "$BASE_POUT" baseline jfr_gc_total_ms)"
FS_FUTEX=$(probe_field "$FS_POUT" falseSharing futex_count)
FS_FUTEX_MS=$(probe_field "$FS_POUT" falseSharing futex_total_ms)
printf '%-16s %18s %14s %14s %12s %12s\n' \
    falseSharing "${S_FS:-NA}" "${CPU_FS:-NA}" "${FS_FUTEX:-0}" "${FS_FUTEX_MS:-0.000}" "$(probe_field "$FS_POUT" falseSharing jfr_gc_total_ms)"
printf '%-16s %18s %14s %14s %12s %12s\n' \
    lockContention "${S_LOCK:-NA}" "${CPU_LOCK:-NA}" "${LOCK_FUTEX:-0}" "$(probe_field "$LOCK_POUT" lockContention futex_total_ms)" "$(probe_field "$LOCK_POUT" lockContention jfr_gc_total_ms)"
printf '%-16s %18s %14s %14s %12s %12s\n' \
    allocation "${S_ALLOC:-NA}" "${CPU_ALLOC:-NA}" "$(probe_field "$ALLOC_POUT" allocation futex_count)" "$(probe_field "$ALLOC_POUT" allocation futex_total_ms)" "${FS_GC:-NA}"
echo "JMH-COMPARE: baseline_cpu_ms=$CPU_BASE falseSharing_cpu_ms=$CPU_FS lock_cpu_ms=$CPU_LOCK alloc_cpu_ms=$CPU_ALLOC baseline_gc_ms=$BASE_GC alloc_gc_ms=$ALLOC_GC alloc_safepoint_ms=$SP_ALLOC"
echo "JMH-EVIDENCE: fs_threads=$FS_THREADS fs_samples=$FS_SAMPLES futex_waits=$LOCK_FUTEX baseline_futex_waits=$BASE_FUTEX futex_markers=$LOCK_MARKERS"

echo "GUEST-DAEMON-LOG-TAIL:"
tail -60 /work/daemon.log

kill "$DPID" 2>/dev/null
sync
if [ "$FAIL" -eq 0 ]; then
    echo "GUEST-JMH-DEMO-GATE: OK"
    echo "JMH-DEMO: PASS"
else
    echo "GUEST-JMH-DEMO-GATE: FAIL"
    echo "JMH-DEMO: FAIL"
fi
poweroff -f
