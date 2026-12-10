#!/bin/bash
# Phase 0 verification gate:
#   1. builds the JVMTI agent and jprof CLI,
#   2. launches bench-java/InlineBench with the required JVM flags,
#   3. runs `jprof env <pid> --db ...`,
#   4. reads the persisted rows back out of SQLite.
#
# Usage: bash scripts/phase0-gate.sh
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$ROOT"
. scripts/env.sh

SCRATCH="$ROOT/.toolchain/scratch"
DB="$SCRATCH/phase0.db"
AGENT="$ROOT/agent-jvmti/build/libjprof_agent.so"
mkdir -p "$SCRATCH"
rm -f "$DB" "$DB-wal" "$DB-shm" "$SCRATCH/bench.log"

echo "== build agent =="
rm -rf agent-jvmti/build
cmake -S agent-jvmti -B agent-jvmti/build -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build agent-jvmti/build --parallel

echo "== build CLI =="
cargo build -p jprof-cli

echo "== compile InlineBench =="
javac -d "$SCRATCH" bench-java/InlineBench.java

echo "== launch InlineBench =="
"$JAVA_HOME/bin/java" \
    -XX:+PreserveFramePointer \
    -XX:+UnlockDiagnosticVMOptions \
    -XX:+DebugNonSafepoints \
    -agentpath:"$AGENT" \
    -cp "$SCRATCH" InlineBench 120 "$SCRATCH" \
    >"$SCRATCH/bench.log" 2>&1 &
BENCH_PID=$!
cleanup() {
    kill "$BENCH_PID" 2>/dev/null || true
    wait "$BENCH_PID" 2>/dev/null || true
}
trap cleanup EXIT

# Wait until the JVM's attach listener answers jcmd; this is the same jcmd
# path `jprof env` uses for VM.flags.
ready=0
for _ in $(seq 1 100); do
    if "$JAVA_HOME/bin/jcmd" "$BENCH_PID" VM.flags >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 0.1
done
if [ "$ready" -ne 1 ]; then
    echo "InlineBench did not become attachable" >&2
    cat "$SCRATCH/bench.log" >&2
    exit 1
fi
cat "$SCRATCH/bench.log"
echo "InlineBench pid=$BENCH_PID is attachable"

echo "== jprof env =="
target/debug/jprof env "$BENCH_PID" --db "$DB" --label phase0-gate

echo "== SQLite read-back =="
python3 - "$DB" <<'PY'
import sqlite3, sys
db = sqlite3.connect(sys.argv[1])
tables = [r[0] for r in db.execute(
    "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
print("tables:", tables)
print("journal_mode:", db.execute("PRAGMA journal_mode").fetchone()[0])
for table in ("sessions", "env_snapshot"):
    cur = db.execute(f"SELECT * FROM {table}")
    cols = [d[0] for d in cur.description]
    rows = cur.fetchall()
    print(f"\n[{table}] columns={cols} rows={len(rows)}")
    for row in rows:
        print(row)
PY

echo "PHASE0-GATE: PASS"
