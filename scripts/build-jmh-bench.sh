#!/bin/bash
# Build the JMH demo artifacts that the root VM guest runs under /opt/jmh.
#
# There is no Maven/Gradle in this workspace, so JMH 1.37 and its two runtime
# dependencies are downloaded straight from Maven Central.  Benchmark classes
# are compiled with `--release 21` because JMH 1.37's bundled ASM does not
# understand newer class-file versions when it augments the benchmark bytecode.
#
# Outputs (also staged into the QEMU rootfs by scripts/build-vm-rootfs.sh):
#   .toolchain/jmh/jmh-bench.jar
#   .toolchain/jmh/jmh-core-1.37.jar
#   .toolchain/jmh/jopt-simple-5.0.4.jar
#   .toolchain/jmh/commons-math3-3.6.1.jar
#   .toolchain/jmh/classpath.txt
#
# Usage: bash scripts/build-jmh-bench.sh
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$ROOT"
. scripts/env.sh

JMH_VERSION=1.37
JOPT_VERSION=5.0.4
MATH_VERSION=3.6.1
OUT="$ROOT/.toolchain/jmh"
SRC="$ROOT/bench-java/jmh/JmhBench.java"
SRC_KEEPALIVE="$ROOT/bench-java/jmh/JmhKeepAlive.java"
CLASSES="$OUT/classes"
REPO=https://repo1.maven.org/maven2

if [ ! -x "${JAVA_HOME:-}/bin/javac" ]; then
    echo "build-jmh-bench: JAVA_HOME/javac not found (source scripts/env.sh)" >&2
    exit 1
fi
JAVAC="$JAVA_HOME/bin/javac"
JAR="$JAVA_HOME/bin/jar"

mkdir -p "$OUT/jars" "$CLASSES"
rm -rf "${CLASSES:?}"/*
rm -f "$OUT/jmh-bench.jar"

fetch() {
    local url=$1
    local dest=$2
    if [ -s "$dest" ]; then
        echo "JMH-DOWNLOAD: cached $(basename "$dest")"
        return 0
    fi
    echo "JMH-DOWNLOAD: $url"
    curl -fSL --retry 3 --connect-timeout 20 -o "$dest.tmp" "$url"
    mv "$dest.tmp" "$dest"
    [ -s "$dest" ] || { echo "empty download: $url" >&2; exit 1; }
}

fetch "$REPO/org/openjdk/jmh/jmh-core/$JMH_VERSION/jmh-core-$JMH_VERSION.jar" \
    "$OUT/jars/jmh-core-$JMH_VERSION.jar"
fetch "$REPO/org/openjdk/jmh/jmh-generator-annprocess/$JMH_VERSION/jmh-generator-annprocess-$JMH_VERSION.jar" \
    "$OUT/jars/jmh-generator-annprocess-$JMH_VERSION.jar"
fetch "$REPO/net/sf/jopt-simple/jopt-simple/$JOPT_VERSION/jopt-simple-$JOPT_VERSION.jar" \
    "$OUT/jars/jopt-simple-$JOPT_VERSION.jar"
fetch "$REPO/org/apache/commons/commons-math3/$MATH_VERSION/commons-math3-$MATH_VERSION.jar" \
    "$OUT/jars/commons-math3-$MATH_VERSION.jar"

COMPILE_CP="$OUT/jars/jmh-core-$JMH_VERSION.jar:$OUT/jars/jmh-generator-annprocess-$JMH_VERSION.jar"

# --release 21 + -proc:full: record the annotation-processed
# META-INF/BenchmarkList and CompilerHints that org.openjdk.jmh.Main needs.
echo "== compile JMH benchmark + keep-alive launcher (--release 21) =="
"$JAVAC" --release 21 -proc:full -Xlint:-options \
    -cp "$COMPILE_CP" -d "$CLASSES" "$SRC" "$SRC_KEEPALIVE"

if [ ! -s "$CLASSES/META-INF/BenchmarkList" ]; then
    echo "build-jmh-bench: annotation processor did not generate META-INF/BenchmarkList" >&2
    find "$CLASSES" -maxdepth 3 -type f >&2
    exit 1
fi
echo "JMH-BENCHLIST:"
cat "$CLASSES/META-INF/BenchmarkList"

"$JAR" --create --file "$OUT/jmh-bench.jar" -C "$CLASSES" .

# Runtime jars keep their Maven names so the guest classpath is obvious.
cp "$OUT/jars/jmh-core-$JMH_VERSION.jar" "$OUT/jmh-core-$JMH_VERSION.jar"
cp "$OUT/jars/jopt-simple-$JOPT_VERSION.jar" "$OUT/jopt-simple-$JOPT_VERSION.jar"
cp "$OUT/jars/commons-math3-$MATH_VERSION.jar" "$OUT/commons-math3-$MATH_VERSION.jar"

cat > "$OUT/classpath.txt" <<EOF
/opt/jmh/jmh-bench.jar:/opt/jmh/jmh-core-$JMH_VERSION.jar:/opt/jmh/jopt-simple-$JOPT_VERSION.jar:/opt/jmh/commons-math3-$MATH_VERSION.jar
EOF

# Smoke-check that JMH itself starts and lists the benchmarks (does not run
# them: -l just prints the generated benchmark list and exits).
LOCAL_CP="$OUT/jmh-bench.jar:$OUT/jmh-core-$JMH_VERSION.jar:$OUT/jopt-simple-$JOPT_VERSION.jar:$OUT/commons-math3-$MATH_VERSION.jar"
"$JAVA_HOME/bin/java" -cp "$LOCAL_CP" org.openjdk.jmh.Main -l \
    > "$OUT/benchmark-list.txt" 2>"$OUT/benchmark-list.err"
grep -q 'bench\.JmhBench\.falseSharing' "$OUT/benchmark-list.txt" || {
    echo "build-jmh-bench: JMH did not list the falseSharing group" >&2
    cat "$OUT/benchmark-list.txt" "$OUT/benchmark-list.err" >&2
    exit 1
}

echo "JMH-ARTIFACTS:"
ls -l "$OUT"/*.jar "$OUT/classpath.txt"
echo "JMH-BENCHMARKS:"
cat "$OUT/benchmark-list.txt"
echo "build-jmh-bench: OK"
