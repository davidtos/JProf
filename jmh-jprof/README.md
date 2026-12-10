# jmh-jprof

A lightweight JMH `ExternalProfiler` that captures each benchmark trial through
the running `jprof` daemon.

## Build

```sh
mvn -f jmh-jprof/pom.xml package
```

The only compile dependency is `jmh-core` 1.37. The jar contains a
`META-INF/services/org.openjdk.jmh.profile.Profiler` entry, so JMH's profiler
discovery can find it, and it can also be installed with an explicit
`addProfiler` call.

## Use

```java
import dev.jprof.jmh.JprofProfiler;
import org.openjdk.jmh.runner.options.Options;
import org.openjdk.jmh.runner.options.OptionsBuilder;

public final class BenchRunner {
  public static void main(String[] args) throws Exception {
    Options options = new OptionsBuilder()
        .include(MyBench.class.getSimpleName())
        .addProfiler(JprofProfiler.class, "socket=/run/jprof/daemon.sock")
        .build();
    new org.openjdk.jmh.runner.Runner(options).run();
  }
}
```

Options (semicolon or comma separated):

| Option | Default | Meaning |
|---|---|---|
| `agent` | `$JPROF_AGENT`, then `/usr/local/lib/jprof/libjprof_agent.so` | JVMTI agent injected into the forked JVM |
| `socket` | `$JPROF_SOCKET`, then `/run/jprof/daemon.sock` | daemon Unix socket |

System properties `-Djprof.agent` and `-Djprof.socket` are also honored.
(The agent `filter=` option is not used here: JMH's forked JVM main class is the
JMH runner, not the benchmark.)

## What it does

1. `addJVMOptions` returns `-XX:+PreserveFramePointer`,
   `-XX:+UnlockDiagnosticVMOptions`, `-XX:+DebugNonSafepoints` and
   `-agentpath:<agent>` (plus `=filter=<pkg>` when configured).
2. `beforeTrial` starts a capture thread. It waits for the JMH warmup phase
   estimated from `@Warmup` (count × time), locates the forked JVM among the
   runner's children, and opens `capture_window` over
   `java.net.UnixDomainSocketAddress`.
3. `afterTrial` sends the daemon `stop_capture` so the session ends with the
   measurement iterations, then attaches benchmark metadata with
   `annotate_session`:
   - benchmark name/mode/threads/forks,
   - all `@Param` name → value pairs,
   - the primary result score/unit/error/confidence/sample count,
   - secondary results,
   - actual warmup/measurement times from `BenchmarkResultMetaData`.

The metadata is stored under `session_metadata.jmh`; `list_sessions` returns it
as `benchmark`, and `diff_sessions.benchmark` compares scores and params with
the profiler deltas.

## Caveats

- JMH's external-profiler API has no per-iteration callback, so the warmup →
  measurement boundary is an estimate from `@Warmup`/`@Measurement`. The actual
  warmup and measurement times reported by JMH are attached to the session for
  audit.
- The daemon must be running with capture capabilities and share `/tmp` with
  the forked JVM (systemd uses `PrivateTmp=no`).
- The forked JVM is located by scanning the runner's direct children; if JMH is
  configured to run forks under a wrapper that re-parents them, the capture
  reports a concrete error instead of guessing a pid.
