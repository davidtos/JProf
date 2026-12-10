# JFR fixtures

These are real `jfr print --json` outputs from the project JDK
(`.toolchain/jdk`, OpenJDK 25.0.5.1), not hand-written JSON.

## `jfr-execution-samples.json`

Produced by running a small busy-loop class (`ExecBench.chainA` /
`ExecBench.chainB` / `ExecBench.nested`) with the JDK's `profile.jfc`
settings, then:

```sh
jfr print --json --events jdk.ExecutionSample exec.jfr > exec-samples.json
```

The committed fixture is a subset of 12 of the 380 real events (events 0, 1,
2, 5, 10, 20, 40, 80, 120, 160, 240, 320) so the repository stays small.
The full JSON envelope, frame shape, class-name separators (`ExecBench` here;
`java/io/...` for JDK classes), `lineNumber`, `type` (`JIT compiled`,
`Interpreted`, `Inlined`, `Native`), `sampledThread`, `state` and
`stackTrace.truncated` fields are unchanged.

The parser's native/unknown-frame behavior is additionally covered by an
inline malformed-frame test in `src/jfr.rs`; that JSON is deliberately
synthetic and is not evidence of a real run.

## `jfr-gc-safepoint.json`, `jfr-method-timing.json`

Real JDK 25 outputs from the Phase 4 lock/allocation workload, as documented in
`SPEC.md` and the Phase 4 gate.
