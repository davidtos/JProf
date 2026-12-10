package bench;

/**
 * Wrapper around {@code org.openjdk.jmh.Main} that keeps the JVM (and therefore
 * the profiled PID) alive after JMH has finished and written its result file.
 *
 * <p>Under QEMU TCG the optional JFR sidecar is expensive: each {@code jcmd} /
 * {@code jfr} helper is a full JVM launch, so {@code capture_window} can spend
 * tens of seconds in JFR startup after the 5 s BPF window was requested.  The
 * guest harness waits for JMH's CSV result and then kills this process, so the
 * target is guaranteed to exist for the complete capture without having to
 * guess a larger iteration count.
 */
public final class JmhKeepAlive {

    private JmhKeepAlive() {}

    public static void main(String[] args) throws Exception {
        try {
            org.openjdk.jmh.Main.main(args);
        } finally {
            System.out.println("JMH-KEEPALIVE: benchmark finished; holding PID for the profiler");
            System.out.flush();
            // Long enough for JFR teardown/diff work in the guest; the harness
            // kills this process as soon as it has collected the results.
            Thread.sleep(300_000L);
        }
    }
}
