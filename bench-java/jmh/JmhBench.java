package bench;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.CompilerControl;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Group;
import org.openjdk.jmh.annotations.GroupThreads;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.Threads;
import org.openjdk.jmh.annotations.Warmup;

/**
 * Small JMH benchmark with deliberate performance imperfections.
 *
 * <p>Run one workload at a time so the profiler records a single, unambiguous
 * phenomenon (the guest gate passes a benchmark regex):
 *
 * <pre>
 * java -cp jmh-bench.jar:jmh-core.jar:jopt-simple.jar:commons-math3.jar \
 *      org.openjdk.jmh.Main 'bench\.JmhBench\.falseSharing.*' -f 0 -wi 2 -i 6 -w 1s -r 1s
 * </pre>
 *
 * <ul>
 *   <li>{@link #baseline} &mdash; arithmetic only, no shared state, no allocation.</li>
 *   <li>{@code falseSharingA/B} &mdash; JMH group of two threads; each thread
 *       repeatedly stores to one of two adjacent {@code volatile long}s declared
 *       in the same shared state object, so both cores write the same 64-byte
 *       cache line and the line ping-pongs.</li>
 *   <li>{@link #lockContention} &mdash; four threads serialize on one fair
 *       {@link ReentrantLock}; the losers park in the kernel futex.</li>
 *   <li>{@link #allocation} &mdash; allocates an 8 KiB {@code byte[]} plus an
 *       object graph per operation and publishes it through a volatile sink,
 *       producing young-generation GC pressure.</li>
 * </ul>
 *
 * <p>{@code @Fork(0)} keeps the benchmark JVM as the profiled target PID; the
 * guest harness passes the JVMTI agent and the profiling flags explicitly.
 * {@code @CompilerControl(DONT_INLINE)} keeps the user benchmark frame visible
 * in CPU stacks instead of being folded into JMH's generated test method.
 */
@BenchmarkMode(Mode.Throughput)
@OutputTimeUnit(TimeUnit.SECONDS)
@Warmup(iterations = 2, time = 1)
@Measurement(iterations = 6, time = 1)
@Fork(0)
public class JmhBench {

    // ------------------------------------------------------------------
    // baseline: plain arithmetic, thread-local state.
    // ------------------------------------------------------------------

    @State(Scope.Thread)
    public static class BaselineState {
        long seed = 0x9E3779B97F4A7C15L;

        @Setup
        public void setup() {
            seed = 0x9E3779B97F4A7C15L;
        }
    }

    @Benchmark
    @Threads(2)
    @CompilerControl(CompilerControl.Mode.DONT_INLINE)
    public long baseline(BaselineState state) {
        long x = state.seed;
        for (int i = 0; i < 1024; i++) {
            x = x * 6364136223846793005L + 1442695040888963407L;
            x ^= x >>> 33;
        }
        state.seed = x;
        return x;
    }

    // ------------------------------------------------------------------
    // false sharing: two volatile longs in one state, written by two
    // group threads.  HotSpot lays the two 8-byte fields out adjacently
    // (object header is 12 bytes, the first long is 8-byte aligned at
    // offset 16, the second at 24), so both live on the same cache line.
    // ------------------------------------------------------------------

    @State(Scope.Group)
    public static class FalseSharingState {
        // Adjacent volatile longs: offsets 16 and 24, same 64-byte line.
        volatile long a;
        volatile long b;
    }

    @Benchmark
    @Group("falseSharing")
    @GroupThreads(1)
    @CompilerControl(CompilerControl.Mode.DONT_INLINE)
    public void falseSharingA(FalseSharingState state) {
        long x = state.a;
        for (int i = 0; i < 512; i++) {
            x = x * 2862933555777941757L + 3037000493L;
            state.a = x; // volatile store -> cache-line ownership transfer
        }
    }

    @Benchmark
    @Group("falseSharing")
    @GroupThreads(1)
    @CompilerControl(CompilerControl.Mode.DONT_INLINE)
    public void falseSharingB(FalseSharingState state) {
        long x = state.b;
        for (int i = 0; i < 512; i++) {
            x = x * 3202034522624059733L + 1L;
            state.b = x; // same cache line as a
        }
    }

    // ------------------------------------------------------------------
    // lock contention: four threads, one fair ReentrantLock.
    // ------------------------------------------------------------------

    @State(Scope.Benchmark)
    public static class LockState {
        final ReentrantLock lock = new ReentrantLock(true);
        long counter;
    }

    @Benchmark
    @Threads(4)
    @CompilerControl(CompilerControl.Mode.DONT_INLINE)
    public long lockContention(LockState state) {
        state.lock.lock();
        try {
            long c = state.counter;
            for (int i = 0; i < 128; i++) {
                c += i * 31L;
            }
            state.counter = c;
            return c;
        } finally {
            state.lock.unlock();
        }
    }

    // ------------------------------------------------------------------
    // allocation: 8 KiB byte[] + object graph per op, kept alive by a
    // volatile sink so escape analysis cannot remove it.
    // ------------------------------------------------------------------

    @State(Scope.Benchmark)
    public static class AllocationState {
        volatile Object sink;
        int sequence;
    }

    @Benchmark
    @Threads(2)
    @CompilerControl(CompilerControl.Mode.DONT_INLINE)
    public void allocation(AllocationState state) {
        int seq = ++state.sequence;
        byte[] bytes = new byte[8192];
        bytes[0] = (byte) seq;
        bytes[bytes.length - 1] = (byte) (seq >>> 8);
        Object holder = new Object();
        state.sink = new Object[] {bytes, holder, seq};
    }
}
