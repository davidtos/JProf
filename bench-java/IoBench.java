/*
 * IoBench: controllable-latency io_uring workload for the jprof Phase 3 gate.
 *
 * The target guest has a JDK but no liburing, so this class uses Java 25 FFM to
 * call the small committed native harness (bench-java/io_uring_bench.c, built
 * as libjprof_iobench.so).  The io_uring submissions therefore run on a real
 * Java thread inside this JVM: jprof's normal JVMTI agent + pid-based probes
 * work, and submission stacks can be symbolized with the Java/native
 * symbolizer.
 *
 * Examples:
 *   java -agentpath:/opt/jprof/libjprof_agent.so -cp /work IoBench \
 *        --file /work/io-test.bin --mode fast --duration 60
 *   java -agentpath:/opt/jprof/libjprof_agent.so -cp /work IoBench \
 *        --file /work/io-test.bin --mode slow --duration 60 \
 *        --size 1048576 --rate 200 --fsync-every 10
 *
 * The native side prints "READY ..." once the io_uring ring is set up; the
 * Phase 3 VM client waits for that line before starting a capture.
 */
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;

public final class IoBench {
    private static final String DEFAULT_LIB = "/opt/jprof/libjprof_iobench.so";

    public static void main(String[] args) throws Throwable {
        String lib = System.getProperty("jprof.iobench.lib", DEFAULT_LIB);
        String spec = String.join(" ", args);
        System.out.println("IOBENCH-LIB: " + lib);
        System.out.println("IOBENCH-ARGS: " + spec);

        try (Arena arena = Arena.ofConfined()) {
            SymbolLookup lookup = SymbolLookup.libraryLookup(lib, arena);
            MemorySegment symbol = lookup.find("jprof_iobench_run").orElseThrow(
                    () -> new IllegalStateException(
                            "jprof_iobench_run not found in " + lib));
            Linker linker = Linker.nativeLinker();
            MethodHandle run = linker.downcallHandle(symbol,
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
            MemorySegment specSegment = arena.allocateFrom(spec);
            int rc = (int) run.invokeExact(specSegment);
            System.out.println("IOBENCH-EXIT: " + rc);
            if (rc != 0) {
                System.exit(rc);
            }
        }
    }
}
