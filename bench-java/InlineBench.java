import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;

/**
 * Phase 0 benchmark: a deep chain of tiny methods that C2 will inline, mixed
 * with periodic FileChannel I/O so both Java frames and kernel stack frames
 * show up in a profile.
 *
 * Run with:
 *   java -XX:+PreserveFramePointer -XX:+UnlockDiagnosticVMOptions \
 *        -XX:+DebugNonSafepoints -agentpath:.../libjprof_agent.so InlineBench 300
 *
 * Arguments: [duration_seconds] [scratch_dir]
 *   duration_seconds = 0 (default) runs until the process is killed.
 */
public final class InlineBench {
    private static volatile long sink;
    private static volatile long ioCounter;

    public static void main(String[] args) throws Exception {
        long durationSeconds = args.length > 0 ? Long.parseLong(args[0]) : 0L;
        Path scratch = Paths.get(args.length > 1 ? args[1] : System.getProperty("java.io.tmpdir"));
        Files.createDirectories(scratch);
        Path dataFile = Files.createTempFile(scratch, "jprof-inlinebench-", ".dat");

        ByteBuffer buffer = ByteBuffer.allocateDirect(4096);
        try (FileChannel channel = FileChannel.open(
                dataFile,
                StandardOpenOption.READ,
                StandardOpenOption.WRITE)) {
            long pid = ProcessHandle.current().pid();
            System.out.printf("InlineBench pid=%d file=%s duration_s=%s%n",
                    pid, dataFile, durationSeconds == 0 ? "until-killed" : durationSeconds);
            System.out.flush();

            final long end = durationSeconds > 0
                    ? System.nanoTime() + durationSeconds * 1_000_000_000L
                    : Long.MAX_VALUE;

            long iteration = 0;
            while (System.nanoTime() < end) {
                long acc = sink;
                for (int i = 0; i < 4096; i++) {
                    acc += chainA(i);
                }
                sink = acc;

                if ((iteration & 0x3f) == 0) {
                    // Real syscalls: pread64/pwrite64 + fsync, so native and
                    // kernel frames appear alongside the inlined Java frames.
                    buffer.clear();
                    buffer.putLong(0, iteration);
                    buffer.position(0);
                    buffer.limit(4096);
                    channel.write(buffer, (iteration & 0xff) * 4096L);

                    buffer.clear();
                    channel.read(buffer, (iteration & 0xff) * 4096L);

                    channel.force(false);
                    ioCounter = iteration;
                }
                iteration++;

                if (Thread.interrupted()) {
                    break;
                }
            }
            System.out.printf("InlineBench done iterations=%d io=%d sink=%d%n",
                    iteration, ioCounter, sink);
        } finally {
            Files.deleteIfExists(dataFile);
        }
    }

    // Deep chain of tiny methods: C2 inlines these, which is exactly what the
    // JVMTI PCStackInfo/InlineRecord capture must expand into [inlined] frames.
    static long chainA(long x) { return chainB(x + 1) + 1; }
    static long chainB(long x) { return chainC(x + 2) + 2; }
    static long chainC(long x) { return chainD(x + 3) + 3; }
    static long chainD(long x) { return chainE(x + 4) + 4; }
    static long chainE(long x) { return chainF(x + 5) + 5; }
    static long chainF(long x) { return chainG(x + 6) + 6; }
    static long chainG(long x) { return chainH(x + 7) + 7; }
    static long chainH(long x) { return chainI(x + 8) + 8; }
    static long chainI(long x) { return chainJ(x + 9) + 9; }
    static long chainJ(long x) {
        // Native work inside the deepest inlined callee: this creates a call
        // site/PcDesc whose inline scope is chainJ..chainA..main, so inline
        // attribution is visible in sampled stacks.
        if ((x & 1023) == 0) {
            sink += System.nanoTime();
        }
        return (x * 31) ^ (x >>> 3);
    }
}
