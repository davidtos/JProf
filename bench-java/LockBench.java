import java.util.ArrayList;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Phase 4 benchmark: multiple threads contend on a shared fair lock and a
 * monitor while allocating enough short-lived data to trigger Young/full GCs.
 *
 * Run with the Phase 1 JVMTI flags so Java stack symbolization also works:
 *
 *   java -Xmx256m -Xms256m -XX:+PreserveFramePointer \
 *        -XX:+UnlockDiagnosticVMOptions -XX:+DebugNonSafepoints \
 *        -agentpath:/path/to/libjprof_agent.so -cp /work LockBench 30 4
 *
 * Arguments: [duration_seconds=20] [worker_threads=4]
 *   duration_seconds = 0 runs until the process is killed.
 *
 * The fair ReentrantLock forces waiters through LockSupport.park()/futex, and
 * the synchronized block exercises inflated monitors.  A dedicated GC thread
 * calls System.gc() every ~700 ms so a bounded window always contains real
 * jdk.GCPhasePause and safepoint events for the JFR sidecar.
 */
public final class LockBench {
    private static final ReentrantLock LOCK = new ReentrantLock(true);
    private static final Object MONITOR = new Object();

    private static volatile long sink;
    private static volatile boolean stop;

    public static void main(String[] args) throws Exception {
        long durationSeconds = args.length > 0 ? Long.parseLong(args[0]) : 20L;
        int workerCount = args.length > 1 ? Integer.parseInt(args[1]) : 4;
        if (workerCount < 2 || workerCount > 64) {
            throw new IllegalArgumentException("worker_threads must be 2..=64");
        }

        System.out.printf(
                "LockBench pid=%d duration_s=%s threads=%d%n",
                ProcessHandle.current().pid(),
                durationSeconds == 0 ? "until-killed" : Long.toString(durationSeconds),
                workerCount);
        System.out.flush();

        Thread[] workers = new Thread[workerCount];
        for (int i = 0; i < workerCount; i++) {
            final int id = i;
            workers[i] = new Thread(() -> worker(id), "LockBench-worker-" + i);
            workers[i].start();
        }
        Thread gcThread = new Thread(LockBench::gcLoop, "LockBench-gc");
        gcThread.start();

        final long end = durationSeconds > 0
                ? System.nanoTime() + durationSeconds * 1_000_000_000L
                : Long.MAX_VALUE;
        while (System.nanoTime() < end) {
            Thread.sleep(50L);
        }
        stop = true;
        for (Thread worker : workers) {
            worker.join(5_000L);
        }
        gcThread.join(5_000L);
        System.out.printf("LockBench done sink=%d%n", sink);
        System.out.flush();
    }

    private static void worker(int id) {
        ArrayList<byte[]> bag = new ArrayList<>();
        long local = id;
        int iteration = 0;
        while (!stop) {
            LOCK.lock();
            try {
                local += criticalSection(iteration);
                bag.add(new byte[16 * 1024]);
                if ((iteration & 31) == 0) {
                    // Drop most references; the GC thread also forces pauses.
                    bag.clear();
                }
            } finally {
                LOCK.unlock();
            }

            synchronized (MONITOR) {
                local += 7;
                if ((iteration & 7) == 0) {
                    bag.add(new byte[8 * 1024]);
                }
            }

            if (bag.size() > 128) {
                bag.clear();
            }
            iteration++;
        }
        sink += local;
        bag.clear();
    }

    /**
     * Small allocation + arithmetic body executed while the shared lock is
     * held.  Kept separate so `--jfr-method LockBench::criticalSection`
     * produces JEP 520 timing entries.
     */
    static long criticalSection(int iteration) {
        long value = iteration * 31L;
        for (int i = 0; i < 20_000; i++) {
            value += (i * 17L) ^ (value >>> 3);
        }
        if ((iteration & 3) == 0) {
            sink ^= value;
        }
        return value;
    }

    private static void gcLoop() {
        ArrayList<byte[]> garbage = new ArrayList<>();
        while (!stop) {
            for (int i = 0; i < 256; i++) {
                garbage.add(new byte[64 * 1024]);
            }
            garbage.clear();
            System.gc();
            try {
                Thread.sleep(700L);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }
}
