/**
 * FalseSharingBench: deliberately bounce one cache line between two cores.
 *
 * Two worker threads update adjacent `volatile long` fields that live in the
 * same 64-byte cache line.  Every volatile store must publish the line, so the
 * two cores repeatedly invalidate each other's copy.  On bare-metal Intel/AMD
 * this is the canonical `perf c2c` false-sharing signature: local + remote
 * HITM on one cacheline, attributed to two different tids.
 *
 * Usage:
 *   javac FalseSharingBench.java
 *   java FalseSharingBench [seconds]
 *
 * The target must be sampled with `perf c2c record -p <pid>` (or
 * `jprof c2c --pid <pid> --duration N --db ...`) while it runs.
 */
public final class FalseSharingBench {
    private static final class SharedPair {
        // Object header is 12/16 bytes on HotSpot; a and b are adjacent 8-byte
        // fields and normally share one 64-byte cache line.
        volatile long a;
        volatile long b;
    }

    private static final class Worker extends Thread {
        private final SharedPair pair;
        private final boolean first;
        private volatile boolean running = true;
        private volatile long ops;

        Worker(String name, SharedPair pair, boolean first) {
            super(name);
            this.pair = pair;
            this.first = first;
        }

        @Override
        public void run() {
            long count = 0;
            while (running) {
                for (int i = 0; i < 1_000_000; i++) {
                    // Read-modify-write: perf c2c attributes HITM to loads, so
                    // a store-only loop would not demonstrate the bounce.
                    if (first) {
                        pair.a++;
                    } else {
                        pair.b++;
                    }
                    count++;
                }
                ops = count;
                Thread.onSpinWait();
            }
        }

        void stopWorker() {
            running = false;
        }

        long ops() {
            return ops;
        }
    }

    public static void main(String[] args) throws Exception {
        int seconds = args.length > 0 ? Integer.parseInt(args[0]) : 30;
        if (seconds <= 0) {
            System.err.println("seconds must be positive");
            System.exit(2);
        }

        SharedPair pair = new SharedPair();
        Worker left = new Worker("false-sharing-left", pair, true);
        Worker right = new Worker("false-sharing-right", pair, false);
        left.start();
        right.start();
        System.out.printf(
                "FalseSharingBench: pid=%d seconds=%d threads=%s,%s%n",
                ProcessHandle.current().pid(), seconds, left.getName(), right.getName());
        System.out.flush();

        long deadline = System.nanoTime() + seconds * 1_000_000_000L;
        while (System.nanoTime() < deadline) {
            Thread.sleep(1_000);
            System.out.printf(
                    "ops: left=%d right=%d%n", left.ops(), right.ops());
            System.out.flush();
        }

        left.stopWorker();
        right.stopWorker();
        left.join(5_000);
        right.join(5_000);
        System.out.printf(
                "FalseSharingBench: done left=%d right=%d%n", left.ops(), right.ops());
    }
}
