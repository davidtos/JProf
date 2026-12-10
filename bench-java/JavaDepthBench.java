import java.util.concurrent.atomic.AtomicLong;

/**
 * Small workload for the Java-depth JFR channels:
 *
 * <ul>
 *   <li>{@code jdk.ObjectAllocationSample} from a byte[] allocation loop;</li>
 *   <li>{@code jdk.JavaMonitorEnter} from two threads contending on one
 *       monitor with a 25 ms critical section.</li>
 * </ul>
 *
 * It intentionally sleeps before doing work so a JFR recording can start
 * first.  Pinning is exercised separately by {@link PinningBench}, because
 * JDK 24+ no longer pins a virtual thread inside {@code synchronized}.
 */
public final class JavaDepthBench {
    private static final Object LOCK = new Object();
    private static final AtomicLong SINK = new AtomicLong();

    private static void allocate(int iterations, int bytes) {
        for (int i = 0; i < iterations; i++) {
            byte[] value = new byte[bytes];
            SINK.addAndGet(value.length);
        }
    }

    private static void contend(int rounds, long holdMillis) throws Exception {
        Thread holder = new Thread(() -> {
            for (int i = 0; i < rounds; i++) {
                synchronized (LOCK) {
                    SINK.incrementAndGet();
                    try {
                        Thread.sleep(holdMillis);
                    } catch (InterruptedException e) {
                        return;
                    }
                }
            }
        }, "java-depth-lock-holder");
        Thread waiter = new Thread(() -> {
            for (int i = 0; i < rounds; i++) {
                synchronized (LOCK) {
                    SINK.incrementAndGet();
                }
            }
        }, "java-depth-lock-waiter");
        holder.start();
        waiter.start();
        holder.join();
        waiter.join();
    }

    public static void main(String[] args) throws Exception {
        int allocations = args.length > 0 ? Integer.parseInt(args[0]) : 300_000;
        int bytes = args.length > 1 ? Integer.parseInt(args[1]) : 16 * 1024;
        int rounds = args.length > 2 ? Integer.parseInt(args[2]) : 8;
        long holdMillis = args.length > 3 ? Long.parseLong(args[3]) : 25;

        // Give `jcmd JFR.start` time to return before the interesting phase.
        Thread.sleep(2_500);
        allocate(allocations, bytes);
        contend(rounds, holdMillis);
        System.out.println("java-depth-done sink=" + SINK.get());
    }
}
