/**
 * Produces a real {@code jdk.VirtualThreadPinned} JFR event.
 *
 * <p>JDK 24+ no longer pins a virtual thread inside {@code synchronized}
 * (JEP 491), so this benchmark parks while a JNI frame is on the stack.  The
 * native {@code park} calls {@code LockSupport.park()} through JNI; the
 * virtual thread is therefore pinned by the native frame while holding the
 * monitor.
 *
 * <pre>
 * gcc -shared -fPIC -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/linux" \
 *     -o libpinningbench.so bench-java/pinning_bench.c
 * javac bench-java/PinningBench.java
 * java -Djava.library.path=. -cp bench-java PinningBench
 * </pre>
 */
public final class PinningBench {
    private static final Object LOCK = new Object();

    private static native void park();

    public static void main(String[] args) throws Exception {
        System.loadLibrary("pinningbench");
        Thread.sleep(2_500);
        Thread thread = Thread.ofVirtual().name("pinning-bench").start(() -> {
            synchronized (LOCK) {
                park();
            }
        });
        Thread.sleep(200);
        thread.interrupt();
        thread.join();
        System.out.println("pinning-done");
    }
}
