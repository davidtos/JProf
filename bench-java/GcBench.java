// Allocation/GC pressure used by the custom-probe USDT gate.
public class GcBench {
    public static void main(String[] args) throws Exception {
        long seconds = args.length > 0 ? Long.parseLong(args[0]) : 20;
        long end = System.nanoTime() + seconds * 1_000_000_000L;
        long sink = 0;
        while (System.nanoTime() < end) {
            byte[] block = new byte[256 * 1024];
            sink += block.length;
            if ((sink & 0x1fffff) == 0) {
                System.gc();
            }
        }
        System.out.println("GcBench allocations=" + (sink / (256 * 1024)));
    }
}
