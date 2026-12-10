// Two-process IPC benchmark for the multi-PID / handoff-latency gate.
//
//   java -cp . IpcBench producer /work/ipc.fifo 10
//   java -cp . IpcBench consumer /work/ipc.fifo 10
//
// The producer writes (counter, payload) pairs to a FIFO; the consumer blocks
// in readLong() and then does a little CPU work so both processes contribute
// CPU samples.  The producer parks briefly between messages so it also has
// off-CPU time.  The blocking read is what produces the sched_wakeup ->
// sched_switch handoff the eBPF sampler measures.
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.concurrent.locks.LockSupport;

public final class IpcBench {
    private static final int CONSUMER_SPIN = 20_000;

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: IpcBench <producer|consumer> <fifo> <duration_sec>");
            System.exit(2);
        }
        String mode = args[0];
        String path = args[1];
        long durationNs = Long.parseLong(args[2]) * 1_000_000_000L;
        long deadline = System.nanoTime() + durationNs;
        if ("producer".equals(mode)) {
            runProducer(path, deadline);
        } else if ("consumer".equals(mode)) {
            runConsumer(path, deadline);
        } else {
            System.err.println("unknown mode: " + mode);
            System.exit(2);
        }
    }

    private static void runProducer(String path, long deadline) throws IOException {
        long messages = 0;
        long checksum = 0;
        try (DataOutputStream out =
                new DataOutputStream(new BufferedOutputStream(new FileOutputStream(path)))) {
            while (System.nanoTime() < deadline) {
                long payload = payloadFor(messages);
                out.writeLong(messages);
                out.writeLong(payload);
                out.flush();
                checksum ^= payload;
                messages++;
                // Yield the CPU so the producer also has off-CPU time and the
                // consumer gets a chance to block on the next read.
                LockSupport.parkNanos(20_000L);
            }
        } catch (IOException e) {
            // The consumer may exit a fraction before the producer; report the
            // real delivered count instead of failing the workload.
            System.err.println("IPC-BENCH-PRODUCER: stopped after " + messages + " messages: " + e);
        }
        System.out.println(
                "IPC-BENCH-PRODUCER: messages=" + messages + " checksum=" + checksum);
    }

    private static void runConsumer(String path, long deadline) throws IOException {
        long messages = 0;
        long checksum = 0;
        try (DataInputStream in =
                new DataInputStream(new BufferedInputStream(new FileInputStream(path)))) {
            while (System.nanoTime() < deadline) {
                long counter;
                long payload;
                try {
                    counter = in.readLong();
                    payload = in.readLong();
                } catch (EOFException eof) {
                    break;
                }
                // Burn a few cycles in Java so the consumer contributes CPU
                // samples too (it is mostly blocked in readLong()).
                long acc = payload ^ counter;
                for (int i = 0; i < CONSUMER_SPIN; i++) {
                    acc = acc * 31 + i;
                }
                checksum ^= acc;
                messages++;
            }
        } catch (IOException e) {
            System.err.println("IPC-BENCH-CONSUMER: stopped after " + messages + " messages: " + e);
        }
        System.out.println(
                "IPC-BENCH-CONSUMER: messages=" + messages + " checksum=" + checksum);
    }

    private static long payloadFor(long sequence) {
        return sequence * 0x9E3779B97F4A7C15L;
    }
}
