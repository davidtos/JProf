import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Path;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Workload driver for the VM profiling harness.  The first argument selects a
 * mode, the optional second argument is the run duration in seconds (0 keeps
 * the process alive until it is terminated).
 */
public final class BlindApp {
    private static final Object IO_LOCK = new Object();
    private static final Object FILE_LOCK = new Object();
    private static final ReentrantLock QUEUE_LOCK = new ReentrantLock(true);
    private static final Long[] BOX = new Long[8192];
    private static final Op[] OPS = {
        new AddOp(), new XorOp(), new RotateOp(), new MixOp(),
        new MulOp(), new ShiftOp(), new FoldOp(), new SwapOp()
    };

    private static volatile boolean running = true;
    private static volatile long sink;
    private static volatile byte[] lastBuffer;
    private static volatile String lastText;

    public static void main(String[] args) throws Exception {
        String mode = args.length > 0 ? args[0] : "part1";
        long seconds = args.length > 1 ? Long.parseLong(args[1]) : 60L;
        System.out.printf("BlindApp mode=%s pid=%d duration_s=%d%n",
                mode, ProcessHandle.current().pid(), seconds);
        System.out.flush();

        switch (mode) {
            case "part1" -> part1();
            case "part2" -> part2();
            case "part3" -> part3();
            case "part4" -> part4();
            case "part5" -> part5();
            case "part6" -> part6();
            default -> {
                System.out.printf("unknown mode %s%n", mode);
                System.out.flush();
                return;
            }
        }

        long end = seconds > 0
                ? System.nanoTime() + seconds * 1_000_000_000L
                : Long.MAX_VALUE;
        while (running && System.nanoTime() < end) {
            Thread.sleep(100L);
        }
        running = false;
        Thread.sleep(300L);
        System.out.printf("BlindApp done mode=%s sink=%d%n", mode, sink);
        System.out.flush();
    }

    private static Thread start(String name, Runnable body) {
        Thread thread = new Thread(body, name);
        thread.setDaemon(true);
        thread.start();
        return thread;
    }

    private static void ready(String mode) {
        System.out.printf("READY mode=%s pid=%d threads=%d%n",
                mode, ProcessHandle.current().pid(), Thread.activeCount());
        System.out.flush();
    }

    private static void part1() throws Exception {
        Path writePath = Path.of("/tmp/blind-file-1.bin");
        FileOutputStream out = new FileOutputStream(writePath.toFile());
        Runnable writer = () -> {
            byte[] one = new byte[1];
            long n = 0;
            while (running) {
                one[0] = (byte) n;
                synchronized (IO_LOCK) {
                    try {
                        out.write(one, 0, 1);
                        out.getFD().sync();
                    } catch (IOException failure) {
                        return;
                    }
                }
                sink += n++;
            }
        };
        start("BlindApp-file-a", writer);
        start("BlindApp-file-b", writer);

        Path readPath = Path.of("/tmp/blind-file-2.bin");
        try (FileOutputStream setup = new FileOutputStream(readPath.toFile())) {
            byte[] block = new byte[4096];
            for (int i = 0; i < block.length; i++) {
                block[i] = (byte) (i * 31);
            }
            for (int i = 0; i < 64; i++) {
                setup.write(block);
            }
        }
        Runnable reader = () -> {
            try (RandomAccessFile file = new RandomAccessFile(readPath.toFile(), "rw")) {
                byte[] one = new byte[1];
                long n = 0;
                while (running) {
                    long position = ((n * 0x9E3779B97F4A7C15L) >>> 20) % (256L * 1024L);
                    synchronized (FILE_LOCK) {
                        file.seek(position);
                        file.readFully(one);
                        one[0] ^= (byte) n;
                        file.seek(position);
                        file.write(one);
                    }
                    sink += one[0] + n++;
                }
            } catch (IOException failure) {
            }
        };
        start("BlindApp-read-a", reader);
        start("BlindApp-read-b", reader);
        ready("part1");
    }

    private static void part2() throws Exception {
        InetAddress loopback = InetAddress.getByName("127.0.0.1");
        ServerSocket listener = new ServerSocket(0, 32, loopback);
        int port = listener.getLocalPort();
        start("BlindApp-net-server", () -> {
            while (running) {
                try (Socket socket = listener.accept()) {
                    socket.setTcpNoDelay(true);
                    InputStream in = socket.getInputStream();
                    OutputStream out = socket.getOutputStream();
                    byte[] one = new byte[1];
                    while (running) {
                        int n = in.read(one);
                        if (n < 0) {
                            break;
                        }
                        out.write(one, 0, 1);
                        out.flush();
                    }
                } catch (IOException failure) {
                    if (!running) {
                        return;
                    }
                }
            }
        });
        start("BlindApp-net-client", () -> {
            byte[] one = new byte[1];
            while (running) {
                try (Socket socket = new Socket()) {
                    socket.connect(new InetSocketAddress(loopback, port), 1000);
                    socket.setTcpNoDelay(true);
                    InputStream in = socket.getInputStream();
                    OutputStream out = socket.getOutputStream();
                    for (long i = 0; running && i < 1_000_000L; i++) {
                        one[0] = (byte) (i * 31);
                        out.write(one, 0, 1);
                        out.flush();
                        int n = in.read(one);
                        if (n < 0) {
                            break;
                        }
                        sink += one[0];
                    }
                } catch (IOException failure) {
                    if (!running) {
                        return;
                    }
                }
            }
        });
        ready("part2");
    }

    private static void part3() {
        start("BlindApp-method", () -> {
            long acc = 0;
            for (long i = 0; running; i++) {
                acc += process(i);
                if ((i & 0xFFFFL) == 0) {
                    sink += acc;
                    acc = 0;
                }
            }
        });
        start("BlindApp-dispatch", () -> {
            long acc = 0;
            for (long i = 0; running; i++) {
                Op op = OPS[(int) ((i * 0x9E3779B97F4A7C15L) >>> 60) & 7];
                acc += dispatch(op, i);
                if ((i & 0xFFFFL) == 0) {
                    sink += acc;
                    acc = 0;
                }
            }
        });
        ready("part3");
    }

    private static long process(long x) {
        long v = x + 0x9E3779B97F4A7C15L;
        switch ((int) (x & 63L)) {
            case 0 -> { v += 0x11L; v ^= v >>> 7; v += 0x21L; }
            case 1 -> { v -= 0x13L; v ^= v << 5; v -= 0x23L; }
            case 2 -> { v *= 0x17L; v += v >>> 11; v ^= 0x25L; }
            case 3 -> { v += 0x19L; v -= v << 3; v *= 0x27L; }
            case 4 -> { v ^= 0x1DL; v += v >>> 13; v -= 0x29L; }
            case 5 -> { v -= 0x1FL; v *= 0x2BL; v ^= v >>> 17; }
            case 6 -> { v += 0x2DL; v ^= v << 9; v += 0x2FL; }
            case 7 -> { v *= 0x31L; v -= v >>> 19; v ^= 0x33L; }
            case 8 -> { v += 0x35L; v ^= v >>> 23; v -= 0x37L; }
            case 9 -> { v -= 0x39L; v += v << 7; v *= 0x3BL; }
            case 10 -> { v ^= 0x3DL; v -= v >>> 5; v += 0x3FL; }
            case 11 -> { v += 0x41L; v *= 0x43L; v ^= v << 11; }
            case 12 -> { v -= 0x45L; v ^= v >>> 29; v *= 0x47L; }
            case 13 -> { v *= 0x49L; v += v << 13; v -= 0x4BL; }
            case 14 -> { v ^= 0x4DL; v += v >>> 3; v += 0x4FL; }
            case 15 -> { v += 0x51L; v -= v << 15; v ^= 0x53L; }
            case 16 -> { v -= 0x55L; v *= 0x57L; v += v >>> 21; }
            case 17 -> { v ^= 0x59L; v += v << 17; v -= 0x5BL; }
            case 18 -> { v += 0x5DL; v ^= v >>> 25; v *= 0x5FL; }
            case 19 -> { v *= 0x61L; v -= v << 19; v += 0x63L; }
            case 20 -> { v -= 0x65L; v += v >>> 9; v ^= 0x67L; }
            case 21 -> { v ^= 0x69L; v *= 0x6BL; v += v << 21; }
            case 22 -> { v += 0x6DL; v -= v >>> 27; v -= 0x6FL; }
            case 23 -> { v *= 0x71L; v ^= v << 23; v += 0x73L; }
            case 24 -> { v -= 0x75L; v += v >>> 15; v *= 0x77L; }
            case 25 -> { v ^= 0x79L; v -= v << 25; v += 0x7BL; }
            case 26 -> { v += 0x7DL; v *= 0x7FL; v ^= v >>> 31; }
            case 27 -> { v *= 0x81L; v += v << 27; v -= 0x83L; }
            case 28 -> { v -= 0x85L; v ^= v >>> 11; v += 0x87L; }
            case 29 -> { v ^= 0x89L; v += v << 29; v *= 0x8BL; }
            case 30 -> { v += 0x8DL; v -= v >>> 17; v += 0x8FL; }
            case 31 -> { v *= 0x91L; v ^= v << 31; v -= 0x93L; }
            case 32 -> { v += 0x95L; v += v >>> 7; v ^= 0x97L; }
            case 33 -> { v -= 0x99L; v *= 0x9BL; v += v << 5; }
            case 34 -> { v ^= 0x9DL; v -= v >>> 13; v *= 0x9FL; }
            case 35 -> { v += 0xA1L; v ^= v << 9; v -= 0xA3L; }
            case 36 -> { v *= 0xA5L; v += v >>> 19; v ^= 0xA7L; }
            case 37 -> { v -= 0xA9L; v ^= v << 11; v += 0xABL; }
            case 38 -> { v ^= 0xADL; v += v >>> 23; v *= 0xAFL; }
            case 39 -> { v += 0xB1L; v -= v << 13; v ^= 0xB3L; }
            case 40 -> { v *= 0xB5L; v ^= v >>> 29; v += 0xB7L; }
            case 41 -> { v -= 0xB9L; v += v << 15; v *= 0xBBL; }
            case 42 -> { v ^= 0xBDL; v -= v >>> 3; v += 0xBFL; }
            case 43 -> { v += 0xC1L; v *= 0xC3L; v ^= v << 17; }
            case 44 -> { v *= 0xC5L; v += v >>> 21; v -= 0xC7L; }
            case 45 -> { v -= 0xC9L; v ^= v << 19; v += 0xCBL; }
            case 46 -> { v ^= 0xCDL; v += v >>> 25; v *= 0xCFL; }
            case 47 -> { v += 0xD1L; v -= v << 21; v ^= 0xD3L; }
            case 48 -> { v *= 0xD5L; v ^= v >>> 9; v += 0xD7L; }
            case 49 -> { v -= 0xD9L; v += v << 23; v *= 0xDBL; }
            case 50 -> { v ^= 0xDDL; v -= v >>> 27; v += 0xDFL; }
            case 51 -> { v += 0xE1L; v *= 0xE3L; v ^= v << 25; }
            case 52 -> { v *= 0xE5L; v += v >>> 15; v -= 0xE7L; }
            case 53 -> { v -= 0xE9L; v ^= v << 27; v += 0xEBL; }
            case 54 -> { v ^= 0xEDL; v += v >>> 31; v *= 0xEFL; }
            case 55 -> { v += 0xF1L; v -= v << 29; v ^= 0xF3L; }
            case 56 -> { v *= 0xF5L; v ^= v >>> 11; v += 0xF7L; }
            case 57 -> { v -= 0xF9L; v += v << 31; v *= 0xFBL; }
            case 58 -> { v ^= 0xFDL; v -= v >>> 17; v += 0xFFL; }
            case 59 -> { v += 0x101L; v *= 0x103L; v ^= v << 7; }
            case 60 -> { v *= 0x105L; v += v >>> 5; v -= 0x107L; }
            case 61 -> { v -= 0x109L; v ^= v << 3; v += 0x10BL; }
            case 62 -> { v ^= 0x10DL; v += v >>> 19; v *= 0x10FL; }
            default -> { v += 0x111L; v -= v << 9; v ^= 0x113L; }
        }
        for (int i = 0; i < 6; i++) {
            v ^= v >>> 29;
            v += 0xBF58476D1CE4E5B9L;
            if ((v & 3L) == 0L) {
                v ^= i * 0x94D049BB133111EBL;
            } else if ((v & 3L) == 1L) {
                v += i * 0x2545F4914F6CDD1DL;
            } else {
                v -= i * 0x9E3779B97F4A7C15L;
            }
        }
        return v;
    }

    private interface Op {
        long apply(long value);
    }

    private static final class AddOp implements Op {
        public long apply(long value) {
            long v = value + 0x9E3779B97F4A7C15L;
            for (int i = 0; i < 4; i++) {
                v += (v >>> 7) + i * 0x11L;
            }
            return v;
        }
    }

    private static final class XorOp implements Op {
        public long apply(long value) {
            long v = value ^ 0xBF58476D1CE4E5B9L;
            for (int i = 0; i < 4; i++) {
                v ^= (v << 9) + i * 0x13L;
            }
            return v;
        }
    }

    private static final class RotateOp implements Op {
        public long apply(long value) {
            long v = Long.rotateLeft(value, 13);
            for (int i = 0; i < 4; i++) {
                v = Long.rotateLeft(v + i * 0x17L, 7);
            }
            return v;
        }
    }

    private static final class MixOp implements Op {
        public long apply(long value) {
            long v = value * 0x94D049BB133111EBL;
            for (int i = 0; i < 4; i++) {
                v = (v ^ (v >>> 31)) + i * 0x1DL;
            }
            return v;
        }
    }

    private static final class MulOp implements Op {
        public long apply(long value) {
            long v = value * 0x2545F4914F6CDD1DL + 0x21L;
            for (int i = 0; i < 4; i++) {
                v *= (i + 1) * 0x1FL;
                v ^= v >>> 17;
            }
            return v;
        }
    }

    private static final class ShiftOp implements Op {
        public long apply(long value) {
            long v = value - 0x9E3779B97F4A7C15L;
            for (int i = 0; i < 4; i++) {
                v += (v << 11) ^ (i * 0x25L);
            }
            return v;
        }
    }

    private static final class FoldOp implements Op {
        public long apply(long value) {
            long v = value + 0xBF58476D1CE4E5B9L;
            for (int i = 0; i < 4; i++) {
                v = (v ^ (v >>> 23)) - i * 0x29L;
            }
            return v;
        }
    }

    private static final class SwapOp implements Op {
        public long apply(long value) {
            long v = Long.reverseBytes(value);
            for (int i = 0; i < 4; i++) {
                v = Long.reverse(v + i * 0x2DL);
            }
            return v;
        }
    }

    private static long dispatch(Op op, long value) {
        return op.apply(value);
    }

    private static final class Slots {
        volatile long slot0;
        volatile long slot1;
        volatile long slot2;
        volatile long slot3;
        volatile long slot4;
        volatile long slot5;
        volatile long slot6;
        volatile long slot7;

        void put(int index, long value) {
            switch (index) {
                case 0 -> slot0 = value;
                case 1 -> slot1 = value;
                case 2 -> slot2 = value;
                case 3 -> slot3 = value;
                case 4 -> slot4 = value;
                case 5 -> slot5 = value;
                case 6 -> slot6 = value;
                default -> slot7 = value;
            }
        }
    }

    private static void part4() {
        start("BlindApp-box", () -> {
            long i = 0;
            long acc = 0;
            while (running) {
                for (int k = 0; k < 100_000 && running; k++) {
                    BOX[(int) (i & (BOX.length - 1))] = Long.valueOf(i);
                    acc += i & 0xFFL;
                    i++;
                }
                sink += acc + Long.valueOf(i);
                acc = 0;
            }
        });
        Slots slots = new Slots();
        for (int t = 0; t < 4; t++) {
            final int id = t;
            start("BlindApp-slot-" + id, () -> {
                long n = id;
                while (running) {
                    for (int k = 0; k < 1_000_000 && running; k++) {
                        n += (k ^ id) * 31L;
                    }
                    slots.put(id, n);
                }
            });
        }
        ready("part4");
    }

    private static long critical(long value) {
        long v = value;
        for (int i = 0; i < 2048; i++) {
            v += (i * 17L) ^ (v >>> 3);
        }
        return v;
    }

    private static void part5() {
        for (int t = 0; t < 6; t++) {
            final int id = t;
            start("BlindApp-lock-" + id, () -> {
                long n = id;
                while (running) {
                    QUEUE_LOCK.lock();
                    try {
                        n += critical(n);
                    } finally {
                        QUEUE_LOCK.unlock();
                    }
                }
            });
        }
        ready("part5");
    }

    private static void part6() {
        for (int t = 0; t < 2; t++) {
            final int id = t;
            start("BlindApp-alloc-" + id, () -> {
                long n = id;
                while (running) {
                    byte[] block = new byte[6 * 1024 * 1024];
                    for (int i = 0; i < block.length; i += 1024) {
                        block[i] = (byte) (i * 31);
                    }
                    StringBuilder text = new StringBuilder(1024);
                    for (int i = 0; i < 256; i++) {
                        text.append(Integer.toHexString(i)).append('-');
                    }
                    lastBuffer = block;
                    lastText = text.toString();
                    sink += block[(int) (n++ & 1023L)] + lastText.length();
                }
            });
        }
        ready("part6");
    }

    private BlindApp() {
    }
}
