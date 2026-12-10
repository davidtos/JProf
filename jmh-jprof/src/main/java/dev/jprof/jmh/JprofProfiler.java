package dev.jprof.jmh;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.Channels;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.openjdk.jmh.infra.BenchmarkParams;
import org.openjdk.jmh.infra.IterationParams;
import org.openjdk.jmh.profile.ExternalProfiler;
import org.openjdk.jmh.results.BenchmarkResult;
import org.openjdk.jmh.results.BenchmarkResultMetaData;
import org.openjdk.jmh.results.Result;
import org.openjdk.jmh.runner.options.TimeValue;

/**
 * JMH {@link ExternalProfiler} bridge for jprof.
 *
 * <p>The profiler is instantiated in the JMH runner JVM.  It injects the
 * JVMTI agent into the forked benchmark JVM through {@link #addJVMOptions},
 * then around each trial it talks to the jprof daemon over its Unix socket:
 *
 * <ol>
 *   <li>{@link #beforeTrial} starts a capture thread that waits for the JMH
 *       warmup phase (estimated from {@link BenchmarkParams#getWarmup()}), then
 *       locates the forked JVM and sends {@code capture_window}.</li>
 *   <li>{@link #afterTrial} sends {@code stop_capture} so the measurement
 *       window ends with the measurement iterations, then attaches the
 *       benchmark {@code @Param} values and final scores to the session with
 *       {@code annotate_session}.</li>
 * </ol>
 *
 * Configure it either with {@code new JprofProfiler()} plus system properties
 * ({@code -Djprof.agent=... -Djprof.socket=...}) or with one option string:
 * {@code new JprofProfiler("agent=/path/libjprof_agent.so;socket=/run/jprof/daemon.sock")}.
 */
public final class JprofProfiler implements ExternalProfiler {

  public static final String DEFAULT_AGENT = "/usr/local/lib/jprof/libjprof_agent.so";
  public static final String DEFAULT_SOCKET = "/run/jprof/daemon.sock";

  private static final Pattern SESSION_ID = Pattern.compile("\"session_id\"\\s*:\\s*\"([^\"]+)\"");
  private static final Pattern PARTIAL_SESSION = Pattern.compile("partial session ([0-9a-fA-F-]{8,})");

  private final String agentPath;
  private final String socketPath;

  private volatile Thread captureThread;
  private volatile JsonRpcClient captureClient;
  private volatile String sessionId;
  private volatile String captureError;
  private volatile boolean stopRequested;
  private volatile long plannedWarmupMs;
  private volatile long plannedMeasurementMs;
  private volatile CountDownLatch captureStarted = new CountDownLatch(1);

  public JprofProfiler() {
    this("");
  }

  public JprofProfiler(String options) {
    Map<String, String> opts = parseOptions(options == null ? "" : options);
    this.agentPath = firstNonEmpty(
        opts.get("agent"),
        System.getProperty("jprof.agent"),
        System.getenv("JPROF_AGENT"),
        DEFAULT_AGENT);
    this.socketPath = firstNonEmpty(
        opts.get("socket"),
        System.getProperty("jprof.socket"),
        System.getenv("JPROF_SOCKET"),
        DEFAULT_SOCKET);
  }

  @Override
  public Collection<String> addJVMOptions(BenchmarkParams params) {
    File agent = new File(agentPath);
    if (!agent.isFile()) {
      throw new IllegalStateException(
          "jprof JVMTI agent not found at " + agentPath
              + "; install it, pass agent=<path> to the profiler, or set -Djprof.agent");
    }
    List<String> options = new ArrayList<>();
    options.add("-XX:+PreserveFramePointer");
    options.add("-XX:+UnlockDiagnosticVMOptions");
    options.add("-XX:+DebugNonSafepoints");
    options.add("-agentpath:" + agentPath);
    return options;
  }

  @Override
  public Collection<String> addJVMInvokeOptions(BenchmarkParams params) {
    return Collections.emptyList();
  }

  @Override
  public void beforeTrial(BenchmarkParams params) {
    plannedWarmupMs = estimateMillis(params.getWarmup());
    plannedMeasurementMs = Math.max(1_000L, estimateMillis(params.getMeasurement()));
    sessionId = null;
    captureError = null;
    stopRequested = false;
    CountDownLatch started = new CountDownLatch(1);
    captureStarted = started;
    Thread thread = new Thread(
        () -> runCapture(params, plannedWarmupMs, plannedMeasurementMs, started),
        "jprof-jmh-capture");
    thread.setDaemon(true);
    captureThread = thread;
    thread.start();
  }

  @Override
  public Collection<? extends Result> afterTrial(
      BenchmarkResult results, long pid, File stdOut, File stdErr) {
    stopRequested = true;
    Thread thread = captureThread;
    if (thread != null) {
      stopCapture(thread);
    }
    attachBenchmarkMetadata(results, pid);
    return Collections.emptyList();
  }

  private void stopCapture(Thread thread) {
    try {
      // The capture thread counts this down after connecting, just before it
      // sends capture_window.  Waiting bounds the race with a late start.
      if (!captureStarted.await(5, TimeUnit.SECONDS)) {
        // The warmup estimate outlived the actual trial; stop the sleeper so
        // afterTrial does not block the JMH runner.
        thread.interrupt();
        thread.join(2_000);
        return;
      }
      for (int attempt = 0; attempt < 100 && thread.isAlive(); attempt++) {
        try (JsonRpcClient client = new JsonRpcClient(socketPath)) {
          client.call("stop_capture", "{}");
        } catch (IOException ignored) {
          // Daemon may not be reachable anymore; the join below still bounds
          // this method and the record keeps the concrete capture error.
        }
        thread.join(200);
      }
      if (thread.isAlive()) {
        // Last resort: disconnect the capture client, which makes the daemon
        // persist the partial window and return its session id in the error.
        JsonRpcClient client = captureClient;
        if (client != null) {
          client.close();
        }
        thread.join(10_000);
      }
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
      captureError = "interrupted while stopping the jprof capture";
    }
  }

  private void runCapture(
      BenchmarkParams params, long warmupMs, long measurementMs, CountDownLatch started) {
    try {
      if (warmupMs > 0) {
        Thread.sleep(warmupMs);
      }
      if (stopRequested) {
        return;
      }
      long pid = findForkedJvmPid(params, 10_000);
      if (pid <= 0) {
        captureError = "could not identify the forked JMH JVM among this process's children";
        return;
      }
      long durationSec = Math.max(1L, (measurementMs + 999L) / 1000L + 5L);
      JsonRpcClient client = new JsonRpcClient(socketPath);
      captureClient = client;
      started.countDown();
      String request = "{\"pid\":" + pid
          + ",\"duration_sec\":" + durationSec
          + ",\"label\":" + quote("jmh:" + params.getBenchmark()) + "}";
      String response = client.call("capture_window", request);
      sessionId = extractSessionId(response);
      if (sessionId == null) {
        captureError = "daemon returned no session_id: " + response;
      }
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
      captureError = "interrupted before the capture started";
    } catch (IOException | RuntimeException error) {
      // A disconnect while stopping returns the partial session id in the
      // daemon error text; keep it so the benchmark metadata is still attached.
      String message = error.getMessage() == null ? error.toString() : error.getMessage();
      sessionId = extractPartialSessionId(message);
      captureError = message;
    } finally {
      started.countDown();
      JsonRpcClient client = captureClient;
      captureClient = null;
      if (client != null) {
        client.close();
      }
    }
  }

  /**
   * JMH does not pass the fork pid to {@link #beforeTrial}; the forked JVM is a
   * direct child of the runner, so locate it by benchmark name.  This is
   * re-tried for a short window because the fork can start slightly later.
   */
  private static long findForkedJvmPid(BenchmarkParams params, long timeoutMs)
      throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
    while (System.nanoTime() < deadline) {
      List<ProcessHandle> children;
      try (Stream<ProcessHandle> stream = ProcessHandle.current().children()) {
        children = stream.collect(Collectors.toList());
      }
      ProcessHandle fallback = null;
      for (ProcessHandle child : children) {
        String commandLine = child.info().commandLine().orElse("");
        String[] arguments = child.info().arguments().orElse(new String[0]);
        boolean benchmarkMatch = false;
        for (String argument : arguments) {
          if (argument.contains(params.getBenchmark())) {
            benchmarkMatch = true;
            break;
          }
        }
        if (benchmarkMatch
            || commandLine.contains("org.openjdk.jmh")
            || commandLine.contains("BenchmarkHandler")) {
          return child.pid();
        }
        if (fallback == null && commandLine.contains("java")) {
          fallback = child;
        }
      }
      if (fallback != null) {
        return fallback.pid();
      }
      Thread.sleep(100);
    }
    return -1;
  }

  private void attachBenchmarkMetadata(BenchmarkResult results, long pid) {
    String id = sessionId;
    if (id == null) {
      System.err.println(
          "[jmh-jprof] no jprof session to annotate"
              + (captureError == null ? "" : ": " + captureError));
      return;
    }
    try {
      String metadata = benchmarkMetadataJson(results, pid);
      String params = "{\"session_id\":" + quote(id)
          + ",\"key\":\"jmh\",\"value\":" + metadata + "}";
      try (JsonRpcClient client = new JsonRpcClient(socketPath)) {
        client.call("annotate_session", params);
      }
      System.err.println("[jmh-jprof] attached JMH metadata to session " + id);
    } catch (IOException | RuntimeException error) {
      System.err.println("[jmh-jprof] annotate_session failed for " + id + ": " + error.getMessage());
    }
  }

  private String benchmarkMetadataJson(BenchmarkResult results, long pid) {
    BenchmarkParams params = results.getParams();
    StringBuilder json = new StringBuilder();
    json.append('{');
    json.append("\"benchmark\":").append(quote(params.getBenchmark())).append(',');
    json.append("\"mode\":").append(quote(String.valueOf(params.getMode()))).append(',');
    json.append("\"threads\":").append(params.getThreads()).append(',');
    json.append("\"forks\":").append(params.getForks()).append(',');
    json.append("\"pid\":").append(pid).append(',');
    json.append("\"planned_warmup_ms\":").append(plannedWarmupMs).append(',');
    json.append("\"planned_measurement_ms\":").append(plannedMeasurementMs).append(',');

    json.append("\"params\":{");
    boolean first = true;
    for (Object key : params.getParamsKeys()) {
      if (!first) {
        json.append(',');
      }
      first = false;
      String name = String.valueOf(key);
      json.append(quote(name)).append(':').append(quote(params.getParam(name)));
    }
    json.append("},");

    json.append("\"primary\":").append(resultJson(results.getPrimaryResult()));
    json.append(",\"secondary\":[");
    first = true;
    for (Object value : results.getSecondaryResults().values()) {
      if (value instanceof Result) {
        if (!first) {
          json.append(',');
        }
        first = false;
        json.append(resultJson((Result) value));
      }
    }
    json.append("],");

    BenchmarkResultMetaData meta = results.getMetadata();
    if (meta != null) {
      json.append("\"metadata\":{")
          .append("\"warmup_time_ns\":").append(meta.getWarmupTime()).append(',')
          .append("\"measurement_time_ns\":").append(meta.getMeasurementTime()).append(',')
          .append("\"start_time_ns\":").append(meta.getStartTime()).append(',')
          .append("\"stop_time_ns\":").append(meta.getStopTime()).append(',')
          .append("\"warmup_ops\":").append(meta.getWarmupOps()).append(',')
          .append("\"measurement_ops\":").append(meta.getMeasurementOps())
          .append("},");
    }
    json.append("\"capture_error\":")
        .append(captureError == null ? "null" : quote(captureError));
    json.append('}');
    return json.toString();
  }

  private static String resultJson(Result result) {
    if (result == null) {
      return "null";
    }
    StringBuilder json = new StringBuilder();
    json.append('{');
    json.append("\"label\":").append(quote(result.getLabel())).append(',');
    json.append("\"score\":").append(finiteOrNull(result.getScore())).append(',');
    json.append("\"score_unit\":").append(quote(result.getScoreUnit())).append(',');
    double scoreError;
    try {
      scoreError = result.getScoreError();
    } catch (RuntimeException unavailable) {
      scoreError = Double.NaN;
    }
    json.append("\"score_error\":").append(finiteOrNull(scoreError)).append(',');
    double[] confidence;
    try {
      confidence = result.getScoreConfidence();
    } catch (RuntimeException unavailable) {
      confidence = null;
    }
    json.append("\"score_confidence\":[");
    if (confidence != null) {
      for (int i = 0; i < confidence.length; i++) {
        if (i > 0) {
          json.append(',');
        }
        json.append(finiteOrNull(confidence[i]));
      }
    }
    json.append("],");
    json.append("\"sample_count\":").append(result.getSampleCount());
    json.append('}');
    return json.toString();
  }

  private static String finiteOrNull(double value) {
    return Double.isFinite(value) ? Double.toString(value) : "null";
  }

  private static long estimateMillis(IterationParams iteration) {
    if (iteration == null) {
      return 0L;
    }
    TimeValue time = iteration.getTime();
    long millis = time == null ? 0L : time.convertTo(TimeUnit.MILLISECONDS);
    long count = Math.max(1, iteration.getCount());
    return Math.max(0L, millis * count);
  }

  private static String extractSessionId(String response) {
    Matcher matcher = SESSION_ID.matcher(response);
    return matcher.find() ? matcher.group(1) : null;
  }

  private static String extractPartialSessionId(String message) {
    Matcher matcher = PARTIAL_SESSION.matcher(message);
    return matcher.find() ? matcher.group(1) : null;
  }

  private static Map<String, String> parseOptions(String options) {
    Map<String, String> parsed = new LinkedHashMap<>();
    for (String token : options.split("[;,]")) {
      int equals = token.indexOf('=');
      if (equals <= 0) {
        continue;
      }
      String key = token.substring(0, equals).trim();
      String value = token.substring(equals + 1).trim();
      if (!key.isEmpty() && !value.isEmpty()) {
        parsed.put(key, value);
      }
    }
    return parsed;
  }

  private static String firstNonEmpty(String... values) {
    for (String value : values) {
      if (value != null && !value.isEmpty()) {
        return value;
      }
    }
    return null;
  }

  private static String quote(String value) {
    if (value == null) {
      return "null";
    }
    StringBuilder out = new StringBuilder(value.length() + 2);
    out.append('"');
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      switch (c) {
        case '"':
          out.append("\\\"");
          break;
        case '\\':
          out.append("\\\\");
          break;
        case '\n':
          out.append("\\n");
          break;
        case '\r':
          out.append("\\r");
          break;
        case '\t':
          out.append("\\t");
          break;
        default:
          if (c < 0x20) {
            out.append(String.format("\\u%04x", (int) c));
          } else {
            out.append(c);
          }
      }
    }
    out.append('"');
    return out.toString();
  }

  @Override
  public boolean allowPrintOut() {
    return true;
  }

  @Override
  public boolean allowPrintErr() {
    return true;
  }

  @Override
  public String getDescription() {
    return "jprof capture (JVMTI + eBPF session on the jprof daemon)";
  }

  /** Newline-delimited JSON-RPC over the daemon's Unix domain socket. */
  private static final class JsonRpcClient implements AutoCloseable {
    private final SocketChannel channel;
    private final BufferedReader reader;
    private final BufferedWriter writer;
    private long nextId = 1;

    JsonRpcClient(String socketPath) throws IOException {
      this.channel = SocketChannel.open(UnixDomainSocketAddress.of(socketPath));
      this.reader = new BufferedReader(
          new InputStreamReader(Channels.newInputStream(channel), StandardCharsets.UTF_8));
      this.writer = new BufferedWriter(
          new OutputStreamWriter(Channels.newOutputStream(channel), StandardCharsets.UTF_8));
    }

    synchronized String call(String method, String paramsJson) throws IOException {
      long id = nextId++;
      writer.write("{\"jsonrpc\":\"2.0\",\"id\":");
      writer.write(Long.toString(id));
      writer.write(",\"method\":");
      writer.write(quote(method));
      writer.write(",\"params\":");
      writer.write(paramsJson);
      writer.write("}\n");
      writer.flush();
      String line = reader.readLine();
      if (line == null) {
        throw new IOException("jprof daemon closed the connection");
      }
      if (line.contains("\"error\":")) {
        throw new IOException(line);
      }
      return line;
    }

    @Override
    public void close() {
      try {
        channel.close();
      } catch (IOException ignored) {
        // Closing a best-effort control connection is not an error.
      }
    }
  }
}
