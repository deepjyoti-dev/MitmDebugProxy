import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

public class MitmDebugProxy {

    private static final String BIND_HOST = "127.0.0.1";
    private static final int DEFAULT_PORT = 8080;
    private static final int MAX_HISTORY = 200;
    private static final int MAX_BODY_CAPTURE_BYTES = 16 * 1024;

    private final int port;
    private final ExecutorService executor = Executors.newCachedThreadPool();
    private final AtomicInteger idSeq = new AtomicInteger(1);
    private final Deque<FlowRecord> history = new ConcurrentLinkedDeque<>();
    private volatile boolean running = true;
    private ServerSocket serverSocket;

    public MitmDebugProxy(int port) {
        this.port = port;
    }

    public static void main(String[] args) {
        int port = DEFAULT_PORT;
        if (args.length > 0) {
            try {
                port = Integer.parseInt(args[0]);
            } catch (NumberFormatException ignored) {
                System.err.println("Invalid port, defaulting to " + DEFAULT_PORT);
            }
        }
        MitmDebugProxy proxy = new MitmDebugProxy(port);
        proxy.start();
    }

    public void start() {
        try {
            serverSocket = new ServerSocket();
            serverSocket.setReuseAddress(true);
            serverSocket.bind(new InetSocketAddress(BIND_HOST, port));

            System.out.println("=== MitmDebugProxy (Java Local Dev Edition) ===");
            System.out.printf("Listening on http://%s:%d%n", BIND_HOST, port);
            System.out.println("Commands: list | inspect <id> | stats | clear | exit");
            System.out.println("Note: HTTPS uses CONNECT tunneling by default (no TLS interception without a user-trusted local CA).\n");

            Thread acceptThread = new Thread(this::acceptLoop, "proxy-accept");
            acceptThread.setDaemon(true);
            acceptThread.start();

            runConsole();
        } catch (IOException e) {
            System.err.println("Failed to start proxy: " + e.getMessage());
        } finally {
            shutdown();
        }
    }

    private void acceptLoop() {
        while (running) {
            try {
                Socket client = serverSocket.accept();
                executor.submit(() -> handleClient(client));
            } catch (IOException e) {
                if (running) {
                    System.err.println("Accept error: " + e.getMessage());
                }
            }
        }
    }

    private void handleClient(Socket client) {
        long startNs = System.nanoTime();
        try (client) {
            client.setSoTimeout(30_000);
            BufferedInputStream clientIn = new BufferedInputStream(client.getInputStream());
            OutputStream clientOut = client.getOutputStream();

            String requestLine = readLine(clientIn);
            if (requestLine == null || requestLine.isEmpty()) {
                return;
            }

            String[] parts = requestLine.split(" ");
            if (parts.length < 3) {
                sendSimpleError(clientOut, 400, "Bad Request");
                return;
            }

            String method = parts[0];
            String target = parts[1];
            String version = parts[2];
            Map<String, String> reqHeaders = readHeaders(clientIn);

            if ("CONNECT".equalsIgnoreCase(method)) {
                handleConnectTunnel(clientIn, clientOut, target, startNs);
            } else {
                handleHttpForward(clientIn, clientOut, method, target, version, reqHeaders, startNs);
            }
        } catch (IOException e) {
            // Normal client disconnect or timeout
        }
    }

    private void handleConnectTunnel(InputStream clientIn, OutputStream clientOut, String target, long startNs)
            throws IOException {
        String[] hostPort = target.split(":");
        String host = hostPort[0];
        int remotePort = hostPort.length > 1 ? Integer.parseInt(hostPort[1]) : 443;

        try (Socket remote = new Socket()) {
            remote.connect(new InetSocketAddress(host, remotePort), 10_000);
            remote.setSoTimeout(30_000);

            String ok = "HTTP/1.1 200 Connection Established\r\nProxy-Agent: MitmDebugProxy/1.0\r\n\r\n";
            clientOut.write(ok.getBytes(StandardCharsets.US_ASCII));
            clientOut.flush();

            long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNs);
            recordFlow(new FlowRecord(
                    idSeq.getAndIncrement(),
                    Instant.now(),
                    "CONNECT",
                    target,
                    200,
                    elapsedMs,
                    Map.of(),
                    Map.of(),
                    "[Encrypted TLS tunnel — pass-through]"
            ));

            InputStream remoteIn = remote.getInputStream();
            OutputStream remoteOut = remote.getOutputStream();

            Future<?> t1 = executor.submit(() -> pipe(clientIn, remoteOut));
            Future<?> t2 = executor.submit(() -> pipe(remoteIn, clientOut));
            try {
                t1.get();
                t2.get();
            } catch (InterruptedException | ExecutionException ignored) {
                Thread.currentThread().interrupt();
            }
        } catch (IOException e) {
            sendSimpleError(clientOut, 502, "Bad Gateway");
        }
    }

    private void handleHttpForward(
            InputStream clientIn,
            OutputStream clientOut,
            String method,
            String target,
            String version,
            Map<String, String> reqHeaders,
            long startNs
    ) throws IOException {
        URI uri;
        try {
            uri = URI.create(target);
        } catch (IllegalArgumentException e) {
            sendSimpleError(clientOut, 400, "Invalid URI");
            return;
        }

        String host = uri.getHost() != null ? uri.getHost() : reqHeaders.getOrDefault("host", "").split(":")[0];
        if (host.isEmpty()) {
            sendSimpleError(clientOut, 400, "Missing Host header");
            return;
        }

        int remotePort = uri.getPort() != -1 ? uri.getPort() : 80;
        String path = (uri.getRawPath() == null || uri.getRawPath().isEmpty()) ? "/" : uri.getRawPath();
        if (uri.getRawQuery() != null) {
            path += "?" + uri.getRawQuery();
        }

        int contentLength = parseContentLength(reqHeaders);
        byte[] reqBody = contentLength > 0 ? readFixedBytes(clientIn, contentLength) : new byte[0];

        try (Socket remote = new Socket()) {
            remote.connect(new InetSocketAddress(host, remotePort), 10_000);
            remote.setSoTimeout(30_000);

            OutputStream remoteOut = remote.getOutputStream();
            BufferedInputStream remoteIn = new BufferedInputStream(remote.getInputStream());

            StringBuilder reqBuilder = new StringBuilder();
            reqBuilder.append(method).append(' ').append(path).append(' ').append(version).append("\r\n");
            for (Map.Entry<String, String> h : reqHeaders.entrySet()) {
                if ("proxy-connection".equalsIgnoreCase(h.getKey())) continue;
                reqBuilder.append(h.getKey()).append(": ").append(h.getValue()).append("\r\n");
            }
            reqBuilder.append("Connection: close\r\n\r\n");

            remoteOut.write(reqBuilder.toString().getBytes(StandardCharsets.ISO_8859_1));
            if (reqBody.length > 0) {
                remoteOut.write(reqBody);
            }
            remoteOut.flush();

            String statusLine = readLine(remoteIn);
            if (statusLine == null) {
                sendSimpleError(clientOut, 502, "Empty Response from Upstream");
                return;
            }
            Map<String, String> respHeaders = readHeaders(remoteIn);

            int statusCode = 0;
            String[] statusParts = statusLine.split(" ");
            if (statusParts.length >= 2) {
                try {
                    statusCode = Integer.parseInt(statusParts[1]);
                } catch (NumberFormatException ignored) {}
            }

            clientOut.write((statusLine + "\r\n").getBytes(StandardCharsets.ISO_8859_1));
            for (Map.Entry<String, String> h : respHeaders.entrySet()) {
                clientOut.write((h.getKey() + ": " + h.getValue() + "\r\n").getBytes(StandardCharsets.ISO_8859_1));
            }
            clientOut.write("\r\n".getBytes(StandardCharsets.ISO_8859_1));

            ByteArrayOutputStream previewBuffer = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = remoteIn.read(buf)) != -1) {
                clientOut.write(buf, 0, n);
                if (previewBuffer.size() < MAX_BODY_CAPTURE_BYTES) {
                    int remaining = MAX_BODY_CAPTURE_BYTES - previewBuffer.size();
                    previewBuffer.write(buf, 0, Math.min(n, remaining));
                }
            }
            clientOut.flush();

            long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNs);
            String bodyPreview = previewBuffer.toString(StandardCharsets.UTF_8);

            recordFlow(new FlowRecord(
                    idSeq.getAndIncrement(),
                    Instant.now(),
                    method,
                    target,
                    statusCode,
                    elapsedMs,
                    reqHeaders,
                    respHeaders,
                    bodyPreview
            ));
        } catch (IOException e) {
            sendSimpleError(clientOut, 502, "Upstream Connection Failed");
        }
    }

    private void recordFlow(FlowRecord record) {
        history.addFirst(record);
        while (history.size() > MAX_HISTORY) {
            history.removeLast();
        }
    }

    private void runConsole() {
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(System.in))) {
            while (running) {
                System.out.print("mitm> ");
                String line = reader.readLine();
                if (line == null) break;
                String[] tokens = line.trim().split("\\s+");
                if (tokens.length == 0 || tokens[0].isEmpty()) continue;

                switch (tokens[0].toLowerCase(Locale.ROOT)) {
                    case "list" -> printList();
                    case "inspect" -> {
                        if (tokens.length < 2) {
                            System.out.println("Usage: inspect <id>");
                        } else {
                            inspectFlow(tokens[1]);
                        }
                    }
                    case "stats" -> printStats();
                    case "clear" -> {
                        history.clear();
                        System.out.println("History cleared.");
                    }
                    case "exit", "quit" -> running = false;
                    default -> System.out.println("Unknown command. Use: list | inspect <id> | stats | clear | exit");
                }
            }
        } catch (IOException e) {
            System.err.println("Console error: " + e.getMessage());
        }
    }

    private void printList() {
        if (history.isEmpty()) {
            System.out.println("No flows captured yet.");
            return;
        }
        System.out.printf("%-5s %-8s %-6s %-8s %s%n", "ID", "METHOD", "CODE", "TIME", "TARGET");
        for (FlowRecord f : history) {
            System.out.printf("%-5d %-8s %-6d %-8s %s%n",
                    f.id, f.method, f.statusCode, f.elapsedMs + "ms", f.target);
        }
    }

    private void inspectFlow(String idStr) {
        int id;
        try {
            id = Integer.parseInt(idStr);
        } catch (NumberFormatException e) {
            System.out.println("Invalid ID.");
            return;
        }
        for (FlowRecord f : history) {
            if (f.id == id) {
                System.out.println("Flow #" + f.id + " @ " + DateTimeFormatter.ISO_INSTANT.format(f.timestamp));
                System.out.println(f.method + " " + f.target + " -> " + f.statusCode + " (" + f.elapsedMs + " ms)");
                System.out.println("-- Request Headers --");
                f.reqHeaders.forEach((k, v) -> System.out.println("  " + k + ": " + v));
                System.out.println("-- Response Headers --");
                f.respHeaders.forEach((k, v) -> System.out.println("  " + k + ": " + v));
                System.out.println("-- Body Preview (capped) --");
                System.out.println(f.bodyPreview.isEmpty() ? "[empty]" : f.bodyPreview);
                return;
            }
        }
        System.out.println("Flow #" + id + " not found.");
    }

    private void printStats() {
        long total = history.size();
        long tunnels = history.stream().filter(f -> "CONNECT".equals(f.method)).count();
        long errors = history.stream().filter(f -> f.statusCode >= 400).count();
        double avgMs = history.stream().mapToLong(f -> f.elapsedMs).average().orElse(0.0);
        System.out.printf("Captured: %d | HTTP: %d | TLS Tunnels: %d | 4xx/5xx: %d | Avg Latency: %.1f ms%n",
                total, total - tunnels, tunnels, errors, avgMs);
    }

    private void shutdown() {
        running = false;
        try {
            if (serverSocket != null && !serverSocket.isClosed()) {
                serverSocket.close();
            }
        } catch (IOException ignored) {}
        executor.shutdownNow();
        System.out.println("Proxy stopped.");
    }

    private static void pipe(InputStream in, OutputStream out) {
        byte[] buf = new byte[8192];
        int n;
        try {
            while ((n = in.read(buf)) != -1) {
                out.write(buf, 0, n);
                out.flush();
            }
        } catch (IOException ignored) {}
    }

    private static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        int b;
        while ((b = in.read()) != -1) {
            if (b == '\n') break;
            if (b != '\r') baos.write(b);
        }
        if (b == -1 && baos.size() == 0) return null;
        return baos.toString(StandardCharsets.ISO_8859_1);
    }

    private static Map<String, String> readHeaders(InputStream in) throws IOException {
        Map<String, String> headers = new LinkedHashMap<>();
        String line;
        while ((line = readLine(in)) != null && !line.isEmpty()) {
            int idx = line.indexOf(':');
            if (idx > 0) {
                String name = line.substring(0, idx).trim();
                String value = line.substring(idx + 1).trim();
                headers.put(name, value);
            }
        }
        return headers;
    }

    private static int parseContentLength(Map<String, String> headers) {
        for (Map.Entry<String, String> h : headers.entrySet()) {
            if ("content-length".equalsIgnoreCase(h.getKey())) {
                try {
                    return Math.max(0, Integer.parseInt(h.getValue()));
                } catch (NumberFormatException ignored) {
                    return 0;
                }
            }
        }
        return 0;
    }

    private static byte[] readFixedBytes(InputStream in, int length) throws IOException {
        byte[] data = new byte[length];
        int offset = 0;
        while (offset < length) {
            int read = in.read(data, offset, length - offset);
            if (read == -1) break;
            offset += read;
        }
        return offset == length ? data : Arrays.copyOf(data, offset);
    }

    private static void sendSimpleError(OutputStream out, int code, String message) throws IOException {
        byte[] body = (code + " " + message + "\n").getBytes(StandardCharsets.UTF_8);
        String resp = "HTTP/1.1 " + code + " " + message + "\r\n"
                + "Content-Type: text/plain\r\n"
                + "Content-Length: " + body.length + "\r\n"
                + "Connection: close\r\n\r\n";
        out.write(resp.getBytes(StandardCharsets.US_ASCII));
        out.write(body);
        out.flush();
    }

    private record FlowRecord(
            int id,
            Instant timestamp,
            String method,
            String target,
            int statusCode,
            long elapsedMs,
            Map<String, String> reqHeaders,
            Map<String, String> respHeaders,
            String bodyPreview
    ) {}
}