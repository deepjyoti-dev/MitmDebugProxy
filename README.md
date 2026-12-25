MitmDebugProxy (Java 17)

A local-first, zero-dependency Java 17 HTTP/HTTPS debugging proxy inspired by mitmproxy. Binds strictly to 127.0.0.1 for safe local development, captures HTTP request/response flows with latency metrics, supports HTTPS CONNECT pass-through tunneling, and includes an interactive CLI console.

✨ Features

Zero External Dependencies: Built purely on standard Java 17 APIs (java.net, java.io, java.util.concurrent, record).

HTTP Forwarding & Flow Capture: Intercepts and forwards HTTP requests while capturing method, target URI, status code, request/response headers, latency (ms), and a capped body preview (16 KB).

HTTPS CONNECT Tunneling: Supports encrypted pass-through tunneling for HTTPS traffic without breaking certificate validation.

Interactive CLI Console: Inspect traffic live from the mitm> prompt with list, inspect <id>, stats, clear, and exit.

Bounded In-Memory History: Thread-safe ring buffer (ConcurrentLinkedDeque) retaining the most recent 200 flows to prevent unbounded memory growth.

Multi-Threaded Architecture: Uses a cached thread pool with clean socket timeouts (30s) and graceful shutdown handling.

🚀 Quick Start

1. Compile & Run

javac MitmDebugProxy.java
java MitmDebugProxy 8080


(Port defaults to 8080 if omitted.)

2. Route a Test Request Through the Proxy

In a second terminal:

curl -x http://127.0.0.1:8080 http://example.com


3. Inspect Traffic in the Console

mitm> list
ID    METHOD   CODE   TIME     TARGET
1     GET      200    42ms     http://example.com

mitm> inspect 1
mitm> stats


💻 Console Commands

Command

Description

list

Displays all captured flows with ID, HTTP method, status code, latency, and target.

inspect <id>

Prints full request/response headers, timestamp, and capped body preview for a flow.

stats

Shows total captured flows, HTTP vs. TLS tunnel count, 4xx/5xx errors, and average latency.

clear

Clears the in-memory flow history buffer.

exit / quit

Gracefully closes the server socket and terminates the thread pool.

🔒 Safety & Scope

Localhost Binding: Strictly binds to 127.0.0.1 so the proxy is never exposed to external network interfaces.

No Unsolicited TLS Interception: HTTPS traffic uses standard CONNECT pass-through tunneling by default.

Extending for Local Dev TLS Inspection

For inspecting TLS traffic from your own local staging apps, extend the pipeline with:

Netty (netty-codec-http, netty-handler) for non-blocking HTTP/TLS framing.

BouncyCastle (bcpkix-jdk18on) to generate short-lived leaf certificates signed by a local developer-only root CA explicitly trusted in your test JVM or device.

📁 Project Structure

.
├── MitmDebugProxy.java   # Single-file Java 17 HTTP/HTTPS proxy & interactive CLI
└── README.md             # Project documentation


📄 License

This project is open source and available under the MIT License.
