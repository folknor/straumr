# Changelog

All crates of the straumr family share one version and are released together. As long as
the version is 0.0.x, any release may change the public API, and Cargo treats every one as
breaking: raise the requirements on all straumr crates together.

## 0.0.1 - 2026-12-23

First release. Requires Rust 1.95.

- **straumr-tls**: TLS 1.2 and 1.3 for clients and servers over a sans-IO core, X.509 path
  validation and certificate issuing, hybrid post-quantum key exchange, and opt-in ML-DSA
  authentication for private TLS 1.3 connections. Blocking, Tokio and `futures-io` streams,
  a connector for ureq, and trust from the bundled roots, the installed root bundle or the
  operating system.
- **straumr-http**: pooled HTTP/1.1 and HTTP/2 client with blocking and Tokio drivers.
- **straumr-server**: HTTP/1.1 server and web layer, blocking or on Tokio, with optional TLS,
  JSON, forms, multipart, static files and compression, and a stub server for tests. It does
  not speak HTTP/2.
- **straumr-ws**: WebSocket client and server with blocking and Tokio drivers, and dialing
  from a URL.
- **straumr-proxy**: proxy discovery, `NO_PROXY` rules and optional PAC scripts, with HTTP
  CONNECT and SOCKS tunnels and a connector for straumr-http.
- **straumr-sftp**: SFTP client over the system's `ssh`, with blocking and Tokio drivers.
- **straumr-http-core**: the HTTP/1.1 and HTTP/2 grammar and sans-IO engines behind the
  client and the server.
- **straumr-time**: the timeout and deadline rules of the family, and a socket for blocking
  code whose timeouts hold.
- **straumr-diagnostics**: structured events from all of the crates, for an observer or the
  `log` crate.
