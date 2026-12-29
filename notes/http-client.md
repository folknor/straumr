# The HTTP client: calls, pool, sessions and transports

Work whose fix lands in `straumr-http`: requests and their replay, the pool and its dials, the pump of a connection, bodies, sockets, resolvers and the TLS of the client. Waiters and queues without a bound are in `waiting.md`, HTTP rules shared with the server in `http-protocol.md`.

These are the readings of hunters from the hygiene hunt and the design hunt of
2026-12-29. Nobody has verified them, and they may be wrong. They come from reading
the source, not from builds or runs. Where several hunters reported one mechanism,
the entry holds every account, also where they disagree. Each account says which
hunt and scope it is from and what its paths are relative to. "This scope" in an
account is what that hunter was given to read. How the build could hold a change in
place is said in the hygiene accounts.

1. An entry is removed entirely when completely resolved. No historical record
   stays here.
2. Stable IDs never change and are never reused; removal leaves a gap.
3. An entry adjudicated against, verified incorrect, or whose outcome is that no
   action is taken owes comments at the code sites it names - and, where the
   claim touches a documented contract, the relevant `reference/` or `docs/`
   page - before the entry is removed, so the finding is not hunted again.
4. Once all findings are resolved, the file gets deleted.
5. Finding IDs are never written into the code or other documents. They are
   stable only until this document is drained; the next hunt writes new ones,
   and they are never deduplicated through git history. Carry the context
   inline instead.

---

# Calls, replay and redirects

# Time and errors of a call

# Settings

## CLI-025 - Separate capacities and flow-control window units

The settings and origin constructors now give typed reasons. Capacity and window units are still interchangeable integers.

# Pool and dials

# Sessions

# Offloaded work

# Addresses and transports

## CLI-071 - The connector layer needs the whole client

*Design hunt, `http-transport`; paths relative to `crates/straumr-http/src/`.*

`lib.rs` exposes sockets and TLS for either driver, but gates the connector contract, origin, transport and errors with the entire high-level client. The proxy crate depends on HTTP with blocking and turns on high-level-client for http-connector. WebSocket dial enables blocking and high-level-client for the connector. The latter feature also selects compression, JSON, form serialization and body dependencies. None of those is needed to carry a WebSocket upgrade stream.

I would extract a shared outbound transport crate used by HTTP, proxy and WebSocket. Give it the driver clock selection, socket adapters, DNS and address race, TLS policy and roots, origin plan, connector and route contracts, and connection-stage errors. Separate optional HTTP forwarding types from the socket layer. Move the SOCKS outcome vocabulary to the shared connection errors used by both HTTP and proxy, with wire framing and retry policy remaining in proxy. Avoid making the low-level crate depend back on the HTTP client for `Error`, `Dispatch`, `SafeDebug`, lock ranks or offload. Split connection errors from request and body errors, map them once at the client boundary and carry their structured causes through. Move the common worker and synchronization support with its users, preserving lock ordering and diagnostics. Keep pool admission, route retention, replay and request dispatch in HTTP.

Move the HTTP-only scheme type out of HTTP core's H2 connection fields into its existing scheme module. A connector for a plain HTTP/1 Unix socket should not need to reach through the H2 engine for a scheme. Keep the HTTP-only restriction distinct from WebScheme, which also admits WS and WSS.

## CLI-072 - Compile the complete setting description

Socket, transport, response-budget and scheduling ownership are separated. The remaining limits work is to bind identifiers, paths and units to the setting declaration and replace the exhaustive discard in Config::derive.
