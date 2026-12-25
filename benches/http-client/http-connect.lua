-- http-connect: --connections connections, --callers at once, each for one
-- request with a two-byte answer. Reuse is off, so over HTTP/2 nobody waits for
-- the dial of another either. The result is the measured child's wall; p50_us
-- and p99_us run from building the request to the end of its answer: the
-- lookup, the TCP connect, the handshake, the connection's own thread or task,
-- and the exchange.
--
-- --lookup pinned takes the address from Config::addresses, custom asks a
-- Resolver that answers at once (the difference is what a lookup costs beside
-- the asking), and system asks the system for localhost, on the thread pool that
-- the client uses for that, by at most 16 at once. The last depends on how the
-- host resolves it, so compare it between revisions on one host only.
--
-- --client fresh makes a new client for each connection. client_new_us is that
-- alone, on average. It is in the wall and not in p50_us and p99_us.
--
-- The server's half of a handshake runs in the origin, whose cores are not the
-- client's, but one caller waits for it. A closed connection keeps its port for
-- a second at least, so some 28000 connections a second are the most there can
-- be on Linux.
--
-- The checks: one connection was opened for each request, by the protocol and
-- the TLS asked for, and the resolver was asked exactly when it had to be.
--
--   brokkr bench http-connect --tls no,yes --driver blocking,tokio
--   brokkr bench http-connect --protocol h1,h2
--   brokkr bench http-connect --lookup pinned,custom
--   brokkr bench http-connect --lookup system --callers 1,64 --driver tokio
--   brokkr bench http-connect --client shared,fresh --tls yes

local result = require("result")

local REQUIRED = {
    "setup_ms", "window_ms", "teardown_ms", "driver", "protocol", "tls", "lookup", "client",
    "connections", "resolver_calls", "p50_us", "p99_us", "client_new_us", "window_dials",
    "peer_accepted", "peer_requests",
}

function bench(params, keys)
    local r = binary_with(result.options(nil), "http-connect", {
        driver = params.driver,
        protocol = params.protocol,
        tls = params.tls,
        root = params.root.file,
        leaf = params.leaf.file,
        key = params.key.file,
        lookup = params.lookup,
        client = params.client,
        callers = params.callers,
        connections = params.connections,
    }):ok()
    local child = result.parse(r, REQUIRED, keys)
    local connections = tonumber(params.connections)
    if child.connections ~= connections then
        fail("the child made " .. tostring(child.connections) .. " requests, not " .. params.connections)
    end
    if child.window_dials ~= connections or child.peer_accepted ~= connections then
        fail("the origin accepted " .. tostring(child.peer_accepted) .. " connections")
    end
    local asked = 0
    if params.lookup == "custom" then asked = connections end
    if child.resolver_calls ~= asked then
        fail("the resolver was asked " .. tostring(child.resolver_calls) .. " times")
    end
    if child.protocol ~= params.protocol or child.tls ~= params.tls or child.client ~= params.client then
        fail("the child ran another workload")
    end
    record.child = child
    result.per_op(child, connections)
end
