-- tls-idle: the memory of one end of --connections established TLS connections
-- on which nothing happens. The measured process has the --side ends and
-- nothing else. The other ends are in a process of their own.
--
-- All connections share one Unix socket to that process, one after the other,
-- and are idle without a descriptor. So the figures are of the TlsStream and
-- its session alone, not of sockets, tasks or a runtime. After the
-- observation a byte goes over each connection and back, which proves that all
-- are alive.
--
-- This bench runs one iteration and its result is its record. The wall says
-- nothing. There are two ways to run it, and both are needed:
--
--   --build allocations   kv.heap_bytes_per_connection: the bytes allocated and
--                         not freed, over the connections. Exact, and the same
--                         in each run but for a few bytes. Read it first.
--   any other build       kv.rss_bytes_per_connection, over all of them, and
--                         kv.rss_slope_bytes, over the second half alone. What
--                         the system has to have for them: pages, with what the
--                         allocator keeps between blocks and has not given
--                         back. Handshakes that free much leave holes, which
--                         later connections may fill.
--
-- The heap figure is without the TlsStream values themselves, which lie in one
-- array: kv.inline_bytes_per_connection (child.slot_bytes) is their size, and
-- kv.held_bytes_per_connection the sum. In the resident figures the array counts
-- as there from the start. drop_retained_bytes is what the end of the
-- connections freed, below zero, and rss_dropped_kib what is resident then. Both
-- are from after that last byte, which may have changed what a connection holds.
--
-- --history is what the connection did before it went idle, seen from the
-- measured end: a buffer that grew for a record and is kept shows there.
-- --extra has whoever sends a certificate send others after it, for a longer
-- chain; received_chain_bytes and sent_chain_bytes say what this end had to do
-- with. They lead nowhere, so they show what is kept of a received chain but
-- not what is kept of checking a long path. All connections share one
-- configuration, and with it a server's own chain.
--
-- --client-identity is that of the client with --client-auth yes, whatever --identity
-- the server has.
--
-- --driver tokio leaves a read of each connection pending, with a waker of its
-- own. The transport keeps none, so wakers_retained are those that the
-- streams hold, and each is an allocation of a few dozen bytes in the figures.
-- wakes and quiet_cpu_ticks, over the --seconds between the markers QUIET_START
-- and QUIET_END, should be 0, and threads 1.
--
--   brokkr bench tls-idle --build allocations --side client,server --protocol tls12,tls13
--   brokkr bench tls-idle --side client,server --protocol tls12,tls13
--   brokkr bench tls-idle --build allocations --side client --extra rsa-9 --protocol tls12,tls13
--   brokkr bench tls-idle --build allocations --history none,sent,received,both,unread

local result = require("result")

local REQUIRED = {
    "setup_ms", "window_ms", "teardown_ms", "side", "protocol", "client_auth", "history",
    "driver", "connections", "live_connections", "quiet_s", "quiet_cpu_ticks", "threads",
    "reads_pending", "wakers_retained", "wakes", "received_chain_bytes", "sent_chain_bytes",
    "stream_bytes", "slot_bytes", "rss_before_kib", "rss_half_kib", "rss_all_kib",
    "rss_quiet_kib", "rss_dropped_kib", "anon_before_kib", "anon_all_kib",
}

function validate(params, keys)
    if keys.identity == "mldsa65" or keys["client-identity"] == "mldsa65" then
        fail("mldsa65 needs a private policy, which only tls-negotiation has")
    end
    if params["client-auth"] == "no" and keys["client-identity"] ~= "ecdsa-p256" then
        fail("--client-identity " .. keys["client-identity"] .. " needs --client-auth yes")
    end
end

function bench(params, keys)
    local seconds = tonumber(params.seconds)
    local flags = {
        side = params.side,
        protocol = params.protocol,
        ["client-auth"] = params["client-auth"],
        history = params.history,
        driver = params.driver,
        connections = params.connections,
        seconds = params.seconds,
        root = params.root.file,
        leaf = params.leaf.file,
        key = params.key.file,
        ["client-root"] = params["client-root"].file,
        ["client-leaf"] = params["client-leaf"].file,
        ["client-key"] = params["client-key"].file,
    }
    if params.extra ~= nil then
        flags.extra = params.extra.file
    end
    local r = binary_with(result.options(nil, { deadline = seconds + 600 }), "tls-idle", flags):ok()
    local child = result.parse(r, REQUIRED, keys)
    for name, flag in pairs({
        side = "side", protocol = "protocol", client_auth = "client-auth",
        history = "history", driver = "driver",
    }) do
        if child[name] ~= params[flag] then
            fail("the child ran --" .. flag .. " " .. tostring(child[name]) .. ", not " .. params[flag])
        end
    end
    local count = tonumber(params.connections)
    if child.connections ~= count or child.live_connections ~= count then
        fail(tostring(child.live_connections) .. " connections were alive, not " .. count)
    end
    local pending = 0
    if params.driver == "tokio" and params.history ~= "unread" then pending = count end
    if child.reads_pending ~= pending then
        fail(tostring(child.reads_pending) .. " reads were pending, not " .. pending)
    end
    local received = params.side == "client" or params["client-auth"] == "yes"
    if (child.received_chain_bytes > 0) ~= received then
        fail("the " .. params.side .. " received " .. child.received_chain_bytes .. " bytes of certificates")
    end
    local kv = record.kv or {}
    kv.inline_bytes_per_connection = child.slot_bytes
    if keys.build == "allocations" then
        kv.heap_bytes_per_connection = child.window_retained_bytes / count
        kv.held_bytes_per_connection = kv.heap_bytes_per_connection + child.slot_bytes
    else
        kv.rss_bytes_per_connection = (child.rss_quiet_kib - child.rss_before_kib) * 1024 / count
        kv.rss_slope_bytes = (child.rss_all_kib - child.rss_half_kib) * 1024 / (count - math.ceil(count / 2))
    end
    record.kv = kv
    record.child = child
end
