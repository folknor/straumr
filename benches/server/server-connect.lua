-- server-connect: what a connection costs a web server, from its acceptance to its
-- end, with one small GET on it. The instrument (straumr-bench server-connect) is
-- the server alone, on --cores cores of its own. A load generator in another
-- process has --clients tasks, each of which makes one connection after another,
-- --connections in all. The result is the measured child's wall.
--
-- What is in it: the accept, the socket options, admission and the registry of the
-- connections, the thread or task, with --tls yes a full handshake, the request,
-- and the end. There are three modes:
--
--   churn   There are at least twice as many --places (max_connections) as clients,
--           so nobody waits for one. With --closer client the client says goodbye
--           after its reply and waits for the server's, with --closer leaver it goes
--           without waiting, as many clients do, and with --closer server the request
--           asks for that (connection: close, HTTP/1.1 only).
--   queue   There are fewer places than clients, and every handler keeps its place
--           for --wait-us without a thread. The other clients wait to be admitted.
--           Some of that wait is in the system's own queue, in front of the
--           server's, and nothing tells the two apart. If the handlers do not keep
--           all places busy (most_placed), there was no pressure to speak of.
--   evict   All places are taken by idle connections before the window opens, and
--           nobody closes any: each connection has its one request and stays. So
--           each new one costs an eviction, or now and then two. The server looks through every place for
--           that, so vary --places.
--
-- Reading the record. latency_* is from before the connect until the reply is
-- whole, and connect_p50_us, handshake_p50_us and request_p50_us are its parts. The
-- system finishes a connect by itself, so a wait for the server is in the part
-- after that. server_cpu_us_per_request is for a connection with its request.
-- evictions are the server's own count in the window. In churn and queue there can
-- be a few: a connection is idle from its reply until the server has seen the
-- client close it. With evict it is about one for each connection. The server does
-- not rely on a place that comes too late for the peer it was made for, and has
-- another one go for the next peer: spare_evictions is how many idle connections
-- fewer than places there were at the end for that.
--
-- What it cannot show. The host's firewall: both processes run in a network
-- namespace of their own, because on the host's loopback a firewall that tracks
-- connections would run out of room for them within seconds. A client that connects and says nothing, one that is turned
-- away, and more than one listener. Each connection has a source address of its own
-- out of 127.0.0.0/8, so that ports never run out, which costs the generator a bind
-- each. As in server-reply, client_cpu_ms and client_busiest_thread say if the
-- generator was the limit, and with TLS its handshakes cost it more than the
-- server's do the server.
--
-- The checks: every connection had its reply and the handler ran once for each.
-- Nobody was rejected, and the server has told of no failure, not of a client that
-- was gone before the server's goodbye either. With evict the client
-- has seen as many connections closed as the server says it has evicted over the
-- whole run, at least one for each new connection, and all others still answer after
-- the window.
--
--   brokkr bench server-connect --driver blocking,tokio,tokio-multi
--   brokkr bench server-connect --mode evict --places 64,1024,4096
--   brokkr bench server-connect --mode queue --clients 256 --places 32
--   brokkr bench server-connect --tls yes --protocol h1,h2
--   brokkr bench server-connect --tls yes --closer client,leaver

local result = require("result")

local NAMES = {
    "driver", "cores", "protocol", "tls", "mode", "closer", "clients", "places",
    "wait-us",
}

-- The default work, for about five to thirty seconds.
local CONNECTIONS = 600000

local function connections_for(params)
    if params.connections ~= nil then
        return tonumber(params.connections)
    end
    local n = CONNECTIONS
    if params.tls == "yes" then n = n / 3 end
    if params.driver == "tokio" then n = n / 2 end
    if params.mode == "evict" then
        n = n / (1 + tonumber(params.places) / 1024)
    end
    if params.mode == "queue" then
        n = math.min(n, tonumber(params.places) * 20 * 1000000 / (tonumber(params["wait-us"]) + 100))
    end
    return math.max(math.floor(n), tonumber(params.clients))
end

function validate(params)
    local clients, places = tonumber(params.clients), tonumber(params.places)
    if connections_for(params) < clients then
        fail("--connections " .. params.connections .. ": at least one for each of --clients " .. clients)
    end
    if params.mode == "queue" and places >= clients then
        fail("--mode queue: --places " .. places .. " leaves none of --clients " .. clients .. " waiting")
    end
    if params.mode ~= "queue" and places < 2 * clients then
        fail("--mode " .. params.mode .. ": --places has to be twice --clients or more")
    end
    if params.closer == "server" and params.protocol == "h2" then
        fail("--closer server is for HTTP/1.1")
    end
    if params.closer ~= "client" and params.mode == "evict" then
        fail("--closer " .. params.closer .. ": not with --mode evict, where nobody closes")
    end
end

function bench(params, keys)
    local argv = {
        connections = string.format("%d", connections_for(params)),
        root = params.root.file,
        leaf = params.leaf.file,
        key = params.key.file,
    }
    for _, name in ipairs(NAMES) do argv[name] = params[name] end
    local r = binary_with(result.options(nil), "server-connect", argv):ok()
    local child = result.parse(r, {
        "setup_ms", "window_ms", "teardown_ms", "connections", "answered",
        "evictions", "survivors", "requests_per_s", "server_cpu_us_per_request",
        "client_cpu_ms", "client_busiest_thread", "latency_p50_us",
        "latency_p99_us", "connect_p50_us", "handshake_p50_us", "request_p50_us",
        "rss_open_kib", "rss_peak_kib",
    }, keys)
    for _, name in ipairs(NAMES) do
        local got = child[string.gsub(name, "-", "_")]
        if (name ~= "wait-us" or params.mode == "queue") and tostring(got) ~= params[name] then
            fail("the child reports " .. name .. " " .. tostring(got) .. ", not " .. params[name])
        end
    end
    if child.connections ~= tonumber(argv.connections) or child.answered ~= child.connections then
        fail("the child reports " .. tostring(child.answered) .. " replies on "
            .. tostring(child.connections) .. " connections, not " .. argv.connections)
    end
    if params.mode == "evict" then
        if child.spare_evictions == nil then
            fail("the instrument printed no spare_evictions")
        end
        if child.survivors + child.spare_evictions ~= tonumber(params.places) then
            fail(child.survivors .. " connections were left in " .. params.places
                .. " places after " .. child.spare_evictions .. " evictions too many")
        end
    end
    if params.mode == "queue" and child.most_placed == nil then
        fail("the instrument printed no most_placed")
    end
    record.child = child
    result.per_op(child, child.connections)
end
