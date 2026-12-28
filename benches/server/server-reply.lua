-- server-reply: what replies cost a web server under load. The instrument
-- (straumr-bench server-reply) is the server alone, on --cores cores of its
-- own. A load generator in another process, on other cores, holds --connections
-- connections open and keeps --depth requests under way on each: HTTP/2 streams,
-- or HTTP/1.1 requests sent ahead, which that server answers one after another.
-- Every connection sends the same number of GETs, --requests in all, and every
-- reply is checked for its status, framing, length and content.
--
-- The result is the measured child's wall. A faster server shows a shorter one,
-- and so does a server that starves fewer connections, since the slowest one ends
-- the window: first_done_ms is when the first was done, and the distance to
-- window_ms is the unfairness.
--
-- What to vary:
--   --driver    blocking has one lock for the registry of all connections, which
--               a request over HTTP/1.1 takes whenever its connection becomes
--               idle or busy or begins to read a head, so raise --cores with small
--               replies to see it. tokio is a current-thread runtime, tokio-multi
--               one with a thread for each CPU of --cores.
--   --handler   ready answers at once. wait awaits another thread, which wakes it
--               --wait-us later: the way out of the server's hands and back. sync
--               is a sync_route with --places places and a queue for the rest.
--   --reply     buffered content has its length and is in memory. stream is an
--               async source without a length. reader (with) and writer (without)
--               are synchronous, which takes a worker thread but for HTTP/1.1 on
--               the blocking server.
--   --layers    how many layers do nothing but pass the request on. 0 against 8
--               is the cost of a chain; today every route pays it.
--
-- Reading the record. server_cpu_us_per_request is all of the server's threads
-- over the window, and steadier than the wall: a few nanoseconds more for each
-- request, as another clock would cost, show there or nowhere, and only with
-- --handler ready, a small --size and no layers. latency_* is from the moment a
-- slot is free until its reply is whole, in a closed loop: at full load it is
-- mostly the queue in front of the server, so compare it at the same --connections
-- and --depth, and use 1 and 1 for the way of a single request. rss_open_kib is
-- the server's memory after the warm-up and rss_peak_kib the most in the window.
-- With wait, wake_late_* is how much later than asked the helper thread woke: if
-- it nears --wait-us, the helper is what is measured.
--
-- What it cannot show. The generator has HPACK decoding and TLS from the crates
-- under test, and is built with them. If client_cpu_ms moves between two
-- revisions, part of the wall is the generator's. If client_busiest_thread is near
-- 1, or client_cpu_ms near window_ms times the client's CPUs, the generator was the
-- limit, not the server: compare server_cpu_us_per_request then. Both hang on few
-- connections: one HTTP/2 connection is one task here. No reply is compressed, and
-- nobody reads slowly.
--
-- The checks: the handler and each layer ran exactly once for each request of the
-- window, nobody was refused, and no more handlers had a place at once than there
-- are places. The server has told of no failure.
--
-- Both processes run in a network namespace of their own (`unshare` as an ordinary
-- user), so no firewall of the host's is in the figures.
--
--   brokkr bench server-reply --driver blocking,tokio,tokio-multi --protocol h1,h2
--   brokkr bench server-reply --driver blocking --cores 1,2,4,6 --connections 256
--   brokkr bench server-reply --protocol h2 --connections 8 --depth 32 --handler ready,wait,sync
--   brokkr bench server-reply --layers 0,8
--   brokkr bench server-reply --reply stream --size 1048576 --tls no,yes

local result = require("result")

local NAMES = {
    "driver", "cores", "protocol", "tls", "handler", "wait-us", "places", "reply",
    "size", "layers", "layer-kind", "connections", "depth",
}
-- Only in the report where they mean something.
local SOMETIMES = { ["wait-us"] = "wait", places = "sync" }

-- The default work: about so many replies of no size, fewer the more there is to
-- send, for about five to thirty seconds. A handler that waits can answer no faster than
-- its slots come free.
local REPLIES = 4500000
local BYTES_LIKE_A_REPLY = 8192

local function requests_for(params)
    if params.requests ~= nil then
        return tonumber(params.requests)
    end
    local connections = tonumber(params.connections)
    local slots = connections * tonumber(params.depth)
    local size = tonumber(params.size)
    local n = REPLIES * BYTES_LIKE_A_REPLY / (BYTES_LIKE_A_REPLY + size)
    if params.driver == "tokio" or slots < 16 or tonumber(params.cores) < 3 then
        n = n / 3
    end
    if params.handler == "wait" then
        n = math.min(n, slots * 20 * 1000000 / (tonumber(params["wait-us"]) + 100))
    end
    local each = math.max(math.floor(n / connections), tonumber(params.depth), 20)
    return each * connections
end

function validate(params)
    local connections, depth = tonumber(params.connections), tonumber(params.depth)
    local requests = requests_for(params)
    if requests % connections ~= 0 or requests / connections < depth then
        fail("--requests " .. requests .. " is no multiple of --connections with at least --depth for each")
    end
    local workers = params.reply == "reader" or params.reply == "writer"
        or (params["layer-kind"] == "sync" and params.layers ~= "0")
    if workers and connections * depth > 128 then
        fail("synchronous bodies and layers take a worker each: keep --connections times --depth to 128")
    end
end

function bench(params, keys)
    local argv = {
        requests = string.format("%d", requests_for(params)),
        root = params.root.file,
        leaf = params.leaf.file,
        key = params.key.file,
    }
    for _, name in ipairs(NAMES) do argv[name] = params[name] end
    local r = binary_with(result.options(nil), "server-reply", argv):ok()
    local child = result.parse(r, {
        "setup_ms", "window_ms", "teardown_ms", "requests", "answered",
        "requests_per_s", "server_cpu_us_per_request", "client_cpu_ms",
        "client_busiest_thread", "first_done_ms", "latency_p50_us",
        "latency_p99_us", "rss_open_kib", "rss_peak_kib",
    }, keys)
    for _, name in ipairs(NAMES) do
        local got = child[string.gsub(name, "-", "_")]
        local only = SOMETIMES[name]
        if (only == nil or only == params.handler) and tostring(got) ~= params[name] then
            fail("the child reports " .. name .. " " .. tostring(got) .. ", not " .. params[name])
        end
    end
    if child.requests ~= tonumber(argv.requests) or child.answered ~= child.requests then
        fail("the child reports " .. tostring(child.answered) .. " replies to "
            .. tostring(child.requests) .. " requests, not " .. argv.requests)
    end
    record.child = child
    result.per_op(child, child.requests)
end
