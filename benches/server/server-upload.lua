-- server-upload: what uploads cost a web server under load. As server-reply, with
-- a POST of --size bytes in place of the GET, answered with the number of bytes
-- the application got, which the generator checks. Every connection sends the same
-- number of them, and the result is the measured child's wall.
--
-- What to vary:
--   --route      read: an async handler reads the body as it comes. On the
--                blocking server each wait for more takes another thread then.
--                read-sync: a sync_route reads it on its thread, and keeps its
--                place for as long. collected: a collected_route is given the whole
--                body, and has a place only from then on. multipart: an async
--                handler reads it as a form of one file.
--   --framing    sized says the length first. unsized does not: chunked coding on
--                HTTP/1.1, a body that ends when it does on HTTP/2.
--   --places     for read-sync and collected, with a queue that has room for every
--                caller. Fewer places than callers makes them queue, and --hold-us
--                keeps each place for longer, asleep.
--   --depth      uploads under way at once on a connection, HTTP/2 only. They share
--                the connection's window, so whoever is slow to read holds up the
--                others. That is why a read-sync upload of a crowd is turned down
--                when those without a place could fill that window: those that have
--                one would never get the rest, and time out.
--
-- mb_per_s is of the content alone. Everything else is read as in server-reply. The
-- peak of the memory is that of many uploads that come and go. What the server
-- keeps of uploads that come together and stay is for server-bodies.
--
-- What it cannot show. Nobody is refused here, on purpose: a revision that turned
-- callers away would be done sooner. The handler does nothing with the bytes. As in
-- server-reply the generator is built from the revision under test, and
-- client_cpu_ms and client_busiest_thread say if it was the limit.
--
-- The checks: every upload was answered with 200 and its own length, the handler ran
-- exactly once for each, no more of them had a place at once than there are places,
-- and the server has told of no failure.
--
--   brokkr bench server-upload --driver blocking,tokio-multi --route read,read-sync,collected,multipart
--   brokkr bench server-upload --size 1024,65536,1048576 --framing sized,unsized
--   brokkr bench server-upload --protocol h2 --connections 4 --depth 64 --route collected --places 4

local result = require("result")

local NAMES = {
    "driver", "cores", "protocol", "tls", "route", "framing", "size", "places",
    "hold-us", "connections", "depth",
}

-- The default work, as in server-reply. An upload costs more than a reply.
local UPLOADS = 2500000
local BYTES_LIKE_AN_UPLOAD = 16384

-- What the servers take of all uploads of an HTTP/2 connection before the
-- application reads them.
local CONNECTION_WINDOW = 1048576

local function has_places(params)
    return params.route == "read-sync" or params.route == "collected"
end

local function requests_for(params)
    if params.requests ~= nil then
        return tonumber(params.requests)
    end
    local connections = tonumber(params.connections)
    local slots = connections * tonumber(params.depth)
    local n = UPLOADS * BYTES_LIKE_AN_UPLOAD / (BYTES_LIKE_AN_UPLOAD + tonumber(params.size))
    if params.route == "multipart" then n = n / 3 end
    if params.driver == "tokio" or slots < 16 or tonumber(params.cores) < 3 then
        n = n / 3
    end
    local hold = tonumber(params["hold-us"])
    if hold > 0 then
        n = math.min(n, math.min(slots, tonumber(params.places)) * 20 * 1000000 / (hold + 100))
    end
    local each = math.max(math.floor(n / connections), tonumber(params.depth), 10)
    return each * connections
end

function validate(params)
    local connections, depth = tonumber(params.connections), tonumber(params.depth)
    local requests = requests_for(params)
    if requests % connections ~= 0 or requests / connections < depth then
        fail("--requests " .. requests .. " is no multiple of --connections with at least --depth for each")
    end
    if params.protocol == "h1" and depth > 1 then
        fail("--depth " .. depth .. ": an upload on HTTP/1.1 has its connection for itself")
    end
    local slots, places = connections * depth, tonumber(params.places)
    if params.route == "read-sync" and params.protocol == "h2" and places < slots
        and depth * tonumber(params.size) >= CONNECTION_WINDOW then
        fail("--route read-sync: uploads without a place could fill the window of their connection")
    end
    if params["hold-us"] ~= "0" and not has_places(params) then
        fail("--hold-us: --route " .. params.route .. " has no place to hold")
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
    local r = binary_with(result.options(nil), "server-upload", argv):ok()
    local child = result.parse(r, {
        "setup_ms", "window_ms", "teardown_ms", "requests", "answered",
        "mb_per_s", "server_cpu_us_per_request", "client_cpu_ms",
        "client_busiest_thread", "first_done_ms", "latency_p50_us",
        "latency_p99_us", "rss_open_kib", "rss_peak_kib",
    }, keys)
    for _, name in ipairs(NAMES) do
        local got = child[string.gsub(name, "-", "_")]
        if (name ~= "places" or has_places(params)) and tostring(got) ~= params[name] then
            fail("the child reports " .. name .. " " .. tostring(got) .. ", not " .. params[name])
        end
    end
    if child.requests ~= tonumber(argv.requests) or child.answered ~= child.requests then
        fail("the child reports " .. tostring(child.answered) .. " replies to "
            .. tostring(child.requests) .. " uploads, not " .. argv.requests)
    end
    record.child = child
    result.per_op(child, child.requests)
end
