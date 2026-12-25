-- proxy-tunnel: --chunks chunks of --chunk bytes through one open connection, to
-- see whether straumr-proxy's Tunnel costs anything per read or write. The
-- result is the measured child's wall.
--
-- Always compare two paths. Over TCP, socket is the same socket without
-- straumr-proxy, direct and connect are a tunnel around it. Most of the time
-- there is the kernel's and the peer's, so a wrapper has to be bad to show. Up
-- to a GiB goes through before the window, since the kernel gives a connection
-- larger buffers only as it is used, and gave less to one that a proxy had
-- answered on: without that, connect came out at half the speed of direct. In
-- memory, memory is a stream that takes and gives at once, and memory-tunnel the
-- same as a tunnel: the difference of their ns_per_call is what the tunnel puts
-- on each call, a few nanoseconds.
--
-- --api: the futures-io traits, a BlockingTunnel (TCP only), or tokio's traits
-- on a current-thread runtime. The blocking tunnel without TLS and its socket arm
-- are both a TimedSocket, so there a difference is noise or a new wrapper.
--
-- A read can give less than a chunk, so calls and partial_calls say how many
-- there were: with other numbers of calls the walls of two paths are not of the
-- same work, and ns_per_call is the better number. pending_polls are those that
-- had to wait. An upload ends when the peer has said that it got every byte.
--
-- A proxy with TLS puts records around the bytes, which tls-bulk measures.
--
--   brokkr bench proxy-tunnel --path memory,memory-tunnel --api async,tokio
--   brokkr bench --rounds 6 --versus path proxy-tunnel --path socket,connect

local result = require("result")

-- Enough for some seconds. The number for TCP falls with larger chunks, whose
-- bytes then are what takes the time.
local function chunks(path, chunk)
    if path == "memory" or path == "memory-tunnel" then
        return "1000000000"
    end
    if chunk <= 4096 then
        return "8000000"
    end
    return string.format("%d", math.floor(8000000 * 4096 / chunk))
end

local REQUIRED = {
    "setup_ms", "window_ms", "teardown_ms", "path", "api", "direction",
    "chunk", "chunks", "bytes", "calls", "partial_calls", "pending_polls",
    "ns_per_call",
}

function validate(params)
    if params.api == "blocking" and string.find(params.path, "^memory") then
        fail("--api blocking has no memory path: a blocking tunnel takes sockets only")
    end
end

function bench(params, keys)
    local count = params.chunks or chunks(params.path, tonumber(params.chunk))
    local r = binary_with(result.options(nil, { deadline = 600 }), "proxy-tunnel", {
        path = params.path,
        api = params.api,
        direction = params.direction,
        chunk = params.chunk,
        chunks = count,
        scratch = scratch("isolated"),
    }):ok()
    local child = result.parse(r, REQUIRED, keys)
    for _, name in ipairs({ "path", "api", "direction" }) do
        if child[name] ~= params[name] then
            fail("the child ran --" .. name .. " " .. tostring(child[name]))
        end
    end
    if child.bytes ~= tonumber(params.chunk) * tonumber(count) then
        fail("the child moved " .. tostring(child.bytes) .. " bytes")
    end
    if child.calls < tonumber(count) then
        fail(tostring(child.calls) .. " calls for " .. count .. " chunks")
    end
    record.child = child
    result.per_op(child, child.calls)
end
