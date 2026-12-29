-- server-idle: what --connections connections cost a web server that has nothing
-- to do for any of them. The instrument (straumr-bench server-idle, Linux only)
-- runs the server, and a process of its own holds the clients, so what is read
-- here is the server's. Raise the descriptor limit above the connection count.
--
-- --server blocking is web::blocking::Server, tokio web::runtime::Server on a
-- current-thread runtime, callback straumr_server::blocking::Server. --state
-- is where the connections are:
--
--   idle      kept alive after a request
--   async     in a handler that awaits; the blocking server has no thread for it
--   sync      in a synchronous handler, in ContextInfo::wait_stop, or on the
--             callback server in blocking::Context::wait: a thread each
--   watched   the same on a callback server with cancel_on_disconnect, which
--             waits for the client to leave too
--   session   parked in Reply::session, as a WebSocket is, on the blocking server
--   stalled   in the middle of a streamed reply of a MiB, on a Unix socket, to a
--             client that has stopped reading. HTTP/1.1 has a thread for it on
--             the blocking server
--
-- This bench runs one iteration, and its result is its record and the window
-- phase: the window is a fixed observation, so the wall says nothing. Read, from
-- record.child:
--
--   bytes_per_connection         resident memory above that of the server after
--       one connection has come and gone, when the window opens; at its end in
--       end_bytes_per_connection, with what the instrument has noted of each
--       thread by then. The memory of the system for sockets and
--       threads is not in it, and that of a thread's stack is. So are a few dozen
--       bytes that the instrument keeps for each connection
--   warm_bytes_per_connection    idle and session: the same some seconds
--       earlier, after an exchange on each. The threads that made it have ended by
--       then (threads_warm). What is above bytes_per_connection was given back only
--       after a time. The web servers let go of what a connection has in buffers
--       above knob_idle_buffer_bytes as soon as it waits for its next request.
--       Letting go of a block need not return it to the system
--   trimmed_bytes_per_connection    the same after the window, once the allocator was
--       told to give back every page that has nothing in it (malloc_trim, glibc alone).
--       What bytes_per_connection has above this is free memory that the allocator
--       keeps, which the process uses again before it asks for more
--   live_bytes_per_connection, live_warm_bytes_per_connection    with --build
--       allocations alone: how many more bytes of the heap are in use than before
--       the connections came, at the same two moments. That is the server's state
--       and buffers, without stacks and whatever the allocator has beside them,
--       and what the instrument notes of each connection
--   live_sizes, live_warm_sizes    the same by size of block, as SIZE*COUNT, those that
--       weigh most first. One that comes about as often as there are connections is
--       part of each. omitted and overflow give net counts beyond the top 32 and
--       outside the size table respectively
--   threads_*                    of the process, two of them the instrument's.
--       threads_baseline is without any connection
--   cpu_ticks                    CPU time over the window, in clock ticks
--   voluntary_switches           how often a thread went to sleep, and so close
--       to how often one was woken, over switches_over_ms, a little longer than
--       the window. Only of threads that were there at both ends: see
--       threads_seen_only_at_start and _at_end, which should be zero
--
-- `brokkr sidecar UUID` has CPU time and context switches of the
-- WINDOW_START..WINDOW_END phase too, sampled from outside.
--
-- With few connections the baseline's own noise, some hundred KiB, is a good part
-- of the bytes for each. Take thousands to compare revisions by memory. A state
-- with a thread each takes 4096 at most, watched and stalled 1000.
--
-- The checks: as many handlers or sessions as connections were waiting at both
-- ends of the window and none had ended. A stalled reply had begun, was not
-- over and did not move. The observation took as long as asked. Afterwards every
-- client got its reply, or another one, on the connection it had all along. The
-- time a server allows a client is a day in all of this, so what its timers cost
-- when they run out is not in it.
--
--   brokkr bench server-idle --server blocking,tokio --protocol h1,h2 --connections 10000
--   brokkr bench server-idle --server blocking,tokio --protocol h1,h2 --build allocations
--   brokkr bench server-idle --server blocking,tokio --state async,sync
--   brokkr bench server-idle --server callback --state sync,watched
--   brokkr bench server-idle --state session --connections 10000
--   brokkr bench server-idle --server blocking,tokio --state stalled
--
-- Between revisions, compare a figure of the record and not the wall:
--
--   brokkr bench --rounds 3 --commit A --commit B server-idle --protocol h2 --connections 10000
--   brokkr results --invocation ID --metric kv.bytes_per_connection
--
-- with kv.live_bytes_per_connection and kv.live_warm_bytes_per_connection in the
-- allocations build, kv.threads, kv.cpu_ticks and kv.voluntary_switches_per_connection_s beside it.

local result = require("result")

local WEB = { blocking = true, tokio = true }
local STATES = {
    idle = { blocking = true, tokio = true, callback = true },
    async = WEB,
    sync = { blocking = true, tokio = true, callback = true },
    watched = { callback = true },
    session = { blocking = true },
    stalled = WEB,
}
local H2 = { idle = true, async = true, sync = true }
-- As in the instrument.
local TOLERANCE_MS = 1000

function validate(params)
    if not STATES[params.state][params.server] then
        fail("--server " .. params.server .. " has no --state " .. params.state)
    end
    if params.protocol == "h2" and not (WEB[params.server] and H2[params.state]) then
        fail("--protocol h2 is for idle, async and sync on the web servers")
    end
    local most = 10000
    if params.state == "watched" or params.state == "stalled" then
        most = 1000
    elseif params.state == "sync" or params.server == "callback" then
        most = 4096
    end
    if tonumber(params.connections) > most then
        fail("--connections " .. params.connections .. ": at most " .. most .. " here")
    end
end

local REQUIRED = {
    "setup_ms", "window_ms", "teardown_ms", "server", "state", "protocol",
    "connections", "observation_s",
    "resident_baseline_kib", "bytes_per_connection", "end_bytes_per_connection",
    "threads_baseline", "threads_start", "threads_end",
    "threads_seen_only_at_start", "threads_seen_only_at_end", "cpu_ticks",
    "voluntary_switches", "voluntary_switches_per_connection_s", "switches_over_ms",
}

function bench(params, keys)
    local seconds = tonumber(params.seconds)
    local r = binary_with(result.options(nil, { deadline = seconds + 600 }), "server-idle", {
        connections = params.connections,
        protocol = params.protocol,
        seconds = params.seconds,
        server = params.server,
        state = params.state,
    }):ok()
    local child = result.parse(r, REQUIRED, keys)
    for _, name in ipairs({ "server", "state", "protocol" }) do
        if child[name] ~= params[name] then
            fail("the child reports " .. name .. " " .. tostring(child[name]) .. ", not " .. params[name])
        end
    end
    if child.connections ~= tonumber(params.connections) then
        fail("the child reports " .. tostring(child.connections) .. " connections, not " .. params.connections)
    end
    local asked = seconds * 1000
    if child.observation_s ~= seconds or child.window_ms < asked or child.window_ms > asked + TOLERANCE_MS then
        fail("the window took " .. tostring(child.window_ms) .. " ms, not " .. asked)
    end
    if params.state == "idle" or params.state == "session" then
        for _, name in ipairs({ "warm_bytes_per_connection", "threads_warm" }) do
            if child[name] == nil then
                fail("the instrument printed no " .. name)
            end
        end
    end
    if keys.build == "allocations" then
        if child.live_bytes_per_connection == nil then
            fail("the instrument printed no live_bytes_per_connection in the allocations build")
        end
        if child.warm_bytes_per_connection ~= nil and child.live_warm_bytes_per_connection == nil then
            fail("the instrument printed no live_warm_bytes_per_connection in the allocations build")
        end
    end
    record.child = child
    record.kv = {
        bytes_per_connection = child.bytes_per_connection,
        trimmed_bytes_per_connection = child.trimmed_bytes_per_connection,
        live_bytes_per_connection = child.live_bytes_per_connection,
        live_warm_bytes_per_connection = child.live_warm_bytes_per_connection,
        threads = child.threads_start,
        cpu_ticks = child.cpu_ticks,
        voluntary_switches_per_connection_s = child.voluntary_switches_per_connection_s,
    }
end
