-- ws-blocking-idle: what blocking WebSocket connections cost while little or
-- nothing happens. Linux only. The instrument (straumr-bench ws-blocking-idle)
-- holds --connections of them, each with a thread that waits in `read`, for
-- --seconds. This is a fixed observation: the wall says nothing, and the result
-- is record.child and the window phase of `brokkr sidecar UUID`, whose
-- vol_cs_delta is the wakes and avg_cores the CPU time of the measured process.
-- The peer is another process.
--
-- Read, from record.child:
--
--   unused_bytes_per_connection    resident memory before the first message,
--       the thread and its stack included
--   resident_bytes_per_connection  the same at the end, what the allocator
--       keeps for later included. It can give more back than the connections
--       used, so take several runs, and the next figure for what is held
--   offered_bytes_per_connection   the buffer a waiting read has, exactly
--   reads, empty_reads, writes     calls of the driver on its stream, and per
--       connection-second. An empty read is a timeout that passed, and frees
--       the buffers, which the next read grows again
--   cpu_ticks                      CPU time, in ticks of the clock
--   messages_received, pings_answered
--   keepalive_pongs                answers to the Pings of --ping-interval
--   exchanges_due, exchanges_done  what the peer sent and was answered
--   first_answer_*, last_answer_*  microseconds from the sending of a burst or
--       a Ping to its first and its last answer, over all connections
--
-- The keepalive of a blocking connection runs when a read returns, so now it
-- needs --read-timeout, whose wakes it pays for: --ping-interval 5000
-- --read-timeout 100 has fifty for each Ping. With --read-timeout 0 it sends
-- none, and keepalive_pongs is 0. A keepalive that works by itself shows up
-- there, and has to need no more reads and wakes than Pings.
--
-- To compare a burst after quiet with one whose buffers were kept, take
-- --traffic messages with a --read-timeout below and above the --interval. For a
-- fixed number of such bursts, without the pause, there is ws-messages --empty.
--
-- The checks: all connections lived to the end, the peer had at least nine
-- answers for ten exchanges due and some on each connection, and a read timeout
-- shorter than the quiet did pass.
--
--   brokkr bench ws-blocking-idle --read-timeout 0,100,1000
--   brokkr bench ws-blocking-idle --ping-interval 5000 --read-timeout 0,100 --seconds 30
--   brokkr bench ws-blocking-idle --traffic messages --read-timeout 100,5000
--   brokkr bench ws-blocking-idle --traffic ping --interval 10 --read-timeout 1000

local result = require("result")

local WORDS = { "side", "traffic" }
local NUMBERS = { "connections", "interval", "burst", "size" }

local REQUIRED = {
    "setup_ms", "window_ms", "teardown_ms", "observation_s", "live_connections",
    "unused_bytes_per_connection", "resident_bytes_per_connection",
    "offered_bytes_per_connection", "cpu_ticks", "reads", "empty_reads", "writes",
    "messages_received", "pings_answered", "keepalive_pongs", "keepalive_pings",
    "exchanges_due", "exchanges_done", "neglected_connections",
}

function validate(params)
    if params.traffic ~= "silent" and tonumber(params.interval) >= tonumber(params.seconds) * 500 then
        fail("--interval is less than half of --seconds, so that every connection has traffic")
    end
end

function bench(params, keys)
    local args = {
        ["read-timeout"] = params["read-timeout"],
        ["ping-interval"] = params["ping-interval"],
        seconds = params.seconds,
    }
    for _, name in ipairs(WORDS) do args[name] = params[name] end
    for _, name in ipairs(NUMBERS) do args[name] = params[name] end
    local seconds = tonumber(params.seconds)
    local r = binary_with(result.options(nil, { deadline = seconds + 120 }), "ws-blocking-idle", args):ok()
    local child = result.parse(r, REQUIRED, keys)
    for _, name in ipairs(WORDS) do
        if child[name] ~= params[name] then
            fail("the child reports " .. name .. " " .. tostring(child[name]) .. ", not " .. params[name])
        end
    end
    for _, name in ipairs(NUMBERS) do
        if child[name] ~= tonumber(params[name]) then
            fail("the child reports " .. name .. " " .. tostring(child[name]) .. ", not " .. params[name])
        end
    end
    local timeout, pings = tonumber(params["read-timeout"]), tonumber(params["ping-interval"])
    if child.read_timeout ~= timeout or child.ping_interval ~= pings then
        fail("the child reports other timeouts")
    end
    if child.observation_s ~= seconds then
        fail("the child observed for " .. tostring(child.observation_s) .. " s, not " .. params.seconds)
    end
    if child.live_connections ~= child.connections then
        fail(tostring(child.live_connections) .. " connections were live at the end, not "
            .. params.connections)
    end
    -- When the peer is silent, or for as long as it is.
    local quiet = seconds * 1000
    if params.traffic ~= "silent" then
        quiet = tonumber(params.interval)
        if child.exchanges_due == 0 or child.exchanges_done < 0.9 * child.exchanges_due then
            fail("only " .. child.exchanges_done .. " of " .. child.exchanges_due .. " exchanges were answered")
        end
        if child.neglected_connections ~= 0 then
            fail(child.neglected_connections .. " connections answered nothing")
        end
    end
    if timeout > 0 and timeout * 2 <= quiet and child.empty_reads == 0 then
        fail("no read timed out, although the quiet is longer than the read timeout")
    end
    -- Where today's keepalive can send its Pings, it has to.
    if pings > 0 and timeout > 0 and pings + 2 * timeout <= quiet and child.keepalive_pongs == 0 then
        fail("the keepalive sent no Ping")
    end
    record.child = child
end
