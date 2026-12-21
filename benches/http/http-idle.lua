-- http-idle: PERF-007, the wakes an idle HTTP client connection costs. The
-- instrument (straumr-bench http-idle) opens --connections pooled
-- connections to a loopback peer it runs as a process of its own, lets
-- them go idle, and observes them for a fixed --seconds with no request in
-- flight. Every client deadline but the session tick's fallback
-- (now + total_timeout.max(1s)) is pushed beyond the window: pool expiry
-- and idle timeout a day out, no HTTP/2 ping, no TCP keepalive, and
-- total_timeout at the one-second floor, recorded as knob_*.
--
-- This bench runs one iteration and its record is the result: the window
-- is a fixed observation, so the wall says nothing. Read, from
-- record.child:
--
--   timers_armed, timers_cancelled, timers_fired, timer_polls  the client's
--       Clock, counted in the window: constructions, drops before firing
--       (replacements included), completions counted once, polls
--   process_utime_ticks, process_stime_ticks,
--   process_voluntary_switches                                 the client
--       process over the window (the peer is another process)
--   pump_*                                                     the session
--       pump threads alone, with --deadline no
--   *_per_conn_s                                               the same per
--       idle connection-second
--   shutdown_ms                                                dropping the
--       client until its pumps ended, after the counts were read
--
-- Today's client arms and fires about one timer per connection per second;
-- a client that arms nothing for an idle connection shows none.
--
-- --deadline yes adds one connection carrying a request the peer never
-- answers, with a head timeout of half the observation, so a change that
-- also drops wakes a deadline needs shows: the child fails unless that
-- request failed by its head timeout, and reports deadline_fired_ms and
-- deadline_late_ms against deadline_expected_ms.
--
--   brokkr bench http-idle --protocol h1,h2
--   brokkr bench http-idle --protocol h2 --connections 1000 --deadline yes

local result = require("result")

local REQUIRED = {
    "setup_ms", "window_ms", "teardown_ms", "connections", "live_connections",
    "connections_dialed", "observation_s", "timers_armed", "timers_cancelled",
    "timers_fired", "timer_polls", "process_utime_ticks", "process_stime_ticks",
    "process_voluntary_switches", "shutdown_ms", "knob_total_timeout_ms",
    "knob_tick_fallback_ms",
}

function bench(params)
    local seconds = tonumber(params.seconds)
    local r = binary_with(result.options(nil, { deadline = seconds + 300 }), "http-idle", {
        protocol = params.protocol,
        connections = params.connections,
        seconds = params.seconds,
        deadline = params.deadline,
    }):ok()
    local child = result.parse(r, REQUIRED)
    local expected = tonumber(params.connections)
    if params.deadline == "yes" then
        expected = expected + 1
        if child.deadline_fired_ms == nil then
            fail("the deadline arm reported no deadline")
        end
    end
    if child.connections_dialed ~= expected then
        fail("the child dialed " .. tostring(child.connections_dialed)
            .. " connections, not " .. tostring(expected))
    end
    if child.live_connections ~= expected then
        fail(tostring(child.live_connections) .. " connections were live when the window opened, not "
            .. tostring(expected))
    end
    if child.observation_s ~= seconds then
        fail("the child observed for " .. tostring(child.observation_s) .. " s, not " .. params.seconds)
    end
    record.child = child
end
