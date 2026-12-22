-- http-idle measures wake-ups on pooled HTTP client connections. The
-- instrument opens --connections to a separate loopback peer process,
-- finishes the setup requests and observes the idle pool for --seconds.
-- Pool expiry and the idle timeout fall a day beyond the window. HTTP/2
-- pings and TCP keepalive are off.
--
-- The session pump used to schedule a wake every max(total_timeout, 1s)
-- even with no deadline due. With total_timeout set to one second this
-- cost 6,000 timer arms over 60 seconds on 100 idle connections. Watch
-- timers_armed for a recurrence. The pump could replace a timer before
-- polling it to completion, so timers_fired alone missed those wakes.
-- knob_tick_fallback_ms records the old interval for comparison.
--
-- This bench runs one iteration and its result is its record and the
-- window phase: the window is a fixed observation, so the wall says
-- nothing. Read, from record.child:
--
--   timers_armed, timers_cancelled, timers_fired, timer_polls  the client's
--       Clock, counted in the window: constructions, drops before firing
--       (replacements included), completions counted once, polls
--   *_per_conn_s                                               the same per
--       idle connection-second
--   shutdown_ms                                                dropping the
--       client until its pumps ended, after the counts were read
--
-- and the client process's CPU time and wakes over the window (the peer is
-- another process) from `brokkr sidecar UUID`, the WINDOW_START..WINDOW_END
-- phase: avg_cores, vol_cs_delta, nonvol_cs_delta.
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
    "timers_fired", "timer_polls", "shutdown_ms", "knob_total_timeout_ms",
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
