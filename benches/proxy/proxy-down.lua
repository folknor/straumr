-- proxy-down: a silent proxy before a live one, under a deadline of the
-- caller's (--deadline-ms, the client's connect_timeout) that is shorter than the
-- connector's own 9 s. One request, and --following more, each of which opens a
-- connection. The result is the measured child's wall, which is nearly all
-- waiting: a change shows in whole shares of the deadline, not in percent.
--
-- The two proxies share the deadline, so the silent one is waited for half of
-- it. first_ms is the time to the first success. following_ms_* are of the
-- requests after it: a few tenths of a millisecond if the silent proxy was
-- remembered as down, and as long as the first if not. silent_dials_following
-- counts how many of them asked it, and silent_last_asked_by is the last one
-- that did, or 0.
--
-- --silence connect: nobody answers the connection request, as with a host that
-- is gone. The proxy is remembered as down if it had 1.5 s, so with 3000 or less
-- it is not. --silence reply: the proxy takes the connection and never answers
-- the CONNECT. When this was written the connector did not remember that one, so
-- each request paid for it, and --following is best kept small.
--
-- Both are asked with CONNECT. A forwarding proxy that says nothing is up to the
-- response timeout, which is not measured.
--
-- The checks: every request succeeded through the live proxy, and the silent
-- one was silent before and after the window.
--
--   brokkr bench proxy-down --deadline-ms 2000,5000
--   brokkr bench proxy-down --silence reply

local result = require("result")

local REQUIRED = {
    "setup_ms", "window_ms", "teardown_ms", "silence", "deadline_ms",
    "following", "first_ms", "following_ms_mean", "following_ms_min",
    "following_ms_max", "silent_dials_first", "silent_dials_following",
    "silent_last_asked_by", "live_dials",
}

function bench(params, keys)
    -- Every request may take the whole deadline.
    local most = (tonumber(params.following) + 1) * tonumber(params["deadline-ms"]) / 1000
    local r = binary_with(result.options(nil, { deadline = most + 60 }), "proxy-down", {
        silence = params.silence,
        ["deadline-ms"] = params["deadline-ms"],
        following = params.following,
        scratch = scratch("isolated"),
    }):ok()
    local child = result.parse(r, REQUIRED, keys)
    if child.silence ~= params.silence
        or child.deadline_ms ~= tonumber(params["deadline-ms"])
        or child.following ~= tonumber(params.following) then
        fail("the child ran another workload")
    end
    record.child = child
    result.per_op(child, child.following + 1)
end
