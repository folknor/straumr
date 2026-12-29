-- sftp-ops: --count requests over one SFTP session, each sent when the one
-- before is answered. So this is the cost of a round trip: a request encoded,
-- handed to whoever writes, the other side woken, the reply read and matched.
--
-- With the blocking driver every call waits on its condition variable while
-- two threads read and write, and each wait has a deadline. This is the
-- baseline for a change of how time is kept there: --clock tokio shows what it
-- costs already to wait with the timers of a clock. timers_armed says how many
-- were made, from the handshake to the close. A wait for the same deadline as
-- the one before keeps its timer. Leave out --rtt for that.
--
-- stat only asks. chmod and rename are changes, which the session keeps an
-- account of until the call returns. rename moves one file back and forth.
--
-- The result is the child's wall; record.child.window_ms is the requests
-- alone, and us_per_op the time for each. With the io transport the server's
-- count of requests has to agree, with a process the last change must be on
-- the disk.
--
--   brokkr bench sftp-ops --op stat,chmod,rename --driver blocking,tokio
--   brokkr bench --rounds 6 --versus clock sftp-ops --clock own,tokio
--   brokkr bench --rounds 6 --commit A --commit B sftp-ops

local result = require("result")

function validate(params)
    if params.clock == "tokio" and params.driver == "tokio" then
        fail("--clock tokio is for the blocking driver; the Tokio one keeps that time anyway")
    end
    if params.transport ~= "process" and params.sftp_server ~= nil then
        fail("--sftp_server is for the process transport")
    end
    if params.rtt ~= nil and params.transport ~= "io" then
        fail("--rtt is for the io transport")
    end
    if params.rtt ~= nil and params.count == nil then
        fail("with --rtt nearly all the time is waiting: give --count")
    end
end

function preflight(params)
    if params.sftp_server ~= nil then
        local r = binary_with({ program = params.sftp_server, deadline = 10 }, "-h")
        if r.start_error then
            fail("sftp-server cannot run at " .. params.sftp_server .. ": " .. r.start_error)
        end
    end
end

function bench(params, keys)
    local count = params.count or "5000000"
    local r = binary_with(result.options(), "sftp-ops", {
        scratch = scratch("sftp"),
        op = params.op,
        driver = params.driver,
        transport = params.transport,
        ["sftp-server"] = params.sftp_server,
        clock = params.clock,
        ["rtt-ms"] = params.rtt or "0",
        count = count,
    }):ok()
    local child = result.parse(r, { "window_ms", "op", "count" }, keys)
    if child.count ~= tonumber(count) or child.op ~= params.op then
        fail("the child made " .. child.count .. " calls of " .. child.op)
    end
    if params.clock == "tokio" and (child.timers_armed or 0) == 0 then
        fail("no timer was armed on the clock that was given")
    end
    child.us_per_op = child.window_ms * 1000 / child.count
    record.child = child
    result.per_op(child, child.count)
end
