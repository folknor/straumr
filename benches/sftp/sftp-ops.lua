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
--   brokkr bench sftp-ops --op stat,chmod,rename --driver blocking,tokio-current
--   brokkr bench --rounds 6 --versus clock sftp-ops --clock own,tokio
--   brokkr bench --rounds 6 --commit A --commit B sftp-ops

local result = require("result")
local contract = require("catalog")("sftp-ops")
local plan = require("sftp")

function preflight(params)
    if params.sftp_server ~= nil then
        local r = binary_with({ program = params.sftp_server, deadline = 10 }, "-h")
        if r.start_error then
            fail("sftp-server cannot run at " .. params.sftp_server .. ": " .. r.start_error)
        end
    end
end

function validate(params, keys)
    contract.check(params, keys)
end

function bench(params, keys)
    local count = params.count or plan.count
    local r = contract.run(result.options(), params, keys, {
        scratch = scratch("sftp"),
        count = count,
    }):ok()
    local child = contract.parse(r, keys)
    if child.count ~= tonumber(count) or child.op ~= params.op then
        fail("the child made " .. child.count .. " calls of " .. child.op)
    end
    if params.clock == "tokio" and (child.timers_armed or 0) == 0 then
        fail("no timer was armed on the clock that was given")
    end
    result.derive(child, "us_per_op", child.window_ms * 1000 / child.count)
    record.child = child
    result.per_op(child, child.count)
end
