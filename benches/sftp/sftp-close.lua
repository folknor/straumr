-- sftp-close: how long close() lasts when the server ignores the end of its
-- input, with SessionOptions::default(). --sessions sessions are closed at
-- once, on a thread each or in a task each. Each process stays until the
-- session kills it, so every close takes the default shutdown timeout.
--
-- This is an observation and no race: the window is that timeout, whatever it
-- is in the revision (shutdown_timeout_ms), plus what comes on top. Read
-- close_ms_min and close_ms_max against it: a close that takes much longer
-- than the timeout is a driver that comes late. last_close_began_ms says how
-- far apart they began. inputs_ended counts the servers that saw the end of
-- their input, processes_left those that were still there half a minute after,
-- which should be none. The sidecar's window phase has the cost of waiting:
-- avg_cores, and vol_cs_delta over sessions x seconds.
--
--   brokkr bench sftp-close --driver blocking,tokio-current
--   brokkr bench sftp-close --driver tokio-current --sessions 256

local result = require("result")
local contract = require("catalog")("sftp-close")

function preflight(params)
    if params.sftp_server ~= nil then
        local r = binary_with({ program = params.sftp_server, deadline = 10 }, "-h")
        if r.start_error then
            fail("sftp-server cannot run at " .. params.sftp_server .. ": " .. r.start_error)
        end
    end
    local p = binary_with({ program = "sh", deadline = 10 }, "-c", "exit 0")
    if p.start_error then
        fail("the server that stays needs sh on PATH: " .. p.start_error)
    end
end

function validate(params, keys)
    contract.check(params, keys)
end

function bench(params, keys)
    local r = contract.run(result.options(), params, keys, {
    }):ok()
    local child = contract.parse(r, keys)
    if child.sessions ~= tonumber(params.sessions) or child.inputs_ended ~= child.sessions then
        fail(child.inputs_ended .. " servers saw the end of their input")
    end
    if child.close_ms_min < child.shutdown_timeout_ms then
        fail("a close did not wait for its server")
    end
    if child.processes_left ~= 0 then
        fail(child.processes_left .. " processes outlived their session")
    end
    record.child = child
end
