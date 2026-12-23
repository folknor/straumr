-- sftp-idle measures wake-ups on idle blocking SFTP sessions over the
-- installed sftp-server. A stderr worker that checked its pipe every
-- 50 ms used to wake about 20 times a second per session. On Unix it
-- now waits in poll for stderr or a stop signal. Read the counts from
-- one observation window. Its duration is fixed.
--
-- --case idle opens --sessions sessions and makes no call for --seconds.
-- Its result is the sidecar's window phase: read `brokkr sidecar UUID`,
-- the WINDOW_START..WINDOW_END phase, and divide vol_cs_delta by sessions
-- x seconds for the wake-ups per idle session-second (avg_cores and
-- nonvol_cs_delta beside it). The record checks the workload:
-- live_sessions must equal sessions, and stderr_threads is how many
-- sftp-process workers the window held.
--
-- --case stop-to-join starts each server through sh, leaving a sleep that
-- holds the stderr pipe open for --hold seconds, as a ProxyCommand
-- grandchild can. The window closes every session and waits for the
-- workers to go. Read close_ms (the closes) and workers_gone_ms (until no
-- sftp-process thread is left). A worker that a held stderr strands shows
-- as workers_gone_ms near the hold and stderr_threads_left above zero;
-- holders_alive below sessions means a holder ended early, and the wait
-- may have been for that. Compare idle wins only with a stop-to-join run
-- of the same revision beside them.
--
--   brokkr bench sftp-idle --sessions 16 --seconds 60
--   brokkr bench sftp-idle --case stop-to-join

local result = require("result")

function validate(params)
    if params.case == "idle" and params.hold ~= nil then
        fail("--hold is for the stop-to-join case")
    end
    if params.case == "stop-to-join" and params.seconds ~= nil then
        fail("--seconds is for the idle case; stop-to-join waits at most --hold")
    end
end

function preflight(params)
    -- Unset, the instrument finds sftp-server where the repository's tests
    -- do, and fails with a clear message when it is missing.
    if params.sftp_server ~= nil then
        local r = binary_with({ program = params.sftp_server, deadline = 10 }, "-h")
        if r.start_error then
            fail("sftp-server cannot run at " .. params.sftp_server .. ": " .. r.start_error)
        end
    end
    if params.case == "stop-to-join" then
        -- The holder runs as sh -c '(exec sleep N) & ...', and teardown
        -- ends it with the kill program.
        local probes = { { "sh", "-c", "exit 0" }, { "sleep", "0", "0" }, { "kill", "-l", "9" } }
        for _, probe in ipairs(probes) do
            local p = binary_with({ program = probe[1], deadline = 10 }, probe[2], probe[3])
            if p.start_error then
                fail("stop-to-join needs " .. probe[1] .. " on PATH: " .. p.start_error)
            end
        end
    end
end

function bench(params)
    local args = {
        case = params.case,
        sessions = params.sessions,
        ["sftp-server"] = params.sftp_server,
    }
    local required = { "window_ms", "sessions" }
    if params.case == "idle" then
        args.seconds = params.seconds or "60"
        required = { "window_ms", "sessions", "live_sessions", "observation_s",
            "stderr_threads" }
    else
        args.hold = params.hold or "20"
        required = { "window_ms", "sessions", "close_ms", "workers_gone_ms",
            "stderr_threads_left", "holders_alive" }
    end
    local r = binary_with(result.options(), "sftp-idle", args):ok()
    local child = result.parse(r, required)
    if child.live_sessions ~= nil and child.live_sessions ~= child.sessions then
        fail("sessions ended during the window")
    end
    record.child = child
end
