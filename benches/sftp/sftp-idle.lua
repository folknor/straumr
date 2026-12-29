-- sftp-idle measures wake-ups on idle SFTP sessions over the installed
-- sftp-server. A stderr worker that checked its pipe every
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
-- straumr-stderr workers the window held.
--
-- --case stop-to-join starts each server through sh, leaving a helper that
-- holds the stderr pipe open for --hold seconds, as a ProxyCommand
-- grandchild can. The window closes every session and waits for the
-- workers to go. Read close_ms (the closes) and workers_gone_ms (until no
-- straumr-stderr thread is left). A worker that a held stderr strands shows
-- as workers_gone_ms near the hold and stderr_threads_left above zero;
-- holders_alive below sessions means a holder ended early, and the wait
-- may have been for that. Compare idle wins only with a stop-to-join run
-- of the same revision beside them.
--
-- --driver tokio does both with the Tokio driver, all sessions on one runtime
-- on one thread. A task takes the place of each stderr worker: read
-- stderr_tasks and stderr_tasks_left. All tasks of the runtime are counted,
-- so one that is left can also be waiting for a process.
--
--   brokkr bench sftp-idle --sessions 16 --seconds 60
--   brokkr bench sftp-idle --driver tokio
--   brokkr bench sftp-idle --case stop-to-join

local result = require("result")
local plan = require("sftp")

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
        local p = binary_with({ program = "sh", deadline = 10 }, "-c", "exit 0")
        if p.start_error then
            fail("stop-to-join needs sh on PATH: " .. p.start_error)
        end
    end
end

function bench(params, keys)
    -- What reads the stderr of a session, by driver.
    local reader = params.driver == "tokio" and "stderr_tasks" or "stderr_threads"
    local args = {
        case = params.case,
        driver = params.driver or plan.driver,
        sessions = params.sessions,
        ["sftp-server"] = params.sftp_server,
    }
    local required = { "window_ms", "sessions" }
    if params.case == "idle" then
        args.seconds = params.seconds or plan.seconds
        required = { "window_ms", "sessions", "live_sessions", "observation_s",
            reader }
    else
        args.hold = params.hold or plan.hold
        required = { "window_ms", "sessions", "close_ms", "workers_gone_ms",
            reader, reader .. "_left", "holders_alive" }
    end
    local r = binary_with(result.options(), "sftp-idle", args):ok()
    local child = result.parse(r, required, keys)
    if child.live_sessions ~= nil and child.live_sessions ~= child.sessions then
        fail("sessions ended during the window")
    end
    if child[reader] ~= child.sessions then
        fail("expected one stderr worker or task per session")
    end
    record.child = child
end
