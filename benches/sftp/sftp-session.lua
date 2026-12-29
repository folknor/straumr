-- sftp-session: --sessions SFTP sessions that open and are closed at once, so
-- each is a process started, the handshake, the end of the server's input, and
-- the wait for the process to end. With the io transport there is no process:
-- what is left is the driver's threads or buffers, the handshake, the end, and
-- a thread of the instrument for each server.
--
-- --concurrency sessions go on at once, on as many threads for the blocking
-- driver and in as many tasks on one thread for the Tokio one. That thread
-- also starts the processes, one after another, so the two drivers do not
-- compare there: compare each with itself.
--
-- --beside sessions more are there the whole time. As closing they wait in
-- close() for processes that have seen the end of their input and stay. On
-- Linux each waits for a descriptor of its own process, the Tokio driver in a
-- task and the blocking one on its writing thread. In revisions without that, and
-- where the system refuses it, they look by themselves up to every 50 ms, and on
-- Tokio every process that ends wakes all the tasks. As idle they are open and
-- nobody waits, which is what as many sessions cost without the close. So what it costs
-- that 256 sessions wait in close rather than idle is
--   (window at --beside 256 --beside_as closing) - (the same as idle)
-- and the sidecar's window phase has the CPU and the wake-ups (avg_cores,
-- vol_cs_delta). How many wake-ups an ending process causes is not counted.
--
-- The result is the child's wall, which with --beside has as many starts and
-- ends more than the window: take record.child.window_ms then. open_ms_mean and
-- close_ms_mean are for one session as its caller sees it; close of the
-- blocking driver includes the pause before it looks at the process again, where
-- nothing tells it of the end. All
-- sessions beside have to be there still when the window ends (beside_after).
--
--   brokkr bench sftp-session --driver blocking,tokio
--   brokkr bench sftp-session --driver tokio --concurrency 1,64
--   brokkr bench sftp-session --driver tokio --beside 256 --beside_as idle,closing
--   brokkr bench sftp-session --transport io --driver blocking,tokio --sessions 409600
--
-- The default takes half a minute one after another over processes. Many at
-- once, and without processes, need more sessions for a time that counts.

local result = require("result")
local plan = require("sftp")

function validate(params)
    if params.clock == "tokio" and params.driver == "tokio" then
        fail("--clock tokio is for the blocking driver; the Tokio one keeps that time anyway")
    end
    if params.transport ~= "process" and (params.sftp_server ~= nil or params.beside ~= nil) then
        fail("--sftp_server and --beside are for the process transport")
    end
    if params.beside == nil and params.beside_as ~= nil then
        fail("--beside_as says what the --beside sessions do")
    end
    if tonumber(params.sessions or plan.sessions) % tonumber(params.concurrency) ~= 0 then
        fail("--sessions is no multiple of --concurrency")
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
    local sessions = params.sessions or plan.sessions
    local r = binary_with(result.options(), "sftp-session", {
        driver = params.driver,
        transport = params.transport,
        ["sftp-server"] = params.sftp_server,
        clock = params.clock,
        ["rtt-ms"] = "0",
        sessions = sessions,
        concurrency = params.concurrency,
        beside = params.beside or plan.beside,
        ["beside-as"] = params.beside_as or plan.beside_as,
    }):ok()
    local child = result.parse(r, { "window_ms", "sessions_done", "peak_sessions",
        "beside", "beside_after", "open_ms_mean", "close_ms_mean" }, keys)
    if child.sessions_done ~= tonumber(sessions) then
        fail("the child closed " .. child.sessions_done .. " sessions")
    end
    if tonumber(params.concurrency) > 1 and child.peak_sessions < 2 then
        fail("the sessions did not go on at once")
    end
    if child.beside ~= tonumber(params.beside or plan.beside) or child.beside_after ~= child.beside then
        fail(child.beside_after .. " sessions beside were left at the end of the window")
    end
    child.ms_per_session = child.window_ms / child.sessions_done
    record.child = child
    result.per_op(child, child.sessions_done)
end
