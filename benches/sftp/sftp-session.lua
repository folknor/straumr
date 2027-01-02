-- Open and immediately close --sessions sessions across --concurrency
-- threads or Tokio tasks. Each session includes its own peer thread.
-- Sessions beside them sit idle or wait in close for a dropped file's
-- CLOSE reply. The peers release those replies after the window.
-- The open and close means exclude joining the peers. The window includes it.

local result = require("result")
local contract = require("catalog")("sftp-session")
local plan = require("sftp")

function validate(params, keys)
    contract.check(params, keys, { sessions = params.sessions or plan.sessions })
end

function bench(params, keys)
    local sessions = params.sessions or plan.sessions
    local r = contract.run(result.options(), params, keys, {
        sessions = sessions,
        beside = params.beside or plan.beside,
        ["beside-as"] = params.beside_as or plan.beside_as,
    }):ok()
    local child = contract.parse(r, keys)
    if child.sessions_done ~= tonumber(sessions) then
        fail("the child closed " .. child.sessions_done .. " sessions")
    end
    if tonumber(params.concurrency) > 1 and child.peak_sessions < 2 then
        fail("the sessions did not go on at once")
    end
    if child.beside ~= tonumber(params.beside or plan.beside) or child.beside_after ~= child.beside then
        fail(child.beside_after .. " sessions beside were left at the end of the window")
    end
    result.derive(child, "ms_per_session", child.window_ms / child.sessions_done)
    record.child = child
    result.per_op(child, child.sessions_done)
end
