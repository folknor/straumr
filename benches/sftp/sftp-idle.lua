-- Observe sessions over pipes for a fixed window. Read the sidecar's
-- window CPU and voluntary context switches per session-second.
-- The client makes no calls between the handshake and teardown.

local result = require("result")
local contract = require("catalog")("sftp-idle")

function validate(params, keys)
    contract.check(params, keys)
end

function bench(params, keys)
    local r = contract.run(result.options(), params, keys):ok()
    local child = contract.parse(r, keys)
    local count = tonumber(params.sessions)
    if child.sessions ~= count or child.live_sessions ~= count then
        fail("the sessions did not stay open throughout the window")
    end
    if child.read_threads ~= (params.driver == "blocking" and count or 0) then
        fail("unexpected reader thread count")
    end
    if child.observation_s < tonumber(params.seconds) then
        fail("the observation ended early")
    end
    record.child = child
end
