local result = require("result")
local contract = require("catalog")("sftp-ssh")

function validate(params, keys)
    contract.check(params, keys)
end

function bench(params, keys)
    local r = contract.run(result.options(), params, keys):ok()
    local child = contract.parse(r, keys)
    local n = tonumber(params.sessions)
    if child.sessions ~= n or child.sessions_done ~= n then
        fail("not every encrypted session completed")
    end
    if child.bytes ~= (params.arm == "upload" and n * 1048576 or 0) then
        fail("wrong encrypted upload size")
    end
    if params.arm == "idle" and child.window_ms < 10000 then
        fail("idle observation ended early")
    end
    if params.arm == "stall" and child.window_ms < 100 then
        fail("stalled shutdown did not wait for its deadline")
    end
    record.child = child
end
