-- Linux only. Raise the descriptor limit above the connection count.
-- The window covers ten idle seconds and thirty with keepalive. The
-- client runs separately. Broadcast times span first to last delivery
-- timestamped by each receiving task. Slow setups that could mix pings into idle fail.
local result = require("result")
local contract = require("catalog")("ws-idle")

function validate(params, keys)
    contract.check(params, keys)
end

function bench(params, keys)
    local r = contract.run(result.options(nil, { deadline = 300 }), params, keys):ok()
    local child = contract.parse(r, keys)
    if child.connections ~= tonumber(params.connections) then
        fail("unexpected WebSocket connection count")
    end
    record.child = child
end
