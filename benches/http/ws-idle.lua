-- Linux only. Raise the descriptor limit above the connection count.
-- The window covers ten idle seconds and thirty with keepalive. The
-- client runs separately. Broadcast times span first to last delivery
-- timestamped by each receiving task. Slow setups that could mix pings into idle fail.
local result = require("result")

function bench(params, keys)
    local r = binary_with(result.options(nil, { deadline = 300 }), "ws-idle", {
        connections = params.connections,
    }):ok()
    local child = result.parse(r, {
        "setup_ms", "window_ms", "teardown_ms", "connections",
        "idle_bytes_per_connection", "idle_ticks", "keepalive_ticks",
        "broadcast_bytes_per_connection", "broadcast_1_ms", "broadcast_2_ms",
        "broadcast_3_ms", "broadcast_4_ms", "broadcast_5_ms",
    }, keys)
    if child.connections ~= tonumber(params.connections) then
        fail("unexpected WebSocket connection count")
    end
    record.child = child
end
