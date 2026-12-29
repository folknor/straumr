local result = require("result")

function bench(params, keys)
    local count = tonumber(params.count)
    local r = binary_with(result.options(nil, { deadline = 180 }), "server-cancel", { count = count }):ok()
    local child = result.parse(r, {
        "setup_ms", "window_ms", "teardown_ms", "connections", "completed", "cancelled", "retired",
    }, keys)
    for _, name in ipairs({ "connections", "completed", "cancelled", "retired" }) do
        if child[name] ~= count then fail("unexpected " .. name) end
    end
    record.child = child
    record.kv = { us_per_connection = child.window_ms * 1000 / count }
    result.per_op(child, count)
end
