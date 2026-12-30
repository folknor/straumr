local result = require("result")
local contract = require("catalog")("server-cancel")

function validate(params, keys)
    contract.check(params, keys)
end

function bench(params, keys)
    local count = tonumber(params.count)
    local r = contract.run(result.options(nil, { deadline = 180 }), params, keys, { count = count }):ok()
    local child = contract.parse(r, keys)
    for _, name in ipairs({ "connections", "completed", "cancelled", "retired" }) do
        if child[name] ~= count then fail("unexpected " .. name) end
    end
    record.child = child
    result.metrics({ us_per_connection = child.window_ms * 1000 / count })
    result.per_op(child, count)
end
