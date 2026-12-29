-- Fixed public inputs. The setup cross-check is outside the measured loop.
local result = require("result")

function bench(params, keys)
    local count = tonumber(params.count)
    local r = binary_with(result.options(params.mask), "p256-arithmetic", {
        part = params.part, count = count,
    }):ok()
    local child = result.parse(r, {
        "setup_ms", "window_ms", "teardown_ms", "part", "count",
    }, keys)
    if child.part ~= params.part or child.count ~= count then
        fail("unexpected P-256 operation or count")
    end
    record.child = child
    record.kv = { ns_per_op = child.window_ms * 1000000 / count }
    result.per_op(child, count)
end
