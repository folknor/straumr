-- Fixed public inputs. The setup cross-check is outside the measured loop.
local result = require("result")
local contract = require("catalog")("p256-arithmetic")

function validate(params, keys)
    contract.check(params, keys)
end

function bench(params, keys)
    local count = tonumber(params.count)
    local r = contract.run(result.options(params.mask), params, keys, {
        part = params.part, count = count,
    }):ok()
    local child = contract.parse(r, keys)
    if child.part ~= params.part or child.count ~= count then
        fail("unexpected P-256 operation or count")
    end
    record.child = child
    result.metrics({ ns_per_op = child.window_ms * 1000000 / count })
    result.per_op(child, count)
end
