-- ct-eq: --count calls of [u8]::ct_eq (straumr_crypto::ct) on --len-byte
-- buffers, cycling through a batch of pairs made opaque with black_box,
-- every result consumed and checked (all match for --equal yes, none for
-- no, where the pairs differ in the last byte). Compare bytes= / window_ms
-- across lengths to see the cost of the optimisation barriers. The old
-- loop paid for one per byte. The word loop protects the accumulated
-- difference and the final Choice once each. Lengths such as 47 also
-- exercise the tail after the last whole word.
--
-- Unset, --count is 240e9 / --len, so every length compares about the same
-- number of bytes. ct_eq has no CPU dispatch.
--
--   brokkr bench --dry-run ct-eq --len 47 --equal no

local result = require("result")
local contract = require("catalog")("ct-eq")

local DEFAULT_BYTES = 240000000000

local function count_for(params)
    if params.count ~= nil then
        return tonumber(params.count)
    end
    return math.floor(DEFAULT_BYTES / tonumber(params.len))
end

function validate(params, keys)
    contract.check(params, keys, { count = count_for(params, keys) })
end

function bench(params, keys)
    local count = count_for(params)
    local r = contract.run(result.options(), params, keys, {
        count = count,
    }):ok()
    local child = contract.parse(r, keys)
    if child.len ~= tonumber(params.len) or child.equal ~= params.equal then
        fail("the child compared other buffers than asked for")
    end
    record.child = child
    result.per_op(child, count)
end
