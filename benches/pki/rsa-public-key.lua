-- rsa-public-key calls BoxedRsaPrivateKey::public_key() repeatedly on one
-- committed key. Setup loads the PKCS#1 PEM and checks its modulus size.
-- Each call clones the stored public key, including its precomputed
-- Montgomery context. The loop passes each clone through black_box and
-- drops it, so the window includes both the copy and the drop.
--
-- --bits picks the modulus size. --count overrides DEFAULT_COUNT for that
-- size. Compare runs with the same size and count. The child's wall time
-- determines the rank. record.child.window_ms covers the loop alone.
--
-- record.child carries count and modulus_bits.
--
--   brokkr bench rsa-public-key --bits all

local result = require("result")

local DEFAULT_COUNT = { ["2048"] = 6300000, ["3072"] = 3000000, ["4096"] = 1750000 }

function bench(params, keys)
    local count = params.count or DEFAULT_COUNT[keys.bits]
    if count == nil then
        fail("no default count for " .. keys.bits .. " bits; give --count")
    end
    local r = binary_with(result.options(nil), "rsa-public-key", {
        key = params.key.file,
        bits = keys.bits,
        count = count,
    }):ok()
    local child = result.parse(r, { "window_ms", "count", "modulus_bits" }, keys)
    if child.count ~= tonumber(count) then
        fail("the instrument ran " .. tostring(child.count) .. " calls, not " .. tostring(count))
    end
    if child.modulus_bits ~= tonumber(keys.bits) then
        fail("the key has " .. tostring(child.modulus_bits) .. " bits, not " .. keys.bits)
    end
    record.child = child
    result.per_op(child, child.count)
end
