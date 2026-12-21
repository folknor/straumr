-- rsa-public-key: a fixed count of BoxedRsaPrivateKey::public_key() calls on
-- one committed RSA key (straumr-bench rsa-public-key). The key is loaded
-- from its PEM before the window; each result goes through black_box and
-- is dropped inside the loop, so the build and the free are both timed.
-- Today each call builds the public key's Montgomery context (R^2 mod n)
-- afresh, which the private key already holds for the same modulus.
--
-- --bits picks 2048, 3072 or 4096; --count overrides the calls, which
-- otherwise come from DEFAULT_COUNT, sized for about a minute on a modern
-- x86 host. The rank is the child's wall; record.child.window_ms is the
-- window alone. Pair runs of one size only.
--
-- record.child carries count and modulus_bits. With --evidence on it adds
-- the ctr_* deltas over the window: ctr_rsa_public_key_builds and
-- ctr_mont_modulus_builds (one each per call today; zero Montgomery
-- builds once the context is shared) and alloc_*.
--
--   brokkr bench rsa-public-key --bits all

local result = require("result")

-- About a minute each at the calibration runs' 9.5, 20 and 34 us a call.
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
    local child = result.parse(r, { "window_ms", "count", "modulus_bits" })
    if child.count ~= tonumber(count) then
        fail("the instrument ran " .. tostring(child.count) .. " calls, not " .. tostring(count))
    end
    if child.modulus_bits ~= tonumber(keys.bits) then
        fail("the key has " .. tostring(child.modulus_bits) .. " bits, not " .. keys.bits)
    end
    record.child = child
end
