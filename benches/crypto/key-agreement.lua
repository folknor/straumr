-- key-agreement: --count times what one end of a key exchange computes: a new key
-- from the system's randomness, its public half as it goes on the wire, the peer's
-- key read and checked as it comes off the wire, and the secret. The peer's key is
-- the same each time. Setup checks once that the peer gets the same secret.
--
-- It goes to straumr_crypto::ec, below the handshake. That is the only way to a P-256
-- exchange here, which a client offers but no server of the crate takes. For the
-- others tls-negotiation has the whole handshake, and mlkem the other half of the
-- hybrids.
--
--   brokkr bench --dry-run key-agreement --group p384

local result = require("result")
local contract = require("catalog")("key-agreement")

-- For about 15 seconds, from rough calibration runs.
local DEFAULT_COUNT = { x25519 = 400000, p256 = 220000, p384 = 36000 }
local SHARE_BYTES = { x25519 = 32, p256 = 65, p384 = 97 }

function validate(params, keys)
    contract.check(params, keys)
end

function bench(params, keys)
    local count = DEFAULT_COUNT[params.group]
    if params.count ~= nil then
        count = tonumber(params.count)
    end
    local r = contract.run(result.options(params.mask), params, keys, {
        count = count,
    }):ok()
    local child = contract.parse(r, keys)
    if child.group ~= params.group or child.share_bytes ~= SHARE_BYTES[params.group] then
        fail("the child used " .. tostring(child.group) .. ", not " .. params.group)
    end
    record.child = child
    result.metrics({ us_per_op = child.window_ms * 1000 / count })
    result.per_op(child, count)
end
