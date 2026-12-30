-- cert-issue makes the leaf of web-verify again and again, with its names, its key
-- and its 10 extensions, and another serial number each time.
--
-- --work issue is Certificate::issue_with_extensions, encoding and signature.
-- --work prepare is Certificate::prepare, which stops before the signature and is
-- the encoder alone. --key picks the key that signs, and with it the algorithm:
-- ECDSA with the hash of its curve, PKCS#1 v1.5 over SHA-256 for RSA, or ML-DSA
-- with fresh randomness.
--
-- The extensions are encoded before the window, as they are what a caller hands
-- in. Setup checks the signature of one certificate, and that prepare and issue
-- encode the same. Compare runs with the same work, key and count. The child's
-- wall time determines the rank. record.child.window_ms covers the loop alone.
-- record.child carries count, work, issuer_key, extensions and tbs_bytes.
--
--   brokkr bench cert-issue --work prepare
--   brokkr bench cert-issue --key ecdsa-p384,rsa3072

local result = require("result")
local contract = require("catalog")("cert-issue")

local DEFAULT_COUNT = {
    issue = {
        ["ecdsa-p256"] = 1100000, ["ecdsa-p384"] = 190000, rsa2048 = 24000, rsa3072 = 8000,
        mldsa65 = 50000,
    },
    prepare = {
        ["ecdsa-p256"] = 6000000, ["ecdsa-p384"] = 6000000, rsa2048 = 6000000, rsa3072 = 6000000,
        mldsa65 = 6000000,
    },
}

function validate(params, keys)
    contract.check(params, keys)
end

function bench(params, keys)
    local count = params.count or DEFAULT_COUNT[params.work][keys.key]
    if count == nil then
        fail("no default count for " .. keys.key .. "; give --count")
    end
    local r = contract.run(result.options(nil), params, keys, {
        key = params.plain.file,
        count = count,
    }):ok()
    local child = contract.parse(r, keys)
    if child.work ~= params.work or child.issuer_key ~= keys.key then
        fail("the instrument did " .. tostring(child.work) .. " with "
            .. tostring(child.issuer_key) .. ", not " .. params.work .. " with " .. keys.key)
    end
    record.child = child
    result.per_op(child, child.count)
end
