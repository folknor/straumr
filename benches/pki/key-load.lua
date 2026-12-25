-- key-load reads one private key from PKCS#8 DER with
-- AnyPrivateKey::from_pkcs8_der, and drops it, over and over.
--
-- --key picks the kind of key. --form plain is the reader and what it checks of
-- the key: for ECDSA that the public key belongs to it, for RSA the arithmetic of
-- its parts, for ML-DSA the expansion of the seed. --form encrypted is the same
-- key under a password, with PBKDF2 (HMAC-SHA-256, 10,000 rounds) and AES-256-CBC.
-- PBKDF2 is nearly all of that for ECDSA and ML-DSA and a good part of it for
-- RSA, so it shows a change of SHA-256 and hides one of the reader. OpenSSL writes 2,048 rounds unless told otherwise, and this crate
-- 600,000.
--
-- Setup checks that both forms have the same key. Compare runs with the same key,
-- form and count. The child's wall time determines the rank. record.child.window_ms
-- covers the loop alone. record.child carries count, form, key and input_bytes.
--
--   brokkr bench key-load --key all
--   brokkr bench key-load --form encrypted

local result = require("result")

local DEFAULT_COUNT = {
    plain = {
        ["ecdsa-p256"] = 1700000, ["ecdsa-p384"] = 290000, rsa2048 = 38000, rsa3072 = 13000,
        mldsa65 = 230000,
    },
    encrypted = {
        ["ecdsa-p256"] = 25000, ["ecdsa-p384"] = 23000, rsa2048 = 15000, rsa3072 = 9000,
        mldsa65 = 23000,
    },
}

function bench(params, keys)
    local count = params.count or DEFAULT_COUNT[params.form][keys.key]
    if count == nil then
        fail("no default count for " .. keys.key .. "; give --count")
    end
    local r = binary_with(result.options(nil), "key-load", {
        plain = params.plain.file,
        encrypted = params.encrypted.file,
        form = params.form,
        count = count,
    }):ok()
    local child = result.parse(r, { "window_ms", "count", "form", "key" }, keys)
    if child.count ~= tonumber(count) then
        fail("the instrument ran " .. tostring(child.count) .. " loads, not " .. tostring(count))
    end
    if child.form ~= params.form or child.key ~= keys.key then
        fail("the instrument loaded a key " .. tostring(child.key) .. " " .. tostring(child.form)
            .. ", not " .. keys.key .. " " .. params.form)
    end
    record.child = child
    result.per_op(child, child.count)
end
