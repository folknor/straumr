-- x509-parse reads one certificate, CRL or OCSP response over and over. No
-- signature is checked, so it shows what a change of the readers does.
--
-- --case picks the object and what is read of it:
--   cert-leaf, cert-leaf-many            the strict decode that a path search does,
--                                        with 3 and with 100 DNS names and a P-256
--                                        key
--   cert-issuer-p384, cert-issuer-rsa    the same for an intermediate, with 8
--                                        extensions
--   cert-leaf-read, cert-leaf-many-read  what an application does: a shallow
--                                        decode, then one method each for serial,
--                                        names, validity, algorithm, usages,
--                                        policies and extensions. Each of them
--                                        walks the certificate anew
--   crl                                  a list of 5,000 entries with reasons: the
--                                        checks of from_der, then entries()
--   ocsp, ocsp-delegated                 status, time, algorithm and responses. The
--                                        second has a responder's certificate,
--                                        which is decoded strictly
--
-- The strict decode includes the key. For an EC key that checks that the point
-- is on the curve, for an RSA key it prepares the modulus, and neither is
-- parsing, so look at the allocations too. Every call copies the input once.
--
-- --count overrides DEFAULT_COUNT for the case. Compare runs with the same case
-- and count. The child's wall time determines the rank. record.child.window_ms
-- covers the loop alone. record.child carries count, case, input_bytes and items:
-- bytes, extensions, entries or responses.
--
--   brokkr bench x509-parse --case cert-leaf,cert-leaf-read
--   brokkr bench --iterations 1 x509-parse --case all --build allocations --count 100

local result = require("result")

local DEFAULT_COUNT = {
    ["cert-leaf"] = 7600000,
    ["cert-leaf-many"] = 2300000,
    ["cert-issuer-p384"] = 8000000,
    ["cert-issuer-rsa"] = 1100000,
    ["cert-leaf-read"] = 1900000,
    ["cert-leaf-many-read"] = 1000000,
    ["crl"] = 12000,
    ["ocsp"] = 27000000,
    ["ocsp-delegated"] = 5600000,
}

function bench(params, keys)
    local count = params.count or DEFAULT_COUNT[keys.case]
    if count == nil then
        fail("no default count for " .. keys.case .. "; give --count")
    end
    local r = binary_with(result.options(nil), "x509-parse", {
        case = keys.case,
        input = params.input.file,
        count = count,
    }):ok()
    local child = result.parse(r, { "window_ms", "count", "case", "input_bytes", "items" }, keys)
    if child.count ~= tonumber(count) then
        fail("the instrument ran " .. tostring(child.count) .. " calls, not " .. tostring(count))
    end
    if child.case ~= keys.case then
        fail("the instrument ran case " .. tostring(child.case) .. ", not " .. keys.case)
    end
    record.child = child
    result.per_op(child, child.count)
end
