-- crl-verify runs CertificatePolicy::verify_server_chain on a leaf and
-- its intermediate at the hostname and time in the fixture manifest.
-- Setup loads the root and the intermediate's CRL into one policy. Each
-- call checks the chain and the CRL signature and uses binary search
-- to look up the leaf serial in the index built during setup.
--
-- With --case absent the CRL omits the leaf and verification must succeed.
-- With --case revoked the CRL lists the leaf and verification must return
-- CertificateReason::Revoked. Setup checks membership and tries one
-- verification. Any unexpected verdict fails the run.
--
-- --size picks the CRL by entry count. --count overrides DEFAULT_COUNT
-- for that size. Compare runs with the same size, case and count. The child's
-- wall time determines the rank. record.child.window_ms covers the loop alone.
--
-- 5k-random and 5k-reasons are lists as on the web, under P-384 authorities:
-- random serials of 16 bytes in random order, and in the second a reason on
-- each entry, which is all that tells the two apart. The others have small
-- serials in order, no entry extensions and P-256 authorities.
-- The policy says itself whether P-256 issuers are accepted, as the fixture has them.
--
-- record.child carries count, case, outcome, crl_entries, crl_bytes,
-- leaf_listed and verification_time.
--
--   brokkr bench crl-verify --size 100k --case absent,revoked

local result = require("result")

local DEFAULT_COUNT = {
    ["1k"] = 230000, ["10k"] = 70000, ["100k"] = 7700,
    ["5k-random"] = 15000, ["5k-reasons"] = 15000,
}
local OUTCOME = { absent = "verified", revoked = "certificate_revoked" }

function bench(params, keys)
    local count = params.count or DEFAULT_COUNT[keys.size]
    if count == nil then
        fail("no default count for size " .. keys.size .. "; give --count")
    end
    local r = binary_with(result.options(nil), "crl-verify", {
        root = params.root.file,
        intermediate = params.intermediate.file,
        leaf = params.case.file,
        crl = params.crl.file,
        manifest = params.manifest.file,
        case = keys.case,
        count = count,
    }):ok()
    local child = result.parse(r, { "window_ms", "count", "case", "outcome", "crl_entries" }, keys)
    if child.count ~= tonumber(count) then
        fail("the instrument ran " .. tostring(child.count) .. " calls, not " .. tostring(count))
    end
    if child.case ~= keys.case then
        fail("the instrument ran case " .. tostring(child.case) .. ", not " .. keys.case)
    end
    if child.outcome ~= OUTCOME[keys.case] then
        fail("case " .. keys.case .. " ended " .. tostring(child.outcome)
            .. ", not " .. OUTCOME[keys.case])
    end
    record.child = child
    result.per_op(child, child.count)
end
