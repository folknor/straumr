-- chain-verify runs CertificatePolicy::verify_server_chain on a committed
-- chain at the hostname and time in its manifest. Setup loads the roots and
-- CRLs into one policy. Every call must verify, including the setup check.
--
-- --fixture picks the chain and --kind the key type where there is a choice.
--   linear-4, linear-8   a root, 4 or 8 intermediates in a line and a leaf,
--                        ecdsa (P-256) or rsa (2048-bit)
--   alternate            two trusted roots and two intermediates with the
--                        same subject and key. The first intermediate's
--                        name constraints rule out the leaf. The second
--                        path reuses the leaf signature verdict. ecdsa only
--   crl-covered          a root and two intermediates, each with a CRL
--                        covering what it issued. Every edge requires a
--                        CRL signature check and serial lookup. ecdsa only
--
-- Each call parses the peer chain and starts fresh signature caches.
-- Certificate and CRL signature lookups reuse the canonical SPKI digest
-- computed for each anchor at load time and each candidate during the call.
--
-- --count overrides DEFAULT_COUNT for the fixture and kind. Compare runs
-- with the same fixture, kind and count. The child's wall time determines
-- the rank. record.child.window_ms covers the loop alone.
--
-- record.child carries count, fixture, outcome, roots, chain_certs and crls.
-- The manifest supplies expected_cert_signatures_per_verify,
-- expected_crl_signatures_per_verify and expected_memo_hits_per_verify.
-- The instrument reports these expectations without counting events.
--
--   brokkr bench chain-verify --fixture alternate
--   brokkr bench chain-verify --fixture linear-8 --kind ecdsa,rsa

local result = require("result")

local DEFAULT_COUNT = {
    ["linear-4"] = { ecdsa = 280000, rsa = 760000 },
    ["linear-8"] = { ecdsa = 155000, rsa = 420000 },
    ["alternate"] = { ecdsa = 460000 },
    ["crl-covered"] = { ecdsa = 230000 },
}

function bench(params, keys)
    local count = params.count
    if count == nil then
        local by_kind = DEFAULT_COUNT[keys.fixture]
        count = by_kind and by_kind[keys.kind]
    end
    if count == nil then
        fail("no default count for " .. keys.fixture .. " " .. keys.kind .. "; give --count")
    end
    local r = binary_with(result.options(nil), "chain-verify", {
        roots = params.roots.file,
        chain = params.chain.file,
        crls = params.crls.file,
        manifest = params.manifest.file,
        count = count,
    }):ok()
    local child = result.parse(r, { "window_ms", "count", "fixture", "outcome" }, keys)
    if child.count ~= tonumber(count) then
        fail("the instrument ran " .. tostring(child.count) .. " calls, not " .. tostring(count))
    end
    if child.outcome ~= "verified" then
        fail("the chain ended " .. tostring(child.outcome) .. ", not verified")
    end
    record.child = child
    result.per_op(child, child.count)
end
