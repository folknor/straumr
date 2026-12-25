-- web-verify judges a server's certificates as they are on the public web: a
-- root, one intermediate and a leaf with full names and 10 extensions, checked
-- for a hostname, with or without a stapled OCSP response. No issuer has a P-256
-- key, and the policy refuses those, so runs stay comparable when that becomes
-- the default.
--
-- --kind picks the keys. p384 has P-384 authorities and a P-256 leaf, rsa a root
-- of 4096 bits, an intermediate of 3072 and a leaf of 2048.
-- --names picks the leaf: few has 3 DNS names, many 100, a fifth of them
-- wildcards. In both the last one, a wildcard, is the one that matches.
-- --staple:
--   none       no response
--   issuer     one that the intermediate signed: one more signature to check
--   delegated  one by a responder that sends its certificate along, which has
--              ocsp-nocheck: two more signatures, and a certificate to read
--
-- Only a handshake hands out a staple, so setup makes one in memory, and the
-- window is inside its certificate verifier: --count calls of
-- PeerCertificates::verify_server_with. Each reads the certificates again and
-- remembers nothing of the last. The handshake itself, with its own signatures,
-- is outside. So is the first verification, by the built-in verifier, and one
-- of a handshake with a response that says revoked, which has to fail as that.
--
-- Signatures are most of the time. For the reading and searching around them,
-- compare allocations, --names few,many, or the bench x509-parse. Compare runs
-- with the same kind, names, staple and count. The child's wall time determines
-- the rank. record.child.window_ms covers the loop alone.
--
-- record.child carries count, outcome, staple, staple_bytes, dns_names,
-- chain_bytes and issuer_key.
--
--   brokkr bench web-verify --staple all
--   brokkr bench --iterations 1 web-verify --kind all --names all --build allocations --count 1000

local result = require("result")

local DEFAULT_COUNT = {
    p384 = { none = 27000, issuer = 18000, delegated = 17000 },
    rsa = { none = 130000, issuer = 95000, delegated = 82000 },
}
local DNS_NAMES = { few = 3, many = 100 }
local ISSUER_KEY = { p384 = "ecdsa-p384", rsa = "rsa3072" }

function bench(params, keys)
    local count = params.count or DEFAULT_COUNT[keys.kind][keys.staple]
    local args = {
        root = params.root.file,
        intermediate = params.intermediate.file,
        leaf = params.leaf.file,
        key = params.key.file,
        manifest = params.manifest.file,
        revoked = params.revoked.file,
        staple = keys.staple,
        count = count,
    }
    if keys.staple ~= "none" then
        args.ocsp = params.staple.file
    end
    local r = binary_with(result.options(nil), "web-verify", args):ok()
    local child = result.parse(r, {
        "window_ms", "count", "outcome", "staple", "staple_bytes", "dns_names", "issuer_key",
    }, keys)
    if child.count ~= tonumber(count) then
        fail("the instrument ran " .. tostring(child.count) .. " calls, not " .. tostring(count))
    end
    if child.outcome ~= "verified" then
        fail("the chain ended " .. tostring(child.outcome) .. ", not verified")
    end
    if child.staple ~= keys.staple or (child.staple_bytes > 0) ~= (keys.staple ~= "none") then
        fail("the instrument had staple " .. tostring(child.staple) .. " of "
            .. tostring(child.staple_bytes) .. " bytes, not " .. keys.staple)
    end
    if child.dns_names ~= DNS_NAMES[keys.names] then
        fail("the leaf has " .. tostring(child.dns_names) .. " names")
    end
    if child.issuer_key ~= ISSUER_KEY[keys.kind] then
        fail("the issuer has a key of kind " .. tostring(child.issuer_key))
    end
    record.child = child
    result.per_op(child, child.count)
end
