-- chain-verify: a fixed count of Config::verify_server_chain calls over one
-- committed chain fixture (straumr-bench chain-verify), at the instant its
-- manifest pins. Every call must verify; anything else fails the run.
--
-- --fixture picks the chain, --kind its key type where there is a choice:
--   linear-4, linear-8   a root, 4 or 8 intermediates in a line, a leaf;
--                        ecdsa (P-256) or rsa (2048-bit)
--   alternate            two trusted roots and two cross-signed
--                        intermediates sharing one subject and one key.
--                        The search tries root A first, checks the leaf
--                        under the shared key, fails on A's name
--                        constraints, backtracks to root B and meets the
--                        same leaf edge again: one signature memo hit per
--                        call. ecdsa only
--   crl-covered          a root and two intermediates, each with a CRL
--                        covering what it issued: every edge runs the
--                        revocation check and its issuer key digest.
--                        ecdsa only
-- Each call re-encodes the issuer key's SPKI at every memo lookup and CRL
-- check, which is what the counters show.
--
-- --count overrides the calls, which otherwise come from DEFAULT_COUNT,
-- sized for about a minute on a modern x86 host. The rank is the child's
-- wall; record.child.window_ms is the window alone. Pair runs of one
-- fixture and kind only.
--
-- record.child carries count, fixture, outcome, roots, chain_certs, crls
-- and the manifest's expected_cert_signatures_per_verify,
-- expected_crl_signatures_per_verify and expected_memo_hits_per_verify.
-- With --evidence on it adds the ctr_*
-- deltas over the window (ctr_path_spki_encodings,
-- ctr_signature_memo_hits, ctr_signature_memo_misses,
-- ctr_cert_signatures_verified, the CRL counters) and alloc_*; the memo
-- hits divided by count should equal the expected hits per call.
--
--   brokkr bench chain-verify --fixture alternate --evidence on
--   brokkr bench chain-verify --fixture linear-8 --kind ecdsa,rsa

local result = require("result")

-- About a minute each at the calibration runs' per-call costs: linear-4
-- 216 us ecdsa and 79 us rsa, linear-8 390 us and 143 us, alternate 130 us,
-- crl-covered 258 us.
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
    local child = result.parse(r, { "window_ms", "count", "fixture", "outcome" })
    if child.count ~= tonumber(count) then
        fail("the instrument ran " .. tostring(child.count) .. " calls, not " .. tostring(count))
    end
    if child.outcome ~= "verified" then
        fail("the chain ended " .. tostring(child.outcome) .. ", not verified")
    end
    record.child = child
end
