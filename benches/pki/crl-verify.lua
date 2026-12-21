-- crl-verify: a fixed count of Config::verify_server_chain calls against one
-- store holding a committed CRL (straumr-bench crl-verify). The chain is
-- the fixture's leaf and its intermediate, the root is the one trust
-- anchor, and the CRL, issued by the intermediate, covers the leaf edge.
-- The verification instant is the fixture manifest's, never the clock.
--
-- --case absent verifies a leaf the CRL does not list: every lookup scans
-- every entry. --case revoked verifies a leaf whose serial is the CRL's
-- last entry and must fail with Error::CertificateRevoked; any other
-- outcome, in either case, fails the run, so a broken lookup never times
-- as a fast one. The two cases are separate arms, never pooled.
--
-- --size picks 1k, 10k or 100k entries; --count overrides the calls,
-- which otherwise come from DEFAULT_COUNT, sized for about a minute on a
-- modern x86 host while each lookup re-decodes the entries. The rank is
-- the child's wall; record.child.window_ms is the window alone. A store
-- that indexes the serials at load shrinks the window by about the entry
-- decoding, leaving the signature checks.
--
-- record.child carries count, case, outcome, crl_entries, crl_bytes,
-- leaf_listed and verification_time. With --evidence on it adds the
-- ctr_* deltas over the window: ctr_crl_entries_calls and
-- ctr_crl_entries_decoded (one decode of every entry per call today),
-- ctr_crl_lookups (one per call), ctr_path_spki_encodings, the
-- signature memo counters, and alloc_*.
--
--   brokkr bench crl-verify --size 100k --case absent,revoked

local result = require("result")

-- About a minute each at the calibration runs' 0.26, 0.85 and 7.8 ms a call.
local DEFAULT_COUNT = { ["1k"] = 230000, ["10k"] = 70000, ["100k"] = 7700 }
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
    local child = result.parse(r, { "window_ms", "count", "case", "outcome", "crl_entries" })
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
end
