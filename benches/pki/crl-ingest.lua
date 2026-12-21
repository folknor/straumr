-- crl-ingest: a fixed count of fresh CrlStore loads of one committed CRL
-- (straumr-bench crl-ingest). Each load is CrlStore::add_der of the CRL's
-- DER: the parse, the algorithm check, the issuer, one entries() decode
-- (today a validation pass whose result is thrown away) and the SHA-256 of
-- the DER. Each store is dropped inside the loop, so the free is timed too.
--
-- --size picks the fixture, 1k, 10k or 100k entries; --count overrides
-- the loads, which otherwise come from DEFAULT_COUNT, sized for a window of
-- about a minute on a modern x86 host. The rank is the child's wall, so a
-- faster add_der shows a shorter wall over the same work; read the window
-- alone from record.child.window_ms. Pair runs of one size only: the work
-- per load grows with the entries.
--
-- record.child carries count, crl_entries and crl_bytes. With --evidence
-- on it adds ctr_crl_entries_calls and ctr_crl_entries_decoded (one call
-- and crl_entries decoded per load today; a store that indexes the serials
-- at load still decodes once per load) and alloc_count / alloc_bytes, the
-- allocations over the window. Retained heap is not measured: the counting
-- allocator does not count frees.
--
--   brokkr bench crl-ingest --size 100k
--   brokkr bench --rounds 4 --commit main --commit HEAD crl-ingest --size all

local result = require("result")

-- About a minute each at the calibration runs' 0.10, 1.0 and 8.7 ms a load.
local DEFAULT_COUNT = { ["1k"] = 600000, ["10k"] = 60000, ["100k"] = 7000 }

function bench(params, keys)
    local count = params.count or DEFAULT_COUNT[keys.size]
    if count == nil then
        fail("no default count for size " .. keys.size .. "; give --count")
    end
    local r = binary_with(result.options(nil), "crl-ingest", {
        crl = params.crl.file,
        count = count,
    }):ok()
    local child = result.parse(r, { "window_ms", "count", "crl_entries", "crl_bytes" })
    if child.count ~= tonumber(count) then
        fail("the instrument ran " .. tostring(child.count) .. " loads, not " .. tostring(count))
    end
    if child.crl_entries <= 0 then
        fail("the CRL lists no entries")
    end
    record.child = child
end
