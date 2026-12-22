-- crl-ingest loads the same committed CRL into a fresh CrlStore each time.
-- The window includes copying the DER, calling CrlStore::add_der and
-- dropping the store. Each load validates the entries, builds a sorted
-- serial index, checks the algorithm identifiers and issuer, and hashes
-- the DER with SHA-256. Chain verification checks the CRL signature.
--
-- Setup counts the entries and tries one load. Every load must succeed.
-- --size picks the CRL by entry count. --count overrides DEFAULT_COUNT
-- for that size. Compare runs with the same size and count. The child's
-- wall time determines the rank. record.child.window_ms covers the loop alone.
--
-- record.child carries count, crl_entries and crl_bytes.
--
--   brokkr bench crl-ingest --size 100k
--   brokkr bench --rounds 4 --commit HEAD~1 --commit HEAD crl-ingest --size all

local result = require("result")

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
