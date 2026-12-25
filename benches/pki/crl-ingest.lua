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
-- 5k-random and 5k-reasons are lists as on the web, under P-384 authorities:
-- random serials of 16 bytes in random order, and in the second a reason on
-- each entry, which is all that tells the two apart. The others have small
-- serials in order, no entry extensions and P-256 authorities.
--
-- record.child carries count, crl_entries and crl_bytes.
--
--   brokkr bench crl-ingest --size 100k
--   brokkr bench crl-ingest --size 5k-random,5k-reasons
--   brokkr bench --rounds 4 --commit HEAD~1 --commit HEAD crl-ingest --size all

local result = require("result")

local DEFAULT_COUNT = {
    ["1k"] = 600000, ["10k"] = 60000, ["100k"] = 7000,
    ["5k-random"] = 39000, ["5k-reasons"] = 24000,
}

function bench(params, keys)
    local count = params.count or DEFAULT_COUNT[keys.size]
    if count == nil then
        fail("no default count for size " .. keys.size .. "; give --count")
    end
    local r = binary_with(result.options(nil), "crl-ingest", {
        crl = params.crl.file,
        count = count,
    }):ok()
    local child = result.parse(r, { "window_ms", "count", "crl_entries", "crl_bytes" }, keys)
    if child.count ~= tonumber(count) then
        fail("the instrument ran " .. tostring(child.count) .. " loads, not " .. tostring(count))
    end
    if child.crl_entries <= 0 then
        fail("the CRL lists no entries")
    end
    record.child = child
    result.per_op(child, child.count)
end
