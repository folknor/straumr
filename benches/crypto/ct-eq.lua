-- ct-eq: --count calls of [u8]::ct_eq (straumr_tls::ct) on --len-byte
-- buffers, cycling through a batch of pairs made opaque with black_box,
-- every result consumed and checked (all match for --equal yes, none for
-- no, where the pairs differ in the last byte). The wall is the comparison's
-- cost per byte (PERF-002: one optimisation barrier per element). Tail
-- lengths such as 47 show what a word-at-a-time rewrite does with the bytes
-- after its last whole word.
--
-- Unset, --count is 240e9 / --len, so every length compares about the same
-- bytes; a calibration run took 13 ns per 48-byte compare, so the window is
-- about a minute on a modern x86 host today;
-- compare bytes= / window_ms across lengths. ct_eq has no CPU dispatch, so
-- --mask only keeps the build and environment the other crypto benches use.
--
--   brokkr bench --dry-run ct-eq --len 47 --equal no

local result = require("result")

local DEFAULT_BYTES = 240000000000

local function count_for(params)
    if params.count ~= nil then
        return tonumber(params.count)
    end
    return math.floor(DEFAULT_BYTES / tonumber(params.len))
end

function bench(params)
    local count = count_for(params)
    local r = binary_with(result.options(params.mask), "ct-eq", {
        len = params.len,
        equal = params.equal,
        count = count,
    }):ok()
    local child = result.parse(r, {
        "setup_ms", "window_ms", "teardown_ms", "len", "equal", "count", "bytes", "matched",
    })
    if child.count ~= count then
        fail("the child compared " .. tostring(child.count) .. " times, not " .. count)
    end
    if child.len ~= tonumber(params.len) or child.equal ~= params.equal then
        fail("the child compared other buffers than asked for")
    end
    record.child = child
end
