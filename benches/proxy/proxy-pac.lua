-- proxy-pac: the engine for PAC scripts, through straumr-proxy's PacScript. The
-- result is the measured child's wall for --count operations.
--
-- --work load: load the script, drop it, wait until its thread is done with it.
-- us_per_operation is all of that, and load_us only until the script could be
-- asked, which is what a caller waits for. An engine that loads faster and
-- cleans up slower shows in the difference. --work evaluate: ask one loaded
-- script, over the questions that it carries on its `// expect` lines.
--
-- --script small is a dozen lines of rules, large a table of 2600 domains and
-- 300 patterns.
--
-- Memory is the resident set of the whole process in KiB, instrument included:
-- load_peak_kib and loaded_rss_kib less start_rss_kib are what the first script
-- cost while loading and once loaded, and window_peak_kib less window_start_kib
-- how far the window went beyond that. The allocator keeps what it once had, so
-- compare revisions, not these with each other. `--build allocations` counts the
-- bytes of the window themselves and is exact, but its times mean nothing.
--
-- The checks: every answer is the one that the script says it should be.
--
--   brokkr bench proxy-pac --work load,evaluate --script all
--   brokkr bench --iterations 1 proxy-pac --work load --build allocations

local result = require("result")

-- What takes some seconds, by work and script.
local COUNTS = {
    load = { small = "5000", large = "500" },
    evaluate = { small = "1000000", large = "20000" },
}

-- What every run has to print. All that it prints is in the record, also load_us,
-- which is there for --work load alone and is asked for below.
local REQUIRED = {
    "setup_ms", "window_ms", "teardown_ms", "work", "count", "script_bytes",
    "questions", "us_per_operation", "first_load_us", "start_rss_kib",
    "load_peak_kib", "loaded_rss_kib", "window_start_kib", "window_peak_kib",
}

function bench(params, keys)
    local count = params.count or COUNTS[params.work][keys.script]
    if count == nil then
        fail("--count is needed for the script " .. keys.script)
    end
    local r = binary_with(result.options(nil, { deadline = 600 }), "proxy-pac", {
        work = params.work,
        script = params.script.file,
        count = count,
        scratch = scratch("isolated"),
    }):ok()
    local child = result.parse(r, REQUIRED, keys)
    if child.work ~= params.work or child.count ~= tonumber(count) then
        fail("the child ran another workload")
    end
    if params.work == "load" and child.load_us == nil then
        fail("the instrument printed no load_us")
    end
    record.child = child
    result.per_op(child, child.count)
end
