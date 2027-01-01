-- Contract tests for the proxy benches (brokkr.d/benches-proxy.toml): the argv
-- each script builds, the record it keeps, and the reports it refuses.

local ROOT = project_root .. "/devtools/bench/fixtures/pac/"

-- The instrument's block: `values` over `base`, one line for each key.
local function block(base, values)
    local all = { setup_ms = 5.5, window_ms = 2000.25, teardown_ms = 1.5 }
    for key, value in pairs(base) do all[key] = value end
    for key, value in pairs(values or {}) do all[key] = value end
    local lines = {}
    for key, value in pairs(all) do
        if value ~= "absent" then
            lines[#lines + 1] = key .. "=" .. tostring(value)
        end
    end
    return table.concat(lines, "\n") .. "\n"
end

-- The value of a flag in a call's argv.
local function flag(call, name)
    for i, word in ipairs(call.argv) do
        if word == "--" .. name then return call.argv[i + 1], call.origins[i + 1] end
    end
    return nil
end

local function has(call, flags)
    for name, value in pairs(flags) do
        assert(flag(call, name) == value, "--" .. name .. " " .. tostring(flag(call, name)))
    end
    local _, origin = flag(call, "scratch")
    assert(origin == "scratch", "the child gets a scratch directory of its own")
    assert(call.measured == true, "the instrument is the measured call")
    assert(call.deadline ~= nil, "a child that hangs is ended")
end

local function refused(spec, why)
    local r = run(spec)
    assert(r.outcome == "failed" or r.outcome == "refused", r.outcome)
    assert(string.find(r.reason, why, 1, true), r.reason)
end

local HTTP = {
    route = "connect", resolver = "explicit", paths = 64, reuse = "yes",
    requests = 200000, window_dials = 1, window_accepts = 1,
    us_per_first_request = 20.5, us_per_later_request = 15.25,
}

test("proxy-http passes its params and records the dials without judging them", function()
    for _, dials in ipairs({ 1, 200000 }) do
        local r = run {
            bench = "proxy-http",
            params = {},
            calls = { { exit = 0, stderr = block(HTTP, { window_dials = dials, window_accepts = dials }) } },
        }
        assert(r.outcome == "completed", r.reason)
        assert(r.calls[1].argv[1] == "proxy-http")
        has(r.calls[1], {
            route = "connect", resolver = "explicit", paths = "64", reuse = "yes",
            requests = "200000",
        })
        assert(r.record.child.window_dials == dials)
    end
end)

test("proxy-http wants the way, the paths and the work that it asked for", function()
    for key, value in pairs({
        route = "direct", resolver = "script", reuse = "no", paths = 8, requests = 10,
    }) do
        refused({
            bench = "proxy-http",
            params = {},
            calls = { { exit = 0, stderr = block(HTTP, { [key] = value }) } },
        }, "the child ran --" .. key)
    end
    refused({
        bench = "proxy-http",
        params = {},
        calls = { { exit = 0, stderr = block(HTTP, { window_dials = "absent" }) } },
    }, "window_dials")
end)

test("proxy-http needs a second rotation, and a connection a request without reuse", function()
    refused({
        bench = "proxy-http",
        params = { "--paths", "64", "--requests", "127" },
    }, "twice --paths")
    refused({
        bench = "proxy-http",
        params = { "--reuse", "no" },
        calls = { { exit = 0, stderr = block(HTTP, { reuse = "no" }) } },
    }, "without reuse")
end)

test("proxy-http fails with its instrument", function()
    refused({
        bench = "proxy-http",
        params = {},
        calls = { { exit = 1, stderr = "error: 3 requests came by direct, not 0\n" } },
    }, "came by direct")
end)

local DOWN = {
    silence = "connect", deadline_ms = 5000, following = 5, first_ms = 2501.5,
    following_ms_mean = 0.3, following_ms_min = 0.2, following_ms_max = 0.4,
    silent_dials_first = 1, silent_dials_following = 0, silent_last_asked_by = 0,
    live_dials = 6,
}

test("proxy-down passes its params and gives every request its whole deadline", function()
    local r = run {
        bench = "proxy-down",
        params = {},
        calls = { { exit = 0, stderr = block(DOWN) } },
    }
    assert(r.outcome == "completed", r.reason)
    has(r.calls[1], { silence = "connect", ["deadline-ms"] = "5000", following = "5" })
    assert(r.calls[1].deadline == 90, tostring(r.calls[1].deadline))
    assert(r.record.child.first_ms == 2501.5)
end)

test("proxy-down refuses another workload", function()
    for key, value in pairs({ silence = "reply", deadline_ms = 2000, following = 4 }) do
        refused({
            bench = "proxy-down",
            params = {},
            calls = { { exit = 0, stderr = block(DOWN, { [key] = value }) } },
        }, "another workload")
    end
end)

local SETTINGS = {
    answer = "last", profiles = 8, linger_ms = 0, reads = 1000, starts = 4000,
    starts_per_read = 4, starts_gsettings = 1000, starts_active = 1000,
    starts_methods = 1000, starts_profile = 1000, starts_other = 0,
    ms_per_read = 8.5, overhead_ms_per_start = 2.125,
}

test("proxy-settings passes its params and leaves PATH to the instrument", function()
    local r = run {
        bench = "proxy-settings",
        params = {},
        calls = { { exit = 0, stderr = block(SETTINGS) } },
    }
    assert(r.outcome == "completed", r.reason)
    has(r.calls[1], { answer = "last", profiles = "8", ["linger-ms"] = "0", reads = "1000" })
    assert(r.calls[1].env.PATH == nil)
    assert(r.record.child.starts_per_read == 4)
end)

test("proxy-settings refuses kept readings, unknown questions and another workload", function()
    for _, case in ipairs({
        { { starts_gsettings = 1 }, "something was kept" },
        { { starts_other = 1 }, "does not know" },
        { { answer = "first" }, "another workload" },
        { { reads = 10 }, "another workload" },
    }) do
        refused({
            bench = "proxy-settings",
            params = {},
            calls = { { exit = 0, stderr = block(SETTINGS, case[1]) } },
        }, case[2])
    end
end)

test("proxy-settings has no profiles to vary where nobody asks for them", function()
    for _, answer in ipairs({ "gnome", "idle" }) do
        refused({
            bench = "proxy-settings",
            params = { "--answer", answer, "--profiles", "8" },
        }, "has no profiles")
    end
end)

local PAC = {
    work = "evaluate", count = 1000000, script_bytes = 1400, questions = 8,
    us_per_operation = 12.5, first_load_us = 1500, start_rss_kib = 9000,
    load_peak_kib = 14000, loaded_rss_kib = 13900, window_start_kib = 13950,
    window_peak_kib = 15000,
}

local function pac(params, values, script)
    return {
        bench = "proxy-pac",
        params = params,
        files = { [ROOT .. (script or "small") .. ".pac"] = "" },
        calls = { { exit = 0, stderr = block(PAC, values) } },
    }
end

test("proxy-pac binds its script and has a count for each work", function()
    for _, case in ipairs({
        { "load", "small", "5000" }, { "load", "large", "500" },
        { "evaluate", "small", "1000000" }, { "evaluate", "large", "20000" },
    }) do
        local r = run(pac({ "--work", case[1], "--script", case[2] }, {
            work = case[1], count = tonumber(case[3]), load_us = 900,
        }, case[2]))
        assert(r.outcome == "completed", r.reason)
        has(r.calls[1], { work = case[1], count = case[3], script = ROOT .. case[2] .. ".pac" })
        local _, origin = flag(r.calls[1], "script")
        assert(origin == "input", "the script is a bound input")
    end
    local r = run(pac({ "--count", "7" }, { count = 7 }))
    assert(r.outcome == "completed", r.reason)
    has(r.calls[1], { count = "7" })
end)

test("proxy-pac refuses another workload and a load without its own time", function()
    refused(pac({}, { count = 5 }), "another workload")
    refused(pac({ "--work", "load" }, { work = "load", count = 5000 }), "no load_us")
end)

local TUNNEL = {
    path = "memory-tunnel", api = "async", direction = "down", chunk = 1024,
    chunks = 1000000000, bytes = 1024000000000, calls = 1000000000,
    partial_calls = 0, pending_polls = 0, ns_per_call = 4.5,
}

test("proxy-tunnel passes its params with a number of chunks for the path", function()
    local r = run {
        bench = "proxy-tunnel",
        params = {},
        calls = { { exit = 0, stderr = block(TUNNEL) } },
    }
    assert(r.outcome == "completed", r.reason)
    has(r.calls[1], {
        path = "memory-tunnel", api = "async", direction = "down", chunk = "1024",
        chunks = "1000000000",
    })
    for _, case in ipairs({ { "1024", "8000000" }, { "65536", "500000" } }) do
        local bytes = tonumber(case[1]) * tonumber(case[2])
        r = run {
            bench = "proxy-tunnel",
            params = { "--path", "connect", "--chunk", case[1] },
            calls = { { exit = 0, stderr = block(TUNNEL, {
                path = "connect", bytes = bytes, calls = tonumber(case[2]) + 5,
            }) } },
        }
        assert(r.outcome == "completed", r.reason)
        has(r.calls[1], { path = "connect", chunks = case[2] })
    end
end)

test("proxy-tunnel refuses fewer bytes or calls, and a blocking tunnel in memory", function()
    for _, case in ipairs({
        { { bytes = 5 }, "5 bytes" }, { { calls = 5 }, "5 calls" },
        { { path = "memory" }, "the child ran --path" },
    }) do
        refused({
            bench = "proxy-tunnel",
            params = {},
            calls = { { exit = 0, stderr = block(TUNNEL, case[1]) } },
        }, case[2])
    end
    refused({
        bench = "proxy-tunnel",
        params = { "--api", "blocking" },
    }, "sockets only")
end)

local OPEN = {
    setting = "resolver", connector = "direct", rounds = 50, opens = 50,
    ms_per_round = 20.4, open_ms_min = 20.2, open_ms_max = 21, resolver_calls = 0,
    dns_a = 50, dns_aaaa = 50, dns_names = 50, dns_most = 1, silent_drops = 0,
}

test("proxy-open passes its params and records whom an open asked", function()
    local r = run {
        bench = "proxy-open",
        params = {},
        calls = { { exit = 0, stderr = block(OPEN) } },
    }
    assert(r.outcome == "completed", r.reason)
    has(r.calls[1], { setting = "resolver", connector = "direct", rounds = "50" })
    assert(r.record.child.dns_names == 50)
end)

test("proxy-open wants a reference that takes its resolver", function()
    refused({
        bench = "proxy-open",
        params = { "--connector", "http" },
        calls = { { exit = 0, stderr = block(OPEN, { connector = "http" }) } },
    }, "its own resolver")
    local r = run {
        bench = "proxy-open",
        params = { "--connector", "http" },
        calls = { { exit = 0, stderr = block(OPEN, {
            connector = "http", resolver_calls = 50, dns_names = 0,
        }) } },
    }
    assert(r.outcome == "completed", r.reason)
    refused({
        bench = "proxy-open",
        params = {},
        calls = { { exit = 0, stderr = block(OPEN, { rounds = 5 }) } },
    }, "another workload")
end)
