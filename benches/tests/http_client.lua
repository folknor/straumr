-- Contract tests for the http-client benches (brokkr.d/benches-http-client.toml):
-- the argv each script builds, the record it keeps, the parameters it refuses,
-- and the instrument reports of another workload than was asked for.

-- A report from a table of its lines, with some of them replaced.
local function block(lines, changed)
    local text = {}
    for key, value in pairs(lines) do
        if changed ~= nil and changed[key] ~= nil then value = changed[key] end
        text[#text + 1] = key .. "=" .. tostring(value)
    end
    return table.concat(text, "\n") .. "\n"
end

local PHASES = { setup_ms = "20.5", window_ms = "2000.25", teardown_ms = "1.5" }

local function report(lines)
    for key, value in pairs(PHASES) do lines[key] = value end
    return lines
end

local function go(bench, params, lines, changed)
    return run {
        bench = bench,
        params = params,
        calls = { { exit = 0, stderr = block(lines, changed) } },
    }
end

-- The value behind --NAME in the call's argv.
local function flag(call, name)
    for i, word in ipairs(call.argv) do
        if word == "--" .. name then return call.argv[i + 1] end
    end
    return nil
end

local function completes(bench, params, lines, flags, changed)
    local r = go(bench, params, lines, changed)
    assert(r.outcome == "completed", r.reason)
    local call = r.calls[1]
    assert(call.argv[1] == bench, call.argv[1])
    assert(call.measured == true, "the instrument is the measured call")
    for name, value in pairs(flags) do
        assert(flag(call, name) == value, name .. " " .. tostring(flag(call, name)))
    end
    assert(r.record.child.window_ms == 2000.25, "window_ms")
    return r
end

local function fails(bench, params, lines, changed, why)
    local r = go(bench, params, lines, changed)
    assert(r.outcome == "failed", r.outcome)
    assert(string.find(r.reason, why, 1, true), r.reason)
end

local function refuses(bench, params, why)
    local r = run { bench = bench, params = params, calls = {} }
    assert(r.stage == "validate" and r.outcome == "refused", r.stage .. " " .. r.outcome)
    assert(string.find(r.reason, why, 1, true), r.reason)
end

-- ---- http-body

local BODY = report {
    driver = "blocking", protocol = "h2", tls = "no", direction = "down", bytes = 1048576,
    transfers = 16, app_pieces = 64, mib_per_s = "900.0", window_dials = 0, socket_reads = 70,
    socket_writes = 20, peer_accepted = 0, peer_requests = 16, peer_received = 0,
    peer_sent = 1048576, peer_data_in = 0, peer_data_out = 64, peer_updates_stream = 9,
    peer_updates_connection = 1, updates_per_mib = "10.000", writes_per_mib = "20.000",
    data_frames_per_mib = "64.000", client_window_last = 131072,
}
local BODY_PARAMS = { "--size", "65536", "--total", "1048576", "--pause-us", "20" }

test("http-body passes its params and keeps the counts", function()
    local r = completes("http-body", BODY_PARAMS, BODY, {
        driver = "blocking", protocol = "h2", tls = "no", direction = "down", size = "65536",
        total = "1048576", read = "16384", ["pause-us"] = "20", length = "known",
        ["peer-window"] = "1048576",
    })
    assert(string.find(flag(r.calls[1], "root"), "ecdsa-p256/root.der", 1, true))
    assert(r.record.child.updates_per_mib == 10, "updates_per_mib")
end)

test("http-body refuses a short, a redialed and another run", function()
    fails("http-body", BODY_PARAMS, BODY, { peer_sent = 1048575 }, "bytes of body")
    fails("http-body", BODY_PARAMS, BODY, { window_dials = 1 }, "new connections")
    fails("http-body", BODY_PARAMS, BODY, { peer_requests = 17 }, "17 requests")
    fails("http-body", BODY_PARAMS, BODY, { protocol = "h1" }, "another workload")
end)

test("http-body holds an upload against what the origin got", function()
    local params = { "--size", "65536", "--total", "1048576", "--direction", "up" }
    completes("http-body", params, BODY, { direction = "up" },
        { direction = "up", peer_received = 1048576, peer_sent = 32 })
    fails("http-body", params, BODY, { direction = "up" }, "bytes of body")
end)

test("http-body refuses parameters that do not go together", function()
    refuses("http-body", { "--size", "3", "--total", "10" }, "no multiple")
    refuses("http-body", { "--read", "0", "--pause-us", "5" }, "nothing to pause")
    refuses("http-body", { "--read", "0", "--direction", "up", "--length", "unknown" }, "length is known")
end)

-- ---- http-decode

local DECODE = report {
    driver = "blocking", protocol = "h2", coding = "gzip", requests = 100, decoded_bytes = 1049331,
    encoded_bytes = 5, decoded_mib_per_s = "300.0", window_dials = 0, peer_requests = 100,
}

test("http-decode binds the coded and the plain file", function()
    local function coded(changed)
        return run {
            bench = "http-decode",
            params = { "--requests", "100" },
            files = { [project_root .. "/devtools/bench/fixtures/json/roads.json.gz"] = "12345" },
            calls = { { exit = 0, stderr = block(DECODE, changed) } },
        }
    end
    local r = coded(nil)
    assert(r.outcome == "completed", r.reason)
    local call = r.calls[1]
    assert(flag(call, "coding") == "gzip", "coding")
    assert(string.find(flag(call, "encoded"), "roads.json.gz", 1, true), "encoded")
    assert(string.find(flag(call, "plain"), "json/roads.json", 1, true), "plain")
    assert(coded({ encoded_bytes = 6 }).outcome == "failed", "another size on the wire")
    assert(coded({ coding = "br" }).outcome == "failed", "another coding")
    assert(coded({ peer_requests = 99 }).outcome == "failed", "a short run")
end)

-- ---- http-callers

local CALLERS = report {
    driver = "tokio-multi", protocol = "h2", callers = 64, requests = 2000, requests_per_caller_least = 3,
    requests_per_caller_most = 30, mean_in_flight = "63.50", dials_held = 1, p50_us = "90.0",
    p99_us = "400.0", max_us = "900.0", window_dials = 0, peer_accepted = 0, peer_requests = 2000,
    peer_peak_open = 4, peer_connections_used = 1, polls_per_send = "9.100",
}
local STALLED = { "--driver", "tokio-multi", "--dial", "stalled", "--streams", "4", "--requests", "2000" }

test("http-callers passes its params and keeps the latencies", function()
    local r = completes("http-callers", STALLED, CALLERS, {
        driver = "tokio-multi", protocol = "h2", callers = "64", streams = "4", idle = "8",
        dial = "stalled", size = "1024", requests = "2000",
    })
    assert(r.record.child.p99_us == 400, "p99_us")
end)

test("http-callers wants one shared connection from a stalled dial", function()
    fails("http-callers", STALLED, CALLERS, { dials_held = 0 }, "held dial")
    fails("http-callers", STALLED, CALLERS, { window_dials = 1 }, "held dial")
    fails("http-callers", STALLED, CALLERS, { peer_connections_used = 2 }, "held dial")
    fails("http-callers", STALLED, CALLERS, { peer_peak_open = 5 }, "more streams")
    fails("http-callers", STALLED, CALLERS, { mean_in_flight = "20.0" }, "request at hand")
    fails("http-callers", STALLED, CALLERS, { requests = 999 }, "999 requests")
end)

test("http-callers wants every connection busy when all may stay", function()
    local params = { "--protocol", "h1", "--idle", "64", "--requests", "2000" }
    local many = { protocol = "h1", dials_held = 0, peer_connections_used = 64, peer_peak_open = 1 }
    completes("http-callers", params, CALLERS, { dial = "free", idle = "64" }, many)
    many.window_dials = 1
    fails("http-callers", params, CALLERS, many, "new connections")
    many.window_dials = 0
    many.peer_connections_used = 40
    fails("http-callers", params, CALLERS, many, "40 connections")
end)

test("http-callers refuses a stalled dial nobody waits for", function()
    refuses("http-callers", { "--dial", "stalled", "--protocol", "h1" }, "--protocol h2")
    refuses("http-callers", { "--dial", "stalled", "--streams", "64" }, "fewer --streams")
    refuses("http-callers", { "--requests", "1279" }, "at least 20")
end)

-- ---- http-burst

local BURST = report {
    driver = "blocking", protocol = "h1", callers = 12, bursts = 5, requests = 60, first_dials = 12,
    expected_first_dials = 12, expected_dials = 20, window_dials = 20, dials_per_burst = "4.000",
    busy_ms = "9.0", burst_p50_us = "800.0", burst_p99_us = "1200.0", p50_us = "700.0",
    p99_us = "1100.0", peer_requests = 60,
}
local BURST_PARAMS = { "--protocol", "h1", "--callers", "12", "--bursts", "5" }

test("http-burst passes its params and wants the exact dials", function()
    completes("http-burst", BURST_PARAMS, BURST, {
        callers = "12", idle = "8", bursts = "5", ["pause-ms"] = "10", streams = "32",
    })
    fails("http-burst", BURST_PARAMS, BURST, { window_dials = 21 }, "21 connections, not 20")
    fails("http-burst", BURST_PARAMS, BURST, { first_dials = 11 }, "first burst")
    fails("http-burst", BURST_PARAMS, BURST, { peer_requests = 59 }, "requests, not 60")
end)

-- ---- http-cancel

local CANCEL = report {
    driver = "blocking", protocol = "h2", ["end"] = "head", requests = 100, ended = 100,
    completed = 0, exchanges_lost = 0, p50_us = "60.0", p99_us = "90.0", window_dials = 0,
    peer_resets = 100, peer_goaways_error = 0, peer_late_sent = 200, peer_late_old = 0,
    peer_late_pending = 0,
}
local CANCEL_PARAMS = { "--requests", "100", "--late", "2" }

test("http-cancel passes its params and wants a reset for each", function()
    completes("http-cancel", CANCEL_PARAMS, CANCEL, {
        ["end"] = "head", callers = "16", complete = "0", size = "16384", late = "2", lag = "0",
        requests = "100",
    })
    fails("http-cancel", CANCEL_PARAMS, CANCEL, { peer_resets = 99 }, "99 resets")
    fails("http-cancel", CANCEL_PARAMS, CANCEL, { window_dials = 1 }, "lost its connection")
    fails("http-cancel", CANCEL_PARAMS, CANCEL, { peer_late_sent = 199 }, "199 late frames")
    fails("http-cancel", CANCEL_PARAMS, CANCEL, { ["end"] = "early" }, "ended")
end)

test("http-cancel lets a budget end connections and HTTP/1.1 dial for each", function()
    completes("http-cancel", { "--requests", "100", "--end", "fault" }, CANCEL, { ["end"] = "fault" },
        { ["end"] = "fault", window_dials = 3, ended = 98, exchanges_lost = 2, peer_goaways_error = 3 })
    completes("http-cancel", { "--requests", "100", "--late", "2", "--lag", "300" }, CANCEL, { lag = "300" },
        { window_dials = 2, peer_late_sent = 10 })
    completes("http-cancel", { "--requests", "100", "--protocol", "h1" }, CANCEL, { protocol = "h1" },
        { protocol = "h1", window_dials = 99, peer_resets = 0 })
    fails("http-cancel", { "--requests", "100", "--end", "fault" }, CANCEL,
        { ["end"] = "fault", ended = 10, exchanges_lost = 90 }, "only 10")
    fails("http-cancel", { "--requests", "100", "--end", "fault", "--complete", "1" }, CANCEL,
        { ["end"] = "fault" }, "accounted for")
    fails("http-cancel", { "--requests", "100", "--driver", "tokio-multi" }, CANCEL, nil, "another workload")
    fails("http-cancel", { "--requests", "100", "--protocol", "h1" }, CANCEL,
        { protocol = "h1", window_dials = 50 }, "used again")
    fails("http-cancel", { "--requests", "100", "--protocol", "h1" }, CANCEL,
        { protocol = "h1", window_dials = 99, ended = 96, exchanges_lost = 4 }, "4 exchanges")
end)

test("http-cancel has fewer exchanges where each takes a connection", function()
    for protocol, requests in pairs({ h1 = "25000", h2 = "500000" }) do
        local n = tonumber(requests)
        local r = go("http-cancel", { "--protocol", protocol }, CANCEL, {
            protocol = protocol, requests = n, ended = n, peer_resets = n, peer_late_sent = 0,
            window_dials = protocol == "h1" and n or 0,
        })
        assert(r.outcome == "completed", r.reason)
        assert(flag(r.calls[1], "requests") == requests, tostring(flag(r.calls[1], "requests")))
    end
end)

test("http-cancel in rounds keeps its connection and accounts for every late frame", function()
    local params = { "--end", "early", "--driver", "tokio-multi", "--requests", "96", "--late", "10", "--lag", "300" }
    local function told(changed)
        local lines = { ["end"] = "early", driver = "tokio-multi", requests = 96, ended = 96, peer_resets = 96,
            peer_late_sent = 0, peer_late_pending = 960 }
        for key, value in pairs(changed) do lines[key] = value end
        return lines
    end
    completes("http-cancel", params, CANCEL, { late = "10", lag = "300" }, told({}))
    fails("http-cancel", params, CANCEL, told({ window_dials = 1 }), "lost its connection")
    fails("http-cancel", params, CANCEL, told({ peer_late_pending = 950 }), "late frames")
end)

test("http-cancel refuses parameters that do not go together", function()
    refuses("http-cancel", { "--protocol", "h1", "--end", "reset" }, "no streams")
    refuses("http-cancel", { "--protocol", "h1", "--requests", "25001" }, "a connection each")
    refuses("http-cancel", { "--end", "early" }, "Tokio driver")
    refuses("http-cancel", { "--end", "early", "--driver", "tokio-multi", "--requests", "17" }, "multiple")
    refuses("http-cancel", { "--end", "early", "--driver", "tokio-multi", "--complete", "1" }, "without --complete")
    refuses("http-cancel", { "--end", "fault", "--late", "1" }, "head or early")
    refuses("http-cancel", { "--size", "65535", "--late", "1" }, "65535 bytes")
end)

-- ---- http-fields

local FIELDS = report {
    driver = "blocking", protocol = "h2", fields = 40, requests = 100, heads = "fnv-00ff",
    head_bytes = 2300, us_per_request = "40.0", window_dials = 0, peer_requests = 100,
}

test("http-fields passes its params and keeps the digest", function()
    local params = { "--requests", "100", "--huffman", "no" }
    local r = completes("http-fields", params, FIELDS, {
        fields = "40", ["value-bytes"] = "48", huffman = "no", index = "yes", requests = "100",
    })
    assert(r.record.child.heads == "fnv-00ff", "heads")
    fails("http-fields", params, FIELDS, { fields = 8 }, "another workload")
    fails("http-fields", params, FIELDS, { window_dials = 1 }, "new connections")
end)

-- ---- http-connect

local CONNECT = report {
    driver = "blocking", protocol = "h2", tls = "yes", lookup = "custom", client = "shared",
    connections = 100, resolver_calls = 100, p50_us = "300.0", p99_us = "500.0",
    client_new_us = "0.000", window_dials = 100, peer_accepted = 100, peer_requests = 100,
}
local CONNECT_PARAMS = { "--connections", "100", "--tls", "yes", "--lookup", "custom" }

test("http-connect passes its params and wants a connection for each", function()
    completes("http-connect", CONNECT_PARAMS, CONNECT, {
        tls = "yes", lookup = "custom", client = "shared", callers = "1", connections = "100",
    })
    fails("http-connect", CONNECT_PARAMS, CONNECT, { peer_accepted = 99 }, "99 connections")
    fails("http-connect", CONNECT_PARAMS, CONNECT, { resolver_calls = 0 }, "asked 0 times")
    fails("http-connect", CONNECT_PARAMS, CONNECT, { tls = "no" }, "another workload")
end)

-- ---- http-client-new

test("http-client-new passes its params and wants all clients", function()
    local new = report { driver = "blocking", trust = "mozilla", clients = 100, us_per_client = "2.0" }
    local params = { "--clients", "100", "--trust", "mozilla" }
    completes("http-client-new", params, new, { driver = "blocking", trust = "mozilla", clients = "100" })
    fails("http-client-new", params, new, { clients = 99 }, "99 clients")
    fails("http-client-new", params, new, { trust = "default" }, "another workload")
end)

-- ---- http-stale

local STALE = report {
    driver = "blocking", protocol = "h1", close = "unanswered", replay = "no",
    requests = 100, failures = 10, replays = 0,
    failures_not_sent = 0, failures_unprocessed = 0, connections_used_up = 10, p50_us = "30.0",
    p99_us = "200.0", window_dials = 10, peer_requests = 110, peer_responses = 100,
}

test("http-stale passes its params and counts the attempts", function()
    local params = { "--requests", "100" }
    completes("http-stale", params, STALE,
        { close = "unanswered", replay = "no", after = "10", requests = "100" })
    fails("http-stale", params, STALE, { peer_requests = 100 }, "attempts")
    fails("http-stale", params, STALE, { window_dials = 9 }, "9 dials")
    fails("http-stale", params, STALE, { peer_responses = 99 }, "99 answers")
    fails("http-stale", params, STALE, { replays = 1 }, "nobody asked for")
    fails("http-stale", params, STALE, { replay = "yes" }, "another workload")
end)

test("http-stale holds a client that replays to it", function()
    local params = { "--requests", "100", "--replay", "yes" }
    -- The same attempts, and no failures.
    local replayed = { replay = "yes", failures = 0, replays = 10 }
    completes("http-stale", params, STALE, { replay = "yes" }, replayed)
    fails("http-stale", params, STALE, { replay = "yes", failures = 0, replays = 9 }, "9 replays")
    fails("http-stale", params, STALE, { replay = "yes", failures = 1, replays = 10 }, "1 failures")
end)

test("http-stale leaves the race of a close behind the answer open", function()
    completes("http-stale", { "--requests", "100", "--close", "behind" }, STALE, { close = "behind" },
        { close = "behind", failures = 3, peer_requests = 101 })
end)

test("http preflight rejects work before a child starts", function()
    for _, ms in ipairs({ "800", "1000", "1200" }) do
        refuses("http-burst", { "--pause-ms", ms }, "ambiguous")
    end
    refuses("http-burst", { "--callers", "1", "--bursts", "16777217" }, "256 MiB")
    local invalid = run { bench = "http-connect", params = {"--tls","no","--identity","rsa2048"}, calls = {} }
    assert(invalid.stage == "bind" and invalid.outcome == "refused")
    refuses("http-connect", { "--tls", "yes", "--identity", "mldsa65" }, "private policy")
end)
