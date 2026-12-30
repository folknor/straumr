-- Contract tests for the http benches (brokkr.d/benches-http.toml): the
-- argv each script builds, the record it keeps, and the instrument reports
-- it refuses.

local function block(lines)
    return table.concat(lines, "\n") .. "\n"
end

local SEND = {
    "setup_ms=120.5", "window_ms=50000.25", "teardown_ms=3.5",
    "protocol=h2", "headers=8", "body=none", "body_bytes=0", "response_bytes=2",
    "requests=4000000", "warmup_requests=1000", "connections_dialed=1",
    "window_dials=0", "us_per_request=50.000",
}

local function send_with(extra)
    local lines = {}
    for _, line in ipairs(SEND) do lines[#lines + 1] = line end
    for _, line in ipairs(extra or {}) do lines[#lines + 1] = line end
    return block(lines)
end

test("http-send passes its params as the instrument's flags and keeps the block", function()
    local r = run {
        bench = "http-send",
        params = { "--protocol", "h2", "--headers", "8" },
        calls = { { exit = 0, stderr = send_with() } },
    }
    assert(r.outcome == "completed", r.reason)
    local argv = r.calls[1].argv
    assert(argv[1] == "http-send", argv[1])
    assert(argv[2] == "--body" and argv[3] == "none", argv[2])
    assert(argv[4] == "--headers" and argv[5] == "8", argv[4])
    assert(argv[6] == "--protocol" and argv[7] == "h2", argv[6])
    assert(argv[8] == "--requests" and argv[9] == "4000000", argv[8])
    assert(r.calls[1].measured == true, "the instrument is the measured call")
    assert(r.record.child.window_ms == 50000.25, "window_ms")
end)

test("http-send refuses a run that dialed in the window", function()
    local lines = {}
    for _, line in ipairs(SEND) do
        if line == "window_dials=0" then line = "window_dials=1" end
        if line == "connections_dialed=1" then line = "connections_dialed=2" end
        lines[#lines + 1] = line
    end
    local r = run {
        bench = "http-send",
        params = { "--protocol", "h2" },
        calls = { { exit = 0, stderr = block(lines) } },
    }
    assert(r.outcome == "failed", r.outcome)
    assert(string.find(r.reason, "one session"), r.reason)
end)

test("http-send accepts a warm-up redial outside the window", function()
    local lines = {}
    for _, line in ipairs(SEND) do
        if line == "connections_dialed=1" then line = "connections_dialed=2" end
        lines[#lines + 1] = line
    end
    local r = run {
        bench = "http-send",
        params = { "--protocol", "h2" },
        calls = { { exit = 0, stderr = block(lines) } },
    }
    assert(r.outcome == "completed", r.reason)
    assert(r.record.child.connections_dialed == 2)
end)

test("http-send refuses a short run", function()
    local lines = {}
    for _, line in ipairs(SEND) do
        if line == "requests=4000000" then line = "requests=10" end
        lines[#lines + 1] = line
    end
    local r = run {
        bench = "http-send",
        params = { "--protocol", "h2" },
        calls = { { exit = 0, stderr = block(lines) } },
    }
    assert(r.outcome == "failed", r.outcome)
end)

local function idle(connections, live, extra)
    local lines = {
        "setup_ms=300.0", "window_ms=60000.5", "teardown_ms=20.0",
        "protocol=h1", "connections=100", "deadline=no",
        "connections_dialed=" .. connections, "live_connections=" .. live,
        "live_connections_after=" .. live, "observation_s=60",
        "knob_total_timeout_ms=1000",
        "knob_idle_timeout_ms=86460000", "knob_idle_pool_timeout_ms=86460000",
        "timers_armed=0", "timers_cancelled=0", "timers_fired=0",
        "timer_polls=0", "clock_reads=0",
        "shutdown_ms=2.5", "shutdown_pumps_left=0",
    }
    for _, line in ipairs(extra or {}) do lines[#lines + 1] = line end
    return block(lines)
end

test("http-idle passes its params, bounds the call and keeps the block", function()
    local r = run {
        bench = "http-idle",
        params = {},
        calls = { { exit = 0, stderr = idle(100, 100) } },
    }
    assert(r.outcome == "completed", r.reason)
    local call = r.calls[1]
    assert(call.argv[1] == "http-idle", call.argv[1])
    assert(call.argv[2] == "--connections" and call.argv[3] == "100", call.argv[2])
    assert(call.argv[4] == "--deadline" and call.argv[5] == "no", call.argv[4])
    assert(call.argv[6] == "--protocol" and call.argv[7] == "h1", call.argv[6])
    assert(call.argv[8] == "--seconds" and call.argv[9] == "60", call.argv[8])
    assert(call.deadline == 360, "the call's deadline is the observation and a margin")
    assert(r.record.child.timers_armed == 0, "timers_armed")
end)

test("http-idle refuses a run whose connections were not all live", function()
    local r = run {
        bench = "http-idle",
        params = {},
        calls = { { exit = 0, stderr = idle(100, 99) } },
    }
    assert(r.outcome == "failed", r.outcome)
    assert(string.find(r.reason, "live"), r.reason)
end)

test("http-idle counts the held connection and needs its deadline", function()
    local held = run {
        bench = "http-idle",
        params = { "--deadline", "yes" },
        calls = { { exit = 0, stderr = idle(101, 101) } },
    }
    assert(held.outcome == "failed", held.outcome)
    assert(string.find(held.reason, "no deadline"), held.reason)
    local ok = run {
        bench = "http-idle",
        params = { "--deadline", "yes" },
        calls = { { exit = 0, stderr = idle(101, 101, {
            "deadline_kind=head_timeout", "deadline_expected_ms=30000.000",
            "deadline_fired_ms=30001.250", "deadline_late_ms=1.250",
        }) } },
    }
    assert(ok.outcome == "completed", ok.reason)
    assert(ok.record.child.deadline_late_ms == 1.25, "deadline_late_ms")
end)

test("http-idle fails with its instrument", function()
    local r = run {
        bench = "http-idle",
        params = {},
        calls = { { exit = 1, stderr = "error: the peer said \"\", not its port\n" } },
    }
    assert(r.outcome == "failed", r.outcome)
end)

local function reply(requests, driver, kind, extra, shape)
    shape = shape or {}
    return block({
        "setup_ms=5.0", "window_ms=2000.5", "teardown_ms=1.0",
        "driver=" .. driver, "reply=" .. (kind or "pieces"), "depth=4", "requests=" .. requests,
        "warmup_requests=1000", "body_bytes=" .. (shape.bytes or 65536),
        "reply_headers=" .. (shape.headers or 0), "request_fields=" .. (shape.fields or 0),
        "us_per_request=100.000", extra,
    })
end

test("http-reply passes its params and keeps the block", function()
    local r = run {
        bench = "http-reply",
        params = { "--driver", "tokio-current", "--reply", "pieces", "--depth", "4", "--requests", "20000" },
        calls = { { exit = 0, stderr = reply(20000, "tokio-current") } },
    }
    assert(r.outcome == "completed", r.reason)
    local argv = r.calls[1].argv
    assert(argv[1] == "http-reply", argv[1])
    assert(argv[2] == "--depth" and argv[3] == "4", argv[2])
    assert(argv[4] == "--driver" and argv[5] == "tokio-current", argv[4])
    assert(argv[6] == "--reply" and argv[7] == "pieces", argv[6])
    assert(argv[8] == "--requests" and argv[9] == "20000", argv[8])
    assert(#argv == 9, "what is not given is left to the instrument")
    assert(r.calls[1].measured == true, "the instrument is the measured call")
    assert(r.record.child.window_ms == 2000.5, "window_ms")
end)

test("http-reply refuses a short run and another server", function()
    for _, stderr in ipairs({ reply(10, "tokio-current"), reply(20000, "blocking") }) do
        local r = run {
            bench = "http-reply",
            params = { "--driver", "tokio-current", "--reply", "pieces", "--depth", "4", "--requests", "20000" },
            calls = { { exit = 0, stderr = stderr } },
        }
        assert(r.outcome == "failed", r.outcome)
    end
end)

test("http-reply wants the chunks of a chunked kind", function()
    for _, kind in ipairs({ "flushes", "async-chunked-pieces" }) do
        for _, case in ipairs({ { "chunks_per_reply=1024.00", "completed" }, { "other=1", "failed" } }) do
            local r = run {
                bench = "http-reply",
                params = { "--driver", "tokio-current", "--reply", kind, "--depth", "4" },
                calls = { { exit = 0, stderr = reply(20000, "tokio-current", kind, case[1]) } },
            }
            assert(r.outcome == case[2], r.outcome)
        end
    end
end)

test("http-reply passes a shape and refuses another", function()
    local shape = { bytes = 4096, headers = 8, fields = 3 }
    for _, case in ipairs({
        { shape, "completed" },
        { { bytes = 65536, headers = 8, fields = 3 }, "failed" },
        { { bytes = 4096, headers = 0, fields = 3 }, "failed" },
        { { bytes = 4096, headers = 8, fields = 0 }, "failed" },
    }) do
        local r = run {
            bench = "http-reply",
            params = { "--reply", "shared", "--depth", "4", "--bytes", "4096", "--headers", "8", "--fields", "3" },
            calls = { { exit = 0, stderr = reply(20000, "blocking", "shared", nil, case[1]) } },
        }
        assert(r.outcome == case[2], r.reason)
        local argv = r.calls[1].argv
        assert(argv[2] == "--bytes" and argv[3] == "4096", argv[2])
        assert(argv[8] == "--fields" and argv[9] == "3", argv[8])
        assert(argv[10] == "--headers" and argv[11] == "8", argv[10])
    end
end)

test("http-reply knows the size of a small kind", function()
    for bytes, outcome in pairs({ [2] = "completed", [65536] = "failed" }) do
        local r = run {
            bench = "http-reply",
            params = { "--reply", "async", "--depth", "4" },
            calls = { { exit = 0, stderr = reply(20000, "blocking", "async", nil, { bytes = bytes }) } },
        }
        assert(r.outcome == outcome, r.reason)
    end
end)

test("http-reply refuses requests that are too long to send at a time", function()
    local r = run {
        bench = "http-reply",
        params = { "--depth", "64", "--fields", "8" },
        calls = {},
    }
    assert(r.stage == "validate" and r.outcome == "refused", r.stage)
end)

local function compressed(requests, coding, shape)
    shape = shape or {}
    return block({
        "setup_ms=5.0", "window_ms=12000.5", "teardown_ms=0.5", "coding=" .. coding,
        "observed_coding=" .. (shape.observed or coding), "type=" .. (shape.type or "json"),
        "reply=" .. (shape.reply or "buffered"),
        "requests=" .. requests, "body_bytes=" .. (shape.body or 1049331),
        "reply_bytes=" .. (shape.sent or 263734),
        "mb_per_s=437.2", "us_per_request=2400.1",
    })
end

test("http-compress passes its params and keeps the block", function()
    local r = run {
        bench = "http-compress",
        params = { "--requests", "5000" },
        calls = { { exit = 0, stderr = compressed(5000, "gzip") } },
    }
    assert(r.outcome == "completed", r.reason)
    local argv = r.calls[1].argv
    assert(argv[1] == "http-compress", argv[1])
    assert(argv[2] == "--body" and string.find(argv[3], "roads"), argv[3])
    assert(argv[4] == "--coding" and argv[5] == "gzip", argv[4])
    assert(argv[6] == "--requests" and argv[7] == "5000", argv[6])
    assert(#argv == 7, "what is not given is left to the instrument")
    assert(r.calls[1].measured == true, "the instrument is the measured call")
    assert(r.record.child.reply_bytes == 263734, "reply_bytes")
end)

test("http-compress refuses a short run and another coding", function()
    for _, stderr in ipairs({
        compressed(10, "gzip"), compressed(5000, "zstd"),
        compressed(5000, "gzip", { observed = "identity", sent = 1049331 }),
    }) do
        local r = run {
            bench = "http-compress",
            params = { "--requests", "5000" },
            calls = { { exit = 0, stderr = stderr } },
        }
        assert(r.outcome == "failed", r.outcome)
    end
end)

test("http-compress knows what is worth compressing", function()
    for _, case in ipairs({
        -- bytes, type, reply, coding
        { 255, "json", "buffered", "identity" },
        { 256, "json", "buffered", "gzip" },
        { 255, "json", "stream", "gzip" },
        { 255, "json", "writer", "gzip" },
        { 4096, "png", "buffered", "identity" },
        { 4096, "png", "stream", "identity" },
    }) do
        local bytes, kind, source, coding = case[1], case[2], case[3], case[4]
        local other = coding == "gzip" and "identity" or "gzip"
        for observed, outcome in pairs({ [coding] = "completed", [other] = "failed" }) do
            local r = run {
                bench = "http-compress",
                params = { "--requests", "5000", "--bytes", tostring(bytes), "--type", kind, "--reply", source },
                calls = { { exit = 0, stderr = compressed(5000, "gzip", {
                    observed = observed, type = kind, reply = source, body = bytes,
                    sent = observed == "identity" and bytes or 100,
                }) } },
            }
            assert(r.outcome == outcome, tostring(r.reason) .. " with " .. bytes .. " " .. kind .. " " .. source)
        end
    end
end)

local function decoded(change)
    local values = {
        setup_ms = "0.1", window_ms = "700.5", teardown_ms = "0.1", names = "dynamic",
        huffman = "yes", index = "no", text = "ascii", fields = "40", value_bytes = "48",
        blocks = "200000", block_bytes = "1500", ns_per_field = "87.56",
    }
    for name, value in pairs(change or {}) do values[name] = value end
    local lines = {}
    for name, value in pairs(values) do lines[#lines + 1] = name .. "=" .. value end
    return block(lines)
end

test("hpack-decode passes its params and keeps the block", function()
    local r = run {
        bench = "hpack-decode",
        params = { "--names", "dynamic" },
        calls = { { exit = 0, stderr = decoded() } },
    }
    assert(r.outcome == "completed", r.reason)
    local expected = {
        "hpack-decode", "--blocks", "200000", "--fields", "40", "--huffman", "yes", "--index", "no",
        "--names", "dynamic", "--text", "ascii", "--value-bytes", "48",
    }
    local argv = r.calls[1].argv
    assert(#argv == #expected, "nothing else")
    for at, word in ipairs(expected) do assert(argv[at] == word, argv[at]) end
    assert(r.calls[1].measured == true, "the instrument is the measured call")
    assert(r.record.child.ns_per_field == 87.56, "ns_per_field")
end)

test("hpack-decode refuses another run than it asked for", function()
    for _, change in ipairs({
        { names = "spelled" }, { huffman = "no" }, { index = "yes" }, { text = "high" },
        { fields = "39" }, { value_bytes = "8" }, { blocks = "10" },
    }) do
        local r = run {
            bench = "hpack-decode",
            params = { "--names", "dynamic" },
            calls = { { exit = 0, stderr = decoded(change) } },
        }
        assert(r.outcome == "failed", r.outcome)
    end
end)

local function resting(change)
    local values = {
        setup_ms = "9000.5", window_ms = "30000.1", teardown_ms = "20.5",
        server = "blocking", state = "idle", protocol = "h1", connections = "1000",
        observation_s = "30", knob_idle_buffer_bytes = "4096",
        resident_baseline_kib = "7600", round_ms = "30.5",
        warm_bytes_per_connection = "45000", bytes_per_connection = "12000",
        end_bytes_per_connection = "12000", threads_baseline = "4", threads_warm = "4", threads_start = "4",
        threads_end = "4", threads_seen_only_at_start = "0", threads_seen_only_at_end = "0",
        cpu_ticks = "0", voluntary_switches = "1", switches_over_ms = "30005.1",
        voluntary_switches_per_connection_s = "0.0000",
    }
    for name, value in pairs(change or {}) do values[name] = value end
    local lines = {}
    for name, value in pairs(values) do
        if value ~= "" then lines[#lines + 1] = name .. "=" .. value end
    end
    return block(lines)
end

test("server-idle passes its params, bounds the call and keeps the block", function()
    local r = run {
        bench = "server-idle",
        params = {},
        calls = { { exit = 0, stderr = resting() } },
    }
    assert(r.outcome == "completed", r.reason)
    local call = r.calls[1]
    assert(call.argv[1] == "server-idle", call.argv[1])
    assert(call.argv[2] == "--connections" and call.argv[3] == "1000", call.argv[2])
    assert(call.argv[4] == "--protocol" and call.argv[5] == "h1", call.argv[4])
    assert(call.argv[6] == "--seconds" and call.argv[7] == "30", call.argv[6])
    assert(call.argv[8] == "--server" and call.argv[9] == "blocking", call.argv[8])
    assert(call.argv[10] == "--state" and call.argv[11] == "idle", call.argv[10])
    assert(call.deadline == 630, "the call's deadline is the observation and a margin")
    assert(r.record.child.bytes_per_connection == 12000, "bytes_per_connection")
    assert(r.record.kv.bytes_per_connection == 12000, "kv.bytes_per_connection")
end)

test("server-idle refuses another run than it asked for", function()
    for _, change in ipairs({
        { connections = "999" }, { state = "async" }, { server = "tokio-current" }, { protocol = "h2" },
        { observation_s = "3" }, { window_ms = "29000.5" }, { window_ms = "31500.5" },
        { warm_bytes_per_connection = "" }, { threads_warm = "" },
    }) do
        local r = run {
            bench = "server-idle",
            params = {},
            calls = { { exit = 0, stderr = resting(change) } },
        }
        assert(r.outcome == "failed", r.outcome)
    end
end)

test("server-idle wants the live bytes of the allocations build", function()
    local counted = {
        window_allocations = "0", window_reallocations = "0", window_allocated_bytes = "0",
        window_peak_bytes = "0", window_retained_bytes = "0",
        live_warm_bytes_per_connection = "26000", live_bytes_per_connection = "9000",
    }
    for _, missing in ipairs({ "none", "live_bytes_per_connection", "live_warm_bytes_per_connection" }) do
        local change = {}
        for name, value in pairs(counted) do
            if name ~= missing then change[name] = value end
        end
        local r = run {
            bench = "server-idle",
            params = { "--build", "allocations" },
            calls = { { exit = 0, stderr = resting(change) } },
        }
        assert(r.outcome == (missing == "none" and "completed" or "failed"), r.reason)
    end
end)

test("server-idle has no warm figure where a handler waits", function()
    local r = run {
        bench = "server-idle",
        params = { "--server", "tokio-current", "--state", "sync" },
        calls = { { exit = 0, stderr = resting {
            server = "tokio-current", state = "sync", warm_bytes_per_connection = "",
        } } },
    }
    assert(r.outcome == "completed", r.reason)
end)

test("server-idle refuses what a server does not have before it is built", function()
    for _, params in ipairs({
        { "--server", "callback", "--state", "async" },
        { "--server", "callback", "--protocol", "h2" },
        { "--server", "tokio-current", "--state", "session" },
        { "--server", "blocking", "--state", "watched" },
        { "--state", "session", "--protocol", "h2" },
        { "--state", "stalled", "--protocol", "h2" },
        { "--state", "sync", "--connections", "4097" },
        { "--server", "callback", "--connections", "4097" },
        { "--state", "stalled", "--connections", "1001" },
    }) do
        local r = run { bench = "server-idle", params = params, calls = {} }
        assert(r.stage == "validate" and r.outcome == "refused", table.concat(params, " "))
    end
end)

local function ws_idle(count)
    return block {
        "setup_ms=800", "window_ms=40001", "teardown_ms=5100",
        "connections=" .. count, "idle_bytes_per_connection=7100",
        "idle_ticks=1", "keepalive_ticks=4", "broadcast_bytes_per_connection=7500",
        "broadcast_1_ms=1", "broadcast_2_ms=2", "broadcast_3_ms=3",
        "broadcast_4_ms=4", "broadcast_5_ms=5",
    }
end

test("ws-idle keeps the fixed observation and five broadcasts", function()
    local r = run {
        bench = "ws-idle",
        params = { "--connections", "80" },
        calls = { { exit = 0, stderr = ws_idle(80) } },
    }
    assert(r.outcome == "completed", r.reason)
    assert(r.calls[1].argv[1] == "ws-idle")
    assert(r.calls[1].argv[2] == "--connections" and r.calls[1].argv[3] == "80")
    assert(r.record.child.broadcast_5_ms == 5)
end)

test("ws-idle requires allocation counters even when every count is zero", function()
    local counters = {
        "window_allocations=0", "window_reallocations=0", "window_allocated_bytes=0",
        "window_peak_bytes=0", "window_retained_bytes=0",
    }
    for missing = 0, #counters do
        local report = ws_idle(80)
        for i, line in ipairs(counters) do
            if i ~= missing then report = report .. "\n" .. line .. "\n" end
        end
        local r = run {
            bench = "ws-idle",
            params = { "--connections", "80", "--build", "allocations" },
            calls = { { exit = 0, stderr = report } },
        }
        assert(r.outcome == (missing == 0 and "completed" or "failed"), r.reason)
    end
end)

test("ws-idle rejects a different connection count", function()
    local r = run {
        bench = "ws-idle",
        params = { "--connections", "80" },
        calls = { { exit = 0, stderr = ws_idle(79) } },
    }
    assert(r.outcome == "failed", r.reason)
end)
