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

local function reply(requests, driver, kind, extra)
    return block({
        "setup_ms=5.0", "window_ms=2000.5", "teardown_ms=1.0",
        "driver=" .. driver, "reply=" .. (kind or "pieces"), "depth=4", "requests=" .. requests,
        "warmup_requests=1000", "body_bytes=65536", "us_per_request=100.000", extra,
    })
end

test("http-reply passes its params and keeps the block", function()
    local r = run {
        bench = "http-reply",
        params = { "--driver", "tokio", "--reply", "pieces", "--depth", "4", "--requests", "20000" },
        calls = { { exit = 0, stderr = reply(20000, "tokio") } },
    }
    assert(r.outcome == "completed", r.reason)
    local argv = r.calls[1].argv
    assert(argv[1] == "http-reply", argv[1])
    assert(argv[2] == "--depth" and argv[3] == "4", argv[2])
    assert(argv[4] == "--driver" and argv[5] == "tokio", argv[4])
    assert(argv[6] == "--reply" and argv[7] == "pieces", argv[6])
    assert(argv[8] == "--requests" and argv[9] == "20000", argv[8])
    assert(r.calls[1].measured == true, "the instrument is the measured call")
    assert(r.record.child.window_ms == 2000.5, "window_ms")
end)

test("http-reply refuses a short run and another server", function()
    for _, stderr in ipairs({ reply(10, "tokio"), reply(20000, "blocking") }) do
        local r = run {
            bench = "http-reply",
            params = { "--driver", "tokio", "--reply", "pieces", "--depth", "4", "--requests", "20000" },
            calls = { { exit = 0, stderr = stderr } },
        }
        assert(r.outcome == "failed", r.outcome)
    end
end)

test("http-reply wants the chunks of a chunked kind", function()
    for _, case in ipairs({ { "chunks_per_reply=1024.00", "completed" }, { "other=1", "failed" } }) do
        local r = run {
            bench = "http-reply",
            params = { "--driver", "tokio", "--reply", "flushes", "--depth", "4" },
            calls = { { exit = 0, stderr = reply(20000, "tokio", "flushes", case[1]) } },
        }
        assert(r.outcome == case[2], r.outcome)
    end
end)

local function compressed(requests, coding)
    return block({
        "setup_ms=5.0", "window_ms=12000.5", "teardown_ms=0.5", "coding=" .. coding,
        "requests=" .. requests, "body_bytes=1049331", "compressed_bytes=263734",
        "mb_per_s=437.2",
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
    assert(r.calls[1].measured == true, "the instrument is the measured call")
    assert(r.record.child.compressed_bytes == 263734, "compressed_bytes")
end)

test("http-compress refuses a short run and another coding", function()
    for _, stderr in ipairs({ compressed(10, "gzip"), compressed(5000, "zstd") }) do
        local r = run {
            bench = "http-compress",
            params = { "--requests", "5000" },
            calls = { { exit = 0, stderr = stderr } },
        }
        assert(r.outcome == "failed", r.outcome)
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

test("ws-idle rejects a different connection count", function()
    local r = run {
        bench = "ws-idle",
        params = { "--connections", "80" },
        calls = { { exit = 0, stderr = ws_idle(79) } },
    }
    assert(r.outcome == "failed", r.reason)
end)
