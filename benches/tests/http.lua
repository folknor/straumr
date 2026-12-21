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
    assert(r.record.child.alloc_calls == nil, "no allocation keys in a timing run")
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

test("http-send refuses allocation counts from a timing build", function()
    local r = run {
        bench = "http-send",
        params = { "--protocol", "h2" },
        calls = { { exit = 0, stderr = send_with({ "alloc_calls=7" }) } },
    }
    assert(r.outcome == "failed", r.outcome)
    assert(string.find(r.reason, "timing run"), r.reason)
end)

test("http-send needs allocation counts from an evidence build", function()
    local r = run {
        bench = "http-send",
        params = { "--protocol", "h2", "--evidence", "on" },
        calls = { { exit = 0, stderr = send_with() } },
    }
    assert(r.outcome == "failed", r.outcome)
    assert(string.find(r.reason, "evidence run"), r.reason)
    local ok = run {
        bench = "http-send",
        params = { "--protocol", "h2", "--evidence", "on" },
        calls = { { exit = 0, stderr = send_with({
            "alloc_calls=9000000", "alloc_calls_per_request=9.000",
            "build_alloc_calls_per_request=4.000", "send_alloc_calls_per_request=5.000",
        }) } },
    }
    assert(ok.outcome == "completed", ok.reason)
    assert(ok.record.child.send_alloc_calls_per_request == 5, "send share")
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
        "knob_total_timeout_ms=1000", "knob_tick_fallback_ms=1000",
        "knob_idle_timeout_ms=86460000", "knob_idle_pool_timeout_ms=86460000",
        "knob_ping_interval=off", "knob_tcp_keepalive=off",
        "timers_armed=6000", "timers_cancelled=0", "timers_fired=6000",
        "timer_polls=6000", "clock_reads=12000",
        "process_utime_ticks=3", "process_stime_ticks=5",
        "process_voluntary_switches=12000", "process_involuntary_switches=4",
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
    assert(r.record.child.timers_fired == 6000, "timers_fired")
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
