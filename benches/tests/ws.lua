-- Contract tests for the ws benches (brokkr.d/benches-ws.toml): the argv each
-- script builds, the record it keeps, the params it refuses before the build,
-- and the instrument reports it refuses.

-- A report block of `base` with the values of `changed` in place of its own.
local function block(base, changed)
    local lines = {}
    for _, pair in ipairs(base) do
        local value = pair[2]
        if changed ~= nil and changed[pair[1]] ~= nil then value = changed[pair[1]] end
        if value ~= "absent" then
            lines[#lines + 1] = pair[1] .. "=" .. value
        end
    end
    return table.concat(lines, "\n") .. "\n"
end

-- The value that follows `--name`.
local function given(call, name)
    for i, word in ipairs(call.argv) do
        if word == "--" .. name then return call.argv[i + 1] end
    end
end

local function run_one(bench, params, report)
    return run {
        bench = bench,
        params = params,
        calls = { { exit = 0, stderr = report } },
    }
end

local function refused(bench, params, why)
    local r = run { bench = bench, params = params }
    assert(r.stage == "validate" and r.outcome == "refused", r.stage .. " " .. r.outcome)
    assert(string.find(r.reason, why, 1, true), r.reason)
end

local MESSAGES = {
    { "peer_checked", "105000" }, { "round_p50_us", "12.1" }, { "round_p99_us", "20.5" },
    { "setup_ms", "30.5" }, { "window_ms", "1500.25" }, { "teardown_ms", "1.5" },
    { "driver", "tokio-current" }, { "recv", "owned" }, { "send", "queued" }, { "empty", "3" },
    { "keepalive", "off" }, { "transport", "tcp" }, { "side", "client" }, { "flow", "echo" },
    { "content", "wide" }, { "size", "300" }, { "frame", "200" }, { "depth", "4" },
    { "messages", "100000" }, { "warmup_messages", "5000" }, { "us_per_message", "15.0" },
    { "payload_mb_per_s", "20.0" }, { "reads_per_message", "0.2500" },
    { "empty_reads_per_message", "1.0000" }, { "writes_per_message", "0.2500" },
}

local MESSAGES_PARAMS = {
    "--driver", "tokio-current", "--side", "client", "--content", "wide", "--size", "300",
    "--frame", "200", "--send", "queued", "--depth", "4", "--empty", "3",
    "--messages", "100000",
}

test("ws-messages passes its params and keeps the block", function()
    local r = run_one("ws-messages", MESSAGES_PARAMS, block(MESSAGES))
    assert(r.outcome == "completed", r.reason)
    local call = r.calls[1]
    assert(call.argv[1] == "ws-messages", call.argv[1])
    for i = 1, #MESSAGES_PARAMS, 2 do
        local name = string.sub(MESSAGES_PARAMS[i], 3)
        assert(given(call, name) == MESSAGES_PARAMS[i + 1], name)
    end
    assert(given(call, "transport") == "tcp" and given(call, "recv") == "owned", "defaults")
    assert(call.measured == true, "the instrument is the measured call")
    assert(call.deadline ~= nil, "a run that hangs ends")
    assert(r.record.child.window_ms == 1500.25, "window_ms")
end)

test("ws-messages refuses a report of other work", function()
    for name, value in pairs({
        driver = "blocking", side = "server", flow = "send", content = "text", recv = "into",
        send = "each", keepalive = "armed", transport = "memory", size = "299", frame = "0",
        depth = "1", empty = "0", messages = "10", peer_checked = "100000",
        writes_per_message = "absent",
    }) do
        local r = run_one("ws-messages", MESSAGES_PARAMS, block(MESSAGES, { [name] = value }))
        assert(r.stage == "bench" and r.outcome == "failed", name .. ": " .. r.outcome)
    end
end)

test("ws-messages wants the peer's account of every message", function()
    local r = run_one("ws-messages", MESSAGES_PARAMS, block(MESSAGES, { peer_checked = "absent" }))
    assert(r.outcome == "failed", r.outcome)
    assert(string.find(r.reason, "checked"), r.reason)
end)

test("ws-messages gives a count of its own that fits the batch", function()
    for _, params in ipairs({
        { "--depth", "7" }, { "--size", "1048576" }, { "--size", "1048576", "--depth", "16" },
        { "--transport", "memory", "--empty", "10000" },
    }) do
        local r = run {
            bench = "ws-messages",
            params = params,
            calls = { { exit = 1, stderr = "error: only the argv matters here\n" } },
        }
        local call = r.calls[1]
        local messages = tonumber(given(call, "messages"))
        assert(messages > 0, "messages")
        assert(messages % tonumber(given(call, "depth")) == 0, "a multiple of the depth")
        assert(r.outcome == "failed", "the script fails with its instrument")
    end
end)

test("ws-messages checks numeric spellings before the build", function()
    local r = run { bench = "ws-messages", params = { "--flow", "send", "--empty", "00" }, calls = {} }
    assert(string.find(r.reason, "no leading zero"), r.reason)
end)

test("ws-messages refuses what makes no sense before the build", function()
    refused("ws-messages", { "--side", "client", "--send", "prepared" }, "masks every frame")
    refused("ws-messages", { "--frame", "124" }, "--frame")
    refused("ws-messages", { "--size", "200", "--frame", "200" }, "--frame")
    refused("ws-messages", { "--size", "1048576", "--depth", "17" }, "16 MiB")
    refused("ws-messages", { "--depth", "3", "--messages", "10" }, "multiple")
    refused("ws-messages", { "--flow", "recv", "--depth", "2" }, "--depth")
    refused("ws-messages", { "--flow", "recv", "--send", "queued" }, "--send")
    refused("ws-messages", { "--flow", "send", "--recv", "into" }, "--recv")
    refused("ws-messages", { "--flow", "send", "--empty", "1" }, "--empty")
    refused("ws-messages", { "--content", "ping", "--size", "126" }, "ping")
    refused("ws-messages", { "--content", "ping", "--size", "8", "--empty", "1" }, "--empty")
end)

local HANDSHAKE = {
    { "round_p50_us", "20.0" }, { "round_p99_us", "30.0" }, { "peer_checked", "1010" },
    { "setup_ms", "3.0" }, { "window_ms", "25.0" }, { "teardown_ms", "1.0" },
    { "driver", "tokio-current" }, { "transport", "tcp" }, { "side", "server" }, { "entries", "8" },
    { "offers", "2" }, { "handshakes", "1000" }, { "warmup_handshakes", "10" },
    { "selected", "chat.v2" }, { "us_per_handshake", "25.000" }, { "handshakes_per_s", "40000" },
}

test("ws-handshake passes its params and keeps the block", function()
    local params = { "--driver", "tokio-current", "--entries", "8", "--handshakes", "1000" }
    local r = run_one("ws-handshake", params, block(HANDSHAKE))
    assert(r.outcome == "completed", r.reason)
    local call = r.calls[1]
    assert(call.argv[1] == "ws-handshake", call.argv[1])
    assert(given(call, "entries") == "8" and given(call, "offers") == "2", "lists")
    assert(given(call, "driver") == "tokio-current" and given(call, "side") == "server", "driver")
    assert(call.measured == true, "the instrument is the measured call")
    assert(r.record.child.handshakes_per_s == 40000, "handshakes_per_s")
    for name, value in pairs({
        driver = "blocking", side = "client", transport = "memory", entries = "0", offers = "1",
        handshakes = "10", selected = "none", peer_checked = "1000",
    }) do
        local other = run_one("ws-handshake", params, block(HANDSHAKE, { [name] = value }))
        assert(other.outcome == "failed", name .. ": " .. other.outcome)
    end
end)

test("ws-handshake selects nothing without lists and refuses them for a client", function()
    local params = { "--driver", "tokio-current", "--handshakes", "1000" }
    local none = run_one("ws-handshake", params, block(HANDSHAKE, { entries = "0", selected = "none" }))
    assert(none.outcome == "completed", none.reason)
    local some = run_one("ws-handshake", params, block(HANDSHAKE, { entries = "0" }))
    assert(some.outcome == "failed", some.outcome)
    refused("ws-handshake", { "--side", "client", "--entries", "1" }, "--entries")
    refused("ws-handshake", { "--transport", "memory" }, "socket only")
end)

local IDLE = {
    { "exchanges_due", "1000" }, { "exchanges_done", "990" }, { "keepalive_pings", "0" },
    { "neglected_connections", "0" }, { "first_answer_p50_us", "80.0" },
    { "first_answer_p99_us", "200.0" }, { "last_answer_p50_us", "120.0" },
    { "last_answer_p99_us", "300.0" }, { "setup_ms", "1100.0" }, { "window_ms", "10000.5" },
    { "teardown_ms", "5.0" }, { "side", "server" }, { "traffic", "messages" },
    { "connections", "100" }, { "interval", "1000" }, { "burst", "10" }, { "size", "200" },
    { "read_timeout", "200" }, { "ping_interval", "0" }, { "observation_s", "10" },
    { "live_connections", "100" }, { "unused_bytes_per_connection", "9000" },
    { "resident_bytes_per_connection", "12000" }, { "offered_bytes_per_connection", "4096" },
    { "cpu_ticks", "3" }, { "reads", "1000" }, { "reads_per_conn_s", "1.0" },
    { "empty_reads", "4000" }, { "empty_reads_per_conn_s", "4.0" }, { "writes", "10000" },
    { "writes_per_conn_s", "10.0" }, { "messages_received", "10000" }, { "pings_answered", "0" },
    { "keepalive_pongs", "0" },
}

local IDLE_PARAMS = { "--traffic", "messages", "--read-timeout", "200", "--seconds", "10" }

test("ws-blocking-idle passes its params, bounds the call and keeps the block", function()
    local r = run_one("ws-blocking-idle", IDLE_PARAMS, block(IDLE))
    assert(r.outcome == "completed", r.reason)
    local call = r.calls[1]
    assert(call.argv[1] == "ws-blocking-idle", call.argv[1])
    assert(given(call, "read-timeout") == "200" and given(call, "ping-interval") == "0", "timeouts")
    assert(given(call, "traffic") == "messages" and given(call, "seconds") == "10", "traffic")
    assert(call.deadline == 130, "the call's deadline is the observation and a margin")
    assert(r.record.child.offered_bytes_per_connection == 4096, "offered")
end)

test("ws-blocking-idle refuses connections that ended or were not answered", function()
    for name, value in pairs({
        live_connections = "99", exchanges_done = "899", exchanges_due = "0",
        neglected_connections = "1", empty_reads = "0", traffic = "ping", read_timeout = "0",
        ping_interval = "5", observation_s = "9", side = "client",
    }) do
        local r = run_one("ws-blocking-idle", IDLE_PARAMS, block(IDLE, { [name] = value }))
        assert(r.outcome == "failed", name .. ": " .. r.outcome)
    end
    refused("ws-blocking-idle", { "--traffic", "ping", "--interval", "5000", "--seconds", "10" }, "--interval")
end)

test("ws-blocking-idle wants Pings with and without a read timeout", function()
    for _, case in ipairs({
        { "100", "0", "failed" }, { "100", "50", "completed" },
        { "0", "0", "failed" }, { "0", "50", "completed" },
    }) do
        local r = run_one("ws-blocking-idle",
            { "--ping-interval", "2000", "--read-timeout", case[1], "--seconds", "10" },
            block(IDLE, {
                traffic = "silent", exchanges_due = "0", exchanges_done = "0",
                ping_interval = "2000", read_timeout = case[1], keepalive_pongs = case[2],
            }))
        assert(r.outcome == case[3], r.outcome .. " " .. tostring(r.reason))
    end
end)

test("typed reports preserve text and reject incomplete frames", function()
    local lines = { "@straumr-v1 begin" }
    for _, pair in ipairs(MESSAGES) do
        local kind = tonumber(pair[2]) and "n" or "s"
        lines[#lines + 1] = "@straumr-v1 " .. kind .. " " .. pair[1] .. "=" .. pair[2]
    end
    lines[#lines + 1] = "@straumr-v1 s digits=123"
    lines[#lines + 1] = "@straumr-v1 s label=001"
    lines[#lines + 1] = "@straumr-v1 s note=a=b"
    lines[#lines + 1] = "@straumr-v1 end " .. (#MESSAGES + 3)
    local frame = table.concat(lines, "\n") .. "\n"
    local r = run_one("ws-messages", MESSAGES_PARAMS, "messages=17\n" .. frame)
    assert(r.outcome == "completed", r.reason)
    assert(r.record.child.digits == "123")
    assert(r.record.child.label == "001" and r.record.child.note == "a=b")
    for _, bad in ipairs({
        string.sub(frame, 20), string.sub(frame, 1, -6),
        string.gsub(frame, "s label=", "s note="),
        (string.gsub(frame, "n messages=100000", "n messages=bad")),
    }) do
        local failed = run_one("ws-messages", MESSAGES_PARAMS, bad)
        assert(failed.outcome == "failed", failed.outcome)
    end
end)
