-- Contract tests for the benches that load the web servers
-- (brokkr.d/benches-server.toml): the argv each script builds, its default work,
-- the record it keeps, the parameters it turns down before anything is built, and
-- the instrument reports it refuses.

-- A report: the lines every load bench has, then those given, where a later one
-- takes the place of an earlier one of the same name.
local COMMON = {
    "setup_ms=90.5", "window_ms=12000.25", "teardown_ms=3.5",
    "driver=blocking", "cores=4", "protocol=h1", "tls=no",
    "server_cpus=0,12", "client_cpus=6,18", "runtime_workers=0",
    "server_cpu_ms=60000.000", "server_cpu_us_per_request=20.000",
    "requests_per_s=250000.000", "rss_open_kib=11000", "rss_peak_kib=12000",
    "server_events=0", "client_cpu_ms=20000.000", "client_busiest_thread=0.200",
    "first_done_ms=11900.500", "mean_us=250.000", "latency_p50_us=240.000",
    "latency_p90_us=300.000", "latency_p99_us=400.000", "latency_max_us=2000.000",
}

local function report(...)
    local order, values = {}, {}
    for _, lines in ipairs({ COMMON, ... }) do
        for _, line in ipairs(lines) do
            local key = string.match(line, "^([%w_]+)=")
            if values[key] == nil then order[#order + 1] = key end
            values[key] = line
        end
    end
    local block = {}
    for _, key in ipairs(order) do block[#block + 1] = values[key] end
    return table.concat(block, "\n") .. "\n"
end

local function go(bench, params, stderr)
    return run { bench = bench, params = params, calls = { { exit = 0, stderr = stderr } } }
end

-- The value after a flag of the instrument.
local function flag(r, name)
    local argv = r.calls[1].argv
    for i, word in ipairs(argv) do
        if word == "--" .. name then return argv[i + 1] end
    end
    return nil
end

local function refused(bench, params, reason)
    local r = run { bench = bench, params = params }
    assert(r.stage == "validate" and r.outcome == "refused", tostring(r.outcome) .. " " .. tostring(r.reason))
    assert(string.find(r.reason, reason, 1, true), r.reason)
end

local REPLY = {
    "connections=64", "depth=1", "requests=6400", "answered=6400", "handler=ready",
    "reply=buffered", "size=64", "layers=0", "layer_kind=async", "mb_per_s=16.0",
}

test("server-reply passes its params and keeps the block", function()
    local r = go("server-reply", { "--requests", "6400" }, report(REPLY))
    assert(r.outcome == "completed", r.reason)
    assert(r.calls[1].argv[1] == "server-reply", r.calls[1].argv[1])
    assert(r.calls[1].measured == true, "the instrument is the measured call")
    assert(flag(r, "driver") == "blocking" and flag(r, "protocol") == "h1")
    assert(flag(r, "connections") == "64" and flag(r, "requests") == "6400")
    assert(flag(r, "wait-us") == "1000" and flag(r, "layer-kind") == "async")
    assert(string.find(flag(r, "key"), "ecdsa-p256", 1, true), flag(r, "key"))
    assert(r.record.child.server_cpu_us_per_request == 20)
end)

test("server-reply has work of its own for each size and wait", function()
    local function default(params)
        local r = go("server-reply", params, "")
        assert(r.outcome == "failed", r.outcome)
        local requests = tonumber(flag(r, "requests"))
        assert(requests % tonumber(flag(r, "connections")) == 0, tostring(requests))
        return requests
    end
    local small = default({})
    assert(default({ "--size", "1048576" }) < small / 50)
    assert(default({ "--handler", "wait", "--wait-us", "100000" }) < small / 50)
    -- However little there is, every slot has something to do.
    assert(default({ "--protocol", "h2", "--depth", "100", "--size", "67108864" }) >= 6400)
end)

test("server-reply refuses another handler, a short run and a request without a reply", function()
    for _, wrong in ipairs({ "handler=wait", "requests=64", "answered=6399", "tls=yes" }) do
        local r = go("server-reply", { "--requests", "6400" }, report(REPLY, { wrong }))
        assert(r.outcome == "failed", wrong)
    end
end)

test("server-reply turns down work that does not divide and more workers than there are", function()
    refused("server-reply", { "--requests", "6401" }, "no multiple")
    refused("server-reply", { "--requests", "64", "--protocol", "h2", "--depth", "2" }, "at least --depth")
    refused("server-reply", { "--reply", "writer", "--connections", "129" }, "a worker each")
    refused("server-reply", { "--layers", "1", "--layer-kind", "sync", "--connections", "200" }, "a worker each")
end)

local UPLOAD = {
    "connections=64", "depth=1", "requests=640", "answered=640", "route=collected",
    "framing=sized", "size=65536", "hold_us=0", "mb_per_s=2000.0", "places=8",
    "most_placed=8",
}
local COLLECTED = { "--route", "collected", "--places", "8", "--requests", "640" }

test("server-upload passes its params and keeps the block", function()
    local r = go("server-upload", COLLECTED, report(UPLOAD))
    assert(r.outcome == "completed", r.reason)
    assert(r.calls[1].argv[1] == "server-upload")
    assert(flag(r, "route") == "collected" and flag(r, "places") == "8")
    assert(flag(r, "framing") == "sized" and flag(r, "hold-us") == "0")
    assert(r.record.child.mb_per_s == 2000)
end)

test("server-upload refuses other places, and a count that is not all", function()
    for _, wrong in ipairs({ "places=64", "answered=639", "framing=unsized" }) do
        local r = go("server-upload", COLLECTED, report(UPLOAD, { wrong }))
        assert(r.outcome == "failed", wrong)
    end
end)

test("server-upload turns down what a route or a version cannot do", function()
    refused("server-upload", { "--depth", "2" }, "for itself")
    refused("server-upload", { "--hold-us", "10" }, "no place to hold")
    refused("server-upload", { "--requests", "100" }, "no multiple")
    refused("server-upload", { "--protocol", "h2", "--depth", "100", "--route", "read-sync" }, "fill the window")
end)

local CONNECT = {
    "mode=churn", "closer=client", "clients=32", "places=256", "connections=5000",
    "answered=5000", "evictions=3", "survivors=0", "connect_p50_us=30.000",
    "handshake_p50_us=0.000", "request_p50_us=120.000",
}

test("server-connect passes its params and keeps the block", function()
    local r = go("server-connect", { "--connections", "5000" }, report(CONNECT))
    assert(r.outcome == "completed", r.reason)
    assert(r.calls[1].argv[1] == "server-connect")
    assert(flag(r, "mode") == "churn" and flag(r, "clients") == "32")
    assert(flag(r, "places") == "256" and flag(r, "connections") == "5000")
    assert(r.record.child.evictions == 3)
end)

test("server-connect wants every place accounted for after evictions", function()
    local params = { "--mode", "evict", "--connections", "5000" }
    local evict = { "mode=evict", "evictions=5000", "survivors=254", "spare_evictions=2" }
    for _, case in ipairs({
        { "server_events=0", "completed" },
        { "spare_evictions=", "failed" },
        { "survivors=255", "failed" },
    }) do
        local r = go("server-connect", params, report(CONNECT, evict, { case[1] }))
        assert(r.outcome == case[2], case[1] .. ": " .. tostring(r.reason))
    end
end)

test("server-connect has a queue only with fewer places than clients", function()
    refused("server-connect", { "--mode", "queue" }, "none of --clients")
    refused("server-connect", { "--places", "63" }, "twice --clients")
    refused("server-connect", { "--connections", "31" }, "one for each")
    refused("server-connect", { "--closer", "server", "--protocol", "h2" }, "HTTP/1.1")
    refused("server-connect", { "--closer", "server", "--mode", "evict" }, "nobody closes")
    refused("server-connect", { "--closer", "leaver", "--mode", "evict" }, "nobody closes")
    local r = go("server-connect",
        { "--mode", "queue", "--places", "16", "--connections", "5000" },
        report(CONNECT, { "mode=queue", "places=16", "wait_us=1000", "most_placed=16" }))
    assert(r.outcome == "completed", r.reason)
end)

local BODIES = {
    "protocol=h2", "route=collected", "connections=4", "depth=100", "size=262144",
    "places=4", "queue=8", "settle_ms=3000", "bodies=400", "answered=12",
    "refused_503=388", "late_408=0", "held_heads=400", "held_complete=400", "held_sent_kib=102000",
    "held_connection_credit_kib=99000", "held_stream_credit_kib=0",
    "held_answered=0", "held_refused_503=0", "rss_held_kib=112000",
    "held_kib_per_body=252.500", "snapshot_to_release_ms=0.100", "drain_ms=20.000",
}

test("server-bodies passes its params and keeps the block", function()
    local r = go("server-bodies", {}, report(BODIES))
    assert(r.outcome == "completed", r.reason)
    assert(r.calls[1].argv[1] == "server-bodies")
    assert(flag(r, "protocol") == "h2" and flag(r, "depth") == "100")
    assert(flag(r, "queue") == "8" and flag(r, "settle-ms") == "3000")
    assert(r.record.child.held_kib_per_body == 252.5)
end)

test("server-bodies refuses uploads that came to nothing", function()
    for _, wrong in ipairs({ "answered=11", "bodies=399", "queue=9" }) do
        local r = go("server-bodies", {}, report(BODIES, { wrong }))
        assert(r.outcome == "failed", wrong)
    end
end)

test("server-bodies turns down more than a host should hold", function()
    refused("server-bodies", { "--size", "67108864" }, "come to hold")
    refused("server-bodies", { "--protocol", "h1" }, "for itself")
end)

test("a load bench fails with its instrument", function()
    for _, bench in ipairs({ "server-reply", "server-upload", "server-connect", "server-bodies" }) do
        local r = run {
            bench = bench,
            params = {},
            calls = { { exit = 1, stderr = "error: the server told of 1 events, such as Panicked\n" } },
        }
        assert(r.outcome == "failed", bench)
    end
end)

test("server-cancel requires every cancellation and retirement", function()
    for _, field in ipairs({ "none", "connections", "completed", "cancelled", "retired" }) do
        local output = "setup_ms=1\nwindow_ms=2\nteardown_ms=1\nconnections=3\ncompleted=3\ncancelled=3\nretired=3\n"
        local r = run { bench = "server-cancel", params = { "--count", "3" },
            calls = { { stderr = string.gsub(output, field .. "=3", field .. "=2") } } }
        assert(r.outcome == (field == "none" and "completed" or "failed"), tostring(r.reason))
    end
end)

test("server-cancel distinguishes the plan from observed work", function()
    local function frame(origin, unit, requested)
        return go("server-cancel", { "--count", "2" }, table.concat({
            "@straumr-v2 begin",
            "@straumr-v2 " .. origin .. " " .. unit .. " asked_count=" .. requested,
            "@straumr-v2 observed ms setup_ms=1",
            "@straumr-v2 observed ms window_ms=2",
            "@straumr-v2 observed ms teardown_ms=3",
            "@straumr-v2 observed count connections=2",
            "@straumr-v2 observed count completed=2",
            "@straumr-v2 observed count cancelled=2",
            "@straumr-v2 observed count retired=2",
            "@straumr-v2 end 8", "",
        }, "\n"))
    end
    local r = frame("asked", "count", "2")
    assert(r.outcome == "completed", r.reason)
    assert(r.record.figures.cancelled.origin == "observed")
    assert(r.record.figures.window_ms.unit == "ms")
    assert(frame("observed", "count", "2").outcome ~= "completed")
    assert(frame("asked", "bytes", "2").outcome ~= "completed")
    assert(frame("asked", "count", "3").outcome ~= "completed")
end)
