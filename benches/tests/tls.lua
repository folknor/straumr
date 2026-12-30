-- Contract tests for the tls benches (brokkr.d/benches-tls.toml): the argv each
-- script builds, the record it keeps, and the instrument reports it refuses.

local FIXTURES = project_root .. "/devtools/bench/fixtures/"

-- The files of a server, and of a client if `client` names one.
local function inputs(client, extra, server)
    local files = {}
    local server_dir = FIXTURES .. "tls/" .. (server or "ecdsa-p256") .. "/"
    for _, name in ipairs({ "root.der", "leaf.der", "leaf-key.p8" }) do
        files[server_dir .. name] = ""
    end
    if client then
        for _, name in ipairs({ "client-root.der", "client-leaf.der", "leaf-key.p8" }) do
            files[FIXTURES .. "tls/" .. client .. "/" .. name] = ""
        end
    end
    if extra then files[extra] = "" end
    return files
end

-- The words after `--NAME` in an argv, by NAME.
local function flags(argv)
    local t = {}
    local i = 2
    while argv[i] ~= nil do
        local name = string.match(argv[i], "^%-%-(.+)$")
        assert(name, "not a flag: " .. tostring(argv[i]))
        t[name] = argv[i + 1]
        i = i + 2
    end
    return t
end

-- A report: `defaults` with what `changes` has instead. A change to false
-- leaves the key out.
local function report(defaults, changes)
    local lines = {}
    local seen = {}
    for key, value in pairs(defaults) do
        if changes[key] ~= nil then value = changes[key] end
        seen[key] = true
        if value ~= false then lines[#lines + 1] = key .. "=" .. value end
    end
    for key, value in pairs(changes) do
        if not seen[key] and value ~= false then lines[#lines + 1] = key .. "=" .. value end
    end
    return table.concat(lines, "\n") .. "\n"
end

local function with(base, more)
    local t = {}
    for key, value in pairs(base) do t[key] = value end
    for key, value in pairs(more) do t[key] = value end
    return t
end

local PHASES = { setup_ms = "1.000", window_ms = "15000.000", teardown_ms = "0.100" }

local COUNTED = {
    window_allocations = 200, window_reallocations = 0, window_allocated_bytes = 4000,
    window_peak_bytes = 3000, window_retained_bytes = 1000,
}

-- tls-stream

-- 163840 bytes in full records from the client to the server.
local STREAM = with(PHASES, {
    driver = "blocking", transport = "memory", flow = "upload",
    suite = "TLS_AES_128_GCM_SHA256", write_bytes = 16384, read_bytes = 16384, bytes = 163840,
    writer_ms = "2.000", reader_ms = "4.000", unflushed_bytes = 0, owed_turns = 0,
    late_writes = 0, late_bytes = 0,
})
for _, name in ipairs({
    "app_writes", "app_writes_again", "app_reads", "app_reads_again", "app_flushes",
    "reads", "read_pending", "read_wire_bytes", "writes", "write_pending", "write_wire_bytes",
    "partial_writes", "flushes", "flush_pending", "records", "both_pending", "key_updates",
}) do
    STREAM["client_" .. name] = 0
    STREAM["server_" .. name] = 0
end
STREAM = with(STREAM, {
    client_app_writes = 10, client_writes = 10, client_flushes = 13, client_records = 10,
    client_write_wire_bytes = 164060, server_app_reads = 20, server_reads = 25,
    server_read_wire_bytes = 164060,
})

local function stream(params, changes)
    return run {
        bench = "tls-stream", params = params, files = inputs(),
        calls = { { stderr = report(STREAM, changes or {}) } },
    }
end

test("tls-stream passes its params and gives rates for each record and call", function()
    local r = stream({ "--bytes", "163840" })
    assert(r.outcome == "completed", r.reason)
    local call = r.calls[1]
    assert(call.argv[1] == "tls-stream" and call.measured == true, call.argv[1])
    assert(call.env == nil or call.env.STRAUMR_TEST_CPU == nil, "unexpected mask")
    assert(call.deadline == 900, tostring(call.deadline))
    local f = flags(call.argv)
    assert(f.driver == "blocking" and f.transport == "memory" and f.flow == "upload", "wrong argv")
    assert(f["write-bytes"] == "16384" and f["read-bytes"] == "16384" and f.bytes == "163840", "wrong sizes")
    assert(f.key == FIXTURES .. "tls/ecdsa-p256/leaf-key.p8", tostring(f.key))
    local kv = r.record.kv
    assert(kv.writes_per_record == 1 and kv.flushes_per_record == 1.3 and kv.reads_per_record == 2.5, "rates")
    assert(kv.ns_per_write == 200000 and kv.ns_per_read == 200000, "times")
    assert(r.record.child.window_ms == 15000, "the block is kept")
end)

test("tls-stream sizes the window in whole writes and by what the calls cost", function()
    -- The default is computed, so its value is read off the argv of a run that fails.
    local function default(params)
        local r = stream(params)
        assert(r.outcome == "failed", r.outcome)
        return tonumber(flags(r.calls[1].argv).bytes)
    end
    local full = default({})
    local tiny = default({ "--write-bytes", "1" })
    local odd = default({ "--write-bytes", "1000" })
    assert(full % 16384 == 0 and odd % 1000 == 0, "not whole writes")
    assert(tiny > 0 and full > 50 * tiny, "one-byte writes get as many bytes as full records")
    assert(default({ "--flow", "echo" }) < full, "an echo moves its bytes twice")
end)

test("tls-stream reads the sender off the flow", function()
    local r = stream({ "--bytes", "163840", "--flow", "download" }, {
        flow = "download", client_app_writes = 0, client_writes = 0, client_flushes = 0,
        client_records = 0, client_write_wire_bytes = 0, server_app_reads = 0, server_reads = 0,
        server_read_wire_bytes = 0, server_app_writes = 10, server_writes = 20, server_flushes = 10,
        server_records = 10, server_write_wire_bytes = 164060, client_app_reads = 10,
        client_reads = 30, client_read_wire_bytes = 164060,
    })
    assert(r.outcome == "completed", r.reason)
    assert(r.record.kv.writes_per_record == 2 and r.record.kv.reads_per_record == 3, "rates")
end)

test("tls-stream refuses combinations that do not exist", function()
    for _, params in ipairs({
        { "--flow", "duplex" },
        { "--flow", "duplex", "--driver", "futures-io" },
        { "--flow", "duplex", "--driver", "tokio-io", "--transport", "choppy" },
        { "--write-bytes", "1000", "--bytes", "1001" },
    }) do
        local r = run { bench = "tls-stream", params = params, files = inputs() }
        assert(r.stage == "validate" and r.outcome == "refused", r.stage .. " " .. r.outcome)
    end
end)

test("tls-stream fails a child that did other or less work", function()
    for _, changes in ipairs({
        { driver = "tokio-io" },
        { transport = "tcp" },
        { flow = "echo" },
        { suite = "TLS_AES_256_GCM_SHA384" },
        { bytes = 16384 },
        { client_app_writes = 9 },
        { client_records = 9 },
        { client_write_wire_bytes = 163840 },
        { server_app_reads = 9 },
        { server_read_wire_bytes = 164061 },
        { writer_ms = false },
        { server_flush_pending = false },
    }) do
        local r = stream({ "--bytes", "163840" }, changes)
        assert(r.outcome == "failed", r.outcome)
    end
end)

test("tls-stream counts allocations for each record, and fails if nothing counted", function()
    local params = { "--bytes", "163840", "--build", "allocations" }
    local r = stream(params, COUNTED)
    assert(r.outcome == "completed", r.reason)
    assert(r.record.kv.allocations_per_op == 20, tostring(r.record.kv.allocations_per_op))
    assert(stream(params).outcome == "failed", "nothing counted")
end)

-- tls-connect

local CONNECT = with(PHASES, {
    driver = "tokio-io", side = "server", client_auth = "no", signer = "in-process",
    verifier = "built-in", wait_us = 1000, concurrent = 1, handshakes = 100, refused = 0,
    timed_out = 0, not_run = 0, handshake_polls = 100, reads = 200, writes = 200, flushes = 200,
    records = 600, signatures = 0, signer_resumes = 0, verifier_calls = 0, verifier_threads = 0,
    verifier_most_at_once = 0, threads_before = 2, threads_at_start = 2, threads_at_end = 2,
    abandoned = 0,
})

local function connect(params, changes)
    return run {
        bench = "tls-connect", params = params, files = inputs("ecdsa-p256"),
        calls = { { stderr = report(CONNECT, changes or {}) } },
    }
end

test("tls-connect passes its params and both identities", function()
    local r = connect({
        "--driver", "futures-io", "--side", "client", "--client-auth", "yes", "--signer", "polled",
        "--verifier", "blocking", "--wait-us", "50", "--concurrent", "8", "--count", "100",
    }, {
        driver = "futures-io", side = "client", client_auth = "yes", signer = "polled",
        verifier = "blocking", signatures = 100, signer_resumes = 250, verifier_calls = 100,
        verifier_threads = 100, verifier_most_at_once = 8,
    })
    assert(r.outcome == "completed", r.reason)
    local call = r.calls[1]
    assert(call.argv[1] == "tls-connect" and call.measured == true, call.argv[1])
    local f = flags(call.argv)
    assert(f.driver == "futures-io" and f.side == "client" and f["client-auth"] == "yes", "wrong argv")
    assert(f.signer == "polled" and f.verifier == "blocking" and f["wait-us"] == "50", "wrong argv")
    assert(f.concurrent == "8" and f.count == "100" and f.abandoned == "0", "wrong argv")
    assert(f.leaf == FIXTURES .. "tls/ecdsa-p256/leaf.der", tostring(f.leaf))
    assert(f["client-leaf"] == FIXTURES .. "tls/ecdsa-p256/client-leaf.der", tostring(f["client-leaf"]))
    assert(r.record.kv.resumes_per_handshake == 2.5, tostring(r.record.kv.resumes_per_handshake))
    assert(r.record.kv.us_per_handshake == 150000, tostring(r.record.kv.us_per_handshake))
end)

test("tls-connect has as many handshakes as fit its window", function()
    local function default(params)
        local r = connect(params, { handshakes = 1 })
        assert(r.outcome == "failed", r.outcome)
        return tonumber(flags(r.calls[1].argv).count)
    end
    local alone = default({})
    assert(alone > 1000, tostring(alone))
    assert(default({ "--signer", "polled" }) < alone, "waiting takes no time")
    local many = default({ "--concurrent", "1024" })
    assert(many > alone and many >= 1024, tostring(many))
end)

test("tls-connect refuses waits that nobody would make", function()
    for _, params in ipairs({
        { "--side", "client", "--signer", "polled" },
        { "--side", "server", "--verifier", "blocking" },
        { "--abandoned", "1" },
        { "--abandoned", "1", "--side", "client", "--verifier", "blocking", "--driver", "blocking" },
        { "--concurrent", "8", "--count", "7" },
    }) do
        local r = run { bench = "tls-connect", params = params, files = inputs("ecdsa-p256") }
        assert(r.stage == "validate" and r.outcome == "refused", r.stage .. " " .. r.outcome)
    end
end)

test("tls-connect fails missing handshakes, signatures and checks", function()
    local plain = { "--count", "100" }
    for _, changes in ipairs({
        { handshakes = 99, refused = 1 },
        { side = "client" },
        { signatures = 100, signer_resumes = 100 },
        { verifier_calls = 100 },
    }) do
        assert(connect(plain, changes).outcome == "failed", "accepted")
    end
    local device = { "--count", "100", "--signer", "descriptor" }
    assert(connect(device, { signer = "descriptor", signatures = 99, signer_resumes = 200 }).outcome == "failed",
        "a signature is missing")
    local check = { "--count", "100", "--side", "client", "--verifier", "blocking" }
    assert(connect(check, { side = "client", verifier = "blocking" }).outcome == "failed", "no checks")
end)

test("tls-connect accounts for handshakes beside stuck checks", function()
    local params = {
        "--count", "100", "--side", "client", "--verifier", "blocking", "--abandoned", "64",
    }
    local stuck = {
        side = "client", verifier = "blocking", abandoned = 64, handshakes = 90, refused = 7,
        timed_out = 1, not_run = 2, verifier_calls = 90, stuck_at_start = 60, stuck_refused = 3,
        stuck_waiting = 1, stuck_at_end = 60, stuck_late = 0, drain_ms = "3.000",
    }
    local r = connect(params, stuck)
    assert(r.outcome == "completed", r.reason)
    for _, changes in ipairs({
        { not_run = 1 }, { stuck_waiting = 0 }, { drain_ms = false },
        { stuck_at_start = 0, stuck_refused = 63 }, { stuck_at_end = 0 },
    }) do
        assert(connect(params, with(stuck, changes)).outcome == "failed", "accepted")
    end
end)

test("the client of tls-connect and tls-idle has an identity of its own", function()
    for _, bench in ipairs({ "tls-connect", "tls-idle" }) do
        local r = run {
            bench = bench,
            params = { "--client-auth", "yes", "--client-identity", "rsa3072" },
            files = inputs("rsa3072"),
            calls = { { stderr = "" } },
        }
        local f = flags(r.calls[1].argv)
        assert(f.key == FIXTURES .. "tls/ecdsa-p256/leaf-key.p8", tostring(f.key))
        for name, file in pairs({
            ["client-root"] = "client-root.der", ["client-leaf"] = "client-leaf.der",
            ["client-key"] = "leaf-key.p8",
        }) do
            assert(f[name] == FIXTURES .. "tls/rsa3072/" .. file, tostring(f[name]))
        end
        local idle = run {
            bench = bench, params = { "--client-identity", "rsa3072" }, files = inputs("rsa3072"),
        }
        assert(idle.stage == "validate" and idle.outcome == "refused", "a client that is not asked")
        local private = run {
            bench = bench, params = { "--client-auth", "yes", "--client-identity", "mldsa65" },
            files = inputs("mldsa65"),
        }
        assert(private.stage == "validate" and private.outcome == "refused", "a private client")
    end
    for _, bench in ipairs({ "tls-stream", "tls-connect", "tls-idle" }) do
        local r = run {
            bench = bench, params = { "--identity", "mldsa65" },
            files = inputs(bench ~= "tls-stream" and "ecdsa-p256" or nil, nil, "mldsa65"),
        }
        assert(r.stage == "validate" and r.outcome == "refused", bench .. " " .. r.stage)
    end
end)

-- tls-idle

local IDLE = with(PHASES, {
    side = "server", protocol = "tls13", client_auth = "no", history = "none", driver = "blocking",
    connections = 4000, live_connections = 4000, quiet_s = 5, quiet_cpu_ticks = 0, threads = 1,
    reads_pending = 0, wakers_retained = 0, wakes = 0, received_chain_bytes = 0,
    sent_chain_bytes = 365, stream_bytes = 700, slot_bytes = 700, rss_before_kib = 10000,
    rss_half_kib = 18000, rss_all_kib = 26000, rss_quiet_kib = 26000, rss_dropped_kib = 12000,
    anon_before_kib = 6000, anon_all_kib = 22000,
})

local function idle(params, changes, extra)
    return run {
        bench = "tls-idle", params = params, files = inputs("ecdsa-p256", extra),
        calls = { { stderr = report(IDLE, changes or {}) } },
    }
end

test("tls-idle passes its params and gives resident bytes for each connection", function()
    local r = idle({})
    assert(r.outcome == "completed", r.reason)
    local call = r.calls[1]
    assert(call.argv[1] == "tls-idle" and call.deadline == 605, call.argv[1])
    local f = flags(call.argv)
    assert(f.side == "server" and f.protocol == "tls13" and f["client-auth"] == "no", "wrong argv")
    assert(f.history == "none" and f.driver == "blocking" and f.connections == "4000" and f.seconds == "5",
        "wrong argv")
    assert(f.extra == nil, "extra certificates that nobody asked for")
    local kv = r.record.kv
    assert(kv.rss_bytes_per_connection == 4096 and kv.rss_slope_bytes == 4096, "rates")
    assert(kv.inline_bytes_per_connection == 700 and kv.heap_bytes_per_connection == nil, "rates")
end)

test("tls-idle gives heap bytes in the allocations build and binds the extra chain", function()
    local extra = FIXTURES .. "pki/chain-linear-8-rsa/chain.der"
    local r = idle({ "--build", "allocations", "--extra", "rsa-9" },
        with(COUNTED, { window_retained_bytes = 40000000 }), extra)
    assert(r.outcome == "completed", r.reason)
    assert(flags(r.calls[1].argv).extra == extra, "wrong argv")
    assert(r.record.kv.heap_bytes_per_connection == 10000, "heap")
    assert(r.record.kv.held_bytes_per_connection == 10700, "heap and inline")
    assert(r.record.kv.rss_bytes_per_connection == nil, "the counting build has no resident figure")
end)

test("tls-idle fails connections that died, did not wait or saw other certificates", function()
    for _, case in ipairs({
        { {}, { live_connections = 3999 } },
        { {}, { connections = 100, live_connections = 100 } },
        { {}, { protocol = "tls12" } },
        { {}, { received_chain_bytes = 365 } },
        { { "--driver", "tokio-io" }, { driver = "tokio-io" } },
        { { "--side", "client" }, { side = "client" } },
    }) do
        assert(idle(case[1], case[2]).outcome == "failed", "accepted")
    end
    local waits = idle({ "--driver", "tokio-io" }, { driver = "tokio-io", reads_pending = 4000 })
    assert(waits.outcome == "completed", waits.reason)
    local unread = idle({ "--driver", "tokio-io", "--history", "unread" }, { driver = "tokio-io", history = "unread" })
    assert(unread.outcome == "completed", unread.reason)
end)
