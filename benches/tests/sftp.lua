-- Contract tests for the sftp benches: the argv each arm builds, which
-- params each refuses, the preflight's probes, and what a run records.

local function flag(argv, name)
    for i, word in ipairs(argv) do
        if word == name then return argv[i + 1] end
    end
    return nil
end

local function contains(argv, word)
    for _, w in ipairs(argv) do
        if w == word then return true end
    end
    return false
end

local function has(argv, name)
    return flag(argv, name) ~= nil
end

local DECODER_BLOCK = "setup_ms=1.000\nwindow_ms=50000.000\nteardown_ms=1.000\n"
    .. "arm=decoder\nfeed=65536\nbytes=1000000\nmessages=100\nfeeds=16\n"
    .. "planned_bodies_in_place=60\nplanned_bytes_in_place=600000\n"
    .. "planned_bodies_joined=40\nplanned_bytes_joined=399600\n"

test("the decoder arm defaults to straddled 32 KiB replies in 64 KiB feeds", function()
    local r = run {
        bench = "sftp-decode",
        params = {},
        calls = { { stderr = DECODER_BLOCK } },
    }
    assert(r.outcome == "completed", r.reason)
    local argv = r.calls[1].argv
    assert(contains(argv, "sftp-decode"))
    assert(flag(argv, "--arm") == "decoder")
    assert(flag(argv, "--feed") == "65536")
    assert(flag(argv, "--packet") == "chunk")
    assert(flag(argv, "--offset") == "straddle")
    assert(flag(argv, "--bytes") == "2748779069440", flag(argv, "--bytes"))
    assert(r.calls[1].measured == true)
    assert(r.record.child.planned_bodies_joined == 40)
    assert(r.record.child.window_ms == 50000)
end)

test("the decoder arm passes the layout it is given", function()
    local r = run {
        bench = "sftp-decode",
        params = { "--offset", "aligned", "--packet", "mix", "--feed", "4096", "--gib", "2" },
        calls = { { stderr = DECODER_BLOCK } },
    }
    assert(r.outcome == "completed", r.reason)
    local argv = r.calls[1].argv
    assert(flag(argv, "--offset") == "aligned")
    assert(flag(argv, "--packet") == "mix")
    assert(flag(argv, "--feed") == "4096")
    assert(flag(argv, "--bytes") == "2147483648", flag(argv, "--bytes"))
end)

test("the session arm reads as the driver does", function()
    local r = run {
        bench = "sftp-decode",
        params = { "--arm", "session" },
        calls = { { stderr = "setup_ms=1\nwindow_ms=40000\nteardown_ms=1\narm=session\nbytes=51539607552\n" } },
    }
    assert(r.outcome == "completed", r.reason)
    local argv = r.calls[1].argv
    assert(flag(argv, "--arm") == "session")
    assert(flag(argv, "--bytes") == "549755813888", flag(argv, "--bytes"))
    assert(not has(argv, "--feed") and not has(argv, "--packet") and not has(argv, "--offset"))
end)

test("decoder-only params are refused with the session arm", function()
    local r = run {
        bench = "sftp-decode",
        params = { "--arm", "session", "--offset", "aligned" },
    }
    assert(r.stage == "validate", r.stage)
    assert(r.outcome == "refused", r.outcome)
    assert(string.find(r.reason, "decoder arm"), r.reason)
end)

test("a result block without the plan fails the decoder arm", function()
    local r = run {
        bench = "sftp-decode",
        params = {},
        calls = { { stderr = "setup_ms=1\nwindow_ms=5\nteardown_ms=1\nbytes=10\nmessages=1\nfeeds=1\n" } },
    }
    assert(r.outcome == "failed", r.outcome)
    assert(string.find(r.reason, "planned_"), r.reason)
end)

test("a plan that misses a message or a byte fails the decoder arm", function()
    for from, to in pairs({
        ["planned_bodies_joined=40"] = "planned_bodies_joined=39",
        ["planned_bytes_joined=399600"] = "planned_bytes_joined=399599",
    }) do
        local block, found = string.gsub(DECODER_BLOCK, from, to)
        assert(found == 1, from)
        local r = run { bench = "sftp-decode", params = {}, calls = { { stderr = block } } }
        assert(r.outcome == "failed", r.outcome)
        assert(string.find(r.reason, "the plan does not count"), r.reason)
    end
end)

local IDLE_BLOCK = "setup_ms=10\nwindow_ms=60000\nteardown_ms=10\ncase=idle\nsessions=16\n"
    .. "observation_s=60.000\nlive_sessions=16\nstderr_threads=16\n"

test("the idle case observes sixteen sessions for a minute", function()
    local r = run {
        bench = "sftp-idle",
        params = {},
        calls = { { stderr = IDLE_BLOCK } },
    }
    assert(r.outcome == "completed", r.reason)
    -- Unset, the instrument finds sftp-server itself: no probe, no flag.
    assert(#r.preflight_calls == 0, #r.preflight_calls)
    local argv = r.calls[1].argv
    assert(contains(argv, "sftp-idle"))
    assert(flag(argv, "--case") == "idle")
    assert(flag(argv, "--sessions") == "16")
    assert(flag(argv, "--seconds") == "60")
    assert(not has(argv, "--sftp-server"))
    assert(not has(argv, "--hold"))
    assert(r.record.child.stderr_threads == 16)
end)

test("idle rejects missing stderr workers", function()
    local block = string.gsub(IDLE_BLOCK, "stderr_threads=16", "stderr_threads=0")
    local r = run {
        bench = "sftp-idle",
        params = {},
        calls = { { stderr = block } },
    }
    assert(r.outcome == "failed", r.outcome)
end)

test("a missing sftp-server refuses the run before the build", function()
    local r = run {
        bench = "sftp-idle",
        params = { "--sftp_server", "/nonexistent/sftp-server" },
        preflight_calls = { { start_error = { operation = "resolve", message = "no such file" } } },
    }
    assert(r.stage == "preflight", r.stage)
    assert(r.outcome == "refused", r.outcome)
    assert(string.find(r.reason, "sftp%-server cannot run"), r.reason)
end)

test("a session that ended during the window fails the idle case", function()
    local block = string.gsub(IDLE_BLOCK, "live_sessions=16", "live_sessions=15")
    local r = run {
        bench = "sftp-idle",
        params = {},
        calls = { { stderr = block } },
    }
    assert(r.outcome == "failed", r.outcome)
end)

test("stop-to-join probes its shell and passes the hold", function()
    local r = run {
        bench = "sftp-idle",
        params = { "--case", "stop-to-join", "--sessions", "4" },
        preflight_calls = { { exit = 0 } },
        calls = { { stderr = "setup_ms=10\nwindow_ms=12\nteardown_ms=10\ncase=stop-to-join\nsessions=4\n"
            .. "stderr_threads=4\nhold_s=20\nclose_ms=11\nworkers_gone_ms=12\nstderr_threads_left=0\nholders_alive=4\n" } },
    }
    assert(r.outcome == "completed", r.reason)
    assert(#r.preflight_calls == 1, #r.preflight_calls)
    assert(string.find(r.preflight_calls[1].program, "sh$"), r.preflight_calls[1].program)
    local argv = r.calls[1].argv
    assert(flag(argv, "--case") == "stop-to-join")
    assert(flag(argv, "--hold") == "20")
    assert(flag(argv, "--sessions") == "4")
    assert(not has(argv, "--seconds"))
    assert(r.record.child.workers_gone_ms == 12)
end)

test("the idle case refuses --hold and stop-to-join refuses --seconds", function()
    local idle = run { bench = "sftp-idle", params = { "--hold", "5" } }
    assert(idle.stage == "validate" and idle.outcome == "refused", idle.outcome)
    local stop = run { bench = "sftp-idle", params = { "--case", "stop-to-join", "--seconds", "5" } }
    assert(stop.stage == "validate" and stop.outcome == "refused", stop.outcome)
end)

test("the idle bench runs the Tokio driver and reads its own evidence", function()
    local block = "setup_ms=10\nwindow_ms=60000\nteardown_ms=10\ndriver=tokio-current\ncase=idle\nsessions=16\n"
        .. "observation_s=60.000\nlive_sessions=16\nstderr_tasks=16\n"
    local r = run { bench = "sftp-idle", params = { "--driver", "tokio-current" }, calls = { { stderr = block } } }
    assert(r.outcome == "completed", r.reason)
    assert(flag(r.calls[1].argv, "--driver") == "tokio-current")
    -- The blocking driver's evidence does not do.
    block = string.gsub(block, "stderr_tasks", "stderr_threads")
    r = run { bench = "sftp-idle", params = { "--driver", "tokio-current" }, calls = { { stderr = block } } }
    assert(r.outcome == "failed", r.outcome)
    r = run { bench = "sftp-idle", params = {}, calls = { { stderr = IDLE_BLOCK } } }
    assert(flag(r.calls[1].argv, "--driver") == "blocking")
end)

-- A result block of `lines` with the entries of `changes` in place of theirs.
local function block(lines, changes)
    local out = "setup_ms=1.000\nwindow_ms=1000.000\nteardown_ms=1.000\n"
    for _, line in ipairs(lines) do
        local key, value = line[1], line[2]
        if changes ~= nil and changes[key] ~= nil then value = changes[key] end
        out = out .. key .. "=" .. value .. "\n"
    end
    return out
end

local function refused(bench, params, why)
    local r = run { bench = bench, params = params }
    assert(r.stage == "validate" and r.outcome == "refused", r.stage .. " " .. r.outcome)
    assert(string.find(r.reason, why, 1, true), r.reason)
end

-- Each of `changes` alone fails a run that completes without it.
local function each_fails(bench, params, lines, changes)
    local r = run { bench = bench, params = params, calls = { { stderr = block(lines) } } }
    assert(r.outcome == "completed", r.reason)
    for key, value in pairs(changes) do
        r = run { bench = bench, params = params, calls = { { stderr = block(lines, { [key] = value }) } } }
        assert(r.outcome == "failed", key .. " " .. r.outcome)
    end
    return run { bench = bench, params = params, calls = { { stderr = block(lines) } } }
end

test("what the sftp benches share is refused alike", function()
    for bench, amount in pairs({
        ["sftp-transfer"] = "gib", ["sftp-files"] = "files", ["sftp-ops"] = "count",
        ["sftp-list"] = "lists", ["sftp-release"] = "batches",
    }) do
        refused(bench, { "--driver", "tokio-current", "--clock", "tokio" }, "blocking driver")
        refused(bench, { "--transport", "process", "--rtt", "5" }, "io transport")
        refused(bench, { "--transport", "io", "--rtt", "5" }, "--" .. amount)
        refused(bench, { "--transport", "io", "--sftp_server", "/x" }, "process transport")
        local r = run {
            bench = bench,
            params = { "--transport", "process", "--sftp_server", "/nonexistent/sftp-server" },
            preflight_calls = { { start_error = { operation = "resolve", message = "no such file" } } },
        }
        assert(r.stage == "preflight" and r.outcome == "refused", r.outcome)
    end
end)

local BULK = {
    { "bytes", "137438953472" }, { "files", "2048" }, { "read_chunk", "32768" },
    { "write_chunk", "32768" }, { "window", "64" }, { "server_largest_data", "32768" },
    { "server_peak_data_requests", "64" },
}

test("sftp-transfer uploads 128 GiB from memory, and checks the session's settings", function()
    local r = each_fails("sftp-transfer", {}, BULK, {
        bytes = "1", read_chunk = "1024", write_chunk = "1024", window = "1",
        server_largest_data = "1024", server_peak_data_requests = "65",
    })
    local argv = r.calls[1].argv
    assert(contains(argv, "sftp-transfer"))
    for name, value in pairs({
        ["--direction"] = "upload", ["--driver"] = "blocking", ["--transport"] = "io",
        ["--chunk"] = "32768", ["--window"] = "64", ["--publish"] = "plain",
        ["--local"] = "memory", ["--target"] = "none", ["--size"] = "67108864",
        ["--files"] = "2048", ["--names"] = "1", ["--clock"] = "own", ["--rtt-ms"] = "0",
    }) do
        assert(flag(argv, name) == value, name .. " " .. tostring(flag(argv, name)))
    end
    assert(r.calls[1].measured == true)
    assert(r.record.child.mib_per_s == 131072, r.record.child.mib_per_s)
end)

test("a target is there only where a transfer writes a file", function()
    refused("sftp-transfer", { "--target", "new" }, "--target")
    refused("sftp-transfer", { "--direction", "download", "--transport", "process", "--target", "new" }, "--target")
    refused("sftp-transfer", { "--direction", "download", "--publish", "atomic" }, "--publish")
    refused("sftp-transfer", { "--local", "file", "--publish", "atomic" }, "--publish")
    refused("sftp-transfer", { "--gib", "1", "--file_mib", "1000" }, "--gib")
    for _, case in ipairs({
        { { "--transport", "process" }, "new" },
        { { "--transport", "process", "--target", "existing" }, "existing" },
        { { "--direction", "download", "--local", "file" }, "new" },
        { { "--direction", "download", "--transport", "process" }, "none" },
    }) do
        local r = run { bench = "sftp-transfer", params = case[1], calls = { { stderr = block(BULK) } } }
        assert(r.outcome == "completed", r.reason)
        assert(flag(r.calls[1].argv, "--target") == case[2], flag(r.calls[1].argv, "--target"))
    end
end)

test("sftp-files moves files of 4 KiB with their paths, under 256 names", function()
    local r = each_fails("sftp-files", { "--files", "1000" }, {
        { "bytes", "4096000" }, { "files", "1000" }, { "read_chunk", "32768" },
        { "write_chunk", "32768" }, { "window", "64" },
    }, { bytes = "1", files = "999", window = "1" })
    local argv = r.calls[1].argv
    assert(contains(argv, "sftp-files"))
    assert(flag(argv, "--transport") == "process" and flag(argv, "--local") == "file")
    assert(flag(argv, "--size") == "4096" and flag(argv, "--names") == "256")
    assert(flag(argv, "--target") == "new")
    assert(r.record.child.us_per_file == 1000, r.record.child.us_per_file)
    refused("sftp-files", { "--publish", "atomic" }, "--publish")
end)

test("sftp-ops counts its calls, and the timers of a clock that is given", function()
    local lines = { { "op", "stat" }, { "count", "1000" }, { "timers_armed", "1000" } }
    local r = each_fails("sftp-ops", { "--count", "1000", "--clock", "tokio" }, lines,
        { op = "chmod", count = "1", timers_armed = "0" })
    assert(flag(r.calls[1].argv, "--clock") == "tokio")
    assert(r.record.child.us_per_op == 1000, r.record.child.us_per_op)
end)

test("sftp-list checks the pages of the io server", function()
    local r = each_fails("sftp-list", { "--entries", "250", "--lists", "10" }, {
        { "entries", "250" }, { "lists", "10" }, { "server_listing_pages", "40" },
    }, { entries = "249", lists = "9", server_listing_pages = "10" })
    assert(r.record.child.ns_per_entry == 400000, r.record.child.ns_per_entry)
end)

test("sftp-release tells listed closes from those that nobody hears of", function()
    local lines = {
        { "how", "drop" }, { "files", "640" }, { "listed_closes", "0" }, { "listed_other", "0" },
        { "listed_forgotten", "0" }, { "refused_close", "lost" },
    }
    local params = { "--how", "drop", "--batches", "10" }
    local r = each_fails("sftp-release", params, lines, { how = "close", files = "1", listed_other = "1" })
    assert(r.record.child.refused_close == "lost")
    assert(flag(r.calls[1].argv, "--held") == "64")
    -- Listed closes are another behaviour, not a failure.
    r = run { bench = "sftp-release", params = params, calls = { {
        stderr = block(lines, { listed_closes = "640", refused_close = "reported" }),
    } } }
    assert(r.outcome == "completed", r.reason)
    r = run { bench = "sftp-release", params = { "--how", "close", "--batches", "10" }, calls = { {
        stderr = block(lines, { how = "close", listed_closes = "640" }),
    } } }
    assert(r.outcome == "failed", r.outcome)
end)

test("sftp-session keeps the sessions beside to the end", function()
    local r = each_fails("sftp-session", { "--sessions", "64", "--concurrency", "8", "--beside", "4" }, {
        { "sessions_done", "64" }, { "peak_sessions", "8" }, { "beside", "4" }, { "beside_after", "4" },
        { "open_ms_mean", "1" }, { "close_ms_mean", "1" },
    }, { sessions_done = "63", peak_sessions = "1", beside = "0", beside_after = "3" })
    local argv = r.calls[1].argv
    assert(flag(argv, "--beside") == "4" and flag(argv, "--beside-as") == "closing")
    assert(r.record.child.ms_per_session == 15.625)
    refused("sftp-session", { "--transport", "io", "--beside", "4" }, "process transport")
    refused("sftp-session", { "--beside_as", "idle" }, "--beside_as")
    refused("sftp-session", { "--sessions", "65", "--concurrency", "8" }, "multiple")
end)

test("sftp-close fails if a close did not run out of time", function()
    local lines = {
        { "sessions", "16" }, { "shutdown_timeout_ms", "5000.000" }, { "close_ms_min", "5001" },
        { "close_ms_max", "5002" }, { "last_close_began_ms", "1" }, { "inputs_ended", "16" },
        { "processes_left", "0" },
    }
    local function go(changes)
        return run {
            bench = "sftp-close", params = {}, preflight_calls = { { exit = 0 } },
            calls = { { stderr = block(lines, changes) } },
        }
    end
    local r = go()
    assert(r.outcome == "completed", r.reason)
    assert(flag(r.calls[1].argv, "--sessions") == "16")
    -- Whatever the default is in a revision.
    r = go({ shutdown_timeout_ms = "60000", close_ms_min = "60001", close_ms_max = "60002" })
    assert(r.outcome == "completed", r.reason)
    for key, value in pairs({ close_ms_min = "12", inputs_ended = "15", processes_left = "1", sessions = "15" }) do
        r = go({ [key] = value })
        assert(r.outcome == "failed", key)
    end
end)
