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
