-- tls-connect: --count whole TLS 1.3 handshakes (X25519MLKEM768, a fresh
-- session each) through the constructors of TlsStream, and what the --driver
-- makes of a signing device and a certificate check that take their time.
--
-- One end is the driver, the client or the server as --side says. The other is
-- a session without a driver inside the transport, which takes in what the
-- driver flushes and answers at once. So nothing waits for a peer, and a
-- blocking handshake needs no second thread. The key exchange and the
-- signatures of both ends are in the wall, some hundred microseconds, against
-- which the driver's own part is small unless it waits. tls-handshake and
-- tls-key-exchange measure them.
--
-- --signer polled is a device without a descriptor. The driver asks it again
-- after the growing pauses of SignerPause, asynchronous ones through the one
-- timer thread of the process. descriptor gives a timer to wait on, which the
-- asynchronous drivers do on a thread of the handshake. Either computes the
-- signature here and keeps it for --wait-us, so the work is that of in-process.
--
-- --verifier blocking adds a check that sleeps for --wait-us. A blocking driver
-- sleeps with it. An asynchronous one starts a thread for each handshake at
-- present, so verifier_threads is the count. With a bounded pool it is the
-- size of the pool, and with more handshakes at once than places the wall and
-- the latencies say what waiting for a place costs. --wait-us 0 leaves only the
-- way to the thread and back, if one handshake runs at a time. With many, the
-- check and the cryptography before it run beside the four threads of the
-- runtime, so the wall can be shorter than with built-in: compare blocking with
-- blocking there.
--
-- For either, compare with the same --client-auth on both sides, since it adds a
-- certificate and its signatures to every handshake. The client is then who
-- --client-identity says, whatever --identity the server has. The default count is for
-- P-256 at both ends, and other keys make the window longer.
--
-- All workers begin at the same moment, and the latency of the first handshake
-- of each counts from there. With --concurrent equal to --count the run is a
-- single burst.
--
-- --abandoned is for checks that hang. In setup that many handshakes are begun,
-- and given up once their checks have, or after two seconds. The window then
-- runs its handshakes beside them, each with five seconds of its own. A pool
-- whose places are all taken may refuse those (refused) or leave them waiting
-- (timed_out, and not_run for the rest of that worker's). Only then is that no
-- failure of the run. stuck_at_start and stuck_at_end are the checks that hung
-- at either end of the window, stuck_refused and stuck_waiting the handshakes
-- that never came so far. threads_before, threads_at_start, threads_at_end and
-- threads_drained are the threads of the process, and drain_ms how long they
-- took to go once the checks could end. This is an observation with time
-- limits, no proof of a bound.
--
-- record.child has p50, p99 and max in microseconds of
--
--   handshake               from its start until the stream is there
--   signer_done_to_resume   from when the device was done until it was asked
--                           again
--   read_to_verify_entry    from the last read of the transport before the check
--                           until it began: decryption, the built-in check and
--                           whatever way there is to another thread
--
-- and over all completed handshakes handshake_polls (of the constructor's future), reads,
-- read_pending, writes, flushes and records of the driver's end, signatures,
-- signer_resumes (questions to the device), verifier_calls,
-- verifier_most_at_once and verifier_threads (different threads they ran on).
-- These are counts side by side: one poll can ask the device and look for input
-- as well. record.kv has the main ones for each handshake.
--
--   brokkr bench tls-connect --signer in-process,polled,descriptor
--   brokkr bench tls-connect --side client --verifier built-in,blocking --wait-us 0
--   brokkr bench tls-connect --side client --verifier blocking --concurrent 256
--   brokkr bench tls-connect --side client --verifier blocking --abandoned 64 --concurrent 16 --count 2000

local result = require("result")

local WINDOW_US = 15e6
-- Microseconds of work in a handshake in calibration, without and with the
-- certificate of the client. They only choose how many handshakes the window has.
local WORK_US = { no = 300, yes = 500 }
local MOST_WORKERS = 4

local function count_for(params)
    if params.count ~= nil then
        return tonumber(params.count)
    end
    local concurrent = tonumber(params.concurrent)
    local wait = tonumber(params["wait-us"])
    local work = WORK_US[params["client-auth"]]
    local each = work
    -- The pauses of a polled device double, so it is found done late.
    if params.signer == "polled" then each = each + wait * 2 end
    if params.signer == "descriptor" then each = each + wait + 60 end
    if params.verifier == "blocking" then each = each + wait + 60 end
    -- Whatever there are more, they share the workers.
    local rate = math.min(concurrent / each, MOST_WORKERS / work)
    return math.max(concurrent, math.floor(WINDOW_US * rate / 100) * 100)
end

function validate(params, keys)
    if keys.identity == "mldsa65" or keys["client-identity"] == "mldsa65" then
        fail("mldsa65 needs a private policy, which only tls-negotiation has")
    end
    if params["client-auth"] == "no" and keys["client-identity"] ~= "ecdsa-p256" then
        fail("--client-identity " .. keys["client-identity"] .. " needs --client-auth yes")
    end
    local auth = params["client-auth"] == "yes"
    if params.side == "client" and params.signer ~= "in-process" and not auth then
        fail("--signer " .. params.signer .. " at a client needs --client-auth yes")
    end
    if params.side == "server" and params.verifier == "blocking" and not auth then
        fail("--verifier blocking at a server needs --client-auth yes")
    end
    if params.abandoned ~= "0" and (params.driver == "blocking" or params.verifier ~= "blocking") then
        fail("--abandoned needs an asynchronous driver and --verifier blocking")
    end
    if params.count ~= nil and tonumber(params.count) < tonumber(params.concurrent) then
        fail("--count " .. params.count .. " is less than --concurrent " .. params.concurrent)
    end
end

function bench(params, keys)
    local count = count_for(params)
    local r = binary_with(result.options(nil, { deadline = 900 }), "tls-connect", {
        driver = params.driver,
        side = params.side,
        ["client-auth"] = params["client-auth"],
        signer = params.signer,
        verifier = params.verifier,
        ["wait-us"] = params["wait-us"],
        concurrent = params.concurrent,
        count = count,
        abandoned = params.abandoned,
        root = params.root.file,
        leaf = params.leaf.file,
        key = params.key.file,
        ["client-root"] = params["client-root"].file,
        ["client-leaf"] = params["client-leaf"].file,
        ["client-key"] = params["client-key"].file,
    }):ok()
    local child = result.parse(r, {
        "setup_ms", "window_ms", "teardown_ms", "driver", "side", "client_auth", "signer",
        "verifier", "wait_us", "concurrent", "handshakes", "refused", "timed_out", "not_run",
        "handshake_polls", "reads", "writes", "flushes", "records", "signatures",
        "signer_resumes", "verifier_calls", "verifier_threads", "verifier_most_at_once",
        "threads_before", "threads_at_start", "threads_at_end", "abandoned",
    }, keys)
    for name, flag in pairs({
        driver = "driver", side = "side", client_auth = "client-auth",
        signer = "signer", verifier = "verifier",
    }) do
        if child[name] ~= params[flag] then
            fail("the child ran --" .. flag .. " " .. tostring(child[name]) .. ", not " .. params[flag])
        end
    end
    local done = child.handshakes
    if params.abandoned == "0" then
        if done ~= count then
            fail("the child ran " .. tostring(done) .. " handshakes, not " .. count)
        end
        local signatures = params.signer == "in-process" and 0 or count
        if child.signatures ~= signatures or child.signer_resumes < signatures then
            fail("the device signed " .. child.signatures .. " times, not " .. signatures)
        end
        local checks = params.verifier == "blocking" and count or 0
        if child.verifier_calls ~= checks then
            fail(child.verifier_calls .. " checks were made, not " .. checks)
        end
    else
        if done + child.refused + child.timed_out + child.not_run ~= count then
            fail(count .. " handshakes are not accounted for")
        end
        if child.stuck_at_start == nil or child.stuck_at_end == nil or child.drain_ms == nil then
            fail("the child reported no abandoned checks")
        end
        if child.stuck_at_start + child.stuck_refused + child.stuck_waiting ~= tonumber(params.abandoned) then
            fail("the abandoned handshakes are not accounted for")
        end
        if child.stuck_at_start == 0 or child.stuck_at_end == 0 then
            fail("no check was stuck in the window")
        end
    end
    if done > 0 then
        local kv = record.kv or {}
        kv.us_per_handshake = child.window_ms * 1000 / done
        kv.polls_per_handshake = child.handshake_polls / done
        kv.reads_per_handshake = child.reads / done
        kv.writes_per_handshake = child.writes / done
        kv.flushes_per_handshake = child.flushes / done
        kv.resumes_per_handshake = child.signer_resumes / done
        record.kv = kv
        result.per_op(child, done)
    end
    record.child = child
end
