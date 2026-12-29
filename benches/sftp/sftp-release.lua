-- sftp-release: files opened for writing and let go of, over one SFTP session.
-- A batch opens --held files one after another. Then --how close closes them
-- with close_file, one round trip each, and --how drop drops them, which
-- leaves the closes to the next call. That is a stat in both, inside the
-- window.
--
-- A session that sends the closes of dropped files together saves nearly all
-- of their round trips, and one that asks for them one by one saves none. So
-- drop against close at --held 64 shows which it does, most clearly with
-- --rtt, where server_peak_closes is the most that were unanswered at once. At
-- --held 1 there is nothing to save.
--
-- What take_dropped_changes says after each batch is added up: listed_closes
-- are closes of dropped files that the session accounts for, listed_forgotten
-- those it no longer has room for. Zero for both means that nobody hears of
-- them. refused_close is one more session after the window, over an io server
-- that refuses to close a dropped file: lost if close returns success, reported
-- if its error has that file and the refusal. Revisions that differ in it did
-- not do the same work, which can be what a difference in time is for.
--
-- The result is the child's wall; record.child.window_ms is the batches alone,
-- and us_per_file the time to open one file and let go of it. The io server
-- has to count one open and one close for each file.
--
--   brokkr bench sftp-release --how drop,close --held 1,64
--   brokkr bench sftp-release --how drop,close --rtt 5 --batches 20
--   brokkr bench --rounds 6 --commit A --commit B sftp-release --how drop

local result = require("result")

function validate(params)
    if params.clock == "tokio" and params.driver == "tokio" then
        fail("--clock tokio is for the blocking driver; the Tokio one keeps that time anyway")
    end
    if params.transport ~= "process" and params.sftp_server ~= nil then
        fail("--sftp_server is for the process transport")
    end
    if params.rtt ~= nil and params.transport ~= "io" then
        fail("--rtt is for the io transport")
    end
    if params.rtt ~= nil and params.batches == nil then
        fail("with --rtt nearly all the time is waiting: give --batches")
    end
end

function preflight(params)
    if params.sftp_server ~= nil then
        local r = binary_with({ program = params.sftp_server, deadline = 10 }, "-h")
        if r.start_error then
            fail("sftp-server cannot run at " .. params.sftp_server .. ": " .. r.start_error)
        end
    end
end

function bench(params, keys)
    local batches = params.batches or "40000"
    local r = binary_with(result.options(), "sftp-release", {
        scratch = scratch("sftp"),
        how = params.how,
        driver = params.driver,
        transport = params.transport,
        ["sftp-server"] = params.sftp_server,
        clock = params.clock,
        ["rtt-ms"] = params.rtt or "0",
        held = params.held,
        batches = batches,
    }):ok()
    local child = result.parse(r, { "window_ms", "how", "files", "listed_closes",
        "listed_other", "listed_forgotten", "refused_close" }, keys)
    if child.how ~= params.how or child.files ~= tonumber(params.held) * tonumber(batches) then
        fail("the child let go of " .. child.files .. " files by " .. child.how)
    end
    if child.listed_other ~= 0 then
        fail("changes were listed that are no closes, or closes that failed")
    end
    if params.how == "close" and child.listed_closes ~= 0 then
        fail("closes whose result the caller had were listed as dropped")
    end
    child.us_per_file = child.window_ms * 1000 / child.files
    record.child = child
    result.per_op(child, child.files)
end
