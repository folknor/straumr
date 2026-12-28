-- http-cancel: --requests exchanges that end before their answer does, by
-- --callers at once on one client, each followed by --complete whole ones. The
-- result is the measured child's wall, and p50_us and p99_us are of the ended
-- exchanges alone.
--
--   head    the caller drops the answer when it has the head. The body never
--           ends, so the client resets the stream (HTTP/2) or gives up the
--           connection (HTTP/1.1, one dial each)
--   early   the caller drops the request, once the origin has it and before any
--           answer. In rounds of all callers, so the run fails if a connection is
--           lost: a round never fills up without the requests that went with it.
--           With more than 10 --late, what a request pays for, a --lag of 256 or
--           more can come to that. Tokio only
--   reset   the origin resets the stream behind --size bytes of body
--   fault   the origin sends a byte more than its content-length. The client
--           resets the stream and charges the peer's reset budget: 200 in a
--           row, and 4 more for each whole answer. With one too many the
--           client asks for nothing more on the connection, and closes it once
--           the other exchanges on it are over
--
-- What lies on the wire when the client resets a stream arrives afterwards. The
-- client keeps a record of its last 256 resets for that and searches it for
-- every such frame. --late sends that many DATA frames on each stream after its
-- reset was read, --lag only after so many further ones on the connection. With
-- 256 or more the record is gone and each frame costs control budget, 1000 in a
-- row with 10 more for each request and each DATA frame that is not late. peer_late_old counts the
-- frames that were sent that late, peer_late_pending those never sent. A frame
-- not counted as old may have been so by the time the client read it.
--
-- Look at window_dials, which counts the connections that a budget has ended or
-- kept from going on, and at exchanges_lost, what ended in another way than meant
-- because of it. peer_goaways_error counts the connections that the client ended
-- with an error in its GOAWAY, which the reset budget is not. To compare the budgets
-- take --callers 1, where the whole exchange of --complete 1 is on the connection of
-- the fault before it.
--
-- Without --requests there are 500000 of them, or 25000 over HTTP/1.1, which is also
-- the most there: the client can open some 28000 connections a second to one port and
-- no more.
--
-- The checks: all exchanges were made; the origin read a reset for each one that
-- the client had to end; without late frames and faults no connection was lost, and
-- over HTTP/1.1 no exchange;
-- and the client answered one more whole exchange after all.
--
--   brokkr bench http-cancel --late 0,16
--   brokkr bench http-cancel --late 40 --lag 0,300 --requests 100000
--   brokkr bench http-cancel --end fault --callers 1 --complete 0,1 --requests 100000
--   brokkr bench http-cancel --end early --driver tokio
--   brokkr bench http-cancel --end early --driver tokio --late 10 --lag 0,300

local result = require("result")

local REQUIRED = {
    "setup_ms", "window_ms", "teardown_ms", "driver", "protocol", "end", "requests", "ended",
    "completed", "exchanges_lost", "p50_us", "p99_us", "window_dials", "peer_resets",
    "peer_goaways_error", "peer_late_sent", "peer_late_old", "peer_late_pending",
}

-- By protocol. HTTP/1.1 has a connection for each, and as many ports as there are.
local REQUESTS = { h1 = 25000, h2 = 500000 }

local function requests_for(params)
    if params.requests ~= nil then
        return tonumber(params.requests)
    end
    return REQUESTS[params.protocol]
end

function validate(params)
    local kind, late = params["end"], tonumber(params.late)
    if params.protocol == "h1" and requests_for(params) > REQUESTS.h1 then
        fail("--requests " .. params.requests .. ": at most " .. REQUESTS.h1
            .. " over HTTP/1.1, a connection each")
    end
    if params.protocol == "h1" and (kind ~= "head" or late > 0) then
        fail("HTTP/1.1 has no streams to reset: --end head without --late")
    end
    if kind == "early" then
        if params.driver == "blocking" then
            fail("a blocking caller cannot drop a request: --end early needs a Tokio driver")
        end
        if requests_for(params) % tonumber(params.callers) ~= 0 then
            fail("--end early goes in rounds: --requests has to be a multiple of --callers")
        end
        if params.complete ~= "0" then
            fail("--end early goes in rounds without --complete")
        end
    end
    if late > 0 and kind ~= "head" and kind ~= "early" then
        fail("--late goes with --end head or early")
    end
    if tonumber(params.size) + 1024 * late > 65535 then
        fail("--size and 1 KiB for each of --late have to fit in 65535 bytes")
    end
end

function bench(params, keys)
    local requests, late = requests_for(params), tonumber(params.late)
    local r = binary_with(result.options(nil), "http-cancel", {
        driver = params.driver,
        protocol = params.protocol,
        tls = params.tls,
        root = params.root.file,
        leaf = params.leaf.file,
        key = params.key.file,
        ["end"] = params["end"],
        callers = params.callers,
        complete = params.complete,
        size = params.size,
        late = params.late,
        lag = params.lag,
        requests = string.format("%d", requests),
    }):ok()
    local child = result.parse(r, REQUIRED, keys)
    if child["end"] ~= params["end"] or child.requests ~= requests then
        fail("the child ended " .. tostring(child.requests) .. " exchanges, not " .. requests)
    end
    if child.protocol ~= params.protocol or child.driver ~= params.driver then
        fail("the child ran another workload")
    end
    if child.ended + child.completed + child.exchanges_lost
        ~= requests * (1 + tonumber(params.complete)) then
        fail("some exchanges are not accounted for")
    end
    if params.protocol == "h1" then
        if child.window_dials < requests - 1 then
            fail("a connection was used again after its answer was given up")
        end
        if child.ended ~= requests or child.exchanges_lost ~= 0
            or child.completed ~= requests * tonumber(params.complete) then
            fail(tostring(child.exchanges_lost) .. " exchanges were lost, though each has a connection of its own")
        end
    elseif child.ended < 0.8 * requests then
        fail("only " .. tostring(child.ended) .. " exchanges ended as they were meant to")
    elseif params["end"] == "early" or params["end"] ~= "fault" and (late == 0 or params.lag == "0") then
        if child.window_dials ~= 0 or child.exchanges_lost ~= 0 then
            fail("the client lost its connection, which this workload cannot have: "
                .. tostring(child.window_dials) .. " dials")
        end
        local resets = requests
        if params["end"] == "reset" then resets = 0 end
        if child.peer_resets ~= resets then
            fail("the origin read " .. tostring(child.peer_resets) .. " resets, not " .. tostring(resets))
        end
        if child.peer_late_sent + child.peer_late_pending ~= requests * late then
            fail("the origin sent " .. tostring(child.peer_late_sent) .. " late frames")
        end
    end
    record.child = child
    result.per_op(child, requests)
end
