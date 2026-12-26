-- server-bodies: how much a web server keeps of uploads that all come at once and
-- have nobody to go to. A fixed observation, not a ranked wall: one iteration, and
-- the record is the result.
--
-- The instrument (straumr-bench server-bodies) is the server alone, with a route
-- that has --places places and lets --queue callers wait for one. A load generator
-- in another process starts one upload of --size bytes in each of --connections
-- times --depth slots, all at once, and holds back the last byte of each. --settle-ms
-- after the start both sides look: the generator at what it could send, the server at
-- its memory. Then the rest is let go, and every upload has to come to a 200 with its
-- length, to a 503, or to a 408. The time is counted from the start and not from when
-- everything is sent, because a server that takes no more than it has places for may
-- never let that happen, and is right not to.
--
-- --route collected is a collected_route, which receives a body before it asks for a
-- place. It looks at the limit only when the head comes, when nobody has a place or
-- waits yet, so it takes all of them however short the queue, and refuses those
-- beyond places and queue once it has all of their bytes. A server that counts the
-- bodies it receives refuses those at their head, or leaves them with the client.
-- --route sync is a sync_route: a place first, then the body.
--
-- Reading the record. At the moment of the look:
--   held_heads, held_complete     uploads begun, and those that lack only the byte
--   held_sent_kib                 bytes of bodies the generator's connections have taken
--   held_refused_503              refusals before any body was let go
--   held_connection_credit_kib    flow control credit the server has given back on
--   held_stream_credit_kib        HTTP/2: it took so much off the wire for good
--   rss_held_kib                  the server's memory, against rss_open_kib before
--   held_kib_per_body             the difference for each upload offered. Threads,
--                                 TLS and socket buffers are in it: run it with a
--                                 --size of a few bytes as well, and take that off
-- and after it: drain_ms, answered and refused_503 in all, and rss_peak_kib. How many
-- of those that wait get a place in the drain is a matter of timing. The system's
-- figures of the memory are off by a MiB or two. What is worked out for each request
-- in every load bench (requests_per_s, server_cpu_us_per_request) says nothing here.
--
-- late_408 counts uploads that the server gave up on because nothing had come of them
-- for its upload timeout, half a minute. That time may have begun before the release,
-- so drain_ms is somewhat less than it then. With --route sync on HTTP/2 this
-- happens when all callers that wait for a place are of one connection, as they often
-- are on the current-thread runtime: their bodies, which nobody reads yet, use up the
-- window of the connection, and those that have the places never get the rest.
--
-- snapshot_to_release_ms is the time between the two looks and the release, in which a
-- refusal counts as one before it.
--
-- Bodies counted against the queue should show with --queue 8: answered falls to about
-- places and queue, held_refused_503 rises to all the others, and rss_held_kib no
-- longer grows with --depth and --connections.
--
-- The checks: every upload has come to one of the three, the handler ran for each
-- answer, and no more of them had a place at once than there are places. How the
-- refusals are spread is not judged. server_events counts what the server told of:
-- each refusal, and failures that one can cause.
--
--   brokkr bench server-bodies --protocol h2 --connections 4 --depth 1,25,100
--   brokkr bench server-bodies --protocol h2 --connections 4 --queue 8
--   brokkr bench server-bodies --protocol h1 --depth 1 --connections 400

local result = require("result")

local NAMES = {
    "driver", "cores", "protocol", "tls", "route", "connections", "depth", "size",
    "places", "queue", "settle-ms",
}

function validate(params)
    if params.protocol == "h1" and params.depth ~= "1" then
        fail("--depth " .. params.depth .. ": an upload on HTTP/1.1 has its connection for itself")
    end
    local mib = tonumber(params.connections) * tonumber(params.depth) * tonumber(params.size) / 1048576
    if mib > 4096 then
        fail("the server could come to hold " .. math.floor(mib) .. " MiB")
    end
end

function bench(params, keys)
    local argv = {
        root = params.root.file,
        leaf = params.leaf.file,
        key = params.key.file,
    }
    for _, name in ipairs(NAMES) do argv[name] = params[name] end
    local r = binary_with(result.options(nil), "server-bodies", argv):ok()
    local child = result.parse(r, {
        "setup_ms", "window_ms", "teardown_ms", "bodies", "answered", "refused_503", "late_408",
        "held_heads", "held_complete", "held_sent_kib", "held_refused_503",
        "held_connection_credit_kib", "held_stream_credit_kib", "rss_open_kib",
        "rss_held_kib", "rss_peak_kib", "held_kib_per_body", "drain_ms",
        "snapshot_to_release_ms",
    }, keys)
    for _, name in ipairs(NAMES) do
        local got = child[string.gsub(name, "-", "_")]
        if tostring(got) ~= params[name] then
            fail("the child reports " .. name .. " " .. tostring(got) .. ", not " .. params[name])
        end
    end
    local bodies = tonumber(params.connections) * tonumber(params.depth)
    if child.bodies ~= bodies or child.answered + child.refused_503 + child.late_408 ~= bodies then
        fail(child.answered .. " answers, " .. child.refused_503 .. " refusals and "
            .. child.late_408 .. " too late for " .. bodies .. " uploads")
    end
    record.child = child
end
