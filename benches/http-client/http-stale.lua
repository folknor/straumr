-- http-stale: --requests sequential requests to a server that is done with each
-- connection after --after answers and does not say so. The result is the
-- measured child's wall; p50_us, p99_us and max_us are of a request until it has
-- its answer, whatever that took.
--
--   unanswered   the server closes when it has read one request more. The client
--                cannot know better than to use the connection, so this happens
--                to every one of them, connections_used_up in all
--   behind       the server closes right behind the last answer. The next request
--                races that: it can find the connection gone, or be lost with it
--
-- The client does not repeat a request that failed, so the application does. A
-- replay in the client would show as failures = 0 with as many requests at the
-- origin as before. What is reported:
--
--   failures                 what the application had to send again
--   failures_not_sent,       of those, what the error says for certain
--   failures_unprocessed
--   peer_requests            attempts that reached the origin
--   window_dials             new connections. One without a failure can be a
--                            replay as well as a connection found closed before
--
-- The checks: all requests were answered in the end, and with unanswered each
-- connection that was used up cost one further attempt and one dial.
--
--   brokkr bench http-stale --driver blocking,tokio
--   brokkr bench http-stale --close behind --driver tokio

local result = require("result")

local REQUIRED = {
    "setup_ms", "window_ms", "teardown_ms", "driver", "protocol", "close", "requests", "failures",
    "failures_not_sent", "failures_unprocessed", "connections_used_up", "p50_us", "p99_us",
    "window_dials", "peer_requests", "peer_responses",
}

function bench(params, keys)
    local r = binary_with(result.options(nil), "http-stale", {
        driver = params.driver,
        protocol = params.protocol,
        close = params.close,
        after = params.after,
        requests = params.requests,
    }):ok()
    local child = result.parse(r, REQUIRED, keys)
    local requests = tonumber(params.requests)
    if child.requests ~= requests or child.peer_responses ~= requests then
        fail("the origin gave " .. tostring(child.peer_responses) .. " answers, not " .. params.requests)
    end
    if child.close ~= params.close or child.protocol ~= params.protocol then
        fail("the child ran another workload")
    end
    if params.close == "unanswered" then
        local lost = child.connections_used_up
        if child.peer_requests ~= requests + lost or child.window_dials ~= lost then
            fail(tostring(child.peer_requests) .. " attempts and " .. tostring(child.window_dials)
                .. " dials for " .. tostring(lost) .. " connections that were used up")
        end
    end
    record.child = child
    result.per_op(child, requests)
end
