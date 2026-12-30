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
-- With --replay no the client does not repeat a request that failed, so the
-- application does. With --replay yes (Replay::StaleConnection) the client does it
-- once by itself: failures is 0 with as many requests at the origin as before. What is
-- reported:
--
--   replays                  what the client made again and got an answer to
--   failures                 what the application had to send again
--   failures_not_sent,       of those, what the error says for certain
--   failures_unprocessed
--   peer_requests            attempts that reached the origin
--   window_dials             new connections. One without a failure can be a
--                            replay as well as a connection found closed before
--
-- The checks: all requests were answered in the end, and with unanswered each
-- connection that was used up cost one further attempt and one dial. The client or the
-- application made all of those attempts, as --replay says.
--
--   brokkr bench http-stale --driver blocking,tokio-multi
--   brokkr bench http-stale --close behind --driver tokio-multi
--   brokkr bench http-stale --close unanswered,behind --replay no,yes

local result = require("result")
local contract = require("catalog")("http-stale")

function validate(params, keys)
    contract.check(params, keys)
end

function bench(params, keys)
    local r = contract.run(result.options(nil), params, keys):ok()
    local child = contract.parse(r, keys)
    local requests = tonumber(params.requests)
    if child.requests ~= requests or child.peer_responses ~= requests then
        fail("the origin gave " .. tostring(child.peer_responses) .. " answers, not " .. params.requests)
    end
    if child.close ~= params.close or child.protocol ~= params.protocol
        or child.replay ~= params.replay then
        fail("the child ran another workload")
    end
    if params.close == "unanswered" then
        local lost = child.connections_used_up
        if child.peer_requests ~= requests + lost or child.window_dials ~= lost then
            fail(tostring(child.peer_requests) .. " attempts and " .. tostring(child.window_dials)
                .. " dials for " .. tostring(lost) .. " connections that were used up")
        end
        if params.replay == "yes" and child.replays ~= lost then
            fail(tostring(child.replays) .. " replays for " .. tostring(lost) .. " lost requests")
        end
    end
    if params.replay == "yes" and child.failures ~= 0 then
        fail(tostring(child.failures) .. " failures reached the application")
    end
    if params.replay == "no" and child.replays ~= 0 then
        fail(tostring(child.replays) .. " replays that nobody asked for")
    end
    record.child = child
    result.per_op(child, requests)
end
