-- http-burst: --callers send one request each at the same moment, wait until all
-- have their answers, and pause for --pause-ms, --bursts times. The origin
-- answers nobody before the requests of all are there, so a burst needs a
-- connection for each of them, or for every --streams over HTTP/2.
--
-- The client keeps --idle idle connections for a host, 8 by default, and closes
-- the others when they have been idle for a second. So bursts that come closer than
-- that find all of their connections again, and with a longer pause every burst
-- dials what it needs beyond --idle: dials_per_burst. That number is exact, and is the result to look at
-- when the pool changes, with burst_p50_us and burst_p99_us, the time from the
-- first request to the last answer. The wall has the pauses in it (busy_ms has
-- not). p50_us and p99_us are of single requests.
--
-- The checks: no request failed, the first burst dialed as many connections as
-- it needs, and each later one those that were not kept. A pause of about a second is
-- refused, since nobody could say that. A change to what the
-- pool keeps has to change expected_dials in the instrument too.
--
--   brokkr bench http-burst --protocol h1 --callers 32 --idle 8,32
--   brokkr bench http-burst --protocol h1 --pause-ms 1500 --bursts 10
--   brokkr bench http-burst --protocol h2 --callers 256 --streams 8
--   brokkr bench http-burst --protocol h1 --tls yes --driver tokio-multi

local result = require("result")
local contract = require("catalog")("http-burst")

function validate(params, keys)
    contract.check(params, keys)
end

function bench(params, keys)
    local r = contract.run(result.options(nil), params, keys):ok()
    local child = contract.parse(r, keys)
    local requests = tonumber(params.callers) * tonumber(params.bursts)
    if child.requests ~= requests or child.peer_requests ~= requests then
        fail("the child made " .. tostring(child.requests) .. " requests, not " .. tostring(requests))
    end
    if child.first_dials ~= child.expected_first_dials then
        fail("the first burst dialed " .. tostring(child.first_dials) .. " connections, not "
            .. tostring(child.expected_first_dials))
    end
    if child.window_dials ~= child.expected_dials then
        fail("the bursts dialed " .. tostring(child.window_dials) .. " connections, not "
            .. tostring(child.expected_dials))
    end
    record.child = child
    result.per_op(child, child.bursts)
end
