-- http-callers: --callers threads (blocking) or tasks (Tokio) share one client
-- and send one request after another until --requests are done. The result is
-- the measured child's wall; p50_us, p99_us and max_us are of single requests,
-- from building them to the last byte of the answer.
--
-- The client never lets a caller wait for a connection that is in use. HTTP/1.1
-- dials for each caller without one, and closes what is idle beyond --idle. So
-- with more callers than that the window has dials (window_dials), and with
-- --idle as large as --callers all connections stay: then every one of them is
-- busy for the whole window with its timers armed, which is the case for a
-- change to clocks and timers.
--
-- Over HTTP/2 a caller waits only while another one dials the same host, for
-- that dial or for a place that comes free. --dial stalled keeps it that way for
-- the whole window: a second dial, begun in setup, does not come back, and all
-- callers share the --streams places of the first connection. A place that
-- comes free is offered to the caller that has waited longest, which is the only
-- one woken for it. Read
--
--   polls_per_send              Tokio: how often the future of a request was
--                               polled until it had its answer. Wake-ups that
--                               found no place are in it, and those by I/O too
--   requests_per_caller_least,  who got the places. A caller that never got one
--   requests_per_caller_most    is a single long wait, which p99_us does not
--                               show and max_us does
--   vol_cs_delta                in the sidecar's window phase: the same wake-ups
--                               for blocking callers, among others
--   mean_in_flight              callers with a request at hand, over time
--
-- Neither the wake-ups nor the spread between callers may grow with the number
-- of those that wait, so compare several --callers.
--
-- The checks: no request failed; with stalled all of it went over one
-- connection while the second dial was held, and most callers always had a
-- request at hand; with room for all, each connection was used and none was new.
--
--   brokkr bench http-callers --protocol h2 --dial stalled --streams 4 --callers 8,64 --driver blocking,tokio-multi
--   brokkr bench http-callers --protocol h1 --callers 64 --idle 64 --driver blocking,tokio-multi
--   brokkr bench http-callers --protocol h1 --callers 32 --requests 200000

local result = require("result")
local contract = require("catalog")("http-callers")

function validate(params, keys)
    contract.check(params, keys)
end

function bench(params, keys)
    local r = contract.run(result.options(nil), params, keys):ok()
    local child = contract.parse(r, keys)
    local callers = tonumber(params.callers)
    local requests = tonumber(params.requests)
    if child.requests ~= requests or child.peer_requests ~= requests then
        fail("the child made " .. tostring(child.requests) .. " requests, not " .. params.requests)
    end
    if child.protocol ~= params.protocol then
        fail("the child spoke " .. tostring(child.protocol))
    end
    local busy = child.mean_in_flight >= 0.8 * callers
    if params.dial == "stalled" then
        if child.dials_held ~= 1 or child.window_dials ~= 0 or child.peer_connections_used ~= 1 then
            fail("the callers did not share one connection beside a held dial")
        end
        if child.peer_peak_open > tonumber(params.streams) then
            fail("more streams were open than the client has places")
        end
        if not busy then
            fail("only " .. tostring(child.mean_in_flight) .. " callers had a request at hand")
        end
    elseif params.protocol == "h1" and tonumber(params.idle) >= callers then
        if child.window_dials ~= 0 then
            fail("the window needed new connections though all may stay")
        end
        if child.peer_connections_used ~= callers or not busy then
            fail(tostring(child.peer_connections_used) .. " connections were used with "
                .. tostring(child.mean_in_flight) .. " requests at hand on average")
        end
    end
    record.child = child
    result.per_op(child, requests)
end
