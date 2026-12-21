-- http-send: PERF-006, the HTTP client's per-request work on its send
-- path. The instrument (straumr-bench http-send) sends --requests
-- sequential requests, each built from one prebuilt shape, over one
-- established session to a loopback peer it runs as a process of its own,
-- and reads every response body to its end. The window opens once the
-- session is up and warm and closes after the last body; the result is the
-- measured child's wall, so a faster send path shows a shorter wall at the
-- same --requests. Read record.child.window_ms and us_per_request for the
-- window alone.
--
-- --protocol h2 reaches Engine::begin's per-request Vec<HeaderField> (and
-- its content-length String with a body); --protocol h1 reaches the
-- HeaderMap to h1::Request builder chain, one call per field. --headers
-- varies how many fields that work walks; --body sized takes the
-- content-length branch and --body expect the expect: 100-continue one.
--
-- With --evidence on, the child also reports the counting allocator's
-- totals over the window (alloc_calls, alloc_reallocs, alloc_bytes), each
-- per request, the cost of building one request measured alone in setup
-- (build_*), and their difference (send_*_per_request): what the client
-- allocates to send one request and take its response, on its calling
-- thread, its session pump thread and the async-io reactor together. The
-- peer's allocations are in another process and never counted. Evidence
-- runs carry the counting allocator, so take timing from --evidence off.
--
-- The checks: every request was made, the session was dialed once and never
-- again in the window, the responses came over the protocol asked for, and
-- the allocation keys are present exactly when evidence is on.
--
--   brokkr bench http-send --protocol h1,h2 --headers 0,8,32
--   brokkr bench http-send --protocol h2 --body sized --evidence on

local result = require("result")

local REQUIRED = {
    "setup_ms", "window_ms", "teardown_ms", "protocol", "requests",
    "connections_dialed", "window_dials", "us_per_request",
}

function bench(params, keys)
    local r = binary_with(result.options(nil), "http-send", {
        protocol = params.protocol,
        headers = params.headers,
        body = params.body,
        requests = params.requests,
    }):ok()
    local child = result.parse(r, REQUIRED)
    if child.requests ~= tonumber(params.requests) then
        fail("the child made " .. tostring(child.requests) .. " requests, not " .. params.requests)
    end
    if child.protocol ~= params.protocol then
        fail("the child spoke " .. tostring(child.protocol) .. ", not " .. params.protocol)
    end
    -- The window must run on one established session. A warm-up request
    -- can finish before its connection is back in the pool, so the next
    -- one dials: setup dials are recorded (connections_dialed), not refused.
    if child.window_dials ~= 0 then
        fail("the window did not run on one session: " .. tostring(child.window_dials)
            .. " dials in the window, " .. tostring(child.connections_dialed) .. " in all")
    end
    if keys.evidence == "on" then
        if child.alloc_calls == nil then
            fail("an evidence run reported no allocation counts")
        end
    elseif child.alloc_calls ~= nil then
        fail("a timing run reported allocation counts: its build counted")
    end
    record.child = child
end
