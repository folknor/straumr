-- proxy-open: opening delays under a client that has a setting against each of
-- them, to see whether the setting gets to where connections are opened. The
-- result is the measured child's wall, which is nearly all waiting.
--
-- --setting names what the client has set, and what an open waits on without it:
--   resolver  Config::resolver knows every name; the name server here takes
--             20 ms for an answer
--   dns       ClientLimits::dns has room for 64 lookups, and a round opens 64
--             connections at once, each to a name of its own; the pool that the
--             whole process shares has room for 16
--   delay     ClientLimits::attempt_delay is 10 ms, and the first of the two
--             addresses is silent; the default is 250 ms
--
-- --connector http is straumr-http without straumr-proxy, which takes all three
-- settings: the reference, and what is to be had. direct is HttpConnector with a
-- direct route. connect goes through a proxy, and the name and the addresses are
-- the proxy's. When this was written straumr-proxy passed none of the settings
-- on, so its two arms waited in full: this is the baseline for that change.
--
-- Whether a resolver that was set for origins should be asked for the name of a
-- proxy is undecided, so read `--setting resolver --connector connect` as who was
-- asked (resolver_calls against dns_names) and not as a target.
--
-- dns_most is the most names that waited for the name server at a time. For
-- `dns` it says how far a pool got: 16 with the shared one. With the room for 64
-- the threads that lookups run on are the next limit, so it can be below 64.
--
-- The checks: every request opened a connection by the route asked for, the
-- reference got beyond 16 lookups at a time, and with `delay` every open tried
-- the silent address. The name server and everything else are on loopback, in a
-- network namespace without any other interface.
--
--   brokkr bench proxy-open --setting resolver,dns,delay --connector http,direct,connect

local result = require("result")

local REQUIRED = {
    "setup_ms", "window_ms", "teardown_ms", "setting", "connector", "rounds",
    "opens", "ms_per_round", "open_ms_min", "open_ms_max", "resolver_calls",
    "dns_a", "dns_aaaa", "dns_names", "dns_most", "silent_drops",
}

function bench(params, keys)
    local r = binary_with(result.options(nil, { deadline = 600 }), "proxy-open", {
        setting = params.setting,
        connector = params.connector,
        rounds = params.rounds,
        scratch = scratch("isolated"),
    }):ok()
    local child = result.parse(r, REQUIRED, keys)
    if child.setting ~= params.setting
        or child.connector ~= params.connector
        or child.rounds ~= tonumber(params.rounds) then
        fail("the child ran another workload")
    end
    -- The reference takes its settings, or there is nothing to compare with.
    if params.connector == "http" and params.setting == "resolver"
        and (child.resolver_calls ~= child.opens or child.dns_names ~= 0) then
        fail("the reference did not ask its own resolver alone")
    end
    record.child = child
    result.per_op(child, child.opens)
end
