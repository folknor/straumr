-- proxy-http: requests to one plain-HTTP origin through straumr-proxy's
-- HttpConnector, over --paths paths in rotation, one request after another. The
-- proxy and the origin are a process of their own on loopback, and answer from
-- the same connection, so nothing is relayed and the client's work is most of
-- what is measured. The result is the measured child's wall.
--
-- --route is the way of every request: direct, CONNECT, forwarded in absolute
-- form, SOCKS 4 or SOCKS 5. --resolver is what chooses it: a fixed route, a
-- ProxyConfig, or a PAC script given as text. The script could tell paths apart,
-- so its connections are kept by path, and with more paths than the 8 idle
-- connections that a client keeps for a host most requests open one. The other
-- two keep one connection for all paths, but for forward: when this was written
-- a connection for forwarding took one request, whatever the resolver.
--
-- The window begins with a warm client that has no connection for the origin.
-- window_dials is how many it then asked for, window_accepts how many the peer
-- took. Neither is judged, since that is what a change to the pool moves.
-- us_per_first_request is of the first rotation over the paths, and
-- us_per_later_request of the rest. --reuse no has every request open a
-- connection, which is what a route costs to open.
--
-- The checks: all requests of the window came by the route asked for and none
-- by another, over that many paths, and the origin had no connection before. A
-- script was asked about a path for which it gives another route.
--
-- HTTPS origins are not here: their path is never shown to a script, and the
-- handshake would hide the rest (tls-handshake measures that).
--
--   brokkr bench proxy-http --route connect --resolver explicit,script --paths 1,8,64
--   brokkr bench proxy-http --route direct,connect,forward,socks4,socks5 --reuse no

local result = require("result")

local REQUIRED = {
    "setup_ms", "window_ms", "teardown_ms", "route", "resolver", "paths",
    "reuse", "requests", "window_dials", "window_accepts",
    "us_per_first_request", "us_per_later_request",
}

function validate(params)
    if tonumber(params.requests) < 2 * tonumber(params.paths) then
        fail("--requests has to be at least twice --paths, for a second rotation")
    end
end

function bench(params, keys)
    local r = binary_with(result.options(nil, { deadline = 600 }), "proxy-http", {
        route = params.route,
        resolver = params.resolver,
        paths = params.paths,
        reuse = params.reuse,
        requests = params.requests,
        scratch = scratch("isolated"),
    }):ok()
    local child = result.parse(r, REQUIRED, keys)
    for _, name in ipairs({ "route", "resolver", "reuse" }) do
        if child[name] ~= params[name] then
            fail("the child ran --" .. name .. " " .. tostring(child[name]))
        end
    end
    for _, name in ipairs({ "paths", "requests" }) do
        if child[name] ~= tonumber(params[name]) then
            fail("the child ran --" .. name .. " " .. tostring(child[name]))
        end
    end
    if params.reuse == "no" and child.window_accepts ~= child.requests then
        fail("only " .. tostring(child.window_accepts) .. " connections without reuse")
    end
    record.child = child
    result.per_op(child, child.requests)
end
