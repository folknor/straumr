-- proxy-http: requests to one plain-HTTP origin through straumr-proxy's
-- HttpConnector, over --paths paths in rotation, one request after another. The
-- proxy and the origin are a process of their own on loopback, and answer from
-- the same connection, so nothing is relayed and the client's work is most of
-- what is measured. The result is the measured child's wall.
--
-- --route is the way of every request: direct, CONNECT, forwarded in absolute
-- form, SOCKS 4 or SOCKS 5. --resolver is what chooses it: a fixed route, a
-- ProxyConfig, or a PAC script given as text. The script could tell paths apart,
-- so it is asked about each, and the paths for which it says the same have their
-- connections in common, as all paths have with the other two. A client remembers
-- the way of 256 paths of a host, so with more than that in rotation the script
-- is asked for every request.
--
-- The window begins with a warm client that has no connection for the origin.
-- window_dials is how many it then asked for, window_accepts how many the peer
-- took: 1 with --reuse yes. Neither is judged there, since that is what a change to the
-- pool moves.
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
local contract = require("catalog")("proxy-http")

function validate(params, keys)
    contract.check(params, keys)
end

function bench(params, keys)
    local r = contract.run(result.options(nil, { deadline = 600 }), params, keys, {
        scratch = scratch("isolated"),
    }):ok()
    local child = contract.parse(r, keys)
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
