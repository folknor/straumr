-- ws-handshake: what opening a WebSocket costs. The instrument (straumr-bench
-- ws-handshake) makes --handshakes openings one after another over one stream,
-- which each WebSocket gives back. So ports, connect, accept and close are not
-- in it, nor are messages. The result is the measured child's wall. Read
-- record.child.window_ms, us_per_handshake and handshakes_per_s for the window.
--
-- --side server accepts a request as a browser sends it. --entries is the length
-- of each list of its policy (hosts, origins, subprotocols), whose last entry
-- matches; the request does not depend on it, so 0 against 8 or 64 is the cost
-- of the lists. The policy is made once, in setup, as an application does.
-- --side client makes a handshake for each opening, with a nonce, an origin, a
-- header and --offers subprotocols, and verifies the answer. Its nonce and
-- masking keys come from the system, in memory only the keys do.
--
-- Over --transport tcp the other end is another process, so the sidecar's
-- figures for the window are the measured side's, and most of the wall is the
-- round trip. --transport memory has neither, and shows changes of a few
-- percent. The blocking server accepts on a socket only, so in memory a server
-- takes --driver tokio, which runs the same opening. The other end answers a client's key with straumr_ws::accept_key,
-- once in setup in memory, for each opening over tcp.
--
-- The checks: every opening selected the subprotocol it should (selected; none
-- without lists or offers), and asked for the right target; the other end
-- checked every head.
--
--   brokkr bench ws-handshake --driver tokio --entries 0,8,64 --transport memory
--   brokkr bench ws-handshake --driver blocking,tokio --side server,client
--   brokkr bench --rounds 6 --commit A --commit B ws-handshake --entries 8

local result = require("result")

local WORDS = { "driver", "side", "transport" }
local NUMBERS = { "entries", "offers", "handshakes" }

local REQUIRED = {
    "setup_ms", "window_ms", "teardown_ms", "warmup_handshakes", "selected",
    "us_per_handshake", "handshakes_per_s",
}

function validate(params)
    if params.side == "client" and params.entries ~= "0" then
        fail("--entries is for a server: a client has no such lists")
    end
    if params.side == "server" and params.driver == "blocking" and params.transport == "memory" then
        fail("the blocking server accepts on a socket only: --transport tcp, or --driver tokio")
    end
end

function bench(params, keys)
    local args = {}
    for _, name in ipairs(WORDS) do args[name] = params[name] end
    for _, name in ipairs(NUMBERS) do args[name] = params[name] end
    local r = binary_with(result.options(nil, { deadline = 1800 }), "ws-handshake", args):ok()
    local child = result.parse(r, REQUIRED, keys)
    for _, name in ipairs(WORDS) do
        if child[name] ~= params[name] then
            fail("the child reports " .. name .. " " .. tostring(child[name]) .. ", not " .. params[name])
        end
    end
    for _, name in ipairs(NUMBERS) do
        if child[name] ~= tonumber(params[name]) then
            fail("the child reports " .. name .. " " .. tostring(child[name]) .. ", not " .. params[name])
        end
    end
    local selected = "none"
    if params.offers ~= "0" and (params.side == "client" or params.entries ~= "0") then
        selected = "chat.v2"
    end
    if child.selected ~= selected then
        fail("the subprotocol is " .. tostring(child.selected) .. ", not " .. selected)
    end
    if params.transport == "tcp" and child.peer_checked ~= child.handshakes + child.warmup_handshakes then
        fail("the other end checked " .. tostring(child.peer_checked) .. " openings")
    end
    record.child = child
    result.per_op(child, child.handshakes)
end
