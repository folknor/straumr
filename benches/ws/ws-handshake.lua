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
-- takes --driver tokio-current, which runs the same opening. The other end answers a client's key with straumr_ws::accept_key,
-- once in setup in memory, for each opening over tcp.
--
-- The checks: every opening selected the subprotocol it should (selected; none
-- without lists or offers), and asked for the right target; the other end
-- checked every head.
--
--   brokkr bench ws-handshake --driver tokio-current --entries 0,8,64 --transport memory
--   brokkr bench ws-handshake --driver blocking,tokio-current --side server,client
--   brokkr bench --rounds 6 --commit A --commit B ws-handshake --entries 8

local result = require("result")
local contract = require("catalog")("ws-handshake")

local WORDS = { "driver", "side", "transport" }
local NUMBERS = { "entries", "offers", "handshakes" }

function validate(params, keys)
    contract.check(params, keys)
end

function bench(params, keys)
    local args = {}
    local r = contract.run(result.options(nil, { deadline = 1800 }), params, keys, args):ok()
    local child = contract.parse(r, keys)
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
