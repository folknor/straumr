-- http-reply: what a reply costs a web server. The instrument (straumr-bench
-- http-reply) runs the server and a plain client that checks every byte, sends
-- --requests requests over one loopback connection, --depth at a time, and
-- opens the window once the connection is warm. The result is the measured
-- child's wall. Read record.child.window_ms and us_per_request for the window
-- alone.
--
-- buffered, reader and writer send two bytes, so they show the work around a
-- body. pieces and chunked-pieces come from a reader that gives 64 bytes a
-- read: the Tokio server runs it on a worker, which joins what the connection
-- has not taken yet, while the blocking server sends every piece by itself.
-- flushes is the control: what a writer flushes is never joined.
-- chunks_per_reply shows the joining for chunked-pieces on Tokio, where it
-- depends on timing. For the other chunked kinds the instrument checks it.
--
-- The checks: every request was made, of the kind and to the server asked for.
-- The instrument itself fails on a wrong status, framing or body, and on a
-- wrong number of chunks where that is certain.
--
--   brokkr bench http-reply --driver blocking,tokio --depth 1,32 --requests 500000
--   brokkr bench http-reply --driver tokio --reply pieces,flushes

local result = require("result")

local REQUIRED = {
    "setup_ms", "window_ms", "teardown_ms", "driver", "reply", "depth",
    "requests", "us_per_request",
}

local CHUNKED = { writer = true, ["chunked-pieces"] = true, flushes = true }

function bench(params)
    local r = binary_with(result.options(nil), "http-reply", {
        depth = params.depth,
        driver = params.driver,
        reply = params.reply,
        requests = params.requests,
    }):ok()
    local child = result.parse(r, REQUIRED)
    for _, name in ipairs({ "depth", "requests" }) do
        if child[name] ~= tonumber(params[name]) then
            fail("the child reports " .. name .. " " .. tostring(child[name]) .. ", not " .. params[name])
        end
    end
    for _, name in ipairs({ "driver", "reply" }) do
        if child[name] ~= params[name] then
            fail("the child reports " .. name .. " " .. tostring(child[name]) .. ", not " .. params[name])
        end
    end
    if CHUNKED[params.reply] and child.chunks_per_reply == nil then
        fail("the instrument printed no chunks_per_reply")
    end
    record.child = child
end
