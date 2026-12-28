-- http-reply: what a reply costs a web server. The instrument (straumr-bench
-- http-reply) runs the server and a plain client that checks every byte, sends
-- --requests requests over one loopback connection, --depth at a time, and
-- opens the window once the connection is warm. The result is the measured
-- child's wall. Read record.child.window_ms and us_per_request for the window
-- alone. Both ends are in it, in one process: compare runs, and take no figure for
-- the server's own.
--
-- buffered, reader, writer and async send two bytes, so they show the work around a
-- body: one that is part of the program, one from a synchronous reader, from a
-- closure and from an asynchronous reader. --bytes gives any kind another size.
--
-- shared is a body that the application holds for all its replies, 64 KiB unless
-- --bytes says otherwise, and that no reply copies. buffered with as many --bytes is
-- the same for static ones: what lies between the two is what sharing costs. Commits
-- from before a response took shared bytes copy the body for each reply here.
--
-- pieces and chunked-pieces come from a reader that gives 64 bytes a
-- read: the Tokio server runs it on a worker, which joins what the connection
-- has not taken yet, while the blocking server sends every piece by itself.
-- async-pieces and async-chunked-pieces are the same pieces from a stream, all of
-- them there from the start, so either server joins them into blocks of 16 KiB, or
-- less if the system takes its thread away over one. They
-- never wait and say nothing of what it costs to be woken. Commits from before the
-- servers did that send each piece by itself. flushes is the control: what a writer flushes is never joined.
-- chunks_per_reply shows the joining for async-chunked-pieces, and for chunked-pieces
-- on Tokio, where it depends on timing. For the other chunked kinds the instrument checks it.
--
-- --headers puts fields of the application's on every reply, of about 45 bytes each,
-- and --fields on every request, which the handler compares. Requests sent at a time
-- have to fit into the connection, so --depth times one more than --fields is 512
-- at most.
--
-- The checks: every request was made, of the kind and size and to the server asked
-- for. The instrument itself fails on a wrong status, framing, header or body, on a
-- request that has lost a field, and on a
-- wrong number of chunks where that is certain.
--
--   brokkr bench http-reply --driver blocking,tokio --depth 1,32 --requests 500000
--   brokkr bench http-reply --driver tokio --reply pieces,flushes
--   brokkr bench --rounds 3 --versus reply http-reply --reply buffered,shared --bytes 4194304 --requests 20000
--   brokkr bench http-reply --headers 0,8,32 --requests 500000
--   brokkr bench http-reply --fields 0,8,32 --requests 500000
--   brokkr bench http-reply --driver blocking,tokio --reply async-chunked-pieces

local result = require("result")

local REQUIRED = {
    "setup_ms", "window_ms", "teardown_ms", "driver", "reply", "depth",
    "requests", "body_bytes", "reply_headers", "request_fields", "us_per_request",
}

local CHUNKED = {
    writer = true, ["chunked-pieces"] = true, ["async-chunked-pieces"] = true, flushes = true,
}
local SMALL = { buffered = true, reader = true, writer = true, async = true }
-- As in the instrument.
local MAX_BATCH_FIELDS = 512

function validate(params)
    if tonumber(params.depth) * (tonumber(params.fields or "0") + 1) > MAX_BATCH_FIELDS then
        fail("--depth times one more than --fields is " .. MAX_BATCH_FIELDS .. " at most")
    end
end

function bench(params, keys)
    local r = binary_with(result.options(nil), "http-reply", {
        bytes = params.bytes,
        depth = params.depth,
        driver = params.driver,
        fields = params.fields,
        headers = params.headers,
        reply = params.reply,
        requests = params.requests,
    }):ok()
    local child = result.parse(r, REQUIRED, keys)
    local expected = {
        depth = params.depth,
        requests = params.requests,
        body_bytes = params.bytes or (SMALL[params.reply] and "2" or "65536"),
        reply_headers = params.headers or "0",
        request_fields = params.fields or "0",
    }
    for name, value in pairs(expected) do
        if child[name] ~= tonumber(value) then
            fail("the child reports " .. name .. " " .. tostring(child[name]) .. ", not " .. value)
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
    result.per_op(child, child.requests)
end
