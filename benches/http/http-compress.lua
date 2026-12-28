-- http-compress: what it costs a web server to compress a JSON reply, or to find
-- that it is not worth it.
-- The instrument (straumr-bench http-compress) calls an application in process
-- --requests times and writes each reply to a sink on the same thread, so no
-- socket, client or decoder is in the window. The result is the measured
-- child's wall. Read record.child.mb_per_s for the bytes of the body taken
-- in a second, and reply_bytes for what is sent of one body: a faster
-- encoder that sends more is no better on most links. For a small body read
-- us_per_request, most of which is the request, the reply and the start of an
-- encoder.
--
-- The body is a committed fixture of made-up map data (body_bytes long), or the
-- first --bytes of it. By default a body of known length is compressed from 256
-- bytes on, if that makes it shorter, as it does with this one. Up to 16 KiB
-- that happens before the head, which then has a length. --type png calls the same bytes image/png, a type that is never
-- compressed: that is the cost of the decision alone, and says nothing of images.
-- --reply stream takes the body from an asynchronous stream of 4 KiB pieces and
-- writer from a closure. Neither says how long it is, so JSON is compressed
-- at any length.
--
-- The checks: every request was made, with the coding that these rules give, which
-- the script and the instrument work out each by itself. The
-- instrument fails if a reply has another coding or other bytes than
-- the first one, or is not compressed and not the body. That compressed bytes
-- decode is for straumr-server's tests: an encoder that is wrong in the same way
-- each time is not seen here.
--
--   brokkr bench http-compress --coding gzip,zstd
--   brokkr bench http-compress --build native,sandybridge,x86-64
--   brokkr bench http-compress --coding gzip,zstd --bytes 255,256,257,1024 --requests 2000000
--   brokkr bench http-compress --type json,png --bytes 1024 --requests 2000000
--   brokkr bench http-compress --reply buffered,stream,writer

local result = require("result")

local REQUIRED = {
    "setup_ms", "window_ms", "teardown_ms", "coding", "observed_coding", "type",
    "reply", "requests", "body_bytes", "reply_bytes", "mb_per_s", "us_per_request",
}
-- The default of straumr_server::web::Compression.
local MIN_LENGTH = 256

function bench(params, keys)
    local r = binary_with(result.options(nil), "http-compress", {
        body = params.body.file,
        bytes = params.bytes,
        coding = params.coding,
        reply = params.reply,
        requests = params.requests,
        type = params.type,
    }):ok()
    local child = result.parse(r, REQUIRED, keys)
    if child.requests ~= tonumber(params.requests) then
        fail("the child reports " .. tostring(child.requests) .. " requests, not " .. params.requests)
    end
    if params.bytes ~= nil and child.body_bytes ~= tonumber(params.bytes) then
        fail("the child reports a body of " .. tostring(child.body_bytes) .. " bytes, not " .. params.bytes)
    end
    local kind, reply = params.type or "json", params.reply or "buffered"
    local coding = params.coding
    if kind == "png" or (reply == "buffered" and child.body_bytes < MIN_LENGTH) then
        coding = "identity"
    end
    local expected = { coding = params.coding, observed_coding = coding, type = kind, reply = reply }
    for name, value in pairs(expected) do
        if child[name] ~= value then
            fail("the child reports " .. name .. " " .. tostring(child[name]) .. ", not " .. value)
        end
    end
    if coding == "identity" and child.reply_bytes ~= child.body_bytes then
        fail("a reply that is not compressed has " .. tostring(child.reply_bytes) .. " bytes")
    end
    record.child = child
    result.per_op(child, child.requests)
end
