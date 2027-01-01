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
-- first --bytes of it. The instrument reports the minimum known length
-- in knob_min_length. A body at least that long is compressed if that makes it shorter, as it does with this one. Up to 16 KiB
-- that happens before the head, which then has a length. --type png calls the same bytes image/png, a type that is never
-- compressed: that is the cost of the decision alone, and says nothing of images.
-- --reply stream takes the body from an asynchronous stream of 4 KiB pieces and
-- writer from a closure. Neither says how long it is, so JSON is compressed
-- at any length.
--
-- The checks: every request was made, with the coding that these rules give, using
-- the threshold from the measured build. The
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
local contract = require("catalog")("http-compress")

-- The default of straumr_server::web::Compression.

function validate(params, keys)
    contract.check(params, keys)
end

function bench(params, keys)
    local r = contract.run(result.options(nil), params, keys):ok()
    local child = contract.parse(r, keys)
    if params.bytes ~= nil and child.body_bytes ~= tonumber(params.bytes) then
        fail("the child reports a body of " .. tostring(child.body_bytes) .. " bytes, not " .. params.bytes)
    end
    local kind, reply = params.type or "json", params.reply or "buffered"
    local coding = params.coding
    if kind == "png" or (reply == "buffered" and child.body_bytes < (child.knob_min_length or 256)) then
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
