-- http-compress: what it costs a web server to compress a large JSON reply.
-- The instrument (straumr-bench http-compress) calls an application in process
-- --requests times and writes each reply to a sink on the same thread, so no
-- socket, client or decoder is in the window. The result is the measured
-- child's wall. Read record.child.mb_per_s for the bytes of the body compressed
-- in a second, and compressed_bytes for what is left of one body: a faster
-- encoder that sends more is no better on most links.
--
-- The body is a committed fixture of made-up map data (body_bytes long).
--
-- The checks: every request was made, with the coding asked for. The
-- instrument itself fails if a reply has another coding or another length than
-- the first one. That the bytes decode is for straumr-server's tests.
--
--   brokkr bench http-compress --coding gzip,zstd
--   brokkr bench http-compress --build all

local result = require("result")

local REQUIRED = {
    "setup_ms", "window_ms", "teardown_ms", "coding", "requests", "body_bytes",
    "compressed_bytes", "mb_per_s",
}

function bench(params)
    local r = binary_with(result.options(nil), "http-compress", {
        body = params.body.file,
        coding = params.coding,
        requests = params.requests,
    }):ok()
    local child = result.parse(r, REQUIRED)
    if child.requests ~= tonumber(params.requests) then
        fail("the child reports " .. tostring(child.requests) .. " requests, not " .. params.requests)
    end
    if child.coding ~= params.coding then
        fail("the child reports coding " .. tostring(child.coding) .. ", not " .. params.coding)
    end
    record.child = child
end
