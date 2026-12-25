-- http-fields: --requests sequential requests over one connection, each
-- answered with --fields fields of --value-bytes and a two-byte body. The result
-- is the measured child's wall.
--
-- Over HTTP/2 the values differ in each of 256 heads that follow one another, so
-- the dynamic table never has them. With --huffman yes the client decodes every
-- name and value, and with --index yes it puts them into its table and evicts
-- others for them. Each differs from its opposite by that alone. --protocol h1
-- has the same fields as lines, and neither of the two.
--
-- heads is a digest of all heads that the origin has ready. They are made by the
-- revision under test, so compare two only if they show the same. head_bytes is
-- the size of one of them on the wire.
--
-- The checks: every answer had all of its fields and one of them, a different
-- one each time, the right value; all of it over one connection.
--
--   brokkr bench http-fields --fields 8,40,90
--   brokkr bench http-fields --huffman yes,no

local result = require("result")

local REQUIRED = {
    "setup_ms", "window_ms", "teardown_ms", "driver", "protocol", "fields", "requests", "heads",
    "head_bytes", "us_per_request", "window_dials", "peer_requests",
}

function bench(params, keys)
    local r = binary_with(result.options(nil), "http-fields", {
        driver = params.driver,
        protocol = params.protocol,
        tls = params.tls,
        root = params.root.file,
        leaf = params.leaf.file,
        key = params.key.file,
        fields = params.fields,
        ["value-bytes"] = params["value-bytes"],
        huffman = params.huffman,
        index = params.index,
        requests = params.requests,
    }):ok()
    local child = result.parse(r, REQUIRED, keys)
    local requests = tonumber(params.requests)
    if child.requests ~= requests or child.peer_requests ~= requests then
        fail("the child made " .. tostring(child.requests) .. " requests, not " .. params.requests)
    end
    if child.fields ~= tonumber(params.fields) or child.protocol ~= params.protocol then
        fail("the child ran another workload")
    end
    if child.window_dials ~= 0 then
        fail("the window needed new connections")
    end
    record.child = child
    result.per_op(child, requests)
end
