-- hpack-decode: what it costs to decode the fields of an HTTP/2 head.
-- The instrument (straumr-bench hpack-decode) decodes one field block --blocks times
-- with one decoder and one list, so nothing but HPACK is in the window: no
-- connection, no check of a field and no map of headers. http-fields has these
-- around it, and there a difference of a few nanoseconds for a field is lost.
-- The result is the measured child's wall. Read record.child.ns_per_field.
--
-- --names says where the name of a field comes from: spelled out, an entry of the
-- static table, or the newest entry of the dynamic table. With --index yes every
-- field goes into the dynamic table, under that same name, so that the block means
-- the same each time. --text high has values of bytes from 0x80 on, whose Huffman
-- codes are of 20 bits and more: a part of the decoder that --text ascii never comes to.
--
-- The checks: the first time the block decodes to its fields, and every time
-- to as many. That the bytes are right each time is for the tests of
-- straumr-http-core.
--
--   brokkr bench hpack-decode --huffman yes,no --index yes,no
--   brokkr bench hpack-decode --names spelled,static,dynamic --value-bytes 8
--   brokkr bench hpack-decode --text ascii,high
--   brokkr bench --rounds 6 --commit A --commit B hpack-decode

local result = require("result")

local REQUIRED = {
    "setup_ms", "window_ms", "teardown_ms", "names", "huffman", "index", "text",
    "fields", "value_bytes", "blocks", "block_bytes", "ns_per_field",
}

function bench(params, keys)
    local r = binary_with(result.options(nil), "hpack-decode", {
        blocks = params.blocks,
        fields = params.fields,
        huffman = params.huffman,
        index = params.index,
        names = params.names,
        text = params.text,
        ["value-bytes"] = params["value-bytes"],
    }):ok()
    local child = result.parse(r, REQUIRED, keys)
    local expected = {
        names = params.names, text = params.text, huffman = params.huffman, index = params.index,
        fields = tonumber(params.fields), value_bytes = tonumber(params["value-bytes"]),
        blocks = tonumber(params.blocks),
    }
    for name, value in pairs(expected) do
        if child[name] ~= value then
            fail("the child reports " .. name .. " " .. tostring(child[name]) .. ", not " .. tostring(value))
        end
    end
    record.child = child
    result.per_op(child, child.blocks)
end
