-- http-decode: --requests answers one after another over one connection, each
-- the same megabyte of JSON in the coding asked for, read by the application
-- --read bytes at a time. The result is the measured child's wall. The coded
-- files are committed and were made by the usual tools, so no revision's
-- encoder has a part in it.
--
-- --coding identity is the same megabyte as it is: what is left of a wall
-- beyond the transfer is not decoding. decoded_mib_per_s counts what comes out,
-- encoded_bytes is what one answer takes on the wire.
--
-- The checks: the first answer is compared with the plain file as a whole, the
-- others by length and at the ends of every piece, and the origin sent as many
-- bytes as the file in that coding has.
--
--   brokkr bench http-decode --coding all
--   brokkr bench http-decode --coding br --read 1024,16384

local result = require("result")
local contract = require("catalog")("http-decode")

function validate(params, keys)
    contract.check(params, keys)
end

function bench(params, keys)
    local r = contract.run(result.options(nil), params, keys, {
        coding = keys.coding,
        encoded = params.coding.file,
    }):ok()
    local child = contract.parse(r, keys)
    local requests = tonumber(params.requests)
    if child.coding ~= keys.coding then
        fail("the child read " .. tostring(child.coding) .. ", not " .. keys.coding)
    end
    if child.requests ~= requests or child.peer_requests ~= requests then
        fail("the child made " .. tostring(child.requests) .. " requests, not " .. params.requests)
    end
    if child.encoded_bytes ~= filesize(params.coding.file) then
        fail("the origin sent " .. tostring(child.encoded_bytes) .. " bytes an answer")
    end
    if child.window_dials ~= 0 then
        fail("the window needed new connections")
    end
    record.child = child
    result.per_op(child, requests)
end
