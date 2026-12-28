-- chacha20poly1305: --bytes in messages of --message bytes, sealed by the AEAD
-- (--part both), only encrypted (chacha20) or only authenticated (poly1305).
--
-- tls-bulk has all of it together with the record layer, twice for each record. Here
-- each part is by itself, so a change of one shows in full. chacha20 encrypts from block
-- 1, as in a record, with one cipher for all messages. poly1305 is everything for one
-- message: the state from its key, the message in one piece, the tag and the wiping.
-- both is Aead::seal with the five bytes of a record header, which adds the block that
-- the Poly1305 key comes from, and stitches the two together where the CPU has IFMA and
-- the message 1 KiB. So both is not the sum of the parts.
--
-- Which kernel runs depends on the CPU (--mask) and the size. chacha20_at_size= and
-- poly1305_at_size= name those of this size for the part by itself, which with --part
-- both may be the stitched code instead, and the kernel_ lines those of long messages. ChaCha20 leaves up to 128 bytes at the end to the scalar code, up to 64 with
-- AVX-512, and never enters a kernel for less. Poly1305 is scalar below 256 bytes, AVX2
-- from there and IFMA from 384. On a 64-bit target the scalar code takes two blocks at a time
-- from 64 bytes on and four from 512. --mask portable runs scalar code for everything.
--
-- The scalar ChaCha20 is made of rotates, which the default sandybridge build makes slow
-- on AMD hosts: compare it with --build x86-64 there (brokkr.d/benches.toml, data.build).
--
-- ns_per_message and ns_per_byte in record.kv are the window alone.
--
--   brokkr bench --dry-run chacha20poly1305 --part poly1305 --message 64,255,256,384,16384
--   brokkr bench chacha20poly1305 --part chacha20 --mask portable --build x86-64

local result = require("result")

local MIB = 1024 * 1024
-- By part, for about ten seconds or less at any size of 64 bytes or more, from
-- rough calibration runs.
local DEFAULT_BYTES = { chacha20 = 4096 * MIB, poly1305 = 8192 * MIB, both = 4096 * MIB }

local function bytes_for(params)
    if params.bytes ~= nil then
        return tonumber(params.bytes)
    end
    local message = tonumber(params.message)
    return math.floor(DEFAULT_BYTES[params.part] / message) * message
end

function validate(params)
    if params.bytes ~= nil and tonumber(params.bytes) % tonumber(params.message) ~= 0 then
        fail("--bytes " .. params.bytes .. " is not a multiple of --message " .. params.message)
    end
end

function bench(params, keys)
    local bytes = bytes_for(params)
    local r = binary_with(result.options(params.mask), "chacha20poly1305", {
        part = params.part,
        message = params.message,
        bytes = bytes,
    }):ok()
    local child = result.parse(r, {
        "setup_ms", "window_ms", "teardown_ms", "part", "message", "bytes", "messages",
        "chacha20_at_size", "poly1305_at_size",
    }, keys)
    if child.part ~= params.part or child.message ~= tonumber(params.message) then
        fail("the child ran other work than was asked for")
    end
    if child.bytes ~= bytes or child.messages ~= bytes / child.message then
        fail("the child took " .. tostring(child.messages) .. " messages and "
            .. tostring(child.bytes) .. " bytes, not " .. bytes .. " bytes")
    end
    record.child = child
    record.kv = {
        ns_per_message = child.window_ms * 1e6 / child.messages,
        ns_per_byte = child.window_ms * 1e6 / bytes,
    }
    result.per_op(child, child.messages)
end
