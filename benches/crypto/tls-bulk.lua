-- tls-bulk: application data one way, client to server, through an
-- in-memory straumr_tls::tls::Connection pair, both sides restricted to the
-- one --suite. The handshake and the post-handshake flights are setup; the
-- window is --bytes of plaintext sent in --record-bytes pieces, each one
-- sealed by the client and opened by the server, so the wall is the
-- record path's seal + open cost for that suite.
--
-- --mask (STRAUMR_TEST_CPU, sandybridge by default) picks the dispatch the
-- Sandy Bridge baseline would get; the child prints kernel_NAME= lines
-- naming what was selected (read kernel_gcm, kernel_chacha20 and
-- kernel_poly1305). A masked run on newer silicon measures that dispatch on
-- that silicon, not Sandy Bridge timing.
--
-- The sandybridge mask allows AES-NI for AES-GCM and four-way ChaCha20
-- for large records. Poly1305 stays scalar. Compare suites at the same
-- record size because small records pay more per byte for framing.
--
-- Which record sizes reach which code of ChaCha20-Poly1305. TLS 1.3 adds a byte
-- to each record, so --record-bytes N is a message of N + 1:
--   sandybridge  The 4-way cipher does 256 bytes a pass. What is left goes through
--                one partial pass if it is over 128 bytes, and block by block if
--                not. The partial pass has its own keystream buffer, which is wiped
--                for each record. 200 takes it; 256 and 16384 leave one byte over.
--   haswell      The 8-way cipher does 512 bytes a pass and has the same limit of
--                128, and Poly1305 has a kernel from 256 bytes up, with eight powers
--                to derive and wipe for each record. 256 takes the partial pass, its
--                scratch for a cut half block and that kernel. 200 takes the partial
--                pass and scalar Poly1305. 16384 takes whole passes, the kernel and
--                one byte by itself.
-- What a record costs once shows best at the small size that takes the path, and
-- hardly at 16384. Such a change shows in the time of the whole record: run
-- tls13-aes128-gcm at the same size as a control, since the revisions can differ
-- in the record layer too.
--
-- The record carries suite=, protocol=, bytes=, records= and wire_bytes=.
--
--   brokkr bench --dry-run tls-bulk --suite tls12-ecdhe-ecdsa-chacha20 --record-bytes 256

local result = require("result")

-- Default plaintext bytes by AEAD and record size, before rounding down to
-- a whole number of records. Sized for a window of about a minute under the
-- default build and mask (sandybridge) on a recent x86 host, where the
-- calibration runs measured about 3.3 GB/s for AES-GCM and 257 MB/s for
-- ChaCha20-Poly1305 with full records, and 930 MB/s and 168 MB/s with
-- 256-byte ones. Without the mask an AVX2 ChaCha20 runs several times
-- faster; give --bytes for a longer window there.
local GIB = 1024 * 1024 * 1024
local DEFAULT_BYTES = {
    aes = { full = 192 * GIB, small = 56 * GIB },
    chacha = { full = 16 * GIB, small = 10 * GIB },
}

local SUITE_NAMES = {
    ["tls13-aes128-gcm"] = "TLS_AES_128_GCM_SHA256",
    ["tls13-aes256-gcm"] = "TLS_AES_256_GCM_SHA384",
    ["tls13-chacha20"] = "TLS_CHACHA20_POLY1305_SHA256",
    ["tls12-ecdhe-ecdsa-aes128-gcm"] = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    ["tls12-ecdhe-ecdsa-chacha20"] = "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
}

local function bytes_for(params)
    local record = tonumber(params["record-bytes"])
    if params.bytes ~= nil then
        return tonumber(params.bytes)
    end
    local aead = "aes"
    if string.find(params.suite, "chacha", 1, true) then aead = "chacha" end
    local size = "small"
    if record >= 4096 then size = "full" end
    local total = DEFAULT_BYTES[aead][size]
    return math.floor(total / record) * record
end

function validate(params, keys)
    if keys.identity == "mldsa65" then
        fail("--identity mldsa65 needs the private policy, which only tls-negotiation has")
    end
    if string.sub(params.suite, 1, 5) == "tls12" and keys.identity ~= "ecdsa-p256" then
        fail("--suite " .. params.suite .. " is ECDHE-ECDSA and needs --identity ecdsa-p256")
    end
    if params.bytes ~= nil then
        local bytes = tonumber(params.bytes)
        local record = tonumber(params["record-bytes"])
        if bytes % record ~= 0 then
            fail("--bytes " .. params.bytes .. " is not a multiple of --record-bytes " .. params["record-bytes"])
        end
    end
end

function bench(params, keys)
    local bytes = bytes_for(params)
    local r = binary_with(result.options(params.mask), "tls-bulk", {
        suite = params.suite,
        ["record-bytes"] = params["record-bytes"],
        bytes = bytes,
        root = params.root.file,
        leaf = params.leaf.file,
        key = params.key.file,
    }):ok()
    local child = result.parse(r, {
        "setup_ms", "window_ms", "teardown_ms", "suite", "protocol", "bytes",
        "record_bytes", "sends",
        "records", "wire_bytes", "kernel_gcm", "kernel_chacha20", "kernel_poly1305",
    }, keys)
    if child.suite ~= SUITE_NAMES[params.suite] then
        fail("the child negotiated " .. tostring(child.suite) .. ", not " .. SUITE_NAMES[params.suite])
    end
    if child.bytes ~= bytes then
        fail("the child moved " .. tostring(child.bytes) .. " bytes, not " .. bytes)
    end
    local sends = bytes / tonumber(params["record-bytes"])
    if child.record_bytes ~= tonumber(params["record-bytes"]) or child.sends ~= sends then
        fail("the child sent " .. tostring(child.sends) .. " times " .. tostring(child.record_bytes)
            .. " bytes")
    end
    local protocol = "TLSv1_" .. string.sub(params.suite, 5, 5)
    if child.protocol ~= protocol then
        fail("the child spoke " .. tostring(child.protocol) .. ", not " .. protocol)
    end
    if child.records < child.bytes / tonumber(params["record-bytes"]) then
        fail("the child sent " .. child.records .. " records for " .. child.bytes .. " bytes")
    end
    record.child = child
    result.per_op(child, child.sends)
end
