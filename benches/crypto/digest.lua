-- digest: one streaming hash of --algo over --bytes, fed in --chunk-byte
-- update calls through the public straumr_tls::hash API, the digest consumed
-- through black_box. The wall is the compression function's cost for that
-- algorithm under the dispatch the mask allows (PERF-001: SHA-1 and SHA-256
-- need SHA-NI, SHA-512 AVX2+BMI, none of which Sandy Bridge has).
--
-- --mask (STRAUMR_TEST_CPU, sandybridge by default) picks the dispatch the
-- Sandy Bridge baseline would get; kernel_sha1=, kernel_sha256= and
-- kernel_sha512= (SHA-384 too) name what was selected, and with --evidence
-- on the *_blocks counters show which backend compressed the blocks. A
-- masked run on newer silicon measures that dispatch on that silicon, not
-- Sandy Bridge timing. SHA3-256 and SHAKE128 are scalar Keccak everywhere.
--
-- Unset, --bytes is sized per algorithm so the window is roughly a minute
-- on a modern x86 host under the sandybridge mask, rounded down to whole
-- chunks. digest_prefix= is the first eight output bytes, the same for
-- every run of one algo, chunk and byte count.
--
--   brokkr bench --dry-run digest --algo sha512 --chunk 64

local result = require("result")

-- From calibration runs of 1 GiB in 16 KiB updates: SHA-1 2.0 s, SHA-256
-- 4.0 s, SHA-512 2.5 s (SHA-384 shares its compression), SHA3-256 2.4 s,
-- SHAKE128 1.9 s.
local GIB = 1024 * 1024 * 1024
local DEFAULT_BYTES = {
    sha1 = 32 * GIB,
    sha256 = 16 * GIB,
    sha384 = 24 * GIB,
    sha512 = 24 * GIB,
    ["sha3-256"] = 24 * GIB,
    shake128 = 32 * GIB,
}

local function bytes_for(params)
    if params.bytes ~= nil then
        return tonumber(params.bytes)
    end
    local chunk = tonumber(params.chunk)
    return math.floor(DEFAULT_BYTES[params.algo] / chunk) * chunk
end

function validate(params)
    if params.bytes ~= nil and tonumber(params.bytes) % tonumber(params.chunk) ~= 0 then
        fail("--bytes " .. params.bytes .. " is not a multiple of --chunk " .. params.chunk)
    end
end

function bench(params)
    local bytes = bytes_for(params)
    local r = binary_with(result.options(params.mask), "digest", {
        algo = params.algo,
        chunk = params.chunk,
        bytes = bytes,
    }):ok()
    local child = result.parse(r, {
        "setup_ms", "window_ms", "teardown_ms", "algo", "bytes", "updates",
        "digest_prefix", "kernel_sha256",
    })
    if child.algo ~= params.algo then
        fail("the child hashed " .. tostring(child.algo) .. ", not " .. params.algo)
    end
    if child.bytes ~= bytes then
        fail("the child hashed " .. tostring(child.bytes) .. " bytes, not " .. bytes)
    end
    record.child = child
end
