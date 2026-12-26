-- digest: one streaming hash of --algo over --bytes, fed in --chunk-byte
-- update calls through the public straumr_crypto::hash API, the digest consumed
-- through black_box. The wall is the compression function's cost for that
-- algorithm under the dispatch the mask allows. The sandybridge mask
-- exercises the SHA-2 message schedules available without SHA-NI or AVX2.
-- Compare tiers with --build x86-64 because the default sandybridge
-- build's rotates are slow on AMD hosts (brokkr.d/benches.toml, data.build).
--
-- --mask (STRAUMR_TEST_CPU, sandybridge by default) picks the dispatch the
-- Sandy Bridge baseline would get; kernel_sha1=, kernel_sha256= and
-- kernel_sha512= (SHA-384 too) name what was selected. SHA-512 selects by
-- call size: --chunk 128 runs kernel_sha512_one_block= instead. A masked run
-- on newer silicon measures that dispatch on that silicon, not Sandy Bridge
-- timing. SHA3-256 and SHAKE128 are scalar Keccak everywhere.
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

function bench(params, keys)
    local bytes = bytes_for(params)
    local r = binary_with(result.options(params.mask), "digest", {
        algo = params.algo,
        chunk = params.chunk,
        bytes = bytes,
    }):ok()
    local child = result.parse(r, {
        "setup_ms", "window_ms", "teardown_ms", "algo", "bytes", "updates",
        "digest_prefix", "kernel_sha256",
    }, keys)
    if child.algo ~= params.algo then
        fail("the child hashed " .. tostring(child.algo) .. ", not " .. params.algo)
    end
    if child.bytes ~= bytes then
        fail("the child hashed " .. tostring(child.bytes) .. " bytes, not " .. bytes)
    end
    record.child = child
    result.per_op(child, child.updates)
end
