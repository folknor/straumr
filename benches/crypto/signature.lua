-- signature: --count signatures, verifications or new keys of one kind.
--
-- sign goes through LocalSigner, which is what a TLS 1.3 handshake runs for a key in
-- the process, with the memory it takes for it. So the check that an RSA signature
-- is right, made before it leaves, is in the time, and a check of ECDSA signatures
-- would be, on whichever layer below the handshake it is added. verify goes through
-- the signature registry, as a peer does. The message has the 130 bytes of a
-- CertificateVerify over a SHA-256 transcript. RSA signs with PSS and SHA-256.
-- keygen is the key from its seed or scalar, with the public half.
--
-- The keys, the messages and the randomness are fixed and follow from the number of
-- the operation. An ML-DSA signature takes a random number of attempts, so its cost
-- varies from one to the next, but every run and every number of threads has the
-- same ones, unless a revision uses its randomness otherwise. The randomness is
-- drawn before the window: what the system's source costs is not in the time.
--
-- --threads share one key and split the count, so with enough CPUs the wall goes
-- down as they go up, and ops_per_second in record.kv up. An RSA key keeps the
-- blinding for its next signature, and a thread that finds another at it makes its
-- own, which is dearer. cache_busy= counts how often, busy_per_op in record.kv is
-- that per signature. One thread never finds it busy. Compare --key ecdsa-p256 at
-- the same thread count, which shares nothing, to see what the machine itself loses
-- to more threads.
--
-- The default count is the same for every number of threads, and about 15 seconds
-- on one. verify makes 64 signatures in setup, which are in the ranked wall: half a
-- second for RSA-4096. us_per_op in record.kv is the window alone.
--
--   brokkr bench --dry-run signature --key rsa2048 --threads 4
--   brokkr bench --rounds 6 --commit A --commit B signature --key rsa2048,rsa3072
--   brokkr bench --rounds 3 --versus threads signature --key rsa2048 --threads 1,2,4,8

local result = require("result")

-- Operations by key, from rough calibration runs. All are multiples of 960
-- or 1920, so of the usual numbers of threads.
local DEFAULT_COUNT = {
    ["ecdsa-p256"] = { sign = 768000, verify = 240000, keygen = 1152000 },
    ["ecdsa-p384"] = { sign = 144000, verify = 38400, keygen = 211200 },
    rsa2048 = { sign = 15360, verify = 384000 },
    rsa3072 = { sign = 4800, verify = 240000 },
    rsa4096 = { sign = 1920, verify = 115200 },
    mldsa44 = { sign = 43200, verify = 153600, keygen = 192000 },
    mldsa65 = { sign = 28800, verify = 96000, keygen = 96000 },
    mldsa87 = { sign = 28800, verify = 67200, keygen = 67200 },
}

local SCHEMES = {
    ["ecdsa-p256"] = "x0403", ["ecdsa-p384"] = "x0503",
    rsa2048 = "x0804", rsa3072 = "x0804", rsa4096 = "x0804",
    mldsa44 = "x0904", mldsa65 = "x0905", mldsa87 = "x0906",
}

local function count_for(params, keys)
    if params.count ~= nil then
        return tonumber(params.count)
    end
    return DEFAULT_COUNT[keys.key][params.op]
end

function validate(params, keys)
    if DEFAULT_COUNT[keys.key][params.op] == nil then
        fail("--op keygen is not for RSA")
    end
    local count = count_for(params, keys)
    if count % tonumber(params.threads) ~= 0 then
        fail("--count " .. count .. " is not a multiple of --threads " .. params.threads)
    end
end

function bench(params, keys)
    local count = count_for(params, keys)
    local pem = nil
    if string.sub(keys.key, 1, 3) == "rsa" then
        pem = params.pem.file
    end
    local r = binary_with(result.options(params.mask), "signature", {
        op = params.op,
        key = keys.key,
        pem = pem,
        threads = params.threads,
        count = count,
    }):ok()
    local child = result.parse(r, {
        "setup_ms", "window_ms", "teardown_ms", "op", "key", "scheme", "signature_bytes",
        "threads", "count",
    }, keys)
    if child.op ~= params.op or child.key ~= keys.key
        or child.threads ~= tonumber(params.threads) then
        fail("the child ran other work than was asked for")
    end
    if child.count ~= count then
        fail("the child ran " .. tostring(child.count) .. " operations, not " .. count)
    end
    if child.scheme ~= SCHEMES[keys.key] then
        fail("the child signed with " .. tostring(child.scheme))
    end
    if pem ~= nil and child.cache_busy == nil then
        fail("the child did not count the use of the blinding cache")
    end
    record.child = child
    record.kv = {
        us_per_op = child.window_ms * 1000 / count,
        ops_per_second = count * 1000 / child.window_ms,
    }
    if child.cache_busy ~= nil then
        record.kv.busy_per_op = child.cache_busy / count
    end
    result.per_op(child, count)
end
