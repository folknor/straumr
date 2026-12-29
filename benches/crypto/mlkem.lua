-- mlkem: --count deterministic ML-KEM-768 operations, or with --set 1024
-- ML-KEM-1024 ones, of one --op through
-- the public straumr_crypto::mlkem API: keygen (from_seeds, a fresh seed each
-- time), encapsulate (encapsulate_deterministic, a fresh message each time)
-- or decapsulate (one ciphertext, checked outside the window to recover the
-- encapsulated secret). ML-KEM is the public caller of the multi-lane
-- Keccak, so the wall moves with kernel_keccak_widest. Sandy Bridge runs
-- scalar Keccak because the four-way kernel requires AVX2 and the
-- eight-way kernel requires AVX-512.
--
-- --mask (STRAUMR_TEST_CPU, sandybridge by default) picks the dispatch the
-- Sandy Bridge baseline would get. kernel_keccak_widest= names the widest
-- available batch. Shorter jobs may use narrower kernels. A masked run on newer
-- silicon measures that dispatch on that silicon, not Sandy Bridge timing.
-- The default count is sized for roughly a minute on a modern x86 host.
-- fold= is the XOR of one byte of every result, so the work is consumed.
--
-- Without --set nothing is passed on, so runs of ML-KEM-768 pair with those from
-- before there was a choice, and revisions from then still run.
--
--   brokkr bench --dry-run mlkem --op decapsulate --mask none

local result = require("result")

function bench(params, keys)
    local r = binary_with(result.options(params.mask), "mlkem", {
        op = params.op,
        count = params.count,
        set = params.set,
    }):ok()
    local child = result.parse(r, {
        "setup_ms", "window_ms", "teardown_ms", "op", "count", "fold",
        "kernel_keccak_widest",
    }, keys)
    if child.op ~= params.op then
        fail("the child ran " .. tostring(child.op) .. ", not " .. params.op)
    end
    if child.count ~= tonumber(params.count) then
        fail("the child ran " .. tostring(child.count) .. " operations, not " .. params.count)
    end
    if params.set ~= nil and child.public_key_bytes ~= 1568 then
        fail("the child did not run ML-KEM-1024")
    end
    record.child = child
    result.per_op(child, child.count)
end
