-- mlkem: --count deterministic ML-KEM-768 operations of one --op through
-- the public straumr_tls::mlkem API: keygen (from_seeds, a fresh seed each
-- time), encapsulate (encapsulate_deterministic, a fresh message each time)
-- or decapsulate (one ciphertext, checked outside the window to recover the
-- encapsulated secret). ML-KEM is the public caller of the multi-lane
-- Keccak, so the wall moves with kernel_keccak_x4 (PERF-001: the 4-way
-- kernel needs AVX2, which Sandy Bridge lacks).
--
-- --mask (STRAUMR_TEST_CPU, sandybridge by default) picks the dispatch the
-- Sandy Bridge baseline would get; with --evidence on, keccak_x4_*,
-- keccak_x8_* and keccak_scalar_permutations= show which sponge did the
-- work. A masked run on newer silicon measures that dispatch on that
-- silicon, not Sandy Bridge timing. The default count is sized for roughly
-- a minute on a modern x86 host. fold= is the XOR of one byte of every
-- result, so the work is consumed.
--
--   brokkr bench --dry-run mlkem --op decapsulate --mask none

local result = require("result")

function bench(params)
    local r = binary_with(result.options(params.mask), "mlkem", {
        op = params.op,
        ["param-set"] = params["param-set"],
        count = params.count,
    }):ok()
    local child = result.parse(r, {
        "setup_ms", "window_ms", "teardown_ms", "op", "param_set", "count", "fold",
        "kernel_keccak_x4",
    })
    if child.op ~= params.op then
        fail("the child ran " .. tostring(child.op) .. ", not " .. params.op)
    end
    if child.count ~= tonumber(params.count) then
        fail("the child ran " .. tostring(child.count) .. " operations, not " .. params.count)
    end
    record.child = child
end
