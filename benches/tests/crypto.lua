-- The crypto benches: each builds the argv its instrument reads, passes the
-- mask as STRAUMR_TEST_CPU (and none for --mask none), and parses the
-- instrument's key=value block into record.child, refusing a block that
-- does not answer what was asked.

local FIXTURES = project_root .. "/devtools/bench/fixtures/tls/"

local function identity_files(kind)
    return {
        [FIXTURES .. kind .. "/root.der"] = "",
        [FIXTURES .. kind .. "/leaf.der"] = "",
        [FIXTURES .. kind .. "/leaf-key.p8"] = "",
    }
end

local function block(lines)
    return table.concat(lines, "\n") .. "\n"
end

-- The words after `--NAME` in an argv, by NAME.
local function flags(argv)
    local t = {}
    local i = 2
    while argv[i] ~= nil do
        local name = string.match(argv[i], "^%-%-(.+)$")
        assert(name, "not a flag: " .. tostring(argv[i]))
        t[name] = argv[i + 1]
        i = i + 2
    end
    return t
end

local PHASES = { "setup_ms=1.000", "window_ms=50000.000", "teardown_ms=0.100" }

local function with_phases(lines)
    local all = {}
    for _, l in ipairs(lines) do all[#all + 1] = l end
    for _, l in ipairs(PHASES) do all[#all + 1] = l end
    return block(all)
end

-- tls-bulk

local BULK_KERNELS = { "kernel_gcm=fused-xmm", "kernel_chacha20=scalar", "kernel_poly1305=scalar" }

local function bulk_stderr(suite, bytes, records)
    local lines = {
        "suite=" .. suite, "protocol=TLSv1_2", "identity=ecdsa", "record_bytes=256",
        "bytes=" .. bytes, "sends=" .. records, "records=" .. records,
        "wire_bytes=" .. (bytes + records * 29), "reverse_bytes=0",
    }
    for _, k in ipairs(BULK_KERNELS) do lines[#lines + 1] = k end
    return with_phases(lines)
end

test("tls-bulk passes suite, record size, bytes and the identity files", function()
    local params = { "--suite", "tls12-ecdhe-ecdsa-chacha20", "--record-bytes", "256", "--bytes", "2560" }
    local r = run {
        bench = "tls-bulk", params = params, files = identity_files("ecdsa-p256"),
        calls = { { stderr = bulk_stderr("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", 2560, 10) } },
    }
    assert(r.outcome == "completed", r.reason)
    local call = r.calls[1]
    assert(call.argv[1] == "tls-bulk", call.argv[1])
    local f = flags(call.argv)
    assert(f.suite == "tls12-ecdhe-ecdsa-chacha20", tostring(f.suite))
    assert(f["record-bytes"] == "256", tostring(f["record-bytes"]))
    assert(f.bytes == "2560", tostring(f.bytes))
    assert(f.root == FIXTURES .. "ecdsa-p256/root.der", tostring(f.root))
    assert(f.leaf == FIXTURES .. "ecdsa-p256/leaf.der", tostring(f.leaf))
    assert(f.key == FIXTURES .. "ecdsa-p256/leaf-key.p8", tostring(f.key))
    assert(call.measured == true, "the call is not measured")
    assert(call.env.STRAUMR_TEST_CPU == "sandybridge", tostring(call.env.STRAUMR_TEST_CPU))
    assert(r.record.child.records == 10, tostring(r.record.child.records))
    assert(r.record.child.kernel_chacha20 == "scalar", tostring(r.record.child.kernel_chacha20))
    assert(r.record.child.window_ms == 50000, tostring(r.record.child.window_ms))
end)

test("tls-bulk defaults --bytes per suite to whole records", function()
    local params = { "--suite", "tls13-aes128-gcm", "--mask", "none" }
    local bytes = 192 * 1024 * 1024 * 1024
    local r = run {
        bench = "tls-bulk", params = params, files = identity_files("ecdsa-p256"),
        calls = { { stderr = bulk_stderr("TLS_AES_128_GCM_SHA256", bytes, bytes / 16384) } },
    }
    assert(r.outcome == "completed", r.reason)
    local f = flags(r.calls[1].argv)
    assert(f.bytes == tostring(bytes), tostring(f.bytes))
    assert(f["record-bytes"] == "16384", tostring(f["record-bytes"]))
    assert(r.calls[1].env.STRAUMR_TEST_CPU == nil, "mask none set STRAUMR_TEST_CPU")
end)

test("tls-bulk refuses a TLS 1.2 ECDSA suite with the RSA identity", function()
    local r = run {
        bench = "tls-bulk", params = { "--suite", "tls12-ecdhe-ecdsa-aes128-gcm", "--identity", "rsa2048" },
        files = identity_files("rsa2048"),
    }
    assert(r.stage == "validate" and r.outcome == "refused", r.stage .. " " .. r.outcome)
end)

test("tls-bulk refuses bytes that are not whole records", function()
    local r = run {
        bench = "tls-bulk", params = { "--record-bytes", "256", "--bytes", "1000" },
        files = identity_files("ecdsa-p256"),
    }
    assert(r.stage == "validate" and r.outcome == "refused", r.stage .. " " .. r.outcome)
end)

test("tls-bulk fails a child that negotiated another suite", function()
    local r = run {
        bench = "tls-bulk", params = { "--suite", "tls13-chacha20", "--record-bytes", "256", "--bytes", "2560" },
        files = identity_files("ecdsa-p256"),
        calls = { { stderr = bulk_stderr("TLS_AES_128_GCM_SHA256", 2560, 10) } },
    }
    assert(r.outcome == "failed", r.outcome)
    assert(string.find(r.reason, "negotiated", 1, true), r.reason)
end)

-- tls-handshake

local function handshake_stderr(count, aes, chacha)
    return with_phases({
        "order=aes-first",
        "offered=TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        "identity=ecdsa", "kernel_aes=soft", "handshakes=" .. count,
        "selected_aes128gcm=" .. aes, "selected_chacha20=" .. chacha,
    })
end

test("tls-handshake passes order, count and identity, and records the selection", function()
    local r = run {
        bench = "tls-handshake", params = { "--order", "chacha-first", "--count", "100", "--mask", "portable" },
        files = identity_files("ecdsa-p256"),
        calls = { { stderr = handshake_stderr(100, 100, 0) } },
    }
    assert(r.outcome == "completed", r.reason)
    local call = r.calls[1]
    assert(call.argv[1] == "tls-handshake", call.argv[1])
    local f = flags(call.argv)
    assert(f.order == "chacha-first", tostring(f.order))
    assert(f.count == "100", tostring(f.count))
    assert(f.key == FIXTURES .. "ecdsa-p256/leaf-key.p8", tostring(f.key))
    assert(call.env.STRAUMR_TEST_CPU == "portable", tostring(call.env.STRAUMR_TEST_CPU))
    assert(r.record.child.selected_aes128gcm == 100, tostring(r.record.child.selected_aes128gcm))
end)

test("tls-handshake fails selections that do not add up", function()
    local r = run {
        bench = "tls-handshake", params = { "--count", "100" },
        files = identity_files("ecdsa-p256"),
        calls = { { stderr = handshake_stderr(100, 60, 30) } },
    }
    assert(r.outcome == "failed", r.outcome)
end)

test("tls-handshake refuses the RSA identity", function()
    local r = run {
        bench = "tls-handshake", params = { "--identity", "rsa2048" },
        files = identity_files("rsa2048"),
    }
    assert(r.stage == "validate" and r.outcome == "refused", r.stage .. " " .. r.outcome)
end)

-- tls-key-exchange

local function key_exchange_stderr(work, shares, server, count, retried)
    return with_phases({
        "work=" .. work, "shares=" .. shares, "server=" .. server, "identity=ecdsa",
        "count=" .. count, "retried=" .. retried, "hello_bytes=0",
    })
end

test("tls-key-exchange passes work, shares, server, count and identity", function()
    local r = run {
        bench = "tls-key-exchange",
        params = { "--work", "handshake", "--shares", "hybrid", "--server", "x25519", "--count", "100" },
        files = identity_files("ecdsa-p256"),
        calls = { { stderr = key_exchange_stderr("handshake", "hybrid", "x25519", 100, 100) } },
    }
    assert(r.outcome == "completed", r.reason)
    local call = r.calls[1]
    assert(call.argv[1] == "tls-key-exchange", call.argv[1])
    local f = flags(call.argv)
    assert(f.work == "handshake" and f.shares == "hybrid" and f.server == "x25519", "wrong argv")
    assert(f.count == "100", tostring(f.count))
    assert(f.key == FIXTURES .. "ecdsa-p256/leaf-key.p8", tostring(f.key))
    assert(call.env.STRAUMR_TEST_CPU == "sandybridge", tostring(call.env.STRAUMR_TEST_CPU))
    assert(r.record.child.retried == 100, tostring(r.record.child.retried))
end)

test("tls-key-exchange fails a child whose handshakes differ or that ran other work", function()
    for _, stderr in ipairs({
        key_exchange_stderr("handshake", "hybrid-p384", "hybrid", 100, 7),
        key_exchange_stderr("handshake", "hybrid-p384", "hybrid", 100, 100),
        key_exchange_stderr("handshake", "p384", "hybrid", 100, 0),
        key_exchange_stderr("handshake", "hybrid-p384", "hybrid", 99, 0),
    }) do
        local r = run {
            bench = "tls-key-exchange", params = { "--work", "handshake", "--count", "100" },
            files = identity_files("ecdsa-p256"), calls = { { stderr = stderr } },
        }
        assert(r.outcome == "failed", r.outcome)
    end
end)

test("tls-key-exchange fails a missing retry and a child without ClientHellos", function()
    for _, case in ipairs({
        { "handshake", "x25519" },
        { "client-hello", "hybrid" },
    }) do
        local work, server = case[1], case[2]
        local r = run {
            bench = "tls-key-exchange",
            params = { "--work", work, "--server", server, "--count", "100" },
            files = identity_files("ecdsa-p256"),
            calls = { { stderr = key_exchange_stderr(work, "hybrid-p384", server, 100, 0) } },
        }
        assert(r.outcome == "failed", r.outcome)
    end
end)

-- digest

local function digest_stderr(algo, bytes, updates)
    return with_phases({
        "algo=" .. algo, "chunk=64", "kernel_sha256=scalar",
        "bytes=" .. bytes, "updates=" .. updates, "digest_prefix=x0123456789abcdef",
    })
end

test("digest passes algo, chunk and bytes, and keeps the digest as text", function()
    local r = run {
        bench = "digest", params = { "--algo", "sha512", "--chunk", "64", "--bytes", "6400" },
        calls = { { stderr = digest_stderr("sha512", 6400, 100) } },
    }
    assert(r.outcome == "completed", r.reason)
    local f = flags(r.calls[1].argv)
    assert(r.calls[1].argv[1] == "digest", r.calls[1].argv[1])
    assert(f.algo == "sha512" and f.chunk == "64" and f.bytes == "6400", "wrong argv")
    assert(r.calls[1].env.STRAUMR_TEST_CPU == "sandybridge", "no mask")
    assert(r.record.child.digest_prefix == "x0123456789abcdef", tostring(r.record.child.digest_prefix))
end)

test("digest defaults --bytes per algorithm", function()
    local bytes = 16 * 1024 * 1024 * 1024
    local r = run {
        bench = "digest", params = {},
        calls = { { stderr = digest_stderr("sha256", bytes, bytes / 16384) } },
    }
    assert(r.outcome == "completed", r.reason)
    assert(flags(r.calls[1].argv).bytes == tostring(bytes), "wrong default bytes")
end)

test("digest refuses bytes that are not whole chunks", function()
    local r = run { bench = "digest", params = { "--chunk", "64", "--bytes", "100" } }
    assert(r.stage == "validate" and r.outcome == "refused", r.stage .. " " .. r.outcome)
end)

-- mlkem

test("mlkem passes op and count", function()
    local r = run {
        bench = "mlkem", params = { "--op", "decapsulate", "--count", "1000" },
        calls = { { stderr = with_phases({
            "op=decapsulate", "kernel_keccak_x4=scalar", "count=1000", "fold=17",
        }) } },
    }
    assert(r.outcome == "completed", r.reason)
    local f = flags(r.calls[1].argv)
    assert(r.calls[1].argv[1] == "mlkem", r.calls[1].argv[1])
    assert(f.op == "decapsulate" and f["param-set"] == nil and f.count == "1000", "wrong argv")
    assert(r.record.child.kernel_keccak_x4 == "scalar", tostring(r.record.child.kernel_keccak_x4))
end)

test("mlkem fails a child that ran another count", function()
    local r = run {
        bench = "mlkem", params = { "--count", "1000" },
        calls = { { stderr = with_phases({
            "op=keygen", "kernel_keccak_x4=scalar", "count=999", "fold=0",
        }) } },
    }
    assert(r.outcome == "failed", r.outcome)
end)

-- ct-eq

local function ct_stderr(len, equal, count, matched)
    return with_phases({
        "len=" .. len, "equal=" .. equal, "count=" .. count, "bytes=" .. (count * len), "matched=" .. matched,
    })
end

test("ct-eq passes length, equality and count", function()
    local r = run {
        bench = "ct-eq", params = { "--len", "47", "--equal", "no", "--count", "1000" },
        calls = { { stderr = ct_stderr(47, "no", 1000, 0) } },
    }
    assert(r.outcome == "completed", r.reason)
    local f = flags(r.calls[1].argv)
    assert((r.calls[1].env or {}).STRAUMR_TEST_CPU == nil, "unexpected mask")
    assert(r.calls[1].argv[1] == "ct-eq", r.calls[1].argv[1])
    assert(f.len == "47" and f.equal == "no" and f.count == "1000", "wrong argv")
    assert(r.record.child.matched == 0, tostring(r.record.child.matched))
end)

test("ct-eq defaults the count to 240e9 bytes of comparisons", function()
    local r = run {
        bench = "ct-eq", params = { "--len", "48" },
        calls = { { stderr = ct_stderr(48, "yes", 5000000000, 5000000000) } },
    }
    assert(r.outcome == "completed", r.reason)
    assert(flags(r.calls[1].argv).count == "5000000000", tostring(flags(r.calls[1].argv).count))
end)
