-- The crypto benches: each builds the argv its instrument reads, passes the
-- mask as STRAUMR_TEST_CPU (and host for --mask none), and parses the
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

local BULK_KERNELS = { "kernel_gcm=aes+pclmulqdq+ssse3", "kernel_chacha20=portable", "kernel_poly1305=portable" }

local function bulk_stderr(suite, bytes, records, changes)
    local old = string.find(suite, "ECDHE", 1, true) ~= nil
    local all = {
        suite = suite, protocol = old and "TLSv1_2" or "TLSv1_3", identity = "ecdsa",
        record_bytes = bytes / records, bytes = bytes, sends = records, records = records,
        wire_bytes = bytes + records * (old and 21 or 22), reverse_bytes = 0,
    }
    for key, value in pairs(changes or {}) do all[key] = value end
    local lines = {}
    for key, value in pairs(all) do lines[#lines + 1] = key .. "=" .. value end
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
    assert(r.record.child.kernel_chacha20 == "portable", tostring(r.record.child.kernel_chacha20))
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
    assert(r.calls[1].env.STRAUMR_TEST_CPU == "host", "mask none must override inherited masks")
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

test("tls-bulk fails a child that sent other records or spoke another version", function()
    for _, changes in ipairs({
        { protocol = "TLSv1_2" }, { record_bytes = 128 }, { sends = 9 }, { records = 9 },
        { bytes = 2304 },
    }) do
        local r = run {
            bench = "tls-bulk", params = { "--record-bytes", "256", "--bytes", "2560" },
            files = identity_files("ecdsa-p256"),
            calls = { { stderr = bulk_stderr("TLS_CHACHA20_POLY1305_SHA256", 2560, 10, changes) } },
        }
        assert(r.stage == "bench" and r.outcome == "failed", r.stage .. " " .. r.outcome)
    end
end)

-- tls-handshake

local function handshake_stderr(count, aes, chacha)
    return with_phases({
        "order=aes-first",
        "offered=TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        "identity=ecdsa", "kernel_aes=portable", "handshakes=" .. count,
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
        params = { "--work", "handshake", "--shares", "hybrid", "--server", "secp384r1mlkem1024", "--count", "100" },
        files = identity_files("ecdsa-p256"),
        calls = { { stderr = key_exchange_stderr("handshake", "hybrid", "secp384r1mlkem1024", 100, 100) } },
    }
    assert(r.outcome == "completed", r.reason)
    local call = r.calls[1]
    assert(call.argv[1] == "tls-key-exchange", call.argv[1])
    local f = flags(call.argv)
    assert(f.work == "handshake" and f.shares == "hybrid" and f.server == "secp384r1mlkem1024", "wrong argv")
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
        { "handshake", "secp384r1mlkem1024" },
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

test("the older TLS benches refuse the ML-DSA identity", function()
    for _, name in ipairs({ "tls-bulk", "tls-handshake", "tls-key-exchange" }) do
        local r = run {
            bench = name, params = { "--identity", "mldsa65" }, files = identity_files("mldsa65"),
        }
        assert(r.stage == "validate" and r.outcome == "refused", name .. " " .. r.stage)
    end
end)

-- tls-negotiation

local function both_identities(kind)
    local files = identity_files(kind)
    files[FIXTURES .. kind .. "/client-root.der"] = ""
    files[FIXTURES .. kind .. "/client-leaf.der"] = ""
    return files
end

-- What the child prints for 100 handshakes, with `changes` over a default one.
local function negotiation_stderr(changes)
    local all = {
        versions = "both", group = "default", outcome = "completed", client_auth = "no",
        identity = "ecdsa-p256", profile = "public", client_versions = "TLSv1_3:TLSv1_2",
        server_versions = "TLSv1_3:TLSv1_2", agreed_version = "TLSv1_3",
        agreed_group = "X25519MLKEM768", count = 100, retried = 0,
        client_bytes = 200000, server_bytes = 210000,
    }
    for key, value in pairs(changes or {}) do all[key] = value end
    local lines = {}
    for key, value in pairs(all) do lines[#lines + 1] = key .. "=" .. value end
    return with_phases(lines)
end

test("tls-negotiation passes its settings and both identities", function()
    local r = run {
        bench = "tls-negotiation",
        params = { "--versions", "server-tls12", "--group", "p384", "--identity", "rsa3072",
            "--client-auth", "yes", "--count", "100" },
        files = both_identities("rsa3072"),
        calls = { { stderr = negotiation_stderr({
            versions = "server-tls12", group = "p384", identity = "rsa3072", client_auth = "yes",
            agreed_version = "TLSv1_2", agreed_group = "secp384r1", server_versions = "TLSv1_2",
        }) } },
    }
    assert(r.outcome == "completed", r.reason)
    local call = r.calls[1]
    assert(call.argv[1] == "tls-negotiation", call.argv[1])
    local f = flags(call.argv)
    assert(f.versions == "server-tls12" and f.group == "p384", "wrong argv")
    assert(f.outcome == "completed" and f["client-auth"] == "yes" and f.count == "100", "wrong argv")
    assert(f.root == FIXTURES .. "rsa3072/root.der", tostring(f.root))
    assert(f.leaf == FIXTURES .. "rsa3072/leaf.der", tostring(f.leaf))
    assert(f.key == FIXTURES .. "rsa3072/leaf-key.p8", tostring(f.key))
    assert(f["client-root"] == FIXTURES .. "rsa3072/client-root.der", tostring(f["client-root"]))
    assert(f["client-leaf"] == FIXTURES .. "rsa3072/client-leaf.der", tostring(f["client-leaf"]))
    assert(call.measured == true, "the call is not measured")
    assert(call.env.STRAUMR_TEST_CPU == "sandybridge", tostring(call.env.STRAUMR_TEST_CPU))
    assert(r.record.kv.server_bytes_per_handshake == 2100, "wrong bytes")
end)

test("tls-negotiation fails handshakes that took another way", function()
    for _, case in ipairs({
        { {}, { agreed_version = "TLSv1_2" } },
        { {}, { client_versions = "TLSv1_3" } },
        { {}, { server_versions = "TLSv1_3" } },
        { { "--versions", "server-tls12" },
            { versions = "server-tls12", agreed_version = "TLSv1_2" } },
        { { "--group", "p384" }, { group = "p384", agreed_group = "secp384r1", retried = 100 } },
        { { "--group", "p384" }, { group = "p384" } },
        { { "--outcome", "no-group" }, {} },
        { { "--client-auth", "yes" }, {} },
        { {}, { identity = "rsa2048" } },
        { {}, { count = 99 } },
        { {}, { client_bytes = 0 } },
    }) do
        local params = { "--count", "100" }
        for _, word in ipairs(case[1]) do params[#params + 1] = word end
        local r = run {
            bench = "tls-negotiation", params = params, files = both_identities("ecdsa-p256"),
            calls = { { stderr = negotiation_stderr(case[2]) } },
        }
        assert(r.stage == "bench" and r.outcome == "failed", r.stage .. " " .. r.outcome)
    end
end)

test("tls-negotiation refuses settings that cannot go together", function()
    for _, case in ipairs({
        { "mldsa65" },
        { "mldsa65", "--versions", "tls13", "--group", "p384" },
        { "ecdsa-p256", "--versions", "tls13", "--group", "secp384r1mlkem1024" },
        { "ecdsa-p384", "--group", "secp384r1mlkem1024" },
        { "ecdsa-p256", "--versions", "client-tls12", "--group", "x25519mlkem768" },
        { "ecdsa-p256", "--group", "x25519mlkem768" },
        { "ecdsa-p256", "--outcome", "unknown-issuer", "--client-auth", "yes" },
        { "ecdsa-p256", "--outcome", "no-certificate", "--group", "p384" },
        { "rsa2048", "--outcome", "no-group" },
    }) do
        local params = { "--identity", case[1] }
        for i = 2, #case do params[#params + 1] = case[i] end
        local r = run {
            bench = "tls-negotiation", params = params, files = both_identities(case[1]),
        }
        assert(r.stage == "validate" and r.outcome == "refused", r.stage .. " " .. r.outcome)
    end
end)

test("p256-arithmetic verifies operation and count", function()
    for _, case in ipairs({ { "add", 100, "completed" }, { "double", 100, "failed" }, { "add", 99, "failed" } }) do
        local r = run {
            bench = "p256-arithmetic", params = { "--part", "add", "--count", "100" },
            calls = { { stderr = with_phases({ "part=" .. case[1], "count=" .. case[2] }) } },
        }
        assert(r.outcome == case[3], tostring(r.reason))
        local f = flags(r.calls[1].argv)
        assert(f.part == "add" and f.count == "100", "wrong argv")
    end
end)

-- signature and key-agreement

local RSA = project_root .. "/devtools/bench/fixtures/rsa/"

local function signature_stderr(op, key, threads, count, busy, scheme)
    local lines = {
        "op=" .. op, "key=" .. key, "scheme=" .. (scheme or "x0804"), "signature_bytes=256",
        "threads=" .. threads, "count=" .. count, "fold=1",
    }
    if busy ~= nil then lines[#lines + 1] = "cache_busy=" .. busy end
    return with_phases(lines)
end

test("signature passes the RSA key and the threads, and counts the busy cache", function()
    local r = run {
        bench = "signature", params = { "--key", "rsa2048", "--threads", "4", "--count", "1000" },
        files = { [RSA .. "rsa2048.pem"] = "" },
        calls = { { stderr = signature_stderr("sign", "rsa2048", 4, 1000, 250) } },
    }
    assert(r.outcome == "completed", r.reason)
    local f = flags(r.calls[1].argv)
    assert(r.calls[1].argv[1] == "signature", r.calls[1].argv[1])
    assert(f.op == "sign" and f.key == "rsa2048" and f.threads == "4", "wrong argv")
    assert(f.count == "1000" and f.pem == RSA .. "rsa2048.pem", "wrong argv")
    assert(r.record.kv.busy_per_op == 0.25, tostring(r.record.kv.busy_per_op))
    assert(r.record.kv.ops_per_second == 20, tostring(r.record.kv.ops_per_second))
end)

test("signature passes no file for a key that has none", function()
    local r = run {
        bench = "signature",
        params = { "--key", "mldsa87", "--op", "keygen", "--count", "10" },
        calls = { { stderr = signature_stderr("keygen", "mldsa87", 1, 10, nil, "x0906") } },
    }
    assert(r.outcome == "completed", r.reason)
    assert(flags(r.calls[1].argv).pem == nil, "a file")
    assert(r.record.kv.busy_per_op == nil, "no RSA key, no cache")
end)

test("signature refuses RSA key generation and a count that does not split", function()
    for _, params in ipairs({
        { "--key", "rsa2048", "--op", "keygen" },
        { "--key", "rsa2048", "--op", "keygen", "--count", "1" },
        { "--key", "rsa2048", "--threads", "3", "--count", "100" },
    }) do
        local r = run {
            bench = "signature", params = params, files = { [RSA .. "rsa2048.pem"] = "" },
        }
        assert(r.stage == "validate" and r.outcome == "refused", r.stage .. " " .. r.outcome)
    end
end)

test("signature fails a child that ran other work or did not count", function()
    for _, stderr in ipairs({
        signature_stderr("verify", "rsa2048", 1, 100, 0),
        signature_stderr("sign", "rsa3072", 1, 100, 0),
        signature_stderr("sign", "rsa2048", 2, 100, 0),
        signature_stderr("sign", "rsa2048", 1, 99, 0),
        signature_stderr("sign", "rsa2048", 1, 100),
        signature_stderr("sign", "rsa2048", 1, 100, 0, "x0805"),
    }) do
        local r = run {
            bench = "signature", params = { "--key", "rsa2048", "--count", "100" },
            files = { [RSA .. "rsa2048.pem"] = "" }, calls = { { stderr = stderr } },
        }
        assert(r.stage == "bench" and r.outcome == "failed", r.stage .. " " .. r.outcome)
    end
end)

test("key-agreement passes group and count, and fails another curve", function()
    for _, case in ipairs({ { 65, "completed" }, { 97, "failed" } }) do
        local r = run {
            bench = "key-agreement", params = { "--group", "p256", "--count", "100" },
            calls = { { stderr = with_phases({
                "group=p256", "share_bytes=" .. case[1], "count=100", "fold=3", "kernel_x25519=portable",
            }) } },
        }
        assert(r.stage == "bench" and r.outcome == case[2], tostring(r.reason))
        local f = flags(r.calls[1].argv)
        assert(f.group == "p256" and f.count == "100", "wrong argv")
    end
end)

-- digest

local function digest_stderr(algo, bytes, updates)
    return with_phases({
        "algo=" .. algo, "chunk=64", "kernel_sha256=portable",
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

-- chacha20poly1305

local function parts_stderr(part, message, bytes, messages)
    return with_phases({
        "part=" .. part, "message=" .. message, "chacha20_at_size=avx",
        "poly1305_at_size=portable", "kernel_poly1305=portable", "bytes=" .. bytes,
        "messages=" .. messages, "fold=3",
    })
end

test("chacha20poly1305 passes part, message and bytes, and gives the time of a message", function()
    local r = run {
        bench = "chacha20poly1305",
        params = { "--part", "chacha20", "--message", "200", "--bytes", "20000", "--mask", "haswell" },
        calls = { { stderr = parts_stderr("chacha20", 200, 20000, 100) } },
    }
    assert(r.outcome == "completed", r.reason)
    local f = flags(r.calls[1].argv)
    assert(r.calls[1].argv[1] == "chacha20poly1305", r.calls[1].argv[1])
    assert(f.part == "chacha20" and f.message == "200" and f.bytes == "20000", "wrong argv")
    assert(r.calls[1].env.STRAUMR_TEST_CPU == "haswell", "wrong mask")
    assert(r.record.child.poly1305_at_size == "portable", "no kernel of this size")
    assert(r.record.kv.ns_per_message == 500000000, tostring(r.record.kv.ns_per_message))
    assert(r.record.kv.ns_per_byte == 2500000, tostring(r.record.kv.ns_per_byte))
end)

test("chacha20poly1305 defaults the bytes to whole messages", function()
    local messages = math.floor(8192 * 1024 * 1024 / 255)
    local r = run {
        bench = "chacha20poly1305", params = { "--message", "255" },
        calls = { { stderr = parts_stderr("poly1305", 255, messages * 255, messages) } },
    }
    assert(r.outcome == "completed", r.reason)
    assert(flags(r.calls[1].argv).bytes == tostring(messages * 255), "wrong default bytes")
end)

test("chacha20poly1305 refuses bytes that are not whole messages", function()
    local r = run { bench = "chacha20poly1305", params = { "--message", "64", "--bytes", "100" } }
    assert(r.stage == "validate" and r.outcome == "refused", r.stage .. " " .. r.outcome)
end)

test("chacha20poly1305 fails a child that ran other work", function()
    for _, stderr in ipairs({
        parts_stderr("both", 64, 6400, 100),
        parts_stderr("poly1305", 65, 6400, 100),
        parts_stderr("poly1305", 64, 6336, 99),
        parts_stderr("poly1305", 64, 6400, 99),
    }) do
        local r = run {
            bench = "chacha20poly1305", params = { "--message", "64", "--bytes", "6400" },
            calls = { { stderr = stderr } },
        }
        assert(r.stage == "bench" and r.outcome == "failed", r.stage .. " " .. r.outcome)
    end
end)

-- mlkem

test("mlkem passes op and count", function()
    local r = run {
        bench = "mlkem", params = { "--op", "decapsulate", "--count", "1000" },
        calls = { { stderr = with_phases({
            "op=decapsulate", "kernel_keccak_widest=avx512f", "count=1000", "fold=17",
        }) } },
    }
    assert(r.outcome == "completed", r.reason)
    local f = flags(r.calls[1].argv)
    assert(r.calls[1].argv[1] == "mlkem", r.calls[1].argv[1])
    assert(f.op == "decapsulate" and f.set == nil and f.count == "1000", "wrong argv")
    assert(r.record.child.kernel_keccak_widest == "avx512f", tostring(r.record.child.kernel_keccak_widest))
end)

test("mlkem fails a child that ran another count", function()
    local r = run {
        bench = "mlkem", params = { "--count", "1000" },
        calls = { { stderr = with_phases({
            "op=keygen", "kernel_keccak_widest=portable", "count=999", "fold=0",
        }) } },
    }
    assert(r.outcome == "failed", r.outcome)
end)

test("mlkem passes --set only if it is given, and checks it", function()
    for _, case in ipairs({ { 1568, "completed" }, { 1184, "failed" } }) do
        local r = run {
            bench = "mlkem", params = { "--set", "1024", "--count", "1000" },
            calls = { { stderr = with_phases({
                "op=keygen", "public_key_bytes=" .. case[1], "kernel_keccak_widest=portable",
                "count=1000", "fold=0",
            }) } },
        }
        assert(r.outcome == case[2], tostring(r.reason))
        assert(flags(r.calls[1].argv).set == "1024", "wrong argv")
    end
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
