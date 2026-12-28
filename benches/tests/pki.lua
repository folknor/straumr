-- Contract tests for the pki benches: what argv each script builds from its
-- bound fixtures, which defaults it picks, and which results it refuses.

local FIXTURES = project_root .. "/devtools/bench/fixtures/"

-- The value after --NAME in argv, or nil.
local function flag(argv, name)
    for i, word in ipairs(argv) do
        if word == "--" .. name then
            return argv[i + 1]
        end
    end
    return nil
end

local function block(lines)
    return table.concat(lines, "\n") .. "\n"
end

test("crl-verify revoked binds the revoked leaf and the size's default count", function()
    local r = run {
        bench = "crl-verify",
        params = { "--size", "10k", "--case", "revoked" },
        calls = { { exit = 0, stderr = block {
            "setup_ms=1.0", "window_ms=60000.0", "teardown_ms=0.1",
            "count=70000", "case=revoked", "outcome=certificate_revoked",
            "crl_entries=10000",
        } } },
    }
    assert(r.outcome == "completed", r.reason)
    local argv = r.calls[1].argv
    assert(argv[1] == "crl-verify", argv[1])
    assert(flag(argv, "leaf") == FIXTURES .. "pki/crl-10k/leaf-revoked.der", flag(argv, "leaf"))
    assert(flag(argv, "crl") == FIXTURES .. "pki/crl-10k/crl.der", flag(argv, "crl"))
    assert(flag(argv, "manifest") == FIXTURES .. "pki/crl-10k/manifest.json")
    assert(flag(argv, "case") == "revoked")
    assert(flag(argv, "count") == "70000", flag(argv, "count"))
    assert(r.calls[1].measured == true)
    assert(r.record.child.outcome == "certificate_revoked")
end)

test("crl-verify refuses a revoked case that verified", function()
    local r = run {
        bench = "crl-verify",
        params = { "--case", "revoked", "--count", "10" },
        calls = { { exit = 0, stderr = block {
            "window_ms=1.0", "count=10", "case=revoked", "outcome=verified",
            "crl_entries=10000",
        } } },
    }
    assert(r.outcome == "failed", r.outcome)
    assert(string.find(r.reason, "certificate_revoked"), r.reason)
end)

test("crl-verify fails when the instrument fails", function()
    local r = run {
        bench = "crl-verify",
        params = { "--size", "1k" },
        calls = { { exit = 1, stderr = "error: call 3: expected verified, got Err(CertificateReason::Revoked)\n" } },
    }
    assert(r.outcome == "failed", r.outcome)
end)

test("crl-ingest passes --count through and checks it came back", function()
    local r = run {
        bench = "crl-ingest",
        params = { "--size", "100k", "--count", "5" },
        calls = { { exit = 0, stderr = block {
            "window_ms=50.0", "count=4", "crl_entries=100000", "crl_bytes=1",
        } } },
    }
    assert(r.outcome == "failed", r.outcome)
    assert(flag(r.calls[1].argv, "count") == "5")
    assert(flag(r.calls[1].argv, "crl") == FIXTURES .. "pki/crl-100k/crl.der")
end)

test("chain-verify alternate binds the ecdsa fixture by default", function()
    local r = run {
        bench = "chain-verify",
        params = { "--fixture", "alternate" },
        calls = { { exit = 0, stderr = block {
            "window_ms=60000.0", "count=460000", "fixture=chain-alternate",
            "outcome=verified",
        } } },
    }
    assert(r.outcome == "completed", r.reason)
    local argv = r.calls[1].argv
    assert(flag(argv, "chain") == FIXTURES .. "pki/chain-alternate/chain.der")
    assert(flag(argv, "roots") == FIXTURES .. "pki/chain-alternate/roots.der")
    assert(flag(argv, "crls") == FIXTURES .. "pki/chain-alternate/crls.der")
    assert(flag(argv, "count") == "460000")
end)

test("chain-verify has no rsa alternate", function()
    local r = run {
        bench = "chain-verify",
        params = { "--fixture", "alternate", "--kind", "rsa" },
    }
    assert(r.stage == "bind", r.stage)
    assert(r.outcome == "refused", r.outcome)
end)

test("rsa-public-key 4096 binds its key and checks the bits", function()
    local r = run {
        bench = "rsa-public-key",
        params = { "--bits", "4096" },
        calls = { { exit = 0, stderr = block {
            "window_ms=60000.0", "count=1750000", "modulus_bits=2048",
        } } },
    }
    assert(r.outcome == "failed", r.outcome)
    assert(string.find(r.reason, "the key has 2048 bits, not 4096", 1, true), r.reason)
    assert(flag(r.calls[1].argv, "key") == FIXTURES .. "rsa/rsa4096.pem")
    assert(flag(r.calls[1].argv, "bits") == "4096")
end)

-- The rules of benches/lib/result.lua for the allocations build, tried on the
-- simplest bench.
local function counting(build, extra)
    local lines = { "window_ms=1.0", "count=4", "modulus_bits=2048" }
    for _, line in ipairs(extra) do
        table.insert(lines, line)
    end
    return run {
        bench = "rsa-public-key",
        params = { "--build", build, "--count", "4" },
        calls = { { exit = 0, stderr = block(lines) } },
    }
end

test("the allocations build gives figures for each operation", function()
    local r = counting("allocations", {
        "window_allocations=6", "window_reallocations=0", "window_allocated_bytes=1000",
        "window_peak_bytes=250", "window_retained_bytes=-8",
    })
    assert(r.outcome == "completed", r.reason)
    assert(r.record.child.window_allocations == 6)
    local kv = r.record.kv
    assert(kv.allocations_per_op == 1.5, kv.allocations_per_op)
    assert(kv.reallocations_per_op == 0)
    assert(kv.bytes_per_op == 250)
    assert(kv.peak_bytes == 250)
    assert(kv.retained_bytes == -8)
end)

test("an allocations build that counted nothing fails, in whole or in part", function()
    for _, extra in ipairs({ {}, { "window_allocations=6" } }) do
        local r = counting("allocations", extra)
        assert(r.outcome == "failed", r.outcome)
        assert(string.find(r.reason, "in the allocations build", 1, true), r.reason)
    end
end)

test("a timing run has no figures of allocations", function()
    local r = counting("native", {})
    assert(r.outcome == "completed", r.reason)
    assert(r.record.kv == nil)
end)

test("crl-verify has the lists with random serials, bound to P-384 authorities", function()
    local r = run {
        bench = "crl-verify",
        params = { "--size", "5k-reasons", "--case", "revoked", "--count", "2" },
        calls = { { exit = 0, stderr = block {
            "window_ms=1.0", "count=2", "case=revoked", "outcome=certificate_revoked",
            "crl_entries=5000",
        } } },
    }
    assert(r.outcome == "completed", r.reason)
    assert(flag(r.calls[1].argv, "leaf") == FIXTURES .. "pki/crl-5k-reasons/leaf-revoked.der")
end)

local function web(params, lines)
    return run {
        bench = "web-verify",
        params = params,
        calls = { { exit = 0, stderr = block(lines) } },
    }
end

test("web-verify binds the staple of the leaf it verifies", function()
    local r = web({ "--kind", "rsa", "--names", "many", "--staple", "delegated", "--count", "3" }, {
        "window_ms=1.0", "count=3", "outcome=verified", "staple=delegated",
        "staple_bytes=1569", "dns_names=100", "issuer_key=rsa3072",
    })
    assert(r.outcome == "completed", r.reason)
    local argv = r.calls[1].argv
    local dir = FIXTURES .. "pki/web-rsa/"
    assert(flag(argv, "leaf") == dir .. "leaf-many.der")
    assert(flag(argv, "ocsp") == dir .. "ocsp-many-delegated.der")
    assert(flag(argv, "revoked") == dir .. "ocsp-many-revoked.der")
    assert(flag(argv, "root") == dir .. "root.der")
end)

test("web-verify without a staple names no response, and refuses one that was there", function()
    local r = web({ "--staple", "none", "--count", "3" }, {
        "window_ms=1.0", "count=3", "outcome=verified", "staple=none",
        "staple_bytes=300", "dns_names=3", "issuer_key=ecdsa-p384",
    })
    assert(flag(r.calls[1].argv, "ocsp") == nil)
    assert(r.outcome == "failed", r.outcome)
    assert(string.find(r.reason, "300 bytes", 1, true), r.reason)
end)

test("web-verify refuses a chain under another kind of key", function()
    local r = web({ "--count", "3" }, {
        "window_ms=1.0", "count=3", "outcome=verified", "staple=issuer",
        "staple_bytes=300", "dns_names=3", "issuer_key=ecdsa-p256",
    })
    assert(r.outcome == "failed", r.outcome)
    assert(string.find(r.reason, "ecdsa-p256", 1, true), r.reason)
end)

test("x509-parse binds the object of its case", function()
    local r = run {
        bench = "x509-parse",
        params = { "--case", "cert-leaf-many-read", "--count", "3" },
        calls = { { exit = 0, stderr = block {
            "window_ms=1.0", "count=3", "case=cert-leaf-many-read", "input_bytes=3409",
            "items=10",
        } } },
    }
    assert(r.outcome == "completed", r.reason)
    assert(flag(r.calls[1].argv, "input") == FIXTURES .. "pki/web-p384/leaf-many.der")
end)

test("roots-load gives only a directory run somewhere to write", function()
    for source, bundle in pairs({ bundled = false, pem = true, directory = true, again = true }) do
        local r = run {
            bench = "roots-load",
            params = { "--source", source, "--count", "2" },
            calls = { { exit = 0, stderr = block {
                "window_ms=1.0", "count=2", "source=" .. source, "roots=120", "skipped=0",
            } } },
        }
        assert(r.outcome == "completed", r.reason)
        local argv = r.calls[1].argv
        assert((flag(argv, "bundle") ~= nil) == bundle, source)
        assert((flag(argv, "scratch") ~= nil) == (source == "directory"), source)
    end
end)

test("key-load and cert-issue refuse a key of another kind", function()
    local key = run {
        bench = "key-load",
        params = { "--key", "rsa3072", "--form", "encrypted", "--count", "2" },
        calls = { { exit = 0, stderr = block {
            "window_ms=1.0", "count=2", "form=encrypted", "key=rsa2048",
        } } },
    }
    assert(key.outcome == "failed", key.outcome)
    assert(string.find(key.reason, "rsa2048", 1, true), key.reason)
    assert(flag(key.calls[1].argv, "encrypted") == FIXTURES .. "pki/keys/rsa3072.p8e")
    local issue = run {
        bench = "cert-issue",
        params = { "--key", "ecdsa-p384", "--work", "prepare", "--count", "2" },
        calls = { { exit = 0, stderr = block {
            "window_ms=1.0", "count=2", "work=issue", "issuer_key=ecdsa-p384",
        } } },
    }
    assert(issue.outcome == "failed", issue.outcome)
    assert(flag(issue.calls[1].argv, "key") == FIXTURES .. "tls/ecdsa-p384/leaf-key.p8")
end)
