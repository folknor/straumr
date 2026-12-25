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
