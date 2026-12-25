-- tls-negotiation: --count whole handshakes of two sans-IO Connections in memory,
-- until neither has more to send. The wall is what both ends compute, in one
-- thread. There is no resumption in the crate, so every handshake is a full one.
--
-- With nothing set, both ends have their default versions, groups and suites, as
-- a program has that sets none. --versions takes one version away from one end
-- or both: server-tls12 is a client that offers both and has to go back to TLS 1.2
-- after it made its TLS 1.3 keys, client-tls12 a server that sees from the hello
-- that it is TLS 1.2. Each has a selector of its own that decides.
--
-- With a named --group the server takes that one alone and the client has a key
-- for that one alone, so nothing is asked twice: retried= has to be 0. Under
-- --versions both that leaves an ECDSA identity no TLS 1.2 suite if the group has no
-- curve for it, but both versions stay on offer (client_versions=). Where TLS 1.2 is
-- agreed on, the client also names the curve of an ECDSA certificate, as it must
-- there. With --versions server-tls12 --group x25519 and the P-384 identity it then
-- makes a key on that curve too: client_shares= says what it made. What the default
-- shares cost and what a retry does is for tls-key-exchange. The crate has no server
-- that takes P-256, so key-agreement has that curve.
--
-- A hybrid group by itself leaves no TLS 1.2, so that needs --versions tls13. The
-- default has the hybrid too. mldsa65 and secp384r1mlkem1024 exist in the private profile alone, on both ends
-- and in TLS 1.3 (profile=).
--
-- --outcome is a handshake that fails, with the alert and what the other end makes
-- of it: no-group before the server made any key, unknown-issuer after it signed,
-- no-certificate when the client has answered the server without one.
--
-- The child checks the first handshake against the parameters in setup, and every
-- one in the window against the first: version, suite, group, retry and signature
-- schemes at both ends, or the errors at both ends. client_bytes= and server_bytes=
-- are all that was sent. An ECDSA signature differs by a byte or two in length, so
-- they are not quite the same from run to run. record.kv has them per handshake.
--
-- It does not show sockets, drivers or waiting (tls-connect does), nor a chain
-- longer than a leaf under its root (chain-verify, web-verify).
--
-- --mask as in the other benches here: a masked run on newer silicon measures the
-- dispatch of that CPU on this one.
--
--   brokkr bench --dry-run tls-negotiation --versions server-tls12
--   brokkr bench --rounds 6 --commit A --commit B tls-negotiation --identity rsa2048

local result = require("result")

-- By what the server signs with, from rough calibration runs: about 20 seconds with
-- nothing else set, and up to twice that with a certificate of the client.
local DEFAULT_COUNT = {
    ["ecdsa-p256"] = 32000,
    ["ecdsa-p384"] = 16000,
    rsa2048 = 13000,
    rsa3072 = 5500,
    mldsa65 = 14000,
}
-- A refusal before the server makes a key is far cheaper.
local NO_GROUP_COUNT = 1200000

local AGREED = {
    both = "TLSv1_3",
    tls13 = "TLSv1_3",
    tls12 = "TLSv1_2",
    ["server-tls12"] = "TLSv1_2",
    ["client-tls12"] = "TLSv1_2",
}
local BOTH = "TLSv1_3:TLSv1_2"
-- What each end has to permit.
local CLIENT_VERSIONS = {
    both = BOTH, tls13 = "TLSv1_3", tls12 = "TLSv1_2", ["server-tls12"] = BOTH,
    ["client-tls12"] = "TLSv1_2",
}
local SERVER_VERSIONS = {
    both = BOTH, tls13 = "TLSv1_3", tls12 = "TLSv1_2", ["server-tls12"] = "TLSv1_2",
    ["client-tls12"] = BOTH,
}
local GROUP_NAMES = {
    x25519mlkem768 = "X25519MLKEM768",
    p384 = "secp384r1",
    x25519 = "x25519",
    secp384r1mlkem1024 = "SecP384r1MLKEM1024",
}

function validate(params, keys)
    local large = params.group == "secp384r1mlkem1024"
    local mldsa = keys.identity == "mldsa65"
    if (large or mldsa) and params.versions ~= "tls13" then
        fail("mldsa65 and secp384r1mlkem1024 are private profiles and need --versions tls13")
    end
    if large and not mldsa and keys.identity ~= "ecdsa-p384" then
        fail("--group secp384r1mlkem1024 needs --identity ecdsa-p384 or mldsa65")
    end
    if mldsa and (params.group == "p384" or params.group == "x25519") then
        fail("--identity mldsa65 needs a hybrid group")
    end
    if params.group == "x25519mlkem768" and params.versions ~= "tls13" then
        fail("TLS 1.2 has no hybrid groups, so --group x25519mlkem768 needs --versions tls13")
    end
    if params.outcome ~= "completed" then
        if params["client-auth"] == "yes" or params.group ~= "default" then
            fail("--outcome " .. params.outcome .. " needs --client-auth no and --group default")
        end
        if params.outcome == "no-group" and keys.identity ~= "ecdsa-p256" then
            fail("--outcome no-group needs --identity ecdsa-p256")
        end
    end
end

local function count_for(params, keys)
    if params.count ~= nil then
        return tonumber(params.count)
    end
    if params.outcome == "no-group" then
        return NO_GROUP_COUNT
    end
    return DEFAULT_COUNT[keys.identity]
end

function bench(params, keys)
    local count = count_for(params, keys)
    local r = binary_with(result.options(params.mask), "tls-negotiation", {
        versions = params.versions,
        group = params.group,
        outcome = params.outcome,
        ["client-auth"] = params["client-auth"],
        count = count,
        root = params.root.file,
        leaf = params.leaf.file,
        key = params.key.file,
        ["client-root"] = params["client-root"].file,
        ["client-leaf"] = params["client-leaf"].file,
    }):ok()
    local child = result.parse(r, {
        "setup_ms", "window_ms", "teardown_ms", "versions", "group", "outcome", "client_auth",
        "identity", "count", "retried", "client_bytes", "server_bytes", "client_versions",
        "server_versions",
    }, keys)
    if child.versions ~= params.versions or child.group ~= params.group
        or child.outcome ~= params.outcome or child.client_auth ~= params["client-auth"]
        or child.identity ~= keys.identity then
        fail("the child ran other handshakes than was asked for")
    end
    if child.client_versions ~= CLIENT_VERSIONS[params.versions]
        or child.server_versions ~= SERVER_VERSIONS[params.versions] then
        fail("the ends permit " .. child.client_versions .. " and " .. child.server_versions)
    end
    if child.count ~= count then
        fail("the child ran " .. tostring(child.count) .. " handshakes, not " .. count)
    end
    if child.client_bytes < count or child.server_bytes < count then
        fail("an end sent nothing")
    end
    if params.outcome == "completed" then
        if child.agreed_version ~= AGREED[params.versions] then
            fail("the ends agreed on " .. tostring(child.agreed_version))
        end
        if params.group ~= "default"
            and (child.agreed_group ~= GROUP_NAMES[params.group] or child.retried ~= 0) then
            fail("the ends used " .. tostring(child.agreed_group) .. " after "
                .. tostring(child.retried) .. " retries")
        end
    end
    record.child = child
    record.kv = {
        client_bytes_per_handshake = child.client_bytes / count,
        server_bytes_per_handshake = child.server_bytes / count,
        us_per_handshake = child.window_ms * 1000 / count,
    }
    result.per_op(child, count)
end
