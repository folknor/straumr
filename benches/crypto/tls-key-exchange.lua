-- tls-key-exchange: what the key shares of a TLS 1.3 client cost. With --work
-- client-hello the child builds --count first ClientHellos and nothing else,
-- which is what every connection pays whichever group the server takes. With
-- --work handshake it runs whole handshakes in memory against a server that
-- accepts only the group --server names, and counts those that needed a
-- HelloRetryRequest because the client had no share for it.
--
-- The offered groups are the same throughout, so only the shares differ:
-- hybrid-p384 is what a client sends by default, hybrid alone is the same
-- without the P-384 share, and hybrid-x25519-p256 are the groups shared before
-- P-384 took their place.
--
-- --mask (STRAUMR_TEST_CPU, sandybridge by default) picks the dispatch the
-- Sandy Bridge baseline would get; kernel_NAME= lines name what was
-- selected. A masked run on newer silicon measures that dispatch on that
-- silicon, not Sandy Bridge timing.
--
--   brokkr bench --dry-run tls-key-exchange --work handshake --server x25519

local result = require("result")

function bench(params)
    local r = binary_with(result.options(params.mask), "tls-key-exchange", {
        work = params.work,
        shares = params.shares,
        server = params.server,
        count = params.count,
        root = params.root.file,
        leaf = params.leaf.file,
        key = params.key.file,
    }):ok()
    local child = result.parse(r, {
        "setup_ms", "window_ms", "teardown_ms", "work", "shares", "server", "identity",
        "count", "retried", "hello_bytes",
    })
    if child.work ~= params.work or child.shares ~= params.shares or child.server ~= params.server then
        fail("the child ran other work than was asked for")
    end
    local count = tonumber(params.count)
    if child.count ~= count then
        fail("the child ran " .. tostring(child.count) .. " times, not " .. count)
    end
    -- The names of the shares contain those of the groups in them.
    local shared = string.find(params.shares, params.server, 1, true) ~= nil
    local retried = (params.work == "handshake" and not shared) and count or 0
    if child.retried ~= retried then
        fail(tostring(child.retried) .. " handshakes were retried, not " .. retried)
    end
    if params.work == "client-hello" and child.hello_bytes == 0 then
        fail("the child built no ClientHello")
    end
    record.child = child
end
