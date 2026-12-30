-- tls-handshake: --count fresh full TLS 1.2 handshakes between an in-memory
-- client and server Connection, resumption never offered. The client offers
-- exactly the two ECDHE-ECDSA AEAD suites, AES-128-GCM and
-- ChaCha20-Poly1305, in the --order given; the server keeps its own suite
-- list and order. The child counts which suite each handshake selected
-- (selected_aes128gcm=, selected_chacha20=). Compare --mask none,
-- sandybridge and portable to check the default preference for AES-GCM
-- with hardware acceleration and ChaCha20 without it. Software AES-GCM
-- was slower than scalar ChaCha20 in bulk tests on x86. Comparing the
-- two orders shows whose preference wins. The wall is the handshakes'
-- cost, mostly the ECDHE and ECDSA work. Other versions, groups and identities
-- are for tls-negotiation.
--
-- --mask (STRAUMR_TEST_CPU, sandybridge by default) picks the dispatch the
-- Sandy Bridge baseline would get; kernel_NAME= lines name what was
-- selected. A masked run on newer silicon measures that dispatch on that
-- silicon, not Sandy Bridge timing. The default count is sized for roughly
-- a minute on a modern x86 host.
--
--   brokkr bench --dry-run tls-handshake --order chacha-first --mask portable

local result = require("result")
local contract = require("catalog")("tls-handshake")

function validate(params, keys)
    contract.check(params, keys)
end

function bench(params, keys)
    local r = contract.run(result.options(params.mask), params, keys):ok()
    local child = contract.parse(r, keys)
    local count = tonumber(params.count)
    if child.selected_aes128gcm + child.selected_chacha20 ~= count then
        fail("the selected suites do not add up to the handshakes")
    end
    record.child = child
    result.per_op(child, count)
end
