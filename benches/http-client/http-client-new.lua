-- http-client-new: make --clients clients one after another, each dropped at
-- once. No connection is opened. The result is the measured child's wall.
--
-- A new client checks its settings, and its connector checks the TLS policy:
-- TlsPolicy::check builds a whole TLS configuration from it and drops that. With
-- --trust default there are no roots in it yet, with mozilla it is given the
-- bundled ones, which are loaded in setup, and unchecked verifies nothing.
--
-- The checks: all clients were made, and one with a TLS policy that cannot be
-- used was refused, so the policy is looked at.
--
--   brokkr bench http-client-new --trust default,mozilla

local result = require("result")
local contract = require("catalog")("http-client-new")

function validate(params, keys)
    contract.check(params, keys)
end

function bench(params, keys)
    local r = contract.run(result.options(nil), params, keys):ok()
    local child = contract.parse(r, keys)
    if child.clients ~= tonumber(params.clients) then
        fail("the child made " .. tostring(child.clients) .. " clients, not " .. params.clients)
    end
    if child.trust ~= params.trust or child.driver ~= params.driver then
        fail("the child ran another workload")
    end
    record.child = child
    result.per_op(child, child.clients)
end
