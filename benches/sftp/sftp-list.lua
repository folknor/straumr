-- Each read_dir gets the prepared pages of names and one EOF reply.
-- The peer counts READDIR requests including the one answered with EOF.

local result = require("result")
local contract = require("catalog")("sftp-list")
local plan = require("sftp")

function validate(params, keys)
    contract.check(params, keys)
end

function bench(params, keys)
    local lists = params.lists or plan.lists
    local r = contract.run(result.options(), params, keys, {
        lists = lists,
    }):ok()
    local child = contract.parse(r, keys)
    if child.entries ~= tonumber(params.entries) or child.lists ~= tonumber(lists) then
        fail("the child made " .. child.lists .. " listings of " .. child.entries .. " entries")
    end
    -- One more page is the end.
    if child.server_listing_pages ~= child.lists * (math.ceil(child.entries / child.knob_page) + 1) then
        fail("the listings took " .. child.server_listing_pages .. " pages")
    end
    result.derive(child, "ns_per_entry", child.window_ms * 1e6 / (child.lists * child.entries))
    record.child = child
    result.per_op(child, child.lists)
end
