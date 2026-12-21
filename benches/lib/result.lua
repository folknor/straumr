-- The instrument's result block: `key=value` lines on stderr, each key
-- once. Diagnostics never take that shape (they carry prose and a prefix),
-- so every line of it is the block's.
--
--   local result = require("result")
--   local child = result.parse(r, { "window_ms", "records" })
--   record.child = child
--
-- A value that reads as a number becomes one; anything else stays text. A
-- key given twice, or a required key missing, fails the iteration.

local M = {}

function M.parse(r, required)
    local child = {}
    -- stderr_tail is the whole of stderr when there was no more than a MiB,
    -- and the block is the last thing an instrument prints.
    for line in string.gmatch(r.stderr_tail, "[^\r\n]+") do
        local key, value = string.match(line, "^([%w_]+)=(.*)$")
        if key then
            if child[key] ~= nil then
                fail("the instrument printed " .. key .. " twice")
            end
            local number = tonumber(value)
            if number ~= nil then
                child[key] = number
            else
                child[key] = value
            end
        end
    end
    for _, key in ipairs(required or {}) do
        if child[key] == nil then
            fail("the instrument printed no " .. key)
        end
    end
    return child
end

-- The instrument's options, for binary_with: the measured child, with the
-- CPU mask the bench's `mask` param names (nil or "none" for no mask).
function M.options(mask, extra)
    local options = { measured = true }
    if mask ~= nil and mask ~= "none" then
        options.env = { STRAUMR_TEST_CPU = mask }
    end
    for key, value in pairs(extra or {}) do
        options[key] = value
    end
    return options
end

return M
