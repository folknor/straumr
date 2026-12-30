-- Current instruments emit a counted, typed final frame. Revisions from
-- before framing used bare key=value lines and remain measurable.
--
--   local result = require("result")
--   local child = result.parse(r, { "window_ms", "records" }, keys)
--   record.child = child
--   result.per_op(child, child.records)
--
-- Only historical reports infer numbers from the spelling of a value. A
-- key given twice, or a required key missing, fails the iteration.
--
-- `keys` is the second argument of bench(). With it, a run of the allocations
-- build fails if the instrument counted nothing, as one of a revision from
-- before that build does, whose wall would otherwise rank beside the others.

local M = {}
local metrics = require("metrics")

local function metadata(key, value)
    if type(value) ~= "number" or value ~= value or value == math.huge or value == -math.huge then
        fail("invalid metric " .. key)
    end
    if not metrics[key] then fail("undeclared metric " .. key) end
    return metrics[key]
end

function M.metrics(values)
    record.kv_figures = {}
    for k, v in pairs(values) do record.kv_figures[k] = metadata(k, v) end
    record.kv = values
end

function M.derive(child, key, value)
    record.figures = record.figures or {}
    record.figures[key] = metadata(key, value)
    child[key] = value
end

-- What an instrument reports of its window in the allocations build.
local COUNTED = {
    "window_allocations", "window_reallocations", "window_allocated_bytes",
    "window_peak_bytes", "window_retained_bytes",
}

function M.parse(r, required, keys)
    local child, figures = {}, {}
    local version
    local tail = r.stderr_tail
    local framed = string.find(tail, "@straumr-", 1, true) ~= nil
    local started, ended, count = false, false, 0
    local function add(key, value)
        if child[key] ~= nil then fail("the instrument printed " .. key .. " twice") end
        child[key] = value
        count = count + 1
    end
    for line in string.gmatch(tail, "[^\r\n]+") do
        if not framed then
            local key, value = string.match(line, "^([%w_]+)=(.*)$")
            if key then add(key, tonumber(value) or value) end
        elseif (line == "@straumr-v1 begin" or line == "@straumr-v2 begin") and not started then
            version = string.sub(line, 11, 11)
            started = true
        elseif not started then
            if string.find(line, "@straumr-", 1, true) then fail("missing report start") end
        elseif ended then
            fail("output after final report")
        else
            local prefix = "^@straumr%-v" .. version .. " "
            local total = string.match(line, prefix .. "end (%d+)$")
            if total then
                if tonumber(total) ~= count then fail("incomplete report") end
                ended = true
            else
                local kind, key, value
                if version == "2" then
                    local origin, unit
                    origin, unit, key, value = string.match(line, prefix .. "(%a+) ([%w_]+) ([%w_]+)=(.*)$")
                    if not key or (origin ~= "asked" and origin ~= "observed" and origin ~= "derived") then
                        fail("invalid figure")
                    end
                    figures[key] = { origin = origin, unit = unit }
                    kind = unit == "label" and "s" or "n"
                else
                    kind, key, value = string.match(line, prefix .. "([ns]) ([%w_]+)=(.*)$")
                end
                if not key then fail("invalid instrument report") end
                if kind == "n" then
                    value = tonumber(value)
                    if not value or value ~= value or value == math.huge or value == -math.huge then
                        fail("invalid number for " .. key)
                    end
                end
                add(key, value)
            end
        end
    end
    if framed and (not ended or string.sub(tail, -1) ~= "\n") then fail("truncated report") end
    for _, key in ipairs(required or {}) do
        if child[key] == nil then
            fail("the instrument printed no " .. key)
        end
    end
    if keys ~= nil and keys.build == "allocations" then
        for _, key in ipairs(COUNTED) do
            if type(child[key]) ~= "number" then
                fail("the instrument printed no " .. key .. " in the allocations build;"
                    .. " this revision may be older than the counting allocator")
            end
        end
    end
    if version == "2" then record.figures = figures end
    return child, version
end

-- The allocations of a window that did `ops` operations, for each of them, in
-- record.kv, where `brokkr results --metric kv.NAME` finds them. What was live
-- is no sum over the operations, so it stays a figure of the window. A child
-- that counted nothing leaves record.kv alone.
function M.per_op(child, ops)
    if child.window_allocations == nil then
        return
    end
    if type(ops) ~= "number" or ops <= 0 then
        fail("per_op needs the number of operations, not " .. tostring(ops))
    end
    local kv = record.kv or {}
    kv.allocations_per_op = child.window_allocations / ops
    kv.reallocations_per_op = child.window_reallocations / ops
    kv.bytes_per_op = child.window_allocated_bytes / ops
    kv.peak_bytes = child.window_peak_bytes
    kv.retained_bytes = child.window_retained_bytes
    M.metrics(kv)
end

-- The instrument's options, for binary_with: the measured child, with the
-- CPU mask the bench's `mask` param names (nil or "none" for no mask).
function M.options(mask, extra)
    local options = { measured = true }
    if mask ~= nil then
        options.env = { STRAUMR_TEST_CPU = mask == "none" and "host" or mask }
    end
    for key, value in pairs(extra or {}) do
        options[key] = value
    end
    return options
end

return M
