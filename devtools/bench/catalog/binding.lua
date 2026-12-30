local result = require("result")
local columns = require("columns")
return function(name)
    local plan, asked, identities = plans[name]
    local function check(params, keys, defaults)
        local p = {}
        for k, v in pairs(params) do p[k] = v end
        for k, v in pairs(defaults or {}) do p[k] = v end
        p.identity = keys.identity
        p["client-identity"] = keys["client-identity"]
        if name == "signature" then p.key = keys.key end
        omission(name, p, params)
        plan.check(p, params)
    end
    local function run(options, params, keys, args)
        args = args or {}
        plan.args(params, keys, args)
        asked, identities = args, keys
        return binary_with(options, name, args)
    end
    local function parse(r, keys)
        local child, version = result.parse(r, plan.required, keys)
        local function compare(field, value)
            if child[field] ~= value then
                fail("another workload: " .. field .. " was " .. tostring(child[field]) .. ", expected " .. tostring(value))
            end
        end
        if version == "2" then
            for field, meta in pairs(record.figures) do
                local declared = columns[field]
                if declared and not declared[meta.origin .. "_" .. meta.unit] then
                    fail("bad unit or provenance for " .. field)
                end
            end
            local function verify(k, value, unit)
                local field = "asked_" .. string.gsub(k, "-", "_")
                compare(field, value)
                if value ~= nil then
                    local meta = record.figures[field]
                    if meta.origin ~= "asked" or meta.unit ~= (unit or "label") then
                        fail("bad unit or provenance for " .. k)
                    end
                end
            end
            for k, unit in pairs(plan.numeric) do verify(k, tonumber(asked[k]), unit) end
            for k in string.gmatch(plan.labels, "%S+") do verify(k, asked[k]) end
            for _, k in ipairs({"identity", "client-identity"}) do
                if identities[k] then verify(k, identities[k]) end
            end
        end
        for k in string.gmatch(plan.echo, "%S+") do
            local input = k == "handshakes" and "count" or k
            compare(k, tonumber(asked[input]) or asked[input])
        end
        if plan.extra then
            plan.extra(asked, function(names)
                for k in string.gmatch(names, "%S+") do
                    if child[k] == nil then fail("the instrument printed no " .. k) end
                end
            end)
        end
        return child
    end
    return { check = check, run = run, parse = parse }
end
