-- proxy-settings: the proxy settings of a GNOME desktop with NetworkManager, read
-- --reads times through straumr-proxy's Resolver::settings with nothing kept
-- between two readings. gsettings and nmcli are shell scripts of the
-- instrument's, alone in its PATH, so nothing of this machine is asked. The
-- result is the measured child's wall.
--
-- --answer says who has the settings, and so how many helpers a reading starts:
--   gnome  gsettings has manual proxies, and nobody else is asked
--   first  each of --profiles active profiles names a script, the first wins
--   last   only the last profile names one
--   none   no profile has a proxy
--   idle   no profile is active
-- --profiles means nothing to gnome and idle, which take 1 only.
--
-- starts_per_read is the number to look at: a real nmcli takes far longer to
-- start than the shell script here, so what a start saves is more than the wall
-- says. starts_active, starts_methods and starts_profile tell the questions to
-- nmcli apart: which profiles are active, the method of all of them at once where
-- there are several, and the fields of one.
--
-- --linger-ms has every helper close its output and stay that long.
-- overhead_ms_per_start is what a start took beyond that: the start itself, of
-- sleep(1) too, and how late its end was noticed. Compare lingers of the same
-- run for that, such as 0 and 20 and 300.
--
-- The checks: every reading named the settings arranged, and no helper was asked
-- something that it does not know. Starts are recorded and not judged.
--
--   brokkr bench proxy-settings --answer first,last --profiles 1,8,64
--   brokkr bench proxy-settings --answer gnome --profiles 1 --linger-ms 20,300 --reads 50

local result = require("result")

local REQUIRED = {
    "setup_ms", "window_ms", "teardown_ms", "answer", "profiles", "linger_ms",
    "reads", "starts", "starts_per_read", "starts_gsettings", "starts_active",
    "starts_methods", "starts_profile", "starts_other", "ms_per_read",
    "overhead_ms_per_start",
}

function validate(params)
    if (params.answer == "gnome" or params.answer == "idle") and params.profiles ~= "1" then
        fail("--answer " .. params.answer .. " has no profiles: give --profiles 1")
    end
end

function bench(params, keys)
    -- Up to four helpers a reading, each noticed up to a tenth of a second late.
    local each = 4 * (tonumber(params["linger-ms"]) + 100) / 1000
    local r = binary_with(result.options(nil, {
        deadline = 60 + each * tonumber(params.reads),
    }), "proxy-settings", {
        answer = params.answer,
        profiles = params.profiles,
        ["linger-ms"] = params["linger-ms"],
        reads = params.reads,
        scratch = scratch("isolated"),
    }):ok()
    local child = result.parse(r, REQUIRED, keys)
    if child.answer ~= params.answer
        or child.profiles ~= tonumber(params.profiles)
        or child.linger_ms ~= tonumber(params["linger-ms"])
        or child.reads ~= tonumber(params.reads) then
        fail("the child ran another workload")
    end
    if child.starts_other ~= 0 then
        fail("a helper was asked something that it does not know")
    end
    if child.starts_gsettings ~= child.reads then
        fail(tostring(child.starts_gsettings) .. " starts of gsettings for "
            .. params.reads .. " readings: something was kept")
    end
    record.child = child
    result.per_op(child, child.reads)
end
