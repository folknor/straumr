-- sftp-list: read_dir of a directory with --entries files, --lists times over
-- one SFTP session. A reply has a hundred names, so a listing is a round trip for
-- each hundred entries, one after another, and three more for the open, the end
-- and the close. The time for an entry is mostly decoding, its name and the
-- growing list.
--
-- With the io transport the replies are ready made and the client is most of
-- the time. With a process the server reads the directory, looks at each file
-- and writes a line for it, which is most of it instead.
--
-- The result is the child's wall; record.child.window_ms is the listings
-- alone, and ns_per_entry the time for each entry. Every listing has to have
-- the right number of entries, and the last one every name.
--
-- The default takes ten seconds with the io transport and two minutes with a
-- process, where fewer will do.
--
--   brokkr bench sftp-list --driver blocking,tokio
--   brokkr bench sftp-list --transport process --lists 1000
--   brokkr bench sftp-list --entries 100,100000 --lists 1000

local result = require("result")

function validate(params)
    if params.clock == "tokio" and params.driver == "tokio" then
        fail("--clock tokio is for the blocking driver; the Tokio one keeps that time anyway")
    end
    if params.transport ~= "process" and params.sftp_server ~= nil then
        fail("--sftp_server is for the process transport")
    end
    if params.rtt ~= nil and params.transport ~= "io" then
        fail("--rtt is for the io transport")
    end
    if params.rtt ~= nil and params.lists == nil then
        fail("with --rtt nearly all the time is waiting: give --lists")
    end
end

function preflight(params)
    if params.sftp_server ~= nil then
        local r = binary_with({ program = params.sftp_server, deadline = 10 }, "-h")
        if r.start_error then
            fail("sftp-server cannot run at " .. params.sftp_server .. ": " .. r.start_error)
        end
    end
end

function bench(params, keys)
    local lists = params.lists or "5000"
    local r = binary_with(result.options(), "sftp-list", {
        scratch = scratch("sftp"),
        driver = params.driver,
        transport = params.transport,
        ["sftp-server"] = params.sftp_server,
        clock = params.clock,
        ["rtt-ms"] = params.rtt or "0",
        entries = params.entries,
        lists = lists,
    }):ok()
    local child = result.parse(r, { "window_ms", "entries", "lists" }, keys)
    if child.entries ~= tonumber(params.entries) or child.lists ~= tonumber(lists) then
        fail("the child made " .. child.lists .. " listings of " .. child.entries .. " entries")
    end
    -- One more page is the end.
    if params.transport == "io"
        and child.server_listing_pages ~= child.lists * (math.ceil(child.entries / 100) + 1) then
        fail("the listings took " .. child.server_listing_pages .. " pages")
    end
    child.ns_per_entry = child.window_ms * 1e6 / (child.lists * child.entries)
    record.child = child
    result.per_op(child, child.lists)
end
