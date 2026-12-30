-- sftp-files: many small files up or down over one SFTP session, one after
-- another, by upload_file and download_file, or with --local memory by upload,
-- upload_atomic and download.
--
-- Each transfer of --size bytes, one chunk at most by default, costs a few
-- round trips: open, stat, the data, one more stat for a download, close. With
-- the io transport server_requests counts them, which is where a change of
-- their number shows first; with --rtt it shows in the wall. The local file
-- adds its own calls: the path is looked at, then the open file. No
-- arm has those alone. --local memory has none of them, but nothing else of a
-- local file either, nor for the Tokio driver the threads that do it.
-- An atomic upload has a rename more, and a name to make up.
--
-- The files take turns with 256 names. What holds of --target and the disk in
-- sftp-transfer holds here. Removing the file is one more call for each
-- transfer. ext4 starts to write a file out as it is closed if it had been
-- emptied, so downloads with --target existing have the disk in their time.
--
-- The result is the child's wall; record.child.window_ms is the transfers
-- alone, and us_per_file the time for each. The same is checked as by
-- sftp-transfer.
--
--   brokkr bench sftp-files --direction upload,download --driver blocking,tokio-current
--   brokkr bench sftp-files --transport io --local memory --publish plain,atomic
--   brokkr bench sftp-files --transport io --rtt 5 --files 1000

local result = require("result")
local contract = require("catalog")("sftp-files")
local plan = require("sftp")

function preflight(params)
    if params.sftp_server ~= nil then
        local r = binary_with({ program = params.sftp_server, deadline = 10 }, "-h")
        if r.start_error then
            fail("sftp-server cannot run at " .. params.sftp_server .. ": " .. r.start_error)
        end
    end
end

function validate(params, keys)
    contract.check(params, keys)
end

function bench(params, keys)
    local size = tonumber(params.size)
    local files = params.files or plan.files
    local r = contract.run(result.options(), params, keys, {
        scratch = scratch("sftp"),
        publish = params.publish or plan.publish,
        target = plan.target_for(params),
        files = files,
    }):ok()
    local child = contract.parse(r, keys)
    if child.files ~= tonumber(files) or child.bytes ~= size * child.files then
        fail("the child moved " .. child.files .. " files")
    end
    result.derive(child, "us_per_file", child.window_ms * 1000 / child.files)
    -- The settings that hold, after the server's limits.
    local chunk = tonumber(params.chunk) * plan.kib
    if child.read_chunk ~= chunk or child.write_chunk ~= chunk
        or child.window ~= tonumber(params.window) then
        fail("the session does not have the chunk and window that were asked for")
    end
    if params.transport == "io" then
        if child.server_largest_data ~= math.min(chunk, size) then
            fail("the largest read or write had " .. child.server_largest_data .. " bytes")
        end
        if child.server_peak_data_requests > child.window then
            fail("more requests in flight than the window allows")
        end
    end
    record.child = child
    result.per_op(child, child.files)
end
