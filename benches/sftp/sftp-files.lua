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
--   brokkr bench sftp-files --direction upload,download --driver blocking,tokio
--   brokkr bench sftp-files --transport io --local memory --publish plain,atomic
--   brokkr bench sftp-files --transport io --rtt 5 --files 1000

local result = require("result")

local NAMES = "256"

-- Whether the transfers write files on this machine's disk.
local function writes_here(params)
    if params.direction == "upload" then
        return params.transport == "process"
    end
    return params["local"] == "file"
end

function validate(params)
    if params.publish ~= nil and (params.direction ~= "upload" or params["local"] ~= "memory") then
        fail("--publish is for uploads from memory: no call uploads a local file atomically")
    end
    if params.target ~= nil and not writes_here(params) then
        fail("--target is for transfers that write a file here: an upload to a process, or a download to a file")
    end
    if params.clock == "tokio" and params.driver == "tokio" then
        fail("--clock tokio is for the blocking driver; the Tokio one keeps that time anyway")
    end
    if params.transport ~= "process" and params.sftp_server ~= nil then
        fail("--sftp_server is for the process transport")
    end
    if params.rtt ~= nil and params.transport ~= "io" then
        fail("--rtt is for the io transport")
    end
    if params.rtt ~= nil and params.files == nil then
        fail("with --rtt nearly all the time is waiting: give --files")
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
    local size = tonumber(params.size)
    local files = params.files or "500000"
    local target = "none"
    if writes_here(params) then
        target = params.target or "new"
    end
    local r = binary_with(result.options(), "sftp-transfer", {
        scratch = scratch("sftp"),
        direction = params.direction,
        driver = params.driver,
        transport = params.transport,
        ["sftp-server"] = params.sftp_server,
        clock = params.clock,
        ["rtt-ms"] = params.rtt or "0",
        chunk = tonumber(params.chunk) * 1024,
        window = params.window,
        publish = params.publish or "plain",
        ["local"] = params["local"],
        target = target,
        size = params.size,
        files = files,
        names = NAMES,
    }):ok()
    local child = result.parse(r, { "window_ms", "bytes", "files", "read_chunk", "write_chunk", "window" }, keys)
    if child.files ~= tonumber(files) or child.bytes ~= size * child.files then
        fail("the child moved " .. child.files .. " files")
    end
    child.us_per_file = child.window_ms * 1000 / child.files
    -- The settings that hold, after the server's limits.
    local chunk = tonumber(params.chunk) * 1024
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
