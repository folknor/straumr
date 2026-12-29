-- sftp-transfer: large files up or down over one SFTP session, through
-- upload, upload_atomic, download, or upload_file and download_file.
--
-- A file of --file_mib goes again and again under one name until --gib have
-- been moved. The time for each byte is the driver's reads, writes, copies
-- and wake-ups, and the server's, which shares the machine: the io server
-- copies each reply once and checks the ends of each write, a process also
-- reads or writes its file. Compare revisions or settings under one
-- transport. A window or a chunk hardly shows over a pipe beyond the number
-- of calls; with --rtt the reply to each request is late, and it does.
--
-- With --transport process, uploads land in a file on the disk of the
-- iteration directory. --target new, the default, removes it before each
-- transfer, inside the window. ext4 as it is usually mounted starts to write a
-- file out when it was emptied and is closed, and when it is renamed over
-- another, and a new file escapes that. --target existing keeps it: then most
-- of the time is the disk's, and all of --gib is written to it, so give less.
-- In older revisions download_file emptied the file that it had just made, which
-- counts too, so there --direction download --local file has the disk in it either way. The disk
-- columns of the sidecar's window phase say what was written meanwhile.
--
-- The result is the child's wall; record.child.window_ms is the transfers
-- alone, and mib_per_s the rate within it. Checked on every run: bytes of each
-- file as the driver counts them, the contents of what was written last, and
-- with the io transport the number of opens, closes and renames, that uploads
-- have no gap and end up under the right names, the size of the largest
-- request, and that no more of them than the window waited for a reply
-- (server_peak_data_requests, which without --rtt is only what the server
-- found at once).
--
--   brokkr bench sftp-transfer --direction upload,download --driver blocking,tokio
--   brokkr bench sftp-transfer --transport process --publish atomic
--   brokkr bench sftp-transfer --rtt 20 --window 16,64,256 --gib 1
--   brokkr bench --rounds 6 --commit A --commit B sftp-transfer --transport process

local result = require("result")

-- Whether the transfers write files on this machine's disk.
local function writes_here(params)
    if params.direction == "upload" then
        return params.transport == "process"
    end
    return params["local"] == "file"
end

function validate(params)
    if tonumber(params.gib or "128") * 1024 % tonumber(params.file_mib) ~= 0 then
        fail("--gib is no whole number of files of --file_mib")
    end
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
    if params.rtt ~= nil and params.gib == nil then
        fail("with --rtt nearly all the time is waiting: give --gib")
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
    local size = tonumber(params.file_mib) * 1048576
    local files = tonumber(params.gib or "128") * 1024 / tonumber(params.file_mib)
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
        size = size,
        files = files,
        names = 1,
    }):ok()
    local child = result.parse(r, { "window_ms", "bytes", "files", "read_chunk", "write_chunk", "window" }, keys)
    if child.bytes ~= size * files then
        fail("the child moved " .. child.bytes .. " bytes")
    end
    child.mib_per_s = child.bytes / 1048576 / (child.window_ms / 1000)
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
