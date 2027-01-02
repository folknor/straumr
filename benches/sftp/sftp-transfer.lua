-- sftp-transfer: large files up or down over one SFTP session, through
-- upload, upload_atomic, download, or upload_file and download_file.
--
-- A file of --file_mib goes again and again under one name until --gib have
-- been moved. The time for each byte is the driver's reads, writes, copies
-- and wake-ups plus the work of the peer thread. Use --rtt to delay
-- replies and see the effect of chunk size and window on overlap.
--
-- For downloads to disk, --target new removes the file before each
-- transfer inside the window. With existing, each transfer replaces it.
--
-- The result is the child's wall; record.child.window_ms is the transfers
-- alone, and mib_per_s the rate within it. Checked on every run: bytes of each
-- file as the driver counts them, the contents of what was written last, and
-- the number of opens, closes and renames, that uploads
-- have no gap and end up under the right names, the size of the largest
-- request, and that no more of them than the window waited for a reply
-- (server_peak_data_requests, which without --rtt is only what the server
-- found at once).
--
--   brokkr bench sftp-transfer --direction upload,download --driver blocking,tokio-current
--   brokkr bench sftp-transfer --publish atomic
--   brokkr bench sftp-transfer --rtt 20 --window 16,64,256 --gib 1
--   brokkr bench --rounds 6 --commit A --commit B sftp-transfer

local result = require("result")
local contract = require("catalog")("sftp-transfer")
local plan = require("sftp")

function validate(params, keys)
    contract.check(params, keys, { gib = params.gib or plan.gib })
end

function bench(params, keys)
    local size = tonumber(params.file_mib) * plan.mib
    local files = tonumber(params.gib or plan.gib) * plan.kib / tonumber(params.file_mib)
    local r = contract.run(result.options(), params, keys, {
        scratch = scratch("sftp"),
        publish = params.publish or plan.publish,
        target = plan.target_for(params),
        size = size,
        files = files,
    }):ok()
    local child = contract.parse(r, keys)
    if child.bytes ~= size * files then
        fail("the child moved " .. child.bytes .. " bytes")
    end
    result.derive(child, "mib_per_s", child.bytes / 1048576 / (child.window_ms / 1000))
    -- The settings that hold, after the server's limits.
    local chunk = tonumber(params.chunk) * plan.kib
    if child.read_chunk ~= chunk or child.write_chunk ~= chunk
        or child.window ~= tonumber(params.window) then
        fail("the session does not have the chunk and window that were asked for")
    end
    if child.server_largest_data ~= math.min(chunk, size) then
        fail("the largest read or write had " .. child.server_largest_data .. " bytes")
    end
    if child.server_peak_data_requests > child.window then
        fail("more requests in flight than the window allows")
    end
    record.child = child
    result.per_op(child, child.files)
end
