-- http-body: --total bytes in bodies of --size, one after another over one
-- connection, down (responses) or up (requests). The result is the measured
-- child's wall; mib_per_s is the window alone.
--
-- --read is what the application takes or gives at a time, 0 for bytes() and
-- Body::bytes. --pause-us is what it sleeps for each of those pieces, which
-- makes it slower than the network: the timer adds some 60 us of its own. The
-- wall is then given by the pause. Read the counts, and the window's CPU from
-- `brokkr sidecar UUID`, WINDOW_START..WINDOW_END.
--
-- HTTP/2 gathers the credit for what is read and returns it once there is enough of
-- it, or earlier if the origin has little left to send with. How much is enough is the
-- client's choice and not part of this bench. A slow application that reads little at a
-- time can thus send an update for every read and get as small a DATA frame for it. That
-- shows in
--
--   updates_per_mib, writes_per_mib, data_frames_per_mib
--   peer_updates_unit             updates of a stream by no more than one read
--   peer_data_out_small           DATA frames with less than 4 KiB
--   update_bytes_median_below,    the power of two above the median size, less
--   data_bytes_median_below       one
--   client_window_first, _last    the stream window that the client gave, at
--                                 the edges of the window: it grows by itself
--
-- Only bodies larger than client_window_last can run out of credit. The origin
-- sends as soon as it may, and never waits to fill a frame. For an upload
-- peer_data_in counts the client's frames (HTTP/1.1: its chunks, or the reads
-- of the origin) and the origin gives --peer-window for each stream. A smaller
-- one makes the client wait for credit. Pieces of an upload go through
-- Body::reader (blocking) or Body::tokio, so they are not its frames.
--
-- socket_reads and socket_writes are the client's, above TLS. peer_cores says
-- how busy the origin was: near 1 it may be what limits the run.
--
-- The checks: every body was whole and right at the ends of every piece, all of
-- it over one connection.
--
--   brokkr bench http-body --protocol h1,h2
--   brokkr bench http-body --direction up --peer-window 65535,1048576
--   brokkr bench http-body --size 65536,1048576,16777216
--   brokkr bench http-body --read 1024,16384 --pause-us 20 --total 33554432

local result = require("result")

local REQUIRED = {
    "setup_ms", "window_ms", "teardown_ms", "driver", "protocol", "tls", "direction", "bytes",
    "transfers", "app_pieces", "mib_per_s", "window_dials", "socket_reads", "socket_writes",
    "peer_accepted", "peer_requests", "peer_received", "peer_sent", "peer_data_in",
    "peer_data_out", "peer_updates_stream", "peer_updates_connection", "updates_per_mib",
    "writes_per_mib", "data_frames_per_mib", "client_window_last",
}

function validate(params)
    local size, total = tonumber(params.size), tonumber(params.total)
    if total % size ~= 0 then
        fail("--total " .. params.total .. " is no multiple of --size " .. params.size)
    end
    if params.read == "0" and params["pause-us"] ~= "0" then
        fail("--read 0 takes a body whole, with nothing to pause between")
    end
    if params.read == "0" and params.direction == "up" and params.length == "unknown" then
        fail("--read 0 hands over a body whose length is known")
    end
end

function bench(params, keys)
    local r = binary_with(result.options(nil), "http-body", {
        driver = params.driver,
        protocol = params.protocol,
        tls = params.tls,
        root = params.root.file,
        leaf = params.leaf.file,
        key = params.key.file,
        direction = params.direction,
        size = params.size,
        total = params.total,
        read = params.read,
        ["pause-us"] = params["pause-us"],
        length = params.length,
        ["peer-window"] = params["peer-window"],
    }):ok()
    local child = result.parse(r, REQUIRED, keys)
    local total = tonumber(params.total)
    local moved = child.peer_sent
    if params.direction == "up" then moved = child.peer_received end
    if child.bytes ~= total or moved ~= total then
        fail("the origin counted " .. tostring(moved) .. " bytes of body, not " .. params.total)
    end
    if child.direction ~= params.direction or child.protocol ~= params.protocol then
        fail("the child ran another workload")
    end
    if child.window_dials ~= 0 or child.peer_accepted ~= 0 then
        fail("the window needed " .. tostring(child.window_dials) .. " new connections")
    end
    if child.peer_requests ~= child.transfers then
        fail("the origin got " .. tostring(child.peer_requests) .. " requests")
    end
    record.child = child
    result.per_op(child, child.transfers)
end
