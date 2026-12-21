-- sftp-decode: a fixed number of bytes of SFTP DATA replies through the
-- client's decoder (PERF-008: Decoder::feed moves the unconsumed bytes to
-- the front of its buffer on a feed after a drain).
--
-- --arm decoder feeds straumr_sftp::proto::Decoder a stream the instrument
-- builds: --packet sets the DATA payload sizes, --feed the bytes per feed,
-- --offset where packet boundaries fall against feed boundaries. aligned
-- ends packets on feed boundaries, so no feed moves bytes; straddle keeps
-- feed boundaries inside packets, so each feed after a completed message
-- moves the partial one behind it. The pair isolates the move. The child
-- reports what the layout makes the feeds do (planned_appends,
-- planned_zero_survivor_drains, planned_compactions,
-- planned_surviving_bytes_moved), and with --evidence on what the decoder
-- counted (decoder_*), which match planned_* while feed drains a prefix.
--
-- --arm session downloads the same amount through Sftp::from_io from a
-- server thread in the child, serving from memory: the decoder inside the
-- whole driver. Feed sizes are the driver's; --evidence on reports
-- decoder_feeds and decoder_fed_bytes, whose ratio is the mean feed.
-- --feed, --packet and --offset belong to the decoder arm and are refused
-- with the session arm.
--
-- The result is the child's wall; record.child.window_ms is the decoding
-- alone, and gib_per_s (decoder arm) the rate within it. Read timing from
-- evidence=off runs.
--
--   brokkr bench sftp-decode --offset aligned,straddle
--   brokkr bench sftp-decode --arm session

local result = require("result")

local DECODER_ONLY = { "feed", "packet", "offset" }

function validate(params)
    if params.arm == "session" then
        for _, name in ipairs(DECODER_ONLY) do
            if params[name] ~= nil then
                fail("--" .. name .. " is for the decoder arm; the session arm reads as the driver does")
            end
        end
    end
end

function bench(params)
    local gib = params.gib
    local args
    if params.arm == "decoder" then
        args = {
            arm = "decoder",
            feed = params.feed or "65536",
            packet = params.packet or "chunk",
            offset = params.offset or "straddle",
        }
        -- About a minute: the calibration decoded 37 to 45 GB/s.
        gib = gib or "2560"
    else
        args = { arm = "session" }
        -- About a minute: the calibration downloaded about 9 GB/s.
        gib = gib or "512"
    end
    args.bytes = tonumber(gib) * 1073741824

    local r = binary_with(result.options(), "sftp-decode", args):ok()
    local required = { "window_ms", "bytes" }
    if params.arm == "decoder" then
        required = { "window_ms", "bytes", "messages", "feeds", "planned_compactions" }
    end
    local child = result.parse(r, required)
    if child.bytes == 0 then fail("the child decoded nothing") end
    record.child = child
end
