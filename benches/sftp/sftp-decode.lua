-- sftp-decode: a fixed number of bytes of SFTP DATA replies through the
-- client's decoder.
--
-- --arm decoder feeds straumr_sftp::proto::Decoder a stream the instrument
-- builds: --packet sets the DATA payload sizes, --feed the bytes per feed,
-- --offset where packet boundaries fall against feed boundaries. A body that
-- arrives in one feed is decoded where it lies; one cut by a feed boundary is
-- joined in the decoder's buffer first. aligned ends packets on feed
-- boundaries, straddle keeps feed boundaries inside packets. Aligning changes
-- packet sizes to fit the feeds, so the pair compares layouts and does not isolate the
-- copy. The child reports how many bodies of each kind the layout makes, and
-- their bytes (planned_bodies_in_place, planned_bytes_in_place,
-- planned_bodies_joined, planned_bytes_joined).
--
-- --arm session downloads the same amount through the blocking driver from a
-- server thread in the child, serving from memory: the decoder inside the
-- whole driver, with the driver's feed sizes. --feed, --packet and
-- --offset belong to the decoder arm and are refused with the session arm.
--
-- The result is the child's wall; record.child.window_ms is the decoding
-- alone, and gib_per_s (decoder arm) the rate within it.
--
--   brokkr bench sftp-decode --offset aligned,straddle
--   brokkr bench sftp-decode --arm session

local result = require("result")
local contract = require("catalog")("sftp-decode")
local plan = require("sftp")

local DECODER_ONLY = { "feed", "packet", "offset" }

function validate(params, keys)
    contract.check(params, keys)
end

function bench(params, keys)
    local gib = params.gib
    local args
    if params.arm == "decoder" then
        args = {
            arm = "decoder",
            feed = params.feed or plan.feed,
            packet = params.packet or plan.packet,
            offset = params.offset or plan.offset,
        }
        -- About a minute: the calibration decoded 37 to 45 GB/s.
        gib = gib or plan.decode.decoder
    else
        args = {}
        -- About a minute: the calibration downloaded about 9 GB/s.
        gib = gib or plan.decode.session
    end
    args.bytes = tonumber(gib) * plan.gib_bytes

    local r = contract.run(result.options(), params, keys, args):ok()
    local child = contract.parse(r, keys)
    if child.bytes == 0 then fail("the child decoded nothing") end
    if params.arm == "decoder" then
        if child.planned_bodies_in_place + child.planned_bodies_joined ~= child.messages then
            fail("the plan does not count every message once")
        end
        -- Every byte belongs to a body, bar four of length before each.
        if child.planned_bytes_in_place + child.planned_bytes_joined ~= child.bytes - 4 * child.messages then
            fail("the plan does not count every byte once")
        end
    end
    record.child = child
end
