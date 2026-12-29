-- ws-messages: what a WebSocket message costs, by driver, by side and by the
-- way it is received and sent. The instrument (straumr-bench ws-messages) runs
-- --messages messages over one connection. The result is the measured child's
-- wall. Read record.child.window_ms and us_per_message for the window alone.
--
-- The other end is raw frames made in advance by code that shares nothing with
-- straumr-ws, so it is the same for both revisions of a comparison. Over
-- --transport tcp it is another process, so the CPU time and context switches
-- of the window (`brokkr sidecar UUID`, the WINDOW_START..WINDOW_END phase)
-- are the measured side's alone. It checks every byte that it gets.
--
-- --flow echo is a closed loop: a batch of --depth messages arrives, all of
-- them are received, and then as many are sent back. With depth 1 it is the
-- latency of a message with the work of both ends in it, and round_p50_us and
-- round_p99_us are what the other end saw. A deeper batch still waits for its
-- answer, so it is no throughput. That is --flow recv and --flow send, one way
-- without waiting. There the slower end sets the wall: if the measured side has
-- avg_cores well below 1, compare its CPU time and not the wall.
--
-- --transport memory has no socket and no other process. The input is copied in
-- and the output is looked at (all of it in the warm-up, then one part in 64),
-- so the wall is the driver and the connection, with little noise. Take it for
-- a change of a few percent, and tcp for what it means to an application. Runs
-- of the two do not compare.
--
-- What to compare for what:
--   text below 4 KiB is copied and validated again for `read` and `recv`:
--     --transport memory --flow recv --content text,wide,binary --size 4000
--     and --recv into, which does neither. binary is the copy without the
--     validation, wide the validation at its slowest.
--   large messages, whose buffers grow, are wiped and freed:
--     --transport memory --size 1048576 --flow recv,send, and --recv into,
--     which keeps the buffer of the message.
--   fragments and reassembly: --frame 1000 --size 4000 against --frame 0.
--   masking, with its keys from the system for every 256 frames:
--     --transport memory --flow send --side server,client, --size 16 with
--     --send queued --depth 64 for the keys, --size 65536 for the masking. The
--     difference is both of them and the longer header; nothing here takes them
--     apart.
--   a poll of the Tokio driver that finds nothing: --transport memory --flow
--     echo --driver tokio,tokio-split --empty 1000. One future is polled so
--     many times. With --keepalive armed each has a timer to look after.
--   a blocking read that times out frees the buffers, and the next grows them
--     again: --driver blocking --empty 0,1 --depth 1,32. The timeout is zero,
--     so nothing sleeps; a real pause is for ws-blocking-idle.
--   the halves: --driver tokio,tokio-split. The latter has a channel between
--     two tasks in an echo, which is part of its figure.
--   Pongs: --content ping --size 8.
--
-- reads_, empty_reads_ and writes_per_message are the calls of the driver on
-- its stream (not system calls: a TimedSocket that waits makes three). In
-- memory they are exact and a change of them is a change of the driver. Over
-- tcp they follow the timing. In an echo with --depth 1 and --frame 0, a
-- message that comes in one read is handed out from the input buffer without
-- being reassembled, and reads_per_message above 1 says how often it was not.
--
-- What --empty makes are always calls of read or recv, also with --recv into,
-- and the wrapper's counting of each, a few plain loads and stores, is in them.
--
-- Copies and growth also show as allocations (benches.toml, Builds), where one
-- iteration with few messages is enough: kv.allocations_per_op, kv.bytes_per_op.
-- An owned Tokio send of a message that was not received is a clone, and in
-- there. The memory transport adds the buffer for the parts it checks.
--
-- The checks: the plan of the child is the one asked for; the other end got
-- every answer; the forced empty receives each read once and found nothing (the
-- child fails otherwise); masking keys do not repeat.
--
--   brokkr bench ws-messages --driver blocking,tokio,tokio-split --side server,client
--   brokkr bench ws-messages --flow recv,send --size 16,200,4000,65536,1048576
--   brokkr bench --rounds 6 --commit A --commit B ws-messages --transport memory \
--       --flow recv --content wide --size 4000
--   brokkr bench --iterations 1 ws-messages --build allocations --transport memory \
--       --flow recv --size 4000,1048576 --messages 10000

local result = require("result")

local WORDS = { "driver", "side", "flow", "content", "recv", "send", "keepalive", "transport" }
local NUMBERS = { "size", "frame", "depth", "empty" }

local REQUIRED = {
    "setup_ms", "window_ms", "teardown_ms", "messages", "warmup_messages",
    "us_per_message", "payload_mb_per_s", "reads_per_message",
    "empty_reads_per_message", "writes_per_message",
}

-- Rough costs of the calibration in nanoseconds: of a message and of a byte of
-- it by direction, of a frame, and of a receive that finds nothing.
local COST = {
    tcp = {
        echo = { 9500, 0.6 }, recv = { 200, 0.2 }, send = { 2400, 0.13 },
        frame = 40, empty = 430,
    },
    memory = {
        echo = { 500, 0.2 }, recv = { 120, 0.1 }, send = { 270, 0.03 },
        frame = 40, empty = 220,
    },
}
local WINDOW_NS = 20e9

-- How many messages take about WINDOW_NS, in whole thousands of batches where
-- there are that many.
local function messages(params)
    local cost = COST[params.transport]
    local size, frame, depth = tonumber(params.size), tonumber(params.frame), tonumber(params.depth)
    local message, byte = cost[params.flow][1], cost[params.flow][2]
    local each = message + size * byte
    if frame > 0 then
        each = each + size / frame * cost.frame
    end
    local batch = each * depth + tonumber(params.empty) * cost.empty
    if params.flow == "echo" and params.transport == "tcp" then
        -- Only the first message of a batch waits for the other end.
        batch = batch - (depth - 1) * (message - cost.recv[1] - cost.send[1])
    end
    local batches = math.floor(WINDOW_NS / batch)
    if batches >= 1000 then
        batches = batches - batches % 1000
    end
    if batches < 1 then
        batches = 1
    end
    return string.format("%d", batches * depth)
end

function validate(params)
    local size, frame, depth = tonumber(params.size), tonumber(params.frame), tonumber(params.depth)
    if frame ~= 0 and (frame < 125 or frame >= size) then
        fail("--frame is 0, or at least 125 and less than --size")
    end
    if depth * size > 16777216 then
        fail("a batch of --depth messages has at most 16 MiB")
    end
    if params.messages ~= nil and tonumber(params.messages) % depth ~= 0 then
        fail("--messages is a multiple of --depth")
    end
    if params.flow == "recv" and (depth ~= 1 or params.send ~= "each") then
        fail("--depth and --send are for echo and send")
    end
    if params.flow == "send" and params.recv ~= "owned" then
        fail("--recv is for echo and recv")
    end
    if tonumber(params.empty) ~= 0 and (params.flow ~= "echo" or params.content == "ping") then
        fail("--empty is for an echo of messages")
    end
    if params.send == "prepared" and params.side == "client" then
        fail("--send prepared is for a server: a client masks every frame")
    end
    if params.content == "ping" and (params.flow ~= "echo" or depth ~= 1 or frame ~= 0
        or size > 125 or params.send ~= "each") then
        fail("--content ping is an echo, one at a time, of at most 125 bytes, and sends nothing itself")
    end
end

function bench(params, keys)
    local wanted = params.messages or messages(params)
    local args = { messages = wanted }
    for _, name in ipairs(WORDS) do args[name] = params[name] end
    for _, name in ipairs(NUMBERS) do args[name] = params[name] end
    local r = binary_with(result.options(nil, { deadline = 1800 }), "ws-messages", args):ok()
    local child = result.parse(r, REQUIRED, keys)
    for _, name in ipairs(WORDS) do
        if child[name] ~= params[name] then
            fail("the child reports " .. name .. " " .. tostring(child[name]) .. ", not " .. params[name])
        end
    end
    for _, name in ipairs(NUMBERS) do
        if child[name] ~= tonumber(params[name]) then
            fail("the child reports " .. name .. " " .. tostring(child[name]) .. ", not " .. params[name])
        end
    end
    if child.messages ~= tonumber(wanted) then
        fail("the child made " .. tostring(child.messages) .. " messages, not " .. wanted)
    end
    if params.transport == "tcp" then
        -- One acknowledgment, or every answer.
        local due = child.messages + child.warmup_messages
        if params.flow == "recv" then due = 1 end
        if child.peer_checked ~= due then
            fail("the other end checked " .. tostring(child.peer_checked) .. " messages, not " .. due)
        end
    end
    record.child = child
    result.per_op(child, child.messages)
end
