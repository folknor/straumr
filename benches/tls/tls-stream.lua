-- tls-stream: application data through two TlsStreams, the client's and the
-- server's, TLS 1.3 with AES-128-GCM. The handshake is setup. The window is
-- --bytes of plaintext in each direction the --flow has, written --write-bytes
-- and read --read-bytes at a time, with a flush of the application after each
-- 64 KiB (or each message of an echo). Every byte that arrives is compared.
--
-- --transport says what the wall is about:
--
--   memory  Both ends take turns on one thread over a pipe that costs next to
--           nothing: the cost of the drivers and the record layer. Every count
--           below is the same in each run. A byte can be read once the driver has
--           flushed it.
--   choppy  The same pipe, but no call moves more than 4 KiB and every other
--           read, write and flush of an end would block (async: is pending and
--           wakes at once). For partial writes and calls that are made again,
--           whose counts are exact too. It says nothing about whether the
--           right waker is registered.
--   tcp     Loopback, a thread for each end, or a task on a runtime of two
--           threads: what a call to the kernel for each record costs. The counts
--           depend on timing there. They are the driver's calls to the transport,
--           and a pending one of Tokio's need not have reached the kernel.
--
-- Small reads with full writes show what one read call costs, since nearly all
-- of them take from what is decrypted already. Small writes with large reads
-- show a write, with a record and a flush for each. upload and download in
-- memory split the window into the turns of the writer and those of the
-- reader, writer_ms and reader_ms. The writer's turn ends after the
-- application's flush; the harness's own part is in both, the comparison of the
-- bytes in the reader's. Compare drivers and revisions by the whole wall
-- first, because a driver may move work from one turn to the other.
--
-- record.child has for each end (client_*, server_*)
--
--   app_reads, app_writes, app_flushes   calls of the application with a result
--   *_again                              those pending or that would block
--   reads, writes, flushes               the driver's calls of the transport
--                                        that had a result
--   *_pending                            those that were pending, not in the above
--   partial_writes, *_wire_bytes, records, key_updates
--   both_pending                         how often a read and a write of the
--                                        transport waited at once (duplex)
--
-- and, where the ends take turns in one direction, what the writes had left when
-- the application flushed at the end of a turn: unflushed_bytes that the
-- transport had been given, owed_turns after which the stream itself had
-- output, late_writes and late_bytes that this flush wrote. In memory all are 0
-- as long as each write sends and flushes its record. A driver that gathers
-- records shows there and in flushes_per_record. Over the choppy pipe the last
-- record of a turn is always left to that flush.
--
-- record.kv has the rates of calls with a result (brokkr results --metric
-- kv.NAME): ns_per_write and
-- ns_per_read, of the turns over the application's calls, and per record of the
-- sending end writes_per_record, flushes_per_record and, of the other,
-- reads_per_record.
--
--   brokkr bench tls-stream --driver blocking,tokio,futures-io
--   brokkr bench tls-stream --read-bytes 1 --driver blocking,tokio
--   brokkr bench tls-stream --write-bytes 1 --driver blocking,tokio
--   brokkr bench tls-stream --transport tcp --driver blocking,tokio

local result = require("result")

local MIB = 1024 * 1024

-- Nanoseconds in calibration, on a recent x86 host with VAES: for each byte, for
-- each read or write call of the application and for each record. They only
-- choose how much work the window has.
local COST = {
    memory = { byte = 0.33, call = 15, record = 280 },
    choppy = { byte = 0.38, call = 15, record = 320 },
    tcp = { byte = 0.25, call = 15, record = 2200 },
}
local WINDOW_NS = 15e9

local function bytes_for(params)
    local write = tonumber(params["write-bytes"])
    if params.bytes ~= nil then
        return tonumber(params.bytes)
    end
    local read = tonumber(params["read-bytes"])
    local cost = COST[params.transport]
    local per_byte = cost.byte + cost.call / write + cost.call / read + cost.record / math.min(write, 16384)
    if params.flow == "echo" and params.transport == "tcp" then
        -- Each message waits for the other end to wake up.
        per_byte = per_byte + 2300 / write
    end
    local bytes = WINDOW_NS / per_byte
    if params.flow == "echo" or params.flow == "duplex" then
        bytes = bytes / 2
    end
    -- A whole number of writes and, if they are small, of MiB.
    local unit = MIB
    if unit % write ~= 0 then unit = write end
    return math.max(1, math.floor(bytes / unit)) * unit
end

function validate(params, keys)
    if keys.identity == "mldsa65" then
        fail("mldsa65 needs a private policy, which only tls-negotiation has")
    end
    if params.flow == "duplex" and (params.driver ~= "tokio" or params.transport == "choppy") then
        fail("--flow duplex needs --driver tokio and --transport memory or tcp")
    end
    if params.bytes ~= nil and tonumber(params.bytes) % tonumber(params["write-bytes"]) ~= 0 then
        fail("--bytes " .. params.bytes .. " is not a multiple of --write-bytes " .. params["write-bytes"])
    end
end

local PER_END = {
    "app_writes", "app_writes_again", "app_reads", "app_reads_again", "app_flushes",
    "reads", "read_pending", "read_wire_bytes", "writes", "write_pending", "write_wire_bytes",
    "partial_writes", "flushes", "flush_pending", "records", "both_pending", "key_updates",
}

local function required()
    local keys = {
        "setup_ms", "window_ms", "teardown_ms", "driver", "transport", "flow", "suite",
        "write_bytes", "read_bytes", "bytes",
    }
    for _, key in ipairs(PER_END) do
        keys[#keys + 1] = "client_" .. key
        keys[#keys + 1] = "server_" .. key
    end
    return keys
end

-- That `from` sent `bytes` and `to` got them.
local function check_direction(child, params, from, to, bytes)
    local write = tonumber(params["write-bytes"])
    local writes = bytes / write
    local records = writes * math.ceil(write / 16384)
    if child[from .. "_app_writes"] < writes then
        fail("the " .. from .. " made " .. child[from .. "_app_writes"] .. " writes for " .. writes)
    end
    if child[to .. "_app_reads"] < bytes / tonumber(params["read-bytes"]) then
        fail("the " .. to .. " made " .. child[to .. "_app_reads"] .. " reads for " .. bytes .. " bytes")
    end
    -- One that gathers writes may make fewer, but no record holds more than 16 KiB.
    if child[from .. "_records"] < math.ceil(bytes / 16384) then
        fail("the " .. from .. " sent " .. child[from .. "_records"] .. " records for " .. bytes .. " bytes")
    end
    if child[from .. "_write_wire_bytes"] <= bytes then
        fail("the " .. from .. " sent less than it was given")
    end
    if child[to .. "_read_wire_bytes"] > child[from .. "_write_wire_bytes"] then
        fail("the " .. to .. " read more than was sent")
    end
    return records
end

function bench(params, keys)
    local bytes = bytes_for(params)
    local r = binary_with(result.options(nil, { deadline = 900 }), "tls-stream", {
        driver = params.driver,
        transport = params.transport,
        flow = params.flow,
        ["write-bytes"] = params["write-bytes"],
        ["read-bytes"] = params["read-bytes"],
        bytes = bytes,
        root = params.root.file,
        leaf = params.leaf.file,
        key = params.key.file,
    }):ok()
    local child = result.parse(r, required(), keys)
    for _, name in ipairs({ "driver", "transport", "flow" }) do
        if child[name] ~= params[name] then
            fail("the child ran --" .. name .. " " .. tostring(child[name]) .. ", not " .. params[name])
        end
    end
    if child.suite ~= "TLS_AES_128_GCM_SHA256" then
        fail("the child negotiated " .. tostring(child.suite))
    end
    if child.bytes ~= bytes then
        fail("the child moved " .. tostring(child.bytes) .. " bytes, not " .. bytes)
    end
    if params.flow ~= "download" then
        check_direction(child, params, "client", "server", bytes)
    end
    if params.flow ~= "upload" then
        check_direction(child, params, "server", "client", bytes)
    end
    local kv = record.kv or {}
    local writer, reader = "client", "server"
    if params.flow == "download" then writer, reader = "server", "client" end
    local records = child[writer .. "_records"]
    kv.writes_per_record = child[writer .. "_writes"] / records
    kv.flushes_per_record = child[writer .. "_flushes"] / records
    kv.reads_per_record = child[reader .. "_reads"] / records
    if child.writer_ms ~= nil then
        kv.ns_per_write = child.writer_ms * 1e6 / child[writer .. "_app_writes"]
        kv.ns_per_read = child.reader_ms * 1e6 / child[reader .. "_app_reads"]
    elseif (params.flow == "upload" or params.flow == "download") and params.transport ~= "tcp" then
        fail("the child did not tell the writer's time from the reader's")
    end
    record.kv = kv
    record.child = child
    result.per_op(child, records)
end
