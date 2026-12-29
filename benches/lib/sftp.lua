-- Conditional defaults stay out of the runner tables so validation can
-- distinguish omission from explicit work, including on historical children.
local plan = {
    kib = 1024, mib = 1048576, gib_bytes = 1073741824,
    decode = { decoder = "2560", session = "512" },
    gib = "128",
    files = "500000",
    count = "5000000",
    lists = "5000",
    batches = "40000",
    publish = "plain",
    target = "new",
    feed = "65536",
    packet = "chunk",
    offset = "straddle",
    driver = "blocking",
    hold = "20",
    seconds = "60",
    sessions = "20480",
    beside = "0",
    beside_as = "closing",
}

function plan.check_rtt(params, work)
    if params.rtt == nil then return end
    if params.transport ~= "io" then fail("--rtt is for the io transport") end
    if params[work] == nil then
        fail("with --rtt nearly all the time is waiting: give --" .. work)
    end
end

return plan
