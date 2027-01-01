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


function plan.target_for(p)
    local writes = p.direction == "upload" and p.transport == "process"
        or p.direction == "download" and p["local"] == "file"
    return writes and (p.target or plan.target) or "none"
end

function plan.preflight(params)
    if params.sftp_server ~= nil then
        local r = binary_with({ program = params.sftp_server, deadline = 10 }, "-h")
        if r.start_error then
            fail("sftp-server cannot run at " .. params.sftp_server .. ": " .. r.start_error)
        end
    end
end

return plan
