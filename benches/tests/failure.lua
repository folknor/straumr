-- The parent alone classifies a run. Preserve the runner's own failure
-- diagnostics for old children and unclassified exits.
local function failure(exit, text)
    local r = run { bench = "ct-eq", calls = { { exit = exit, stderr = text } } }
    assert(r.outcome == "failed", r.outcome)
    return r.reason
end

test("a classified failure includes the parent's reason", function()
    local reason = failure(4, "peer-error[peer]: stopped\nerror[fixture]: bad file\n")
    assert(string.find(reason, "error[fixture]: bad file", 1, true) and not string.find(reason, "peer-error", 1, true), reason)
end)
test("isolation can fail before the instrument regains control", function()
    local reason = failure(1, "bench-bootstrap begin\nunshare failed\n")
    assert(string.find(reason, "error[unavailable]", 1, true), reason)
    reason = failure(1, "bench-bootstrap begin\nbench-bootstrap end\n")
    assert(not string.find(reason, "error[unavailable]", 1, true), reason)
end)
