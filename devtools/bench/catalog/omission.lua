-- Presence checks apply before the script has filled conditional defaults.
local work = {
    ["sftp-transfer"] = "gib", ["sftp-files"] = "files", ["sftp-ops"] = "count",
    ["sftp-release"] = "batches", ["sftp-list"] = "lists",
}
local function omission(name, p, given)
    if name == "sftp-decode" and p.arm == "session" and (p.feed or p.packet or p.offset) then
        fail("--feed, --packet and --offset are for the decoder arm")
    end
    if name == "sftp-session" and not p.beside and p.beside_as then
        fail("--beside_as says what the --beside sessions do")
    end
    if work[name] and p.rtt then
        if not given[work[name]] then fail("with --rtt give --" .. work[name]) end
    end
    if name == "sftp-transfer" and tonumber(p.gib) * 1024 % tonumber(p.file_mib) ~= 0 then
        fail("--gib is no whole number of files of --file_mib")
    end
    if name == "sftp-transfer" or name == "sftp-files" then
        if p.publish and (p.direction ~= "upload" or p["local"] ~= "memory") then
            fail("--publish is for uploads from memory")
        end
        if p.target and (p.direction ~= "download" or p["local"] ~= "file") then
            fail("--target is for transfers that write a file here")
        end
    end
end
