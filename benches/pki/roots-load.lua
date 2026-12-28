-- roots-load fills an empty RootCertStore with trusted roots, and drops it, over
-- and over. A program does that once, before its first connection.
--
-- --source:
--   bundled    the Mozilla roots compiled into the crate, with add_webpki_roots.
--              RootCertStore::mozilla() does this on its first call
--   pem        a file with 120 roots, with add_native_roots_from
--   directory  the same 120, a file each, named as c_rehash does. Setup writes
--              them to the scratch directory. That call also wants a bundle file
--              named, or it reads the system's, so it gets the first of them: one
--              file is read twice
--   again      the file of pem, into a copy of a store that has all of it: what
--              a program pays for the roots that two of its sources share
--
-- pem, directory and again have made-up roots with the mix of keys that Mozilla's have,
-- and a few renewals with the name and key of another. They include reading the
-- files, which are in the page cache by then.
--
-- The bundle of `bundled` comes with Cargo.lock. Its manifest, a bound input, has
-- count and digest of it, and the instrument refuses another bundle. After an
-- update of webpki-root-certs, write the fixtures anew.
--
-- Limits that a table of fingerprints puts on known roots apply to real ones, so
-- `bundled` is the case where some are found, and the others only show what
-- looking them up costs. That a root was loaded says nothing about its limits.
--
-- Decoding the keys is a large part of the work: RSA keys get their modulus
-- prepared. Compare runs with the same source and count. The child's wall time
-- determines the rank. record.child.window_ms covers the loop alone. record.child
-- carries count, source, roots and skipped, which counts what the crate cannot
-- use of the compiled-in roots.
--
--   brokkr bench roots-load --source all

local result = require("result")

local DEFAULT_COUNT = { bundled = 10000, pem = 6000, directory = 5200, again = 20000 }

function bench(params, keys)
    local count = params.count or DEFAULT_COUNT[keys.source]
    if count == nil then
        fail("no default count for " .. keys.source .. "; give --count")
    end
    local args = {
        source = keys.source,
        manifest = params.manifest.file,
        count = count,
    }
    if keys.source ~= "bundled" then
        args.bundle = params.bundle.file
    end
    if keys.source == "directory" then
        args.scratch = scratch("roots")
    end
    local r = binary_with(result.options(nil), "roots-load", args):ok()
    local child = result.parse(r, { "window_ms", "count", "source", "roots", "skipped" }, keys)
    if child.count ~= tonumber(count) then
        fail("the instrument ran " .. tostring(child.count) .. " loads, not " .. tostring(count))
    end
    if child.source ~= keys.source then
        fail("the instrument loaded " .. tostring(child.source) .. ", not " .. keys.source)
    end
    record.child = child
    result.per_op(child, child.count)
end
