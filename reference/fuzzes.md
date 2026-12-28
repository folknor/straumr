# Fuzz runs

The tally of the timed runs of both fuzz packages, `devtools/fuzz` and `devtools/fuzz-ws`, the
oldest first. Each run adds a line and none is taken out or overwritten.

**When.** Before a release, as [releasing](releasing.md#checks-selected-by-hand) asks, or when the
user asks for a run. Agents start none on their own. Between releases the gate replays the seeds
and the saved inputs of every target.

**Who writes it.** `run_all.py` does, when a run ends, and it reads the lines back. It skips a target that
has passed for at least the seconds asked for if nothing the target is built from has changed
since: its package, the workspace crates that this depends on, the manifest and the lockfile of the
workspace. `--again` runs it all the same. The table has to stay the last thing in this file. Commit the
new lines. Whoever finds out what a failure was adds that to its notes.

- **Ended** is in UTC.
- **Commit** is the one that was checked out when the run was started.
- **Uncommitted** says whether anything that the target is built from differed from that commit.
  It is `unknown` if that changed between the start of the script and the end of the run, as it can
  while it waits for the lock. Only a run with `no` is a reason to skip a later one.
- **Result** is `passed`, `failed` if an input broke the target, or `no result` if it was not
  built, was stopped, or died without a word.

The lines up to 2026-12-26 20:38:15 were added afterwards, from brokkr's history, git's reflog and the
output of the runs. Their commit is the one that was checked out when brokkr began to build. `yes` and `no`
are about the whole tree there, when the run ended.

| Ended | Package | Target | Seconds | Commit | Uncommitted | Result | Notes |
|---|---|---|---|---|---|---|---|
| 2026-12-26 02:33:29 | straumr-fuzz | der | 30 | 7dbfc6b966fa | unknown | passed | 32623 runs in 30.001089622s, 217 inputs, 173 of 330304 edges. Something in the tree was uncommitted, it is not known what |
| 2026-12-26 02:36:02 | straumr-fuzz | x509 | 30 | 7dbfc6b966fa | unknown | passed | 32591 runs in 30.00084583s, 45 inputs, 100 of 330304 edges. Something in the tree was uncommitted, it is not known what |
| 2026-12-26 02:36:54 | straumr-fuzz | keys | 30 | 7dbfc6b966fa | unknown | passed | 32123 runs in 30.000958023s, 89 inputs, 192 of 330304 edges. Something in the tree was uncommitted, it is not known what |
| 2026-12-26 02:37:31 | straumr-fuzz | crl | 30 | 7dbfc6b966fa | unknown | passed | 32446 runs in 30.000559716s, 42 inputs, 77 of 330304 edges. Something in the tree was uncommitted, it is not known what |
| 2026-12-26 02:38:02 | straumr-fuzz | ocsp | 30 | 7dbfc6b966fa | unknown | passed | 32368 runs in 30.000748311s, 44 inputs, 103 of 330304 edges. Something in the tree was uncommitted, it is not known what |
| 2026-12-26 12:15:32 | straumr-fuzz | x509 | 30 | ba397b97b20f | unknown | passed | 32202 runs in 30.00090887s, 39 inputs, 97 of 328905 edges. Something in the tree was uncommitted, it is not known what |
| 2026-12-26 12:16:31 | straumr-fuzz | crl | 30 | ba397b97b20f | unknown | passed | 32401 runs in 30.001146279s, 44 inputs, 85 of 328905 edges. Something in the tree was uncommitted, it is not known what |
| 2026-12-26 12:17:21 | straumr-fuzz | ocsp | 30 | ba397b97b20f | unknown | passed | 32716 runs in 30.000553552s, 46 inputs, 111 of 328905 edges. Something in the tree was uncommitted, it is not known what |
| 2026-12-26 12:17:56 | straumr-fuzz | keys | 30 | ba397b97b20f | unknown | passed | 32451 runs in 30.001278653s, 123 inputs, 252 of 328905 edges. Something in the tree was uncommitted, it is not known what |
| 2026-12-26 13:24:11 | straumr-fuzz | x509 | 10 | e720c170235c | no | passed | 10604 runs in 10.000802453s, 39 inputs, 97 of 328905 edges |
| 2026-12-26 13:24:24 | straumr-fuzz | crl | 10 | e720c170235c | no | passed | 10804 runs in 10.000458883s, 45 inputs, 87 of 328905 edges |
| 2026-12-26 13:25:39 | straumr-fuzz | ocsp | 10 | e720c170235c | no | passed | 10870 runs in 10.001028311s, 45 inputs, 111 of 328905 edges |
| 2026-12-26 13:26:33 | straumr-fuzz | keys | 10 | e720c170235c | no | passed | 10756 runs in 10.001283798s, 119 inputs, 254 of 328905 edges |
| 2026-12-26 13:26:53 | straumr-fuzz | client_hello | 10 | e720c170235c | no | passed | 10735 runs in 10.000826623s, 28 inputs, 68 of 328905 edges |
| 2026-12-26 14:05:57 | straumr-fuzz | x509 | 10 | e720c170235c | yes | failed | after 5213 runs, the last panicked. The fault was in the fuzz target, which took the fields of a changed certificate by their place, and not in a parser |
| 2026-12-26 14:06:14 | straumr-fuzz | csr | 10 | e720c170235c | yes | passed | 100814 runs in 10.000498154s, 590 inputs, 1793 of 336718 edges |
| 2026-12-26 14:06:26 | straumr-fuzz | crl | 10 | e720c170235c | yes | passed | 115873 runs in 10.00051891s, 470 inputs, 1408 of 336718 edges |
| 2026-12-26 14:06:37 | straumr-fuzz | ocsp | 10 | e720c170235c | yes | passed | 98936 runs in 10.000495851s, 675 inputs, 1724 of 336718 edges |
| 2026-12-26 14:09:58 | straumr-fuzz | sct | 10 | e720c170235c | yes | passed | 59842 runs in 10.000774986s, 286 inputs, 510 of 336718 edges |
| 2026-12-26 14:11:45 | straumr-fuzz | pbes2 | 10 | e720c170235c | yes | passed | 54482 runs in 10.000495178s, 508 inputs, 1815 of 336718 edges |
| 2026-12-26 14:12:11 | straumr-fuzz | keys | 10 | e720c170235c | yes | passed | 143193 runs in 10.000527066s, 618 inputs, 1316 of 336718 edges |
| 2026-12-26 14:12:28 | straumr-fuzz | private_keys | 10 | e720c170235c | yes | passed | 139503 runs in 10.000513412s, 573 inputs, 1956 of 336718 edges |
| 2026-12-26 14:13:17 | straumr-fuzz | x509 | 10 | e720c170235c | yes | passed | 72967 runs in 10.000658459s, 1106 inputs, 2878 of 336737 edges |
| 2026-12-26 14:13:27 | straumr-fuzz | csr | 10 | e720c170235c | yes | passed | 96506 runs in 10.000481486s, 707 inputs, 1830 of 336737 edges |
| 2026-12-26 14:13:37 | straumr-fuzz | crl | 10 | e720c170235c | yes | passed | 120608 runs in 10.000496425s, 481 inputs, 1421 of 336737 edges |
| 2026-12-26 14:13:47 | straumr-fuzz | ocsp | 10 | e720c170235c | yes | passed | 94966 runs in 10.000501784s, 752 inputs, 1846 of 336737 edges |
| 2026-12-26 14:13:58 | straumr-fuzz | sct | 10 | e720c170235c | yes | passed | 72346 runs in 10.000506852s, 261 inputs, 509 of 336737 edges |
| 2026-12-26 14:15:07 | straumr-fuzz | pbes2 | 10 | e720c170235c | yes | passed | 47183 runs in 10.000726908s, 545 inputs, 1855 of 336737 edges |
| 2026-12-26 14:19:42 | straumr-fuzz | x509 | 100 | e720c170235c | yes | passed | 731302 runs in 100.000504514s, 1588 inputs, 3136 of 336737 edges. Before f4b6f11 and af7eb10 |
| 2026-12-26 14:22:05 | straumr-fuzz | csr | 100 | e720c170235c | yes | passed | 950133 runs in 100.000523894s, 1046 inputs, 2039 of 336734 edges. Before f4b6f11 and af7eb10 |
| 2026-12-26 14:26:19 | straumr-fuzz | crl | 100 | e720c170235c | yes | passed | 1154498 runs in 100.000618486s, 668 inputs, 1675 of 336734 edges. Before f4b6f11 and af7eb10 |
| 2026-12-26 14:28:03 | straumr-fuzz | ocsp | 100 | e720c170235c | yes | passed | 834115 runs in 100.000523263s, 1075 inputs, 2097 of 336734 edges. Before f4b6f11 and af7eb10 |
| 2026-12-26 14:32:45 | straumr-fuzz | sct | 100 | e720c170235c | yes | passed | 731576 runs in 100.001905631s, 265 inputs, 527 of 336732 edges. Before f4b6f11 and af7eb10 |
| 2026-12-26 14:34:31 | straumr-fuzz | pbes2 | 100 | e720c170235c | yes | passed | 449104 runs in 100.000469792s, 824 inputs, 2112 of 336732 edges. Before f4b6f11 and af7eb10 |
| 2026-12-26 14:36:54 | straumr-fuzz | keys | 100 | e720c170235c | yes | passed | 1436071 runs in 100.000499833s, 841 inputs, 1397 of 336732 edges. Before f4b6f11 and af7eb10 |
| 2026-12-26 14:41:25 | straumr-fuzz | private_keys | 100 | e720c170235c | yes | passed | 1026704 runs in 100.000483937s, 893 inputs, 2150 of 336732 edges. Before f4b6f11 and af7eb10 |
| 2026-12-26 14:43:54 | straumr-fuzz | der | 10 | e720c170235c | yes | passed | 148904 runs in 10.000486544s, 283 inputs, 210 of 336732 edges |
| 2026-12-26 14:44:51 | straumr-fuzz | pem | 10 | e720c170235c | yes | passed | 149435 runs in 10.000460171s, 134 inputs, 178 of 336732 edges |
| 2026-12-26 14:47:17 | straumr-fuzz | client_hello | 10 | e720c170235c | yes | passed | 96549 runs in 10.000856291s, 134 inputs, 226 of 336732 edges |
| 2026-12-26 14:50:22 | straumr-fuzz | hpack | 10 | e720c170235c | yes | passed | 148686 runs in 10.000539049s, 247 inputs, 208 of 336732 edges |
| 2026-12-26 14:52:33 | straumr-fuzz | h2_client | 10 | e720c170235c | yes | passed | 142558 runs in 10.000478913s, 423 inputs, 980 of 336732 edges |
| 2026-12-26 14:58:38 | straumr-fuzz | h2_server | 10 | ee88718de101 | yes | passed | 144860 runs in 10.000475609s, 469 inputs, 1236 of 336732 edges |
| 2026-12-26 15:04:27 | straumr-fuzz | proxy_reply | 10 | ee88718de101 | yes | no result | the build failed, on changes to the crates that were not finished |
| 2026-12-26 15:08:09 | straumr-fuzz | proxy_url | 10 | ee88718de101 | yes | passed | 145656 runs in 10.000506836s, 1037 inputs, 1312 of 337084 edges |
| 2026-12-26 15:15:16 | straumr-fuzz | bypass | 10 | ee88718de101 | yes | passed | 116031 runs in 10.000503194s, 1360 inputs, 1091 of 337084 edges |
| 2026-12-26 15:21:31 | straumr-fuzz | field_section | 10 | ee88718de101 | yes | passed | 80422 runs in 10.000551228s, 792 inputs, 1611 of 338411 edges |
| 2026-12-26 15:26:34 | straumr-fuzz | obs_fold | 10 | ee88718de101 | yes | no result | the build failed, on changes to the crates that were not finished |
| 2026-12-26 15:32:56 | straumr-fuzz | reference_diff | 10 | ee88718de101 | yes | passed | 134967 runs in 10.000515404s, 1001 inputs, 1787 of 338546 edges |
| 2026-12-26 15:51:39 | straumr-fuzz | chunk_line | 10 | ee88718de101 | yes | passed | 146902 runs in 10.000484452s, 232 inputs, 310 of 338527 edges |
| 2026-12-26 16:00:44 | straumr-fuzz | http1_server | 10 | ee88718de101 | yes | passed | 116059 runs in 10.000523469s, 667 inputs, 1269 of 338530 edges |
| 2026-12-26 16:11:47 | straumr-fuzz | http1_client | 10 | ee88718de101 | yes | passed | 128598 runs in 10.000518169s, 739 inputs, 1200 of 338530 edges |
| 2026-12-26 16:23:21 | straumr-fuzz | mldsa_keys | 10 | ee88718de101 | yes | passed | 104355 runs in 10.000500649s, 40 inputs, 217 of 338530 edges |
| 2026-12-26 16:57:15 | straumr-fuzz | mldsa_signature | 10 | ee88718de101 | yes | passed | 94585 runs in 10.000601126s, 46 inputs, 189 of 338915 edges |
| 2026-12-26 17:13:24 | straumr-fuzz | mldsa_der | 10 | ee88718de101 | yes | passed | 82055 runs in 10.000672839s, 540 inputs, 2378 of 338915 edges |
| 2026-12-26 17:29:42 | straumr-fuzz | p384_mlkem1024_client_share | 10 | ee88718de101 | yes | passed | 36130 runs in 10.000611555s, 92 inputs, 1644 of 338915 edges |
| 2026-12-26 18:09:47 | straumr-fuzz | p384_mlkem1024_server_share | 10 | ee88718de101 | yes | passed | 11433 runs in 10.001224812s, 25 inputs, 2551 of 338954 edges |
| 2026-12-26 18:12:27 | straumr-fuzz | gzip | 10 | ee88718de101 | yes | passed | 7149 runs in 10.000704243s, 606 inputs, 1261 of 338954 edges |
| 2026-12-26 18:19:26 | straumr-fuzz | huffman | 10 | 47f1bfc153ef | yes | passed | 123504 runs in 10.000523748s, 116 inputs, 162 of 338972 edges |
| 2026-12-26 18:33:29 | straumr-fuzz | proxy_reply | 10 | fd26bee99f9d | yes | no result | the build failed, on changes to the crates that were not finished |
| 2026-12-26 18:45:04 | straumr-fuzz | obs_fold | 10 | fd26bee99f9d | yes | no result | the build failed, on changes to the crates that were not finished |
| 2026-12-26 18:45:50 | straumr-ws-fuzz | frame_header | 10 | fd26bee99f9d | yes | passed | 264703 runs in 10.000278828s, 23 inputs, 64 of 197174 edges |
| 2026-12-26 18:55:08 | straumr-fuzz | private_keys | 10 | fd26bee99f9d | yes | no result | the build failed, on changes to the crates that were not finished |
| 2026-12-26 18:55:35 | straumr-ws-fuzz | connection_server | 10 | fd26bee99f9d | yes | passed | 193625 runs in 10.000281004s, 279 inputs, 480 of 197174 edges |
| 2026-12-26 19:00:22 | straumr-fuzz | pbes2 | 10 | fd26bee99f9d | yes | no result | the build failed, on changes to the crates that were not finished |
| 2026-12-26 19:00:46 | straumr-ws-fuzz | connection_client | 10 | fd26bee99f9d | yes | passed | 190440 runs in 10.00028762s, 307 inputs, 468 of 197198 edges |
| 2026-12-26 19:28:15 | straumr-fuzz | keys | 10 | fd26bee99f9d | yes | no result | the build failed, on changes to the crates that were not finished |
| 2026-12-26 19:28:37 | straumr-ws-fuzz | connection_api | 10 | fd26bee99f9d | yes | passed | 190914 runs in 10.000325661s, 389 inputs, 619 of 197174 edges |
| 2026-12-26 19:34:31 | straumr-ws-fuzz | server_head | 10 | fd26bee99f9d | yes | passed | 232279 runs in 10.000290834s, 771 inputs, 1045 of 197174 edges |
| 2026-12-26 19:44:27 | straumr-ws-fuzz | client_head | 10 | fd26bee99f9d | yes | passed | 246010 runs in 10.000273071s, 578 inputs, 799 of 197174 edges |
| 2026-12-26 19:52:03 | straumr-fuzz | csr | 100 | af7eb1029205 | yes | passed | 928790 runs in 100.000491483s, 969 inputs, 2078 of 339650 edges. After f4b6f11 and af7eb10, with the targets adapted to them |
| 2026-12-26 19:52:14 | straumr-ws-fuzz | origin_policy | 10 | 87f6521d0ac3 | yes | passed | 253341 runs in 10.000286104s, 467 inputs, 409 of 197174 edges |
| 2026-12-26 19:56:39 | straumr-fuzz | ocsp | 100 | 145ec4da542b | yes | passed | 863063 runs in 100.000567974s, 1147 inputs, 2150 of 339650 edges. After f4b6f11 and af7eb10, with the targets adapted to them |
| 2026-12-26 19:56:49 | straumr-ws-fuzz | handshake_key | 10 | 0d7bb2b7c1aa | yes | passed | 253637 runs in 10.000306205s, 88 inputs, 362 of 197174 edges |
| 2026-12-26 19:58:47 | straumr-fuzz | x509 | 100 | 0d7bb2b7c1aa | yes | passed | 705744 runs in 100.000502053s, 1526 inputs, 3188 of 339650 edges. After f4b6f11 and af7eb10, with the targets adapted to them |
| 2026-12-26 19:59:27 | straumr-ws-fuzz | url | 10 | 0d7bb2b7c1aa | yes | passed | 226106 runs in 10.000371452s, 418 inputs, 1611 of 197217 edges |
| 2026-12-26 20:03:32 | straumr-fuzz | crl | 100 | 0d7bb2b7c1aa | yes | passed | 1139216 runs in 100.000460822s, 657 inputs, 1715 of 339688 edges. After f4b6f11 and af7eb10, with the targets adapted to them |
| 2026-12-26 20:03:42 | straumr-ws-fuzz | differential | 10 | 0d7bb2b7c1aa | yes | passed | 220066 runs in 10.000289817s, 293 inputs, 753 of 197217 edges |
| 2026-12-26 20:07:44 | straumr-fuzz | sct | 100 | 0d7bb2b7c1aa | yes | passed | 700600 runs in 100.000473448s, 232 inputs, 527 of 339688 edges. After f4b6f11 and af7eb10, with the targets adapted to them |
| 2026-12-26 20:08:22 | straumr-ws-fuzz | blocking_driver | 10 | 0d7bb2b7c1aa | yes | passed | 102164 runs in 10.000362525s, 557 inputs, 2288 of 197268 edges |
| 2026-12-26 20:12:37 | straumr-fuzz | proxy_reply | 10 | 0d7bb2b7c1aa | yes | passed | 131537 runs in 10.000531308s, 346 inputs, 1207 of 339686 edges. After f4b6f11 and af7eb10, with the targets adapted to them |
| 2026-12-26 20:14:34 | straumr-ws-fuzz | async_driver | 10 | 0d7bb2b7c1aa | yes | passed | 109793 runs in 10.000279858s, 398 inputs, 949 of 197293 edges |
| 2026-12-26 20:17:59 | straumr-fuzz | obs_fold | 10 | 0d7bb2b7c1aa | yes | passed | 88677 runs in 10.000480692s, 827 inputs, 1298 of 340821 edges. After f4b6f11 and af7eb10, with the targets adapted to them |
| 2026-12-26 20:21:42 | straumr-fuzz | private_keys | 10 | 0d7bb2b7c1aa | yes | passed | 101453 runs in 10.000472622s, 668 inputs, 2102 of 340797 edges. After f4b6f11 and af7eb10, with the targets adapted to them |
| 2026-12-26 20:28:43 | straumr-fuzz | pbes2 | 10 | 0d7bb2b7c1aa | yes | passed | 44249 runs in 10.000959891s, 743 inputs, 2125 of 340799 edges. After f4b6f11 and af7eb10, with the targets adapted to them |
| 2026-12-26 20:38:15 | straumr-fuzz | keys | 10 | 0d7bb2b7c1aa | yes | passed | 142311 runs in 10.000468966s, 668 inputs, 1392 of 340797 edges. After f4b6f11 and af7eb10, with the targets adapted to them |
| 2026-12-27 23:35:58 | straumr-fuzz | path | 100 | e74ade5c870e | no | passed | 488034 runs in 100.001251451s, 2639 inputs, 4753 of 506128 edges |
| 2026-12-27 23:36:25 | straumr-fuzz | bodies | 100 | e74ade5c870e | no | failed | after 43245 runs, the last panicked (50.719µs), input in devtools/fuzz/artifacts/bodies/30d88f6dbb9c0411 |
| 2026-12-27 23:38:10 | straumr-fuzz | tls_stream | 100 | e74ade5c870e | no | passed | 52824 runs in 100.001848784s, 1709 inputs, 7166 of 506128 edges |
| 2026-12-27 23:40:33 | straumr-fuzz | server_connection | 100 | e74ade5c870e | no | passed | 123445 runs in 100.003803662s, 3298 inputs, 10114 of 506128 edges |
| 2026-12-27 23:42:14 | straumr-fuzz | tls13_client | 100 | e74ade5c870e | no | passed | 107228 runs in 100.000399718s, 1818 inputs, 7846 of 506128 edges |
| 2026-12-27 23:43:54 | straumr-fuzz | tls13_server | 100 | e74ade5c870e | no | passed | 111045 runs in 100.001393204s, 1782 inputs, 7905 of 506128 edges |
| 2026-12-27 23:45:46 | straumr-fuzz | tls12_client | 100 | e74ade5c870e | no | passed | 146936 runs in 100.000895759s, 1804 inputs, 7941 of 506128 edges |
| 2026-12-27 23:47:42 | straumr-fuzz | tls12_server | 100 | e74ade5c870e | no | passed | 167301 runs in 100.000440468s, 1805 inputs, 7954 of 506128 edges |
| 2026-12-27 23:57:12 | straumr-fuzz | built_head | 10 | e74ade5c870e | no | passed | 179847 runs in 10.00022625s, 1153 inputs, 1819 of 506128 edges |
| 2026-12-27 23:57:52 | straumr-fuzz | changed_head | 10 | e74ade5c870e | no | passed | 99596 runs in 10.000177048s, 1480 inputs, 1582 of 506128 edges |
| 2026-12-27 23:58:03 | straumr-fuzz | upgrade_scan | 10 | e74ade5c870e | no | passed | 203505 runs in 10.000208694s, 1490 inputs, 968 of 506128 edges |
| 2026-12-27 23:58:13 | straumr-fuzz | field_section | 10 | e74ade5c870e | no | passed | 69972 runs in 10.000266669s, 749 inputs, 1830 of 506128 edges |
| 2026-12-27 23:58:23 | straumr-fuzz | obs_fold | 10 | e74ade5c870e | no | passed | 113927 runs in 10.000191967s, 727 inputs, 1404 of 506128 edges |
| 2026-12-27 23:58:34 | straumr-fuzz | reference_diff | 10 | e74ade5c870e | no | passed | 193802 runs in 10.000180124s, 1177 inputs, 2026 of 506128 edges |
| 2026-12-27 23:58:44 | straumr-fuzz | chunk_line | 10 | e74ade5c870e | no | passed | 208714 runs in 10.000185249s, 150 inputs, 316 of 506128 edges |
| 2026-12-27 23:58:54 | straumr-fuzz | http1_server | 10 | e74ade5c870e | no | passed | 132610 runs in 10.000224605s, 887 inputs, 1586 of 506128 edges |
| 2026-12-27 23:59:05 | straumr-fuzz | http1_client | 10 | e74ade5c870e | no | passed | 164335 runs in 10.000176001s, 880 inputs, 1413 of 506128 edges |
| 2026-12-27 23:59:42 | straumr-fuzz | h2_client | 10 | e74ade5c870e | no | passed | 208259 runs in 10.0001705s, 471 inputs, 1016 of 506128 edges |
| 2026-12-27 23:59:53 | straumr-fuzz | h2_server | 10 | e74ade5c870e | no | passed | 211334 runs in 10.000195017s, 525 inputs, 1288 of 506128 edges |
| 2026-12-28 00:00:03 | straumr-fuzz | hpack | 10 | e74ade5c870e | no | passed | 207422 runs in 10.000184311s, 221 inputs, 243 of 506128 edges |
| 2026-12-28 00:00:14 | straumr-fuzz | proxy_reply | 10 | e74ade5c870e | no | passed | 191541 runs in 10.000179036s, 396 inputs, 1275 of 506128 edges |
| 2026-12-28 00:00:43 | straumr-fuzz | http_date | 10 | e74ade5c870e | no | passed | 116442 runs in 10.000169261s, 181 inputs, 372 of 506128 edges |
| 2026-12-28 00:01:23 | straumr-fuzz | proxy_challenge | 10 | e74ade5c870e | no | passed | 168031 runs in 10.000210379s, 852 inputs, 2325 of 506128 edges |
| 2026-12-28 00:01:54 | straumr-fuzz | basic | 10 | e74ade5c870e | no | passed | 206525 runs in 10.000164571s, 214 inputs, 540 of 506128 edges |
| 2026-12-28 00:02:44 | straumr-fuzz | accept_encoding | 10 | e74ade5c870e | no | passed | 157312 runs in 10.000220014s, 409 inputs, 823 of 506128 edges |
| 2026-12-28 00:03:33 | straumr-fuzz | der | 10 | e74ade5c870e | no | passed | 212887 runs in 10.000206142s, 207 inputs, 213 of 506128 edges |
| 2026-12-28 00:04:17 | straumr-fuzz | pem | 10 | e74ade5c870e | no | passed | 206357 runs in 10.000211386s, 510 inputs, 383 of 506128 edges |
| 2026-12-28 00:04:28 | straumr-fuzz | keys | 10 | e74ade5c870e | no | passed | 208588 runs in 10.000191055s, 686 inputs, 1501 of 506128 edges |
| 2026-12-28 00:04:55 | straumr-fuzz | private_keys | 10 | e74ade5c870e | no | passed | 167663 runs in 10.001284368s, 644 inputs, 1815 of 506128 edges |
| 2026-12-28 00:05:45 | straumr-fuzz | pbes2 | 10 | e74ade5c870e | no | passed | 69977 runs in 10.000439807s, 621 inputs, 1885 of 506128 edges |
| 2026-12-28 00:06:35 | straumr-fuzz | x509 | 10 | e74ade5c870e | no | passed | 104269 runs in 10.000260288s, 1194 inputs, 3140 of 506128 edges |
| 2026-12-28 00:06:45 | straumr-fuzz | csr | 10 | e74ade5c870e | no | passed | 146852 runs in 10.000169585s, 722 inputs, 1906 of 506128 edges |
| 2026-12-28 00:06:56 | straumr-fuzz | crl | 10 | e74ade5c870e | no | passed | 163838 runs in 10.000194788s, 535 inputs, 1356 of 506128 edges |
| 2026-12-28 00:07:06 | straumr-fuzz | ocsp | 10 | e74ade5c870e | no | passed | 141307 runs in 10.000192082s, 887 inputs, 1975 of 506128 edges |
| 2026-12-28 00:07:17 | straumr-fuzz | sct | 10 | e74ade5c870e | no | passed | 101292 runs in 10.000183721s, 297 inputs, 441 of 506128 edges |
| 2026-12-28 00:07:28 | straumr-fuzz | mldsa_der | 10 | e74ade5c870e | no | passed | 96064 runs in 10.000174199s, 624 inputs, 2583 of 506128 edges |
| 2026-12-28 00:07:38 | straumr-fuzz | client_hello | 10 | e74ade5c870e | no | passed | 128101 runs in 10.000202454s, 413 inputs, 305 of 506128 edges |
| 2026-12-28 00:07:48 | straumr-fuzz | p384_mlkem1024_client_share | 10 | e74ade5c870e | no | passed | 60324 runs in 10.000291305s, 65 inputs, 1492 of 506128 edges |
| 2026-12-28 00:07:58 | straumr-fuzz | p384_mlkem1024_server_share | 10 | e74ade5c870e | no | passed | 17596 runs in 10.000464805s, 21 inputs, 2344 of 506128 edges |
| 2026-12-28 00:12:29 | straumr-ws-fuzz | openings | 60 | e74ade5c870e | unknown | failed | after 238829 runs, the last panicked (608.696µs), input in devtools/fuzz-ws/artifacts/openings/b7edeca9c1808085 |
| 2026-12-28 00:12:39 | straumr-ws-fuzz | async_losses | 60 | e74ade5c870e | yes | failed | after 35410 runs, the last panicked (274.718µs), input in devtools/fuzz-ws/artifacts/async_losses/4d43e3007d395dd6 |
| 2026-12-28 00:13:41 | straumr-ws-fuzz | blocking_losses | 60 | e74ade5c870e | yes | passed | 723797 runs in 60.00018697s, 950 inputs, 3376 of 225883 edges |
| 2026-12-28 00:13:57 | straumr-ws-fuzz | http_pump | 60 | e74ade5c870e | yes | failed | after 7298 runs, the last panicked (990.183µs), input in devtools/fuzz-ws/artifacts/http_pump/de4485d56cae7444 |
| 2026-12-28 00:14:57 | straumr-ws-fuzz | blocking_driver | 60 | e74ade5c870e | yes | passed | 257363 runs in 60.001916269s, 578 inputs, 2282 of 225883 edges |
| 2026-12-28 00:16:11 | straumr-ws-fuzz | async_driver | 60 | e74ade5c870e | yes | passed | 667160 runs in 60.000149453s, 446 inputs, 1236 of 225883 edges |
| 2026-12-28 00:17:13 | straumr-ws-fuzz | url | 60 | e74ade5c870e | yes | passed | 2293314 runs in 60.000144531s, 1228 inputs, 2368 of 225883 edges |
| 2026-12-28 00:18:38 | straumr-ws-fuzz | handshake_key | 60 | e74ade5c870e | yes | passed | 2993964 runs in 60.00014915s, 114 inputs, 383 of 225883 edges |
| 2026-12-28 00:19:39 | straumr-ws-fuzz | server_head | 60 | e74ade5c870e | yes | passed | 2574404 runs in 60.00013901s, 991 inputs, 1265 of 225883 edges |
| 2026-12-28 00:20:39 | straumr-ws-fuzz | client_head | 60 | e74ade5c870e | yes | passed | 2741824 runs in 60.000147176s, 636 inputs, 892 of 225883 edges |
| 2026-12-28 00:29:46 | straumr-fuzz | bodies | 100 | e74ade5c870e | yes | passed | 555242 runs in 100.000662929s, 3298 inputs, 7187 of 501383 edges |
| 2026-12-28 00:45:44 | straumr-ws-fuzz | openings | 60 | e74ade5c870e | yes | passed | 1289490 runs in 60.000145452s, 2125 inputs, 5259 of 226622 edges |
| 2026-12-28 00:47:04 | straumr-ws-fuzz | async_losses | 60 | e74ade5c870e | yes | passed | 391081 runs in 60.000134819s, 1014 inputs, 3186 of 226622 edges |
| 2026-12-28 00:48:31 | straumr-ws-fuzz | blocking_losses | 60 | e74ade5c870e | yes | passed | 648572 runs in 60.000255209s, 891 inputs, 3547 of 226622 edges |
| 2026-12-28 00:49:31 | straumr-ws-fuzz | http_pump | 60 | e74ade5c870e | yes | passed | 229217 runs in 60.001207211s, 899 inputs, 6020 of 226622 edges |
| 2026-12-28 00:50:32 | straumr-ws-fuzz | blocking_driver | 60 | e74ade5c870e | yes | passed | 306331 runs in 60.000163781s, 494 inputs, 2284 of 226622 edges |
| 2026-12-28 00:51:37 | straumr-ws-fuzz | async_driver | 60 | e74ade5c870e | yes | passed | 577415 runs in 60.000569778s, 371 inputs, 1236 of 226622 edges |
