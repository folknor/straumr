# Fuzz runs

The tally of the timed runs of both fuzz packages, `devtools/fuzz` and `devtools/fuzz-ws`, the
oldest first. Each run adds a line and none is taken out or overwritten.

**When.** Before a release, as [releasing](releasing.md#checks-selected-by-hand) asks, or when the
user asks for a run. Agents start none on their own. Between releases the gate replays the seeds
and the saved inputs of every target. Each package's `regressions.txt` lists the
saved paths and the exact marks each must reach.

**Who writes it.** The [shared runner](../devtools/fuzz-runner/README.md) does, when a run ends, and it reads the lines back. It skips a target that
has passed for at least the seconds asked for if nothing the target is built from has changed
since: its package, the workspace crates that this depends on, the manifest and the lockfile of the
workspace. The rules by which the script calls a run passed have a number, in `devtools/fuzz-runner/rules`,
which counts as such a source: with a new number every target runs again. The runner reads the number at startup, checks it again before reuse or a run,
and says when to take the next one. Any other change of it leaves the passes as they are.
Reuse is for source coverage. The comparison includes inactive workspace dependencies and
whole tracked package directories. It excludes compiler, local corpus and seed. The two Git
observations cannot detect an edit undone between them. Use `--again` to repeat a particular run.
A later failure or missing result on equivalent or uncertain sources blocks all older passes.
The runner locks the table from that decision through append, one target at a time. The table has to stay the last thing in this file. Commit the
new lines. Whoever finds out what a failure was adds that to its notes.

- **Ended** is in UTC.
- **Commit** is the one that was checked out when the run was started.
- **Uncommitted** says whether anything that the target is built from, or the number of the rules, differed from that commit.
  It is `unknown` if that changed between the target's turn in the script and the end of the run, as it can
  while it waits for the lock. Only a run with `no` is a reason to skip a later one.
- **Result** is `passed`, `failed` if an input broke the target, or `no result` if it was not
  built, was stopped, expired during replay, failed its seed checks or lacked a valid terminal record.
  An unexpected worker exit during an input counts as a failure of that input.
  During seed checks it counts as a failed seed check. Both records include the
  random seed and say where the supervisor saved the input or why it could not.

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
| 2026-12-28 07:33:51 | straumr-fuzz | der | 10 | b827e2468327 | no | passed | 201445 runs in 10.000218506s, 204 inputs, 214 of 501383 edges |
| 2026-12-28 07:34:01 | straumr-fuzz | pem | 10 | b827e2468327 | no | passed | 216764 runs in 10.000195199s, 330 inputs, 383 of 501383 edges |
| 2026-12-28 07:34:11 | straumr-fuzz | client_hello | 10 | b827e2468327 | no | passed | 117300 runs in 10.000282481s, 371 inputs, 322 of 501383 edges |
| 2026-12-28 07:34:22 | straumr-fuzz | hpack | 10 | b827e2468327 | no | passed | 217824 runs in 10.000182387s, 184 inputs, 244 of 501383 edges |
| 2026-12-28 07:34:32 | straumr-fuzz | h2_client | 10 | b827e2468327 | no | passed | 214922 runs in 10.000193287s, 371 inputs, 1047 of 501383 edges |
| 2026-12-28 07:34:42 | straumr-fuzz | h2_server | 10 | b827e2468327 | no | passed | 214882 runs in 10.000195988s, 428 inputs, 1335 of 501383 edges |
| 2026-12-28 07:34:53 | straumr-fuzz | proxy_reply | 10 | b827e2468327 | no | passed | 192024 runs in 10.00019866s, 417 inputs, 1327 of 501383 edges |
| 2026-12-28 07:35:03 | straumr-fuzz | proxy_url | 10 | b827e2468327 | no | passed | 211912 runs in 10.000170278s, 760 inputs, 1311 of 501383 edges |
| 2026-12-28 07:35:13 | straumr-fuzz | bypass | 10 | b827e2468327 | no | passed | 168951 runs in 10.000181139s, 1192 inputs, 1229 of 501383 edges |
| 2026-12-28 07:35:24 | straumr-fuzz | x509 | 10 | b827e2468327 | no | passed | 106934 runs in 10.000313432s, 1033 inputs, 3242 of 501383 edges |
| 2026-12-28 07:35:34 | straumr-fuzz | csr | 10 | b827e2468327 | no | passed | 146595 runs in 10.000182052s, 661 inputs, 1951 of 501383 edges |
| 2026-12-28 07:35:44 | straumr-fuzz | crl | 10 | b827e2468327 | no | passed | 171627 runs in 10.000163382s, 458 inputs, 1382 of 501383 edges |
| 2026-12-28 07:35:55 | straumr-fuzz | ocsp | 10 | b827e2468327 | no | passed | 139955 runs in 10.000189926s, 867 inputs, 2056 of 501383 edges |
| 2026-12-28 07:36:05 | straumr-fuzz | sct | 10 | b827e2468327 | no | passed | 93133 runs in 10.000550256s, 233 inputs, 450 of 501383 edges |
| 2026-12-28 07:36:15 | straumr-fuzz | path | 10 | b827e2468327 | no | passed | 46645 runs in 10.000191187s, 2006 inputs, 4774 of 501383 edges |
| 2026-12-28 07:36:26 | straumr-fuzz | keys | 10 | b827e2468327 | no | passed | 212378 runs in 10.000194381s, 612 inputs, 1526 of 501383 edges |
| 2026-12-28 07:36:36 | straumr-fuzz | private_keys | 10 | b827e2468327 | no | passed | 166121 runs in 10.00016874s, 671 inputs, 1901 of 501383 edges |
| 2026-12-28 07:36:46 | straumr-fuzz | pbes2 | 10 | b827e2468327 | no | passed | 66601 runs in 10.000167012s, 618 inputs, 1948 of 501383 edges |
| 2026-12-28 07:37:02 | straumr-fuzz | field_section | 10 | b827e2468327 | no | passed | 71389 runs in 10.000265258s, 733 inputs, 1831 of 501383 edges |
| 2026-12-28 07:37:12 | straumr-fuzz | obs_fold | 10 | b827e2468327 | no | passed | 117807 runs in 10.000232008s, 711 inputs, 1413 of 501383 edges |
| 2026-12-28 07:37:27 | straumr-fuzz | reference_diff | 10 | b827e2468327 | no | passed | 168256 runs in 10.000211838s, 1128 inputs, 2035 of 501383 edges |
| 2026-12-28 07:37:40 | straumr-fuzz | chunk_line | 10 | b827e2468327 | no | passed | 221262 runs in 10.000192949s, 152 inputs, 316 of 501383 edges |
| 2026-12-28 07:37:52 | straumr-fuzz | http1_server | 10 | b827e2468327 | no | passed | 119185 runs in 10.000219004s, 864 inputs, 1592 of 501383 edges |
| 2026-12-28 07:38:08 | straumr-fuzz | http1_client | 10 | b827e2468327 | no | passed | 176210 runs in 10.000166063s, 854 inputs, 1421 of 501383 edges |
| 2026-12-28 07:38:18 | straumr-fuzz | built_head | 10 | b827e2468327 | no | passed | 180859 runs in 10.000190041s, 945 inputs, 1838 of 501383 edges |
| 2026-12-28 07:38:29 | straumr-fuzz | changed_head | 10 | b827e2468327 | no | passed | 108516 runs in 10.00020373s, 1396 inputs, 1733 of 501383 edges |
| 2026-12-28 07:38:39 | straumr-fuzz | upgrade_scan | 10 | b827e2468327 | no | passed | 207191 runs in 10.000165955s, 1389 inputs, 1010 of 501383 edges |
| 2026-12-28 07:38:50 | straumr-fuzz | mldsa_keys | 10 | b827e2468327 | no | passed | 166617 runs in 10.000191396s, 27 inputs, 221 of 501383 edges |
| 2026-12-28 07:39:57 | straumr-fuzz | mldsa_signature | 10 | b827e2468327 | no | passed | 159591 runs in 10.000190043s, 37 inputs, 195 of 501383 edges |
| 2026-12-28 07:40:25 | straumr-fuzz | mldsa_der | 10 | b827e2468327 | no | passed | 96462 runs in 10.00023522s, 625 inputs, 2614 of 501383 edges |
| 2026-12-28 07:40:35 | straumr-fuzz | p384_mlkem1024_client_share | 10 | b827e2468327 | no | passed | 60572 runs in 10.000212222s, 65 inputs, 1492 of 501383 edges |
| 2026-12-28 07:40:45 | straumr-fuzz | p384_mlkem1024_server_share | 10 | b827e2468327 | no | passed | 18093 runs in 10.00018359s, 21 inputs, 2344 of 501383 edges |
| 2026-12-28 07:40:56 | straumr-fuzz | tls_stream | 10 | b827e2468327 | no | passed | 5013 runs in 10.000826969s, 1276 inputs, 7179 of 501383 edges |
| 2026-12-28 07:41:06 | straumr-fuzz | tls13_client | 10 | b827e2468327 | no | passed | 9979 runs in 10.000358518s, 1378 inputs, 7849 of 501383 edges |
| 2026-12-28 07:41:17 | straumr-fuzz | tls13_server | 10 | b827e2468327 | no | passed | 10247 runs in 10.000556015s, 1387 inputs, 7914 of 501383 edges |
| 2026-12-28 07:41:27 | straumr-fuzz | tls12_client | 10 | b827e2468327 | no | passed | 13678 runs in 10.000165055s, 1408 inputs, 7956 of 501383 edges |
| 2026-12-28 07:41:37 | straumr-fuzz | tls12_server | 10 | b827e2468327 | no | passed | 16393 runs in 10.000196227s, 1382 inputs, 7963 of 501383 edges |
| 2026-12-28 07:41:48 | straumr-fuzz | gzip | 10 | b827e2468327 | no | passed | 11329 runs in 10.000371593s, 659 inputs, 1278 of 501383 edges |
| 2026-12-28 07:41:58 | straumr-fuzz | huffman | 10 | b827e2468327 | no | passed | 199351 runs in 10.000185277s, 129 inputs, 157 of 501383 edges |
| 2026-12-28 07:42:09 | straumr-fuzz | server_connection | 10 | b827e2468327 | no | passed | 10730 runs in 10.008820749s, 2273 inputs, 10123 of 501383 edges |
| 2026-12-28 07:42:19 | straumr-fuzz | bodies | 10 | b827e2468327 | no | passed | 47704 runs in 10.000254664s, 2579 inputs, 7204 of 501383 edges |
| 2026-12-28 07:42:29 | straumr-fuzz | http_date | 10 | b827e2468327 | no | passed | 69086 runs in 10.000325297s, 168 inputs, 372 of 501383 edges |
| 2026-12-28 07:42:40 | straumr-fuzz | proxy_challenge | 10 | b827e2468327 | no | passed | 162756 runs in 10.000164162s, 713 inputs, 2340 of 501383 edges |
| 2026-12-28 07:42:50 | straumr-fuzz | basic | 10 | b827e2468327 | no | passed | 213898 runs in 10.00018185s, 193 inputs, 541 of 501383 edges |
| 2026-12-28 07:43:00 | straumr-fuzz | accept_encoding | 10 | b827e2468327 | no | passed | 146992 runs in 10.000198935s, 298 inputs, 823 of 501383 edges |
| 2026-12-28 07:43:39 | straumr-ws-fuzz | frame_header | 10 | b827e2468327 | no | passed | 511000 runs in 10.000107454s, 23 inputs, 64 of 226622 edges |
| 2026-12-28 07:43:49 | straumr-ws-fuzz | connection_server | 10 | b827e2468327 | no | passed | 342857 runs in 10.000097749s, 325 inputs, 549 of 226622 edges |
| 2026-12-28 07:44:00 | straumr-ws-fuzz | connection_client | 10 | b827e2468327 | no | passed | 287952 runs in 10.000093999s, 293 inputs, 542 of 226622 edges |
| 2026-12-28 07:44:10 | straumr-ws-fuzz | connection_api | 10 | b827e2468327 | no | passed | 276151 runs in 10.000152639s, 418 inputs, 707 of 226622 edges |
| 2026-12-28 07:44:20 | straumr-ws-fuzz | server_head | 10 | b827e2468327 | no | passed | 427993 runs in 10.000121667s, 829 inputs, 1268 of 226622 edges |
| 2026-12-28 07:44:31 | straumr-ws-fuzz | client_head | 10 | b827e2468327 | no | passed | 451940 runs in 10.000091143s, 512 inputs, 906 of 226622 edges |
| 2026-12-28 07:44:41 | straumr-ws-fuzz | origin_policy | 10 | b827e2468327 | no | passed | 483592 runs in 10.000110864s, 504 inputs, 431 of 226622 edges |
| 2026-12-28 07:44:51 | straumr-ws-fuzz | handshake_key | 10 | b827e2468327 | no | passed | 488911 runs in 10.000092072s, 101 inputs, 383 of 226622 edges |
| 2026-12-28 07:45:02 | straumr-ws-fuzz | url | 10 | b827e2468327 | no | passed | 380331 runs in 10.000081831s, 777 inputs, 2377 of 226622 edges |
| 2026-12-28 07:45:12 | straumr-ws-fuzz | differential | 10 | b827e2468327 | no | passed | 394547 runs in 10.000074677s, 256 inputs, 814 of 226622 edges |
| 2026-12-28 07:45:22 | straumr-ws-fuzz | blocking_driver | 10 | b827e2468327 | no | passed | 48426 runs in 10.000624375s, 477 inputs, 2284 of 226622 edges |
| 2026-12-28 07:45:33 | straumr-ws-fuzz | async_driver | 10 | b827e2468327 | no | passed | 91461 runs in 10.001749747s, 368 inputs, 1236 of 226622 edges |
| 2026-12-28 07:45:43 | straumr-ws-fuzz | openings | 10 | b827e2468327 | no | passed | 203224 runs in 10.000130882s, 1630 inputs, 5279 of 226622 edges |
| 2026-12-28 07:45:53 | straumr-ws-fuzz | http_pump | 10 | b827e2468327 | no | passed | 37033 runs in 10.000244517s, 770 inputs, 6020 of 226622 edges |
| 2026-12-28 07:46:09 | straumr-ws-fuzz | blocking_losses | 10 | b827e2468327 | no | passed | 99384 runs in 10.000189031s, 779 inputs, 3548 of 226622 edges |
| 2026-12-28 07:47:33 | straumr-ws-fuzz | async_losses | 10 | b827e2468327 | no | passed | 66041 runs in 10.000114554s, 877 inputs, 3186 of 226622 edges |
| 2026-12-31 07:55:34 | straumr-fuzz | urlencoded | 120 | dbc3f548ea46 | no | passed | seed=7264489144913044503 passed urlencoded: passed, 199150 runs in 40.001108191s, 181 inputs, 822 of 734953 edges urlencoded: new inputs that reached form 159834, path 19678, query 78953, cpu=portable |
| 2026-12-31 07:57:35 | straumr-fuzz | json | 120 | dbc3f548ea46 | no | passed | seed=10328979472836710338 passed json: passed, 236226 runs in 40.001131963s, 567 inputs, 1391 of 734953 edges json: new inputs that reached malformed 233343, numbers 979, other JSON 996, cpu=portable |
| 2026-12-31 07:59:35 | straumr-fuzz | conditional | 120 | dbc3f548ea46 | no | passed | seed=10607181815612940079 passed conditional: passed, 243357 runs in 40.001033929s, 391 inputs, 936 of 734953 edges conditional: new inputs that reached failed 23579, not modified 496, range 2907, tag 23817, unsatisfiable 605, cpu=portable |
| 2026-12-31 08:01:36 | straumr-fuzz | media_type | 120 | dbc3f548ea46 | no | passed | seed=7691354571393620967 passed media_type: passed, 242644 runs in 40.001098444s, 322 inputs, 965 of 734953 edges media_type: new inputs that reached another type 10463, parameters 4612, type 589, cpu=portable |
| 2026-12-31 08:03:36 | straumr-fuzz | resume | 120 | dbc3f548ea46 | no | passed | seed=7724700114609213983 passed resume: passed, 247663 runs in 40.001137227s, 143 inputs, 655 of 734953 edges resume: new inputs that reached acknowledged 481, gap 1021, tag 3505, cpu=portable |
| 2026-12-31 08:05:37 | straumr-fuzz | cookies | 120 | dbc3f548ea46 | no | passed | seed=14913650512966459046 passed cookies: passed, 203050 runs in 40.001154394s, 245 inputs, 613 of 734953 edges cookies: new inputs that reached bad cookie 111443, cookie 69842, twice 97238, cpu=portable |
| 2026-12-31 08:07:37 | straumr-fuzz | pac_answer | 120 | dbc3f548ea46 | no | passed | seed=9801087920021787767 passed pac_answer: passed, 211244 runs in 40.001210893s, 890 inputs, 1845 of 734953 edges pac_answer: new inputs that reached proxy 73100, skipped 70857, truncated 5944, unusable 58786, cpu=portable |
| 2026-12-31 08:09:38 | straumr-fuzz | forwarded | 120 | dbc3f548ea46 | no | passed | seed=14958933454189562711 passed forwarded: passed, 235723 runs in 40.001000625s, 363 inputs, 828 of 734953 edges forwarded: new inputs that reached header 1552, hops 624, malformed 160329, too many hops 4738, cpu=portable |
| 2026-12-31 08:11:38 | straumr-fuzz | ntlm | 120 | dbc3f548ea46 | no | passed | seed=7037059205268420116 passed ntlm: passed, 242159 runs in 40.001054313s, 92 inputs, 677 of 734953 edges ntlm: new inputs that reached answered 21084, code 14877, cpu=portable |
| 2026-12-31 08:13:38 | straumr-fuzz | priority | 120 | dbc3f548ea46 | no | passed | seed=1573053721543488126 passed priority: passed, 241812 runs in 40.001177481s, 225 inputs, 381 of 734953 edges priority: new inputs that reached another member 2540, no dictionary 237540, priority 1503, cpu=portable |
| 2026-12-31 08:15:43 | straumr-fuzz | hpack | 120 | dbc3f548ea46 | no | passed | seed=5784112595391013459 passed hpack: passed, 209741 runs in 40.001022498s, 292 inputs, 583 of 734953 edges hpack: new inputs that reached fields 63181, huffman 62826, cpu=portable |
| 2026-12-31 08:17:43 | straumr-fuzz | h2_client | 120 | dbc3f548ea46 | no | passed | seed=16553232752178399149 passed h2_client: passed, 172992 runs in 40.001068352s, 618 inputs, 2071 of 734953 edges h2_client: new inputs that reached data 7405, grown 208, response 11827, cpu=portable |
| 2026-12-31 08:19:44 | straumr-fuzz | h2_server | 120 | dbc3f548ea46 | no | passed | seed=16807722420866293744 passed h2_server: passed, 239506 runs in 40.001006666s, 659 inputs, 2326 of 734953 edges h2_server: new inputs that reached data 4361, excess 1922, oversized 2199, request 27344, unknown method 1651, cpu=portable |
| 2026-12-31 08:21:44 | straumr-fuzz | form | 120 | dbc3f548ea46 | no | passed | seed=17804785833179072338 passed form: passed, 103571 runs in 40.001187481s, 680 inputs, 3541 of 734953 edges form: new inputs that reached cut in a boundary 13648, empty form 349, form 2431, malformed 75431, refused boundary 5954, too large 7291, cpu=portable |
| 2026-12-31 08:23:45 | straumr-fuzz | sftp | 120 | dbc3f548ea46 | no | passed | seed=11014684921940747260 passed sftp: passed, 203150 runs in 40.001059811s, 419 inputs, 1263 of 734953 edges sftp: new inputs that reached authentication 1312, host key 831, packet 64946, payload 2406, refusal 189275, reply 45533, version 1452, cpu=portable |
| 2026-12-31 08:26:28 | straumr-ws-fuzz | http_pool | 120 | dbc3f548ea46 | no | passed | seed=13904358623812714388 passed http_pool: passed, 37616 runs in 40.001346127s, 455 inputs, 4237 of 245198 edges http_pool: new inputs that reached another after a while 27990, answer 30240, lost 13077, made again 7978, no place 25709, used again 20985, cpu=portable |
| 2026-12-31 08:27:53 | straumr-ws-fuzz | http_pump | 120 | dbc3f548ea46 | no | failed | seed=3156292463232092068 failed http_pump: FAILED after 6009 runs, the last panicked (360.534µs), input in devtools/fuzz-ws/artifacts/http_pump/4b0e8c68f6356d7d, cpu=portable. The fault was in the fuzz target, which knew for every reader but a slow one that an answer can come just as the wait for it ends |
| 2026-12-31 08:28:53 | straumr-ws-fuzz | frame_header | 60 | dbc3f548ea46 | no | passed | seed=6975263012030824206 passed frame_header: passed, 334047 runs in 20.000372016s, 23 inputs, 79 of 245198 edges frame_header: new inputs that reached header 215619, cpu=portable |
| 2026-12-31 08:28:54 | straumr-ws-fuzz | openings | 120 | dbc3f548ea46 | no | failed | seed=16883966738030898971 failed openings: FAILED after 831 runs, the last panicked (366.135µs), input in devtools/fuzz-ws/artifacts/openings/56da0096778760fe, cpu=host. The fault was in the fuzz target, which did not know that a blocking opening ends behind a whole turn of interrupted reads |
| 2026-12-31 08:29:54 | straumr-ws-fuzz | connection_server | 60 | dbc3f548ea46 | no | passed | seed=2665801513827262124 passed connection_server: passed, 287907 runs in 20.000335786s, 332 inputs, 564 of 245198 edges connection_server: new inputs that reached answer 261994, message 115523, cpu=portable |
| 2026-12-31 08:31:55 | straumr-ws-fuzz | blocking_losses | 120 | dbc3f548ea46 | no | passed | seed=8118692653275142673 passed blocking_losses: passed, 213309 runs in 40.000442904s, 747 inputs, 3957 of 245198 edges blocking_losses: new inputs that reached alert 1442, answer time 18318, close 6691, departed 1233, finished 8660, loss first 35208, lost on the way 8244, pong 2083, send failed 34165, shutdown failed 1394, shutdown resumed 11090, timeout kept 2768, waited 36312, cpu=portable |
| 2026-12-31 08:32:55 | straumr-ws-fuzz | connection_client | 60 | dbc3f548ea46 | no | passed | seed=15301210125868377783 passed connection_client: passed, 263608 runs in 20.000341336s, 339 inputs, 554 of 245198 edges connection_client: new inputs that reached answer 244455, message 52883, cpu=portable |
| 2026-12-31 08:33:00 | straumr-ws-fuzz | async_losses | 120 | dbc3f548ea46 | no | failed | seed=2392320112086481524 failed async_losses: watchdog stopped worker after 5s, input in devtools/fuzz-ws/artifacts/async_losses/dca4fbf98b84d0b2. The fault was in the asynchronous driver of straumr-ws: a flush of one half that the other one finished began again, for ever over a stream that puts each new flush off |
| 2026-12-31 08:34:01 | straumr-ws-fuzz | connection_api | 60 | dbc3f548ea46 | no | passed | seed=3786602144686006941 passed connection_api: passed, 281989 runs in 20.000390552s, 358 inputs, 700 of 245198 edges connection_api: new inputs that reached sent 242896, cpu=portable |
| 2026-12-31 08:36:01 | straumr-ws-fuzz | blocking_driver | 120 | dbc3f548ea46 | no | passed | seed=6682585886455430083 passed blocking_driver: passed, 223398 runs in 40.000362745s, 572 inputs, 2614 of 245198 edges blocking_driver: new inputs that reached message 28107, cpu=portable |
| 2026-12-31 08:37:02 | straumr-ws-fuzz | differential | 60 | dbc3f548ea46 | no | passed | seed=16506854816141371094 passed differential: passed, 288890 runs in 20.000330582s, 262 inputs, 820 of 245198 edges differential: new inputs that reached message 88036, cpu=portable |
| 2026-12-31 08:39:02 | straumr-ws-fuzz | async_driver | 120 | dbc3f548ea46 | no | passed | seed=6075625068831024033 passed async_driver: passed, 295146 runs in 40.000348771s, 454 inputs, 1385 of 245198 edges async_driver: new inputs that reached message 83960, cpu=portable |
| 2026-12-31 08:40:03 | straumr-ws-fuzz | server_head | 60 | dbc3f548ea46 | no | passed | seed=16949704040608301056 passed server_head: passed, 290177 runs in 20.000347559s, 610 inputs, 1147 of 245198 edges server_head: new inputs that reached accepted 1744, request 3232, cpu=portable |
| 2026-12-31 08:41:08 | straumr-ws-fuzz | client_head | 60 | dbc3f548ea46 | no | passed | seed=18214433117513583095 passed client_head: passed, 301420 runs in 20.00033332s, 458 inputs, 883 of 245198 edges client_head: new inputs that reached opened 5729, cpu=portable |
| 2026-12-31 08:42:09 | straumr-ws-fuzz | origin_policy | 60 | dbc3f548ea46 | no | passed | seed=17871227703240757919 passed origin_policy: passed, 316757 runs in 20.000359261s, 450 inputs, 438 of 245198 edges origin_policy: new inputs that reached permitted 1585, cpu=portable |
| 2026-12-31 08:43:09 | straumr-ws-fuzz | handshake_key | 60 | dbc3f548ea46 | no | passed | seed=10959025531546914181 passed handshake_key: passed, 317937 runs in 20.000334559s, 72 inputs, 419 of 245198 edges handshake_key: new inputs that reached key 2762, cpu=portable |
| 2026-12-31 08:43:09 | straumr-ws-fuzz | url | 60 | dbc3f548ea46 | no | failed | seed=14955613815600360019 failed url: FAILED after 17 runs, the last panicked (742.019µs), input in devtools/fuzz-ws/artifacts/url/f6708456a5a8caae, cpu=host. The fault was in the fuzz target, which did not know that nobody dials port zero |
| 2026-12-31 08:49:28 | straumr-ws-fuzz | async_losses | 120 | c369cb17b62e | no | passed | seed=830978227612988530 passed async_losses: passed, 125832 runs in 40.002518734s, 864 inputs, 3339 of 245299 edges async_losses: new inputs that reached alert 574, answer time 12863, close 3766, departed 368, finished 2677, loss first 15135, lost on the way 6132, pong 746, send failed 18880, shutdown failed 1855, waited 13925, woken 3850, cpu=portable |
| 2026-12-31 08:51:29 | straumr-ws-fuzz | http_pump | 120 | c369cb17b62e | no | passed | seed=4846519358717035702 passed http_pump: passed, 62517 runs in 40.000379654s, 825 inputs, 6855 of 245299 edges http_pump: new inputs that reached alert behind a loss 100, answer 14780, answer behind a loss 5121, body cut by a loss 1752, broken off 2636, cut short 2015, head timeout 1604, head timeout behind a loss 114, held off 5875, idle timeout 2460, idle timeout told late 567, no answer behind a loss 2260, no upload 3128, room 1829, room behind a loss 343, room, and no more 709, second stream 7814, stream data after idle timeout 309, surplus 369, total timeout 96, upload 3554, cpu=portable |
| 2026-12-31 08:51:30 | straumr-ws-fuzz | openings | 120 | c369cb17b62e | no | failed | seed=11759550957722429706 failed openings: FAILED after 4046 runs, the last panicked (371.595µs), input in devtools/fuzz-ws/artifacts/openings/500821b062d1533d, cpu=host. The fault was in the fuzz target, which expected an answer that came behind the turn of interrupted reads |
| 2026-12-31 08:51:30 | straumr-ws-fuzz | url | 120 | c369cb17b62e | no | failed | seed=12764571464269044987 failed url: worker stopped (exit status: 101), input in devtools/fuzz-ws/artifacts/url/ea108d28e85c6d79. The fault was in the fuzz target, which dialed by the clock of the system and so started its timer thread |
| 2026-12-31 08:55:07 | straumr-ws-fuzz | openings | 120 | b3ad55d94dc5 | no | passed | seed=10307663462000821584 passed openings: passed, 331969 runs in 40.000449975s, 1581 inputs, 5818 of 245307 edges openings: new inputs that reached answer time 24361, bytes behind 5644, deferred 2575, explained 2213, goodbye 78697, loss stays 54560, lost at once 9417, no request 34461, not opened 77582, opened 13734, opened over a stream with a time 1877, refusal lost 7376, timeout 15495, cpu=portable |
| 2026-12-31 08:56:09 | straumr-fuzz | tls_tunnel | 120 | b3ad55d94dc5 | no | failed | seed=11908590811669204476 failed tls_tunnel: FAILED after 273 runs, the last panicked (1.594021ms), input in devtools/fuzz/artifacts/tls_tunnel/6a376e5ec4664e9c, cpu=host. The fault was in the fuzz target, which took a blocking read that was put off for the end of the input |
| 2026-12-31 08:56:39 | straumr-fuzz | der | 30 | b3ad55d94dc5 | no | passed | seed=9688695456952879178 passed der: passed, 61385 runs in 10.001128308s, 120 inputs, 217 of 734953 edges der: new inputs that reached false 3819, identifier 19605, integer 25513, true 9886, whole 1361, cpu=portable |
| 2026-12-31 08:58:40 | straumr-ws-fuzz | url | 120 | b3ad55d94dc5 | no | passed | seed=585466931859293721 passed url: passed, 287993 runs in 40.000337478s, 844 inputs, 2708 of 245307 edges url: new inputs that reached connector 30878, url 50838, cpu=portable |
| 2026-12-31 09:00:40 | straumr-fuzz | tls_signer | 120 | b3ad55d94dc5 | no | passed | seed=17340195828516394792 passed tls_signer: passed, 43407 runs in 40.001805152s, 39 inputs, 4076 of 734953 edges tls_signer: new inputs that reached asked again 2572, given up 11645, left behind the signature 2278, left meanwhile 6999, not signed 13214, signed 8197, cpu=portable |
| 2026-12-31 09:01:11 | straumr-fuzz | pem | 30 | b3ad55d94dc5 | no | passed | seed=10669989231402089924 passed pem: passed, 61923 runs in 10.001135588s, 308 inputs, 364 of 734953 edges pem: new inputs that reached base64 4571, document 4829, cpu=portable |
| 2026-12-31 09:01:41 | straumr-fuzz | client_hello | 30 | b3ad55d94dc5 | no | passed | seed=18328632444926867086 passed client_hello: passed, 36995 runs in 10.001143925s, 351 inputs, 355 of 734953 edges client_hello: new inputs that reached hello 12896, cpu=portable |
| 2026-12-31 09:02:12 | straumr-fuzz | proxy_reply | 30 | b3ad55d94dc5 | no | passed | seed=3668893774556508967 passed proxy_reply: passed, 57425 runs in 10.00114789s, 341 inputs, 1399 of 734953 edges proxy_reply: new inputs that reached open 7981, cpu=portable |
| 2026-12-31 09:02:42 | straumr-fuzz | proxy_url | 30 | b3ad55d94dc5 | no | passed | seed=16409219388635478366 passed proxy_url: passed, 62068 runs in 10.001049956s, 599 inputs, 1330 of 734953 edges proxy_url: new inputs that reached proxy 21317, cpu=portable |
| 2026-12-31 09:03:13 | straumr-fuzz | bypass | 30 | b3ad55d94dc5 | no | passed | seed=7004225285939949715 passed bypass: passed, 51100 runs in 10.001032711s, 859 inputs, 1357 of 734953 edges bypass: new inputs that reached bypassed 7471, cpu=portable |
| 2026-12-31 09:03:43 | straumr-fuzz | x509 | 30 | b3ad55d94dc5 | no | passed | seed=14524583801063954254 passed x509: passed, 48818 runs in 10.001058075s, 1480 inputs, 3793 of 734953 edges x509: new inputs that reached anchor 591, read 1149, rebuilt 452, scts 213, verified 495, vouched 4, cpu=portable |
| 2026-12-31 09:04:13 | straumr-fuzz | csr | 30 | b3ad55d94dc5 | no | passed | seed=340040078364094924 passed csr: passed, 54934 runs in 10.001137173s, 817 inputs, 2509 of 734953 edges csr: new inputs that reached issued 622, key 2214, names 1144, read 2693, verified 975, cpu=portable |
| 2026-12-31 09:04:44 | straumr-fuzz | crl | 30 | b3ad55d94dc5 | no | passed | seed=13455443313867331914 passed crl: passed, 56527 runs in 10.001151327s, 585 inputs, 1772 of 734953 edges crl: new inputs that reached entries 526, not admitted 965, number 1177, read 2142, stored 1177, verified 1159, cpu=portable |
| 2026-12-31 09:05:14 | straumr-fuzz | ocsp | 30 | b3ad55d94dc5 | no | passed | seed=5823230892805153006 passed ocsp: passed, 49568 runs in 10.001062551s, 1144 inputs, 2650 of 734953 edges ocsp: new inputs that reached delegated 391, good 417, nonce 5, read 8703, revoked 19, unsuccessful 7, cpu=portable |
| 2026-12-31 09:05:45 | straumr-fuzz | sct | 30 | b3ad55d94dc5 | no | passed | seed=103344317318481721 passed sct: passed, 44886 runs in 10.001120973s, 239 inputs, 495 of 734953 edges sct: new inputs that reached duplicate 2249, known 7575, unsupported 5437, valid 3252, cpu=portable |
| 2026-12-31 09:06:15 | straumr-fuzz | path | 30 | b3ad55d94dc5 | no | passed | seed=2455703758694126738 passed path: passed, 25193 runs in 10.001305631s, 1526 inputs, 5324 of 734953 edges path: new inputs that reached accepted 938, ladder 320, mapped 77, names 104, pinned 184, policy 541, refused critical 80, refused length 110, refused name 146, refused policy 585, refused role 297, cpu=portable |
| 2026-12-31 09:06:45 | straumr-fuzz | keys | 30 | b3ad55d94dc5 | no | passed | seed=17813253435628942223 passed keys: passed, 61688 runs in 10.00109668s, 673 inputs, 1418 of 734953 edges keys: new inputs that reached algorithm 261, curve 25, default 427, ec 34, explicit 15, log 112, mldsa 79, pkcs1 453, pkcs1 default 217, point 6, pss 140, rsa 199, signature 250, x25519 57, cpu=portable |
| 2026-12-31 09:07:16 | straumr-fuzz | private_keys | 30 | b3ad55d94dc5 | no | passed | seed=17818602448665857396 passed private_keys: passed, 59577 runs in 10.001106845s, 700 inputs, 1990 of 734953 edges private_keys: new inputs that reached ec 22, jose 0, mldsa 194, pkcs1 0, pkcs1 default 0, rsa 0, rsa default 0, sec1 60, x25519 97, cpu=portable |
| 2026-12-31 09:07:46 | straumr-fuzz | pbes2 | 30 | b3ad55d94dc5 | no | passed | seed=2495296466669976752 passed pbes2: passed, 19774 runs in 10.000994867s, 712 inputs, 1800 of 734953 edges pbes2: new inputs that reached default 726, ec 10, key 117, known 0, opened 5654, rsa 4, rsa default 3, cpu=portable |
| 2026-12-31 09:08:17 | straumr-fuzz | field_section | 30 | b3ad55d94dc5 | no | passed | seed=17844036533848096743 passed field_section: passed, 37797 runs in 10.001414794s, 515 inputs, 1888 of 734953 edges field_section: new inputs that reached section 9946, cpu=portable |
| 2026-12-31 09:08:47 | straumr-fuzz | obs_fold | 30 | b3ad55d94dc5 | no | passed | seed=7192063970615282480 passed obs_fold: passed, 46359 runs in 10.001082294s, 520 inputs, 1397 of 734953 edges obs_fold: new inputs that reached section 7343, cpu=portable |
| 2026-12-31 09:09:17 | straumr-fuzz | reference_diff | 30 | b3ad55d94dc5 | no | passed | seed=10820182924058554882 passed reference_diff: passed, 59340 runs in 10.001087108s, 792 inputs, 1943 of 734953 edges reference_diff: new inputs that reached body 9736, request 19209, trailers 6478, upgrade 1673, cpu=portable |
| 2026-12-31 09:09:18 | straumr-fuzz | chunk_line | 30 | b3ad55d94dc5 | no | failed | seed=7337437624468313066 failed chunk_line: FAILED after 32 runs, the last panicked (40.031µs), input in devtools/fuzz/artifacts/chunk_line/de7d59ebb982cff9, cpu=host. The fault was in the fuzz target, which did not know the error for a size with too many digits |
| 2026-12-31 09:09:48 | straumr-fuzz | http1_server | 30 | b3ad55d94dc5 | no | passed | seed=3059798268113057934 passed http1_server: passed, 54922 runs in 10.00115402s, 642 inputs, 1466 of 734953 edges http1_server: new inputs that reached body 5955, request 11762, trailers 2097, cpu=portable |
| 2026-12-31 09:10:19 | straumr-fuzz | http1_client | 30 | b3ad55d94dc5 | no | passed | seed=502465793495288324 passed http1_client: passed, 57246 runs in 10.001066881s, 595 inputs, 1357 of 734953 edges http1_client: new inputs that reached body 7578, interim 14646, response 9111, trailers 598, cpu=portable |
| 2026-12-31 09:10:49 | straumr-fuzz | built_head | 30 | b3ad55d94dc5 | no | passed | seed=15279230954624523955 passed built_head: passed, 57196 runs in 10.001105993s, 782 inputs, 1907 of 734953 edges built_head: new inputs that reached asked for no more 3576, bad part 34030, request 5000, response 16490, cpu=portable |
| 2026-12-31 09:11:19 | straumr-fuzz | changed_head | 30 | b3ad55d94dc5 | no | passed | seed=10208139265283945328 passed changed_head: passed, 46595 runs in 10.001115717s, 1075 inputs, 1645 of 734953 edges changed_head: new inputs that reached bad field 18836, bad path 18197, fields 16054, framing 1037, path 16198, refused 12370, cpu=portable |
| 2026-12-31 09:11:50 | straumr-fuzz | upgrade_scan | 30 | b3ad55d94dc5 | no | passed | seed=18310620111039666667 passed upgrade_scan: passed, 59667 runs in 10.001070826s, 965 inputs, 974 of 734953 edges upgrade_scan: new inputs that reached after a call without room 396, after a longer buffer 3535, after another reading of it 1119, refused for good 35736, request 4261, response 4405, cpu=portable |
| 2026-12-31 09:12:20 | straumr-fuzz | mldsa_keys | 30 | b3ad55d94dc5 | no | passed | seed=4147881357079469038 passed mldsa_keys: passed, 53502 runs in 10.00112618s, 25 inputs, 222 of 734953 edges mldsa_keys: new inputs that reached expanded 2152, public 18903, cpu=portable |
| 2026-12-31 09:12:50 | straumr-fuzz | mldsa_signature | 30 | b3ad55d94dc5 | no | passed | seed=7272423362373502574 passed mldsa_signature: passed, 50679 runs in 10.001002241s, 36 inputs, 198 of 734953 edges mldsa_signature: new inputs that reached verified 1352, cpu=portable |
| 2026-12-31 09:13:21 | straumr-fuzz | mldsa_der | 30 | b3ad55d94dc5 | no | passed | seed=16545437055568720886 passed mldsa_der: passed, 40623 runs in 10.001362146s, 626 inputs, 2847 of 734953 edges mldsa_der: new inputs that reached identity 518, private 1357, public 1449, cpu=portable |
| 2026-12-31 09:13:51 | straumr-fuzz | p384_mlkem1024_client_share | 30 | b3ad55d94dc5 | no | passed | seed=1904823474571085980 passed p384_mlkem1024_client_share: passed, 31097 runs in 10.001021315s, 62 inputs, 1466 of 734953 edges p384_mlkem1024_client_share: new inputs that reached accepted 3988, cpu=portable |
| 2026-12-31 09:14:22 | straumr-fuzz | p384_mlkem1024_server_share | 30 | b3ad55d94dc5 | no | passed | seed=10964378017264178576 passed p384_mlkem1024_server_share: passed, 12640 runs in 10.001932698s, 19 inputs, 2309 of 734953 edges p384_mlkem1024_server_share: new inputs that reached accepted 55, cpu=portable |
| 2026-12-31 09:14:30 | straumr-fuzz | tls_stream | 30 | b3ad55d94dc5 | no | failed | seed=3773471460059012591 failed tls_stream: FAILED after 3767 runs, the last panicked (193.922µs), input in devtools/fuzz/artifacts/tls_stream/05992e4e5d3796f8, cpu=host. The fault was in the fuzz target, which did not know that the alert of a failed handshake has a share of writes of its own |
| 2026-12-31 09:14:34 | straumr-fuzz | tls_tunnel | 30 | b3ad55d94dc5 | no | failed | seed=14720979933637242728 failed tls_tunnel: FAILED after 1633 runs, the last panicked (1.54891ms), input in devtools/fuzz/artifacts/tls_tunnel/588915e72ceade79, cpu=host. The same fault of the target as in the run before |
| 2026-12-31 09:15:05 | straumr-fuzz | tls13_client | 30 | b3ad55d94dc5 | no | passed | seed=14743955495230573778 passed tls13_client: passed, 5338 runs in 10.004747446s, 873 inputs, 10182 of 734953 edges tls13_client: new inputs that reached ML-DSA 151, RSA 90, alert 65, broken rule 1688, changed 434, complete 1286, data 1216, hybrid 232, key update 1091, limit 310, mutual 702, own data 138, own keys 94, refused 243, retry 84, signer 70, stapled 75, wrong Finished 33, wrong certificate 211, wrong key 46, wrong signature 36, wrong turn 640, cpu=portable |
| 2026-12-31 09:15:36 | straumr-fuzz | tls13_server | 30 | b3ad55d94dc5 | no | passed | seed=12460056259102359566 passed tls13_server: passed, 5639 runs in 10.003544841s, 924 inputs, 10216 of 734953 edges tls13_server: new inputs that reached ML-DSA 118, RSA 78, alert 70, broken rule 1773, changed 529, complete 1420, data 1339, hybrid 181, key update 1162, limit 286, mutual 920, no certificate 89, own data 236, own keys 132, refused 172, retry 94, signer 155, stapled 60, wrong Finished 48, wrong certificate 213, wrong key 65, wrong signature 56, wrong turn 632, cpu=portable |
| 2026-12-31 09:16:06 | straumr-fuzz | tls12_client | 30 | b3ad55d94dc5 | no | passed | seed=5467852635872855396 passed tls12_client: passed, 6898 runs in 10.004434045s, 877 inputs, 10692 of 734953 edges tls12_client: new inputs that reached RSA 72, alert 121, broken rule 1836, changed 457, complete 1323, data 1140, declined 35, limit 475, mutual 729, own data 169, refused 451, stapled 57, wrong Finished 27, wrong certificate 458, wrong key 28, wrong signature 53, wrong turn 1183, cpu=portable |
| 2026-12-31 09:16:37 | straumr-fuzz | tls12_server | 30 | b3ad55d94dc5 | no | passed | seed=17874109499992280658 passed tls12_server: passed, 8584 runs in 10.010567725s, 886 inputs, 10452 of 734953 edges tls12_server: new inputs that reached RSA 135, alert 129, broken rule 2525, changed 610, complete 1729, data 1499, declined 88, limit 532, mutual 1273, no certificate 127, own data 255, refused 519, stapled 79, wrong Finished 35, wrong certificate 509, wrong key 45, wrong signature 103, wrong turn 1473, cpu=portable |
| 2026-12-31 09:17:07 | straumr-fuzz | gzip | 30 | b3ad55d94dc5 | no | passed | seed=12431858016395366117 passed gzip: passed, 1331 runs in 10.005673992s, 458 inputs, 1479 of 734953 edges gzip: new inputs that reached abandoned 456, body 555, flushed 317, cpu=portable |
| 2026-12-31 09:17:38 | straumr-fuzz | huffman | 30 | b3ad55d94dc5 | no | passed | seed=4851573288826687292 passed huffman: passed, 57147 runs in 10.001126367s, 79 inputs, 176 of 734953 edges huffman: new inputs that reached code 56620, cpu=portable |
| 2026-12-31 09:18:05 | straumr-fuzz | server_connection | 30 | b3ad55d94dc5 | no | failed | seed=879097764049306734 failed server_connection: FAILED after 4855 runs, the last panicked (129.393µs), input in devtools/fuzz/artifacts/server_connection/de269c0027d88df4, cpu=portable. The fault was in the fuzz target, which took what follows a change of protocol for a request |
| 2026-12-31 09:18:35 | straumr-fuzz | bodies | 30 | b3ad55d94dc5 | no | passed | seed=14912982753313142344 passed bodies: passed, 25255 runs in 10.001128986s, 1907 inputs, 7510 of 734953 edges bodies: new inputs that reached br 573, corrupt 12038, cut off 892, dictionary 130, ends early 1647, gzip 815, limit 446, not compared 1216, parts 447, too many distances 90, too many weights 74, too much to skip 43, window 105, wire limit 2212, zstd 740, cpu=portable |
| 2026-12-31 09:19:06 | straumr-fuzz | http_date | 30 | b3ad55d94dc5 | no | passed | seed=9937572356679934647 passed http_date: passed, 50323 runs in 10.001090717s, 176 inputs, 420 of 734953 edges http_date: new inputs that reached RFC 850 2504, asctime 6284, delay 1098, fifty years ago 816, fixdate 6213, leap second 1937, cpu=portable |
| 2026-12-31 09:19:07 | straumr-fuzz | proxy_challenge | 30 | b3ad55d94dc5 | no | failed | seed=16999814994849415530 failed proxy_challenge: FAILED after 5913 runs, the last panicked (109.023µs), input in devtools/fuzz/artifacts/proxy_challenge/c53f256da1b15204, cpu=host. The fault was in the fuzz target, which kept the client nonce of a session for an algorithm without one |
| 2026-12-31 09:19:37 | straumr-fuzz | basic | 30 | b3ad55d94dc5 | no | passed | seed=9346865209307600341 passed basic: passed, 60796 runs in 10.001010017s, 200 inputs, 598 of 734953 edges basic: new inputs that reached basic 2489, bearer 8083, written 2774, cpu=portable |
| 2026-12-31 09:20:08 | straumr-fuzz | accept_encoding | 30 | b3ad55d94dc5 | no | passed | seed=16294316262107023189 passed accept_encoding: passed, 55165 runs in 10.001148537s, 275 inputs, 1309 of 734953 edges accept_encoding: new inputs that reached coding 3290, only coded 360, refused 28238, wildcard 1568, cpu=portable |
| 2026-12-31 09:23:05 | straumr-fuzz | tls_tunnel | 10 | 80375e712c06 | no | passed | seed=14831435852605583657 passed tls_tunnel: passed, 778 runs in 3.334350054s, 389 inputs, 4477 of 734984 edges tls_tunnel: new inputs that reached closed 38, cut off 83, end 105, new keys 71, opened 188, whole 144, cpu=portable |
| 2026-12-31 09:23:15 | straumr-fuzz | tls_stream | 10 | 80375e712c06 | no | passed | seed=13011699678881997407 passed tls_stream: passed, 1457 runs in 3.33460147s, 771 inputs, 6706 of 734984 edges tls_stream: new inputs that reached answered 7, closed 49, confirmed 11, data 103, data before a failure 24, end 48, given up 25, handshake cut off 19, handshake refused 58, interference 32, lost 22, new keys 16, news 3, opened 225, panic 8, read failed 15, read without room 2, searched 12, told the peer 13, truncated 54, turn 11, turn of a handshake 85, turn of a writer 12, waits past a loss 1, waits to answer 1, whole 38, wrote 137, wrote behind the rest 16, cpu=portable |
| 2026-12-31 09:23:26 | straumr-fuzz | chunk_line | 10 | 80375e712c06 | no | passed | seed=6775209773916002143 passed chunk_line: passed, 18789 runs in 3.334395346s, 152 inputs, 340 of 734984 edges chunk_line: new inputs that reached size 1771, cpu=portable |
| 2026-12-31 09:23:29 | straumr-fuzz | server_connection | 10 | 80375e712c06 | no | no result | seed=13787805506441797853 expired server_connection: time expired, 143 of 2177 initial inputs left, no mutations, 2034 runs in 3.336848411s, 1353 inputs, 10506 of 734984 edges server_connection: new inputs that reached HTTP/1.1 0, HTTP/1.1 conversation 0, HTTP/2 0, HTTP/2 conversation 0, answers behind the end 0, failed upload 0, handoff 0, joined pieces 0, late credit 0, out of time 0, read before write 0, refused 0, cpu=host |
| 2026-12-31 09:23:33 | straumr-fuzz | proxy_challenge | 10 | 80375e712c06 | no | failed | seed=1141123408901010574 failed proxy_challenge: FAILED after 2049 runs, the last panicked (83.532µs), input in devtools/fuzz/artifacts/proxy_challenge/dcce285c10d9bef9, cpu=sandybridge. The fault was in the fuzz target, which allowed only ASCII in a realm |
