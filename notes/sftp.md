# SFTP

Work whose fix lands in `straumr-sftp`: the protocol and its session, changes and transfers, local files, and the `ssh` process with its two drivers. Defects are in `bugs.md`. Older entries are in `hygiene-edge.md`.

These are the readings of hunters from the hygiene hunt and the design hunt of
2026-12-29. Nobody has verified them, and they may be wrong. They come from reading
the source, not from builds or runs. Where several hunters reported one mechanism,
the entry holds every account, also where they disagree. Each account says which
hunt and scope it is from and what its paths are relative to. "This scope" in an
account is what that hunter was given to read. How the build could hold a change in
place is said in the hygiene accounts.

1. An entry is removed entirely when completely resolved. No historical record
   stays here.
2. Stable IDs never change and are never reused; removal leaves a gap.
3. An entry adjudicated against, verified incorrect, or whose outcome is that no
   action is taken owes comments at the code sites it names - and, where the
   claim touches a documented contract, the relevant `reference/` or `docs/`
   page - before the entry is removed, so the finding is not hunted again.
4. Once all findings are resolved, the file gets deleted.
5. Finding IDs are never written into the code or other documents. They are
   stable only until this document is drained; the next hunt writes new ones,
   and they are never deduplicated through git history. Carry the context
   inline instead.

---

# Protocol and session

# Transfers

# What is kept of changes

# Local files

# Starting ssh

## SFT-059 - Checked and unchecked settings have the same types

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

Keep the builder permissive if useful, but grant checked host, user, nonzero port, environment identifier, option name and option value at preparation. Separate a host suitable for argv from a predictable prompt host. `check_host` and `asked_host` ask different questions. Preserve the latter's refusal to guess. A resolved path, readable regular file, executable, and quoted SSH option word prove different things. `ResolvedProgram` is a start. Carry the checked path through key prompting and quoting without treating a quoted string as a filesystem path. File checks establish properties at preparation time only.

`Variables` and extra SSH options are both lists of pairs but have different lookup rules. Encapsulate last-wins environment lookup with platform case rules. Keep first-wins prompt options, repeatable IdentityFile and raw unknown options in an ordered option collection. Preserve original indices for `Setting` and `RequiredBy`. A plain map would lose information.

# Logins and the process

## SFT-063 - Reading a login depends on the English of ssh

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**The session diagnostics depend on English source marks.** PLACES is already shared by emission and parsing. The parser still depends on literal sentences, punctuation, source filenames, PID and truncation. Unix requires the exact filename, Windows accepts any nonempty whitespace-free file token. A percent in the executable disables marks, a long prefix can lose the PID, and a line without newline is shown but never judged. `LoginMarks::Unseen` merges many of these outcomes. Keep generic Connect for uncertain evidence. Record non-sensitive reasons where known, test captured cross-platform lines with arbitrary chunking, and distinguish live peer tests from fixtures. No static check can guarantee upstream wording or attribute every shared-stderr line.

## SFT-064 - The end of the process and the end of its messages are different things

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Process completion and diagnostic completion are different.** The two close paths ask only `has_ended`, which includes wait errors, then Client::close aborts collection. A nonzero exit or signal after all answers can disappear without a structured exit event. Unread final stderr and notices may be lost. `poll_failure` instead asks `is_complete` and silently discards whether time ran out. A caller cannot distinguish complete silence, an unfinished stream and a truncated long line discarded by Tail. Preserve the successful-close policy for confirmed requests, carry separate exit and collection outcomes including cutoff and truncation, and expose a bounded event for unusual exits. Test a complete final answer followed by nonzero exit, a delayed collector and an inherited stderr handle. Never wait indefinitely for descendants.

## SFT-065 - A fallback for watching the process gives no reason

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Fallback is silent and incompletely injectable.** `end_of` collapses Linux version, sandbox refusal and descriptor exhaustion to None. Tokio also ignores fcntl, registration, readiness and signal registration failures. Blocking `ProcessEnd::wait` drops non-interruption poll errors. The result is extra polling with no indication why. Unix Tokio fallback also requests a process-wide child signal facility. The Linux unit tests explicitly require pidfd support even where production would fall back. Return a reason-bearing backend choice, count fallback by reason without logging every retry, and inject unsupported, exhausted and failed registration cases. Keep a real descriptor test in a host lane with that prerequisite recorded in docs/test-environment.md.

## SFT-067 - A worker that is lost looks like a timeout

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

The blocking reader and writer publish loss during unwind and setup reports a closed handoff. The blocking stderr collector and interrupt callback and Tokio background tasks still lack explicit unexpected-exit reporting. Distinguish cancellation from worker loss and wake waiters without joining a potentially stuck worker in Drop.

## SFT-069 - The stderr of a caller has no limit

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**External stderr is an explicit unbounded output channel.** Both from_command_with_stderr methods let the child write raw bytes directly to a supplied file, without a quota, rotation, write error reporting or a stop guarantee for descendants. A pipe without a reader stalls the child. Keep that choice explicit and caller-owned, offer a bounded collected sink with a separate sink failure event, and test full and closed sinks and surviving writers. The file belongs in the application's log area or a test's Scratch. The library cannot enforce retention on an inherited handle.

