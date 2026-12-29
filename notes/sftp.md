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

## SFT-001 - What an operation is, sends and returns is listed in several places

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Operation identity, projection and the account of a change are maintained independently.** `session::calls::define_calls!` pairs request variants with reply kinds, `proto/codec.rs` matches them again for Debug names, Op, extension and encoding, and `change.rs` maps Mutation to Op. `Client::ask`, `simple`, `simple_file` and `ask_step` take an independently constructed mutation and call. A mismatched path or request can compile and be reported as a different operation. OPEN, FSETSTAT, FSYNC, CLOSE, rename and remove have multiple construction sites. Make a typed operation produce its wire request and its owned account together, including the distinct path displayed for atomic publication. Derive the operation metadata from a single declaration and have queueing return the operation it recorded. Keep byte vectors independent. Test the emitted request against the account for every mutation, including both operands. The special bounded READ macro is a useful existing precedent.

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

There are 23 request variants. The independent inventories are `proto/kinds.rs`, the constants in `proto/extension.rs`, `Request`, its Debug names, `operation`, `extension` and `encode_body` in `proto/codec.rs`, `error.rs::Op` and its Display, and `session.rs::calls::define_calls!`. The latter already generates the expectation and projection together, including a special rule tying READ to its length. It cannot require a row for a new Request. `Expect`, `Answer` and `Session::accept` then describe the permitted result shapes. Cleanup independently supplies `Request::Close` and `Expect::Status` in `close_abandoned`.

The current rows agree. The dangerous default is `Request::extension` returning None for everything unlisted. Extended body arms omit the header because a separate branch wrote it. Missing one row can therefore lose both the capability requirement and the packet header. Conversely the extension check at admission and the encoder's use of that same extension are good reuse.

Move Op to the protocol. Extend the call declaration into a closed operation definition with the variant, arguments, display spelling, required header (ordinary opcode or named versioned extension), payload writer and success shape. Derive the raw request, typed constructor, operation and header from it. Emit the header once. Require exhaustive shape validation and compile-time uniqueness of ordinary opcodes and extension selectors. Carry READ's bound in its shape. Have cleanup submit the same close call with a discard disposition. Keep hand-written payload order and independently spelled wire fixtures, especially for SYMLINK. The important property of 80782dea is that adding a case forces every relevant answer.

On input, `Message::decode_reusing` admits a numeric range plus EXTENDED_REPLY, then treats the wildcard as extended. These agree only for today's contiguous range. Decode a closed inbound tag once, with an explicit ExtendedReply arm. Similarly `ATTR_KNOWN`, the encode presence array, the subsequent writes and the decode flag tests independently associate flags with ordered fields. Derive the mask and both walks from one ordered field description, retaining the deliberate difference between reported and settable mode bits. `Message::decode` and `message_length` also independently define a valid body length. Share a checked body length, keeping the login-text diagnostic specific to framing.

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

`error::Op` is defined among failures. `proto/codec.rs::Request::operation` determines the ticket's operation. `change.rs::Mutation::operation` independently assigns operations to changes. `Client::wait` returns the ticket's identity for ordinary calls, while `Client::refusal` uses the mutation's, and the atomic commit refusal uses `Entry::operation` via the mutation. `Client::ask` and `client/atomic.rs::ask_step` accept a mutation and a call separately. The pairings in the client, path methods and atomic upload agree where inspected. A wrong pairing can still compile because erasing the reply leaves no relation between the two. Choosing the public destination for an atomic refusal is a separate, intentional path decision.

Move operation identity to the protocol. Give each changing request one constructor that produces its call and change record together, deriving the operation once. Keep the operation with the recorded request after the ticket goes away. Make the common description supply the display name and extension requirement too. `Request::extension` currently has a wildcard for all ordinary requests. The encoder already consumes its answer, so there is no competing extension lookup in that encoder.

## SFT-002 - The numbers of a status are written in both directions

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Two directions of the status table can drift.** `proto/status.rs` enumerates 0 through 8 twice. The mappings agree today, but public `Other(0)` has the same wire value as Ok and different equality and predicates. Generate both directions from one table or use a raw-code type with named constants and one classification. Check all named values against independent vectors and round-trip arbitrary raw codes. Restrict construction of noncanonical unknowns.

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

`proto/status.rs` spells the number table twice in `from_raw/as_raw`. The mappings agree for decoded values, but public `Other(0)` encodes as success and compares unequal to Ok. The same applies to all known numbers. Use one number declaration with a private unknown-number representation. Derive the client-only classification used in `Session::accept`, absence and unsupported predicates, and the ordinary I/O category from it. `error.rs::is_permission_denied` and `From<Error> for io::Error` currently name PermissionDenied separately. The conversion also repeats NoSuchFile and OpUnsupported from the predicates. Keep the outer decision that PartialWrite maps to Other even when its source has a recognizable status.

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

`proto/status.rs` has independent numeric matches in `from_raw` and `as_raw`. Public `Other(2)` and `NoSuchFile` encode alike but compare differently. The decoder chooses the named case. `means_absent` and `means_unsupported` assign meanings used by path, atomic cleanup and client code. `Error::is_permission_denied` compares the code directly. `From<Error> for io::Error` reselects all three named codes. These agree for decoded direct statuses.

Give the known wire numbers one declaration and make unknown numbers canonical by construction, for example with a private numeric representation and named constants. Put the semantic category there, and map it to an I/O kind only at the error boundary. Preserve the explicit retry policy for wrappers. `PartialWrite` can expose a nested status through `status()` while the outer I/O kind stays Other. Likewise an SSH authentication failure and a file permission refusal are different questions even where the I/O kind agrees.

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Error classification has several owners.** StatusCode owns means_absent and means_unsupported while From<Error> for io::Error matches the individual variants again. Error::status descends through PartialWrite, Error::session through several more wrappers, and invalidates_checkpoint only looks at the outer error. These are different questions. In particular a partial write may report a permission status while converting to Other to avoid implying a safe retry. Keep those differences explicit in a table of wrapper semantics, put direct status mapping on StatusCode, and test every wrapper and unknown code. No present disagreement between means_absent and the direct NotFound mapping was found.

## SFT-003 - Success, refusal and end of input are told apart again by each caller

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

`Session::accept` validates whether OK fits and diagnoses refused CLOSE, `remove_reply` splits failure from success, `was_refused` answers the upload watcher separately, and the Status projector checks OK again. They agree. The projector is a defensive re-check. The stored `Answer::Status` still leaves every observer to classify it. Store a checked completion as success or refusal at acceptance, with successful unit distinct from the non-OK status. Derive both peeking and taking from that value. Preserve the original bytes for raw protocol users.

`Client::read_at` and `download_inner` independently turn EOF into the end of READ. `read_dir_inner` accepts EOF and an empty NAME batch for READDIR. Other operations surface EOF as a status error. Give READ and READDIR typed end results, with empty-list compatibility specific to the latter. Whether an early end means Changed belongs to the download plan. Optional FSTAT tolerating Failure or OpUnsupported in `fstat_if_possible` and mandatory FSTAT propagating either in `compare` serve different contracts.

## SFT-004 - A described change can differ from what was sent

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

`Mutation::operation` and `Request::operation` independently name the same request. The pairing is manually constructed in the path methods in `client/paths.rs`, `open_changing`, `set_file_attrs`, `sync_file`, `begin_close` with `finish_close`, `write_part`, the two queued-close routes through `Changes::send_one/send_queued`, `transfer/upload.rs::set_handle_attrs/send_file` and `atomic.rs::remove_temporary/upload_atomic_inner`. `Client::ask`, `change` and `ask_step` accept the description and the call independently. Erasure discards the return-type distinction. A different path, operation, mode or operand order in the description still compiles. Upload data uses a checkpoint instead and hardcodes Op::Write for refusal.

I found no swapped request pair. There is a real representational discrepancy. `Mutation::{Open,SetAttrs,SetFileAttrs}` can retain a supplied `Attrs.file_type` that the encoder deliberately ignores. A dropped change can describe more than went on the wire. Also `Mutation::path` and `Client::refusal` select the old name for rename, while atomic commit reconstructs Error::Status with the destination. That difference is useful to the user of upload_atomic. Make the public subject an explicit part of the operation context, independent of the two wire operands.

Use a prepared mutation that borrows the actual operands and yields both the typed call and an owned receipt on admission. Retain only the evidence needed after cancellation. A write receipt needs its range and progress, never the file contents. Derive the operation from the same row, and give handle operations a subject from the owning file. Keep separate reporting policies for ordinary calls, checkpointed writes, dropped files and atomic steps. Neither a generic Call nor a free-standing Mutation should suffice to submit a tracked change.

## SFT-005 - Refused and absent server limits look the same

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**The extension result loses its provenance.** `Client::handshake` treats any error of `require_extension` as absence and every STATUS refusal of an advertised LIMITS request as success with all fields unknown. No advertisement, a different version, explicit refusal, generic failure and four stated zeroes have the same effective limits. The advertisement remains inspectable but the refusal disappears. Use a negotiation result distinguishing absent, declined with status, and reported. Decide explicitly which refusals permit fallback. Keep a typed reason available to callers and report fallback without peer text. Script each outcome, including a malformed extended reply, which currently does fail.

## SFT-006 - The public counts do not say whether a request fits

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**The public progress measures do not describe admission.** `outstanding()` counts pending requests, while `request` and `close_abandoned` independently add pending and retained replies. A caller can see zero outstanding and still get `Limit::Outstanding`. `take_reply` returns None for waiting, foreign, consumed and abandoned tickets, and the README describes only waiting. `consume_output` silently clamps excess counts. Expose remaining request capacity from one slot calculation, document all ticket states or distinguish them in the return type, and make an impossible consume count a driver error. Test a full set of answered but uncollected requests, stale tickets and an over-count. Keep the cleanup reserve distinct.

## SFT-007 - Ids of sessions, requests, changes and positions are plain numbers

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Identifier ownership is process-local state in the core.** `session::next_id` reaches a static atomic even for an otherwise isolated sans-IO session. The same number is both diagnostic identity and part of ticket ownership. `numbered` accepts an arbitrary integer internally. The global counter is justified for joining events across drivers, and wire request numbers are correctly per session. Give the process allocator ownership of a nonzero session identity type and pass that identity through driver and core. Keep test construction private and test distinct owners and reused wire numbers. Do not make a public caller responsible for choosing unique integers. The wrapping wire-ID search and end-position check serve a real purpose.

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

Where: `Ticket`, `Pending`, `Session`, `Changes`

Representation and proposed invariant: Distinguish SessionId, wrapping RequestId, OutputPosition and ChangeId. Group the ticket identity with its frame end. Replace the reply map's bare pair and the `u64::MAX` settlement sentinel with a named completion and All or Before(ChangeId). Preserve the check on frame end across ID reuse.

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

Use a private nonzero session ID minted by `session::next_id`, and pass it through `Transport`, the child owner, process state, failures and tickets. Convert to the diagnostics representation at the edge. `Failure` uses zero for none, protocol errors use Option, and the same integer type also describes byte positions, change IDs and `PipeFailure::order`. Give the latter a distinct observation sequence type if ordering remains global.

## SFT-008 - Handles of files, directories and other sessions can be swapped

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

Where: `model::Handle`, `RemoteFile`, `Client::transient`

Representation and proposed invariant: Raw bounded bytes are appropriate for the codec. Typed session calls accept a decoded handle from any session, and file and directory handles interchange. Mint session-bound file and directory handles when accepting OPEN and OPENDIR. Keep the higher-level owner check now implemented by Weak pointer identity. Give temporary ownership a token so a changing open returns its own handle without relying on last/pop and MissingHandle.

## SFT-009 - Access, creation and place of a write are packed into flags

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

Where: `OpenOptions`, `Mutation::Write`

Representation and proposed invariant: The public builder already protects creation flag combinations. Internally, access, append placement and creation policy are packed in a crate-visible integer. Use an access enum and creation disposition with a single wire conversion. Represent placement as Append or At(offset). Keep confirmed <= submitted <= total in a private progress value. Today append carries a meaningless zero offset and `write_at` and `Entry::conclude` both track the confirmed prefix for live and dropped reports.

## SFT-010 - Attributes that were read and those to set are one type

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

Where: `model::Attrs`, `Extensions`

Representation and proposed invariant: Split reported attributes from a settable patch. A returned mode should yield permissions and optional file kind together. Decode absent type bits as unknown once instead of teaching `is_directory` that Other(0) also means unknown. Replace its Option<bool> with Missing, Directory or Other. Give VERSION advertisements and extended file attributes distinct wrappers over ordered records. Only the former should answer supports. First-record lookup and any-exact-version support deliberately differ, as the duplicate-extension test shows.

## SFT-011 - Units of owners, times, limits and space are plain numbers

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

Where: `Owner`, `Times`, `Limits`, `StatVfs`

Representation and proposed invariant: Distinguish user and group IDs, epoch seconds and byte lengths. Named access and modification fields should survive conversion to checkpoint evidence. Decode optional peer ceilings to nonzero values with packet, payload and handle-count units. Separate block counts, fragment bytes and file counts in StatVfs. Keep saturating available-byte multiplication in that owner.

## SFT-012 - Reads near the last offset ask for different ranges

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

`read_at` uses remaining u64 space and a one-byte EOF probe, `Reads::next_part/download_inner` use an exclusive u128 bound with an extra probe and limit delivery separately. They agree that the last offset can be probed, but request different ranges near it. Use a common checked range with explicit probe and deliverable portions. Preserve the distinction between MaxSize and Offset and between partial sink delivery and a failed positional read.

## SFT-013 - Failures are hidden in text or dropped

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

**Failures still hidden in text or discarded.** `local::open_at` uses InvalidInput for nonregular files and InvalidData for a shorter local prefix. `Error::LocalFile` preserves the I/O error but cannot identify those conditions unambiguously or give the two lengths. On download even the opening step is labelled WriteSink or FlushSink. Return a typed local file fault for kind, short prefix, seek, truncate and ordinary I/O with its source. Include offered and claimed counts for invalid adapter results. `RemoteName::from_server` discards PathFault when constructing UnsafeName. `Session::accept` flattens both extension decoders' Truncated and TrailingBytes errors into UnfitReply, also used for wrong kinds, cardinality and DATA lengths. Keep an operation plus a typed mismatch reason. `Client::handshake` collapses an absent LIMITS advertisement, a refused query and a successful all-zero reply into the same effective defaults. Expose negotiation evidence independently of the fallback plan.

## SFT-014 - Wire format, session and records import each other

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

`proto/codec.rs` owns request identity, formatting, metadata, both directions of framing, incremental buffering, buffer recycling and extension payloads. `session.rs` contains the other half of operation declarations alongside transport accounting. Put operation definitions and response shapes in a protocol module, framing and checked readers/writers in a wire module, and metadata codecs beside the field definitions. Leave Session responsible for admission, negotiation, correlation, abandonment and delivery. Move the neutral ordered record storage below model and protocol to remove the model-to-proto-to-model dependency. Move frame sizing below the resource policy as well. Today limits imports proto for frame sizing while proto imports limits for its maxima.

A single slot table keyed by RequestId can express Awaiting with disposition or Completed with evidence. Today `free_id`, ordinary admission and cleanup know about both maps, while `outstanding` intentionally counts only pending. Preserve both counts and the extra close reserve. Dropping a handle answer must still cause exactly one close whether abandonment happened before or after acceptance. Keep checked replies retrievable after terminal input failure.

# Transfers

## SFT-015 - Missing file attributes, unsupported ones and a failure are one answer

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Optional FSTAT conflates failure with absent information.** `Client::fstat_if_possible` maps Failure and OpUnsupported to empty attributes. Fresh downloads silently change to EOF reads, final upload size checks disappear, and resumed uploads report Unsupported even for a generic failure with explanatory text. In contrast `download::compare` returns the status directly when it requires prior evidence. `tests/suite/hostile/uploads.rs::resume_requires_a_size_from_the_open_file` explicitly expects both codes to yield Unsupported. Keep the compatibility choice visible in a typed outcome distinguishing omitted fields, unsupported and failed, with the original status available. Have each required or optional check consume that outcome. Test fresh, resumed and final checks against the same matrix, including a successful ATTRS with no size. Document when a successful transfer had no size check.

## SFT-016 - The second failure of creating a directory disappears

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**The second failure of recursive creation disappears.** After MKDIR refusal, `create_dir_all` uses `matches!` on the verification probe. A failed STAT or OPENDIR is indistinguishable from verification that the directory was not made. Only the original refusal travels, even if verification ended the connection. The terminal failure may still be reported by the next call. Preserve both causes and the directory, retaining success when the race was actually resolved. Script refusal followed by a directory, missing path, denied probe and session loss. Check the once-only terminal error contract.

## SFT-017 - What a refusal names depends on the way through the client

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Refusal context depends on the route through the client.** `refused` clones a status message into ForeignText, `Fate::from` moves it, `Client::refusal` rebuilds the error and atomic commit builds it again. Ordinary rename and hard-link refusals retain only the old path while atomic rename names only the target. `CommitUnknown` itself names only the temporary path. `Changed`, `SizeMismatch`, listing budget and unsafe-name errors omit the remote subject. `read_at` can fill part of a buffer and then return an error with no count, unlike the confirmed count for a partial write. Give the error builder a structured subject and operation, carry both operands where applicable and report the delivered read prefix. Keep host attribution with the caller as documented. Table-test fields and formatting across normal, atomic, partial and dropped operations. Use owned status conversion to avoid copying potentially packet-sized messages.

## SFT-018 - Failures of cleanup lose their details

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Cleanup deliberately defers some failures but drops the details of others.** `Client::finish` discards settlement results to preserve the primary result. A session-ending fault is kept for the next call. `release` and `Session::discard` also dispose of CLOSE status for transient handles. That includes a direct upload interrupted before `send_file` submits its tracked CLOSE. A refusal then has only a session-level warning, even for a writable file. A dropped writable RemoteFile has a much richer account. Atomic REMOVE refusal becomes a leftover classification in `move_on`, losing code and text from the public record. Keep primary-result precedence, but carry handle purpose and path through transient cleanup and retain consequential secondary failures with the checkpoint or cleanup account. Test a failed source followed by a refused CLOSE, a cancelled upload before CLOSE, and a failed REMOVE after a refused rename. Ensure ordinary read-only closes still do not crowd out changes.

## SFT-019 - A bad local name is refused after remote work

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Validation of named downloads is delayed beyond a known failure.** `BlockingFile::new` and `TokioFile::new` store an error from `Place::new` until a write or flush. An empty local path is already known to be invalid but remote open, metadata and reads can run first, and a remote error can mask it. The blocking implementation replaces a stored error with NotFound, so an Interrupted error retried there loses its reason. Named uploads instead open the source before checkpoint binding or checking FSYNC support. Return path-resolution errors at the boundary, keep creation and truncation lazy, and separate pure preflight from settling and opening. Test no remote work for a bad local name and no local open for an incompatible checkpoint, preserving the existing untouched-destination cases.

## SFT-020 - A target of an atomic upload can turn out too long at the end

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Atomic destination validation is incomplete before work starts.** `RemotePath::temporary` replaces the last component with a fixed-size name. A very long final component can therefore yield a valid temporary OPEN and a locally unencodable final RENAME. The entire source can be consumed and uploaded before `RequestBody` refuses the pair. Check the exact final operation with the generated temporary path before any OPEN, using the encoder's size accounting. Test both rename forms with a counting source and no requests observed on refusal. The long-path test in `tests/suite/changes/publication.rs` covers direct upload and remove.

## SFT-021 - Atomic uploads are told apart by a name that can repeat

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Two notions of atomic identity coexist.** Internally the opening change ID identifies an upload, but `DroppedChanges::uploads` strips it and promises that temporary names distinguish records. `commit_unknown` compares temporary paths. A caller-supplied entropy source can repeat a name, and after successful cleanup a later exclusive open can use it again. Preserve the ID publicly and correlate outcomes by ID. Test two dropped attempts on the same path with fixed entropy and cleanup between attempts. Preserve the separate rule tested in `an_atomic_upload_that_begins_too_late_keeps_the_last_record`.

## SFT-022 - What an upload needs is checked in two places

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

`Client::upload` and `upload_atomic` independently preflight fsync. Atomic preflight selects POSIX_RENAME from exclusive, then `upload_atomic_inner` selects the rename again. They agree. Build a direct or atomic plan with the chosen commit operation and optional sync, and derive prerequisites from those operations. Keep the session's actual admission check. `UploadMode::creation_attrs/final_attrs` already centralize two different moments of permission application.

## SFT-023 - The state of an upload is optional fields and booleans

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

Where: `UploadCheckpoint`, `UploadOptions`, `upload_inner`

Representation and proposed invariant: Replace optional exclusive, caller-created bool and independent path with unbound, restored and bound states. Distinguish caller-vouched ownership from a confirmed creation and outstanding CreationCells. Have bind return a decision to create exclusively, truncate or resume. Today bind validates a nonzero exclusive offset and upload_inner separately decides whether ownership allows a zero-offset resume. Keep late answers visible to clones. An unchanged path alone proves no server or account identity.

## SFT-024 - The state of a download is two optional numbers

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

Where: `DownloadCheckpoint`, `download_inner/compare/learn`

Representation and proposed invariant: Replace the pair of optional size and mtime with a remote snapshot supporting compare and learn. Preserve mismatch precedence, learning a newly reported field even when another required field disappears, and the optional first probe. Express the effective end as KnownSize or UntilEof with a reason for fallback. Replace allow_changes with a policy naming when validation is required.

## SFT-025 - Pending writes and their stop are unnamed values

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

Where: `Writes`, `Reads`

Representation and proposed invariant: Name the pending write ticket and byte count as the read side names Slot. Separate source exhaustion from a refusal observed out of order and a final prefix failure. `Option<Result<Status>>` currently uses Ok for a refused write. Model the stop reason directly, preserving acknowledgment of earlier contiguous writes and the existing precedence of local errors.

## SFT-026 - What to wait for is an option, an enum and a callback

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

Where: `Client::guarded`, `Wait`, `Transport::poll_close`

Representation and proposed invariant: Option<LocalOp> controls pumping, ReadSource controls whether a transport end interrupts local work, and a callback bool can stop the wait. Use explicit wait modes for pre-settlement open, source and sink. Return a named stop reason. Replace the close bool with Finished or Expired and the deadline pair with a deadline carrying its winning timeout. Keep the existing tie rule explicit.

## SFT-027 - Reading into memory can fail to allocate

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**A byte count in the transfer API is not necessarily a possible allocation.** `api.rs::read` accepts a `u64` cap and grows a plain Vec through the sink. The offset checks protect the transfer arithmetic, but the in-memory helper has no fallible reservation or target-size check. A large allowed transfer can reach allocation failure or Vec capacity overflow, particularly on a 32-bit host. The same distinction applies to a listing with raised budgets. Use a fallible collecting sink and fallible listing growth, preserving streaming for large files. Test an injected small collection ceiling and reservation failures. Keep the documented exclusion of spare capacity and allocator overhead explicit.

## SFT-028 - Atomic publication and cancellation are kept in two states

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

`change.rs` combines public receipts, a queue of unsent closes, outstanding mutations, checkpoint notification and bounded history. Entry allows unrelated combinations of asker flags, optional Step, optional CreationCell and State. Separate live work from retained reports. Give each live entry a typed purpose that determines its notification and retention rules. Preserve the mark that protects a running call and the distinction between an explicit close and the automatic close of a dropped writable file. `Client::begin_close` and `Changes::file_dropped` currently choose queued versus not-sent separately. They agree for writable files. Their successful retention policies intentionally differ.

`atomic.rs` has both a Phase and a Step in the journal, with rename_refused surviving a phase change. `Atomic::record` predicts unresolved outcomes, `Client::move_on` independently maps Unknown fates, and `leave_temporary` assumes the remaining state is Owned. They agree under today's ordering in die. Encode Opening, Owned with rename history, Committing and Removing with rename history in one machine. Have admission produce the next state and ticket together. Derive provisional records and terminal unknown outcomes from the same transition. Keep the special case where a refused rename followed by an absent temporary makes publication uncertain. Carry an upload ID through InterruptedUpload. The journal has one already, yet `commit_unknown` and public correlation use the temporary path. Caller-provided entropy can repeat a name across attempts.

## SFT-029 - The driver of a connection and the operations on it are one module

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

`client.rs` combines startup and SSH verdicts, deadline accounting, transport polling, final process diagnostics, cancellation settlement, handle operations, checkpoint rules and shutdown. Split off a connection driver holding Session and Transport, progress, opening versus running phase, and the terminal reason with delivery state. Move the process-specific verdict lookup behind the driver interface. The generic client currently takes a concrete lock around ProcessFailure even for a scripted transport. Preserve the difference between a known broken writer, a session still draining replies, a terminal error waiting for last words and one already told. `Option<End>`, told, reported and idle_left currently encode these across start, end_with, ended, deliver, close and abort.

Keep one operation coordinator over that driver. It owns begin, settlement, admission, cleanup and delivery. Move positional file methods and RemoteFile ownership out of client.rs and types.rs into a file module. Put transfer options, plans and checkpoints beside their algorithms. Keep `shared_methods!` as the public façade. The two driver macros and the special close_file implementations currently enforce begin/deliver by convention. Give a call an explicit lifetime token whose completion delivers its entries and whose drop leaves them for settlement. Retain synchronous takeover of a close before the Tokio future is first polled. Named file wrappers in both drivers can share checkpoint positioning and error context while retaining their distinct blocking and Tokio adapters.

# What is kept of changes

## SFT-030 - Decoded replies and ended records have no budget in bytes

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Request count, retained bytes and lifetime are different budgets.** `MAX_OUTSTANDING` bounds protocol slots. A low-level session can hold that many decoded NAME or ATTRS replies, whose Vecs of structs can cost much more than their wire size. The listing budget is charged later by the high-level client only. `MOST_KEPT` bounds ended records at sweep time, with no charge for long paths, boxed attributes or full refusal messages. A clipped Display does not free those bytes. `Changes::take` clones entries before draining final ones. Budget decoded and retained bytes separately, account for structural expansion as the listing code already does, move final records out, and count any evictions in forgotten. Test small byte budgets with empty extended records, large messages and many small entries. These sets are count-bounded, not unlimited by themselves.

## SFT-031 - One call can keep more than the history may

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**One call can exceed the history limit by design.** `Changes::sweep` runs on begin and take. `a_running_call_keeps_all_of_its_own` explicitly retains twice the limit. `create_dir_all` can keep an entry per missing component, including refusals later excused by a successful probe. Ancestors share storage, but every prefix is sent and a deep chain has quadratic total path traffic. A large batch of dropped writable files can likewise accrue refusals until the next sweep. `sweep` repeatedly searches and removes from the middle, and calls `outcome()` merely to test Done, cloning refusal text during the search. Separate active tickets from completed history, retain compact summaries for the running call, bound recursive work explicitly and compact history in one pass using state predicates. Check deep paths, mixed successes and failures, cancellation and exact forgotten counts with small injected limits. Preserve every still-actionable ticket.

## SFT-032 - Dropped files queue their closes without a limit

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Dropped handles have no independent admission budget.** Each returned RemoteFile can later enqueue a cloned handle and path in `DroppedFiles`. Neither that Vec nor queued entries in `Changes` are limited by the number of requests currently on the wire. Tokio `close_file` even queues synchronously before its future is polled. Growth requires the application to accumulate files, and the server to keep granting opens. Give each opened file a session permit that survives through queued cleanup, and drain in bounded batches. Test many held files, simultaneous drops, never-polled closes, and shutdown with outstanding permits. Avoid dropping evidence merely because the queue is full.

## SFT-033 - The history of a created file grows with each session

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Exclusive creation history can grow across sessions.** `UploadCheckpoint::asked` retains every unresolved cell and every successful one. The cross-session test in `tests/suite/changes/publication.rs` requires an earlier answer to remain visible. Repeating the pattern with more live sessions and dropped futures has no fixed bound. Each clone copies the vector and `created()` scans it. Equality compares cell addresses, so two checkpoints with the same visible progress can compare unequal. Consider one shared monotonic creation witness for attempts in the same binding, with a new identity on reset and an explicit rule for clones made before a later attempt. Test late success, many unresolved attempts, clone timing, reset and equality. Do not erase pending evidence to impose a count cap.

## SFT-034 - The ledger of changes relies on calls in the right order

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Correctness of the change ledger depends on a calling convention.** Both dispatch macros must pair `begin` with `deliver` exactly once, except cancellation. `begin_close` is special, and `Changes::delivered` infers ownership from an ID watermark plus a dropped-file exception. The sweep depends on no live caller using the entries. A write can reopen a final entry only if `write_on` also rewinds `settled`. Missing IDs are silently ignored by `conclude`, `write_on` and `send_one`, and `Entry::conclude` ignores a duplicate OnceLock set. These are internal assumptions, not demonstrated missing answers. Make a call own its entries via a guard whose completion and drop have distinct transitions. Put queued, waiting and final transitions behind one checked API and return an internal fault for impossible transitions. Model-test cancellation at each suspension, out-of-order replies, a reopened write and file drops during unrelated work. The tests in `tests/suite/changes/closes.rs` give concrete schedules to preserve.

## SFT-035 - The size kept for a directory entry is computed away from the entry

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

`read_dir_inner` computes the retained cost of an entry by walking the internals of extended attributes. Move that calculation to the retained representation so a future owned field must participate. Preserve separate accounting for seen names including dots, retained entries, and retained bytes. The present byte limit excludes spare capacity and the temporary decoded batch.

## SFT-036 - The call to open is built twice

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

There is redundant live work in `Client::open`, which constructs a Call before branching and constructs it again in `open_changing` for mutating opens. Construct it once on the selected path. `Entry::operation` only forwards to Mutation for the atomic refusal path while ordinary refusal accesses the mutation directly. A common refusal builder removes the need for that forwarding method. Compiler dead-code checks can catch leftover private items after consolidation, but cannot establish that an exported API has no users.

# Local files

## SFT-037 - The table of paths in use keeps its largest size

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**The process-wide path registry pays for its high-water mark.** `local::gate::Gate::of` scans the shared HashMap on every lookup under GatesLock. Stale weak entries and path keys remain until another lookup, and retain does not shrink the allocation. Concurrent distinct paths can make registration expensive even for unrelated sessions. Reclaim entries by identity on last release or use amortized pruning with a shrink policy. Check that an old release cannot remove a new gate for the same key. The ranked map lock is released before filesystem work. The per-path Held token deliberately spans blocking open and write to order a cancelled step. Simply releasing it earlier would break that guarantee.

## SFT-038 - Work on local files goes on after its session

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Outstanding blocking work is not bounded by session lifetime.** Tokio download steps and upload opens use `spawn_blocking`. Queued download jobs carry a Work buffer and a Weak call token. They skip mutation after cancellation but remain queued until dispatched. Upload opens have no cancellation check once submitted. Repeated cancellations behind a busy pool can leave many jobs and already-started filesystem calls can hang. The gate orders steps, not admission. Acquire a bounded permit before submission, retain it in the job and check liveness before an upload open too. Extend the single-worker fixtures in `tests/suite/on_tokio/local_files.rs` to count queued and executed jobs across cancellations. There is no portable test or type that guarantees a filesystem call will finish.

## SFT-039 - A relative path means another file after a change of directory

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Relative transfer names still depend on process state.** `Place::new` deliberately binds the current directory at transfer time, independently of SSH preparation. Unix joins an unmodified relative name because normalizing `file/.` changes its meaning. Other hosts use `absolute`; gate lookup calls `absolute` again. Changing directory between a cancelled transfer and a later relative retry or `local_file_at_rest` can select another file and gate. The driver wraps errors with the original spelling, which can then be ambiguous. Offer a resolved local path or injected directory used for transfer, retry and rest, leaving the convenience call as the sole ambient boundary. Test two injected bases and preserve trailing-component behavior. Keep the existing Clippy restriction on ambient reads.

## SFT-040 - The order of writes is kept by path and not by file

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Gates identify path spellings, not files.** The Tokio driver explicitly excludes links and case variants from its guarantee. The same issue applies to multiple hard links and alternate directory spellings. A retry through an alias may proceed while the old write still runs. A blocking pass also intentionally waits without a session timer. Make reuse of the resolved transfer identity easy and document the same boundary on both drivers. Test same-key ordering and alias behavior on hosts supporting those aliases. A path-only lint cannot establish filesystem identity, especially before creation.

## SFT-041 - Being a regular file does not make the target ours

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Regular-file checks do not give ownership of the destination.** `open_regular` follows links with metadata and open, then checks the opened object. Unix requests NONBLOCK for FIFO replacement. Other platforms have no equivalent precaution here. Metadata and open are separate, so a path can change between them, and a regular target reached through a link passes both checks. `open_target` can shorten that target. Newly created files use host permissions and inherited ACLs. These choices are significant for a shared directory. Offer explicit replace versus create-new behavior and a directory-relative, link-policy-aware opener for callers needing confinement. Refuse unsupported guarantees. Test pre-existing links, replacement between checks via an injected opener, creation permissions and unsupported hosts. `RemoteName::as_local` only filters spelling. It cannot certify uniqueness, length limits, access rights or containment. I found no production writes to tool caches, build output or ignored scratch areas. Local writes belong at the caller's authorized target and remote staging in the destination directory.

## SFT-042 - Names on the server are compared byte by byte

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Atomic names assume remote byte equality describes file identity.** `RemotePath::temporary` rejects an exact target collision. Case folding or other server name equivalence can make two different byte strings denote the same absent destination. In that case exclusive creation can make the final name visible before publication. Component-length limits can also refuse the generated name where the requested name fits. Document remote name assumptions beside the existing rename and temporary-file ownership caveats. Keep the random width and spelling in one formatter, derive the hex width from the byte count and test with fixed entropy and a case-folding simulated namespace. No generic local comparison can prove distinctness on every remote filesystem.

## SFT-043 - Equal times are weak evidence that a file did not change

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**Timestamp equality is limited evidence.** `Times` and download comparison use whole Unix seconds and optional size. Same-size edits within one timestamp tick can pass and a server that omits the initial size can switch the default download to EOF mode with no final comparison. The checkpoint docs already warn about the former. The README's statement about detecting changes omits these conditions. Describe the actual comparison matrix and expose which evidence was available. Test absent fields appearing and disappearing, same-second equality and changes between checkpoints. A test cannot prove file identity from these fields. Separately `local::open_tests::a_file_is_cut_only_if_it_is_too_long` relies on a writable, exactly round-trippable timestamp and truncation changing it. Test the decision through a recorded set-length action and leave timestamp behavior to a host capability test.

## SFT-044 - An error of a local file names the wrong step

*Hygiene hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/`.*

**The local-file operation named in an error can be misleading.** A download opens, seeks and cuts the destination inside the first write or flush. The outer local operation is WriteSink or FlushSink even on an open error, so the same bad destination gets a different operation for an empty file. Preserve a typed OpenTarget, Seek or Resize stage through the deferred sink. Test the same missing parent and short local checkpoint for empty and nonempty transfers.

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

The local file adapters in both drivers add a path after the operation using `with_local_path`. `Local` and `LocalFile` repeat operation and source in display, cause and I/O conversion. Carry one local failure with an origin of caller stream or named file, captured where the adapter is built. Preserve `WholeLine`, `ForeignText`, redacted debug and the separation between display and source tested in `src/error/tests.rs`.

## SFT-045 - Local file work and the policy of transfers are mixed

*Design hunt, `sftp-protocol`; paths relative to `crates/straumr-sftp/src/`, those of tests to `crates/straumr-sftp/`.*

`local.rs` already shares the regular-file checks, positioning and conditional truncation. Keep both metadata checks. They concern different objects in time. Separate the gate registry and Tokio work scheduler from those operations. Model TokioFile as Idle, Running or Failed instead of two options with a prose fallback. Preserve lazy open on first write or flush, cancellation before a worker starts, and gate acquisition on the worker. The gate is keyed by absolute path spelling and orders outstanding steps. It does not identify aliases of a file or serialize entire transfers.

# Starting ssh

## SFT-046 - The program can start after its time is over, and blocks the executor

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**The program can start after its budget is spent.** Both drivers' `begin` start the clock before `config.command`. Filesystem checks, environment capture, reaper acquisition and, for blocking, worker startup intervene before spawn. Neither `from_process` checks the deadline at that point. An already late launch can still run a command and only discover expiry in the handshake. Tokio also does all the synchronous filesystem and spawn work in the polling thread. A slow mount or launcher can hold up unrelated timers there. The warning on `SessionOptions::connect_timeout` covers uninterruptible spawn, but a late start can be avoided. Give a single launch owner the cutoff, check before starting, and move blocking preparation and launch off the executor with bounded admission and an owned child guard even if the future disappears. Test with a preparation hook advancing HandClock and a counting launcher, plus cancellation during launch.

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

The Tokio connection path does synchronous path metadata, file opening, environment capture and process spawn in a poll. The deadline is measured before that work but cannot interrupt it. Validated reconnect avoids repeated preparation. For the general async entry point, isolate potentially blocking preparation and spawn in an owned job with the child guard already in place before handing the result back. Account for cancellation before spawn and after spawn, keep the original deadline and runtime handle, and avoid a detached child if the receiver disappears.

## SFT-047 - When paths and environment are read depends on the entry point

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Two entry points choose when configuration becomes real.** `connect_with` in each driver re-resolves paths, environment and executable on every attempt. `connect_validated` reuses a snapshot. The latter still leaves relative PATH entries for subprocesses, raw option paths, child working directory, user SSH files and the contents of named files live. `base_directory` explicitly excludes relative PATH entries and the child. A service can validate once and get different helper behavior after a directory change. Make a prepared launch the ordinary driver input, separate the convenience that snapshots now, and offer a pinned child directory and explicit search base. Test both in isolated processes with different working directories, including empty and absent PATH. A type can enforce which inputs were captured. It cannot freeze files that SSH reopens.

## SFT-048 - The environment follows two rules

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Environment precedence has two implementations.** In `ssh.rs`, `variable` reverse-searches with ASCII case folding on Windows for PATH and isolated inheritance. Nonisolated inheritance passes all duplicates to `Command::envs` and delegates key identity and replacement to the platform. The documented last-value rule is tested for PATH in isolated mode, with no equivalent assertion for the full environment. Explicit entries are validated, the ambient snapshot bypasses the same validation. `inherit_env` is validated even where it does nothing, and names such as SSH_ASKPASS can be requested only to be overwritten during render. Normalize once into an environment with a single lookup and iteration policy, mark reserved names there and check duplicated, empty, absent, case-variant and overridden entries against the actual child environment in both modes. Keep the crate Clippy bans and include the UTF-8 environment getters as well as the OS-string ones.

## SFT-049 - A program that is not found gives no reason

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Executable lookup loses the reason for absence.** `Paths::resolve_program` discards every relative resolution and executable error in PATH, including failure to obtain the current directory. An unusable default /usr/bin/ssh also silently switches to PATH. `printenv_program` tries only /usr/bin/printenv and /bin/printenv, merging missing, inaccessible and unusable into NoBuiltInAskpass. The explicit program and askpass settings are useful escape hatches. On Unix `executable` rejects only ACCESS from accessat, accepting all other errors after the mode-bit check. Several targets skip the effective access check entirely. Windows checks regular files and appends .exe only on bare searches. A candidate can therefore fail later at spawn or helper invocation. Give lookup a platform policy with injectable candidate roots and access results. Keep a redacted candidate index, stage and cause on exhaustion, distinguish unsupported checks from actual errors, and test fallback, unsupported, permission and unexpected errors separately. Do not dump PATH or candidate names.

## SFT-050 - The file for host keys is checked in one mode only

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Known-hosts preparation changes with the recording policy.** Strict opens and checks an explicit file. AcceptNew only resolves and quotes it, even for an existing directory or a missing parent. Such a setting can pass validation without a usable recording destination. With no explicit file the caller delegates writes to SSH's user configuration, normally the account's ~/.ssh/known_hosts. `UpdateHostKeys=no` does not remove the first-use recording requested by AcceptNew. Have a separate recording destination type with an explicit choice of caller-owned path or SSH-managed store, check existing files and parent type at preparation, and distinguish observed recording from permission to record. Test directories, absent files and failed persistence using scratch-owned paths. No precheck guarantees a later write. I found no production scratch writes into the checkout, build output or caches.

## SFT-051 - The README promises more of validation than it can do

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Validation has an unavoidable external boundary and an avoidable documentation conflict.** The README says invalid settings fail before spawn. `SshConfig::option` admits unknown names and arbitrary single-line values, `user` documents an installed-version-dependent backslash refusal, and custom askpass skips `Secret::checked` because that secret is unused. The validator explains why it cannot innocently run ssh -G on arbitrary configuration. Separate typed supported options from explicit unchecked OpenSSH arguments, represent helper authentication without requiring a placeholder secret, and describe exactly what validation guarantees. Test a mistyped raw option and both authentication sources. Only an explicit opt-in check against the selected peer can establish that peer's parser behavior.

## SFT-052 - Names of ssh's options are spelled in several places

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**The SSH vocabulary is split.** ConnectTimeout and LogVerbose are reserved in `template` and independently formatted later. PermitRemoteOpen, StdinNull and LogVerbose have command spellings, lowercase matches in `Login::read_line`, and version facts in `RejectedOption::required_version`. The config-only condition for StdinNull is repeated. NumberOfPasswordPrompts is set to one in two branches. `SshCommand::into_command` omits marks while `launch` adds them, so submitting the extracted command through from_command loses the built-in login classifier. Use option descriptors for emission, reservation, hint recognition, applicability and minimum release, and a distinct raw-command escape. Test each emitted option against its own rejection and both config modes. Keep independent recorded SSH lines and version fixtures as external oracles. As docs/lints.md observes, a blanket ban on version literals would also catch legitimate history in login.rs.

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

`SshConfig::template` emits PermitRemoteOpen always and StdinNull when reading configuration. `SshCommand::launch/render` emits LogVerbose for a managed launch, including the value none when marks are disabled. `Login::read_line` independently spells these three names and reconstructs the StdinNull condition from `reads_config`. `RejectedOption::required_version` maps the same identities to version strings. They agree for managed launches. The tests in `src/login.rs` repeat the three name/version pairs. The two late-bound names ConnectTimeout and LogVerbose are also manually reserved in `template` and spelled again at emission. The ordinary `set` closure already derives reservations from emission, which is a good property to extend.

Give the known options one typed identity with spelling, multiplicity, and optional version hint. Build an ordered plan of actual emissions, including slots filled at launch. Derive the reserved set and recognized hints from it. Keep unknown caller options open, ordered and indexed. Preserve the difference between a raw `into_command` and a managed launch. A hint remains a hint even if its spelling matches. It never proves a login refusal.

## SFT-053 - Hosts and prompts are parsed twice

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Host and prompt prediction duplicate parsing at a real boundary.** `check_host` and `asked_host` split IPv6 scopes and parse addresses separately. The latter also approximates SSH's first option, case, alias, canonicalization and numeric-address rules. Its own comment identifies an AddressFamily case it cannot predict. An unexpected prompt makes an otherwise valid built-in login fail. Parse the supplied host into a typed value once, distinguish literal aliases and uncertain substitutions, and require a helper for uncertainty. The external prompt rules must still be mirrored. Extend the installed-SSH prompt tests to cover address families, scoped addresses and option precedence across supported releases. No Rust lint proves agreement with a different executable.

## SFT-054 - The built-in helper answers more questions than it says

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**The helper's lookup contract is narrower than its documentation.** Built-in askpass uses printenv with the entire child environment as its lookup table. The statement that no other question is answered assumes that no other prompt names an inherited variable. For short key paths the old and current prompts are identical and the same secret is assigned twice. A custom helper receives no configured secret, as documented. Prefer a helper with explicit expected questions and a dedicated credential channel. At minimum deduplicate prompt keys and test unrelated inherited names and repeated prompts. The installed helper and caller-supplied commands remain trust boundaries.

## SFT-055 - The shortened prompt has a loop that never runs

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**The old prompt cut has dead work.** The only call to `cut` follows an error return for a non-boundary at precisely the same offset. Its loop cannot decrement. Use one checked prefix for the legacy form and add the full form only when different. Retain the legacy form itself pending evidence that supported peers no longer ask it. Boundary tests with a multibyte character and short, exact and long paths enforce this.

## SFT-056 - One driver keeps the command and its secrets during the login

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Credential lifetime differs by driver.** Rendering copies a wiped Secret into a normal Command environment. Tokio's `Child::spawn` drops the command immediately after taking ownership. Blocking `from_process` keeps the command through `Self::start`, replacing only an external stderr handle. This retains credentials, full inherited variables and any caller-owned command captures during the handshake. Validated templates also retain the selected environment across reconnects by design. Consume the command in one shared spawn function, release it after arming cleanup and before waiting, and test release with a drop witness while the opening is stalled. This shortens retention without promising to wipe OS or Command copies. Keep raw Command out of Debug logging.

## SFT-057 - A start is many loose values, and both drivers put it together

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**The drivers independently assemble the same launch.** Both repeat the four constructors, deadline calculation, stderr selection, missing-pipe errors, session assignment, collector setup, failure merging and retirement. `SshCommand::render` pipes stdio, then `prepare_process` pipes it again. Tokio creates a separate Windows pipe. Use one launch value containing the command, provenance, stderr destination, clock and cutoff, returning a guarded child and typed handles. Keep platform-specific registration in the adapters. Test the same fault table before and after spawn against both drivers, including external file release and absence of duplicate stop events.

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

`SshLaunch` always carries Some login when produced. Both drivers dismantle it, then pass a command, optional file, optional login and default-program bool to `from_process`. Custom commands manufacture None and false. Use `Launch::Ssh { program_origin, command, marking_plan }` and `Launch::Custom { command, stderr }`, with capture or redirect explicit. Bind the plan to the child's actual ID at spawn. Both production drivers have a PID and call `started(Some(...))`. A public NoPid state currently doubles as the internal interval before startup. Separate the unbound plan from a running reader. If a backend can genuinely lack a PID, model that at binding.

Keep startup's time origin and launch selection together in a common connection plan. Both `begin` functions choose an override or backend default and compute the connect deadline. Both sets of public constructors choose validation, managed login, raw capture or redirection and pass the options separately. Let the backend supply its default clock and registration strategy. Preserve the synchronous admission of `close_file` before its Tokio future is polled. A macro that makes every method uniformly async would change cancellation behavior.

## SFT-058 - Authentication needs a dummy secret, and is worked out several times

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

`Auth::Password(Secret)` requires a separate user, even when an external helper supplies the answer. `Auth::Key` with an external helper needs a present passphrase to switch prompting on. The helper ignores the secret. The test `custom_askpass_checks_the_helper_without_predicting_the_prompt` literally supplies an unused value. An external helper alone with no secret selects the null device and BatchMode. Model password with its user and an answer source, and key with an optional answer source. Give the source built-in and external executable cases. External should require no dummy credential. Derive BatchMode, helper path, and any environment entries from this choice.

Replace `askpass_program`'s parallel secret, asker, mutable prompts and isolation arguments with a checked authentication plan. Today `template` selects a method, `askpass_program` matches Auth again to recover the secret setting and prompt origin, and `template` checks the helper option again to decide whether to store answers. A built-in answer should carry a checked one-line secret and one password prompt or the key prompt forms. The current `Option<(Vec<String>, Secret)>` permits an empty prompt set. Put the byte limit and UTF-8 boundary check for the shortened key prompt in one constructor. For short paths the two current prompts are identical and set the same variable twice.

## SFT-059 - Checked and unchecked settings have the same types

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

Keep the builder permissive if useful, but grant checked host, user, nonzero port, environment identifier, option name and option value at preparation. Separate a host suitable for argv from a predictable prompt host. `check_host` and `asked_host` ask different questions. Preserve the latter's refusal to guess. A resolved path, readable regular file, executable, and quoted SSH option word prove different things. `ResolvedProgram` is a start. Carry the checked path through key prompting and quoting without treating a quoted string as a filesystem path. File checks establish properties at preparation time only.

`Variables` and extra SSH options are both lists of pairs but have different lookup rules. Encapsulate last-wins environment lookup with platform case rules. Keep first-wins prompt options, repeatable IdentityFile and raw unknown options in an ordered option collection. Preserve original indices for `Setting` and `RequiredBy`. A plain map would lose information.

## SFT-060 - Preparation, authentication and options share one file

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

Split `ssh.rs` into the public configuration, local resolution and environment snapshot, ordered option plan, and authentication/prompt preparation. Keep validation as the point where relative paths and environment are captured. Keep the precise session deadline separate from the rounded seconds rendered for SSH. Move the shared vocabulary for marked places and known option hints alongside the launch plan. Today `ssh` constructs `login::Login` and `login` imports `ssh::RejectedOption`. The interpreter should consume a plan and bytes without knowing the builder.

# Logins and the process

## SFT-061 - The state of a login has values that cannot occur

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**The login lifecycle admits impossible public states.** `SshCommand::launch` always sets Some(Login). Only custom commands have none. Both drivers always call started(Some(pid)) before collection. `LoginMarks::NoPid` is a construction state exposed as a runtime diagnosis. The process unit test that observes it skips started. No production caller passes None. Bind the PID when constructing a running classifier, carry optionality only for custom commands, and make reading before binding impossible. Test Disabled, Unseen and Seen through real driver entry points. Older SSH without a printed PID still has a local child ID and yields Unseen.

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

`Login::new(new_keys, marking, reads_config)` is three swappable booleans. `pid`, `marks` and the flags can disagree. Use a marking mode disabled for a reason or enabled with a bound PID and selected places. Derive public evidence from it. Replace `Said.function: &'static str` with the parsed place. Keep unmarked text, marked debug, marked message and cut success distinguishable. Replace `first_id`'s three string slices with named fields.

## SFT-062 - Which marked lines matter is decided twice

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

`login::PLACES` already feeds both `log_verbose` and `Said::parse`. Those two uses are one source. The remaining duplication is the selection and meaning of the places. `log_verbose` omits CHECK unless new keys are allowed, `Login::new` independently arms the corresponding notice, and `Said::parse` recognizes the entire table regardless of selection. Under Strict a matching CHECK can therefore count toward Seen and lose its prefix even though no CHECK was requested. `Notice::Unasked` prevents an acceptance event. This is a difference in recognition and subscription, with no evidence of a changed host-key decision.

Use a closed `Place` with one row per file, function and subscription condition. Produce both the option and the set the reader expects from that selection. Decide explicitly whether an unrequested known place should count as evidence. Exhaustively dispatch on `Place` in the login interpreter. Today LOGIN and WEAK are handled in `read_line`, the others in `judge`, whose wildcard silently absorbs a newly listed place. Keep the separate truncated-success rule conservative. Suppressing a later verdict and establishing a refusal require different evidence.

## SFT-063 - Reading a login depends on the English of ssh

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**The session diagnostics depend on English source marks.** PLACES is already shared by emission and parsing. The parser still depends on literal sentences, punctuation, source filenames, PID and truncation. Unix requires the exact filename, Windows accepts any nonempty whitespace-free file token. A percent in the executable disables marks, a long prefix can lose the PID, and a line without newline is shown but never judged. `LoginMarks::Unseen` merges many of these outcomes. Keep generic Connect for uncertain evidence. Record non-sensitive reasons where known, test captured cross-platform lines with arbitrary chunking, and distinguish live peer tests from fixtures. No static check can guarantee upstream wording or attribute every shared-stderr line.

## SFT-064 - The end of the process and the end of its messages are different things

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Process completion and diagnostic completion are different.** The two close paths ask only `has_ended`, which includes wait errors, then Client::close aborts collection. A nonzero exit or signal after all answers can disappear without a structured exit event. Unread final stderr and notices may be lost. `poll_failure` instead asks `is_complete` and silently discards whether time ran out. A caller cannot distinguish complete silence, an unfinished stream and a truncated long line discarded by Tail. Preserve the successful-close policy for confirmed requests, carry separate exit and collection outcomes including cutoff and truncation, and expose a bounded event for unusual exits. Test a complete final answer followed by nonzero exit, a delayed collector and an inherited stderr handle. Never wait indefinitely for descendants.

## SFT-065 - A fallback for watching the process gives no reason

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Fallback is silent and incompletely injectable.** `end_of` collapses Linux version, sandbox refusal and descriptor exhaustion to None. Tokio also ignores fcntl, registration, readiness and signal registration failures. Blocking `ProcessEnd::wait` drops non-interruption poll errors. The result is extra polling with no indication why. Unix Tokio fallback also requests a process-wide child signal facility. The Linux unit tests explicitly require pidfd support even where production would fall back. Return a reason-bearing backend choice, count fallback by reason without logging every retry, and inject unsupported, exhausted and failed registration cases. Keep a real descriptor test in a host lane with that prerequisite recorded in docs/test-environment.md.

## SFT-066 - To stop collecting is a request and not an end

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Stopping collection is a request, not a join.** Both drivers snapshot last_words and retire in separate critical sections. `closed` excludes subsequent text but record_read can still change read_error and ended. `retired` stops observe only. A read already underway can still report after the returned Failure was frozen. Tokio requests collector abort in both Pipes::stop and Process::drop. Encode running, frozen and retired transitions in one owner, freeze verdict and failure together, define how late events are marked, and test with a collector held across snapshot and stop. Keep observer calls outside locks.

## SFT-067 - A worker that is lost looks like a timeout

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Worker disappearance can masquerade as a timeout.** Blocking `spawn` discards the ThreadHandle and `give` drops send errors. A panic in a supplied Read, Write, flush or writer destructor can skip the state update and notification. A failed interrupt can leave calls blocked. Tokio keeps handles for abort but never inspects task results. Add an exit guard that publishes unexpected worker loss and wakes the waiter even during unwind, distinguish normal cancellation, and return failed handoffs. Test with panicking reader, writer and destructor fixtures and a closed worker channel. Do not wait on a potentially stuck worker in Drop.

## SFT-068 - One delay between looks serves several purposes

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**One backoff serves different purposes.** REAP_BACKOFF_* drives live child observation and both Windows stderr adapters. Blocking waits in real time, Tokio on runtime time, independent of the injected session clock. A paused runtime can delay stderr or exit detection until the session budget expires. Windows blocking also wakes on unrelated Shared changes. The post-kill reaper in straumr-diagnostics has a separate 1 ms to 1 s schedule for a different lifetime. Keep that distinction. Name the two live uses, provide a shared retry transition with an injectable wait source, and test reset, saturation and interruption in both adapters. The paused Tokio stderr test hardcodes timing bands around 15 ms and 1 ms. The family test parses the source spelling of REAP_BACKOFF_MAX with include_str! to relate it to HEIR_PAUSE. Replace that textual dependency with a behavioral handshake or a crate-local bound test. Document which waits actually use timers. SessionOptions currently describes polling on every platform even though Linux normally waits on a descriptor.

## SFT-069 - The stderr of a caller has no limit

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**External stderr is an explicit unbounded output channel.** Both from_command_with_stderr methods let the child write raw bytes directly to a supplied file, without a quota, rotation, write error reporting or a stop guarantee for descendants. A pipe without a reader stalls the child. Keep that choice explicit and caller-owned, offer a bounded collected sink with a separate sink failure event, and test full and closed sinks and surviving writers. The file belongs in the application's log area or a test's Scratch. The library cannot enforce retention on an inherited handle.

## SFT-070 - A pipe of Windows relies on having one reader

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**One Windows pipe invariant exists only in the wiring.** `windows_pipe::ProcessStderr(pub(crate) File)` depends on a pipe with one reader between PeekNamedPipe and read. Either driver can construct it from an arbitrary File. An additional reader could consume the bytes in between and block the supposedly polling adapter. Hide the field and accept only the owned child stderr or a privately created pipe pair. Cover empty, broken, partial and stopped pipes on Windows. A type can constrain in-crate construction, not external handle duplication.

## SFT-071 - The writer of a pipe is a set of flags

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

Blocking `State` spreads writer lifetime across `output_stopped`, `write_failed`, `finish`, `writer_gone`, `writing` and `stop`. Failure is published before drop and can coexist with a still-live writer. Preserve that fact. Separate output admission (accepting, draining, stopped), the in-flight write claim, the recorded failure, and worker lifetime. Move `end_is_told` to the exit watch. It says whether a watcher is responsible for the next notification. It says nothing about actual exit.

Tokio `write: Option<_>`, `unflushed` and `finished` stand for writable clean or dirty, shutting down, shut down, failed and aborted. A failed write after an earlier short write can leave `unflushed` true with no writer. Nothing can flush it. A writer enum should own the stream only in the states that can use it. Preserve the ability to repoll a pending shutdown.

## SFT-072 - Bytes that were queued, offered and sent are one count

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

Distinguish accepted bytes, an in-flight upper bound, and bytes handed to a queue. Blocking `hand_over` advances `Session::consume_output` on enqueue, `is_mute` retracts to completed writes and `stop_output` retracts to completed plus claimed bytes. Tokio consumes on an actual successful write. This is a genuine implementation difference. Give the blocking writer a method returning a typed snapshot of confirmed and possible byte positions. Have the session accept the appropriate bound explicitly. Idle progress uses confirmed bytes. Uncertain mutation outcomes need the possible bound. `Client::account` also keeps message count and accepted byte count in a bare pair of u64s. Name both.

## SFT-073 - The outcome of a process is a set of options

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

`ProcessFailure` exists through successful sessions too. Replace `exit` plus `wait_error` with an observation enum pending, exited with status, or wait failed. Keep retirement separate from the last observation. Replace `retire() -> bool` with a named disposition, relinquish because already gone or transfer to reaper. Both stops currently interpret true by dropping or forgetting the child. The proof should travel with that decision.

Give stderr an independent state redirected, collecting, EOF or failed. Separate it from freezing the caller's snapshot. Today `ended` means stderr ended while `has_ended()` means the process observation finished. `closed` suppresses further text and verdict changes, but `record_read` can still change read error and EOF state. That distinction belongs in the type. Return a frozen record containing the verdict with the message.

Public `Failure` offers independent optional exit code and signal, and empty text for redirected, silent, incomplete and fully clipped stderr. Use an optional termination enum and a capture summary. Preserve whether observation stopped at the budget, whether a line was cut and whether the stream ended. A caller cannot currently distinguish a silent completed child from an unfinished collection by message alone. Keep the earliest I/O failure and separate cleanup failure. A later wait failure can otherwise disappear from the public view when earlier I/O wins.

## SFT-074 - Failures of the setup say neither the stage nor the pipe

*Hygiene hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

**Pipe setup and observation lose different context.** `pipes_error` maps wake-pipe creation, nonblocking setup, missing handles and individual Tokio conversions to the same Pipes variant. `Failure::cause` gives the first I/O cause priority over cleanup, so WithCauses cannot explain both even when Display names both operations. The secondary source is available in the field. Add setup stage and stream enums, and a structured secondary-cause accessor or deliberate detailed formatter. Test distinguishable equal-kind errors on two stages and a combined I/O and cleanup failure. Keep the normal error chain single and avoid repeated text.

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

`Error::WorkerSpawn` uses arbitrary static names, including the separate reaper literal. Give it a worker role and derive the existing thread names, including the stderr name used by instrumentation. `Error::Pipes` conflates missing handles, wake-pipe creation, nonblocking setup and Tokio stream registration. Both drivers manufacture Other errors with prose for missing pipes. Unix `ChildPipe::call` also turns terminal readiness followed by WouldBlock into prose. `transport::checked_read/checked_write` describe impossible counts only in strings. Give setup errors a stage and stream, and contract failures a typed cause with offered and returned counts. Keep OS errors as sources. The current tests for over-reported counts and a failed Tokio registration can assert the precise reason.

## SFT-075 - Which operations break the connection is listed twice

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

`src/error.rs::PipeFailure::untold` selects ReadOutput, WriteInput, FlushInput and ShutdownInput for `straumr_time::over`. `straumr-diagnostics/src/lib.rs` selects exactly those four in the level of `Event::SftpPipeFailed` for Debug. The remaining ReadStderr and Wait keep the original error and get Warn. Both lists agree. Both accept a new operation through a fallback. `src/error/tests.rs` enumerates six cases and `straumr-diagnostics/tests/log.rs` samples four. Neither makes a new variant demand a choice.

Give `SftpPipeOp` in `straumr-diagnostics/src/sftp.rs` an exhaustive classification method in its defining crate, where the non-exhaustive enum can be matched completely. Derive normalization and level separately from that classification. Keep `PipeFailure::report` recovering the original kind for the event. The reported OS kind and the retry semantics for callers serve different purposes.

## SFT-076 - A timeout can be a deadline with a duration

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

`Error::TimedOut` permits a deadline with a duration and an idle or connect limit without one. Use `Expired::Connect(SessionTimeout) | Idle(SessionTimeout) | Deadline` and project the diagnostic timeout from it. `Client::end_with`, `opening_error` and `timed_out` currently assemble the fields at different stages. The conversion of an opening deadline to Connect is deliberate. Make the active phase explicit instead of using absence of idle time to recognize opening during abort.

## SFT-077 - A flag decides whether the end of a session was told

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

`Fault.ended` controls whether `deliver` consumes the session's one terminal report. A boolean beside an arbitrary error permits a repeated or call-local error to consume it. Name the distinction between call failure and delivery of a pending end. Keep it through `within` and the manually reconstructed `Unsettled` in close. Avoid deriving it from the error variant alone.

## SFT-078 - No one owns the child process

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

Build one process owner around spawn, extraction of handles, bound evidence, observation, freezing, retirement and the existing diagnostics reaper. Have both drivers acquire a guarded child before any fallible registration. Tokio already does this in `child::Child::spawn`. Blocking installs the child in `Pipes` before adapting the pipes. Preserve blocking's worker reservation before spawn and the rule that a failed setup never strands a child. Have the owner release the spent Command immediately. Tokio drops it explicitly. Blocking resets redirected stderr but retains the command, including its rendered environment, across the call to `Self::start` until the function returns.

Keep the lock ordering in `src/locks.rs`. Child access may be nested under Known. Pipes and Known must stay separate. Emit diagnostics, wake tasks, and drop foreign callbacks outside the locks. Preserve the existing `observe` serialization, `is_gone` proof and reaper. Abstract only the notification mechanism behind the process owner. The Linux writer waiting on a pidfd and wake pipe, Tokio AsyncFd and signal fallback, and Windows polling have genuinely different scheduling needs.

Move the process evidence handed to `Client::start` into the transport's terminal snapshot. Today the blocking driver passes a second Arc separately, Tokio reconstructs one from the process, and `Client::opening_error` relocks it after `last_words`. The freeze flag and `the_verdict_is_that_of_the_last_words` keep this consistent today. A frozen outcome would make a mismatched or missing second handle impossible. Keep the client's independent SFTP readiness check. Only the session knows whether the server has already spoken SFTP. The login parser knows whether a marked login success closed its own evidence window.

## SFT-079 - The drivers hold the mechanics of each system

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

Extract blocking worker coordination, Unix interruptible pipes and exit watching from `driver/blocking.rs`. The file currently also owns the public facade, single-poll executor, clock setup, process startup, transfer adapters and fault injection. Tokio already separates child and stderr tasks. Move `windows_pipe.rs` beside shared process I/O. Let its readiness adapter own the distinction between data, empty-for-now and EOF. Blocking `Shared::collect` and Tokio `stderr::Polled::poll_read` both use WouldBlock to advance the same reaping backoff. They differ on Interrupted. Blocking retries inside `attempt` without resetting the backoff, Tokio resets it before `collect` retries. Give stderr polling its own shared transition and let the backends supply the wait. The same numeric backoff for child exit and empty stderr can remain a tuning choice.

## SFT-080 - Errors are far from the facts that they report

*Design hunt, `sftp-drivers`; paths relative to `crates/straumr-sftp/`.*

Move `Op` and protocol violations beside protocol operation and reply rules, settings faults beside preparation, and process outcomes beside observation. Keep a single public error surface with explicit projections. `Error::session` and `std::error::Error::source` independently enumerate the same failure-carrying cases and recursive wrappers, both with fallbacks. A shared exhaustive view of the payload would force a new wrapper to declare its cause and session behavior. Give status forwarding and I/O retry semantics separate policies. Do not blindly recurse through every wrapper.
