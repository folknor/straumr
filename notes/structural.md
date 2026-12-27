# Structural findings from the design hunt

Shape and placement: moves, splits and rewrites, each with the payoff a hunter
claimed for it. These are hunter readings and may be wrong.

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

Paths are relative to the crate's `src/` unless they name the crate.

---

## TLS

## STR-904 - A sound certificate is called malformed for a policy qualifier that is not known

`parse_certificate_policies` in `straumr-tls/src/x509/cert/parse.rs` gives `Error::Malformed` if the `certificatePolicies`
extension is critical and has a qualifier other than the two of RFC 5280, a practice statement and a notice.
Refusing is right: section 4.2.1.4 asks it of whoever cannot interpret a critical extension with its qualifiers. But the
certificate can be sound, and whoever looks into the refused peer is sent after a fault that is not there. The error is also given at
once, so it hides a real fault later in the extension. For names of unknown forms in a critical
`subjectAltName` there is `Error::UnsupportedName`, which comes only once the rest of that extension is found in order
(`walk_general_names`). It takes an authority that marks the policies critical and uses a qualifier of its own. Move: the
same order here, with an error that says that this crate reads no further. No variant of `x509::Error` fits:
`UnsupportedName` is about names and `LimitExceeded` about counts. Another shape to weigh, not argued out: the parser
only notes such a qualifier, and `CaRole::check_critical_extensions` refuses the certificate with
`UnsupportedCritical`, as it does for any critical extension that is not known. That needs no new error and hides no
fault elsewhere in the certificate, but `Certificate::parse_der` would then accept it, so every reader of
decoded certificates has to be gone through first. From reading, not run.

Bench: N/A

## STR-914 - An extra root that the system cannot read fails handshakes and not the constructor

`SystemTrust::with_extra_roots` reads a root with this crate's parser only. On Windows, `check` in
`straumr-tls/src/system/windows.rs` adds every extra root to a store on each handshake, and one that CryptoAPI calls
malformed is a `PlatformError`, so no server can be reached, those that Windows trusts by itself included. On macOS
`extra_certificate` (`macos.rs`) does the same for the roots that can matter to the server. It fails closed. It takes a
certificate on which the two parsers disagree, and none is known. Move: have the system read each root once in the
constructor, and report it as an `ExtraRootError`. From reading, not run.

Bench: NONE - needs Windows and macOS, and a root on which the two parsers disagree.

## Channels, locks and wakes

## STR-795 - Require the event-listener that wakes outside its lock, once there is one

`event-listener`, under async-channel and async-lock, calls `wake()` with the `std::sync::Mutex`
of its list locked (`with_inner` around `notify` in its `intrusive.rs`, 5.4.2), and `register`
drops a replaced waker there. An executor that polls right inside `wake` locks up even if the
poll gets its message, since dropping the listener takes that lock. A waker that panics there
also leaves the count of notified listeners wrong, but not one that is wrapped by `quietly` or `QuietWaker` of
`straumr_base::panics`. A payload of such a panic that owns a listener of the same event locks up all the same as
it is dropped. Tasks of a caller wait on such an event in: straumr-http, for the gate of a dial
(`client/pool.rs`), wrapped; straumr-server, for a synchronous handler under `App::call` and for
`Reply::into_reader` (`web/sync.rs`), and for the `Body` of a request that was moved to another
executor (`web/body.rs`, `web/blocking.rs`); straumr-proxy, for logins and shared lookups (`logins.rs`,
`work.rs`). Tokio's scheduler and `block_on` never poll inside `wake`, so it takes another
executor, such as one inside an entered Tokio runtime. Locks and channels of our own are not
worth it for that. It is reported there (smol-rs/event-listener issue 168), with a fix in pull
request 172 that was not merged in December 2026. Once a release has it: check that it finishes
its list before any wake, also where a listener that is dropped passes its notification on, and
require that version in the manifests of straumr-http, straumr-server and straumr-proxy, for
`Cargo.lock` binds nobody else. From reading.

Bench: PARTLY - `brokkr bench server-reply --driver tokio,tokio-multi --handler sync` (server_cpu_us_per_request) for synchronous handlers: what a new version costs. The lock-up needs an executor that polls inside `wake`, which no bench has.

## STR-800 - The wake for the async-io reactor on Windows can go one day

`crates/straumr-http/src/socket/reactor.rs` follows every pending wait with a timer,
because `polling` 3.12.0 can miss that a socket is waited for (smol-rs/polling issue
271, with a fix in pull request 272 that was not merged in December 2026). Once a
release has the fix: require that version in the manifest of straumr-http, for
`Cargo.lock` binds nobody else, then remove `Rearm`. `AsyncIoStream` and
`tests/reactor.rs` can stay. An update of async-io or polling before that needs a look
at whether a new timer still notifies the reactor.

Bench: NONE - needs Windows; http-callers with TCP there would show it.
