//! Process-wide diagnostics for straumr. Enable `observer` and install a
//! callback to receive events on the emitting thread. The `log` feature
//! forwards the same events to the application's logger. With neither
//! feature, dispatch compiles away.
//!
//! What happens while straumr-proxy looks up a route comes a little later, on the thread
//! that did the lookup, once its result is there. A logger can then use the same resolver.
//!
//! Events can include numeric protocol codes. They carry no peer-provided
//! text, credentials, URLs, paths, message bodies, or raw errors. The one file
//! they name is a source file of straumr's own, in [`Event::HttpInvariant`].
//!
//! What the crates here share about errors is in `straumr-base`.
#![forbid(unsafe_code)]

mod gather;
#[doc(hidden)]
pub mod process;
mod subject;
mod thread;
mod tls;
#[doc(hidden)]
pub use gather::{carry, gather};
pub use subject::EventSubject;
#[doc(hidden)]
pub use thread::{NamedThread, ThreadHandle};
pub use tls::{
    CertificateFault, TlsCause, TlsFailure, TlsFailureClass, TlsFailureLimit, TlsHandshake,
    TlsMismatch,
};

/// Whether this build includes event dispatch, for drivers that defer reports.
#[doc(hidden)]
pub const REPORTING: bool = cfg!(feature = "observer");

/// The local WebSocket endpoint. Clients mask outgoing frames and servers
/// require incoming frames to be masked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WsRole {
    /// The accepting end.
    Server,
    /// The connecting end.
    Client,
}

/// Why a WebSocket engine failed a live connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WsFailure {
    /// Invalid framing, masking, frame sequence or Close payload structure.
    Protocol,
    /// Invalid text or Close reason.
    InvalidUtf8,
    /// A frame exceeded the local limit.
    FrameTooLarge,
    /// A message exceeded the local limit.
    MessageTooLarge,
    /// Input ended without a closing handshake.
    UnexpectedEof,
    /// A mandatory reply could not be masked.
    ReplyMaskUnavailable,
    /// A connection buffer could not grow.
    AllocationFailed,
    /// A message, frame header or control frame stayed incomplete.
    MessageTimeout,
    /// The idle deadline passed without input.
    IdleTimeout,
}

/// Why a server policy refused a valid WebSocket opening request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WsRefusal {
    /// The Host was outside the allowed names (403).
    Host,
    /// The Origin or its absence was disallowed (403).
    Origin,
    /// The client offered none of the required subprotocols (400).
    ProtocolRequired,
}

/// An operation on the local transport or subprocess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SftpPipeOp {
    /// Reading SFTP output.
    ReadOutput,
    /// Writing SFTP input.
    WriteInput,
    /// Flushing SFTP input.
    FlushInput,
    /// Shutting down SFTP input.
    ShutdownInput,
    /// Reading process stderr.
    ReadStderr,
    /// Looking whether the SFTP process has ended, while the session lives.
    Wait,
}

impl std::fmt::Display for SftpPipeOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ReadOutput => "reading SFTP output",
            Self::WriteInput => "writing SFTP input",
            Self::FlushInput => "flushing SFTP input",
            Self::ShutdownInput => "shutting down SFTP input",
            Self::ReadStderr => "reading process stderr",
            Self::Wait => "waiting for the SFTP process",
        })
    }
}

/// What a process was started for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcessOwner {
    /// The SFTP session with this number, which mostly speaks through `ssh`.
    SftpSession(u64),
    /// Reading proxy settings, by a program such as `gsettings`.
    ProxyHelper,
}

/// A step in ending a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcessStopOp {
    /// Killing it.
    Kill,
    /// Finding out that it has ended.
    Reap,
}

impl std::fmt::Display for ProcessStopOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Kill => "killing the process",
            Self::Reap => "reaping the process",
        })
    }
}

/// The deadline that expired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SftpTimeout {
    /// Connecting to the server.
    Connect,
    /// The deadline for the session has passed.
    Deadline,
    /// No progress from the server.
    Idle,
}

impl std::fmt::Display for SftpTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Connect => "connecting to the server",
            Self::Deadline => "the deadline for the session has passed",
            Self::Idle => "no progress from the server",
        })
    }
}

/// What ended an SFTP client session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SftpEnd {
    /// The transport ended during opening without a more specific verdict.
    Connect,
    /// SSH refused the host key.
    HostKey,
    /// SSH reported a login refusal.
    Authentication,
    TimedOut(SftpTimeout),
    /// The transport ended after opening.
    Transport,
    /// The client rejected a protocol message.
    Protocol,
    /// A local failure prevented further work.
    Local,
    /// The caller finished closing the session.
    Closed,
    /// The caller dropped a session that was still open, or gave up opening one.
    Dropped,
}

/// A diagnostic emitted by a member of the straumr family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// A request for random bytes failed. The caller may recover or return an
    /// error.
    EntropyUnavailable,
    /// A dial has begun to try another address of its host, beside the first or after it.
    HttpAlternateAddress {
        connection: u64,
    },
    /// A connection of an HTTP client takes no more requests, and those that it had are over.
    ///
    /// Events of a client have the number of the connection that they are about, from its dial
    /// on. No other connection of the process has it, those of a server included. The `Error` of a
    /// request has it too.
    HttpConnectionRetired {
        connection: u64,
        /// What first kept it from taking more requests.
        reason: HttpRetirement,
        /// What failed, if the connection ended in a failure. That can come after
        /// the `reason`.
        failure: Option<HttpFailure>,
        /// The HTTP/2 error code of the last `GOAWAY` from the peer.
        code: Option<u32>,
    },
    /// The content of a response could not be decoded. Its framing was fine.
    HttpDecodeRejected {
        /// The one that the response came over.
        connection: u64,
        coding: HttpCoding,
        cause: HttpDecodeRejection,
    },
    /// A dial of a client's pool gave no connection. Told once for each, however many requests
    /// waited for it, and not for one that was given up. A connector can have told of the parts,
    /// as with [`ProxyRouteFailed`](Self::ProxyRouteFailed), so do not add those up with this.
    HttpDialFailed {
        /// The number that the connection would have had.
        connection: u64,
        /// `None` if the connector did not say.
        stage: Option<HttpDialStage>,
        cause: HttpFailure,
    },
    /// A request had waited for the dial of another one, and failed with it.
    HttpDialFailureReused {
        /// That of the dial.
        connection: u64,
    },
    HttpGoAway {
        connection: u64,
        /// The HTTP/2 error code that the peer gave.
        code: u32,
    },
    /// The HTTP client broke an invariant of its own, at this place in its source.
    /// The file is as the compiler was given it, as in the message of a panic.
    /// This is a bug in straumr. Please report it.
    HttpInvariant {
        file: &'static str,
        line: u32,
    },
    /// A host lookup has to wait, since as many as the client permits are under way.
    HttpLookupQueued {
        connection: u64,
    },
    /// The pool gave up an origin, since it may have no more of them. This is about the pool, and
    /// each connection that was still open tells of its own end.
    HttpOriginEvicted {
        /// So many were in the pool for it. Some can have been about to end already.
        connections: usize,
    },
    HttpPingTimeout {
        connection: u64,
    },
    HttpRedirect {
        /// The one that the redirect came over, and not that of the next request.
        connection: u64,
        cross_origin: bool,
    },
    /// The client is about to make a request again, since the pooled connection that it
    /// was given was gone. Only one that is set to do so does.
    HttpReplay {
        /// The one that was gone.
        connection: u64,
        /// How the first attempt failed.
        failure: HttpFailure,
    },
    /// A dial for the HTTP client or a WebSocket got a connection in time on which TLS with the
    /// origin is set up, directly or through a proxy. Once for each dial, and not again when the
    /// connection is used again. It need not come to a request: what is done with the connection
    /// after that can still fail, or nobody may want it any more.
    ///
    /// TLS with a proxy on the way has no such event, nor has one that failed.
    HttpTlsEstablished {
        connection: u64,
        handshake: TlsHandshake,
    },
    /// A process was told to end five seconds ago and is still there, as when it hangs in a file
    /// system whose server is away. Told once for each, and it is still waited for.
    ///
    /// This comes from a thread for what is found out about killed processes, as some
    /// [`ProcessStopFailed`](Self::ProcessStopFailed) do. At most 256 reports wait for it. One
    /// more, and the oldest is left out.
    ProcessOutlivesKill {
        owner: ProcessOwner,
        /// The number that the system gave the process.
        pid: u32,
        /// So many are waited for that were seen to outlive their kill, of every owner and this one
        /// included. No event says that one of them has ended after all.
        count: usize,
    },
    /// Ending a process failed. After a refused kill it can go on for as long as it likes. After
    /// a failed `Reap` nobody may know what became of it. One that fails long after the kill is
    /// reported as [`ProcessOutlivesKill`](Self::ProcessOutlivesKill) is.
    ProcessStopFailed {
        owner: ProcessOwner,
        /// The number that the system gave the process. Another one can have it by now.
        pid: u32,
        op: ProcessStopOp,
        kind: std::io::ErrorKind,
    },
    /// A proxy that had been marked down has answered, if only with a connection or a refusal,
    /// and goes behind no other one for that any more. Once for each answer that ends it,
    /// however often [`ProxyMarkedDown`](Self::ProxyMarkedDown) came before. There can be a
    /// mark without this, since only so many proxies are remembered, and if both happen at
    /// the same time this can arrive first.
    ProxyAnsweredAgain {
        route: ProxyRoute,
    },
    /// An entry of a list of hosts that need no proxy cannot be read. Told when the list is
    /// taken into use, for each of them. For settings that are read again it is told anew, for
    /// each, only if anything about these entries is not as it was.
    ProxyBypassEntrySkipped {
        list: ProxyBypassList,
        /// The list says who does use the proxy. With an entry that cannot be read, everybody
        /// does.
        reversed: bool,
        /// Among the entries that are not empty, from 0.
        index: usize,
    },
    /// The settings ask for automatic discovery, and nothing here can evaluate a
    /// PAC script. No network was asked.
    ProxyDiscoveryEngineMissing,
    ProxyDiscoveryUnavailable,
    /// A program that knows proxy settings said that it failed, and that was taken for
    /// having nothing to say. What comes after it decides, which can be to go direct.
    ProxyHelperFailed {
        query: ProxyHelperQuery,
        /// The exit code. `nmcli` ends with 8 if NetworkManager does not run.
        code: i32,
    },
    /// The program was not found, which was taken for the same.
    ProxyHelperMissing {
        query: ProxyHelperQuery,
    },
    /// A route has opened after others had failed. What the connection is for can still
    /// fail, such as TLS with the origin. A route that came first only because a proxy is
    /// passed over is not told of.
    ProxyFailedOver {
        route: ProxyRoute,
        /// So many routes failed before.
        failed: usize,
    },
    /// A login can make no further answer for its proxy, which has refused nothing.
    ProxyLoginExhausted,
    /// An open failed before it could attempt a route, possibly after
    /// earlier routes failed. Standalone settings and lookup calls are separate.
    ProxyLookupFailed {
        cause: ProxyLookupFailure,
    },
    /// TLS with the origin failed over a route that was open. A policy that gives no session has
    /// no event of its own: nothing was tried then, and the caller has the error.
    ProxyOriginTlsFailed {
        route: ProxyRoute,
        cause: ProxyOriginTlsFailure,
    },
    /// A forwarded request received 407, even if returned as a response.
    /// A completed request need not have carried a login.
    ProxyForward407 {
        route: ProxyRoute,
        complete: bool,
        rejected: bool,
    },
    /// The proxy could not be reached or did not answer. That is remembered for some minutes
    /// or until it answers, and proxies of the same list that are not down are preferred to it,
    /// unless a direct route is between them. Told when that begins
    /// for requests like the one that found out, and not for each that finds the same. It
    /// comes again if the proxy is still silent after that time, or for requests with more
    /// time.
    ProxyMarkedDown {
        route: ProxyRoute,
        cause: ProxyRouteFailure,
        /// No wait was long enough by itself, but several one after the other were. That
        /// counts for requests with about as much time for each route, or less.
        added_up: bool,
    },
    ProxyPacFallback,
    /// A PAC script was told less than it asked for, or was refused something. If it gave
    /// routes all the same, they can be others than it would give otherwise: many scripts
    /// take a name that cannot be looked up for one outside, and say `DIRECT`. Told once
    /// for each cause in one load of the script or one question to it, also if that failed.
    ProxyPacShortage {
        /// While the script was loaded, so that what it keeps from then can rest on this.
        loading: bool,
        cause: ProxyPacShortage,
    },
    /// A PAC script is not asked for this long.
    ProxyPacWorkerQuarantined {
        wait: std::time::Duration,
    },
    /// A password got no verdict, and is not sent again for this long.
    ProxyPasswordBackoff {
        wait: std::time::Duration,
    },
    ProxyPasswordRefused,
    ProxyRouteFailed {
        route: ProxyRoute,
        cause: ProxyRouteFailure,
    },
    /// The settings of the system were read, and there is something new about them. The
    /// fields say what kind of settings they are, and all can be the same after a change.
    /// With none of them set, connections are direct.
    ProxySettingsRead {
        news: ProxySettingsNews,
        /// `None` if there are no settings.
        origin: Option<ProxySettingsOrigin>,
        /// They ask for a search for a PAC script in the network.
        detect: bool,
        /// A PAC script is named, readable or not.
        script: bool,
        /// Proxies are named, readable or not.
        proxies: bool,
    },
    /// The settings of the system could not be read. Each way to fail is told once
    /// until they are read again.
    ProxySettingsReadFailed {
        /// Whose settings, or `Application` if its own reader failed.
        origin: ProxySettingsOrigin,
        cause: ProxySettingsFailure,
    },
    /// While a tunnel was opened, the proxy of `route` was connected and no reply came from it
    /// for longer than `opened_by` then took to open a tunnel to the same target. That is
    /// remembered for this target, for which the other proxy can go first from now on. It
    /// does not say that the proxy is at fault, which is not marked down for it.
    ProxySilentForTarget {
        route: ProxyRoute,
        opened_by: ProxyRoute,
    },
    ProxyWpadCandidateFailed,
    /// Another thread was at work with the same RSA key, so this operation made a blinding
    /// pair of its own. That is slower and as safe.
    RsaBlindingCacheBusy,
    /// A private operation with an RSA key gave a wrong result: the key is damaged
    /// in memory, or this machine miscomputed. Nothing of it was released. If
    /// `recovered`, a second computation without the CRT was right, which takes
    /// about four times as long. Reported for every such operation.
    RsaFault {
        recovered: bool,
    },
    /// This listener accepts nobody any more. The others go on, and the server
    /// ends with the last one.
    ///
    /// Events of a server have its number, which is unique in the process and counts from
    /// one. [`ServerListening`](Self::ServerListening) says what it listens on. Zero is no
    /// server of straumr's, as for a stream that the application has accepted itself.
    ServerAcceptFailed {
        server: u64,
        listener: usize,
        kind: std::io::ErrorKind,
    },
    /// This listener could not accept, and tries again. Once per streak, whose end is
    /// [`ServerRecovered`](Self::ServerRecovered).
    ServerAcceptRetry {
        server: u64,
        listener: usize,
        kind: std::io::ErrorKind,
    },
    ServerAccepted {
        connection: ServerConnection,
    },
    ServerDrained {
        server: u64,
        survivors: usize,
    },
    /// The channel for the events of a server was full, so its reader has missed some. Told
    /// for the first one, and then each time that their number has doubled.
    ServerEventsDropped {
        server: u64,
        /// So many were lost for that reason, by this server, or by the one `EventSink` and its
        /// clones if there is no server.
        total: u64,
    },
    ServerFailed {
        connection: ServerConnection,
        cause: ServerCause,
        phase: ServerPhase,
        kind: std::io::ErrorKind,
    },
    /// This connection was told to make room for a peer that waits. There is one for each that
    /// was, however many were chosen at once.
    ServerEvicted {
        connection: ServerConnection,
    },
    /// The certificate that a TLS acceptor was given to serve is out of its time, or will be soon.
    /// The clock of this host can be what is wrong. Told when the acceptor gets it or when a
    /// handshake begins, once for each `stage` for as long as the acceptor keeps it.
    ServerIdentityAges {
        stage: ServerIdentityStage,
        /// In seconds since 1970, as is the other. Zero if it is earlier.
        not_before: u64,
        not_after: u64,
    },
    /// A server is ready to accept on this listener. There is one for each that it has.
    ServerListening {
        server: u64,
        listener: usize,
        transport: ServerTransport,
        security: ServerSecurity,
    },
    /// The system does not watch the socket of a parked connection. Once per streak: this is the
    /// connection that began it.
    ServerPollRegistrationFailed {
        connection: ServerConnection,
        kind: std::io::ErrorKind,
    },
    /// A Unix socket was bound or is about to be removed without the lock that keeps
    /// two servers from doing so at the same time. `WouldBlock` means that somebody
    /// has held it for too long, anything else that it cannot be had in this
    /// directory.
    ServerPathLockUnavailable {
        kind: std::io::ErrorKind,
    },
    /// The listener loop is ending.
    ServerPollWaitFatal {
        server: u64,
        kind: std::io::ErrorKind,
    },
    /// The wait will be retried. Once per streak, whose end is
    /// [`ServerRecovered`](Self::ServerRecovered).
    ServerPollWaitFailed {
        server: u64,
        waits_for: ServerWaitsFor,
        kind: std::io::ErrorKind,
    },
    ServerLingerLimit {
        connection: ServerConnection,
    },
    ServerPanicked {
        connection: ServerConnection,
        phase: ServerPhase,
    },
    /// What had failed has succeeded again, after a
    /// [`ServerAcceptRetry`](Self::ServerAcceptRetry) or a
    /// [`ServerPollWaitFailed`](Self::ServerPollWaitFailed).
    ServerRecovered {
        server: u64,
        from: ServerStreak,
        /// From the first failure to this success. It need not have been out of order for
        /// all of that: a listener has a success to show only once somebody connects.
        since_first_failure: std::time::Duration,
    },
    /// There was no room for a request, or a stream of HTTP/2, which was turned away for it.
    /// Told once for each. What the client got can be another answer.
    ServerRefused {
        connection: ServerConnection,
        cause: ServerRefusal,
    },
    /// There was no place for this peer.
    ServerRejected {
        connection: ServerConnection,
        /// So many were turned away by this server, this one included.
        total: u64,
    },
    /// A request took longer than `App::request_timeout` gives it. It has the numbers of its
    /// connection and listener, both zero for a request made in the process. The layer that
    /// found it out does not know the server.
    ServerRequestTimeout {
        id: u64,
        listener: usize,
    },
    /// The file of a Unix socket is still there although its server has ended.
    ServerSocketCleanupFailed {
        kind: std::io::ErrorKind,
    },
    ServerStopping {
        server: u64,
        forced: bool,
    },
    ServerStubFailed {
        connection: ServerConnection,
        kind: std::io::ErrorKind,
    },
    ServerStubUnmatched {
        connection: ServerConnection,
    },
    /// The task of a connection has panicked outside of anything that is told as
    /// [`ServerPanicked`](Self::ServerPanicked).
    ServerTaskPanicked {
        connection: ServerConnection,
    },
    /// The server refused to close a file.
    ///
    /// Every event of a session has its number, which is unique in the process and counts from
    /// one. The session says it too, and so does an error that ended one.
    SftpCloseRefused {
        session: u64,
    },
    /// `ssh` has taken a host key that it did not know.
    SftpHostKeyAccepted {
        session: u64,
    },
    /// A driver finished opening a usable session.
    SftpStarted {
        session: u64,
    },
    /// The first end of a session, including an opening that failed or was given up.
    SftpEnded {
        session: u64,
        reason: SftpEnd,
    },
    /// The process of a session was still there when the session ended, and was killed.
    SftpProcessStopRequested {
        session: u64,
        /// The number that the system gave the process.
        pid: u32,
    },
    SftpPipeFailed {
        session: u64,
        op: SftpPipeOp,
        kind: std::io::ErrorKind,
    },
    /// Closing a session was not finished in the time that it may take, and the session has ended
    /// all the same. Every request had its answer by then. A process that still runs is told to
    /// end.
    SftpShutdownTimedOut {
        session: u64,
        timeout: std::time::Duration,
    },
    /// An interrupted upload may have left its temporary file on the server.
    SftpUploadTemporaryRetained {
        session: u64,
        /// The client knows the temporary file remains.
        confirmed: bool,
    },
    /// The system refused a thread. What needed it fails or goes on without, which its
    /// own error or event says.
    ThreadStartFailed {
        /// The name of the thread, without the `straumr-` that all of them begin with.
        name: &'static str,
        kind: std::io::ErrorKind,
    },
    /// So many of the compiled-in roots cannot be used and are not trusted.
    TlsBundledRootsSkipped {
        count: usize,
    },
    /// A certificate that the peer sent beside its own cannot be an issuer. The peer may be
    /// accepted without it.
    ///
    /// This is a detail of a judgement, as [`TlsPathRejected`](Self::TlsPathRejected) and
    /// [`TlsCrlSkipped`](Self::TlsCrlSkipped) are. All events about one judgement of a peer
    /// have its number, and the details also that of the search for a path that they are from:
    /// a verifier of the application's can have the peer checked again, against other roots
    /// and lists. A handshake judges its peer once. The numbers say nothing else, and those of
    /// a judgement and of a search are never the same.
    TlsCertificateRejected {
        judgement: u64,
        search: u64,
        /// In the chain as the peer sent it.
        index: usize,
        cause: CertificateRejection,
    },
    /// A try to use a revocation list came to nothing. The same list can count for another
    /// issuer of that name, and it may have shown before that a certificate is revoked.
    TlsCrlSkipped {
        judgement: u64,
        search: u64,
        list: TlsCrl,
        cause: CrlRejection,
    },
    /// This search had more to tell than it may. Each different detail is told once, and no
    /// more than 32 of them. A [`TlsPeerRefused`](Self::TlsPeerRefused) is never left out for that.
    TlsDetailOmitted {
        judgement: u64,
        search: u64,
    },
    /// So many files or entries of the system's trust store cannot be used. What
    /// only they vouch for is not trusted.
    TlsInstalledRootsSkipped {
        count: usize,
    },
    /// A configuration was built that hands the secrets of its connections to a key
    /// log. Whoever has them can read the traffic.
    TlsKeyLogEnabled {
        role: TlsRole,
    },
    TlsKeyLogFailed {
        kind: std::io::ErrorKind,
    },
    /// A candidate path was given up at the certificate at `child_index` in the peer's
    /// chain, which would have come below a trust anchor (`anchor`) or below another
    /// certificate of that chain. The fault can lie with either of the two, or with
    /// another certificate below, and may have been found before the two were
    /// compared. A certificate that is trusted as itself is its own anchor, and there is
    /// nothing below. Other paths may still succeed.
    TlsPathRejected {
        judgement: u64,
        search: u64,
        child_index: usize,
        anchor: bool,
        cause: CertificateRejection,
    },
    /// A handshake judged the certificate of its peer and refused it, whoever did: the
    /// built-in verification, the system or a verifier of the application's. This is the end
    /// of the judgement and says the same as the error, whose `CertificateError::judgement`
    /// is this number. It can come after the handshake was given up, and then no error does.
    TlsPeerRefused {
        judgement: u64,
        /// Of this side. A client refused a server.
        role: TlsRole,
        cause: CertificateRejection,
        /// The alert that tells the peer.
        alert: u8,
        /// The certificate that the failed check was about, in the chain as the peer sent it, if
        /// it was one of those. It need not be the one to replace: a signature can fail for the
        /// issuer that was tried.
        index: Option<usize>,
        /// The entry of that chain whose stapled OCSP response led to this.
        ocsp_index: Option<usize>,
    },
    /// Windows or macOS trusts a server by itself, and a try to learn from this stapled OCSP
    /// response whether a certificate of the path is revoked came to nothing. The system has it
    /// too, and what it makes of it decides. The built-in verification would refuse a server for
    /// it. This is a detail too, and `search` is the number of the checks after the verdict.
    TlsStapleSkipped {
        judgement: u64,
        search: u64,
        /// The entry that the response came with, in the chain as the server sent it.
        index: usize,
        cause: StapleRejection,
    },
    /// What Windows or macOS had decided about a peer that is refused. If it had accepted,
    /// a rule of this stack refuses.
    TlsSystemVerdict {
        judgement: u64,
        verdict: TlsSystemVerdict,
    },
    /// A handshake found no thread for a verifier that blocks, since too many are at work
    /// already. Told for the first one, and after that for the first that comes a minute or more
    /// after this was told.
    TlsVerifierLimitReached {
        limit: TlsVerifierLimit,
        /// So many were refused for this limit since the event before, this one included.
        refused: u64,
        /// The time since that event, if there was one.
        since: Option<std::time::Duration>,
    },
    /// The closing handshake, or the output behind it, took longer than it may.
    ///
    /// Events of a WebSocket have the number of its connection: the one that the client dialled
    /// or the HTTP server accepted, or a new one if nobody gave it one. The connection says it
    /// too. It is zero if one call of the tokio driver had more to tell than it keeps apart.
    WsCloseTimeout {
        connection: u64,
    },
    /// The engine failed the connection, once, even if a driver returns an
    /// earlier I/O error. Transport deadlines are reported separately.
    WsFailed {
        connection: u64,
        role: WsRole,
        cause: WsFailure,
    },
    /// One negative policy check, whether or not a response was sent.
    WsRefused {
        connection: u64,
        cause: WsRefusal,
    },
    WsPongSuppressed {
        connection: u64,
    },
    WsRefusalWriteFailed {
        connection: u64,
        kind: std::io::ErrorKind,
    },
    WsWriteTimeout {
        connection: u64,
    },
}

/// The side of a TLS connection that a configuration is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsRole {
    Client,
    Server,
}

/// A revocation list that a search had.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsCrl {
    /// One of the application's, by its place in `CrlStore::iter` of the store that the search
    /// had. That is the store of the configuration, or of the `CertificatePolicy` that a
    /// verifier asked.
    Configured(usize),
    /// The one that the server sent.
    Stapled,
}

/// What the system said about a server, after everything that the configuration allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsSystemVerdict {
    /// It trusts the server by itself.
    Trusted,
    /// It accepted a path to an extra root that the application had supplied.
    ExtraRoot,
    /// The error of the SSL policy and the status bits of the path.
    WindowsRefused { policy: u32, status: u32 },
    /// The code of the error, if there was one.
    MacOsRefused { code: Option<i64> },
}

/// Which limit on the threads for verifiers that block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsVerifierLimit {
    /// On those at work for handshakes that were given up, as when a verifier hangs.
    Abandoned,
    /// On all that are at work, for whomever.
    AtOnce,
}

/// The content coding that a client was undoing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpCoding {
    Gzip,
    Brotli,
    Zstd,
}

/// Why content could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpDecodeRejection {
    /// It breaks the rules of its coding.
    Corrupt,
    /// The message is complete and its content is not.
    EndsEarly,
    /// Something follows the end of the content.
    TrailingData,
    /// It needs a dictionary, which the client does not have.
    DictionaryRequired,
    /// It needs a larger window than the client allows.
    Window,
}

/// First reason a client connection stopped accepting reservations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpRetirement {
    ForwardProxy,
    ReuseDisabled,
    Http1Reset,
    Http1NonPersistent,
    GoAway,
    /// Every HTTP/2 stream identifier has been used.
    StreamsExhausted,
    IdleTimeout,
    IdleLimit,
    EvictedForHost,
    EvictedForClient,
    /// The pool may have no more origins.
    EvictedForOriginLimit,
    /// The pump finished successfully while still accepting reservations.
    PumpEnded,
    /// The pool that had it is gone, with the client or with the origin.
    PoolClosed,
    /// It never came into the pool: its request was given up as it was handed over.
    AdmissionAbandoned,
    PeerClosed,
    Failure,
}

/// How far a dial had got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpDialStage {
    /// Waiting for its place in the pool.
    Pool,
    /// Looking up the host that is dialled.
    Resolve,
    /// Opening a connection to one of its addresses.
    Dial,
    /// TLS with the origin.
    Tls,
    /// In what a connector does besides, such as speaking to a proxy.
    Connector,
}

/// What ended a client connection that failed, or a request on one. A limit, a truncated message
/// and the total timeout are said to be that whatever else was found with them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpFailure {
    /// A limit of the client was reached.
    Limit,
    /// This host failed, and what the system said, if it was that.
    Local(Option<std::io::ErrorKind>),
    /// TLS with the origin.
    OriginTls(TlsCause),
    /// TLS with the proxy.
    ProxyTls(TlsCause),
    /// TLS with the server of a PAC script.
    PacTls(TlsCause),
    /// The policy for TLS gave no session, and nothing was dialled.
    TlsSetup,
    /// The proxy failed in another way, or its settings did.
    Proxy,
    /// The name did not resolve, or the peer or the way to it refused the connection.
    Unreachable(std::io::ErrorKind),
    /// This host has no way to any of the addresses.
    NoRoute(std::io::ErrorKind),
    /// The system gave up waiting for an answer.
    Silent(std::io::ErrorKind),
    Timeout,
    /// An HTTP/2 ping got no answer in time.
    PingTimeout,
    /// The connection broke.
    Transport(Option<std::io::ErrorKind>),
    /// The peer broke the rules of HTTP.
    Protocol,
    /// The connection ended before a message did.
    Truncated,
    Reset,
    GoAway,
    /// Something of a single request or its body.
    Request,
}

impl HttpFailure {
    /// As [`TlsFailure::level`], and debug for all that is not TLS.
    pub const fn level(self) -> Level {
        match self {
            Self::OriginTls(cause) | Self::ProxyTls(cause) | Self::PacTls(cause) => cause.level(),
            _ => Level::Debug,
        }
    }

    /// As [`TlsFailure::judgement`].
    pub const fn judgement(self) -> Option<u64> {
        match self {
            Self::OriginTls(cause) | Self::ProxyTls(cause) | Self::PacTls(cause) => {
                cause.judgement()
            }
            _ => None,
        }
    }
}

/// The number for one more connection, whoever makes it. The clients, the servers and the proxy
/// connector take theirs from here, so no two connections of a process have the same one. The
/// first is one, and zero is none.
#[doc(hidden)]
pub fn next_connection_id() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    static LAST: AtomicU64 = AtomicU64::new(0);
    // Not even one for each nanosecond would come to the end of them in centuries.
    LAST.fetch_add(1, Relaxed) + 1
}

/// The connection that an event of a server is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerConnection {
    /// The server that has accepted it. Zero if the application did that itself.
    pub server: u64,
    /// Unique in the process, whichever server it is. One that the application has accepted has
    /// the number that it was given there.
    pub id: u64,
    /// The number of its listener, which the application can choose for each server.
    pub listener: usize,
}

/// What a server listens on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerTransport {
    Tcp {
        /// `None` if the system does not say.
        port: Option<u16>,
    },
    Unix,
}

/// What a server puts between a listener and HTTP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerSecurity {
    Plain,
    Tls,
    /// A hook of the application's opens each connection, by TLS or not.
    Hook,
}

/// What a server could not wait for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerWaitsFor {
    /// New connections. Nobody is accepted meanwhile.
    Listeners,
    /// The connections that are parked without a thread. Their input is not noticed
    /// meanwhile, but their times are.
    Connections,
}

/// What had failed, once or several times in a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerStreak {
    /// Accepting on this listener.
    Accept { listener: usize },
    /// Waiting for these.
    Wait(ServerWaitsFor),
}

/// Where a certificate is in its time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerIdentityStage {
    /// It has yet to begin.
    NotYetValid,
    /// Less than a tenth of it is left.
    Ending,
    /// It is over.
    Expired,
}

/// The server's classification of a failure, without error payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerCause {
    Timeout,
    Malformed,
    Http2,
    Content,
    Limit,
    Cancelled,
    Transport,
    Tls(TlsFailure),
    Application,
    Internal,
}

/// What a server had too little of for a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerRefusal {
    /// As many workers run as the application allows.
    Workers,
    /// The system gave no thread for a worker.
    WorkerThread,
    /// Every place under a concurrency limit is taken, and so is every place to wait.
    Places,
    /// No place under a concurrency limit was free in time.
    PlaceTimeout,
    /// The system gave no thread that would keep the time of such a wait.
    PlaceThread,
    /// The work on other requests of the same HTTP/2 connection.
    Streams,
}

/// The stage of a server connection when its diagnostic occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerPhase {
    Setup,
    Spawn,
    /// TLS only.
    Handshake,
    Head,
    Handler,
    Continue,
    Body,
    Completion,
    Response,
    Linger,
    Connection,
    /// A callback that took the connection over.
    Upgrade,
}

/// The one log target of the whole family, so that a single filter turns the
/// diagnostics on and [`enabled`] asks the logger about all of them at once.
/// There is no target for each crate: the name of an [`Event`] begins with its
/// component, and an observer can select by the event itself.
pub const LOG_TARGET: &str = "straumr";

/// Severity of a diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Debug,
    Warn,
    Error,
}

impl Event {
    /// Severity used by the log adapter and available to observers.
    /// Errors indicate bugs, panics, fatal listener failures, or a private key
    /// or processor that gives wrong results. Warnings call for operator attention
    /// to host resources, configuration or data loss, and one of them says that a server has
    /// recovered from what another had warned of, so that whoever hears of the one hears of the
    /// other. Routine activity and
    /// peer-triggered failures stay at debug, including transport timeouts.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn level(self) -> Level {
        match self {
            Self::ServerFailed {
                cause: ServerCause::Tls(failure),
                ..
            } => failure.level(),
            Self::HttpConnectionRetired {
                failure: Some(failure),
                ..
            }
            | Self::HttpDialFailed { cause: failure, .. } => failure.level(),
            Self::ProxyRouteFailed {
                cause: ProxyRouteFailure::ProxyTls(cause),
                ..
            }
            | Self::ProxyOriginTlsFailed {
                cause: ProxyOriginTlsFailure::Failed(cause),
                ..
            } => cause.level(),
            // The service is not in use, or the lookup that is still under way was told
            // of when it began to be late.
            Self::ProxyHelperFailed {
                query:
                    ProxyHelperQuery::NetworkManagerSettings | ProxyHelperQuery::NetworkManagerLease,
                code: 8,
            }
            | Self::ProxyPacShortage {
                cause: ProxyPacShortage::NamePending,
                ..
            }
            // This is how it shows that the peer has gone. The rest is about a process of
            // this host.
            | Self::SftpPipeFailed {
                op:
                    SftpPipeOp::ReadOutput
                    | SftpPipeOp::WriteInput
                    | SftpPipeOp::FlushInput
                    | SftpPipeOp::ShutdownInput,
                ..
            } => Level::Debug,
            Self::RsaFault { .. }
            | Self::ServerAcceptFailed { .. }
            | Self::ServerPollWaitFatal { .. }
            | Self::HttpInvariant { .. }
            | Self::ServerPanicked { .. }
            | Self::ServerTaskPanicked { .. } => Level::Error,
            Self::ProxySettingsReadFailed { .. }
            | Self::ServerDrained {
                survivors: 1.., ..
            }
            | Self::ServerEventsDropped { .. }
            | Self::ServerIdentityAges { .. }
            | Self::ServerRecovered { .. }
            | Self::ServerStopping { forced: true, .. }
            | Self::ServerFailed {
                cause: ServerCause::Internal | ServerCause::Application,
                ..
            }
            | Self::WsFailed {
                cause: WsFailure::AllocationFailed,
                ..
            }
            | Self::EntropyUnavailable
            | Self::ProcessOutlivesKill { .. }
            | Self::ProcessStopFailed { .. }
            | Self::ProxyBypassEntrySkipped { .. }
            | Self::ProxyDiscoveryUnavailable
            | Self::ProxyHelperFailed { .. }
            | Self::ProxyHelperMissing { .. }
            | Self::ProxyMarkedDown { .. }
            | Self::ProxyPacFallback
            | Self::ProxyPacShortage { .. }
            | Self::ProxyPacWorkerQuarantined { .. }
            | Self::ProxyPasswordRefused
            | Self::ServerAcceptRetry { .. }
            | Self::ServerPathLockUnavailable { .. }
            | Self::ServerPollRegistrationFailed { .. }
            | Self::ServerPollWaitFailed { .. }
            | Self::ServerSocketCleanupFailed { .. }
            | Self::SftpCloseRefused { .. }
            | Self::SftpHostKeyAccepted { .. }
            | Self::SftpPipeFailed { .. }
            | Self::SftpUploadTemporaryRetained { .. }
            | Self::ThreadStartFailed { .. }
            | Self::TlsBundledRootsSkipped { .. }
            | Self::TlsInstalledRootsSkipped { .. }
            | Self::TlsKeyLogEnabled { .. }
            | Self::TlsKeyLogFailed { .. }
            | Self::TlsVerifierLimitReached { .. } => Level::Warn,
            Self::HttpAlternateAddress { .. }
            | Self::HttpConnectionRetired { .. }
            | Self::HttpDecodeRejected { .. }
            | Self::HttpDialFailureReused { .. }
            | Self::HttpGoAway { .. }
            | Self::HttpLookupQueued { .. }
            | Self::HttpOriginEvicted { .. }
            | Self::HttpPingTimeout { .. }
            | Self::HttpRedirect { .. }
            | Self::HttpReplay { .. }
            | Self::HttpTlsEstablished { .. }
            | Self::ProxyAnsweredAgain { .. }
            | Self::ProxyDiscoveryEngineMissing
            | Self::ProxyFailedOver { .. }
            | Self::ProxyLoginExhausted
            | Self::ProxyPasswordBackoff { .. }
            | Self::ProxyLookupFailed { .. }
            | Self::ProxyOriginTlsFailed { .. }
            | Self::ProxyForward407 { .. }
            | Self::ProxyRouteFailed { .. }
            | Self::ProxySettingsRead { .. }
            | Self::ProxySilentForTarget { .. }
            | Self::ProxyWpadCandidateFailed
            | Self::RsaBlindingCacheBusy
            | Self::ServerAccepted { .. }
            | Self::ServerDrained { .. }
            | Self::ServerFailed { .. }
            | Self::ServerEvicted { .. }
            | Self::ServerLingerLimit { .. }
            | Self::ServerListening { .. }
            | Self::ServerRefused { .. }
            | Self::ServerRejected { .. }
            | Self::ServerRequestTimeout { .. }
            | Self::ServerStopping { .. }
            | Self::ServerStubFailed { .. }
            | Self::ServerStubUnmatched { .. }
            | Self::SftpStarted { .. }
            | Self::SftpEnded { .. }
            | Self::SftpProcessStopRequested { .. }
            // The peer or the way to it was slow, and nothing is lost. A process that does not end has events
            // of its own.
            | Self::SftpShutdownTimedOut { .. }
            | Self::TlsCertificateRejected { .. }
            | Self::TlsCrlSkipped { .. }
            | Self::TlsDetailOmitted { .. }
            | Self::TlsPathRejected { .. }
            | Self::TlsPeerRefused { .. }
            | Self::TlsStapleSkipped { .. }
            | Self::TlsSystemVerdict { .. }
            | Self::WsCloseTimeout { .. }
            | Self::WsFailed { .. }
            | Self::WsRefused { .. }
            | Self::WsPongSuppressed { .. }
            | Self::WsRefusalWriteFailed { .. }
            | Self::WsWriteTimeout { .. } => Level::Debug,
        }
    }
}

/// A route by its place in the list that this connection got, which is the resolver's
/// order and not the one in which routes are tried. Another target can have another list, so
/// this does not say which proxy it is beyond that.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyRoute {
    /// The number of the connection that is opened, whichever route it takes in the end. An HTTP
    /// client and the diagnostics of whatever goes over it use the same.
    pub connection: u64,
    /// From 0.
    pub index: usize,
    /// The length of the list, direct routes included.
    pub count: usize,
    /// `None` for a direct route.
    pub proxy: Option<ProxyScheme>,
}

/// How a proxy is spoken to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyScheme {
    Http,
    Https,
    Socks4,
    Socks4a,
    Socks5,
    Socks5h,
}

/// Whose list of hosts that need no proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyBypassList {
    /// `ProxyConfig::no_proxy` of the application.
    Config,
    /// `NO_PROXY`, in either spelling.
    Environment,
    System(ProxySettingsOrigin),
}

/// What is new about the settings of the system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxySettingsNews {
    /// They were not read before.
    First,
    /// Anything about them is not as it was when they were last read.
    Changed,
    /// They are as they were before reading them failed.
    Recovered,
}

/// Why settings could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxySettingsFailure {
    /// The program that knows them could not be started.
    Spawn(std::io::ErrorKind),
    /// There was no thread for it.
    WorkerStart(std::io::ErrorKind),
    /// The thread that read them is gone.
    Stopped,
    /// Too many other reads are not over yet.
    ReaderCapacity,
    Deadline,
    Io(std::io::ErrorKind),
    /// Something else in this program has reaped the one that knows them, or `SIGCHLD` is
    /// ignored, so nobody can tell how that one ended.
    Reaped(std::io::ErrorKind),
    TooLong,
    /// What was read makes no sense.
    Unreadable,
    /// The program ended with this code, or by a signal if there is none.
    Exit(Option<i32>),
    /// The code of Windows or macOS.
    System(i64),
    /// An error that a reader of the application made up.
    Other,
}

/// Where the selected proxy settings came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxySettingsOrigin {
    Windows,
    MacOs,
    /// The settings that GNOME, MATE and others share.
    Gnome,
    Kde,
    NetworkManager,
    Application,
}

/// What a program of the system was asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyHelperQuery {
    /// The settings that GNOME, MATE and others share, by `gsettings`.
    GnomeSettings,
    /// Those of the active connections, by `nmcli`.
    NetworkManagerSettings,
    /// Where the DHCP lease says that the PAC script is, by `nmcli`.
    NetworkManagerLease,
}

/// What a PAC script had to do without.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyPacShortage {
    /// The system's resolver did not answer in time. To the script the name does not exist.
    NameTimeout,
    /// The same for a name that was asked for earlier. The resolver is still at it, and
    /// nobody waited for it again.
    NamePending,
    /// The lookup failed for a reason of this host, such as too many open files. To the script
    /// the name does not exist.
    NameLookup,
    /// The resolver could not say anything about the name, as when no name server answers.
    /// To the script the name does not exist, and it is asked for again after a pause.
    NameUnavailable,
    /// No lookup began, since as many as there may be are not over yet. The script got an
    /// exception.
    NameCapacity,
    /// No lookup began for want of a thread. The script got an exception.
    NameThread,
    /// This host could not say which address of its own it would use.
    OwnAddress,
    /// The script asked for more work, or for more names, than one load or question may. It
    /// got an exception.
    WorkLimit,
}

/// Why an open could not select a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyLookupFailure {
    InvalidEnvironment,
    InvalidSettings,
    SettingsRead,
    MissingEngine,
    PacDiscovery,
    PacFetch,
    PacEvaluation,
    PacNative,
    EmptyRoutes,
    InvalidTarget,
    Internal,
    Timeout {
        caller: bool,
        shared_out: bool,
        routes_known: bool,
    },
}

/// Failure reported for one proxy route attempt. Settings and PAC lookups come before
/// the first attempt, and TLS with the origin comes after the route was taken, so
/// neither fails a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyRouteFailure {
    OriginUnreachable(std::io::ErrorKind),
    ProxyUnreachable(std::io::ErrorKind),
    /// This host can use no address of whom it had to reach. It says nothing about
    /// them.
    NoRoute(std::io::ErrorKind),
    /// This side could not make, set up or look up for a socket.
    LocalSocket(std::io::ErrorKind),
    Io(std::io::ErrorKind),
    Timeout,
    ProxyTls(TlsCause),
    Authentication,
    HttpRefusal(u16),
    /// The reply code of a SOCKS proxy, whose meaning depends on the version.
    SocksRefusal {
        version: u8,
        code: u8,
    },
    Closed,
    Protocol,
    /// A target, a setting or a credential that cannot be used.
    Invalid,
    Unsupported,
    LoginCapacity,
    Entropy,
    /// A handshake driven against its contract, or one of its invariants
    /// broken.
    Misuse,
}

/// Why there is no TLS with an origin over a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyOriginTlsFailure {
    /// The time for the connection was over.
    Timeout,
    Failed(TlsCause),
}

/// Why a peer certificate could not be used as a path candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CertificateRejection {
    RejectedIssuer,
    /// It cannot be read, for this rule.
    Malformed(CertificateFault),
    InvalidSerial,
    DisallowedKey,
    /// An issuer has a P-256 key, and the issuer policy does not accept that.
    P256Issuer,
    UnsupportedCritical,
    NotCa,
    /// The rejected keyUsage BIT STRING position (RFC 5280 section 4.2.1.3).
    KeyUsage(u8),
    Purpose,
    CaExtensionOnLeaf,
    ExactAnchorRequired,
    PathLen,
    MissingHost,
    UnsupportedNameForm,
    DnsConstraint,
    IpConstraint,
    EmailConstraint,
    UriConstraint,
    DirectoryConstraint,
    Policy,
    PolicyNodeLimit,
    PathDepthLimit,
    Distrusted,
    RevocationUndetermined,
    UnsupportedAlgorithm,
    DisallowedAlgorithm,
    InvalidSignature,
    Expired,
    /// An OCSP response stapled on the certificate does not vouch for it.
    OcspResponse,
    Revoked,
    UnknownIssuer,
    SelfSigned,
    CertificateCountLimit,
    CertificateSizeLimit,
    ChainSizeLimit,
    ExpansionLimit,
    SignatureLimit,
    ClosureLimit,
    ComparisonLimit,
    /// Issued for another name than the one asked for.
    NameMismatch,
    /// No certificate was sent.
    Missing,
    /// A stapled CRL that cannot be read.
    StapledCrl,
    /// A verifier outside the built-in one refused, and gave no closer reason.
    Verifier,
}

/// Why a candidate revocation list was skipped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CrlRejection {
    InvalidAlgorithm,
    UnsupportedAlgorithm,
    DisallowedAlgorithm,
    MissingOrInvalidNumber,
    OutsideValidity,
    InvalidSignature,
    /// It does not revoke the certificate, and without a `nextUpdate` it does
    /// not vouch for it either.
    MissingNextUpdate,
}

/// Why a stapled OCSP response established no status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StapleRejection {
    /// What it takes of the certificate it came with, or of that one's issuer, cannot be read
    /// or used.
    Certificate,
    /// The response is malformed, or has something that is not supported.
    Unreadable,
    /// The responder gave an error in place of a status.
    Unsuccessful,
    /// Nobody known is the signer it names, or that one may not sign it.
    Signer,
    /// A signature is of an algorithm, or by a key, that is not supported or not permitted.
    Algorithm,
    /// The signature of the response does not verify.
    Signature,
    /// None of its entries is known to be about the certificate.
    NoMatchingEntry,
    /// It is out of date, or not valid yet.
    NotCurrent,
    /// It is authentic, and the responder does not know the certificate.
    StatusUnknown,
}

/// Reports an event without evaluating its payload in builds without diagnostics.
#[cfg(feature = "observer")]
#[macro_export]
macro_rules! report {
    ($event:expr $(,)?) => {
        $crate::emit($event)
    };
}

/// Reports an event without evaluating its payload in builds without diagnostics.
#[cfg(not(feature = "observer"))]
#[macro_export]
macro_rules! report {
    ($event:expr $(,)?) => {
        if false {
            let _: $crate::Event = $event;
        }
    };
}

/// Compiles the examples of the README.
#[cfg(all(doctest, feature = "observer"))]
#[doc = include_str!("../README.md")]
struct Readme;

#[cfg(feature = "observer")]
static OBSERVER: std::sync::OnceLock<fn(Event)> = std::sync::OnceLock::new();

/// Installs the process-wide callback once, returning the supplied callback
/// if one is already installed. The callback must be quick, must not panic,
/// and must not call back into straumr. Calls may arrive concurrently.
#[cfg(feature = "observer")]
pub fn set_observer(observer: fn(Event)) -> Result<(), fn(Event)> {
    OBSERVER.set(observer)
}

/// Whether an observer is installed or the logger accepts at least one
/// diagnostic level for the `straumr` target.
pub fn enabled() -> bool {
    [Level::Debug, Level::Warn, Level::Error]
        .into_iter()
        .any(enabled_for)
}

/// Whether somebody hears of events of this level: an observer hears of all.
///
/// During the lookup of a proxy the logger is not asked, since it could wait for that very
/// lookup. Then this goes by the maximum level of the `log` crate.
pub fn enabled_for(level: Level) -> bool {
    #[cfg(feature = "observer")]
    let observer = OBSERVER.get().is_some();
    #[cfg(not(feature = "observer"))]
    let observer = false;

    #[cfg(feature = "log")]
    let logging = if gather::is_open() {
        level.of_log() <= log::STATIC_MAX_LEVEL && level.of_log() <= log::max_level()
    } else {
        log::log_enabled!(target: LOG_TARGET, level.of_log())
    };
    #[cfg(not(feature = "log"))]
    let logging = {
        let _ = level;
        false
    };

    observer || logging
}

#[cfg(feature = "log")]
impl Level {
    const fn of_log(self) -> log::Level {
        match self {
            Self::Debug => log::Level::Debug,
            Self::Warn => log::Level::Warn,
            Self::Error => log::Level::Error,
        }
    }
}

/// Implementation entry point for the reporting macro.
#[doc(hidden)]
#[inline]
pub fn emit(event: Event) {
    #[cfg(feature = "observer")]
    if gather::hold(event) {
        return;
    }
    #[cfg(feature = "observer")]
    if let Some(observer) = OBSERVER.get() {
        observer(event);
    }
    #[cfg(feature = "log")]
    log::log!(target: LOG_TARGET, event.level().of_log(), "{event:?}");
    #[cfg(not(feature = "observer"))]
    let _ = event;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// There is one observer for the whole process. This is it for as long as the guard lives.
    #[cfg(feature = "observer")]
    pub(crate) fn observe(observer: fn(Event)) -> impl Drop {
        use straumr_base::Lock;
        static TURN: Lock<()> = Lock::new(());
        static OBSERVER: Lock<fn(Event)> = Lock::new(|_| {});
        struct Turn(#[expect(dead_code, reason = "held")] std::sync::MutexGuard<'static, ()>);
        impl Drop for Turn {
            fn drop(&mut self) {
                *OBSERVER.lock() = |_| {};
            }
        }
        let turn = TURN.lock();
        *OBSERVER.lock() = observer;
        let _already = set_observer(|event| {
            let observer = *OBSERVER.lock();
            observer(event);
        });
        Turn(turn)
    }

    #[cfg(feature = "observer")]
    #[test]
    fn observer_receives_structured_events() {
        use std::sync::Mutex;
        static SEEN: Mutex<Option<Event>> = Mutex::new(None);
        let _observer = observe(|event| *SEEN.lock().unwrap() = Some(event));
        let event = Event::TlsBundledRootsSkipped { count: 3 };
        report!(event);
        assert_eq!(*SEEN.lock().unwrap(), Some(event));
        assert!(set_observer(drop).is_err());
    }

    #[cfg(not(feature = "observer"))]
    #[test]
    fn disabled_reports_do_not_evaluate_payloads() {
        use std::cell::Cell;
        let evaluated = Cell::new(false);
        report!({
            evaluated.set(true);
            Event::RsaBlindingCacheBusy
        });
        assert!(!evaluated.get());
    }
}
