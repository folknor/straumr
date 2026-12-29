//! Process-wide diagnostics for straumr. Enable `observer` and install a
//! callback to receive events on the emitting thread. The `log` feature
//! forwards the same events to the application's logger. With neither
//! feature, dispatch compiles away.
//!
//! # What an observer may do
//!
//! An observer runs on the thread that an event comes from, in the middle of the work, and so does
//! the logger with the `log` feature, its `enabled` included. A connection, a handshake or all
//! tasks of a runtime's thread can wait until it returns. So it must be quick and must not panic.
//! Calls can come from several threads at once, and one within another.
//!
//! It must neither have straumr do any work there nor wait for some. A request can need the very
//! connection, dial or thread that is telling the event, and would wait for itself. What only
//! computes, such as [`Event::level`] or reading an address, is fine. Hand what has to be sent to a
//! thread or a task of your own, without waiting for room. That one can use everything, and has to
//! leave out the events that it causes itself, or it never comes to an end.
//!
//! An observer or logger that needs a proxy may break that rule for one thing, a synchronous lookup with a
//! `Resolver` or a `PacScript` of straumr-proxy, also with the one that the event is about. Work that has begun for
//! several lookups does not wait for the logger. The lookup takes its time all the same, and
//! whoever waits for the logger waits for that too. Its own events can come before the call
//! returns, so hold no lock that the logger needs for them. Do none on the thread of an async
//! runtime, whose other tasks it can need. The thread of a blocking call can have such tasks too, and
//! a lookup without a limit can then wait for ever. The
//! [guide](https://github.com/folknor/straumr/blob/main/docs/proxy-discovery.md#events-of-a-lookup)
//! says what else such a lookup can wait for.
//!
//! Events can include numeric protocol codes. They carry no peer-provided
//! text, credentials, URLs, paths, message bodies, or raw errors. The one file
//! they name is a source file of straumr's own, in [`Event::HttpInvariant`].
//!
//! What the crates here share about errors is in `straumr-base`.
#![forbid(unsafe_code)]

mod client;
mod gather;
mod http;
mod locks;
#[doc(hidden)]
pub mod process;
mod proxy;
mod server;
mod sftp;
mod subject;
mod thread;
mod tls;
mod tls_events;
mod ws;
#[doc(hidden)]
pub use client::next_connection_id;
pub use client::{ClientConnection, ClientPurpose};
#[doc(hidden)]
pub use gather::{carry, gather, pass_on};
pub use http::{
    HttpCoding, HttpConnectionEnd, HttpDecodeRejection, HttpDialStage, HttpFailure, HttpLimit,
    HttpProtocol, HttpRetirement,
};
pub use proxy::{
    ProxyBypassList, ProxyHelperQuery, ProxyLookupFailure, ProxyOriginTlsFailure, ProxyPacShortage,
    ProxyRoute, ProxyRouteFailure, ProxyScheme, ProxySettingsFailure, ProxySettingsNews,
    ProxySettingsOrigin,
};
pub use server::{
    ServerCause, ServerConnection, ServerIdentityStage, ServerPhase, ServerRefusal, ServerSecurity,
    ServerStreak, ServerTransport, ServerWaitsFor,
};
pub use sftp::{SftpEnd, SftpPipeOp, SftpTimeout};
#[doc(hidden)]
pub use straumr_base::nothing_locked;
pub use subject::EventSubject;
#[doc(hidden)]
pub use thread::{NamedThread, ThreadHandle};
pub use tls::{
    CertificateFault, TlsCause, TlsFailure, TlsFailureClass, TlsFailureLimit, TlsHandshake,
    TlsMismatch,
};
pub use tls_events::{
    CertificateRejection, CrlRejection, StapleRejection, TlsCrl, TlsRole, TlsSystemVerdict,
    TlsVerifierLimit,
};
pub use ws::{WsFailure, WsRefusal, WsRole};

/// Whether this build includes event dispatch, for drivers that defer reports.
#[doc(hidden)]
pub const REPORTING: bool = cfg!(feature = "observer");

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

/// A diagnostic emitted by a member of the straumr family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// A request for random bytes failed. The caller may recover or return an
    /// error.
    EntropyUnavailable,
    /// A dial has begun to try another address of its host, beside the first or after it.
    HttpAlternateAddress {
        connection: ClientConnection,
    },
    /// An HTTP client has a connection to run HTTP on. No request need have begun on it. There
    /// is one [`HttpConnectionRetired`](Self::HttpConnectionRetired) with the same number when it
    /// is over.
    ///
    /// The two can arrive in the other order if the connection was opened in the lookup of a
    /// proxy, whose events come later. If that lookup panics, this one is lost.
    HttpConnectionOpened {
        connection: ClientConnection,
        /// What the client asked the connector for. With HTTP/2 here and HTTP/1.1 as the
        /// `protocol`, a server that was asked over TLS did not choose HTTP/2. A connector
        /// of the application's can have reasons of its own.
        preferred: HttpProtocol,
        /// What is spoken on it.
        protocol: HttpProtocol,
    },
    /// A connection of an HTTP client takes no more requests, and those that it had are over.
    ///
    /// Events of a client name the connection that they are about, from its dial on, with a number
    /// and with whose client it is. The `Error` of a request has the same.
    HttpConnectionRetired {
        connection: ClientConnection,
        protocol: HttpProtocol,
        /// So many requests began on it, those that were made again or came of a redirect
        /// included. Not every one need have been sent. All but the first used it again.
        requests: u64,
        end: HttpConnectionEnd,
        /// The HTTP/2 error code of the last `GOAWAY` from the peer.
        code: Option<u32>,
    },
    /// The content of a response could not be decoded. Its framing was fine.
    HttpDecodeRejected {
        /// The one that the response came over.
        connection: ClientConnection,
        coding: HttpCoding,
        cause: HttpDecodeRejection,
    },
    /// A dial of a client's pool gave no connection. Told once for each, however many requests
    /// waited for it, and not for one that was given up. A connector can have told of the parts,
    /// as with [`ProxyRouteFailed`](Self::ProxyRouteFailed), so do not add those up with this.
    HttpDialFailed {
        /// The one that there would have been.
        connection: ClientConnection,
        /// `None` if the connector did not say.
        stage: Option<HttpDialStage>,
        cause: HttpFailure,
    },
    /// A request had waited for the dial of another one, and failed with it.
    HttpDialFailureReused {
        /// That of the dial.
        connection: ClientConnection,
    },
    HttpGoAway {
        connection: ClientConnection,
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
        connection: ClientConnection,
    },
    /// The pool gave up an origin, since it may have no more of them. This is about the pool, and
    /// each connection that was still open tells of its own end.
    HttpOriginEvicted {
        /// So many were in the pool for it. Some can have been about to end already.
        connections: usize,
    },
    /// The client follows a redirect. One that it does not follow is the response of its request,
    /// which has the reason, and is not told here.
    HttpRedirect {
        /// The one that the redirect came over, and not that of the next request.
        connection: ClientConnection,
        cross_origin: bool,
    },
    /// The client is about to make a request again, since the pooled connection that it
    /// was given was gone. Only one that is set to do so does.
    HttpReplay {
        /// The one that was gone.
        connection: ClientConnection,
        /// How the first attempt failed.
        failure: HttpFailure,
    },
    /// A dial for the HTTP client or a WebSocket got a connection in time on which TLS with the
    /// origin is set up, directly or through a proxy. Once for each dial, and not again when the
    /// connection is used again. It need not come to a request: what is done with the connection
    /// after that can still fail, or nobody may want it any more. With TLS 1.3 the origin can still
    /// refuse the client's certificate.
    ///
    /// The server of a PAC script is the origin of the client that fetches it. The
    /// [purpose](ClientConnection::purpose) of the connection tells it from the origins of the
    /// application. TLS with a proxy on the way is told as
    /// [`ProxyTlsEstablished`](Self::ProxyTlsEstablished), and TLS that failed not here.
    HttpTlsEstablished {
        connection: ClientConnection,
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
    /// The connector has completed its side of TLS with an `https` proxy. Once for each such
    /// handshake, so several times for one route if a login needs a new connection.
    ///
    /// The route need not open. With TLS 1.3 the proxy can still refuse the client's certificate.
    /// It can refuse the login or the target, the time can be over, or another route can be used.
    /// This comes in no certain order with the events of other routes, nor with a
    /// [`ProxyRouteFailed`](Self::ProxyRouteFailed) of its own, and can arrive after the route was
    /// given up or the dial has ended.
    ProxyTlsEstablished {
        route: ProxyRoute,
        handshake: TlsHandshake,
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
    /// A Unix socket bind or cleanup could not lock the path. Without the lock
    /// only a free name can be bound and cleanup skips removal. `WouldBlock` means that somebody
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
    /// A listener of a server has set up TLS with a client, within the time for the handshake and
    /// for the connection. Once for each such connection, before the server handles any request. It
    /// need not come to a request. A client certificate that was presented has passed the checks of
    /// the server by then.
    ///
    /// A handshake that failed or came too late has no such event. Neither has one that the
    /// application ran itself, in the hook of `tcp_with` for one. If it calls `Acceptor::accept`,
    /// `accept_async` or `accept_http2` for that, `HandshakeInfo::diagnostic()` of `Info::handshake`
    /// gives the same.
    ServerTlsEstablished {
        connection: ServerConnection,
        handshake: TlsHandshake,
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
    /// `ssh` has warned that the connection has no post-quantum key exchange, so that whoever
    /// records it may be able to read it one day.
    ///
    /// Without this event nothing is known: an older `ssh` does not warn, and neither does one
    /// whose options or configuration choose the key exchange or turn the warning off.
    SftpKeyExchangeWarned {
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
    /// The session asked the system to kill its process. A refusal is reported separately
    /// as [`ProcessStopFailed`](Self::ProcessStopFailed). The process may still be running.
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
                end: HttpConnectionEnd::Failed { failure, .. },
                ..
            }
            | Self::HttpDialFailed { cause: failure, .. }
            | Self::HttpReplay { failure, .. } => failure.level(),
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
            | Self::SftpKeyExchangeWarned { .. }
            | Self::SftpPipeFailed { .. }
            | Self::SftpUploadTemporaryRetained { .. }
            | Self::ThreadStartFailed { .. }
            | Self::TlsBundledRootsSkipped { .. }
            | Self::TlsInstalledRootsSkipped { .. }
            | Self::TlsKeyLogEnabled { .. }
            | Self::TlsKeyLogFailed { .. }
            | Self::TlsVerifierLimitReached { .. } => Level::Warn,
            Self::HttpAlternateAddress { .. }
            | Self::HttpConnectionOpened { .. }
            | Self::HttpConnectionRetired { .. }
            | Self::HttpDecodeRejected { .. }
            | Self::HttpDialFailureReused { .. }
            | Self::HttpGoAway { .. }
            | Self::HttpLookupQueued { .. }
            | Self::HttpOriginEvicted { .. }
            | Self::HttpRedirect { .. }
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
            | Self::ProxyTlsEstablished { .. }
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
            | Self::ServerTlsEstablished { .. }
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
    // One block, so that it is an expression as the other one is.
    ($event:expr $(,)?) => {{
        $crate::nothing_locked();
        if false {
            let _: $crate::Event = $event;
        }
    }};
}

/// Compiles the examples of the README.
#[cfg(all(doctest, feature = "observer"))]
#[doc = include_str!("../README.md")]
struct Readme;

#[cfg(feature = "observer")]
type Observer = Box<dyn Fn(Event) + Send + Sync>;

#[cfg(feature = "observer")]
static OBSERVER: std::sync::OnceLock<Observer> = std::sync::OnceLock::new();

/// Installs the process-wide callback, which can be done once. The callback must be quick, must not
/// panic, and must not have straumr do any work, with one exception: see [what an observer may
/// do](crate#what-an-observer-may-do). Calls may arrive concurrently.
///
/// It stays until the process ends, with all that it holds. So whoever receives from a channel whose
/// sender is in there never finds that channel closed. One that comes too late is dropped at once.
#[cfg(feature = "observer")]
pub fn set_observer(
    observer: impl Fn(Event) + Send + Sync + 'static,
) -> Result<(), SetObserverError> {
    OBSERVER
        .set(Box::new(observer))
        .map_err(|_late| SetObserverError)
}

/// There is an observer already, and it stays.
#[cfg(feature = "observer")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SetObserverError;

#[cfg(feature = "observer")]
impl std::fmt::Display for SetObserverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an observer of diagnostics is installed already")
    }
}

#[cfg(feature = "observer")]
impl std::error::Error for SetObserverError where Self: Send + Sync + 'static {}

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
    nothing_locked();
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
///
/// It ends a debug build with a lock held, also if somebody gathers: elsewhere nobody may, and then
/// this runs an observer or a logger.
#[doc(hidden)]
#[inline]
#[track_caller]
pub fn emit(event: Event) {
    nothing_locked();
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

    #[test]
    fn a_replay_keeps_the_level_of_the_first_failure() {
        let connection = ClientConnection::next(ClientPurpose::Application);
        let replay = |failure| Event::HttpReplay {
            connection,
            failure,
        };
        let tls = |failure| replay(HttpFailure::OriginTls(TlsCause::Tls(failure)));
        assert_eq!(tls(TlsFailure::Internal).level(), Level::Error);
        assert_eq!(tls(TlsFailure::Entropy).level(), Level::Warn);
        assert_eq!(tls(TlsFailure::Truncated).level(), Level::Debug);
        assert_eq!(replay(HttpFailure::Transport(None)).level(), Level::Debug);
    }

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
        // A late one is dropped with what it holds.
        let held = std::sync::Arc::new(());
        let late = std::sync::Arc::clone(&held);
        let refused = set_observer(move |_| assert_eq!(*late, ()));
        assert_eq!(refused, Err(SetObserverError));
        assert_eq!(std::sync::Arc::strong_count(&held), 1);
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
