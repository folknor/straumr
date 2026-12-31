# Changelog

All crates of the straumr family share one version and are released together. As long as
the version is 0.0.x, any release may change the public API, and Cargo treats every one as
breaking: raise the requirements on all straumr crates together.

## Unreleased

- Each crate now defines its own `telemetry::Event`. Observers receive a borrowed
  `straumr_diagnostics::EventRef`. Use `get::<straumr_tls::telemetry::Event>()` for
  a typed copy, or `retain()` for an owned event. TLS reports carry the original
  certificate facts and handshake agreement. A full report queue keeps the
  most severe and the last warning or error, and `ReportsOmitted` counts what it dropped by level. It
  takes the place of `ProcessReportsDropped` and `WsReportsOmitted`. `ProcessOwner::Helper` has the
  name of the program in place of the proxy's query. Thread and child process
  supervision moved to **straumr-host**, and the types of the numbers in events
  to `straumr_base::ids`.

- **straumr-crypto** and **straumr-tls** now use `straumr_crypto::signature::SignatureAlgorithm` for signing,
  verification and DER. Fit it to a public key with `with_key` or a signing key with `with_signer`.
  Verification takes signature bytes wrapped in `Signature`. `SignaturePolicy::permits` judges the fitted pair,
  including the PSS mask hash and salt length. Use `permits_name` to ask whether any signature under a name is allowed.

- **straumr-http-core**, **straumr-http**, **straumr-server**: The adaptive window of HTTP/2 could stop growing for good where the
  connection's window was small, or once the round trip had become longer. It grows now if more than half of the window arrives in a
  round trip, whatever earlier ones brought. A window update goes out once a third of a window is released and not half of it, so that
  a peer far away gets more out of a window of fixed size as well. That can take up to twice as many updates.
- **straumr-http-core**: `h2::conn::ReceivedRequest::forward` leaves out `proxy-authorization` and `trailer`, as forwarding to HTTP/1.1 does. The
  credential for this proxy went on to the next hop. It also drops a `100-continue` from a request without content, which
  the client then refused to send.
- **straumr-http-core**: The end of an HTTP/2 request body that went over `Limits::max_body` comes as `Event::BodyTooLarge` too. As an
  empty `Event::Data` or as `Event::Trailers` it said that what had been handed out was the whole body.
- **straumr-http-core**: HPACK decodes Huffman strings of ASCII in 60 to 75% of the time. A name from the dynamic
  table is borrowed once, where it was looked up to three times.
- **straumr-sftp**: `download_file` cuts a local file only if it is longer than the checkpoint. It cut one that it had
  just made too, and ext4 wrote each such file to the disk as it was closed. An empty file that stays empty keeps its time of change.
- **straumr-sftp**: On Linux a session that closes waits for a descriptor of its own process, where there is one: since Linux
  5.3, unless a sandbox refuses it. A blocking session asked again after up to 50 ms whether the process had ended, and
  on Tokio the end of any process woke every session that was closing. On Linux the Tokio driver
  registers for `SIGCHLD` only when it falls back to asking whether the process has ended.
- **straumr-sftp**: A blocking session that has failed no longer asks again and again for the last words of a process that has ended,
  on any system. It is told when they are complete.
- **straumr-sftp**: **Breaking change**: Without a configuration file too, known hosts follow the rules of `ssh` on every port. `HostKeyAlias` is no
  longer set for ports other than 22, so host certificates for the ordinary name verify there, and from OpenSSH 10.7 on a key revoked for the bare host is refused on
  every port. In exchange a key recorded for the bare host is accepted on a port that has none of its own, with every version of
  `ssh`. To keep ports apart, set the option `HostKeyAlias` to `[host]:port`, which was refused for these ports.
- **straumr-sftp**: The built-in askpass answers for the host that `ssh` asks about, also with the options `HostKeyAlias` and `HostName`
  or an IPv6 address that is not written in its shortest form. Such a login could be refused although the password was right.
  **Breaking change**: where the question cannot be foreseen, as with `CanonicalizeHostname` or a value in quotes, a password needs `SshConfig::askpass`, and
  `RequiredBy::UnforeseenPrompt` says so before anything runs. Some such settings worked before.
- **straumr-sftp**, **straumr-diagnostics**: The event `SftpKeyExchangeWarned` tells that `ssh` has warned of a connection without
  post-quantum key exchange, as it does since 10.1.
- **straumr-sftp**: What OpenSSH 10.7 says is understood if escaping makes it longer than 1,024 bytes. A refused login gave
  `Error::Connect` then. `SshConfig::user` says that OpenSSH 10.6 and later refuse a backslash, so
  that no password login as `DOMAIN\user` is possible with them, and `Length::UntilEof` that a server can refuse to open files in `/proc`.
- **straumr-crypto**, **straumr-ws**: Memory is wiped by a fill that the compiler cannot leave out, on x86-64 and AArch64, and a
  vector or string once and not twice. Since 0.0.2 the wiping had made sending WebSocket messages of 1 MiB almost three times as slow.
- **straumr-crypto**: Reading an RSA private key is about three times as fast, and signing with one RSA-2048 key on 8 or 16 threads
  4 to 8% faster. A private key of which two factors have a common divisor is refused with `InvalidKey`.
- **straumr-tls**: Reading a revocation list of thousands of entries takes about a quarter less time, and about half
  as long as before if its serial numbers are random. Reading a certificate takes a little less. What is refused, and with
  which error, has not changed.
- **straumr-tls**: A root that a `RootCertStore` has already is known by its bytes and not read again. That is most of the work where
  two sources share their roots, as `configured` finds them with `webpki-roots` and `native-roots`.
- **straumr-tls**: A CRL that a server staples no longer makes the client copy its whole `CrlStore` for the connection. The certificate
  of a delegated OCSP responder is read once and not twice.
- **straumr-tls**, **straumr-server**: **Breaking change**: `ClientPolicy::private`, `ServerPolicy::private` and `Acceptor::private` use
  SecP384r1MLKEM1024, whose curve the private profile also trusts for signatures. They had X25519MLKEM768. Update both ends together: an
  end with `private()` no longer connects to one with the public profile, or to one of 0.0.2 with `private()`. For a peer that has
  X25519MLKEM768 and not the new group choose `PrivateExchange::X25519MlKem768` in `private_with`.
- **straumr-tls**: An idle `TlsStream` holds no record buffers. It kept those of its handshake and of the largest records that went
  through it: up to 70 KB on the heap after one full record each way, where it holds 2 to 3 KB now, and little more in TLS 1.3 than in
  TLS 1.2. A stream reads up to 16,645 bytes at a time, not 16,384, so that a full record fits. `Connection::pop_into` and `recv_into`
  still trade buffers with their caller, but each `feed` allocates one for what it is given. The connections of a `ClientConfig`
  share what they offer.
- **straumr-tls**: A signer without a descriptor to wait for is noticed sooner. The pauses of `SignerPause` grow by an eighth each time
  and do not double, so a signature is found late by about an eighth of the time it took, and not by up to the whole of it. With a
  signer that takes 1 ms that is 0.04 to 0.07 ms where it was 0.8 ms. The signer is asked more often for it, nine times and not six.
- **straumr-proxy**: Each piece of blocking work of an asynchronous lookup runs on a thread of its own, `straumr-lookup`, and no
  longer on the pool of the `blocking` crate. A lookup could wait for ever if all threads of that pool waited for one: in a logger that
  asked for a proxy, or in a blocking client with a `ProxyConnector`. A thread that the system refuses is an error of
  that lookup, `Error::SettingsThread`, `ScriptFailure::WorkerStart` or `NativePacFailure::Worker`, the last on Windows too.
- **straumr-time**: **Breaking change**: `Backoff::new` also takes the part by which each pause is longer than the last one. 1 doubles them, as before.
- **straumr-tls**: `ServerConfig::with_alpn` gives the same configuration with other ALPN protocols, and builds nothing.
- **straumr-server**: An `Acceptor` serves the configuration that it is given and no longer builds two more from it, and
  each attempt of `set_identity` builds one and not three. With a key log each of them was reported as `TlsKeyLogEnabled`.
- **straumr-tls**, **straumr-server**: **Breaking change**: `tls::Info::client_certificates` is an `Option<CertChain>`, `None` for a client
  without certificates, and `as_slice()` gives what the `Vec` was. The server kept a second copy of the chain for each connection.
  Clones of a `CertChain` share its certificates, its `Debug` tells only how many there are, and `CertChain::into_vec` is gone.
- **straumr-server**: Large uploads over HTTP/1.1 are read in larger pieces, by every server. A peer that sends more than 4 KiB at a time
  had them read 4 KiB at a time. Now its connection gets a buffer of up to 32 KiB.
- **straumr-server**: On `web::blocking::Server` an asynchronous read of a body takes what has arrived where it is polled.
  Every such read gave its wait to another thread, also if there was nothing to wait for, and uploads of 64 KiB took five times as long
  as with a synchronous handler. On that server `upload_yield_every` counts reads that find something.
- **straumr-server**: On Tokio a synchronous handler gets up to 64 KiB of an upload in one go, if they are there, and the end of the body
  with the last of them. If the connection fails while more is read for it, what it was not given yet is lost.
- **straumr-server**: Forms are searched for their boundaries many times faster. **Breaking change**: `Part::data` and `Part::data_blocking`
  lend their piece as a `&[u8]`, and copy nothing. They gave a `Vec<u8>`.
- **straumr-server**: What is wrong with a multipart form no longer depends on how it arrives. One that was malformed ahead of
  `Limits::total` and longer than that was answered with 413 if it came in one piece, and with 400 if not.
- **straumr-server**: Pieces of an asynchronous body that are ready go out together, up to 16 KiB, over HTTP/1.1 and HTTP/2. Each was
  sent by itself, and 64 KiB in pieces of 64 bytes took about 30 times as long. Nothing waits for a piece that is not there. Of a body of
  known length only the last byte is held back until its source has ended.
- **straumr-server**: Connections of `blocking::Server` that rest, or whose handler waits in `blocking::Context::wait`, cost no CPU. Each
  woke 10 times a second, and 200 times with `cancel_on_disconnect`, where 1000 waits took more than half a core. The answer, the end of the
  client, a stop, an abort and the clock each wake the handler at once.
  **Breaking change**: `Context::wait` takes a `ReplyReceiver` and no `mpsc::Receiver`, which nothing but its sender can wake. Make the two ends with
  `blocking::reply_channel`, for one answer each: `ReplySender::send` consumes the sender. An answer that comes after an abort or the end of the connection's
  time no longer counts. `disconnect_poll_interval` is now how long a client is left alone that has sent something else than its end.
- **straumr-server**: On systems other than Linux a word to a thread of a blocking server can no longer be lost for want of memory. If that is all that could
  wake the accept loop, it ends with `PollWaitFatal`.
- **straumr-server**: Small replies over HTTP/2 take 4 to 8% less CPU. The server no longer goes through all streams of a
  connection for each block that it sends.
- **straumr-server**: An idle connection of the web servers takes up 6 to 10 KB, where it took 46 to 73 KB, and one of the Tokio server no
  longer takes more than one of the blocking server. A request over HTTP/2 on Tokio allocates less than half of what it did. Replies on
  connections that are kept alive are a little faster too.
  **Breaking change**: `web::Config::idle_buffer_timeout` is gone. A buffer above `idle_buffer_bytes` goes as soon as the connection has to wait for its
  next request, and not a second later. `idle_buffer_bytes` is 1 KiB by default and was zero.
- **straumr-http-core**: `ServerConn::shrink_idle_above` and `h2::conn::Connection::shrink_idle_above` go by the size of each
  allocation. The first kept or freed all of them by the input buffer, and the second replaced the list of fields whenever its limit was larger.
- **straumr-server**: With compression on, a buffered reply of up to 16 KiB is compressed ahead of its head. It has a `content-length` then, also in
  answer to HEAD, goes out in one write over HTTP/1.1 where it took four, and leaves an HTTP/1.0 connection open. If it gets no shorter it is sent
  as it is. Trailers of such a reply are dropped over HTTP/1.1, as they are without compression.
- **straumr-server**: A compressed stream gives what it has when its writer flushes, after each read of a synchronous reader, and when an
  asynchronous source has nothing for now. It held back up to 64 KiB of the body with gzip and 128 KiB with zstd, whatever the source did, so a slow
  one could end in `web::Config::silence`. `BodyFilter::flush` is new, for filters that hold something back.
- **straumr-server**: Threads no longer keep encoders of their own, up to two for each coding. All of them share the idle ones, up to 2 MiB for each core.
- **straumr-server**: The blocking servers and the test stub give a new connection a thread that has finished with another one, if there is any,
  and start none for it. The web server takes connections with one request each at twice the rate. On `blocking::Server` such a thread ends after ten
  idle seconds, and what a handler leaves in a thread local is there for later connections. The threads are named
  `straumr-worker` and no longer `straumr-conn`, and `ListenerEvent::NoThread` tells of them on every blocking server.
- **straumr-server**: On `web::blocking::Server` the waker of a handler that waits gives the connection to an idle thread itself, with no other
  thread in between. A waker never drops the application's clock any more, which it could where it outlived the server.
- **straumr-server**: An HTTP/2 connection of the blocking web server that is aborted while it reads says so. It could take the server's own
  shutdown of the socket for the end of the client.
- **straumr-server**: An HTTP/2 connection reports no head timeout if the server has stopped, or given its place to another peer, by the
  time that the head is found to be late. After a stop it says goodbye with a `PING` then, as at any other stop.
- **straumr-diagnostics**: **Breaking change**: `NamedThread::spawn_with` is gone, since nothing here uses it.
- **straumr-http-core**: The head of an HTTP/2 response takes two allocations, however many fields it has.
- **straumr-http**: A connection that is idle beyond `IdlePool::max_per_host` stays for a second and is not closed at once, so bursts
  of requests that come closer than that dial no more. When a connection has to make room, one of these goes first.
- **straumr-http**, **straumr-proxy**: With a PAC script, paths of a plain `http://` origin for which the script says the same share their
  connections. Each path had connections of its own, so requests to more paths than idle connections are kept dialled nearly every time. The client
  remembers the route of recent paths, each until it has not been used for `IdlePool::timeout`. **Breaking change**: `Connector::route` takes the place of
  `Connector::path_dependent`, with `RouteId`, `WeakRouteId`, `Routed` and `Routing`.
- **straumr-http**, **straumr-proxy**: Plain HTTP that a proxy forwards uses its connection to the proxy again, for requests to the same origin.
  It sent `Connection: close` and dialled for each request. The wait for the turn with a password has the time of `ProxyConnector::with_timeout`
  for each request. **Breaking change**: a `ForwardProxy` stays with its connection and gives a `ForwardRequest` for each request, which has what was in `ForwardProxy` before.
- **straumr-proxy**: With the settings of the system or a PAC script, a request that uses a connection again no longer prepares a lookup
  that is not needed. For plain HTTP that was about ten allocations and 6 KB.
- **straumr-proxy**: With a single active profile of NetworkManager its proxy settings take two starts of `nmcli` and not three. If a
  profile loses its settings while they are read, the next profile that has some counts. The answer was that there are none.
- **straumr-diagnostics**: **Breaking change**: `HttpRetirement::ForwardProxy` is gone, since no connection ends for that.
- **straumr-ws**, **straumr-tls**, **straumr-sftp**: A waker of your executor that panics as it is woken, and again as it is dropped,
  no longer ends the process. Neither panic comes out of a poll or of the wake by the stream below any more. The panic of a waker whose
  task was gone could end a TLS connection that was in order.
- **straumr-tls**: **Breaking change**: A name constraint for an IPv4-mapped IPv6 network is refused as malformed, in a certificate of a peer, in
  a root and when one is issued. Such an exclusion was read and held against nobody.
- **straumr-tls**: Certificates are held to the reader's rules for their extensions before anything is signed. A key usage that is
  forbidden for an ML-DSA key and a critical subject or authority key identifier are refused too, the latter with the new
  `ExtensionsRule::Critical`. `Subtree::from_names` makes the constraint for a URI from its host, where it took the whole URI, which no
  constraint can hold. `x509::OcspCheckError` is exported.
- **straumr-tls**, **straumr-diagnostics**: **Breaking change**: What goes wrong with the threads of the asynchronous drivers is `Error::Worker` with a
  `TlsWorkerFailure`, and `TlsFailure::Worker` in events. Checks of certificates and waits for signers share 1,024 threads, and 64 are kept for
  each, so neither can take all of them from the other. `VerifierStats` has new fields for that. The event `TlsSignerWaitLimitReached` tells
  of handshakes that got no thread to wait for their signer.
- **straumr-tls**: A certificate that is proven to be revoked is refused as `Revoked`, also if the search then runs into its limit for signatures.
- **straumr-tls**, **straumr-crypto**: The handshake secret and the seeds of ML-KEM are wiped where they lie, and a few more
  secrets with them. **Breaking change**: `from_seeds` of the ML-KEM keys borrows its `KeySeeds`.
- **straumr-tls**: **Breaking change**: `CrlStore` takes only a list that can decide something, with a `cRLNumber` and with signature parameters that can be
  read. Without them a list counted for nothing, and every certificate of its issuer was refused. `CrlStore::add` returns a `Result`.
  `add_der`, `add_pem` and `add_all_pem` refuse such lists, as `refresh` did.
- **straumr-tls**: CRLs of more than 16 MiB or 262,144 entries can be loaded and issued. `CrlStore::add_der_with_budget`, `add_pem_with_budget` and
  `add_all_pem_with_budget` take a `ParseBudget`. **Breaking change**: `CrlLimits` has a `budget` for `refresh`. A list from
  `CrlBuilder` was refused after it had been signed if it had more entries than a reader takes by default.
- **straumr-tls**: **Breaking change**: `CrlBuilder` writes the `authorityKeyIdentifier` that RFC 5280 asks for. `CrlBuilder::prepare` takes the subject key
  identifier of the issuer. `sign` derives it from the key.
- **straumr-tls**: **Breaking change**: `ConfigError::CrlsWithUncheckedTrust` refuses CRLs beside `Trust::dangerously_accept_invalid_certificates`, where nobody
  looked at them.
- **straumr-tls**: **Breaking change**: `RootCertStore::add_der` and `add_pem` return an `Admission`, which says whether the root is new, was trusted
  already, or was limited to some names by a bundle and no longer is.
- **straumr-tls**: `SystemTrust::skipped_count` gives the number of all roots and files that were left out. `skipped` gives the first 64.
- **straumr-tls**: `ClientConfig::with_alpn` and `ClientConfig::with_runtime` give the same configuration with other ALPN protocols, or with another
  clock, randomness or requirement of the extended master secret, and build nothing. `TlsConnector::new` uses the first, so
  `TlsKeyLogEnabled` is not reported twice.
- **straumr-tls**, **straumr-diagnostics**: **Breaking change**: `KeyLogStatus` has a `failure`, a `KeyLogFailure`, in place of `stopped`, `write_error` and
  `flush_error`, and no `Default`. `TlsKeyLogFailed` has the same `failure` in place of `write`, `flush` and `exhausted`. In both and in
  `EventSubject::KeyLog` a log is a `KeyLogId` and no `usize`. A log whose writer panics reports that it has ended. On systems
  other than Unix and Windows `file_keylog` fails with `KeyLogRefusal::UnsupportedPlatform`.
- **straumr-tls**: A failure of this side always sends the alert `internal_error`. Failed RSA and ML-DSA signatures and broken invariants sent others that
  blame the peer. A cipher suite of TLS 1.2 in a hello of TLS 1.3 is answered with `illegal_parameter` and not `handshake_failure`.
  A broken invariant is `Error::Internal`, with new variants of `InternalFault`, where some were
  `Error::InappropriateState`, which is for misuse alone now.
- **straumr-tls**: A TLS 1.2 server that repeats `supported_groups` in its hello, as some do, is no longer refused. The list is checked for its form and
  has no effect.
- **straumr-diagnostics**, **straumr-tls**: **Breaking change**: `CertificateRejection` tells `NotYetValid` and `OutsideValidity` from `Expired`.
  `RejectedIssuer` is gone: a certificate that could not be used as an issuer has its own fault there.
- **straumr-http**, **straumr-tls**, **straumr-ws**: **Breaking change**: A stream or a reader of a body that reports more bytes than it was given room for
  fails with `InvalidInput` and a `BadCount` everywhere. straumr-http and straumr-ws gave `InvalidData`. `TlsStream` says that the stream below it was at fault.
- **straumr-http-core**: **Breaking change**: Each comma in `Connection` and `Proxy-Connection` begins another option, also behind a quote, which has no meaning there.
  `Connection: "a, close` did not close the connection, and a proxy passed on the field named in `Connection: "x, x-secret`. `header_list` splits both that way too.
- **straumr-http-core**: The read buffer of `ClientConn` grows for a large body, as that of `ServerConn` does.
- **straumr-http-core**: An acknowledgment of `SETTINGS` counts only once these have left `output`. A request above `max_concurrent_streams` costs a control frame and
  no reset until the client has acknowledged the first `SETTINGS`, since it need not know the limit before.
- **straumr-http**: **Breaking change**: A redirect that keeps the method is followed to another origin only if the method is safe. Others are returned with the new
  `RedirectRefusal::CrossOriginMethod`, or `CrossOriginPrecondition` if a condition or an `Idempotency-Key` would have been lost. A `DELETE` with
  `If-Match` could reach another server without it.
- **straumr-http**: **Breaking change**: `Config::validate` refuses `SchemePolicy::HttpsOrLoopback` beside the `Unix` connector, which that policy passed over.
  `Connector::allows_loopback_bypass` says so for a connector of your own, and a wrapper has to ask what is inside.
- **straumr-http**, **straumr-proxy**, **straumr-ws**: **Breaking change**: `Target::connect` refuses with `InvalidRequest::Route` what a connector gave and the request cannot use: for `https` a stream
  that is neither authenticated for the origin nor `Hop::Opaque`, or a forward proxy, and for a tunnel another protocol than the one asked for. A
  connector that gave a plain stream for `https` had the request sent over it. `Target::connect_tunnel` gives `TunnelParts`, with no route in them.
  `TransportParts` has a `Security` in `security`, in place of `tls_peer`, `origin_handshake` and `plain`.
- **straumr-http**: A `TlsPolicy` and its clones build one configuration for all hosts, where each connection built its own. A factory with
  settings beside it no longer reports its key log twice.
- **straumr-http**: An idle HTTP/2 connection that the server closes without `GOAWAY` ends as `Retired` with `PeerClosed`, as with HTTP/1.1. It
  was reported as failed with `Truncated`.
- **straumr-time**, **straumr-ws**: `Budget` is new, the one number of attempts that are made in a row while a stream does nothing but interrupt them. A
  `TimedSocket`, an `exchange` and a blocking WebSocket then return `deferred()`, also before their deadline and for writes, flushes and the end of
  the output. They could hold a thread at full load. An interrupted wait does not count. `Operation::resume_paced` pauses where the clock of a stream runs ahead of the caller's.
- **straumr-ws**: **Breaking change**: The opening of a blocking WebSocket that such a stream cuts short ends at once, as a timeout if its time is over and otherwise with the new
  `Interruption::OpeningDeferred`. It looked for an answer of the server for up to a second, and an expired one could be no timeout.
- **straumr-ws**: **Breaking change**: `OriginPolicy::allow` refuses an empty list with `ConfigError::EmptyOrigins`. `Debug` of a `FrameHeader` shows whether there is a masking key and not
  the key. `DialError::Io` prints the same words as `Error::Io`.
- **straumr-server**: **Breaking change**: `headers::bearer` gives a `Bearer`, and `Basic` has no public fields. Neither shows what it holds. `Bearer::matches` and `Basic::password_matches` compare
  in constant time, and `expose` and `Basic::user` give the text. What `Basic` has decoded is wiped. `headers::require_bearer` is new and
  answers everything but the right token with 401 and a challenge.
- **straumr-server**, **straumr-diagnostics**: **Breaking change**: `ListenerEvent::HandlerRecovered` and `Event::ServerHandlerRecovered` are gone. `Recovered` and `ServerRecovered` tell of it with
  `Streak::HandlerWait`, at warning level. A recovery can no longer be told ahead of its failure, for registrations with the poller either.
- **straumr-server**: A blocking server that is dropped, or fails before it listens, marks its stop. Whoever waited for its `StopToken`
  could wait for ever.
- **straumr-server**: A malformed body stays a 400 on `blocking::Server` if its time runs out as it is read. It could be a 408.
- **straumr-server**: With compression on, a reply with a weak `etag` is compressed and keeps the tag. Any `etag` ruled that out.
- **straumr-server**: With `OnDisconnect::EndReply` the end of a client's input on HTTP/2 ends only the streams whose reply waits for its source, each as
  `Cancelled::InputEnded`. It ended the connection.
- **straumr-server**: Both servers begin the drain as soon as the listeners are closed. The Tokio server waited first until the paths of its Unix sockets were cleaned up.
- **straumr-server**: **Breaking change**: `Directory` takes a `files::ContentType`, which is checked when it is made. A bad media type was a 500 for each request.
  `Embedded::new` checks its media type by the same rules, parameters included.
- **straumr-server**: A handler can answer `HEAD` with `Response::content_length` and no body. To any other method that is a 500.
- **straumr-server**: **Breaking change**: `Reply::stream`, `Reply::writer` and the like refuse a response that has a body already, with `InvalidReply::ConflictingBodies`. They dropped that body.
- **straumr-server**: `App::permissive_cors` adds no `Vary: Origin`, since its answer is the same for every origin. `FileError::tail_bytes` is public.
- **straumr-proxy**: **Breaking change**: The location of a PAC script with a login, white space or control characters, also around it, is refused on every platform and with any features.
  Windows and macOS got the text as it was, and `pac_url` trimmed it. Write a space as `%20`.
- **straumr-proxy**: **Breaking change**: `PacScript::with_runtime` refuses `PacInputs` with a host name or a resolver for downloads, which it ignored, with `ScriptFailure::DiscoveryInputs`.
  `Resolver::validate` reports an environment (`ConfigOption::Environment`) and a source of settings that `pac_url` and `pac_script` do not use.
- **straumr-proxy**: If the process has no place for another lookup, that is `Error::LookupCapacity` also while a PAC script is loaded. It was
  `ScriptFailure::WorkerStart` there.
- **straumr-proxy**: Labels outside ASCII match in bypass entries with wildcards, such as `pc?.blå.office`. An entry with both in one label can match nothing and is reported as
  skipped. Errors that a settings reader passes on from another resolver are remembered only as long as their own kind allows.
- **straumr-sftp**: **Breaking change**: `AttrPatch` made from `Attrs` leaves out the size, so that copying the attributes of a file does not cut or extend another. Set it with `AttrPatch::with_size`.
- **straumr-sftp**: `Sftp::messages` still has the last words of `ssh` once the session is over. An upload that is refused before it begins does not bind its checkpoint. A listing with more than two
  dot entries is `Error::UnsafeName` with `PathFault::ExcessDotEntries`.
- **straumr-ws**, **straumr-server**: **Breaking change**: `Connection::id` and `ServerHandshake::connection` give a `ConnectionId`, which both crates export, and
  `AcceptPolicy::upgrade` takes one. They had a `u64` and a `NonZeroU64`. `ContextInfo::connection_id` of straumr-server gives it, so a handler passes `req.info().connection_id()`.
- **straumr-ws**: **Breaking change**: A malformed opening gets the status that every HTTP server here gives it: 505 for another version of HTTP, 501 for an unknown
  transfer coding and 414 for a long start line, where it was 400 or 431. Bad framing is `RequestRefusal::HttpHead` and no longer `UnexpectedBody`, which is
  for a request with a body. A server without memory for the opening answers 503 and returns `RequestRefusal::AllocationFailed`. It said nothing to the client.
- **straumr-ws**: The idle, `Ping` and message timers no longer fire up to a millisecond early. `flush` of the Tokio driver always flushes the stream, as that of the blocking
  driver does, also if the WebSocket has nothing to send.
- **straumr-time**, **straumr-tls**, **straumr-ws**: On Unix a blocking read of a bare socket whose connection the system has given up is the end of the
  stream, with `ConnectionAborted` and the `TimedOut` as its source. It passed for a timeout to go on from, and the next read
  said only that the input had ended. A `TimedSocket` told it already.
- **straumr-proxy**: `drive` ends the handshake for the same reason, with the error of the system. It gave `Progress::NotReady`. `Error::is_timeout` of
  **straumr-ws** is false for such an error.
- **straumr-http**, **straumr-server**: **Breaking change**: `Multipart` writes names and file names as browsers do, by the HTML standard: `"` as `%22`, CR as `%0D`, LF as `%0A`, and a
  backslash as it is. It wrote a backslash before quotes and backslashes, and a server that does not know that could take a part of a name for further parameters. Line breaks in a
  name were refused. The server reads a backslash in a name as itself too, where it left it out or refused the form. It does not decode `%22`.
- **straumr-http**: The reader of a request `Body` that has failed fails again if it is asked once more. It could say that the body had ended.
- **straumr-time**, **straumr-ws**: A blocking read that went on after a timer, and was then stopped by output that TLS still owed, keeps what was left of its
  read timeout. It started over, so a peer that took nothing for a while could stretch it.
- **straumr-time**: **Breaking change**: `foreign` and `discard_foreign` are gone. A waker that is cloned, called or dropped inside of a poll can no longer have that
  poll taken for one that was put off, or tell it of an output that another stream has lost. That held for some of the drivers only.
- **straumr-tls**: Received data is wiped from memory: the buffers in which records are decrypted, and what a stream keeps until it is read. `docs/security.md` says where that ends.
- **straumr-tls**: `TlsStream::try_convert_transport` is `try_map_transport` with the stream given back if it cannot change its transport, or if the conversion returns the
  transport. `into_goodbye` gives the transport and a last `close_notify`, if there is one that may be sent.
  **Breaking change**: `into_parts` refuses a stream whose transport an asynchronous close has begun to shut down, as `try_map_transport` does. It gave the transport away without a word of that.
- **straumr-tls**: **Breaking change**: `x509::RevocationReason` replaces `CrlReason`. It has no `Unspecified`, for which the reason is `None`, and no `RemoveFromCRL`, which is refused in OCSP
  responses too. `OcspResponseBuilder` could sign either. `from_u8` is private.
- **straumr-tls**: `OcspSingleResponse::sct_list` gives the SCTs that a responder has sent beside a status.
- **straumr-tls**: A TLS 1.2 identity on P-256 or P-384 also signs with the hash of the other curve, for a peer that lists no other. Such a handshake failed, although the signature policies of both ends allowed it.
- **straumr-tls**: **Breaking change**: An issuer whose key cannot have made a signature gives `InvalidSignature` whatever the two kinds are. For ML-DSA keys and RSA keys for PSS alone it was
  `UnsupportedAlgorithm`, which hid better reasons, such as that a certificate is self-signed. An X25519 key, which signs nothing, stays `DisallowedKey`. `signature_registry::resolve` returns `Err(Error::KeyMismatch)` for a known algorithm that does not fit. What is refused has not changed.
- **straumr-tls**: `Connection::is_handshake_complete` stays true if code of yours panics in a later step. A TLS 1.2 write whose key is used up says so also if the output queue is full. A client checks
  the `h2` that a TLS 1.2 server has chosen against what it has offered. Too many extensions are documented as the `Error::ExtensionLimit` that they are.
- **straumr-crypto**: **Breaking change**: The label `keccak_x4` of `kernels()` is `keccak_widest`.
- **straumr-http-core**: **Breaking change**: `Config::try_max_output` bounds field sections as well as data. A head or trailers may begin below it and go over it once. They had a fixed bound of 256 KiB, so one
  large body could hold them up for as long as it lasted. `Event::Writable` tells when a section that got `SendError::OutputFull` can be sent, for a refused request with the number that its stream would have.
- **straumr-http**: A request with more header fields than HTTP/2 takes in one section fails with `LimitKind::RequestFieldBytes`. It was reported as a broken invariant of this crate.
- **straumr-http**: **Breaking change**: If the reader of a request body gets no place or no thread, that is `ErrorKind::Local` with the new `LocalKind::ReaderAdmission` or `LocalKind::ReaderThread`. It was
  `ErrorKind::RequestBody`, as if the reader had failed. `Debug` and `OperatorError` name a reader that panicked or gave an impossible count.
- **straumr-http**: An idle HTTP/1.1 connection holds no input buffer. It kept what the largest responses had needed.
- **straumr-http**, **straumr-diagnostics**: The event `HttpRootJoinRefused` tells of a caller that found too many others waiting for the same load of TLS roots.
- **straumr-server**: **Breaking change**: If the last listener fails, the error has a `ServeFailure` with the listener's error and the `DrainReport`, which was lost. `ServeFailure::of` finds it. The `ListenerError`
  is the payload of its `error` and no longer that of what `serve` returns, except for a listener that could not be made ready.
- **straumr-server**: A connection that is aborted before it is accepted no longer makes its listener pause for `Admission::accept_retry`. A client that did so again and again could slow down the others.
- **straumr-server**, **straumr-diagnostics**: **Breaking change**: An upload that finds no thread is a refusal: the new `Refusal::Upload` in `Reply::refusal` and `ListenerEvent::Refused`, and no `Failure` or `Reply::error`. A `Refusal`
  inside an `io::Error` gives a 503 as a reply and not a 500. `Refusal::of` finds it, and `From<Refusal> for Reply` makes the 503. A timer that stops while a request waits for a place is
  `NoPlace::TimerStopped` and `ServerRefusal::PlaceTimerStopped`. It was reported as a thread that could not be started.
- **straumr-server**: **Breaking change**: The entity tags of `files::Directory` are strong, so that a client can resume a download with `If-Range`, `resume::download` of straumr-http among them. Files must be replaced and not edited
  in place, also under another name. `App::compress` leaves such replies alone, which concerns those of `open_release`: deploy compressed siblings.
- **straumr-server**: A connection whose `connection_timeout` is up while no head has begun ends without a `Failure`, on every driver and both versions of HTTP. It was
  `Cancelled::ConnectionDeadline`. One that has begun a head, or has a request under way, still is.
- **straumr-server**: The time of `write_timeout` begins anew once the client has taken everything there was. A stream of small events could use it up over many of them.
- **straumr-server**: `files::Directory` refuses a hidden name also if it is written with characters that some file systems ignore, or with one that they take for a dot: `%E2%80%8C.git`
  opened `.git` on HFS+, and in directories of Linux that fold case.
- **straumr-server**: With compression on, a 304 has the `Vary: Accept-Encoding` that its 200 has.
- **straumr-server**: A response head over 256 KiB on HTTP/2 is reported as a failure of the application and not of the server. Trailers behind a head that fills the output wait for room. They could reset the stream.
- **straumr-proxy**: **Breaking change**: An IPv4 address and its IPv4-mapped IPv6 form are the same host in a `ProxyAddress` and a `Target`. A password that a proxy had refused could go out to it again under the other spelling. What is dialled,
  sent and shown keeps its spelling.
- **straumr-proxy**: **Breaking change**: `SystemSettings::manual` ignores `<-loopback>` in the exceptions of the system, as a `Resolver` does. `SystemProblem::index` counts through all assignments to a slot, and
  `SkippedBypass::index` leaves out blank entries on macOS too.
- **straumr-proxy**: A forwarded request fails with `InvalidInput::DigestCredentials` at the first challenge if its username cannot be sent. Only the next request said so.
- **straumr-sftp**: The Tokio driver looks for the end of the connection before each call but `close`, which the blocking one always knew. A change could be sent to a server that had hung up, and was `Error::Unconfirmed` then where it is `Error::Closed` now.
- **straumr-sftp**: The text of a refused `symlink` names its target. `create_dir_all` has limits of its own, which are those it had: 1,024 missing directories, and 8 MiB for all their paths.
- **straumr-http-core**: **Breaking change**: `Request::header` and `Request::generated_header` take a `HeaderInput`, which was a trait of straumr-http, so that an `http::HeaderValue`
  keeps its mark as sensitive. A `TRACE` with such a value is refused, as over HTTP/2. For a type of your own that is `AsRef<[u8]>` implement `HeaderInput`. `HeaderInput::is_sensitive` is new.
- **straumr-http**, **straumr-proxy**: **Breaking change**: A failure of this side on the way through a proxy is `ErrorKind::Local`: with the new `LocalKind::LoginProvider` if a login provider failed for a reason
  of its own, and with `LocalKind::ProxyCapacity` for `Error::LoginCapacity`, `Error::LookupCapacity` and `Error::DigestCountExhausted`. They were `ErrorKind::Proxy`, as if the proxy were at fault. An NTLM proxy without
  Unicode is `ErrorKind::Proxy` and no longer `ErrorKind::Invalid`.
- **straumr-proxy**: **Breaking change**: A SOCKS 4 proxy is passed over for an IPv6 target, and the next route of the list is tried, a direct one included. That holds for an IPv6 address, and with `socks4` for
  a name that has only such addresses. The request failed, although the proxy had not even been dialled.
- **straumr-proxy**: **Breaking change**: `Proxy::with_header` refuses a SOCKS proxy with the new `UnsupportedFeature::SocksHeaders`. It took the field and never sent it, a `Proxy-Authorization` among them.
- **straumr-proxy**: **Breaking change**: A malformed login in a proxy URL is the new `InvalidInput::ProxyLogin`. It was `ProxyHost`.
- **straumr-proxy**: An asynchronous lookup joins a read of settings or a load of a script that is under way also if the process has no place for another. It failed with `Error::LookupCapacity`. A settings reader whose own
  thread asks for the settings that it reads fails at once with that error, where it could wait for two minutes.
- **straumr-proxy**: `drive` returns `Error::NotReady` if its stream puts off a read, write or flush (`straumr_time::is_deferred`), and can be called again. That ended the handshake.
- **straumr-proxy**: `ProxyTlsSetup` and `OriginTlsSetup` become an `io::Error` of the kind `InvalidInput`, where it was `Other`. `on_failure` is not called for a forwarded request whose URL makes no `Target`. It was told of
  the target of another request on that connection. `Error::InvalidSystemSettings` and `Error::KdeSettings` print words and no `Debug` text, and `SystemProblem` and `DesktopRoot` have a `Display`.
- **straumr-proxy**, **straumr-diagnostics**: **Breaking change**: `Event::ProxySettingsRead` has a `state`, a `ProxySettingsState`, in place of `origin`, `detect`, `script` and `proxies`. Settings that cannot be made sense of are
  `Unreadable` with a `ProxySourceProblem`, at `Warn`. They looked like settings without a proxy, although every proxied target is refused.
- **straumr-proxy**: On Windows and macOS a script that cannot be reached is reported once for each read of the settings, and not at every lookup. A search on Windows that finds no script is `DiscoveryCause::Empty`, at `Debug`, as
  on other systems.
- **straumr-server**, **straumr-diagnostics**: **Breaking change**: `Event::ServerRequestTimeout` has a `connection`, a `ServerConnection` with the server, in place of `id` and `listener`. The numbers are those of the request
  that the server got, also if a layer has replaced it.
- **straumr-server**: **Breaking change**: `App::request_timeout` answers with a 500 and `InvalidSetting::RequestTimeoutWithoutTokio` where nothing can interrupt the work: in `App::call_blocking`, and in an app that another one calls on
  `web::blocking::Server` or in `web::serve_connection`. The time was not kept there.
- **straumr-server**: `web::Request::http2_scheme` gives the `:scheme` of an HTTP/2 request. The server compares it with nothing, since a proxy that ends or adds TLS forwards another one than that of the connection.
- **straumr-server**: On `web::blocking::Server` an HTTP/2 connection that waits for room is no longer put off for 10 ms at a time because its handlers have woken it often. Only a socket that says it has room and takes nothing counts.
- **straumr-sftp**, **straumr-proxy**, **straumr-diagnostics**: **Breaking change**: If all places for child processes or blocking workers are in use, that is `Error::WorkerCapacity` in straumr-sftp, with the `limit`, and
  `WorkerFailure::Capacity` in straumr-proxy. It was a thread that could not be started. The event `ProcessCapacity` is new and tells of each process that was not started for this.
- **straumr-sftp**: The Tokio driver resolves the settings of an `SshConfig` before the session has a number, as the blocking one does. A wrong setting has no `Error::session` and no event `SftpEnded` there any more.
- **straumr-diagnostics**: A process that has to be ended is killed also if the system first interrupts and then fails to answer whether it still runs. It could stay for ever then, with its place. One is reported by
  `ProcessOutlivesKill` only if it was seen to run.
- **straumr-base**: The marks U+061C, U+200E and U+200F, which turn the direction of text, are escaped in the lines of `Event::line` and `OperatorError`, as straumr-sftp did already.
- **straumr-tls**, **straumr-http**, **straumr-server**, **straumr-sftp**, **straumr-time**: `Debug` and `OperatorError` show the reasons of more errors inside others, such as the name that a configuration refuses, why a CRL could not be
  refreshed, and at which step the setup of a socket failed. That last one no longer shows the text of an error of somebody else.

## 0.0.2 - 2026-12-28

- **straumr-server**: `files::embedded` sends a compressed variant to a client without `Accept-Encoding` if there is no
  plain one, gzip before br and zstd. It answered 406. For such a client `web::coding::ranked` gives all codings now, identity
  first. It gave identity alone, so whoever looks for a coding in the list, and does not take the first that there
  is, now finds it. `Reply::compress`, `App::compress` and `Directory` send the plain form as before, and an empty field still
  accepts nothing else.
- **straumr-http**: A gzip body in which a match reaches back before the first byte of its member is refused, as RFC 1951
  asks. The client gave zeros for it. Its gzip decoder is `zlib-rs` now, which no feature of another crate can replace, and
  `flate2` is no longer a dependency.
- **straumr-http-core**: A date with a year of two digits is in the past if it is more than 50 years ahead to the second,
  as RFC 9110 asks. `HttpDate::parse_unix_seconds` and `RetryAfter::parse` went by the year alone, so a date later in the
  fiftieth year was taken for one in the century to come, or refused for its weekday.
- **straumr-proxy**: In the `qop` of a Digest challenge only spaces and tabs count as white space, as in all of HTTP. Other
  white space of Unicode around `auth` was passed over.
- **straumr-server**: `ServerStats` has the numbers of a server, the same for every kind, and `connections()` of it
  says how many connections are open and how many of those are idle. The Tokio server could say neither.
  **Breaking changes**: `ShutdownHandle::stats()` gives it in place of `server`, `active`, `rejected`, `refused` and
  `dropped_events` of the handle, and `web::runtime::Server::stats()` in place of `admission_stats()`.
  `AdmissionStats` is gone. `active()` is `connections().open` now, a `u32`.
- **straumr-server**: An HTTP/2 connection whose next request has begun to arrive no longer counts as idle for a moment,
  in which it could lose its place to another peer. That holds for a request that comes as the last one ends, and for
  one on a connection that was idle already. What has arrived also counts before the time for it is judged.
- **straumr-server**: If a blocking server gets no thread for a connection, it tells of that before it gives the place
  of the connection back.
- **straumr-server**: If the time of a connection is up, or the server is aborted, while a parked session reads, the
  event says so. It blamed the application.
- **straumr-diagnostics**: `NamedThread::spawn_with` hands a value to a new thread, and gives it back with the error if
  there is none.
- **straumr-tls**: The text of `CertificateReason::ExactAnchorRequired` no longer advises to trust the certificate as itself.
  That did not help with a CA certificate that may issue others and was itself issued by another CA, which a
  `RootCertStore` takes as an issuer only. No certificate is judged otherwise than before, and `RootCertStore::add_der` says which ones are pins.
- **straumr-ws**: On Windows `shutdown`, `shutdown_with` and the Tokio `finish` no longer fail behind both Closes if
  the system says that the connection was aborted, which is how it can put it that the peer has left with a reset.
- **straumr-time**, **straumr-server** and **straumr-http**: On Windows a write to a socket whose output was shut down
  before is a `BrokenPipe`, as on every other system. With older versions of Rust, 1.95 among them, its kind said nothing,
  and the server could take a connection that it had ended itself for one that had failed.
- **straumr-http-core**: **Breaking changes**: `ServerConn::set_wipe`, `ClientConn::set_wipe`,
  `OwnedRequestHead::wipe` and `HeaderList::wipe` are gone, and `OwnedRequestHead::set_headers` no longer
  wipes the head that it replaces or one that it refuses. Only the engines of HTTP/1.1 could wipe their input
  by themselves, and neither `straumr-server` nor `straumr-http` turned that on. HTTP messages are not wiped from memory. `docs/security.md` says what is.
- **straumr-http**: What `basic` and `bearer` allocate for a login is wiped from memory. The buffers that a
  request is sent from are not.
- **straumr-tls**: `ClientConfigBuilder::max_certificate_message` and `ClientAuth::max_certificate_message`
  set how long the Certificate message of the peer may be, by a `CertificateMessageLimit` from 1 KiB to
  512 KiB. The default stays 128 KiB. No other limit of the handshake can be set.
  **Breaking changes**: `CertificateMessage` and `HandshakeMessage` replace `HandshakeReassembly` in
  `TlsLimit`, and in `TlsFailureLimit` of **straumr-diagnostics**. A message that is too long is refused at its
  header, and the peer hears `certificate_unknown` or `decode_error` in place of `record_overflow`. What
  follows a message in its record no longer counts against it.
- **straumr-tls**: A TLS 1.3 server that waits for an external signature refuses a handshake message of the client
  at its first byte. One that came in parts was taken if its end came after the signature.
  `Connection::tls_exporter` looks at its arguments only once the handshake is complete, in TLS 1.2 too, and before that is
  always `InappropriateState`.
  **Breaking changes** for error matching: `ProtocolFault::AfterEnd` and the variants `SecondRetry`, `MissingRetry`,
  `MissingRetrySuite` and `MissingStagedKey` of `InternalFault` are gone. Nothing can fail like that any more.
- **straumr-tls**: `ParseLimit::max` gives how many are read at most, and the text of a `ParseLimit` has the
  number too.
- **straumr-http-core**: A limit that a peer went over says which and how much it allows.
  **Breaking changes** for error matching: `PeerError::OverLimit` with an `OverLimit` (`limit`, `max`,
  `status`, `message`) replaces `StartLineTooLong`, `HeadersTooLarge`, `TooManyHeaders`, `FieldLineTooLong`,
  `ChunkLineTooLong`, `ChunkExtensionsTooLarge`, `BodyTooLarge` and `TooManyInterim`. `HeadersTooLarge`
  stood for a head, its fields, trailers and informational heads alike. `PeerError::limit` gives the
  `LimitKind`. `h2::conn::Rejection::OverLimit` holds an `OverLimit` too, also in place of `HeadersTooLarge` and
  `TooManyInterim`. `parse_request_head` and `parse_response_head` return a `ParseError`, which tells
  a slice with too few places (`FewSlots`) from a fault of the peer.
- **straumr-http-core**: **Breaking changes**: the setters of `h2::conn::Config` that have a range begin with `try_` and
  return an `InvalidLimit`, where they changed the value in silence, such as `try_stream_window` and
  `try_max_header_list_size`. No setting can be so low any more that no request or no answer could ever
  pass. `InvalidLimit` has a `Setting` and numbers in `u64`, and `Setting::bounds` has the ranges.
- **straumr-http-core**: `Limits::for_head` makes the limits for one byte budget over a whole head.
  **Breaking changes**: `max_head_bytes` holds for the head of a response as well. The limits on trailers, chunk
  framing and informational heads that are not set go down with that of the head, and no longer up with
  it. `UpgradeHeadScan` starts over if the buffer is shorter than before, and a budget of any size is taken as it is.
- **straumr-server**: **Breaking changes**: the setters of `Http2` that have a range begin with `try_` and return an
  `InvalidLimit`. `BodyError::OverLimit` and `FailureCause::OverLimit` are for a client that went over
  one of the `Limits`, which was `Malformed`. The process-wide diagnostics count it as `ServerCause::Limit`.
- **straumr-http**: **Breaking changes**: `ClientLimits::h2_streams` is a `u32`, and a
  `h2_response_header_list_size` over 16 MiB is refused where it was lowered in silence.
- **straumr-http**: **Breaking changes**: a time in `Config` is off with `Duration::MAX` and in no other way.
  `tcp_keepalive` is a `Duration` and `ping_interval` a `NonZeroDuration`, where `None` was off too. `connect_timeout`
  and `ping_timeout` are of the type `NonZeroDuration`, and `validate` no longer has to refuse zero.
  `body_limit` is now `decoded_limit`, a `DecodedBytes`, as in a `Request`.
- **straumr-http**, **straumr-proxy**, **straumr-server** and **straumr-ws**: **Breaking changes**: `Duration::MAX` is
  the only way to turn a time off. `DialOptions::keepalive`, `ProxyConnector::with_keepalive`,
  `Dialer::with_tcp_keepalive`, `TcpOptions::keepalive`, `TcpOptions::user_timeout_floor`,
  `TransportConfig::connection_timeout` and `web::Config::upload_total` are or take a `Duration`, where `None` was off
  too. `HeadTimeouts::idle` keeps its `None`, which says that the head timeout covers the wait.
- **straumr-time**: `NonZeroDuration::MAX`.
- **straumr-proxy**: **Breaking change**: `ResolverBuilder::refresh` takes a `Duration`. `Duration::MAX` keeps the first
  reading, which was `None`.
- **straumr-http**: A request over HTTP/2 whose future is kept and not polled, in a `select!` for one, no
  longer keeps others to the same host from a connection. They waited until their timeout, for a dial
  that nobody drove or for a turn that nobody took. On Tokio a dial that others wait for goes on without
  its caller, whose connector can be polled by another task then, and a turn that is not
  taken goes to the next. A dial that fails is told to all who wait for it at once, and after a fallback
  to HTTP/1.1 all of them go on at once.
- **All crates**: In builds with debug assertions, a crate ends the process with a message on standard
  error where it would take its own locks in a wrong order, or run code of the application with one held, such as
  a waker, a clock or a diagnostics observer. Either is a bug of the crate that can end in a deadlock. Builds
  without them check nothing.
- **straumr-tls**: `WriterKeyLog` drops the errors of its writer after it has unlocked it. One whose drop logged a
  secret again waited for itself for good.
- **straumr-server**: An error of the application that comes after another failure of an upload or a connection is
  dropped with no lock held.
- **straumr-http**: After a failed write the client waits up to a second for the head of an answer, and then for the
  body as long as that goes on. Only an answer that had come already was read, so a `413` could be lost to
  `ErrorKind::Transport`. That holds over TLS too, whether a write or a read finds out that nothing goes out any more.
- **straumr-ws**: After a failed write a WebSocket waits up to a second for what the peer still says, over TLS too: the
  opening of a client for a refusal, and a receive for messages and the Close. On Tokio only what the
  reactor told of within one turn was read, and a blocking WebSocket read nothing. The kind of the failure no longer matters. An
  alert of the peer is told in place of the failed write on an open WebSocket too. `finish` and `shutdown` do not wait. For an upgraded stream of
  `straumr-server` on the blocking driver call the new `blocking::WebSocket::with_bounded_reads`.
- **straumr-ws**: An opening whose stream fails a write with `TimedOut`, as the system does when it gives up on a connection,
  says that the stream has ended, with the timeout as its source. `is_timeout()` was true for it, although the time of the
  opening was not over, and a blocking client did not look for the server's refusal.
  **Breaking changes**: `blocking::connect_over` no longer looks for an answer once the request could not be written, since
  nothing would end that. `Punctual` requires `straumr_time::BoundedIo`.
- **straumr-ws**: An opening whose input ends together with its output fails at once. It read on past the end, which over
  a stream that does not repeat its end took up to a second. And if the time of the whole opening is over when the wait
  for an answer behind a failed write ends, every opening tells the timeout. `dial` and the Tokio `connect` could tell the
  error of the write.
- **straumr-time**: `ask_past_loss` is for a poll whose caller has a limit of its own for how long it waits after
  the output of the stream was lost, and `read_past_loss` for any read. A `TlsStream` goes on to wait for it, and says the loss
  beside that. A blocking read that has yet to find out goes through `read_until_loss`. `waits_past_loss`, `say_loss` and `news_of_loss` are
  for a stream that takes part, and `apart` for what a stream polls or wakes on the side. `LAST_ANSWER_TIME` is how long the
  clients here wait. `BoundedIo` is a blocking stream that keeps to the `Bound`s of its driver: `TimedSocket`, a `TlsStream` over one, the
  stream of `straumr_ws::blocking::dial` and the upgraded ones of `straumr-server`.
- **straumr-http**: `Error::connection_ended_without_input` says that the connection of a request is known
  to have ended before HTTP got anything from it.
- **straumr-proxy**: Where Boa runs PAC scripts, a server of scripts counts as unreachable for hanging up only if
  its connection was seen to end without a byte of HTTP. A TLS connection that breaks after the handshake
  is a failure now, as every failure of TLS is, and so is a request that could not be written while
  nothing more was known. Neither lets traffic go past the script.
- **straumr-proxy**: `BlockingTunnel::close` ends what is sent, which nothing could do before. An
  `https` proxy gets a `close_notify` by it. `Tunnel` says that it has to be closed too.
- **straumr-proxy**: No other route is tried beside a proxy whose first bytes had been read but not
  yet looked at when its part of the time was over.
- **straumr-proxy**: A head budget below 16 KiB also lowers the limits on the trailers and chunk
  framing of a `407`.
- **straumr-proxy**: When a response to CONNECT exceeds an HTTP limit, the error names the
  setting and its value. It used to say the reply was not HTTP.
- **straumr-ws**: A head with too many fields is told with the setting and its number.
- Each crate of the family requires exactly its own version of the others. For `0.0.x` that changes nothing. From
  `0.1.0` on, update all straumr crates in a lockfile together.
- **straumr-time**: **Breaking changes**: `Limit` is now `CutoffSource`, and `Waits` is `TransportWaits`.
- **straumr-http**: **Breaking changes**: in `socket`, `Wait` is now `DialWait` and `Waits` is `DialWaitObserver`.
- **straumr-time**: **Breaking change** for a transport with a `Watch` of its own: `Watch::wait` returns whether there may
  be input or room, or nothing but time has passed. `exchange` pauses for a transport that says twice in
  a row that it is ready and is not, and no longer for one that waits in short steps. After a pause it
  makes another step before it waits.
- **straumr-server**: A write to a stream that was taken over is tried again as soon as there is room, where it
  could pause first and then find its time over. A `read_slice` below a millisecond holds.
- **straumr-tls** and **straumr-proxy**: A handshake that is dropped while an asynchronous driver waits for the
  descriptor of a signer frees its thread within 100 ms, not 50. An evaluation of a PAC script by macOS looks as often at a
  clock of the application.
- **straumr-http**, **straumr-proxy** and **straumr-server** no longer depend on the crate `base64`.
- **straumr-proxy**: The user of a proxy as well as the password is wiped from memory, and so are the settings
  and variables they came in, the Digest and NTLM keys, and the messages, tokens and fields made of
  them. `docs/security.md` says what is covered and what is not. **Breaking changes**:
  `ProxyConfig::http`, `https` and `all` are a `SecretText`, made with `into()`, and `Exchange::step`
  returns a `LoginToken`, made with `into()` from a `Vec<u8>`. `Handshake::holds_secret` also says so of
  a request with fields of your own.
- **straumr-http-core**: `ClientConn::send_connect` writes a CONNECT straight to an `Output`, without a `Request`
  that has a copy of the login.
- **straumr-ws**: Freed buffers and masking keys are wiped by volatile stores. The compiler could have left out
  those it had before.
- **straumr-http-core** and **straumr-server**: Added `OwnedRequestHead::set_headers`, which takes fields of a
  request head away and puts others in their place, all at once. The version stays, and what the
  head says of the body and the connection follows from the new fields. A layer that decodes an upload passes on
  a head that fits with it, also for an HTTP/1.0 request without a `host`. `set_path` refuses a request line
  over the ceiling of 16 MiB with `UsageError::InvalidRequest`.
- **straumr-http**, **straumr-proxy** and **straumr-ws**: On Unix a name lookup that fails while this
  host is out of descriptors or memory is `DialError::Local`, with that as the error. It counted as a name that does not
  resolve, so the proxy was marked down and the next route tried, which can be a direct one. glibc says of a
  process that may open nothing more that the name does not exist.
- **straumr-proxy**: `Resolver::with_pac_tls` and `ProxyConnector::with_pac_tls` say how the HTTPS servers of PAC
  scripts are authenticated where Boa runs them, for one with a certificate of a private authority. Only the
  compiled-in roots counted, whatever the connector trusts. `shared_system()` fetches scripts by the trust of
  the machine. `HttpConnector::shared_without_roots` no longer says that it makes no TLS connection for a script.
- **straumr-proxy**: What went wrong on this side is no longer remembered as a fault of a PAC script or of the
  settings: a TLS policy that cannot be used, a host out of descriptors or memory, or a lost thread that read a
  helper's output. The next lookup tries again.
- **straumr-proxy**: A PAC script in Boa that asks for a name while this host cannot look it up, for want of
  descriptors or memory for one, gets an exception. It was told that there is no such name, and could send a request
  past the proxy for that. If the script does not catch it, the lookup fails with `ScriptFailure::Limit`, and the next one
  tries again. Within one call a script is told the same of such a name each time.
- **straumr-proxy**: A connection whose future is kept and not polled, in a `select!` for one, no longer keeps
  others from trying a proxy password that was not seen to work yet, nor from the places for lookups. Those that wait
  for the password go on with the attempt that has it, so the futures of a `Network` can be polled by the
  task of another connection. No password is sent twice for that. A forwarded request takes its turn when it is there
  and no longer when its connection is opened, so an open connection without a request holds up nobody.
- **straumr-http**: Added `ForwardProxy::poll_ready`, by which a proxy that takes requests in absolute form lets a
  request wait. The connection and the times of the request go on meanwhile. A driver of your own has to
  poll it before `authorize`: `straumr-proxy` fails with `Misuse::NotReady` otherwise.
- **straumr-proxy**: **Breaking changes**: `FileFailure`, `SettingsProgramFailure`, `MacOsSettingsFailure` and
  `NativePacFailure` have one variant `Worker` with a `WorkerFailure` (`Capacity`, `Stopped`, `Start`) for what can
  happen to a thread. It replaces `ReaderCapacity`, `WorkerStart` and `Stopped`, and `CfNetworkCapacity`,
  `CfNetworkThread` and `CfNetworkPanicked`. `ScriptFailure::WorkerStart` and `WorkerFailure::Start` hold the system's
  error, which is their source. `ScriptFailure` and `NativePacFailure` are no longer `Clone`, `Copy` or comparable.
- **straumr-http**: A request could begin on a reused TLS 1.2 connection whose server had said goodbye and
  took nothing any more, and failed there, as one that may have been sent. The streams of `TlsPolicy::connect` and
  `TlsSession::open` no longer wait with their end until our answer to that goodbye is out, nor do those of
  **straumr-proxy** to an `https` proxy too. Close such a stream, and do not only drop it. A connector that opens a
  `TlsStream` of its own needs `end_before_answer`.
- **straumr-ws**: The blocking stream of `dial` looks once more when its time is up, and again if that read was
  put off. It could report a timeout with input there. On Tokio, a read that TLS below put off is no silence
  of the peer. Over a stream that is not Tokio's, a task that has used its share of a turn is woken again, where its
  timers could sleep on.
- **straumr-ws**: `ClientOpening`, and with it every client here, wipes what it collects of the server's answer
  from memory, and a `Refusal` the values of its fields. They can hold a cookie.
- **straumr-diagnostics** and every crate that reports to it: An event says which connection, session or
  server it is about, by a number that is unique in the process. **Breaking changes**: all events of HTTP
  connections, WebSockets and SFTP sessions have one, and so has `ProxyRoute`. `Event::subject()` gives it for any
  event and `Event::judgement()` that of a certificate's judgement. `ServerEvicted` comes for each
  connection, and `ServerPollRegistrationFailed`, `ServerTaskPanicked` and the events of the stub have a
  `ServerConnection`. `ServerRequestTimeout` has `id` and `listener`, `ServerRejected` a `total`, and the
  events about a process its `pid`.
- **straumr-diagnostics**: A failure of TLS is told as what it is, in the same words by every crate: an alert
  with its code, a refused certificate, nothing in common, a broken rule, a limit, a signer that failed and so on.
  A failure of this side is a warning, and one of its key or of the engine an error. **Breaking
  changes**: `ServerCause::Tls`, `ProxyRouteFailure::ProxyTls` and the new `ProxyOriginTlsFailure` hold it.
  `HttpTlsFailed` is gone, since the end of the connection or of its dial says the same.
  `CertificateRejection::Malformed` has the field and the rule that were broken, also for an intermediate that
  another path did without. `tls::Error::diagnostic()` of **straumr-tls** gives the words for a connection of your own.
- **straumr-tls**: A TLS 1.2 server without a certificate, and a list of too many, are told as
  `TlsPeerRefused` like any other refusal.
- **straumr-diagnostics** and **straumr-http**: `HttpTlsEstablished` says what TLS with an origin has settled on a
  connection that was dialled for the HTTP client or a WebSocket: version, cipher suite, group and whether there was
  a retry, with the number of the connection. `Event::handshake()` gives it. **Breaking change**:
  `TlsServerSelected12` is gone. It named no connection, and came before the handshake had gone on.
  `HandshakeInfo::diagnostic()` of **straumr-tls** gives the same for a connection of your own.
- **straumr-diagnostics**, **straumr-server** and **straumr-proxy**: `ServerTlsEstablished` says the same of a client of
  a listener, and `ProxyTlsEstablished` of an `https` proxy, once for each connection to it. `Event::handshake()` gives
  it for all three.
- **straumr-diagnostics**, **straumr-http** and **straumr-proxy**: The events of an HTTP client and of a route say whose
  client it is, so the fetch of a PAC script is no longer told like a request of the application. **Breaking change**:
  their `connection`, that of a `ProxyRoute`, `Error::connection()` and `DialContext::connection()` are a
  `ClientConnection`, with the number as its `id` and a `purpose`, `Application` or `PacScript`.
  `Event::client_connection()` gives it. `EventSubject` and the events of a WebSocket keep the number alone.
- **straumr-tls**: The `io::Error` of a failure of this side is of the kind `Other`: a signer that failed, no
  randomness, no time, a verifier that could not check, or a write that the session refuses. It was `InvalidData`, as if
  the peer had sent something wrong, and still is for what did not work out with the peer. `tls::Error::into_io` makes
  the same of an error of your own connection, and `TlsFailure::class()` of **straumr-diagnostics** says which it is.
- **straumr-tls** and **straumr-http**: **Breaking changes**: the rule for the keys of certificate authorities is
  set in the policy and nowhere else. `ClientConfigBuilder::issuers`, `ServerConfigBuilder::issuers` and
  `TlsPolicy::with_issuer_policy` are gone. Use `ClientPolicy::issuers` or `ServerPolicy::issuers`, and
  `TlsPolicy::with_client_policy`. A factory of `TlsPolicy::custom` sets it in the policy it uses, which nothing
  replaces any more. `CertificatePolicy::with_issuer_policy` stays.
- **straumr-tls**: A path with many certificate policies that are mapped to each other is judged like any other. It
  was refused if working them out took a tree of more than 1000 nodes, and now takes none. **Breaking changes**:
  `CertificateReason::PolicyNodes` is gone, and `CertificateRejection::PolicyNodeLimit` of **straumr-diagnostics**.
- **straumr-tls**: On Windows `file_keylog` makes a file with permissions for the effective user alone, and refuses one
  that is there already and lets others in. It checked neither, so a new file had the permissions of its directory.
  **Breaking change**: on a system that is neither Unix nor Windows it fails with `Unsupported`. Open the
  file yourself for `WriterKeyLog::new`.
- **straumr-tls**: **Breaking changes**: the number in a `SignatureScheme` and an `ExtensionType` is
  private. `codepoint()` gives it, and `from_codepoint` the scheme or extension of a number that has a name here.
- **straumr-crypto**: `AeadKey::aes_128_gcm`, `aes_256_gcm` and `chacha20_poly1305` take a whole key.
  **Breaking change**: `Prk::from_output` takes an output of the digest, in place of `from_secret`, which took a slice of any length.
  `Prk::into_output` gives it back.
- **straumr-http-core**: `ServerConn::would_hand_off` says whether a status would give the connection to
  another protocol, as an answer to the request at hand.
- **straumr-server**: An HTTP/2 connection that has failed, and whose client does not leave after that, is told as
  one failure. A second one could follow in `Phase::Linger`.
- **straumr-server**: An HTTP/2 connection with requests under way takes no other once its server has stopped. One that
  had come in the same read could still get to the application.
- **straumr-server**: A worker that writes a body hears why it has ended, also if a layer has taken that body out with
  `Reply::into_reader` and sent the reader on with `Reply::stream` or `Reply::sse`. If a filter failed or the body was
  too long, it got a bare `BrokenPipe`.
- **straumr-http**: `HttpDialFailed` comes once for a dial, with its number, stage and cause, where every address refused
  for one. It said nothing but that there was a failure. `HttpFailure` has the kind of an I/O error and tells
  silence, no route and a refusal apart. `HttpRetirement` tells a closed pool, a request that was given up at the
  handover (both were `PoolDropped`) and an origin over the limit apart. **Breaking changes**:
  `DialContext` holds the `DialOptions` and the number of the connection, `Target::context` replaces
  `Target::options`, and `resolve` and `dial` are methods of it. `Error::connection()` gives the number, also of a dial that failed.
- **straumr-diagnostics** and **straumr-http**: `HttpConnectionOpened` says that the client has a connection, which
  version of HTTP it wanted and which it got, so a fallback to HTTP/1.1 is told. `HttpConnectionRetired`
  has the `protocol` and how many `requests` began. **Breaking changes**: its `end` is an
  `HttpConnectionEnd` in place of `reason` and `failure`: `Retired` with a reason, or `Failed` with the
  failure and an `earlier` reason. `HttpRetirement::Failure` stood for three things. A server that got too many responses
  wrong is `ResetsSpent` now, and one that takes the output too slowly `OutputStalled`. `PumpEnded` is gone, and so is
  `HttpPingTimeout`, which only repeated the end of its connection.
- **straumr-http**: A failed write on an HTTP/2 connection that nobody used at the moment is told as the failure that
  ended it. The event had no failure.
- **straumr-http**: A server that floods an HTTP/2 connection with `CONTINUATION` or control frames, or
  does not take the answers to its frames, has reached a limit of the client. **Breaking changes**: that is
  `ErrorKind::Limit` with the new `LimitKind::H2Continuations`, `H2ControlFrames` or `H2UnreadAnswers`, and no longer
  `ErrorKind::Protocol`. `HttpFailure::Limit` of **straumr-diagnostics** names the limit, an `HttpLimit`.
- **straumr-proxy**: **Breaking changes**: `Lookup::context` and `Dial::context` replace `options`. A PAC script
  whose name no server could say anything about is `ProxyPacShortage::NameUnavailable`, and a helper that
  the application reaped `ProxySettingsFailure::Reaped`. `ProxyOriginTlsFailed` always has a route, and is not told of a policy
  that gives no session.
- **straumr-ws**: `Connection::id()` and `ServerHandshake::connection()` give the number that the events have.
  **Breaking changes**: `AcceptPolicy::upgrade` takes that of the HTTP server's connection, or zero for a new one,
  `AcceptPolicy::connection` takes the request, and an `Acceptor` is for one opening and no longer `Clone`.
- **straumr-sftp**: `Sftp::session()` and `Error::session()` give the number that the events have. **Breaking
  change**: `Error::Protocol` has the fields `violation` and `session`.
- **straumr-server**: Every server gives its requests the same stop. `ContextInfo::stop` is a `StopToken`,
  which async code awaits with `stopped()` on any executor, on `web::blocking::Server` too. A `StopSource` makes one
  for a connection of your own, and `ShutdownHandle::token()` gives that of a blocking server. **Breaking
  changes**: `ContextInfo::shutdown` and `ContextInfo::stopping` are gone, `stop` is no `Option`, and
  `StopToken` is at the root of the crate, with `wait(timeout, &clocks)`. A stop cannot be taken back.
  `web::serve_connection` ends with the stop it is given, as that of `web::runtime` does. It passed it on
  to the handlers alone.
- **straumr-server**: The threads that no server owns can be chosen. **Breaking change**: `web::serve_connection` and
  `web::runtime::serve_connection` take `Resources` in place of the `EventSink`, which holds that and the `Threads` for
  synchronous work, and is made with `sink.into()` for those of the process. `Threads::shared()` gives
  these. `Reply::with_workers` gives the synchronous body of a reply `Workers` of its own, a limit with threads.
  `NoWorker::Full` no longer says that it is the application's limit.
- **straumr-server**: **Breaking changes**: `ListenerEvent::PollRegistrationFailed` has a `listener`, and
  `TaskPanicked` the `id`, `peer` and `listener` of its connection.

- **straumr-tls**: A server, `peek_client_hello` and `ClientHelloPeeker` refuse a `server_name` with an
  empty host name, an entry that is cut off or two names of one type. They took the first name and
  did not read on, and an empty one was `Some("")`.
- **straumr-tls**: A client that offers TLS 1.2 and 1.3 ends the handshake on a `user_canceled` at the fatal
  level before the server has chosen a version, as TLS 1.2 has it, with `Error::OfferRefused`.

- **straumr-tls** distinguishes local TLS failures from peer refusals.
  **Breaking change** for error matching. Invalid exporter arguments now give
  `Error::Exporter`, broken engine invariants give `Error::Internal`, and
  `Error::RsaSigning` retains the RSA cause for signing failures that used to
  give `HandshakeFailure`. The ureq connector treats these as local failures.
  Wire alerts are unchanged.

- **straumr-tls**: A limit of ours that a connection reaches has a name.
  **Breaking change** for error matching: `Error::Limit` holds a `TlsLimit` and replaces `PeerFlood`,
  `QuietLimit`, `PlaintextBufferFull` and `TooManyRecords`. It is also what a ClientHello, a list of
  extensions, what a client reads before it knows the version, a retry cookie, handshake messages such as a long certificate chain, or skipped early
  data past a limit give now, which were `Decode`, `IllegalParameter`, `RecordOverflow`,
  `BadRecordMac` or `UnexpectedMessage`.
  One of our own that cannot be built is `Error::Internal`, which the ureq connector treats as a local
  failure. Wire alerts are unchanged.

- **straumr-tls**: A peer that breaks a rule of TLS is told apart by that rule, such as "the key share of the
  ServerHello is for a group without a share in the last ClientHello". **Breaking change** for error matching: `Error::Protocol` holds a
  `ProtocolFault` and replaces `Decode`, `IllegalParameter`, `UnexpectedMessage`, `HandshakeFailure`, `RecordOverflow`,
  `PeerMisbehaved`, `MissingExtension` and `UnsupportedExtension`. `ProtocolFault::alert` has the alert that they stood
  for. `Error::UnsupportedVersion` holds a `VersionFault`, which says why there is no version to speak.
  `tls::ExtensionType` is public. What is refused, and which alert is sent, is unchanged.

- **straumr-tls**: **Breaking changes**: a signature algorithm is a `signature_registry::AlgorithmId` and no trait
  object. `verify`, `verify_with_params` and `x509_oid` are its methods. `find_by_oid`, `find_by_tls_scheme`
  and `resolve` return it, `SignaturePolicy::permits` takes it, and `AlgorithmId::ALL` replaces `ALGORITHMS`. The trait
  `SignatureAlgorithm` and `find_by_id` are gone. In `x509::SignatureAlgId`, `RsaPkcs1`, `RsaPss` and
  `Ecdsa` have a `HashId`, so `EcdsaSha256` is `Ecdsa(HashId::Sha256)`. What is accepted is as before.
- **straumr-tls**: A malformed certificate, request, CRL, OCSP response or list of SCTs is told by the rule
  that it breaks. **Breaking change** for error matching: `x509::Error::Malformed` holds an `x509::Fault`,
  such as `EmptyAltNames` or `Name(NameField::Issuer, NameRule::Control)`, and its message is the sentence of the
  rule. It was "malformed X.509 structure" for all of them. The fields and rules are in `x509::fault`. The builders give
  the same faults. What is refused, and which alert is sent, is unchanged. `CrlReason::from_u8` returns an
  `Option`, since a number that is no reason breaks no rule by itself.

- **straumr-tls**: A certificate, an OCSP response or a responder's certificate whose signature does
  not verify says what the verification found, with the `x509::Error` as the source, such as an ECDSA
  signature that is no DER. **Breaking changes** for error matching: `CertificateReason::InvalidSignature` holds an
  `Option<x509::Error>`, `None` where only the system knows, and `OcspCheckError::InvalidSignature` and
  `ResponderSignature` hold an `x509::Error`.
- **straumr-tls**: A certificate whose critical `certificatePolicies` have a qualifier that RFC 5280 does not
  define is no longer called malformed. Path validation refuses it as before, now with
  `CertificateReason::UnsupportedCritical`, or `StoreError::UnsupportedCritical` for a root.
  An intermediate has that inside `RejectedIssuerCandidate`. `Certificate::parse_der` and `Identity::new` take such a
  certificate, as they take one with an unknown critical extension. **Breaking change**:
  `x509::Fault::CriticalQualifier` is gone.
- **straumr-tls**: A certificate whose critical `subjectAltName` has an `otherName`, `x400Address`,
  `ediPartyName` or `registeredID` can be read, by `Certificate::parse_der` and `Identity::new` too, such as a client
  certificate with nothing but a user principal name. Whoever verifies one refuses it as before, now with
  `CertificateReason::UnsupportedCritical`, or `StoreError::UnsupportedCritical` for a root, where it was
  `UnsupportedName`. `RootCertStore::is_distrusted` recognises one.
- **straumr-tls**: The certificate of an OCSP responder is refused if its `id-pkix-ocsp-nocheck` is critical and
  holds something else than NULL. It only had no exemption from CRLs.
- **straumr-tls**: An installed file of roots whose text begins with the digit 0 is read as PEM. It was taken for DER and
  refused as a whole.
- **straumr-tls**: `Identity::new` also refuses a certificate signed under the identifiers of
  the OIW for DSA with the first SHA or SHA-1 and for RSA with MD2 or MD5 (1.3.14.3.2.21, 28, 24
  and 25), which it took for unknown ones. An OCSP response is refused if the name of its responder is
  no name, or a certificate in it no SEQUENCE. One with a row under an unknown hash algorithm is
  read whatever parameters that has.
- **straumr-crypto** and **straumr-tls**: a value of an unknown type can have a tag number of 31 or
  more in an attribute of a request or a PKCS#8 key, in a policy qualifier and in a name, where the last
  is `UnsupportedName`. An unknown digest in PSS parameters or an unknown PRF in an encrypted
  key is `UnsupportedAlgorithm` whatever parameters it has.

- **straumr-server**: The channel of `with_events` also has what the server says of itself, which only
  the process-wide diagnostics had, without saying which server it was. `ListenerEvent` gains
  `PollWaitFailed`, `PollWaitFatal`, `PollRegistrationFailed`, `Evicted` with the ids of the connections,
  `Stopping`, `Drained` and `TaskPanicked`. A channel without room for the last events of a server counts
  them in `dropped_events`. A failed wait, and a socket that the system does not watch, is told once until
  it works again, in the diagnostics as well. A blocking server tells of a stop once it runs, in
  order, and no longer from the thread that stops it. A Tokio server whose future is dropped
  says that it stops, and tasks that it has aborted are no `ServerTaskPanicked`.
- **straumr-server**: The blocking and the Tokio servers admit, evict, turn away, stop and drain by the same
  code. A Tokio server tells `Drained` once the connections that it cut off have ended, behind their failures,
  and not at all if it is dropped before that. Its `drain_timeout` counts from the stop. Every server accepts from its listeners in turn, and gives a place that comes
  free just as somebody connects to whoever has waited, and that peer a place in the queue. If a
  blocking server panics, those that waited are counted as rejected too.
- **straumr-server**: An error that two sides get, such as a reply's producer and the report of the
  connection, keeps more of its types as the direct payload, among them `InvalidSetting`, `HandoffRefused` and
  `PathError`. A timeout or a cancellation below TLS is recognised in it too.
- **straumr-server** and **straumr-diagnostics**: Several servers in a process can be told apart.
  **Breaking changes**: the `id` of a connection is unique in the process and no longer counts from one in
  each server. `next_connection_id` gives one for a stream of your own. Every event of a server in the
  diagnostics has its number, `server`, which is also `ServerStats::server`, and those about a connection have a `ServerConnection` in place of `id` and
  `listener`. `ServerAcceptRetry` has its listener, `ServerPollWaitFailed` says what for, and
  `ListenerEvent::LingerLimit` has the peer and the listener. The blocking web server has the field
  `listener` for the first number, as the Tokio one has, and `blocking::Server` has `with_listener`.
- **straumr-server** and **straumr-diagnostics**: More of what matters to an operator is told.
  `ListenerEvent::Listening`, or `ServerListening`, says on what a server listens and whether by TLS.
  `Recovered`, or `ServerRecovered`, says that a listener accepts again or that a wait has worked again. The
  diagnostics warn of a `with_events` channel that is full (`ServerEventsDropped`), and with
  `ServerIdentityAges` of a certificate that a `tls::Acceptor` serves and that is not valid yet, over, or in
  the last tenth of its time. A server that cannot start has no events of its end any more.
- **straumr-tls**: Added `ServerConfig::clock`.

- **straumr-http**: Name lookups by the system and the loading of configured roots run on threads
  of their own with either driver. They ran on the pool of the `blocking` crate or on Tokio's,
  depending on what other crates had enabled. `BLOCKING_MAX_THREADS` and `max_blocking_threads` no
  longer count for them. `ClientLimits::dns` limits the lookups, and 16 loads of roots can run at a time
  in the process. Tokio's paused clock does not wait for either. Connections that wait for
  the same load of the roots share its failure, where each of them loaded again in turn.
  **Breaking change**: `Driver` has no `Default`. Name the driver.
- **straumr-tls**: **Breaking change**: `RootCertStore::configured` fails with a `RootsError`, which
  is there in every build and has the variant `NoSource`. It converts into an `io::Error` with
  itself as the payload, and has a `kind`.

- **straumr-ws** runs Tokio stream and clock callbacks outside driver locks. Both
  halves expose `stats`, `state` and `limits`. Use `RecvHalf::reunite` to recover
  the socket. If a receive is polling, `SendHalf` can buffer one `Sink::start_send`
  item until that poll ends. A refusal then reaches the next sending operation.
  Flush to learn the outcome.

- **straumr-ws**: **Breaking change**: a send that finds no memory is refused with
  `CallRefusal::AllocationFailed`, and the connection goes on. `WsError::AllocationFailed` is only
  for a connection that has ended, so `WsError::close_code` is `None` for every refused call.
  `Connection::release_memory` no longer loses an allocation failure that the next poll has to
  tell. `WsUrl::parse` gives `UrlError::MalformedScheme` for a name that no URI scheme can have,
  such as `1ws`, where it gave `InvalidScheme` for some.

- **straumr-proxy** uses `gethostname` for portable WPAD on FreeBSD, NetBSD,
  OpenBSD and DragonFly BSD. Desktop helpers now get `CHARSET=UTF-8` even
  with a pinned environment, so GLib can print non-ASCII settings when the
  requested locale is missing.

- **straumr-proxy** reports nothing in the middle of a lookup any more. A refused thread, the
  redirect of a script and whatever else happens while the settings are read or a script is
  fetched or asked come once the result is there, so a logger can use the same resolver.
  A `SettingsSource::reader` gets that for what it calls of straumr-proxy and straumr-http on its
  own thread.
- **straumr-http**: What a load of installed or bundled roots has to report comes once the roots are there for everybody.
  A logger that asked a resolver whose script needs the same `TlsPolicy` waited for itself, until the time
  for the lookup was up.
- **straumr-diagnostics**: `set_observer` takes a closure too, which can hold the sender of a channel for one.
  **Breaking change**: it returns a `SetObserverError` in place of the observer that came too late, which is dropped.
- **straumr-proxy**: An observer or logger that hears of an unreadable entry in `NO_PROXY` while
  `ProxyConnector::shared` is made for the first time can use the shared connector for its lookup. It waited for itself.
- **straumr-diagnostics** says in one way what an observer or logger may have straumr do: nothing but
  a synchronous proxy lookup.
- **straumr-proxy**: A panic in the PAC engine is `ScriptFailure::Engine` and ends one question. It was
  `NoAnswer`, and set the script aside for 30 seconds.
- **straumr-proxy**: A proxy that has answered somebody is not marked down for the silence of a
  connection that had begun before that. It was if nothing was held against it by then.

- **straumr-tls** caches certificate fields on inspection. An unsigned certificate can still
  be inspected. **Breaking changes** in `x509` follow.
  - Pass the `VerifiedRequest` returned by `verify_self_signed` by reference to
    `Certificate::issue_from_csr`. The issuer still has to authorise the names and role.
  - Issuance accepts `SerialNumber` and `u64`. Pass a `SerialNumber` to `CrlBuilder::revoke`
    and a `CrlNumber` to `CrlBuilder::crl_number`. A list lends its number, which has a
    `successor`. New serials and list numbers can have up to 159 bits.
  - `GeneralName::Ip` and `subject_alt_ips` use `IpAddr`. `IpSubtree` exposes the address
    and prefix length and tests membership with `contains`.
  - `Time` is `Copy`. Use `to_unix_checked` in place of `to_unix` and `Display` in place
    of `as_str`. The year now has at least four digits in text. The DER forms are unchanged.

- **straumr-crypto** is a new crate with the cryptography that was part of straumr-tls.
  **Breaking changes** for whoever names it: add `straumr-crypto` to your dependencies and write
  `straumr_crypto::` for `straumr_tls::` in front of `bignum`, `ct`, `der`, `ec`, `hash`, `kdf`,
  `mldsa`, `mlkem`, `rng`, `rsa`, `Choice`, `SharedSecret`, `Zeroize`, `ZeroizeOnDrop` and
  `Zeroizing`, and of the modules `keys`, `jose` and `algorithm_oid` that entries below tell of.
  The types are the same ones that straumr-tls takes and returns, and it exports the crate as
  `straumr_tls::straumr_crypto`. So do straumr-http and straumr-proxy at their root, and
  straumr-server in `tls`. The feature `legacy-digests` is one of straumr-crypto and no longer one
  of straumr-tls. A `[profile.dev.package.straumr-tls]` that is there
  to generate RSA keys faster has to name `straumr-crypto`. Entries below that speak of one of
  these modules under straumr-tls were written before the move.
- **straumr-crypto**: New beside what moved: the module `cipher`, with an AEAD over AES-GCM and
  ChaCha20-Poly1305, `ct::last_nonzero`, the macro `with_digest!`, `Hmac::mac_parts`, PSS with a
  given salt (`PssSpec::sign_with_salt`), and the questions whether a signature fits an RSA key
  (`PssSpec::fits`, `BoxedRsaPublicKey::fits_pkcs1v15`). The private EC keys, which wiped themselves
  already, are marked `ZeroizeOnDrop` as the RSA key is.

- **straumr-crypto**: The keys are called what they are. **Breaking changes**: `EcPublicKey`,
  `EcdsaPrivateKey`, `EcdhPrivateKey` and `EcdsaSignature` in `ec`, and `RsaPublicKey` and
  `RsaPrivateKey` in `rsa`, had `Boxed` in front. Entries below that say so were written before. The
  modules `ec::boxed` and `ec::x25519` are private, and `X25519Error` is in `ec` beside the keys it is about.
- **straumr-crypto**: **Breaking change** for error matching: an RSA private operation whose result
  fails its check is `rsa::Error::SelfCheck`, when signing and when generating a key. It was `InvalidKey`, which
  now says only that the components of a key do not fit together.
- **straumr-crypto**: The `Debug` of a public EC key and of an ECDSA signature shows the curve alone.
- **straumr-crypto**: No RSA signature is made without randomness. If the system has none, signing
  with `sign_pkcs1v15` or a given PSS salt is `Error::Entropy`, and so is issuing a certificate, a
  request, a CRL or an OCSP response with an RSA key. It reported `EntropyUnavailable` and blinded
  the computation with less. The signatures are the same as before. **Breaking change**:
  `PssSpec::sign_with_salt` takes the random source for the blinding. A shared reference to an
  `EntropySource` is an `RngCore`.
- **straumr-crypto**: An exported private key wipes itself, whatever its type. **Breaking changes**: the
  DER and PEM writers of the RSA, EC, X25519 and ML-DSA keys, `to_bytes` of an EC key and
  `pbes2::decrypt` with its variants return a `SecretBytes` or a `SecretPem` in place of a `Vec<u8>`, a
  `String` or a `Zeroizing`. Both can be passed on as a slice or a `str` and given to `std::fs::write`, but not
  changed, since a buffer that grows leaves the key in the old one. Encrypted keys are still a `Vec<u8>` or
  a `String`. `as_bytes` lends the octets of an `X25519PrivateKey` and of an ML-KEM decapsulation key in
  place of `to_bytes`, and `from_bytes` and `from_bytes_validated` of these take a reference.
  New are `AnyPrivateKey::to_pkcs8_der`, PEM and encryption for every type of key and for
  `AnyPrivateKey` (`to_pkcs8_pem`, `to_pkcs8_der_encrypted`, `to_pkcs8_pem_encrypted`),
  `mldsa::PrivateKey::from_pkcs8_pem`, and in `der` `pem_encode_secret`, `pem_decode_secret` and
  `base64_decode_secret` for secrets in formats of your own.
- **straumr-crypto**, **straumr-tls** and **straumr-server**: One reader finds the blocks of a PEM text for
  all that read one, `der::pem_blocks`. A block begins at the start of a line, which can be
  indented, or right behind another one, as in files joined without a line end. **Breaking changes**: a
  block behind a comment sign or other text in its line is not read any more, and where a second
  key or certificate may be hidden by a damaged boundary the text is refused. `der::Error::Pem` holds a
  `der::PemError`, which tells a sound block of another kind (`OtherLabel`, with its label if that is known), more than one,
  a damaged boundary, headers and bad Base64 apart, where all were a "malformed PEM document". The labels are in
  `der::PemLabel`, and `pem_encode` panics for one that could not be read again.
- **straumr-crypto**: `AnyPrivateKey::from_pem` reads whatever private key is in a PEM text, also SEC 1 and
  PKCS#1. **Breaking changes**: it replaces `from_pkcs8_pem`, and `Pkcs8ReadOptions` is now
  `PrivateKeyReadOptions`. `Ps256Signer::from_pem` finds a PKCS#1 key behind a comment too, and refuses a text with two
  private keys.
- **straumr-tls**: `RootCertStore::add_all_pem` adds every certificate of a PEM text, such as the CAs of an
  organisation, and reports what it left out and why. **Breaking change**: `SkipReason::Pem` with a `PemError`
  replaces `UnterminatedPem`, `UnsupportedLabel` and `MalformedPem`. A certificate request in a file of
  roots is passed over like a key.
- **straumr-server**: `tls::Identity::from_pem` refuses a chain with a certificate that it would have
  left out, such as a `TRUSTED CERTIFICATE`. Its error has a `PemError` as the source for the
  PEM of a certificate.
- **straumr-tls**: Certificates, requests, CRLs and OCSP responses can be signed with a random source
  of your own. Prepare them for `CertSigner::algorithm` and sign with `CertSigner::sign_with_rng`.
  `Certificate::prepare_general` and `prepare_from_csr` prepare what `issue_general` and
  `issue_from_csr` issue, also for a key in a device. For a request there are
  `CertificationRequest::create_with_rng` and `create_with_extensions_and_rng`.
- **All crates** draw from one generator, `straumr_crypto::rng::OsRng`, and take a source of your own
  as one type, an `Arc<dyn straumr_crypto::rng::EntropySource>`. **Breaking changes**: in place of a
  closure, `Dialer`, `ClientOpening`, `ClientHandshake` and `Connection` of straumr-ws take such a
  source. Wrap the closure in `rng::entropy_source`, and let it return an `RngError` when it fails.
  `SessionOptions::entropy` replaces `Sftp::with_entropy` of straumr-sftp, and
  `Multipart::with_entropy` replaces `with_boundary_salt` of straumr-http.
  `WsError::RandomUnavailable`, `WsError::ReplyMaskUnavailable` and
  `straumr_sftp::Error::RandomUnavailable` hold the `RngError` and give it as their source. The event
  `EntropyUnavailable` is reported for your source as for the system's. straumr-ws and straumr-sftp
  export straumr-crypto at their root, and straumr-sftp depends on it now.
- **All crates** go by the clocks of straumr-time. `SystemClock` has moved there from straumr-http,
  which still exports it, and one timer thread serves all of its sleeps in the process, also the
  pauses of a TLS signer. `WallClock` is new, for the time by the calendar. `SystemClock` is one, and
  `unix()` gives the time since 1970 or `None`. `Clock::keeps_system_time`, `Timer` and `TimerWait` are new, for a
  driver that blocks a thread. So is `Sleeper`, a thread's sleep until it is woken, something
  changes or a time comes by any clock. `Watched` is the trait for what can change, and `Alone` stands
  for nothing that does: only a wake or the time ends that sleep.
  - **straumr-server**: **Breaking changes**: `Clocks` holds an `Option<Arc<dyn Clock>>` and an
    `Arc<dyn WallClock>` in place of two functions, so a clock can have state and wakes whoever waits
    by it. `Clocks`, `TransportConfig` and the `Config` of `blocking` and `web` are `Clone` and no longer `Copy`.
    Without a monotonic clock of yours the Tokio drivers go by that of their runtime, paused or not.
    `Clocks::time` gives an `Option`, and so do `conditional::plan` and `Directory::serve`
    take one. A server whose clock knows no time adds no `Date`. `Acceptor::accept_with_clock` takes an
    `Arc<dyn Clock>`, and `Identity::self_signed_with_sources` a `&dyn WallClock`.
  - **straumr-tls**: **Breaking change**: `tls::WallClock` replaces `tls::Clock`. Return
    `Some(Duration::from_secs(seconds))` from `unix` where `unix_seconds` had `Some(seconds)`.
    `tls::SystemClock` is that of straumr-time. `TlsPolicy::with_clock` of straumr-http takes the same.
  - **straumr-proxy**: **Breaking change**: `Ntlm::with_sources` takes an `Arc<dyn WallClock>` in place of
    a function.
  - **straumr-http-core**: **Breaking changes**: `ResponseHead::new` and `without_content` of HTTP/2 take
    the date as an `Option`. `parse_unix_seconds` takes the time now as one, and without it a year
    of two digits is no date.
- **straumr-crypto**: `OsRng` asks the system through the crate `getrandom`, as the other crates did.
  So it is there on every target that this crate compiles for, and an Android or BSD whose `/dev`
  cannot be reached has one that works. **Breaking changes**: on `wasm32-unknown-unknown` the import
  `straumr_tls.random_get` is gone. Choose a backend of `getrandom` 0.4 for your application, which its
  documentation explains, such as its `wasm_js`. Nothing checks any more that the host has
  written what it says, so a backend of your own has to fail when it could not. Of `RngError`,
  `HostUnwritten`, `InvalidReadCount` and `ProcessPrngFailed` are gone. `Os` has the number that the
  system gave, and the new `System` a failure without one. `tls::ConfigError::MissingEntropySource` of
  straumr-tls is gone, since no configuration is without a source. On NetBSD before version 10 the
  first draw no longer waits until the system has gathered entropy.

- **All crates**: `WithCauses` prints an error with every cause behind it, as
  `eprintln!("{}", WithCauses(&error))`. It takes any error. All crates with errors have it at
  their root. An error of somebody else in the chain prints whatever its author wrote.
- **All crates**: `Debug` follows one rule for what an error passes on from others, at any depth. New: that
  of `RootsError` and `SkipReason` of straumr-tls, and of `IdentityError` of straumr-server, no longer
  shows the payload of an I/O error that is not known to quote nobody. In return the errors of the
  crates below are shown where only their kind was before, such as a TLS error in the `Debug` of a
  WebSocket's.
- **straumr-base** is a new crate with what the others share. An application needs it by itself only
  for `SaidByPeer`, which the errors of a TLS of its own can have.
- **straumr-http**, **straumr-server**, **straumr-ws** and **straumr-tls**: A panic of your code that they stop, as in
  the destructor of a body's reader or in a waker, no longer ends the process or a connection of
  others if what it was thrown with panics as well when it is dropped.
- **straumr-http**: A panic of the application's in a request stays with that request. A body's reader
  that panics fails it with `ErrorKind::RequestBody`, where the connection ended for all others on it too. A
  waker that panics ends no connection, whether its task waits for the head of a response, a place on a
  connection or somebody else's dial. What a `Body::reader` returns or panics with once nobody waits for
  it, and an `Interrupted` of a connector, can panic when it is dropped.
- **All crates**: A thread of ours that nobody waits for no longer ends the process if it
  panicked with something that panics when it is dropped, as a handler on the blocking server can.
  **Breaking change** in **straumr-diagnostics**: `NamedThread::spawn` returns a `ThreadHandle`.
- **straumr-http**: After a panic with the pool of a client locked, later requests of that client no
  longer all fail. The connection whose own task has panicked is over, as before.
- **straumr-ws**: A client reads response heads of 64 KiB in an opening, in place of 16 KiB, so a
  refusal with a large policy or many cookies is `Error::Refused` with its status.
  `ClientHandshake::try_with_max_response_head` sets another limit. An answer beyond it is no longer
  said to break the rules, but to be larger than this client reads.
- **straumr-ws**: The largest request can be set too, for a server that reads it itself with
  `AcceptPolicy::try_with_max_request_head`, or `HeadReader::try_with_max_request_head`, and for a client with
  `ClientHandshake::try_with_max_request_head`. All stay at 16 KiB otherwise. A head that an HTTP
  layer has read, as for `AcceptPolicy::upgrade`, `ServerHandshake::from_http`, `from_request` and
  `ClientHandshake::verify`, only has the limits of that layer and the ceilings of straumr-http-core.
  **Breaking change**: `ServerHandshake::MAX_HEAD` is gone. The defaults are
  `DEFAULT_MAX_REQUEST_HEAD` of `AcceptPolicy` and `ClientHandshake`, and `DEFAULT_MAX_RESPONSE_HEAD`.
- **straumr-ws**: **Breaking change**: `blocking::accept_until` and `connect_until` take a
  `Deadline` in place of an `Instant`. `Deadline::after(Instant::now(), timeout)` makes one, and
  there a `Duration::MAX` is no limit. Added to an `Instant` it panics.
- **straumr-ws**: With the feature `dial`, a URL whose host name the HTTP connector cannot take, such as `xn--a`,
  is refused with `UrlError::Connector` when the `WsUrl` is parsed, and no longer when it is dialled.
- **straumr-http**: A response that nobody asked for could pass for the answer to the next request on a
  reused HTTP/1.1 connection, if the read that would have found it was interrupted or put off below TLS or in a
  socket. The next request now goes out only after a read that has found nothing. A read that was put off
  also holds back the verdict on a silent peer, and a body that waits for a `100 Continue`, but only for so
  many of them.
- **straumr-time**: New: `ask` polls a stream and tells whether its `Pending` means that there is nothing or
  that the call was only put off, which a stream says with `come_again`. `poll_again` and `poll_stream` say
  it, and so does `TlsStream` of **straumr-tls**. A transport of your own for straumr-http that ends a read to
  give other tasks a turn should do it with `come_again`.
- **straumr-time**: **Breaking change**: `Bound::end` is a `Deadline`. One that never ends can still
  leave the timeouts of the transport out.
- **straumr-time** and **straumr-ws**: A blocking WebSocket ends its waits exactly when a timer is due if the
  stream goes by the same clock. If the thread was held up at the wrong moment, a wait could end late by
  that long, and the time for a goodbye could be gone. **Breaking changes**: `Bound::clock` is an
  `Arc<dyn Clock>`, and so is the clock that `blocking::WebSocket::from_upgraded_with_clock` takes: give it
  that of the stream. For a transport of your own, `TransportWaits::until` takes its clock in place of a function,
  and `Until::bar`, a `Deadline` after which no write may begin, replaces `Until::last_look`. New are
  `same_time` and `SystemClock::shared`.
- **straumr-tls**, **straumr-http** and **straumr-sftp**: An asynchronous transport of your own whose calls are
  interrupted (`ErrorKind::Interrupted`) is asked again a limited number of times in one poll, and then
  other tasks get a turn. One that was always interrupted kept a `TlsStream` in a single poll for ever, so that no
  timeout could end it. The HTTP client took an interruption for the end of the connection. A
  timeout that such a stream reports to an SFTP session is the end of its connection, a
  `ConnectionAborted` with the original as its source. straumr-time has `poll_again` for drivers
  of your own.
- **straumr-http-core**: A head made from parts goes by the rules of the wire, whoever makes it.
  **Breaking changes**: `OwnedResponseHead::build` is new and replaces `HeadBuffer` together with
  `OwnedRequestHead::build`, and both take `Limits`. `Limits::ceilings` is for a head that somebody else
  has limited. `OwnedRequestHead::build` refuses whitespace around a value, which it removed, and so does a
  request given to a web server of straumr-server in the process.
- **straumr-ws**: **Breaking change**: `ClientHandshake::verify` refuses whitespace around the value
  of every field with `ResponseRejected::HttpHead`. It let `Upgrade`, `Connection` and
  `Sec-WebSocket-Extensions` of a 101 have some. For it and `ServerHandshake::from_request` the start line
  and the fields can have 16 MiB each, where it was 32 MiB for both together, and 65,536 fields as before.
- **straumr-http-core**: **Breaking changes** for who drives HTTP/2 without a driver of ours. The windows grow
  for whoever polls with `Connection::poll_at` and the time. That replaces `Config::adaptive_window`,
  which did nothing without `set_time`, and `set_time`. `Connection::receiving` says which field block or
  `DATA` has begun and is not whole, with its stream, and replaces `receiving_head` and `field_blocks`.
  `web::Http2::adaptive_window` of straumr-server is as it was.
- **straumr-http-core**: **Breaking change**: `InvalidState::BodyTokenExhausted` is gone, since no process
  lives to see it. The crate needs a target with 64-bit atomics now, as the crates above it did.
- **straumr-ws**: **Breaking change**: `InvalidLimit::budget`, a `Budget`, replaces `name`. It is
  written as the name was.
- **straumr-server**: **Breaking change**: `PathError::Route` has a `TypeName` in place of a
  `&'static str`. `as_str` gives the text.

- **straumr-diagnostics** reports `SftpStarted` and `SftpEnded` with a session number and
  the reason at the end. **Breaking change** for observers. Match `SftpPipeFailed { op, kind }`
  in place of `SftpReadFailed`. The operation distinguishes reads, writes, flushes, shutdown and
  waits.
  It is a warning only if it is about the process or its standard error.
- **straumr-diagnostics**, **straumr-sftp** and **straumr-proxy**: A process that does not end when
  it is killed is told of. `ProcessOutlivesKill` comes at `Warn` five seconds after the kill, once for
  each, with the number of those that are left in the whole program. One thread, `straumr-reaper`,
  waits for all of them. It starts with the first `ssh` or settings helper and stays, so nothing
  depends any more on a Tokio runtime that nobody drives, and a lookup has its result while a helper
  still hangs. If the system has no thread for it, no process is started: that is `Error::WorkerSpawn`,
  now with the Tokio driver too. A settings helper that somebody else has reaped is no longer
  killed, since its number can belong to another program. **Breaking changes**: a failed kill or reap is
  `ProcessStopFailed { owner, op, kind }`, for settings helpers too, which replaces `SftpProcessStopFailed`.
  `PipeOp` has lost `Kill` and `Reap`, and `Failure::cleanup` of straumr-sftp is a `StopFailure` with a
  `StopOp`. `SftpShutdownTimedOut` is at debug, since nothing is lost by it.

- **straumr-sftp** no longer returns a session whose connection is known to have ended while it
  opened. The blocking driver did if bytes followed the server's last answer. A process that
  somebody else has reaped, as when the application ignores `SIGCHLD`, is not killed any more:
  its number could be another's by then.
- **straumr-sftp** now resolves the SSH program and snapshots the environment
  when preparing a command. Missing programs give `InvalidConfig` even on a
  direct connection. Bare names use only `PATH`. Use `SshConfig::environment`
  and `base_directory` to supply settings. Inspect `Failure::login_marks` and
  `rejected_option` for SSH diagnostics. **Breaking change** for sans-I/O
  callers. Use `Session::take_reply(ticket)?` to propagate internal errors
  before checking for an answer and its server status.

- **straumr-server**: **Breaking change**: use the limit setters on `web::Http2::default()`
  and `with_prior_knowledge` in place of struct literals. Inspect the effective engine
  settings with `http2.limits(config.exchange.limits)`. The web servers expose
  `Config::effective_heartbeat` and the blocking server exposes `effective_session_output`.
  Listener setup now rejects zero `Admission::accept_retry`. Use a positive pause.
  `blocking::Server` rejects disconnect monitoring with keep-alive before binding.
  Check settings in advance with `blocking::Config::validate` or either web server's
  `validate` method.

- **straumr-server**: A blocking web server stopped before serving admits nobody.
  A stop racing startup now measures the drain with the configured clock throughout.

- **straumr-proxy** and **straumr-diagnostics**: Proxy discovery says when it goes on with less than
  it asked for. The event `ProxyPacShortage` tells that a PAC script had to do without a name lookup
  or something else, and `ProxyHelperFailed` that `gsettings` or `nmcli` failed and was taken for
  having no settings. In Boa a name whose lookup was too slow is no longer missing to the script for
  30 seconds, but until the lookup is over, and a script that was loaded without it is loaded again
  if the name turns out to exist. **Breaking changes**: `ProxyHelperMissing` replaces `ProxySettingsHelperMissing`
  and has the `query`. `ScriptFailure::Threw` and `DoesNotLoad` have a field `at` with the line and
  column. An exception of a host function that ends a call is `ScriptFailure::Limit`, or `NoAnswer` if
  it came of the deadline, and a limit of the engine is `ExecutionLimit`. All were `Threw`.

- **straumr-proxy**: A PAC script in Boa that asks for a name while no name server answers, or one refuses
  to say, is told as before that there is no such name, but that is no longer kept for `dns_ttl`. The
  name is asked for again after five seconds, a script that was loaded without it is loaded again then,
  and `ProxyPacShortage` tells of it.
- **straumr-proxy**: Where the application ignores `SIGCHLD` or reaps every child, settings that a
  helper gives fail with `SettingsProgramFailure::Reaped`, whose message says so. It was `Wait`.

- **straumr-proxy** and **straumr-diagnostics**: The events about proxies say which route they are
  about, by its place in the resolver's list and the scheme (`ProxyRoute`). New are `ProxyAnsweredAgain`,
  after a `ProxyMarkedDown`, `ProxyFailedOver`, when a route opens after others have failed, and
  `ProxySilentForTarget`, when another proxy opened a target that one was silent for.
  **Breaking changes**: `ProxyRouteFailed` has a `route` in place of `proxied`, `ProxyForward407` has one too,
  and `ProxyOriginTlsFailed` has one in place of `setup`, which is `None` where that was true.
  `ProxyMarkedDown` has the `route`, the `cause` and whether short waits added up.
  `ProxyPasswordBackoff` and `ProxyPacWorkerQuarantined` have the `wait`. `ProxySettingsRead` and
  `ProxySettingsReadFailed` replace `ProxySystemSettingsSelected` and `ProxySettingsRefreshed`, and come
  only with something new and not for each connection or read. `ProxyBypassEntrySkipped` has the
  `list` and the `index`. It comes when a resolver takes a list into use, and `Bypass::parse` no
  longer sends it.
- **straumr-proxy** reports helper outcomes, WPAD candidate failures and script load shortages
  after the resolver publishes the shared result. A logger that asks the resolver meanwhile gets that
  result for as long as it is cached. This holds for a `SettingsSource::reader` that calls
  `SystemSettings::read` too.
- **straumr-proxy** tries the other address family when a `socks5://` proxy replies that it
  does not support an address type. Skipped addresses do not count towards `with_socks_addresses`.
  For a `socks4://` or `socks5://` proxy an IPv4-mapped IPv6 address counts as the IPv4 address that is sent.
- **straumr-proxy**: If a SOCKS 5 proxy refuses several addresses of an origin and is silent then, the error
  is its latest refusal. It was the first.

- **straumr-proxy** now takes one settings source. Replace `system(false)` with
  `settings(SettingsSource::Disabled)` and `settings_reader(read)` with
  `settings(SettingsSource::reader(read))`. `ResolverBuilder::login` returns a
  `Result` and rejects headers. Inspect configuration with `validate()` or
  `validate_with_settings()` and clear a single blocked login with `clear_refusal`.

- **straumr-sftp**: Use `RemoteName::new` to check a file name from your application
  before passing it to `RemotePath::join`. Invalid names return `Error::InvalidPath`.

- **straumr-http**: `Config::replay` and `Request::replay` take `Replay::StaleConnection`, with
  which the client makes a request again, once, if the pooled connection that it was given turns
  out to be gone. The request has to be idempotent or certainly unprocessed, its body one of
  bytes, and nothing of an answer may have come. The second attempt goes to a connection opened
  after the first was lost and shares its total timeout. `Response::lost_attempts` and
  `Error::lost_attempts` have what the client went on behind, and straumr-diagnostics has the
  event `HttpReplay`. The default stays `Replay::Never`.
- **straumr-http**: `get`, `post`, `request` and so on, on `Client` and `BlockingClient`, start a
  `RequestBuilder`. Its steps do not fail, and `send` or `build` returns the first mistake, as an
  error for which `unprocessed()` is true. `Request::headers` adds a whole `HeaderMap`.
- **straumr-http**: **Breaking change**: `Multipart::text` and `Multipart::part` return the form
  and no `Result`. `Request::multipart` returns the first mistake. Remove the `?` behind them.
- **straumr-tls**: A root that Mozilla trusts only for some names, today that of the
  Turkish government for names below `.tr`, is limited to those when it is loaded from a bundle,
  compiled in or installed. It was trusted for every name. `RootCertStore::add_der` and
  `add_pem` trust a root as its certificate says.
- **straumr-tls**: **Breaking change**: removed `SystemTrust::from_sources`, which ignored the
  files it was given on Windows and trusted the machine's store. Load the files with
  `RootCertStore::add_native_roots_from` and pass the store to `Trust::roots`.
  `SystemTrust` is always what the machine trusts, and never files that you name.
- **straumr-tls**: **Breaking changes**: whom a client trusts is one value, `tls::Trust`, and
  `ClientConfig::builder(policy, trust)` demands it. In place of the setters on the builder there
  are `Trust::roots(store)?`, `Trust::system(&system_trust)`, `Trust::platform_verifier(verifier)` and
  `Trust::dangerously_accept_invalid_certificates()`, and
  `dangerously_accept_invalid_hostnames()` is called on any of these. `trust` on a builder replaces
  it whole. Nothing depends on the order of the calls any more. **If you called
  `dangerously_accept_invalid_certificates` and then `dangerously_accept_invalid_hostnames`**, that
  checked the chain after all, against the roots that were set. Together they now check nothing, so
  write `Trust::roots(store)?.dangerously_accept_invalid_hostnames()` for what you had with roots. A
  program whose settings offer both has to choose.
- **straumr-tls**: **Breaking changes**: a `RootCertStore` without a certificate is refused with the
  new `ConfigError::NoTrust`, by `Trust::roots` and by `ClientAuth::new`, which returns a `Result` and
  has no public fields any more. A forgotten root or an empty file used to be blamed on every peer, as an
  unknown issuer. Settings can be checked before the roots are there, with
  `ClientConfig::builder_without_trust(policy)` and `check()`, which the other builder has as well.
- **straumr-tls**: **Breaking changes**: what a server staples goes with its identity.
  `ServerIdentity::new(identity)` has `stapled_ocsp_response(der)?` and `stapled_crl(der)?` in place of
  the setters on `ServerConfigBuilder`, and `ServerConfig::builder` and `identity` take one, or an
  `Identity` as before. `ServerConfig::identity()` returns it. The OCSP setter refuses responder errors and malformed
  responses, including empty input, with `ConfigError::StapledOcsp` carrying the `OcspError`, and before that
  one too large for any version of TLS with `ConfigError::StaplesTooLarge`.
  The CRL setter refuses an unusable CRL even if the server turns out to be for TLS 1.2 alone.
- **straumr-server**: The `Identity` of the listener converts into a `tls::ServerIdentity` too, so
  write `ServerConfig::builder(policy, identity)` without `.into()`.
- **straumr-http**: **Breaking changes**: `TlsPolicy::with_trust(trust)` takes the same `Trust` and
  replaces `with_roots`, `with_system_trust` and `dangerously_accept_invalid_certificates`. The new
  `TlsPolicy::disabled()` makes no TLS connection. It fails before a dial, with
  `ErrorKind::TlsSetup`. `HttpConnector::shared_without_roots` of **straumr-proxy** uses it, so a TLS
  connection through it is no longer dialled first and then refused over the server's certificate.
- **straumr-tls**: **Breaking change**: replaced `AnyPublicKey::verify` with
  `signature_registry::verify` and `AnyPublicKey::signature_algorithm` with
  `signature_registry::resolve`. The key is their first argument, and they answer as before.
- **straumr-crypto**: **Breaking changes**: the keys have a module of their own. `AnyPublicKey`,
  `AnyPrivateKey`, `Pkcs8ReadOptions`, `PssParams` and `PssRestriction` are in
  `straumr_crypto::keys` in place of `straumr_tls::x509`, and `Ps256Signer` and `Ps256Verifier`
  in `straumr_crypto::jose` in place of `straumr_tls::rsa`. Reading an `AnyPublicKey`,
  and `Ps256Verifier::new`, fail with `keys::PublicKeyError`, which converts into `x509::Error`,
  and reading an `AnyPrivateKey` with `keys::PrivateKeyError`. `x509::Error` has lost
  `PasswordRequired` and `Decryption`. `CertSigner::try_from(&key)` replaces
  `AnyPrivateKey::cert_signer`. `AnyPublicKey`, `AnyPrivateKey`, `PssParams`, `PssRestriction`
  and `CurveId` are no longer `#[non_exhaustive]`, so a `match` can and should name every kind.
  The move itself judges no key differently.
- **straumr-crypto**: **Breaking changes**: the identifiers of algorithms, kinds of key, curves and
  digests are in `straumr_crypto::algorithm_oid` in place of `straumr_tls::x509::oid`, under the same names, and so are those
  of encrypted keys. The identifiers of names, extensions, policies and revocation stay in
  `x509::oid`. The trait `EntropySource` is in `straumr_crypto::rng` in place of
  `straumr_tls::tls`.
- **straumr-crypto** and **straumr-tls**: **Breaking changes**: an object identifier is a
  `straumr_crypto::der::Oid`, or an `OidBuf` where it is owned, in place of a list of `u64`. Write a
  constant as `straumr_crypto::oid!(1, 2, 3)`, and make one from numbers of your configuration with
  `OidBuf::from_arcs(&arcs)?`. That gives an `InvalidOidArcs` for numbers that no identifier has, which
  used to panic when a certificate or a request was issued with them. `Extension::oid` is an `OidBuf`,
  and `PolicyOid` and `KeyPurpose` are made from one. The `arcs()` of `UnsupportedExtension`,
  `NameAttribute`, `PolicyOid` and `KeyPurpose` is `oid()`. It is shown with dots, and its `arcs()`
  gives the numbers. A `SignatureAlgorithmIdentifier` borrows its identifier from what it was read from.
  In `der`, `encode_oid` takes an `Oid`, and `Oid::from_body` replaces `parse_oid`.
- **straumr-crypto**: **Breaking changes**: every `BoxedRsaPrivateKey` has its prime factors, so
  `primes` returns the first two without an `Option`. Nothing published could make a key without them.
- **straumr-tls**: **Breaking changes**: nothing is signed that this crate refuses to read. Issuing a
  certificate, `Certificate::prepare` included, fails for a validity that ends before it begins, for
  more than 64 extensions and for an RSA key that no reader takes, also if an extension cannot be read
  that you made yourself. `CrlBuilder::new` and `OcspResponseBuilder` refuse a `next_update` before
  `this_update`, the latter also one that is equal and a time before 1970. `finish` of
  `PreparedCertificate` and `PreparedOcsp` returns a `Result`, as that of `PreparedCrl` does, and an empty
  signature is refused. `x509::Error::Expired`, which only loopback certificates gave, is `Malformed`.
- **straumr-tls**: A CRL whose `nextUpdate` is before its `thisUpdate`, or with an empty signature, is
  refused when it is read, also if a server staples it. Neither could ever count.
- **straumr-tls**: **Breaking changes**: a peer whose handshake signature does not verify is
  `tls::Error::PeerSignatureInvalid`, with the reason as its source, and one whose Finished is wrong
  is `FinishedInvalid`. Both were `DecryptError`. The alert is `decrypt_error` for either, now also for a
  malformed ECDSA signature, which was `Error::Decode`. `x509::Error::MlDsa` says why an ML-DSA signature is
  refused, where `Verification` stood for everything.
- **straumr-tls**: **Breaking changes** for Certificate Transparency. An SCT of an unknown version no
  longer spoils the list it is in: `parse_sct_list` returns `ListedSct`s, and verifying one gives
  `SctVerification::UnsupportedVersion`. `Sct` is one of version 1 and has no `version`. More than 32 is
  `Error::LimitExceeded` with `ParseLimit::Scts`. `CtLog::from_spki_der` fails with a `CtLogError` for a
  key that no log can have, which looked like a bad signature in the certificate, and `log_id()` replaces the
  fields. An RSA key has to have 2048 bits. The time is a `&Time`, where it was milliseconds. In place of a
  count, `verify_embedded_scts` returns `CheckedScts` with the names of the logs that vouch for the
  certificate, and `verify_standalone_scts` does so for a list from the TLS extension or an OCSP response.
  Unite the two for a certificate that has both, so that no log counts twice.
- **straumr-tls**: A certificate, CRL, OCSP response, request or PKCS#8 key with a number beyond 64 bits in
  an object identifier, such as a UUID under 2.25, is read like any other. It was refused as
  malformed, even over an extension that is not critical.
- **straumr-tls**: Certificates, requests, CRLs and OCSP responses are held to the same rules for their
  envelope, their algorithm identifiers and their extensions. Newly refused are, in an OCSP response, an
  extension that is there twice, more than 64 of them, an empty list, a critical nonce that is not one of 1 to
  128 octets, one beside a single status if it is critical, and `responseBytes` beside an error. In a CRL
  they are an empty list of extensions in an entry, any extension without a version, version 1 spelled out, a
  critical `cRLReason` or `invalidityDate`, and an empty issuer. `Certificate::verify_signature_with` refuses
  an empty signature as malformed, and `OcspResponse::nonce` a nonce of another length. A CRL and each
  entry in it may have 64 extensions, where it was 32.
- **straumr-tls**: **Breaking changes**: a CRL is checked when it is made. One with two different signature
  algorithms or without an issuer that can be read is `CrlError::AlgorithmMismatch` or `CrlError::Issuer` there,
  and no longer a `StoreError` of its own. `CertificateRevocationList::issuer`, `signature_algorithm_oid`
  and `entries` and `CrlStore::add` cannot fail any more, so drop the `?` behind them. `issuer` returns a
  reference. `check_signature_algid_consistent` is gone. `CertificationRequest::create_with_extensions` gives `LimitExceeded` for too many extensions.
- **straumr-tls**: **Breaking changes**: a `CertificationRequest` and an `OcspResponse` are read once, when they
  are made, as a CRL is, so `from_der` and `from_pem` refuse one with a fault in its structure. A key, an
  algorithm or a value that is not supported still shows when it is asked for. `subject`,
  `extension_requests` and `signature_algorithm_oid` of a request and `produced_at`, `responses` and
  `signature_algorithm_oid` of a response cannot fail any more, so drop the `?` behind them. `subject`,
  `extension_requests`, `responses`, `nonce` and `find_response_for` return references.
- **straumr-tls**: **Breaking changes**: an `OcspResponse` is always a successful one. If the responder gave an
  error, `from_der` fails with `OcspError::Unsuccessful` and an `OcspErrorStatus`, and `response_status` and
  `OcspResponseStatus` are gone. `OcspError` also tells of a critical extension that is not supported, in the
  response or beside one status, and of an unknown type of response, which were all an unsupported algorithm. A stapled
  response that is refused for any of these is `OcspRefusal::Response`, where it was `OcspRefusal::Check`.
  `OcspCheckError::Unsuccessful` is gone, and a check that asks for a nonce says `InvalidNonce` if the one that is there cannot be read.
- **straumr-tls**: **Breaking changes**: a signature algorithm or a key that a `SignaturePolicy` does not permit is
  `x509::Error::DisallowedAlgorithm` or `DisallowedKey`. `Certificate::verify_signature_with_policy` said
  `Verification`, which is gone, and `SignaturePolicy::admit_key` and `key_from_spki` said
  `UnsupportedAlgorithm`. A check of an OCSP response says `SignaturePolicy` for the key of the issuer too, and an
  unknown algorithm is `X509(UnsupportedAlgorithm)` there. New: `CertificateRevocationList::verify_signature_with_policy`.
- **straumr-crypto**: A private key on an elliptic curve that is not here, such as secp256k1, is
  `PrivateKeyError::UnsupportedAlgorithm`, as a public one is, also if the curve is spelled out. It was called
  malformed. `ec::Error` has `UnsupportedCurve` for it.
- **straumr-crypto**: **Breaking changes**: the PKCS#8 structure around a private key has one set of
  rules, whatever type of key is in it. Version 2 without a public key, which some software writes, is now
  read for RSA and ML-DSA too. A public key in the structure has to have the implicit tag of RFC 5958, where RSA, EC
  and X25519 took an explicit one as well. The one inside an EC key of SEC 1 keeps its own. An ML-DSA
  key may have attributes, as the others may. What they say is not heeded, and they are gone when
  the key is written again.
- **straumr-crypto**: **Breaking changes**: the reader for one type of key says `UnexpectedAlgorithm` to a
  key of another type, where it spoke of damage: `rsa::Error`, `ec::Error`, `mldsa::Error` and
  `ec::x25519::X25519Error` have it. For that, `from_pkcs8_der` and `from_spki_der` of the ML-DSA
  keys fail with `mldsa::Error`, and `from_pkcs8_der` and `from_pkcs8_pem` of `X25519PrivateKey` with
  `X25519Error`, in place of `der::Error`, which is in their `Der`. A
  public key beside a private one that is not its own is `InvalidKey` for RSA, X25519 and ML-DSA.
  `PrivateKeyError` has `X25519` and `MlDsa`.
- **straumr-crypto** and **straumr-tls**: **Breaking change**. The closed `PublicKeyError`
  enum gains `MlDsa`. An ML-DSA public key of the wrong length now gives
  `PublicKeyError::MlDsa(mldsa::Error::InvalidKey)`. Conversion to `x509::Error::MlDsa`
  preserves that cause.
- **straumr-crypto** and **straumr-tls**: A public key, or the RSASSA-PSS parameters of a signature, that
  break a rule are told by it. **Breaking changes** for error matching: `PublicKeyError::PssParameters` with a
  `PssRule`, and `X25519Length`, replace `Malformed`. `PssParams::from_algorithm` fails with a
  `PssParamsError`, which does not speak of a key where a signature has the parameters. In `x509::Fault`,
  `PssParameters` says whose they are and which rule it is, and `X25519KeyLength` is for the key. What is refused is unchanged.
- **straumr-crypto**: **Breaking change** for error matching. `PrivateKeyError::PemLabelMismatch`
  reports a PKCS#8 PEM label that disagrees with the body about encryption. `Pkcs8FirstTag`
  reports a sequence that starts with neither an INTEGER nor a SEQUENCE. These replace `Malformed`.
- **straumr-crypto**: The documentation of `der::pkcs8::pbes2` said that parsing checks the integrity of a
  CBC envelope. Nothing does. `decrypt`, `decrypt_with_limits` and `decrypt_pem` do not parse, and about one wrong
  password in 256 gives `Ok` with other octets. A reader of private keys refuses what is no key, but can take a
  changed file for another key. The behaviour is unchanged.
- **straumr-crypto**: **Breaking changes**: `ec::Error` tells apart what was `InvalidInput` or `Malformed`.
  A key file that is not valid DER or PEM is `Der`, with the cause as its source. A private scalar out of
  range, and a public key beside a private one that is not its own, whatever is in its place, are
  `InvalidKey`. ECDH with a key on another curve is `CurveMismatch`. A point off its curve is
  `InvalidPoint`, and explicit parameters that contradict each other are `Malformed`. The same keys
  are read as before. Invalid ECDSA signature DER now gives `Der` with the decoding error.
- **straumr-crypto** and **straumr-tls** change how ECDSA signing failures are reported.
  **Breaking change** for `BoxedEcdsaPrivateKey` callers. The error of `sign`, `sign_prehash` and
  `sign_natural` is now `RngError` and `ec::Error::Entropy` is gone. TLS and X.509 report nonce
  generation failures as `Entropy`.
- **straumr-tls**: An `rsa::Error::Entropy` converts into `x509::Error::Entropy`, as for the other
  kinds of key. It was inside `x509::Error::Rsa`. The text of `x509::Error::MlDsa` speaks of a key
  or signature, and that of `tls::Error::Entropy` no longer says that there was no entropy where
  the source had answered.
- **straumr-crypto** preserves outer DER and PEM errors in `der::pkcs8::pbes2::Error::Der`.
  GCM encryption and PBKDF2 failures carry their causes in `Encryption` and `Kdf`.
  A wrong password, damaged ciphertext and a failed inner PKCS#8 parse still give `Decryption`.
- **straumr-crypto**: Added `der::AlgorithmIdentifier` and `keys::SubjectPublicKeyInfo`, which read these
  structures for a key or an algorithm of any kind.
- **straumr-crypto**: **Breaking change**: `BoxedRsaPrivateKey::public_key` returns a reference, as
  that of an ML-DSA key does. Clone it where you need to own it. The output of a `hash::Digest` can
  be held in `Zeroizing` in generic code too.
- **straumr-crypto**: **Breaking changes**: the module `bignum` is there for the numbers in an RSA
  key and no longer a library of big integers. It has `BoxedUint` with `from_be_bytes`,
  `to_be_bytes`, `write_be_bytes`, `bit_len` and comparison. The arithmetic on it, `Uint`, `Limb`,
  `LIMB_BITS`, `MontModulus`, `BoxedMontModulus`, `SecretExponent` and `PublicExponent` are gone
  from the public API without a replacement.
- **straumr-crypto**: `BoxedRsaPrivateKey::sign_pkcs1v15_with_rng` does not ask the random source if
  the modulus is too short for the digest. That is `Error::MessageTooLong`, also if the source
  would have failed.
- **straumr-diagnostics**: **Breaking change**: `TlsBlindingCacheBusy` is `RsaBlindingCacheBusy`,
  and `TlsRsaFault` is `RsaFault`, since signing for JOSE reports them as well.
- **straumr-server**: **Breaking change**: the source of an `IdentityError` over a PKCS#8 key is a
  `straumr_crypto::keys::PrivateKeyError`. It was an `x509::Error`.
- **straumr-tls**: A peer's bad key share is always answered with `illegal_parameter`, and
  one that is empty with `decode_error`. In TLS 1.2 a point off the curve, and in both versions
  an X25519 key of the wrong length, was `decode_error`.
- **straumr-server** and **straumr-http-core**: The web servers hold a request over HTTP/2 to
  the limits in `ExchangeConfig::limits`, as over HTTP/1.1, and answer with the same 414 or
  431. The number of fields had no limit there, and the others differed. For the engine alone
  there is `h2::conn::Config::request_limits`, and `Rejection::OverLimit` says which one it
  was. Unless set, `max_header_list_size` follows from these limits, about 39 KiB in place of
  16, with room for as many separate cookies as there may be fields, beside those fields. The informational responses to one HTTP/2 request may together take no more than one
  header list.
- **straumr-server**: The `431` or `414` to a request over HTTP/2 whose head is too large is an
  answer like any other: it has the headers of `App::permissive_cors` and a `date`, and goes by
  `ExchangeConfig::head_errors`. It was a status and nothing else. While the server stops, or without
  room for the request, such a stream is refused like any other. What is still sent of an upload that
  is refused at its head no longer takes room from the other uploads of the connection.
- **straumr-http-core**: **Breaking change**: `h2::conn::Event::Request` has a `request`, which is a
  `ReceivedRequest` with the `head`, `fields` and `scheme`, or an `OversizedHead` if the head is over
  a limit. The connection no longer answers the latter itself. Answer the stream with the status of
  `OversizedHead::error`, or reset it. `ResponseHead::without_content` is for one whose `method` is
  not known. `Event::Rejected` is only for what the connection has reset.
- **straumr-server**: `App::collected_route` never has more uploads in memory than its
  `Concurrency` limit has places and lets wait, and refuses the others before they are sent. It
  held one for every request of every connection. An upload under way counts as one that waits,
  so give the limit a queue: with `Concurrency::new` there are no more uploads than places.
- **straumr-server**: Over HTTP/2, uploads that wait for their place in an `App::sync_route` no
  longer use up the window of the connection, which stopped those that had places until they
  got a 408. Added `Connection::set_parked` to the engine in straumr-http-core.
- **straumr-server**: `Request::json` and `Request::form` look at the `content-type`, answer
  another one with 415 and leave the rest of the request usable. `json_blocking` and
  `form_blocking` are for synchronous handlers. The error is `BodyError::UnsupportedType`.
  **Breaking change**: `json` and `form` of `Body` and `BlockingBody`, which never looked, are now
  `json_any_type` and `form_any_type` of `Request`, with `_blocking` behind the name for synchronous
  handlers. Use `json` and `form` unless a sender gets the type wrong.
- **straumr-server**: A request with a `content-encoding` is no longer answered with 415 whatever it
  is. `identity` is no coding, a request without content has none, an unknown path is a 404,
  and the layers of the route come first, so one of them can decode the content. For a handler that
  wants the encoded bytes there is `Route::any_content_coding`. The 415 has `accept-encoding: identity`
  and is a `BodyError::UnsupportedCoding` in `Reply::error`, which the listener hears of if the reply is passed on. The
  readers of JSON and forms never take encoded bytes for the content.
- **straumr-server**: `Part::text` and `Part::collect` read a small field of a multipart form
  whole, with a cap of its own. **Breaking changes**: `Request::multipart(limits)` replaces
  `Multipart::new(request, limits)` and answers another type than `multipart/form-data` with 415
  in place of 400. `Multipart::next` gives a `Part`, with its name, file name and type,
  in place of an `Event`. `Part::data` gives its pieces, and a part that is dropped is passed over.
- **straumr-server**: The new feature `extract` gives handlers typed arguments, much as axum has
  them: `app.route(method, path, limit, typed(&state, handler))` takes an async function of
  `State`, `Path`, `Query`, `Extension` and, for the body, `Json`, `Form`, `Multipart`, `Body` or
  `Request`, and `typed_blocking` a plain one. Write your own with `FromRequestParts` and
  `FromRequest`. A `Result` as an argument leaves the answer to a failure to the handler.
- **straumr-server**: `ContentError::is_malformed` tells content that is no JSON at all from JSON
  that is not what the application asked for. A `ContentError` turns into a `Reply`, so `?` works
  behind `Request::query`. `Request::json` refuses invalid UTF-8 also in fields that the
  application does not read.
- **straumr-server**: A multipart form is no longer refused for parameters of a
  `content-disposition` other than `name` and `filename`, such as the `filename*` that some
  clients send. They are passed over, and nothing is taken from them.
- **straumr-server** and **straumr-http-core**: `App::rewrite_path` has requests go by another
  path than the one that was sent, before the routes and all layers and without a redirect.
  `app.rewrite_path(|path| path.trim_end_matches('/').into())` makes `/news/` the same as
  `/news`. Added `OwnedRequestHead::set_path`.
- **straumr-server** and **straumr-diagnostics**: The web servers tell of each request that they have
  no worker, no place under a `Concurrency` or no HTTP/2 stream for, as `ListenerEvent::Refused` with a
  `web::Refusal`, and count them in `refused()`. A layer has the reason in `Reply::refusal()`.
  `ListenerEvent::NoThread` says that the system gives the server no more threads, which nobody
  heard of from a `Concurrency` that a handler asked itself. **Breaking changes**: `web::NoWorker` is an
  enum, `Full` or `NoThread` with the error of the system, and turns into a `Reply`. A
  request that finds no thread is no longer a `Failure` in `Phase::Spawn`, but `Refused`.
  Diagnostics have the event `ServerRefused`.
- **straumr-server**: **Breaking change**: every `validate` returns an `InvalidSetting`, one variant
  for each reason, in place of an `io::Error`. `InvalidSetting::of` finds it in what
  binding, serving, a driver of one connection or `tls::Acceptor` fails with. A handshake that
  has settled on HTTP/2 for a driver without it is `FailureCause::Application`, in place of
  `Internal`.
- **straumr-server**: `Body::watch` shows a `BodyWatch` the bytes of a request body as they are
  read, for a layer that counts or hashes them. It is told of a good end, and dropped without that if
  the body breaks off.
- **straumr-server**: `Reply::takeover_tokio` says for each route who takes an upgraded
  connection on Tokio, on every listener: Unix sockets, `Local` and the mixed `Server::serve` refused
  all upgrades. The closure gets a `runtime::Stream`, whose `downcast` gives the stream itself, and is
  dropped with all it holds if the upgrade does not come about. **Breaking changes**: the servers
  of `web::runtime` have no upgrade callback. Remove the last argument of `Server::tcp_with`,
  use `Server::tls` for `tls_with`, and return `takeover_tokio` in place of `Reply::upgrade`.
  That one is for `serve_connection` alone, which returns the state beside the `Upgraded`, as a
  `web::Handoff`, and not in it.
- **straumr-server** and **straumr-http-core**: A handler can return a bare `FinalStatus` or
  `RefusalStatus`, also as the error of a `Result`. Both turn into a `Reply` and a `Response`.
  `Reply` is below 128 bytes, so clippy accepts `Result<(), Reply>`.
- **straumr-http-core** and **straumr-server**: A buffered body can be shared by many responses,
  with no copy of the whole for each. `Response::body` and `Request::body` take `Into<Bytes>`: pass a clone or a
  `slice` of a `Bytes`, which both crates export and `Bytes::from_owner` makes of an `Arc<[u8]>`.
  **Breaking changes**: they took `Into<Cow<'static, [u8]>>`. Put `as_slice()` behind a
  reference to an array, such as that of `include_bytes!`, and pass the slice or the vector that is
  in a `Cow`. `Response::take_body` returns `Option<Bytes>`.
- **straumr-http**, **straumr-proxy** and **straumr-ws**: `Config::resolver`,
  `ClientLimits::dns` and `ClientLimits::attempt_delay` now also hold with an
  `HttpConnector`, which ignored them: for direct routes, for the name of the proxy, and
  for an origin behind a SOCKS proxy that takes addresses only. Added
  `Dialer::with_resolver`, `with_dns_pool` and `with_attempt_delay`. A resolver is no
  longer asked about addresses and `localhost` names. **Breaking changes**: `Connector`
  has one method, `connect(&self, Target) -> Connect<'_>`. The settings are in
  `Target::options`, a `DialOptions`, in place of `Target::keepalive`. Call
  `Target::connect` to have a connector held to the deadline. Removed `connect_until` and
  `ConnectUntil`. `DialOptions::resolve` and `dial` replace `socket::resolve`,
  `socket::dial` and `DnsPool::resolve`. In straumr-proxy, `Lookup::options` is new and
  `Dial::options` replaces `Dial::keepalive`.
- **straumr-http**: With `ProtocolPolicy::NegotiateHttp2OverTls` in `Config::protocol` a client
  offers HTTP/2 to `https` servers and speaks HTTP/1.1 to `http` ones, so one client can talk
  to both. An `HttpConnector` with `forward_http` can forward its plain `http` requests, as
  those of a client for HTTP/1.1. **Breaking changes**: `Config::protocol` is a
  `ProtocolPolicy`. In place of `Protocol::Http2`, which also spoke HTTP/2 to every `http`
  server without asking, choose `NegotiateHttp2OverTls` or, to keep that,
  `Http2PriorKnowledgeOnHttp`. `Protocol` only says what a connection speaks and has no
  `Default`. `Target::protocol` is now `Target::preferred_protocol`.
- **straumr-http**: A load of the configured roots that takes longer than the connect
  timeout is finished and kept. It began again with every request, and none succeeded.
- **straumr-http**: Requests that wait for a place on an HTTP/2 connection get one in the
  order in which they came. On a current-thread Tokio runtime a caller that sent again at
  once took its old place back each time, and others waited until their timeout.
- **straumr-http** and **straumr-http-core**: The HTTP/2 client tells the server why it ends a
  connection over an error, such as a violation of the protocol or a `PING` without an answer.
  The `GOAWAY` was made and never sent. Nothing goes out any more of the requests that had not
  begun to. Added `h2::conn::Connection::close_with`, which takes debug data.
- **straumr-http**: The client closes a connection that it is done with, and does not just drop
  it. Over TLS that sends a `close_notify` when a pooled connection expires, makes room for
  another or goes with its client. A request that waits for its place is not held up.
- **straumr-proxy**: The connector tries to send an `https` proxy a `close_notify` when it gives
  up the connection to it, for instance after a refused CONNECT, at a timeout, or where a login
  goes on over a new one. Nothing waits for that. A `NetworkStream` of your own can get one more
  write and one more flush for it, also where the connector's future is dropped.
- **straumr-ws**: A dial that is given up over an open connection, for instance after a refused
  upgrade or at a timeout, tries once to close that, so that a TLS peer can get a `close_notify`.
  Nothing waits for that, and there is no attempt after a failure of the stream or while a part of
  the request is stuck. The stream of a connector of yours gets one `poll_close` for it, also where
  the future of `tokio::dial` is dropped.
- **straumr-http-core** and **straumr-diagnostics**: **Breaking change**: Removed the event
  `HttpHeadRejected`. It came for a forbidden byte in any field value, also one of your own that
  was only checked, and for no other fault of a head. Look at `ServerFailed` and
  `HttpConnectionRetired` instead. `straumr-http-core` no longer depends on `straumr-diagnostics`.
- **straumr-proxy**: `HttpConnector::shared_system` is one call for the proxy settings and
  the trust of the machine, with the `system-trust` feature. `shared` trusts the compiled-in
  roots and `shared_without_roots` makes no TLS connection. All three, and `shared` and `shared_system` of
  `ProxyConnector`, give clones of one connector for the process, so a refused proxy password
  is not sent again by the next client or reconnect. Added `ProxyConnector::with_tls`, for
  proxies and origins at once, and `HttpConnector::proxies`. **Breaking change**:
  `ProxyConnector` and `HttpConnector` have no `Default`. Use `shared`, or make one with
  `ProxyConnector::new(Resolver::default())` and give out clones of it.
- **straumr-proxy**: **Breaking change**: `LoginPolicy::new` returns a `Result`. It reads
  an entry as the host of a proxy URL is read, so an international name, `[::1]` and
  `127.1` now match, and refuses one that is no host, such as `proxy.example:8080`. These
  never matched, and Basic was sent in place of NTLM or Negotiate.
- **straumr-proxy** and **straumr-http**: An `Error::PacLookup` tells what became of the script: the
  HTTP status, the error of the request with its TLS error, what the system said of a file, why
  `nmcli` gave no lease, and at which address a search ended, as
  `PacDiscovery::Wpad(Some(WpadCandidate::Guess { index }))`. A certificate that was refused behind
  a redirect was reported as a bad redirect. `Error::tls` gives the TLS error as that of the new
  `TlsPeer::PacServer`. Added `straumr_http::Error::without_origin`. **Breaking changes**: the
  `cause` is an `Arc<PacFailureCause>`, and `PacFailureCause`, `WpadFailure` and `PacFetchFailure`
  are neither `Copy` nor `PartialEq`. `PacFetchFailure::Failed` is `Http`, `Refused` is `Status`,
  `FileUnreadable` is `File`, and a timeout of the request is in the error that `Http` has.
  `WpadFailure` has `Lease` and `Domain` alone, with the reason inside. `SettingsFileFailure` is
  `FileFailure`, and tells `Open` from `Read`.
- **straumr-proxy**: `ResolverBuilder::helper_environment` gives `gsettings` and `nmcli` the variables
  you pass and none of the application's, also to find the programs by. Only the locale is still
  set for them. Without it they go on to inherit the
  environment of the application whenever one starts.
- **straumr-proxy**: **Breaking change**: `PacScript::with_runtime` and `with_date_sources` take a
  `PacScriptTuning`, without the cache lifetimes that only a resolver has. It is
  `PacTuning::script`, so set `tuning.script.dns_timeout` in place of `tuning.dns_timeout`.
- **straumr-ws**: Without `dial` and `tls` the crate no longer depends on straumr-tls, and so not on idna and
  the icu crates either. **Breaking change**: to pass a blocking `straumr_tls::TlsStream` to
  `blocking::accept`, `accept_with`, `accept_until`, `connect_until` or `WebSocket::shutdown` turn
  on the new feature `tls`, which `dial` includes. Everything else takes such a stream without it.
- **straumr-base** and **straumr-tls**: Added `SaidByPeer`, by which an error says that the
  peer gave its reason to code that does not know its type. It is the `source()` of the
  `tls::Error`s that have a `peer_alert()`, so a printed chain has one more line. If the request
  of a WebSocket cannot be written, straumr-ws reports what an error with it says, also from a TLS
  that is not straumr's.
- **straumr-ws**: On Tokio `finish` ends the stream also after a failure it finds itself, and returns
  the error at last. A peer that breaks the protocol while this end closes can be sending still,
  and `ws.finish().await?` could cost it the Close. So such an error can take up to the close
  timeout. If the call is dropped before that, `recv` has the error. A shutdown of the stream that
  failed for good is reported once and not tried again. The blocking `finish` and `shutdown` leave
  an error they have not returned yet to `read` as well.
- **straumr-ws** and **straumr-diagnostics**: **Breaking changes**. Match
  `RequestRefusal::Policy(PolicyRefusal::Host | PolicyRefusal::Origin | PolicyRefusal::ProtocolRequired)`
  in place of `HostRefused`, `OriginRefused` and `ProtocolRequired`. Each negative policy check
  reports `WsRefused` with that cause. `WsFailed` reports the local role and why the engine
  failed a connection. Match `WsFailed { cause: WsFailure::IdleTimeout, .. }` in place of
  `WsIdleTimeout`.
- **straumr-ws**: Added `blocking::WebSocket::shutdown`, which ends the stream too: the closing
  handshake, a `close_notify` over TLS, the end of the socket's output, and a wait for the peer's,
  all within the close timeout. Without it a client that dropped its WebSocket said no
  `close_notify`, and unread input could cost the peer the last frames. It takes a `Punctual`
  stream, which that of `blocking::dial` now is as well.
- **straumr-ws**: `Limits::with_retain` holds for the input buffer too, which kept up to
  `input_buffer`, or the whole of a larger `feed_all`, until the next read or a release. One
  over `retain` is freed after each message that leaves nothing unread.
- **straumr-ws**: The keepalive of an open connection can be changed: `set_keepalive` on the
  WebSocket of both drivers, on both halves of a split one, and on `Connection`. It counts from
  that call, also for a receive that waits. **Breaking change**: it replaces `with_keepalive` of
  `blocking::WebSocket`.
- **straumr-ws**: Added a write timeout, off unless set: `with_write_timeout` on `AcceptPolicy`,
  `ClientHandshake` and `Connection`. A peer that takes no output for that long ends the
  connection with `WsError::WriteTimeout`, whether a send, a Pong or a Close waits. It needs no
  timeout around each send, which can leave a message queued. Without a driver, report
  with `Connection::output_blocked` and `output_flushed`.
- **straumr-ws**: On the blocking driver the pings and the idle, message, close and write timeouts
  run while a call waits. They needed a read timeout on the stream and a loop. That holds over a
  `TimedSocket`, also under a blocking `TlsStream`, and the stream of `blocking::dial`. A bare
  `TcpStream` still needs its own timeouts.
- **straumr-ws**: **Breaking change**: `accept`, `accept_with`, `connect` and `connect_with` give up
  after 10 seconds (`OPENING_TIMEOUT`). They waited for a silent peer for ever. Use `accept_until`
  or `connect_until` for any other time. On the blocking driver those now take a `TlsStream` over
  a `TimedSocket` too, and the 10 seconds of `connect` cannot interrupt a bare `TcpStream`.
- **straumr-ws**: A refusal is less easily lost on its way to a client that is still sending. Behind a
  refusal, such as the 431 for a head that is too large, `accept` and its kin in both drivers
  now end the output and throw away what comes until the client closes, for a second and 1 MiB
  at most. They dropped the stream, and the system could answer with a reset that takes the refusal along. The Tokio ones return
  `Error::Request` also if the time runs out while the refusal is sent. That was a timeout.
  **Breaking change**: `blocking::accept` and `accept_with` take only what `accept_until` takes,
  a `TimedSocket` or a `TlsStream` over one. Put a `TcpStream` into `TimedSocket::new`. For any other
  stream there are `Acceptor` and `WebSocket::from_upgraded`.
- **straumr-ws**: Added `blocking::connect_over`, which is `connect_with` over any stream with a
  `Deadline`, and `WebSocket::shutdown_with`, which is `shutdown` for a stream that is not
  `Punctual` and is told how to end it.
- **straumr-ws**: **Breaking change**: `blocking::connect` and `connect_with` take only what
  `accept` takes, a `TimedSocket`, a `TlsStream` over one or the stream of `dial`, so their 10 seconds
  always hold. Put a `TcpStream` into `TimedSocket::new`, or use `connect_over`.
- **straumr-ws**: Once both Closes are through, `shutdown`, `shutdown_with` and the Tokio `finish` no
  longer fail because the peer has left and its system answers with a reset. Any other failure of the
  stream is told, also behind an end without a `close_notify`, which used to hide it.
- **straumr-server**: The blocking `tls::Stream` of `tls::Acceptor::accept` takes part in the timers of
  a blocking WebSocket too. **Breaking change**: a write, a flush or a `close` of it that runs out of
  time gives `WouldBlock` and can be made again, where it was `ConnectionAborted` and the end. An
  empty read returns at once. Its `close`, and that of a taken-over stream on TLS, can be interrupted by
  the close timeout of a WebSocket, says one `close_notify` however often it is called, and ends
  the socket also if the goodbye has failed.
- **straumr-server** and **straumr-ws**: The timers of a blocking WebSocket run over the stream of
  `Reply::takeover` with no timeout set on it. Use `ws.shutdown_with(Stream::close)` to end both.
  Over TLS a write to such a stream that runs out of time no longer ends the connection: it returns
  what was taken, and the rest goes out first with the next call. A timeout of zero makes one
  attempt.
- **straumr-time**: Added `recalled` and `is_recalled`, for a read that ends early for a reason that
  is not the peer's. The read of a taken-over stream that a stop of the server ends says so, and a
  blocking WebSocket returns it as a timeout.
- **straumr-ws**: On Tokio, the receiving half is woken whenever the sending one gives up the
  output, also if the close timeout ran out in a send.
- **straumr-time**: Added `TimedSocket::shutdown`.
- **straumr-time**: Added `Operation` and `Bound`, with which a driver has a blocking call return for
  its own timers. A transport takes part with `TransportWaits::until`, `nothing_by` and `no_room_by`.
  **Breaking changes**: `TransportWaits::no_input` takes that `Until`, and `Exchanged::NotNow` has the error.
- **straumr-server**: Routes can have middleware of their own and be put together from
  parts. `web::Routes` is a set of routes with layers around them all, which `App::mount`
  or another set adds, below a prefix that can have captures. `route` and its kin return the
  `Route`, for a layer around it alone. An unknown path or a wrong method runs only the
  layers of the app. Layers attach typed values to `Request::values` for the handler, and a
  handler does with `Reply::with_value` for the layers. A missing one is a `NoValue`, which
  becomes a 500. For the router alone there are `Router::mount` and `MountError`.
  **Breaking change**: `App::route`, `try_route`, `blocking_route`, `sync_route` and
  `collected_route` return a `&mut Route`, and `Router::insert` and `try_insert` the value.
  End a function or closure that returned the `()` of one with a semicolon.
- **straumr-server**: Both the blocking and Tokio web servers now speak HTTP/2. By
  default they offer it over TLS 1.3. With `tls::Acceptor::with_config` the ALPN list has
  to name `h2` and `http/1.1`: an empty list offers HTTP/1.1 alone. Set
  `Http2::prior_knowledge` for cleartext.
  **Breaking change**: add `http2` to literals of `web::Config`. Set it to `None` for
  HTTP/1.1 alone. For a custom Tokio stream, pass the information from
  `tls::Acceptor::accept_http2` in `ContextInfo::tls` to `web::runtime::serve_connection`
  with HTTP/2 enabled. Only HTTP/1.1 is offered by `accept` and `accept_async`.
  On the blocking web server, negotiating HTTP/2 can now bring a `503` for work that
  HTTP/1.1 normally runs on the connection's thread. Synchronous handlers, layers and
  reply bodies on HTTP/2 need a free worker, even for a writer returned by an async
  handler. Review `App::max_workers` when upgrading. It defaults to 256 across all
  servers sharing the app. Tokio uses workers for both versions.
  `Reply::trailers` sends trailing fields over HTTP/2 and chunked HTTP/1.1. A handler can
  keep reading an HTTP/2 request while its reply goes out. The server re-exports `h2`
  and reports protocol failures through `Http2Error`.
- **straumr-server**: **Breaking change**: pass a shared `&Concurrency` to
  `App::sync_route` in place of the count. `Concurrency::with_queue` lets a bounded
  number wait in order for a place, with a timeout. Excess and timed-out requests get
  503. `App::collected_route` reads the upload before waiting for a place. Handlers and
  layers can also use `acquire` and `acquire_blocking` directly.
- **straumr-server**: The blocking web server releases its thread while an async handler
  waits and drops the pending future on timeout, abort or expiry of the drain period.
  `OnDisconnect::EndRequest` now drops a waiting handler when the client leaves on
  `web::blocking::Server` and `web::serve_connection` too. On the latter,
  `connection_timeout` ends the wait whatever the disconnect policy.
- **straumr-server**: `App::compress` negotiates compression across the app. Like
  `Reply::compress`, it now skips known lengths below 256 bytes and media types unlikely
  to shrink by default, unless the client refuses identity. A new gzip encoder changes
  the compressed bytes. **Breaking changes**: `Compression` gains `min_length` and
  `worth_compressing`, and `zstd_level` takes a checked `ZstdLevel`. Replace
  `Reply::compress_with_zstd_level` with `Reply::compress_with` and construct the level
  with `ZstdLevel::new`.
- **straumr-server**: For in-process calls, `web::Request::build` takes the method and
  target. Supply the host with `header` and finish with `body`, which sets the length.
  `Reply::write_to` writes the body to a blocking writer and `Reply::into_blocking_reader`
  lets the caller read it instead.
- **straumr-http-core**: On HTTP/1.1 and HTTP/2 a bare response to HEAD now omits
  `content-length` instead of claiming zero. This also fixes filtered web replies.
  `Response::outgoing_body` returns `OutgoingBody::Empty` for an undeclared body.
  A bare response and one with an explicitly empty body now compare unequal.
  `Response::without_body` removes the declaration.
- **straumr-http-core**: Added `OwnedRequestHead::build` for checked requests and
  `UsageError::InvalidRequest` for parser errors in locally built requests. HTTP/2
  servers can prepare a reply with `h2::conn::ResponseHead`, inspect send windows,
  discard received bytes, check for a partial head and shrink idle buffers. They can
  also use `ping` and `awaiting_ping`, including while draining a connection.
- **straumr-server**: Synchronous code that still reads a request body when its connection
  ends by `connection_timeout`, the end of `drain_timeout` or an abort gets a
  `BodyError::Io` with the `Cancelled` that says so, on the Tokio server as well. It was
  `BodyError::Unavailable`. An upload that a handler has read to its end no longer counts as
  failed if the connection is lost after that.
- **straumr-server**: A synchronous reply such as `Reply::writer` that runs on a worker, and
  finds that nobody takes the rest since its connection or request has ended, gets the error
  that ended it, such as `Cancelled::ConnectionDeadline`. It was always `BrokenPipe`, or
  `Cancelled::PeerDisconnected` for a body declared empty.
- **straumr-server**: A request body that has failed is reported as a
  `ListenerEvent::Failure` in `Phase::Body` also if its handler panics or is dropped
  after that.
- **straumr-server**: `web::serve_connection` names `Phase::Connection` also if
  `connection_timeout` ends a request without a body. It was `Phase::Handler`.
- **straumr-server**: On `web::blocking::Server`, a panic of the listener, or one of its
  clock on the thread that watches parked connections, no longer leaves that thread
  behind or takes parked connections along. A parked session that the end of the server
  cuts off is reported with its own error if it had one. `Clocks` says what a clock may
  not do.
- **straumr-server**: A graceful stop removes the path of a Unix socket before it waits
  for the requests under way, on `web::blocking::Server` and `web::runtime::Local::serve`
  as well.
- **straumr-server**: A stream of yours that passes on the timeout of another connection of
  this crate has failed. It no longer gets a 408 or a `BodyError::Timeout`, as if a budget
  of its own connection had run out.
- **straumr-server**: On a Unix socket under Linux, the servers and
  `blocking::Socket` find out within moments that the write side was shut down or that
  the peer has shut down its read side, also while they wait for room and without any timeout.
  On Tokio that goes for an upgraded session as well, and `runtime::UnixStream` does it for a
  socket that you give to `runtime::serve_connection`. **Breaking change**: on the Unix
  listeners of `web::runtime`, `Stream::downcast` finds that type and not Tokio's `UnixStream`,
  which `into_inner` gives.
- **straumr-time**, **straumr-http** and **straumr-ws**: The same goes for the connector
  `straumr_http::Unix`, on both drivers and under `straumr_ws` as well. An upload to a server that has
  shut down reading without an answer fails as `ErrorKind::Transport`, where it waited until a
  timeout. For a WebSocket,
  TLS or a connector over a Unix socket of your own, put that first into `straumr_time::UnixStream` on
  Tokio, with the features `socket` and `tokio`, or into `straumr_http::socket::AsyncIoUnixStream` on
  async-io. The first is also `straumr_ws::tokio::UnixStream` and `web::runtime::UnixStream`.
- **straumr-http**: `IdlePool::max_per_host` closes the excess as soon as connections
  become idle, except while a request waits that could use one, and a connection past
  `IdlePool::timeout` is never used again. An HTTP/2 connection whose server takes no
  more output stops taking requests after `idle_timeout` or `head_timeout`. Those that
  wait on it fail as unprocessed.
- **straumr-http**: More errors say for certain that nothing of a request went out, with
  `unprocessed()` and `Dispatch::NotSent`: also when the runtime goes away under it, and when an
  HTTP/2 connection ends with the request still queued after its time was up, if the error is
  made after that.
- **straumr-http-core**: HTTP/2 announces freed window credit as soon as the peer runs
  out, so bodies that nobody reads no longer stop other uploads. Late frames of many
  requests that were cancelled at once no longer end the connection, and neither does a client
  that reads a large response in small steps after all of it was sent. Window updates count against
  `max_unread_answers`. `reset_budget` and `control_budget` of `h2::conn::Config` take the
  most frames in a row and what each response or piece of work adds, never beyond that.
  A connection whose `reset_budget` is used up no longer ends with the requests that are open
  on it: it takes no more, finishes those, and tells the peer with a `GOAWAY` of `NO_ERROR`
  which it has not looked at. The new `Event::ResetsSpent` replaces `ConnErrorKind::RapidReset`,
  and the listener of `straumr-server` hears `Http2Error::ResetsSpent`. The client of
  `straumr-http` sends its next requests on another connection.
  Their defaults and that of `max_unread_answers` grow with `max_concurrent_streams`.
  Added `output_end` and `acknowledged` of `Connection`, which say how much of
  the output the peer has read by its `PING` ACKs. `ResponseHead::send` refuses a 2xx to a CONNECT, and
  `send_trailers` refuses a CONNECT without a final response.
  **Breaking change**: `h2::conn::ResetCause::Local` carries a `StreamError` with the
  reason instead of the wire code, which `StreamError::code` gives. Added
  `Connection::peer_goaway`, which gives the last GOAWAY of the peer as a `PeerGoAway`.
- **straumr-http-core**: Neither version of HTTP reports a received field that may not be
  sent in trailers. HTTP/2 now drops one such as `date` or `set-cookie` instead of
  resetting the message, so straumr-http keeps a response that was complete. Fields that
  make any HTTP/2 message malformed are still refused.
  HTTP/1.1 no longer reports any of them, `authorization` and `cookie` included.
  **Breaking change**: `is_trailer_forbidden`, `is_h1_managed_field` and
  `is_standard_hop_by_hop` of `fields` take the name as bytes.
- **straumr-http**: `Error::peer_goaway` has the last GOAWAY known when a failed request was
  done with its connection, whether the server closed that in order or not. `Display`
  names its code for the kinds that say that the connection ended. **Breaking change**:
  `?` turns an `io::Error` into the client's own error only if its payload is the one
  that a `Response` gave as a reader. An `Error` that you convert yourself, such as from
  `Response::chunk`, becomes `ErrorKind::Io` with the original as its source.
- **straumr-proxy**: Plain HTTP connections can be reused across paths of one origin
  when a PAC script cannot distinguish them. Changes to system settings take effect
  when a new connection opens.
- **straumr-proxy**: On macOS, a PAC script that the system settings hold as text, as
  a VPN profile can, is run instead of failing every lookup. CFNetwork runs it, and
  that of `Resolver::pac_script`, without the `pac` feature and also with it, so there a
  script sees `ws` as `http` and other schemes as `https`. **Breaking changes**: the
  settings of macOS are no longer read with `scutil`. A failure to read them is the new
  `Error::MacOsSettings` and no longer passes for a machine without settings. Removed
  `SettingsHelper::Scutil`, `SettingsProgramFailure::Unavailable` and
  `NativePacFailure::NoSystemSettings`.
- **straumr-proxy**: **Breaking changes**: add `ftp` to `ManualProxies` literals.
  System settings can now route FTP separately. Selecting an `ftp://` gateway fails
  because it cannot make a tunnel. MATE reads `org.gnome.system.proxy` and reports
  `Origin::Gnome`. Removed `Origin::Mate`. In GNOME and MATE, HTTPS inherits the HTTP
  proxy when unset. Without a SOCKS proxy, other protocols also fall back to HTTP
  unless `use-same-proxy` is false.
- **straumr-diagnostics**: **Breaking changes**: removed `ProxySettingsOrigin::Mate`
  (use `Gnome`), `Event::ServerExecutorFallback` and `Event::ServerCompressionSetupFailed`.
- **straumr-tls**: A blocking `TlsStream` whose transport panics has failed in both directions,
  as an asynchronous one has, and no longer sends the same bytes again if it is used after
  that. What it then reports is not passed off as an error of the transport by
  `transport_error`. An entropy source that fails while a `HandshakeSigner` draws from it is
  reported as `EntropyUnavailable`, like one that fails the engine.
- **straumr-tls**: On Windows and macOS too, `SystemTrust::with_extra_roots` refuses a root
  that `RootCertStore::add_der` refuses: one with a critical extension that
  `straumr-tls` does not recognize on a trust anchor, such as `certificatePolicies`, or an
  ML-DSA root with a key usage that such a key cannot have. For the latter there is
  `StoreError::ForbiddenKeyUsage`, in place of `Certificate` with `Malformed`.
- **straumr-tls**: A root given to `SystemTrust::with_extra_roots` grants on Windows and macOS
  what it grants elsewhere, and no more. A server that the system accepts because of it has to
  pass the built-in verifier as well, on the path that the system chose. So the root's own name
  constraints, extended key usage, path length and policy limits count, whether or not the
  system reads them. A private CA whose certificates only the system tolerates is now refused
  there as on Linux, for instance over an issuer name that is encoded differently, and so is a
  server that staples an OCSP response that is stale or cannot be verified.
- **straumr-diagnostics** and **straumr-tls**: Whatever refuses the certificate of a peer in a
  handshake is told by one event, `TlsPeerRefused`: also a name that does not match, a stapled CRL
  that cannot be read, a verifier of yours, Windows, macOS, and the checks that come after those two.
  `TlsSystemVerdict` tells what the system had said, with its codes, and that it had accepted a
  server that straumr-tls then refused. All events about one judgement have its number, which
  `CertificateError::judgement` gives as well, and those from a search for a path the number of that
  search. `TlsCrlSkipped` says which list, by its place in the new `CrlStore::iter`. A search tells
  each detail once and no more than 32, and then `TlsDetailOmitted`. **Breaking changes**:
  `TlsPathVerificationFailed` and `TlsWindowsTrustRejected` are gone for these, and so is
  `TlsExtraRootRejected`, which said the same as the error of `SystemTrust::with_extra_roots`.
  `TlsCertificateRejected`, `TlsPathRejected` and `TlsCrlSkipped` have other fields. New is
  `enabled_for`, whether somebody hears of events of a level.
- **straumr-tls**: The stapled OCSP responses that are checked after Windows or macOS has trusted a server
  share one allowance of 64 signature verifications. Each had its own, so a server could ask for thousands.
  One that needs more is refused with `PathLimit::Signatures`. A stapled revocation now also counts if the
  issuer's certificate has something that only the system tolerates, such as an odd date.
- **straumr-diagnostics** and **straumr-tls**: The event `TlsStapleSkipped` tells which of these responses
  could not say whether a certificate is revoked, and why, as a `StapleRejection`. The system still decides then.
- **straumr-tls**: `OcspResponse::check_for_cert` and its variants give `OcspCheckError::SignatureLimit`
  whenever the verifications run out. Another certificate for the same responder could hide that.
- **straumr-tls**: **Breaking change**: `PlatformOperation::VerificationTime` replaces `DateRange` and
  `FileTime`. Windows is no longer asked about a time after the year 9999, as macOS was not. On both, a
  missing time is told before a chain that is too large and a name that does not match.
- **straumr-tls**: **Breaking changes**: `basic_constraints`, `key_usage`, `extended_key_usage`,
  `subject_alt_name`, `name_constraints`, `certificate_policies`, `policy_mappings`, `policy_constraints` and
  `crl_distribution_points` of `x509::extension` return a `Result`. They refuse what our own readers do, such as
  an empty list, a path length without a CA or text that is not printable ASCII.
- **straumr-tls**: `name_constraints` wrote an IP address without its mask, and `crl_distribution_points` a
  `SEQUENCE` too many around each URL, so certificates issued with either had a malformed extension. An address
  now constrains that one host, and an IPv4-mapped IPv6 address, which no certificate can have, is refused.
- **straumr-diagnostics** and **straumr-tls**: The warning `TlsVerifierLimitReached` says that
  handshakes get no thread for their verifier since too many of them are at work, as when one
  hangs. It comes at most once a minute for each limit, with the number of handshakes refused.
- **straumr-tls**: Certificate checks that hang no longer keep a thread each without a limit. Nothing
  can stop a verifier that blocks, as `SystemTrust` does on Windows and macOS, when its handshake is
  given up. While 64 threads work for such handshakes, or 1024 for handshakes with a verifier that
  blocks at all, `TlsStream::new_async` and `new_futures` fail with `Error::VerifierUnavailable`,
  whose source is the new `VerifierLimit`. The limits are for the whole process. These threads are
  used again and serve a handshake only while it has work for them, so a peer that says nothing
  costs none. If the system refuses a thread, that is `VerifierUnavailable` too, and in each case
  the driver tries to tell the peer `internal_error`.
- **straumr-tls**: `TlsConnector::agent` now honours ureq's proxy configuration,
  including proxies from the environment, over HTTP, HTTPS and SOCKS proxies. ureq reads the
  variables by a rule of its own, which `docs/proxy-discovery.md` compares with that of
  **straumr-proxy**. The `ureq` feature needs ureq 3.6.1, which forwards a request for an `http`
  URL through an HTTP or HTTPS proxy where earlier versions asked for a tunnel. The
  proxy's refusal is an ordinary response then. A proxy built with `force_tunnel(true)`
  tunnels every request that goes through it.
- **straumr-server** and **straumr-time**: On macOS, a peer closing before socket
  options are set no longer causes setup to fail in the servers, the stub's reset
  path or the constructors of `Socket` and `TimedSocket`.
- **straumr-sftp**: If the server refuses an atomic upload's rename and then reports
  the temporary file missing, the upload now fails with `CommitUnknown` and reports
  `Publication::Unknown`. If you drop the upload, the verdict is provisional until
  the next exchange with the server. `close()` reports the error too.
- **straumr-sftp**: On Tokio, a failed start now requests that any process already
  running be killed. On Windows, waiting for it to exit could deadlock an executor
  that polls inside `wake`. Both drivers now arrange to kill and reap the process
  before notifying the observer on abort.
- **straumr-http-core** and **straumr-http**: A TRACE is refused if it has any field whose
  name says that it carries credentials, such as `x-api-key`, or one marked sensitive. It
  was `authorization`, `proxy-authorization` and `cookie` alone. **Breaking change**:
  `fields::trace_credential` also takes whether the field is marked sensitive.
- **straumr-http**: `ClientLimits::request_fields` defaults to 1024 in place of 2048, which
  `request_field_bytes` never let a request reach. A zstd window over 16 MiB is
  `LimitKind::DecoderWindow` and content that needs a dictionary is
  `DecodeError::DictionaryRequired`. Both were `DecodeError::Corrupt`. A Tokio client used
  outside a runtime returns `InvalidRequest::Runtime` instead of panicking.
- **straumr-server**: Added `BLOCK`, the size that the write and upload timeouts count in.
  **Breaking change**: `blocking::ShutdownHandle` has no `Default`, since such a handle
  stopped nothing.
- **straumr-ws**: **Breaking changes**: `Keepalive::with_ping_interval` takes a
  `NonZeroDuration`, and `AcceptPolicy::with_hosts` refuses an empty list, which allowed
  every host. Use `AcceptPolicy::any_host` for that. Added `Limits::AUTOMATIC_HEADROOM`
  and `frame::MAX_CLOSE_REASON`.
- **straumr-proxy**: A malformed proxy variable is reported in the spelling that was found.
  **Breaking change**: `ProxyVariable` is no longer an enum: compare its `name()`. An empty
  or relative `HOME` or `XDG_CONFIG_HOME` no longer makes KDE's settings be read from the
  working directory. WPAD takes the domain from the last `search` or `domain` line of
  `resolv.conf`, as the system does.
- **straumr-tls**: **Breaking changes**: with `OcspCheckOptions::new`, `check_for_cert` and
  `check_for_cert_with_nonce`, an OCSP response without `nextUpdate` counts for one day, as
  it does in the handshake. Use `without_max_age` for the former behaviour. Removed
  `CertificateRevocationList::is_revoked` (use `contains_serial` with
  `SerialNumber::from_magnitude`) and `rsa::BLINDING_REFRESH_INTERVAL`.
  `der::encode_context` panics for a tag number over 30.
- **straumr-tls**: Files of installed roots have to be regular files, a bundle of at most
  16 MiB and a hashed file of at most 1 MiB. `Connection::record_size_limit_negotiated`
  answers for TLS 1.2 as well.
- **straumr-sftp**: Resuming an upload on a server without `fstat` fails with
  `Error::Unsupported` also if the server answers with a plain failure. On Windows
  `SshConfig::validate` passes over empty entries of `PATH`, as starting `ssh` does.
- **straumr-tls**: **Breaking changes**: `HmacDrbg::new` and `reseed` return a `Result`, with
  `RngError::EmptyEntropy` where they panicked.
  `mlkem::EncapsKeyCheckError` is now `KeyValidationError`, since it is about either key. Use
  the `BYTES` of the ML-KEM-768 types in place of `mlkem::ENCAPS_KEY_BYTES`,
  `DECAPS_KEY_BYTES` and `CIPHERTEXT_BYTES`. `Debug` of post-quantum public keys and
  ciphertexts shows a short digest in place of every byte.
- **straumr-tls**: OCSP nonces follow RFC 9654: `OcspRequestBuilder` takes 32 to 128 bytes and
  `random_nonce` draws 32, and `OcspResponseBuilder` takes up to 128. A response whose check
  runs out of signature verifications gives the new `OcspCheckError::SignatureLimit`, not
  `InvalidSignature`. Certificates whose `pathLenConstraint` or policy constraints count
  beyond 32 bits are accepted, as no path is that long.
- **straumr-tls**: `file_keylog` no longer creates a probe file beside an existing key log: it
  compares the owner with the effective user. It refuses a named pipe at once instead of
  waiting for a reader. A key log that cannot be written is reported once until a line gets
  through. TLS 1.2 connections let go of the handshake's bytes once it is done.
- **straumr-http-core**: **Breaking changes**: removed `h2::frame::PREFACE`, which is
  `H2_PREFACE`. `h2::FrameError::SettingValue` has a `SettingId`. Added `SettingId::name`,
  `h2::frame::INITIAL_WINDOW_SIZE` and `INITIAL_HEADER_TABLE_SIZE`,
  `fields::CONTINUE_EXPECTATION` and `is_continue`, and `grammar::hex_value`.
- **straumr-server**: `Router::try_insert` and `App::try_route` return a `RouteError` that
  names the method, the pattern and what is wrong. The methods that panic say the same, and
  where they were called. **Breaking changes**: a pattern that repeats a capture name, such as
  `/:id/:id`, is refused. Removed `Admission::accept_poll_interval`, which did nothing on
  Unix and Windows. The crate no longer compiles for any other target.
- **straumr-server**: A client that is gone by the time the server closes its connection is no longer
  reported as a failure in `Phase::Linger`, nor returned as one by a `serve_connection`. That could come
  for any client on TLS that says goodbye and does not wait for the server's, among others. While the
  server stops, a client that does not finish its unread upload in time is not reported either.
  A streamed reply without a length to an HTTP/1.0 client ends with the connection. If that end fails,
  it is reported in `Phase::Response`, also while the server stops, and it has the
  `write_timeout` where `linger_timeout` could cut it short.
- **straumr-server**: `tls::Stream::close` no longer fails with `NotConnected` if the peer was gone
  once the `close_notify` was sent. The same goes for the stream of a `Reply::takeover` on TLS.
- **straumr-server**: A timeout that has ended a stream of your own, as `straumr_time::over` gives it,
  has the cause `FailureCause::Timeout`. It was `Transport`.
- **straumr-http-core**: `ServerConn::persistence` names `CloseReason::UntilClose` for every reply whose
  body ends with the connection. An HTTP/1.0 request without keep-alive, for one, hid that.
- **straumr-server**: While a listener stops, a handshake that fails for a reason of its own,
  such as a wrong ALPN list, is reported. Only those cut short by the stop are not. If the
  socket is found closed while the blocking server reads an upload, the connection ends as
  with a reset, and the handler does not run.
- **straumr-ws**: `Limits::with_max_message` raises the frame limit along with it unless
  `try_with_max_frame` is called. **Breaking changes**: call
  `AcceptPolicy::with_required_protocols` in place of `with_protocols` and
  `require_protocol`. It refuses an empty list, and both refuse repeated names.
  `AcceptPolicy::keepalive` returns a `&Keepalive`. A client that offers more than 64
  subprotocols, or whose request exceeds 16 KiB, gets a `ConfigError` before it dials, the
  latter as `RequestTooLarge`. The default timeouts have names,
  `Keepalive::DEFAULT_CLOSE_TIMEOUT` and `DEFAULT_MESSAGE_TIMEOUT`, as have
  `Limits::DEFAULT_SEND_AHEAD` and `DEFAULT_CLOSE_SEARCH`.
- **straumr-proxy**: **Breaking changes**: `ResolverBuilder::pac_timeout` is now
  `lookup_timeout`, since it bounds reads of the settings too. `NativePacFailure::WinHttpStart`
  carries the error code. On Windows the WinHTTP session is opened with the first script, and
  again if that failed. The location of a script is trimmed wherever it comes from, and a
  blank one counts as none. More reads that hang can be left behind before others are refused.
- **straumr-sftp**: Named local files have to be regular files. A named pipe is refused at
  once, where it could block for ever, in the blocking driver beyond any timeout.
  `SshConfig::user` also refuses `*`, `?`, `[`, `]` and a space before a dash, as newer `ssh`
  does. **Breaking changes**: `Error::InvalidPath` holds a `PathFault` and `Error::Internal` an
  `InternalFault` in place of text. A temporary name that hits its own target is
  `Error::TemporaryNameCollision`. `Capability` is exported at the root of the crate only.
- **straumr-tls**: **Breaking changes**: `tls::is_public_suffix` is replaced by
  `tls::registry_suffix`, which takes a `DnsName` and gives the public suffix it is under.
  `hash_algorithm` of `OcspRequestBuilder` and `OcspResponseBuilder` takes an
  `x509::OcspHash` in place of an object identifier, and their `nonce` returns a `Result`,
  where a wrong length failed only when building or signing.
- **straumr-tls**: Alerts follow the RFCs more closely. A TLS 1.2 server that picks a suite
  that was not offered, a ServerHello with compression and a record of another version after
  the negotiation are `illegal_parameter`, and an empty ALPN name is `decode_error`. A server ignores
  a `status_request` of a type it does not know, which ended the handshake. An ECDSA signature
  with a number too long for its curve is `ec::Error::Verification` and not `Malformed`.
- **straumr-tls**: Every complete handshake message counts towards the limit of messages
  without application data, for users of `Connection` as well. Some key updates did not. The
  answer to a key update that this side asked for never counts. On Windows and macOS the path
  that the system accepted is judged by the signature policy of the configuration. An RSA key
  allocates its blinding values with the first signature.
- **straumr-http**: **Breaking change**: `RedirectRefusal::Inadmissible` says why, with the
  `kind` of the error and the `InvalidRequest` behind it. Added
  `LocalKind::DecoderAllocation` for a zstd decoder without memory, which was `Invariant`. An
  error of kind `Invariant` names the place in the source.
- **straumr-diagnostics**: **Breaking change**: `Event::HttpDecodeRejected` has the `coding` and
  the `cause`, and is reported for every content that cannot be decoded. The new
  `Event::HttpInvariant` reports a bug in the HTTP client at `Level::Error`, with its place in
  the source. `Event::WsCloseTimeout` is reported once if a WebSocket gives up output or the
  wait for the peer's Close, and no longer if only the end of the stream is missing.
- **straumr-server**: `tls::Acceptor::set_identity` takes whatever converts into a
  `tls::ServerIdentity`, so a certificate whose key is in a device can be rotated in a running server,
  and with staples. `Acceptor::snapshot` and `Acceptor::replace` change anything else of the
  configuration, such as a staple, the CRLs or the roots for client certificates, unless
  somebody has changed it since the snapshot: that is `ReplaceError::Changed`.
- **straumr-server**: `tls::Acceptor::set_identity` no longer holds up new handshakes while it
  prepares the certificate. A handler that waits in `blocking::Context` without
  `cancel_on_disconnect` wakes every `TransportConfig::read_slice` and not every
  `disconnect_poll_interval`. `TcpOptions::user_timeout_floor` works on Android as well.
- **straumr-ws** and **straumr-http-core**: Added `RequestRefusal::response_fields` for an
  HTTP layer that writes the answer itself, `Display` for `Refusal`, and
  `status::write_status_line`.
- **straumr-proxy**: **Breaking change**: `Resolver::explicit` fails with a `ConfigError` that
  names the field of `ProxyConfig`. Added `Resolver::skipped_bypass_source`. Of variables with
  one name the first counts everywhere, also if it is empty. WPAD no longer asks a public
  suffix that the list knows only by an exception below it, such as `kawasaki.jp`.
- **straumr-tls**: **Breaking changes**: a SHA-256 has a type that says of what it is.
  `IssuerPolicy::only_private_p256` and `RootCertStore::distrust_cert_sha256` take a
  `CertSha256` and `distrust_spki_sha256` a `SpkiSha256`. Both parse and print 64 hex digits.
  `PlatformError::operation` returns a `PlatformOperation` in place of text.
  `x509::extension::subject_key_identifier` takes the `AnyPublicKey` and returns a `Result`, so
  that nobody has to cut the key bits out of its encoding.
- **straumr-tls**: Added `CrlStore::retain` for a refresh that retires old lists. An identical
  CRL counts once, also if it is stapled. `Certificate::subject_key_identifier` reads the
  extension, `BoxedRsaPrivateKey::num_primes` tells a key of more than two primes, whose
  `primes` are not all of them, and `x509::oid` has the identifiers of CRLs.
- **straumr-tls**: A ClientHello may take 64 KiB with its handshake header, for every server
  and for `peek_client_hello` and `ClientHelloPeeker`. One that declares more is refused with
  `decode_error` as soon as its header is there. A server for one version took more, and
  the peekers asked for more without end. Neither record headers nor what follows a complete
  hello count. A server keeps no records of a hello that is not complete, also one for both
  versions. The buffer that you peek into can approach 407 KiB before there is an answer, since a
  hello can come in records of a byte each.
- **straumr-tls**: An established connection no longer keeps the buffer of the longest handshake
  message it got, which can have 128 KiB. A TLS 1.3 client no longer keeps the list of signature
  algorithms in the server's request for a certificate, which could take almost 64 KiB.
- **straumr-http**: **Breaking change**: `OriginHost::from_url` gives `None` for a scheme other
  than `http` and `https`, and `OriginHost::scheme` says which of them it is.
- **straumr-server**: A listener that fails for good no longer ends the server, on threads or
  on Tokio. Its socket is closed, the others go on, and it is reported at once as the new
  `ListenerEvent::AcceptFailed`, and as `Event::ServerAcceptFailed` at `Level::Error`. Watch
  for one of them, since the server keeps running. When the last listener has failed the
  server drains and returns a `ListenerError`, which says which listener it was. The kind is
  the same, and the system's error with its code is `ListenerError::error` and the source:
  `raw_os_error()` of what serving returns is `None` now. Only errors that say that the socket
  itself is unusable count as final. Any other is tried again after `Admission::accept_retry`,
  as is a blocking listener that finds no memory for a wait. **Breaking change**: `Phase` is
  `#[non_exhaustive]`.
- **straumr-ws**: **Breaking changes**: what needs randomness says so when it fails. Use
  `Connection::try_client` in place of `client` and `ClientHandshake::try_new` in place of
  `new` and `default`. `Connection::client_with_seed` and
  `ClientHandshake::connection_with_seed` are gone: with an entropy source of your own, use
  `try_client_with_entropy` and `connection_with_entropy`. The setters `with_max_frame`,
  `with_send_frame` and `with_input_buffer` of `Limits` are gone as well, since they changed a
  value out of range without a word. Their `try_` forms return an `InvalidLimit` with the
  bounds in place of `None`.
- **straumr-sftp**: **Breaking changes**: the fields of `DownloadCheckpoint` are methods, and
  `DownloadCheckpoint::resume` makes one from saved numbers. A process that started and whose
  pipes could not be set up is `Error::Pipes` and not `Error::Spawn`. Messages leave out the
  middle of a text over 120 bytes that came from the server or from `ssh`, names of files
  included, and say how much that is. Paths that the caller gave are printed whole.
  `Error::Unsettled` names a few changes and counts the others. The values have everything.
- **straumr-diagnostics**: Every event has its level on purpose now: `Warn` is for what an
  operator should look at, such as a failure of the system's entropy, a proxy marked down or
  an accept that has to be retried, and what a peer can cause is `Debug`, the timeouts
  included. The target of the `log` feature is `LOG_TARGET`. **Breaking changes**: removed
  `Event::TlsKeyLogUnavailable`, which nothing reported. `HttpRetirement` and `ServerPhase` are
  `#[non_exhaustive]`.
- **straumr-http**: Added `Client::send_within`, which takes an outer deadline on Tokio as
  `BlockingClient::send_within` does and keeps what is known of the request's dispatch. Set
  `Config::clock` to the clock of the cutoff. The threads of blocking connections have a number
  in their names, such as `straumr-http-7`. **Breaking change**: `Transport` has a `route` in
  place of `protocol` and `forward`. Use `TransportRoute::Origin` with the protocol, or
  `TransportRoute::Forward` with the `ForwardProxy`, which is always HTTP/1.1.
- **straumr-http-core**: Added `Hidden`, which shows bytes in `Debug` as their length. A body in
  the `Debug` of requests, responses and events reads `<3 bytes>` now, without quotes.
  **Breaking changes**: `h2c` as an upgrade is `UsageError::DeprecatedProtocol`, and
  `UpgradeNotOffered` is left for a 101 that names a protocol the request did not offer. On
  HTTP/2 a 101, or a 2xx to a CONNECT that opens no tunnel, is `InvalidState::Http2HandOff` and
  not `IncompleteUpgrade`.
- **straumr-tls**: Added `SignerPause`, the growing pauses between two questions to a signer
  without a readiness handle, and on Unix `Readiness::poll_fd`, for a poll of your own that
  waits for priority input too. `Readiness::wait_timeout` no longer rounds up to whole
  milliseconds. **Breaking changes**: `Error::UnsupportedSignatureScheme` holds a
  `SignatureScheme` and prints its name with the number. `Alert`, `AlertLevel` and `ContentType`
  are no longer public, since nothing public used them.
- **straumr-ws**: Blocking reads that time out free the buffers that hold nothing, as the Tokio
  driver does. **Breaking changes**: a head
  that is no valid HTTP is `RequestRefusal::HttpHead` or `ResponseRejected::HttpHead` with the
  `PeerError` of straumr-http-core, which this crate exports. `MalformedHead` is left for the
  version, the form of the target and the extension offer. `UrlError::InvalidUrl` is replaced by
  a variant for each fault, such as `Fragment`, `UserInfo`, `MissingHost` and `InvalidPort`.
  `FrameHeader::encode` refuses an oversized control frame with `WsError::Refused` and
  `CallRefusal::ControlTooLong`, since `WsError::ControlTooLong` is a fault of the peer.
- **straumr-proxy**: At most 32 routes of a script's answer are used. A lookup that failed for
  want of a reader, a worker or a thread, or that found its time partly spent, is no longer
  remembered, so the next one tries again. **Breaking changes**: removed `Error::NativePac`,
  whose failures come as `Error::PacLookup` with `PacFailureCause::Native`, and
  `ScriptFailure::Stopped`. Added `ReaderStart` to `WpadFailure` and `PacFetchFailure` for a
  thread that did not start, and `Invariant::EmptyPlan`.
- **straumr-sftp**: Added `Sftp::transfer_limits`, whose `TransferLimits` say what holds after
  the server's limits. **Breaking changes**: `SessionOptions::chunk_size` is a `ChunkSize` of at
  most 255 KiB and `window` a `TransferWindow` of at most 512. Larger values were lowered
  without a word. Add `max_listing_bytes` to literals of `SessionOptions`: the memory of one
  listing was fixed at 256 MiB, which is the default. `Limit::ListingBytes` holds the `limit`.
- **straumr-diagnostics**: **Breaking change**: removed `ProxyRouteFailure::Lookup` and
  `ProxyRouteFailure::OriginTls`, since neither fails a route.
- **straumr-time**: `Watch` has `now` and `pause`, which a transport with a clock of its own
  overrides together. `left` follows from `now`.
- **straumr-tls**: **Breaking changes**: `hash::Digest` can no longer be implemented outside
  the crate and has no `zeroize`: every hasher wipes its state when it is dropped, one that
  was never finished included. `CertificateRevocationList::this_update` returns a `Time` and
  `next_update` an `Option<Time>`, since a list whose dates cannot be read is never made.
- **straumr-tls**: `Debug` of certificates, requests for one, CRLs and OCSP responses shows
  the length of the DER, and that of names shows no values. `AlertDescription` and
  `ProtocolVersion` have `name` and `Display`, as in `unknown_ca (48)`, which the messages of
  errors use. That of `OfferRefused` lists the cipher suites and signature schemes by name.
- **straumr-tls**: Added `Pkcs8ReadOptions::rsa_policy`, and
  `BoxedRsaPublicKey::from_pkcs1_pem_with_policy` and
  `BoxedRsaPrivateKey::from_pkcs8_der_encrypted_with_policy`, for RSA keys outside the
  default limits.
- **straumr-http-core**: `h2::conn::Config` has a getter for every setting, such as
  `get_max_header_block`, which gives the value in effect. `Debug` of `Authority`,
  `OwnedAuthority`, `HostPort`, `Host` and `Origin` shows no host.
- **straumr-http**: A `TlsPolicy` whose configured roots could not be loaded tries again with
  the next connection. It kept the first error for good. **Breaking change**: the feature
  `high-level-client` without `blocking` or `tokio` does not compile and says why. It gave a
  crate without a client.
- **straumr-diagnostics**: **Breaking changes**: `Event::HttpOriginEvicted` replaces
  `HttpOriginsEvicted`, whose count was always one. `HttpRetirement` tells `IdleLimit`,
  `EvictedForHost`, `EvictedForClient` and `PumpEnded` from `PoolDropped`.
- **straumr-server**: **Breaking changes**: `Router` follows the rules of `App`. A second route
  of the same method and shape is an error, where it replaced the first, and `*rest` at the
  end of a pattern captures the remaining path, where an asterisk stood for itself.
- **straumr-ws**: **Breaking change**: `WsUrl::parse` refuses a host that is a single dot or
  ends in two, with or without the `dial` feature. No connector could reach one.
- **straumr-proxy**: **Breaking changes**: a script that exceeds a limit of the engine while it
  is loaded, as one with an endless loop does, is `ScriptFailure::ExecutionLimit`, and is
  remembered like other faults of a script. `SettingsProgramFailure::ReadOutput` and `Wait`
  and `MacOsSettingsFailure::WorkerStart` hold the system's error, which is their source.
  `MacOsSettingsFailure` is no longer `Clone`, `Copy` or comparable.
- **straumr-server**: `web::blocking::Server` has the TCP keepalive of 60 seconds and the user
  timeout of 90 that the Tokio server had. Both are now defaults of `web::Config`, so they
  stay if you replace the configuration of either server. Set `transport.tcp` to
  `TcpOptions::default()` to leave them to the system. `TransportConfig::default()` still does.
- **straumr-server**: **Breaking changes**: `blocking::serve_connection` takes a
  `ConnectionInfo` before the event sink, with the number, listener and peer that its events
  name. `web::conditional::plan` and `Directory::serve` take the current time, such as
  `(req.info.clocks.wall)()`, to read dates with a year of two digits. An app with
  `App::request_timeout`, which needs Tokio, is refused with `InvalidInput` by
  `web::blocking::Server` and `web::serve_connection` before they serve anything.
- **straumr-server**: The entity tags that `Directory::open` gives files no longer show the
  inode and the device. All of them change once with this version, so clients download those
  files again. `ContextInfo::wait_stop` wakes as soon as either stop signal changes, where it
  could look every 50 milliseconds. A Unix socket that is bound without its lock, or whose file
  is left behind, is reported.
- **straumr-tls**: An RSA signature that fails its check is still computed again without the
  CRT, and every such fault is now reported as `Event::RsaFault` at `Level::Error`. The key
  is damaged in memory or the machine miscomputes, so suspect the hardware.
- **straumr-tls**: **Breaking changes**: `pop`, `pop_into`, `recv`, `recv_into` and
  `abort_with_alert` of `Connection` could not fail and no longer return a `Result`. An empty
  name given to `ClientConfigBuilder::server_name` fails `build` with
  `ConfigError::InvalidServerName`, where it counted as none. `Prk::from_secret` returns `None`
  for a secret of the wrong length and no longer panics.
- **straumr-tls**: **Breaking changes**: `BoxedRsaPrivateKey::from_components`,
  `from_components_with_primes` and `from_components_with_other_primes`, which checked nothing,
  are gone. Use the new `from_crt_components`, which checks that all eight numbers fit together,
  or a parser for a key of more than two primes. Every key can be exported now, where one
  without its primes panicked. `PssSalt::Any` is replaced by `PssSpec::verify_any_salt`, so
  `PssSpec::salt_len` returns a `usize` and `rsa::Error::InvalidSaltPolicy` is gone.
- **straumr-tls**: The names given as strings to `Certificate::issue_with_sans`,
  `issue_general` and `CertificationRequest::create` may be IPv6 addresses and
  internationalized names, which become ASCII. Duplicates are left out. **Breaking changes**:
  `x509::Error::NameMismatch` is gone, and a bad name for a loopback certificate is `Malformed`.
  A PKCS#8 key that cannot be parsed can be `x509::Error::Der` with the reason in place of
  `Malformed`. An OCSP response whose responder is not found among its certificates, of which
  one cannot be read, gives the error of that certificate.
- **straumr-tls**: Added `logs_keys` to `ClientConfig` and `ServerConfig`. Building one that logs
  its keys is reported as `Event::TlsKeyLogEnabled`. `ServerConfig` also has `versions`,
  `key_exchange_groups`, `cipher_suites` and `requires_extended_master_secret`, both have
  `Debug`, and `ALPN_H2` names HTTP/2. Installed roots that are left out are reported as
  `Event::TlsInstalledRootsSkipped`, and a directory that you named without hashed names in it
  as `SkipReason::NoHashedFiles`. A client for TLS 1.2 alone makes keys only for the groups it
  offers.
- **straumr-http-core**: **Breaking changes**: `HttpDate::parse_unix_seconds` and
  `RetryAfter::parse` take the current time in Unix seconds. A year of two digits is at most 50
  years ahead of it, as RFC 9110 asks, where 70 to 99 was always the last century.
- **straumr-http-core**: Unless set, `max_header_block` of `h2::conn::Config` grows with
  `max_header_list_size`, and `max_continuations` with the block, so that a raised list size is
  honoured. The default for the latter is 36 in place of 32. Added
  `rejected_field_index` to `Request` and `Response`, which says which header was refused,
  `h2::conn::Scheme::parse` and `transport`, `grammar::StoredHostPort` and the module `wire` for
  writing an upgrade request.
- **straumr-http**: Making a client fails with `ErrorKind::TlsSetup` if the settings of its
  `TlsPolicy` cannot work together, where every request failed. A connector of your own can
  implement `Connector::check` for that. Added `TlsPolicy::check`, and `TlsPolicy::preload` to
  load the roots before the first request. A connect timeout that ran out in the client's own
  queue for lookups has a `DialError::Local` as its source.
- **straumr-http**, **straumr-proxy** and **straumr-ws**: A TCP keepalive that the system does
  not take no longer fails every dial. It is rounded up to a whole second, or millisecond on
  Windows, and capped at 32767 seconds, as on the server.
- **straumr-proxy**: A proxy that stays silent for 1.5 seconds goes behind the others for a while
  (`with_down_ttl`), whoever's limit ended the wait. Only the connector's own timeout did that, and
  it did also if there was hardly any time left for the proxy. Shorter waits, as under a connect
  timeout of 2 seconds, add up for requests with as little time. A SOCKS 5 proxy that does not answer the
  greeting is one of them too. One that takes a `CONNECT` and does not answer goes behind another
  that opens the same target in less time, for that target. If a proxy refuses that was put before
  such a one, the latter is still asked. Before, a proxy that had been silent once left its targets
  for five minutes to another that might refuse them. **Breaking change**: `ConnectError::earlier` is
  `ConnectError::others`, since such a proxy is tried after the one whose refusal is the error.
- **straumr-proxy**: A proxy that needs more than its part of the time is no longer cut short for the
  next route. That one begins beside it, and the first to open is used. Before, a proxy that was slow
  and worked failed every request for as long as another one was remembered as down. A `Network` sees
  the end of the whole attempt in `Dial::cutoff` and `Lookup::cutoff`, unless another route has failed for
  good before, and can be asked for two routes at once.
- **straumr-proxy**: `HttpConnector` checks the TLS policies for origins and for an `https://`
  proxy it was given when the HTTP client is made.
- **straumr-proxy**: NetworkManager is asked for the proxy settings of all active connections at
  once. One that goes away meanwhile makes the lookup start over, and no longer fail.
- **straumr-ws**: Added `Dialer::check`, which finds a connector that cannot work before the first
  dial. If a buffer cannot grow, the connection fails with `WsError::AllocationFailed` where the
  process aborted, and `Event::to_message` returns `None`. The opening request, which can carry
  credentials, is wiped from memory on both sides. On Tokio, diagnostics observers are called
  after the lock of the connection is released.
- **straumr-sftp**: Closing a session waits 5 seconds for `ssh` to exit in place of 60, and then
  kills it. That alone is still no error, but is reported as `Event::SftpShutdownTimedOut`. Set
  `SessionOptions::shutdown_timeout` for more.
- **straumr-sftp**: **Breaking changes**: `SshConfig::option` refuses an option that the crate sets
  itself, such as `ConnectTimeout` or `BatchMode`, with `SettingFault::AlreadySet`. `ssh` ignored
  it. `IdentityFile` can still be added. `Error::TimedOut` has the `duration` of the timeout and
  `Error::Spawn` says with `default_program` if the program was the crate's choice.
  `Error::WorkerSpawn` names its thread without `sftp-`.
- **straumr-sftp**: Added `Sftp::messages`, what `ssh` has written to its standard error so far,
  and `SshConfig::inherit_env`, which passes on one more variable to an isolated `ssh`, beside
  those in `ISOLATED_ENVIRONMENT`. On Windows `/usr/bin/ssh` is no longer looked for on the
  current drive.
- **straumr-diagnostics**: The names of all threads begin with `straumr-` and are short enough for
  Linux to show the kind. Those of straumr-sftp began with `sftp-`: `sftp-process` is
  `straumr-stderr` and `sftp-interrupt` is `straumr-intr`. In straumr-tls `straumr-tls-timer` is
  `straumr-timer` and `straumr-tls-worker` is `straumr-tls-job`.
- **straumr-diagnostics**: **Breaking changes**: `ThreadStartFailed`, with the name of the thread,
  replaces `ServerPollWorkerSpawnFailed` and `SftpWorkerStartFailed` and covers all crates.
  `EntropyUnavailable` replaces `TlsEntropyUnavailable`. Removed `TlsPlatformNameMissing`, which
  comes as `Error::MissingServerName`. `HttpConnectionRetired` has the `failure` that ended the
  connection and the `code` of the last GOAWAY. `ServerFailed` has a `cause`, and is a warning if
  that is the application or the server itself. A wait that ends the listener loop is
  `ServerPollWaitFatal` at `Level::Error`.
- **straumr-diagnostics**: Added `HttpLookupQueued`, and `ProxyLoginExhausted` and
  `ProxyDiscoveryEngineMissing` for what was reported as `ProxyPasswordRefused` and
  `ProxyDiscoveryUnavailable`. These two are `Debug` and not `Warn`.
- **straumr-time**: Added `Backoff` for doubling pauses, `wait_step` and `Deadline::step` for
  waiting in bounded steps, and `lasting` for an error that must not invite another try.

## 0.0.1 - 2026-12-23

First release. Requires Rust 1.95.

- **straumr-tls**: TLS 1.2 and 1.3 for clients and servers over a sans-IO core, X.509 path
  validation and certificate issuing, hybrid post-quantum key exchange, and opt-in ML-DSA
  authentication for private TLS 1.3 connections. Blocking, Tokio and `futures-io` streams,
  a connector for ureq, and trust from the bundled roots, the installed root bundle or the
  operating system.
- **straumr-http**: pooled HTTP/1.1 and HTTP/2 client with blocking and Tokio drivers.
- **straumr-server**: HTTP/1.1 server and web layer, blocking or on Tokio, with optional TLS,
  JSON, forms, multipart, static files and compression, and a stub server for tests. It does
  not speak HTTP/2.
- **straumr-ws**: WebSocket client and server with blocking and Tokio drivers, and dialing
  from a URL.
- **straumr-proxy**: proxy discovery, `NO_PROXY` rules and optional PAC scripts, with HTTP
  CONNECT and SOCKS tunnels and a connector for straumr-http.
- **straumr-sftp**: SFTP client over the system's `ssh`, with blocking and Tokio drivers.
- **straumr-http-core**: the HTTP/1.1 and HTTP/2 grammar and sans-IO engines behind the
  client and the server.
- **straumr-time**: the timeout and deadline rules of the family, and a socket for blocking
  code whose timeouts hold.
- **straumr-diagnostics**: structured events from all of the crates, for an observer or the
  `log` crate.
