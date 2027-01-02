//! Manual OpenSSH capture. The tests below only replay committed bytes.
use crate::{Evidence, Run};
use std::io::{self, Error};
#[cfg(any(unix, test))]
use std::{
    io::{Read, Write},
    num::NonZeroUsize,
};
#[cfg(any(unix, test))]
use straumr_base::time::Deadline;
#[cfg(any(unix, test))]
use straumr_host::BlockingClock;
#[cfg(any(unix, test))]
use straumr_live::ssh::{self, Fixture};
#[cfg(any(unix, test))]
use straumr_ssh::{
    blocking::Client, tokio::Client as AsyncClient, trust::HostTrust, wait::Blocking,
};
use straumr_ssh::{exchange::Cipher, settings::Scheme};
#[cfg(any(unix, test))]
use straumr_ssh::{
    exchange::{Exchange, Turn},
    key_file::{self, PrivateKey},
    packet::Marked,
    settings::Server,
    trust::{HostStore, PublicKey, Scope},
    wire::Writer,
};

#[cfg(any(unix, test))]
// embedded: replay the RSA exchanges with the same SSH key used for capture.
const RSA: &[u8] = include_bytes!("../../../crates/straumr-ssh/testdata/rsa");
#[cfg(any(unix, test))]
// embedded: replay the P-384 exchange with the same SSH key used for capture.
const EC: &[u8] = include_bytes!("../../../crates/straumr-ssh/testdata/p384");
const CASES_DATA: [Case; 3] = [
    Case("ssh.openssh.aes128-gcm", Scheme::RsaSha512, Cipher::Aes128),
    Case("ssh.openssh.aes256-gcm", Scheme::RsaSha256, Cipher::Aes256),
    Case("ssh.openssh.p384", Scheme::P384, Cipher::Aes128),
];
#[cfg(any(unix, test))]
mod session;
#[cfg(unix)]
use session::run_session;
#[cfg(not(unix))]
fn run_session(_: &str) -> io::Result<Evidence> {
    Err(Error::other("requires Unix"))
}
pub const CASES: &[(&str, Run)] = &[
    ("sftp.the_server_offers_what_we_use", || {
        run_session("sftp.the_server_offers_what_we_use")
    }),
    (
        "sftp.files_of_every_awkward_size_survive_the_round_trip",
        || run_session("sftp.files_of_every_awkward_size_survive_the_round_trip"),
    ),
    (
        "sftp.transfers_work_up_to_the_chunk_and_window_maxima",
        || run_session("sftp.transfers_work_up_to_the_chunk_and_window_maxima"),
    ),
    ("sftp.files_without_a_meaningful_size_can_be_read", || {
        run_session("sftp.files_without_a_meaningful_size_can_be_read")
    }),
    ("sftp.metadata_and_names", || {
        run_session("sftp.metadata_and_names")
    }),
    ("sftp.directories_and_listings", || {
        run_session("sftp.directories_and_listings")
    }),
    ("sftp.the_two_renames_differ_on_an_existing_target", || {
        run_session("sftp.the_two_renames_differ_on_an_existing_target")
    }),
    ("sftp.open_files_are_read_and_written_in_place", || {
        run_session("sftp.open_files_are_read_and_written_in_place")
    }),
    (
        "sftp.an_atomic_upload_leaves_the_target_or_the_new_file",
        || run_session("sftp.an_atomic_upload_leaves_the_target_or_the_new_file"),
    ),
    ("sftp.transfers_resume_after_the_server_is_killed", || {
        run_session("sftp.transfers_resume_after_the_server_is_killed")
    }),
    (
        "sftp.a_resume_drops_what_lies_beyond_the_checkpoint",
        || run_session("sftp.a_resume_drops_what_lies_beyond_the_checkpoint"),
    ),
    (
        "sftp.a_download_does_not_resume_onto_another_version",
        || run_session("sftp.a_download_does_not_resume_onto_another_version"),
    ),
    (
        "sftp.a_refused_download_leaves_the_local_file_alone",
        || run_session("sftp.a_refused_download_leaves_the_local_file_alone"),
    ),
    (
        "sftp.resume_respects_exclusive_creation_even_with_a_saved_offset",
        || run_session("sftp.resume_respects_exclusive_creation_even_with_a_saved_offset"),
    ),
    (
        "sftp.write_at_respects_append_even_at_the_largest_offset",
        || run_session("sftp.write_at_respects_append_even_at_the_largest_offset"),
    ),
    (
        "sftp.only_a_new_file_gets_the_bits_for_creation_and_the_umask_applies",
        || run_session("sftp.only_a_new_file_gets_the_bits_for_creation_and_the_umask_applies"),
    ),
    (
        "sftp.an_upload_that_got_nowhere_starts_over_if_its_file_can_be_written",
        || run_session("sftp.an_upload_that_got_nowhere_starts_over_if_its_file_can_be_written"),
    ),
    (
        "sftp.a_read_only_file_can_be_resumed_if_the_mode_is_set_at_the_end",
        || run_session("sftp.a_read_only_file_can_be_resumed_if_the_mode_is_set_at_the_end"),
    ),
    ("sftp.tokio.futures_can_move_between_threads", || {
        run_session("sftp.tokio.futures_can_move_between_threads")
    }),
    ("sftp.tokio.named_transfer_preflight_precedes_io", || {
        run_session("sftp.tokio.named_transfer_preflight_precedes_io")
    }),
    (
        "sftp.tokio.a_write_of_a_call_given_up_does_not_land_in_the_next_one",
        || run_session("sftp.tokio.a_write_of_a_call_given_up_does_not_land_in_the_next_one"),
    ),
    (
        "sftp.tokio.a_download_given_up_does_not_make_its_file_later",
        || run_session("sftp.tokio.a_download_given_up_does_not_make_its_file_later"),
    ),
    (
        "sftp.tokio.named_transfers_refuse_a_fifo_without_a_peer",
        || run_session("sftp.tokio.named_transfers_refuse_a_fifo_without_a_peer"),
    ),
    (
        "sftp.tokio.a_step_without_a_thread_is_not_waited_for",
        || run_session("sftp.tokio.a_step_without_a_thread_is_not_waited_for"),
    ),
    ("sftp.tokio.a_local_path_is_opened_as_it_was_given", || {
        run_session("sftp.tokio.a_local_path_is_opened_as_it_was_given")
    }),
    ("sftp.tokio.the_round_trip_works", || {
        run_session("sftp.tokio.the_round_trip_works")
    }),
    ("sftp.tokio.any_stream_will_do", || {
        run_session("sftp.tokio.any_stream_will_do")
    }),
    ("sftp.tokio.a_dropped_download_resumes_exactly", || {
        run_session("sftp.tokio.a_dropped_download_resumes_exactly")
    }),
    ("sftp.tokio.a_dropped_upload_resumes_exactly", || {
        run_session("sftp.tokio.a_dropped_upload_resumes_exactly")
    }),
    (
        "sftp.tokio.a_dropped_atomic_upload_is_cleaned_up_and_accounted_for",
        || run_session("sftp.tokio.a_dropped_atomic_upload_is_cleaned_up_and_accounted_for"),
    ),
    ("sftp.tokio.time_limits_hold", || {
        run_session("sftp.tokio.time_limits_hold")
    }),
    (
        "sftp.tokio.the_deadline_wakes_an_upload_that_waits_for_its_source",
        || run_session("sftp.tokio.the_deadline_wakes_an_upload_that_waits_for_its_source"),
    ),
    (
        "sftp.tokio.the_last_instant_of_the_clock_is_a_usable_deadline",
        || run_session("sftp.tokio.the_last_instant_of_the_clock_is_a_usable_deadline"),
    ),
    (
        "sftp.tokio.local_files_resume_and_preserve_unopened_destination",
        || run_session("sftp.tokio.local_files_resume_and_preserve_unopened_destination"),
    ),
    ("ssh.go.aes128-gcm", || run_session("ssh.go.aes128-gcm")),
    ("ssh.go.aes256-gcm", || run_session("ssh.go.aes256-gcm")),
    ("ssh.openssh10.7.revoked_bare_host", || {
        run_session("ssh.openssh10.7.revoked_bare_host")
    }),
    ("ssh.openssh10.7.allow_procfs", || {
        run_session("ssh.openssh10.7.allow_procfs")
    }),
    ("ssh.authentication", || run_session("ssh.authentication")),
    ("ssh.encrypted_key", || run_session("ssh.encrypted_key")),
    ("ssh.reconnect", || run_session("ssh.reconnect")),
    ("ssh.known_hosts", || run_session("ssh.known_hosts")),
    ("ssh.host_certificate", || {
        run_session("ssh.host_certificate")
    }),
    ("ssh.openssh.session256", || {
        run_session("ssh.openssh.session256")
    }),
    ("ssh.openssh.large", || run_session("ssh.openssh.large")),
    ("ssh.openssh.refusal", || run_session("ssh.openssh.refusal")),
    ("ssh.openssh.no_hybrid", || {
        run_session("ssh.openssh.no_hybrid")
    }),
    ("ssh.openssh.no_sftp", || run_session("ssh.openssh.no_sftp")),
    (CASES_DATA[0].0, || run(CASES_DATA[0])),
    (CASES_DATA[1].0, || run(CASES_DATA[1])),
    (CASES_DATA[2].0, || run(CASES_DATA[2])),
];
#[derive(Clone, Copy)]
struct Case(&'static str, Scheme, Cipher);
#[cfg(any(unix, test))]
fn failed(e: impl std::fmt::Debug) -> Error {
    Error::other(format!("SSH exchange: {e:?}"))
}
#[cfg(any(unix, test))]
impl Case {
    fn key(self) -> &'static [u8] {
        if self.1 == Scheme::P384 { EC } else { RSA }
    }
    fn pin(self) -> io::Result<PublicKey> {
        let mut w = Writer::new(1024).map_err(failed)?;
        match key_file::decode(self.key(), None).map_err(failed)? {
            PrivateKey::P384(key) => {
                w.name(Scheme::P384.name()).map_err(failed)?;
                w.name("nistp384").map_err(failed)?;
                w.string(&key.public_key().to_sec1()).map_err(failed)?;
            }
            PrivateKey::Rsa(key) => {
                w.name("ssh-rsa").map_err(failed)?;
                w.positive(&key.exponent().minimal_be_bytes())
                    .map_err(failed)?;
                w.positive(&key.modulus().minimal_be_bytes())
                    .map_err(failed)?;
            }
        }
        PublicKey::parse(&w.finish()).map_err(failed)
    }
}
#[cfg(any(unix, test))]
fn destination(case: Case) -> io::Result<(Server, HostTrust)> {
    let revoked = case.0 == "ssh.openssh10.7.revoked_bare_host";
    let sftp = case.0.starts_with("sftp.");
    let server = Server {
        host: "fixture".into(),
        port: (if sftp || revoked { 2222 } else { 22 })
            .try_into()
            .map_err(failed)?,
    };
    let mut store = HostStore::new();
    if revoked {
        let key = straumr_base::base64::encode(case.pin()?.blob());
        let bare_lines = format!("fixture ssh-rsa {key}\n@revoked fixture ssh-rsa {key}\n");
        store = store
            .import_known_hosts(bare_lines.as_bytes())
            .map_err(failed)?;
        let trust = store.freeze().map_err(failed)?;
        let bare = Server {
            host: server.host.clone(),
            port: 22.try_into().map_err(failed)?,
        };
        if !matches!(
            trust.resolve(&bare),
            Err(straumr_ssh::trust::TrustError::Revoked)
        ) {
            return Err(Error::other(
                "bare revocation did not defeat the port 22 pin",
            ));
        }
        if !matches!(
            trust.resolve(&server),
            Err(straumr_ssh::trust::TrustError::Unknown)
        ) {
            return Err(Error::other("another port fell back to the bare name"));
        }
        let lines = format!("{bare_lines}[fixture]:2222 ssh-rsa {key}\n");
        store = HostStore::new()
            .import_known_hosts(lines.as_bytes())
            .map_err(failed)?;
    } else if case.0 == "ssh.known_hosts" {
        let line = format!(
            "fixture ssh-rsa {}\n",
            straumr_base::base64::encode(case.pin()?.blob())
        );
        store = store.import_known_hosts(line.as_bytes()).map_err(failed)?;
    } else {
        store
            .pin(Scope::exact(&server).map_err(failed)?, case.pin()?)
            .map_err(failed)?;
    }
    let trust = store.freeze().map_err(failed)?;
    if sftp {
        let other = Server {
            host: server.host.clone(),
            port: 22.try_into().map_err(failed)?,
        };
        if !matches!(
            trust.resolve(&other),
            Err(straumr_ssh::trust::TrustError::Unknown)
        ) {
            return Err(io::Error::other(
                "SFTP trust must be scoped to the named port",
            ));
        }
    }
    Ok((server, trust))
}
#[cfg(any(unix, test))]
fn verify(case: Case, e: &straumr_ssh::exchange::Evidence<'_>) -> io::Result<()> {
    if e.scheme != case.1 || e.send != case.2 || e.receive != case.2 || e.server_sig_algs.is_none()
    {
        return Err(Error::other("unexpected SSH service evidence"));
    }
    Ok(())
}

#[cfg(any(unix, test))]
fn drive(
    case: Case,
    mut fixture: Fixture,
    io: &mut (impl Read + Write),
    fragment: usize,
) -> io::Result<()> {
    let (server, trust) = destination(case)?;
    let mut exchange = Exchange::start(&trust, &server, fixture.now()).map_err(failed)?;
    let mut buf = [0; 8192];
    let mut pending = &[][..];
    let mut mark = 0;
    let mut wrote = false;
    loop {
        exchange
            .advance(fixture.now(), &mut fixture.entropy)
            .map_err(failed)?;
        let turn = exchange.turn(NonZeroUsize::MAX).map_err(failed)?;
        if wrote && !matches!(turn, Turn::Write(_)) {
            fixture.completed();
            wrote = false;
        }
        match turn {
            Turn::Write(offer) => {
                let n = io.write(&offer.wire()[..fragment.min(offer.wire().len())])?;
                offer.settle(n).map_err(failed)?;
                if n == 0 {
                    return Err(Error::other("short SSH write"));
                }
                wrote = true;
            }
            Turn::Input => {
                if pending.is_empty() {
                    // Preserve each recorded read before fragmenting it. One read can
                    // include the reply, NEWKEYS and encrypted extensions before our write.
                    let n = io.read(&mut buf)?;
                    if n == 0 {
                        return Err(Error::other("truncated SSH exchange"));
                    }
                    pending = &buf[..n];
                    mark += 1;
                }
                let read = Marked::new(&pending[..pending.len().min(fragment)], mark)
                    .ok_or_else(|| Error::other("empty read"))?;
                let used = exchange
                    .input(&read, &mut fixture.entropy)
                    .map_err(failed)?;
                pending = &pending[used..];
                if exchange.at_boundary() {
                    fixture.completed();
                }
            }
            Turn::Accepted(e) => {
                if !pending.is_empty() {
                    return Err(Error::other("extra SSH input"));
                }
                return verify(case, &e);
            }
        }
    }
}

#[cfg(unix)]
fn openssh_version() -> io::Result<&'static str> {
    use straumr_test_wait::{child, patience};
    let check = child::exchange(
        std::process::Command::new("/usr/sbin/sshd").arg("-V"),
        &[],
        1024,
        patience(),
    )?;
    check.success().map_err(Error::other)?;
    ["OpenSSH_10.6p2", "OpenSSH_10.7"]
        .into_iter()
        .find(|v| check.console_contains(v))
        .ok_or_else(|| Error::other("expected OpenSSH 10.6p2 or 10.7"))
}

#[cfg(unix)]
fn run(case: Case) -> io::Result<Evidence> {
    use std::{
        fs::OpenOptions,
        os::{
            fd::OwnedFd,
            unix::{fs::OpenOptionsExt, net::UnixStream},
        },
        process::{Command, Stdio},
    };
    use straumr_test_wait::{child, patience};
    let path = "/usr/sbin/sshd";
    let version = openssh_version()?;
    let dir = straumr_test_base::Scratch::new("ssh-host");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.path().join("host"))?
        .write_all(case.key())?;
    // Exercise the production clock and entropy independently of capture.
    let mut recording = None;
    enum Driver {
        Blocking,
        Tokio,
        Capture,
    }
    for driver in [Driver::Blocking, Driver::Tokio, Driver::Capture] {
        let (stream, peer) = UnixStream::pair()?;
        let interrupt = stream.try_clone()?;
        let guard = straumr_test_wait::Guard::new(patience(), move || {
            let _closed = interrupt.shutdown(std::net::Shutdown::Both);
        });
        let mut cmd = Command::new(path);
        let cipher = match case.2 {
            Cipher::Aes128 => "aes128-gcm@openssh.com",
            Cipher::Aes256 => "aes256-gcm@openssh.com",
        };
        cmd.current_dir(dir.path())
            .args([
                "-i",
                "-e",
                "-f",
                "/dev/null",
                "-h",
                "host",
                "-o",
                "UsePAM=no",
                "-o",
                &format!("Ciphers={cipher}"),
                "-o",
                &format!("HostKeyAlgorithms={}", case.1.name()),
            ])
            .stdin(Stdio::from(OwnedFd::from(peer.try_clone()?)))
            .stdout(Stdio::from(OwnedFd::from(peer)));
        let fixture = matches!(driver, Driver::Capture)
            .then(|| ssh::capture(case.0, version, &cmd))
            .transpose()?;
        let mut child = child::Running::spawn(&mut cmd)?;
        drop(cmd);
        if let Some((fixture, mut recorder)) = fixture {
            drive(case, fixture, &mut recorder.tap(stream), 8192)?;
            recording = Some(recorder.finish()?);
        } else if matches!(driver, Driver::Tokio) {
            stream.set_nonblocking(true)?;
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(async move {
                    let (server, trust) = destination(case)?;
                    let socket = tokio::net::UnixStream::from_std(stream)?;
                    let clock = std::sync::Arc::new(
                        straumr_host::TokioClock::try_current().map_err(failed)?,
                    );
                    let mut client =
                        AsyncClient::start(socket, clock, &trust, &server, Deadline::Never)
                            .map_err(failed)?;
                    verify(case, &client.handshake().await.map_err(failed)?)
                })?;
        } else {
            let (server, trust) = destination(case)?;
            let socket = straumr_host::socket::TimedSocket::new(stream)?;
            let io = Blocking::new(socket, BlockingClock::system()).map_err(failed)?;
            let mut client = Client::start(io, &trust, &server, Deadline::Never).map_err(failed)?;
            verify(case, &client.handshake().map_err(failed)?)?;
        }
        guard.disarm();
        // The client stops before authentication. sshd reports pre-auth EOF.
        let status = child.wait(patience())?;
        if status.code() != Some(255) {
            return Err(failed(status));
        }
    }
    Ok(Evidence {
        version: version.into(),
        recording,
    })
}
#[cfg(not(unix))]
fn run(Case(_, scheme, cipher): Case) -> io::Result<Evidence> {
    Err(Error::other(format!(
        "OpenSSH capture for {scheme:?} and {cipher:?} requires Unix"
    )))
}

#[test]
fn bare_revocation_and_explicit_other_port() -> io::Result<()> {
    let case = Case(
        "ssh.openssh10.7.revoked_bare_host",
        Scheme::RsaSha512,
        Cipher::Aes128,
    );
    let (server, trust) = destination(case)?;
    let pins = trust.resolve(&server).map_err(failed)?;
    assert_eq!(
        pins.source(case.1, &case.pin()?),
        Ok(straumr_ssh::trust::Source::File { import: 1, line: 3 })
    );
    Ok(())
}

#[test]
fn openssh_rsa_sha512() -> io::Result<()> {
    check_replay(CASES_DATA[0], include_bytes!("../testdata/ssh128.wire"))
}

#[cfg(test)]
fn check_replay(case: Case, recording: &[u8]) -> io::Result<()> {
    for fragment in [1, 7, 8192] {
        let (fixture, mut stream) = ssh::replay(case.0, recording)?;
        let result = drive(case, fixture, &mut stream, fragment);
        stream.finish()?;
        result?;
        let (server, trust) = destination(case)?;
        for asynchronous in [false, true] {
            let (fixture, mut stream) = ssh::replay(case.0, recording)?;
            let mut pending = std::collections::VecDeque::new();
            let io = Fragments {
                stream: &mut stream,
                fragment,
                pending: &mut pending,
            };
            let result = if asynchronous {
                futures_lite::future::block_on(async {
                    let mut client = AsyncClient::with_rng(
                        io,
                        straumr_host::SystemClock::shared().clone(),
                        &trust,
                        &server,
                        Deadline::Never,
                        fixture.entropy,
                    )
                    .map_err(failed)?;
                    verify(case, &client.handshake().await.map_err(failed)?)
                })
            } else {
                (|| {
                    let io = Blocking::new(io, BlockingClock::system()).map_err(failed)?;
                    let mut client =
                        Client::with_rng(io, &trust, &server, Deadline::Never, fixture.entropy)
                            .map_err(failed)?;
                    verify(case, &client.handshake().map_err(failed)?)
                })()
            };
            stream.finish()?;
            result?;
            assert!(pending.is_empty());
        }
    }
    Ok(())
}

#[test]
fn openssh_rsa_sha256() -> io::Result<()> {
    check_replay(CASES_DATA[1], include_bytes!("../testdata/ssh256.wire"))
}

#[test]
fn openssh_p384() -> io::Result<()> {
    check_replay(CASES_DATA[2], include_bytes!("../testdata/sshp384.wire"))
}

// A finite in-memory script. No call can wait. Preserve each original
// read, which may straddle an intervening outbound NEWKEYS.
#[cfg(test)]
struct Fragments<'a, 'b> {
    stream: &'a mut straumr_test_wire::replay::Replay<'b>,
    fragment: usize,
    pending: &'a mut std::collections::VecDeque<u8>,
}
#[cfg(test)]
impl straumr_host::stream::BoundedIo for Fragments<'_, '_> {
    fn bounded(&self) -> bool {
        true
    }
}
#[cfg(test)]
impl Read for Fragments<'_, '_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if self.pending.is_empty() {
            let n = self.stream.read(bytes)?;
            self.pending.extend(&bytes[..n]);
        }
        let n = bytes.len().min(self.fragment);
        self.pending.read(&mut bytes[..n])
    }
}
#[cfg(test)]
impl Write for Fragments<'_, '_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.write(&bytes[..bytes.len().min(self.fragment)])
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(test)]
mod asynchronous {
    use super::*;
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    impl AsyncRead for Fragments<'_, '_> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let n = match self.read(buf.initialize_unfilled()) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                result => result?,
            };
            buf.advance(n);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Fragments<'_, '_> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(self.write(bytes))
        }
        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(self.flush())
        }
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.poll_flush(cx)
        }
    }
}

#[test]
fn openssh_through_connect() -> io::Result<()> {
    use straumr_proxy::{Handshake, Progress, Proxy, Target};
    struct Tunnel<'a, 'b> {
        response: &'static [u8],
        request: Vec<u8>,
        ssh: Fragments<'a, 'b>,
    }
    impl Read for Tunnel<'_, '_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.response.is_empty() {
                self.ssh.read(buf)
            } else {
                self.response.read(buf)
            }
        }
    }
    impl Write for Tunnel<'_, '_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.response.is_empty() {
                self.ssh.write(bytes)
            } else {
                self.request.write(bytes)
            }
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl straumr_host::stream::BoundedIo for Tunnel<'_, '_> {
        fn bounded(&self) -> bool {
            true
        }
    }
    let case = CASES_DATA[2];
    let proxy = Proxy::parse("http://jump.example:8080").map_err(failed)?;
    for port in [22, 2222] {
        let server = Server {
            host: "fixture".into(),
            port: port.try_into().map_err(failed)?,
        };
        let mut store = HostStore::new();
        store
            .pin(Scope::exact(&server).map_err(failed)?, case.pin()?)
            .map_err(failed)?;
        let trust = store.freeze().map_err(failed)?;
        let target = Target::new("ssh", &server.host, port).map_err(failed)?;
        let mut handshake = Handshake::new(&proxy, &target).map_err(failed)?;
        let (fixture, mut stream) =
            ssh::replay(case.0, include_bytes!("../testdata/sshp384.wire"))?;
        let mut pending = std::collections::VecDeque::new();
        let mut tunnel = Tunnel {
            response: b"HTTP/1.1 200 OK\r\n\r\n",
            request: Vec::new(),
            ssh: Fragments {
                stream: &mut stream,
                fragment: 7,
                pending: &mut pending,
            },
        };
        assert!(matches!(
            straumr_proxy::drive(&mut tunnel, &mut handshake).map_err(failed)?,
            Progress::Open
        ));
        assert!(
            tunnel
                .request
                .starts_with(format!("CONNECT fixture:{port} HTTP/1.1\r\n").as_bytes())
        );
        assert!(tunnel.response.is_empty());
        let io = Blocking::new(tunnel, BlockingClock::system()).map_err(failed)?;
        let mut client = Client::with_rng(io, &trust, &server, Deadline::Never, fixture.entropy)
            .map_err(failed)?;
        verify(case, &client.handshake().map_err(failed)?)?;
        drop(client);
        stream.finish()?;
        assert!(pending.is_empty());
    }
    Ok(())
}
