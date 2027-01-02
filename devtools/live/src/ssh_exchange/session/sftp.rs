//! Manual OpenSSH checks through the public SFTP drivers.
use super::failed;
use std::{io, os::unix::net::UnixStream};
use straumr_sftp::{
    ByteCount, ChunkSize, DownloadCheckpoint, DownloadOptions, Length, RemotePath, SessionOptions,
    Sftp, TransferWindow, UploadOptions,
};
use straumr_ssh::{channel::Exit, login::Identity, settings::Settings, trust::HostTrust};

fn closed(report: Option<straumr_sftp::Failure>) -> io::Result<()> {
    let report = report
        .and_then(|f| f.subsystem)
        .ok_or_else(|| io::Error::other("missing channel report"))?;
    if report.finished && report.exit == Some(Exit::Status(0)) && report.error.is_none() {
        Ok(())
    } else {
        Err(failed(report))
    }
}

use super::{Case, destination, plan};
use std::{
    fs,
    os::fd::OwnedFd,
    process::{Command, Stdio},
    time::Duration,
};
use straumr_test_sftp::{Scratch, asynchronous, blocking, local, modes, pattern};
use straumr_test_wait::{Guard, child::Running, patience};

struct Server<'a> {
    case: Case,
    user: &'a str,
    cmd: Command,
}
struct Peer {
    child: Running,
    guard: Guard,
    link: UnixStream,
}
impl Peer {
    fn finish(mut self) -> io::Result<()> {
        self.guard.disarm();
        drop(self.link);
        let status = self.child.wait(patience())?;
        if !matches!(status.code(), Some(0 | 255)) {
            return Err(failed(status));
        }
        Ok(())
    }
}
type Login = Settings<HostTrust, Identity>;
impl Server<'_> {
    fn start(&mut self) -> io::Result<(Peer, UnixStream, Login)> {
        let (stream, other) = UnixStream::pair()?;
        let interrupt = stream.try_clone()?;
        let guard = Guard::new(patience(), move || {
            let _closed = interrupt.shutdown(std::net::Shutdown::Both);
        });
        self.cmd
            .stdin(Stdio::from(OwnedFd::from(other.try_clone()?)))
            .stdout(Stdio::from(OwnedFd::from(other)));
        let child = Running::spawn(&mut self.cmd)?;
        self.cmd.stdin(Stdio::null()).stdout(Stdio::null());
        let (server, trust) = destination(self.case)?;
        let settings = Settings {
            server,
            trust,
            login: plan(self.case, self.user)?,
        };
        Ok((
            Peer {
                child,
                guard,
                link: stream.try_clone()?,
            },
            stream,
            settings,
        ))
    }
    fn blocking(&mut self, options: SessionOptions) -> io::Result<(Peer, Sftp)> {
        let (peer, stream, settings) = self.start()?;
        let socket = straumr_host::socket::TimedSocket::new(stream)?;
        Ok((
            peer,
            Sftp::over_ssh(socket, settings, options).map_err(failed)?,
        ))
    }
    async fn asynchronous(&mut self) -> io::Result<(Peer, straumr_sftp::tokio::Sftp)> {
        let (peer, stream, settings) = self.start()?;
        stream.set_nonblocking(true)?;
        let socket = tokio::net::UnixStream::from_std(stream)?;
        let connect =
            straumr_sftp::tokio::Sftp::over_ssh(socket, settings, SessionOptions::default());
        fn movable<T: Send>(value: T) -> T {
            value
        }
        Ok((peer, movable(connect).await.map_err(failed)?))
    }
}

pub(super) fn run(case: Case, user: &str, cmd: Command) -> io::Result<()> {
    let mut server = Server { case, user, cmd };
    let id = case.0;
    if id.starts_with("sftp.tokio.") {
        return tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()?
            .block_on(on_tokio(id, &mut server));
    }
    if id == "sftp.transfers_resume_after_the_server_is_killed" {
        return resume(&mut server);
    }
    let mut options = SessionOptions::default();
    if id == "sftp.transfers_work_up_to_the_chunk_and_window_maxima" {
        let data = pattern(300_001);
        for (chunk, window) in [
            (1, 1),
            (997, 3),
            (ChunkSize::MAX, 2),
            (997, TransferWindow::MAX),
        ] {
            options.chunk_size =
                ChunkSize::new(chunk).ok_or_else(|| io::Error::other("invalid transfer limit"))?;
            options.window = TransferWindow::new(window)
                .ok_or_else(|| io::Error::other("invalid transfer limit"))?;
            let (peer, mut sftp) = server.blocking(options.clone())?;
            let path = RemotePath::new("max").map_err(failed)?;
            let bytes = if chunk == 1 { &data[..500] } else { &data };
            sftp.upload(&path, bytes).map_err(failed)?;
            assert!(sftp.read(&path, ByteCount::new(u64::MAX)).map_err(failed)? == bytes);
            closed(sftp.close_with_report().map_err(failed)?)?;
            peer.finish()?;
        }
        return Ok(());
    }
    if id == "sftp.write_at_respects_append_even_at_the_largest_offset" {
        options.chunk_size =
            ChunkSize::new(2).ok_or_else(|| io::Error::other("invalid transfer limit"))?;
    }
    if matches!(
        id,
        "sftp.only_a_new_file_gets_the_bits_for_creation_and_the_umask_applies"
            | "sftp.an_upload_that_got_nowhere_starts_over_if_its_file_can_be_written"
            | "sftp.a_read_only_file_can_be_resumed_if_the_mode_is_set_at_the_end"
    ) {
        options.window =
            TransferWindow::new(1).ok_or_else(|| io::Error::other("invalid transfer limit"))?;
    }
    let (peer, mut sftp) = server.blocking(options)?;
    match id {
        "sftp.the_server_offers_what_we_use" => blocking::the_server_offers_what_we_use(&mut sftp),
        "sftp.files_of_every_awkward_size_survive_the_round_trip" => {
            blocking::files_of_every_awkward_size_survive_the_round_trip(&mut sftp);
        }
        "sftp.metadata_and_names" => blocking::metadata_and_names(&mut sftp),
        "sftp.directories_and_listings" => blocking::directories_and_listings(&mut sftp),
        "sftp.the_two_renames_differ_on_an_existing_target" => {
            blocking::the_two_renames_differ_on_an_existing_target(&mut sftp);
        }
        "sftp.open_files_are_read_and_written_in_place" => {
            blocking::open_files_are_read_and_written_in_place(&mut sftp);
        }
        "sftp.an_atomic_upload_leaves_the_target_or_the_new_file" => {
            blocking::an_atomic_upload_leaves_the_target_or_the_new_file(&mut sftp);
        }
        "sftp.a_resume_drops_what_lies_beyond_the_checkpoint" => {
            blocking::a_resume_drops_what_lies_beyond_the_checkpoint(&mut sftp);
        }
        "sftp.a_download_does_not_resume_onto_another_version" => {
            blocking::a_download_does_not_resume_onto_another_version(&mut sftp);
        }
        "sftp.a_refused_download_leaves_the_local_file_alone" => {
            blocking::a_refused_download_leaves_the_local_file_alone(&mut sftp);
        }
        "sftp.resume_respects_exclusive_creation_even_with_a_saved_offset" => {
            blocking::resume_respects_exclusive_creation_even_with_a_saved_offset(&mut sftp);
        }
        "sftp.write_at_respects_append_even_at_the_largest_offset" => {
            blocking::write_at_respects_append_even_at_the_largest_offset(&mut sftp);
        }
        "sftp.only_a_new_file_gets_the_bits_for_creation_and_the_umask_applies" => {
            modes::only_a_new_file_gets_the_bits_for_creation_and_the_umask_applies(&mut sftp);
        }
        "sftp.an_upload_that_got_nowhere_starts_over_if_its_file_can_be_written" => {
            modes::an_upload_that_got_nowhere_starts_over_if_its_file_can_be_written(&mut sftp);
        }
        "sftp.a_read_only_file_can_be_resumed_if_the_mode_is_set_at_the_end" => {
            modes::a_read_only_file_can_be_resumed_if_the_mode_is_set_at_the_end(&mut sftp);
        }

        "sftp.files_without_a_meaningful_size_can_be_read" => {
            let path = RemotePath::new("/proc/self/status").map_err(failed)?;
            assert!(
                sftp.read(&path, ByteCount::new(1 << 20))
                    .map_err(failed)?
                    .is_empty()
            );
            let mut bytes = Vec::new();
            let opt = DownloadOptions {
                length: Length::UntilEof,
                ..Default::default()
            };
            sftp.download_with(&path, &mut bytes, &opt, &mut DownloadCheckpoint::default())
                .map_err(failed)?;
            assert!(bytes.starts_with(b"Name:"));
        }
        _ => return Err(io::Error::other("unknown blocking case")),
    }
    closed(sftp.close_with_report().map_err(failed)?)?;
    peer.finish()
}

async fn on_tokio(id: &str, server: &mut Server<'_>) -> io::Result<()> {
    let (peer, mut sftp) = server.asynchronous().await?;
    match id {
        "sftp.tokio.named_transfer_preflight_precedes_io" => {
            asynchronous::named_transfer_preflight_precedes_io(&mut sftp).await;
        }
        "sftp.tokio.named_transfers_refuse_a_fifo_without_a_peer" => {
            asynchronous::named_transfers_refuse_a_fifo_without_a_peer(&mut sftp).await;
        }
        "sftp.tokio.a_local_path_is_opened_as_it_was_given" => {
            asynchronous::a_local_path_is_opened_as_it_was_given(&mut sftp).await;
        }
        "sftp.tokio.the_round_trip_works" => asynchronous::the_round_trip_works(&mut sftp).await,
        "sftp.tokio.a_dropped_download_resumes_exactly" => {
            asynchronous::a_dropped_download_resumes_exactly(&mut sftp).await;
        }
        "sftp.tokio.a_dropped_upload_resumes_exactly" => {
            asynchronous::a_dropped_upload_resumes_exactly(&mut sftp).await;
        }
        "sftp.tokio.a_dropped_atomic_upload_is_cleaned_up_and_accounted_for" => {
            asynchronous::a_dropped_atomic_upload_is_cleaned_up_and_accounted_for(&mut sftp).await;
        }
        "sftp.tokio.the_last_instant_of_the_clock_is_a_usable_deadline" => {
            asynchronous::the_last_instant_of_the_clock_is_a_usable_deadline(&mut sftp).await;
        }
        "sftp.tokio.local_files_resume_and_preserve_unopened_destination" => {
            asynchronous::local_files_resume_and_preserve_unopened_destination(&mut sftp).await;
        }
        "sftp.tokio.futures_can_move_between_threads" => {
            let task = tokio::spawn(async move {
                let path = RemotePath::new("file").map_err(failed)?;
                sftp.upload_atomic(&path, &b"content"[..], &UploadOptions::default())
                    .await
                    .map_err(failed)?;
                assert_eq!(
                    sftp.read(&path, ByteCount::new(7)).await.map_err(failed)?,
                    b"content"
                );
                sftp.read_dir(RemotePath::new(".").map_err(failed)?)
                    .await
                    .map_err(failed)?;
                closed(sftp.close_with_report().await.map_err(failed)?)
            });
            task.await.map_err(failed)??;
            return peer.finish();
        }
        "sftp.tokio.any_stream_will_do" => {
            let (other, stream, settings) = server.start()?;
            stream.set_nonblocking(true)?;
            let mut socket = tokio::net::UnixStream::from_std(stream)?;
            let (client, mut relay) = tokio::io::duplex(100);
            let copying = tokio::spawn(async move {
                tokio::io::copy_bidirectional(&mut relay, &mut socket).await
            });
            let mut nested =
                straumr_sftp::tokio::Sftp::over_ssh(client, settings, SessionOptions::default())
                    .await
                    .map_err(failed)?;
            let data = pattern(300_000);
            let path = RemotePath::new("stream").map_err(failed)?;
            nested.upload(&path, &data[..]).await.map_err(failed)?;
            assert!(
                nested
                    .read(&path, ByteCount::new(u64::MAX))
                    .await
                    .map_err(failed)?
                    == data
            );
            closed(nested.close_with_report().await.map_err(failed)?)?;
            copying.await.map_err(failed)??;
            other.finish()?;
        }
        "sftp.tokio.time_limits_hold"
        | "sftp.tokio.the_deadline_wakes_an_upload_that_waits_for_its_source" => {
            let (source, _held) = tokio::io::duplex(10);
            let path = RemotePath::new("pending").map_err(failed)?;
            sftp.set_deadline(Duration::from_millis(100));
            let result = if id == "sftp.tokio.time_limits_hold" {
                let (sink, _held) = tokio::io::duplex(10);
                sftp.download_with(
                    RemotePath::new("/dev/zero").map_err(failed)?,
                    sink,
                    &DownloadOptions {
                        length: Length::UntilEof,
                        ..Default::default()
                    },
                    &mut DownloadCheckpoint::default(),
                )
                .await
                .map(drop)
            } else {
                sftp.upload(path, source).await.map(drop)
            };
            assert!(
                matches!(result, Err(straumr_sftp::Error::TimedOut { .. })),
                "{result:?}"
            );
            assert!(!sftp.is_usable());
            drop(sftp);
            return peer.finish();
        }
        "sftp.tokio.a_write_of_a_call_given_up_does_not_land_in_the_next_one"
        | "sftp.tokio.a_download_given_up_does_not_make_its_file_later"
        | "sftp.tokio.a_step_without_a_thread_is_not_waited_for" => {
            cancelled_file(id, server, &mut sftp).await?;
        }
        _ => return Err(io::Error::other("unknown Tokio case")),
    }
    closed(sftp.close_with_report().await.map_err(failed)?)?;
    peer.finish()
}

async fn cancelled_file(
    id: &str,
    server: &mut Server<'_>,
    sftp: &mut straumr_sftp::tokio::Sftp,
) -> io::Result<()> {
    use std::{sync::mpsc, task::Poll};
    let dir = Scratch::new();
    let target = local(dir.path("target"));
    let remote = dir.remote("remote");
    let writing = id == "sftp.tokio.a_write_of_a_call_given_up_does_not_land_in_the_next_one";
    fs::write(dir.path("remote"), pattern(3_000_000))?;
    // Occupy the runtime's sole blocking thread before the open or between
    // writes. A queued operation must release its place on cancellation.
    let (release, wait) = mpsc::channel::<()>();
    let (started, ready) = mpsc::channel();
    let mut occupy = Some(move || {
        drop(tokio::task::spawn_blocking(move || {
            let _sent = started.send(());
            let _done = wait.recv();
        }));
        ready.recv_timeout(patience()).map_err(failed)
    });
    let mut checkpoint = DownloadCheckpoint::default();
    let options = DownloadOptions::default();
    {
        let mut download =
            std::pin::pin!(sftp.download_file(&remote, &target, &options, &mut checkpoint));
        std::future::poll_fn(|cx| {
            if occupy.is_some() && (!writing || fs::metadata(&target).is_ok_and(|m| m.len() > 0)) {
                let Some(start) = occupy.take() else {
                    unreachable!()
                };
                start()?;
            }
            assert!(download.as_mut().poll(cx).is_pending());
            if occupy.is_none() {
                Poll::Ready(Ok::<_, io::Error>(()))
            } else {
                Poll::Pending
            }
        })
        .await?;
    }
    if id == "sftp.tokio.a_download_given_up_does_not_make_its_file_later" {
        straumr_sftp::tokio::local_file_at_rest(&target).await;
        drop(release);
        tokio::task::spawn_blocking(|| {}).await.map_err(failed)?;
        assert!(!target.as_ref().exists());
    } else {
        fs::write(dir.path("remote"), b"replacement")?;
        let (other, mut second) = server.blocking(SessionOptions::default())?;
        second
            .download_file(
                &remote,
                &target,
                &options,
                &mut DownloadCheckpoint::default(),
            )
            .map_err(failed)?;
        closed(second.close_with_report().map_err(failed)?)?;
        other.finish()?;
        drop(release);
        tokio::task::spawn_blocking(|| {}).await.map_err(failed)?;
        assert_eq!(fs::read(&target)?, b"replacement");
    }
    Ok(())
}

fn resume(server: &mut Server<'_>) -> io::Result<()> {
    use std::io::{Read, Write};
    use straumr_sftp::UploadCheckpoint;
    struct Cut<'a, T>(T, usize, &'a mut Peer);
    impl<T> Cut<'_, T> {
        fn count(&mut self, n: usize) -> io::Result<usize> {
            self.1 = self.1.saturating_sub(n);
            if self.1 == 0 {
                self.2.link.shutdown(std::net::Shutdown::Both)?;
                self.2.child.stop()?;
            }
            Ok(n)
        }
    }
    impl<T: Read> Read for Cut<'_, T> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.0.read(buf)?;
            self.count(n)
        }
    }
    impl<T: Write> Write for Cut<'_, T> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let n = self.0.write(buf)?;
            self.count(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }
    let dir = Scratch::new();
    let content = pattern(20_000_000);
    fs::write(dir.path("remote"), &content)?;
    let (mut first, mut sftp) = server.blocking(SessionOptions::default())?;
    let mut down = DownloadCheckpoint::default();
    let options = DownloadOptions::default();
    let sink = Cut(fs::File::create(dir.path("local"))?, 5_000_000, &mut first);
    let result = sftp.download_with(dir.remote("remote"), sink, &options, &mut down);
    assert!(
        matches!(result, Err(straumr_sftp::Error::Closed(_))),
        "{result:?}"
    );
    assert!((5_000_000..20_000_000).contains(&down.offset().get()));
    let (mut second, mut sftp) = server.blocking(SessionOptions::default())?;
    sftp.download_file(
        dir.remote("remote"),
        &local(dir.path("local")),
        &options,
        &mut down,
    )
    .map_err(failed)?;
    assert!(fs::read(dir.path("local"))? == content);
    let mut up = UploadCheckpoint::default();
    let options = UploadOptions::default();
    let source = Cut(content.as_slice(), 5_000_000, &mut second);
    assert!(
        sftp.upload_with(dir.remote("up"), source, &options, &mut up)
            .is_err()
    );
    assert!(!sftp.is_usable() && up.offset().get() < 5_100_000);
    let (third, mut sftp) = server.blocking(SessionOptions::default())?;
    sftp.upload_file(
        &local(dir.path("remote")),
        dir.remote("up"),
        &options,
        &mut up,
    )
    .map_err(failed)?;
    assert!(fs::read(dir.path("up"))? == content);
    closed(sftp.close_with_report().map_err(failed)?)?;
    third.finish()
}
