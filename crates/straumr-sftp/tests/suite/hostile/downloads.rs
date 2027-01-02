use super::*;

on_both! {
    a_short_reply_is_delivered_before_the_last_words,
    a_fresh_download_without_fstat_reads_to_eof,
    short_reads_are_completed,
    replies_out_of_order_are_put_in_order,
    the_size_limit_holds_for_every_kind_of_file,
    a_file_without_a_meaningful_size_is_read_to_its_end_on_request,
    a_file_that_shrinks_or_changes_is_reported,
    a_failed_sink_leaves_an_exact_checkpoint_and_a_usable_session,
    an_empty_file_that_grows_does_not_empty_the_local_one,
    until_eof_respects_the_last_representable_offset,
    the_last_deliverable_byte_is_separate_from_the_eof_probe,
}

fn a_fresh_download_without_fstat_reads_to_eof(driver: Driver) {
    let mut serve = file(b"content".to_vec(), 7);
    let mut sftp = answering(driver, quick(), &[], move |r| {
        if r.kind == FSTAT {
            return Some(status(r.id, StatusCode::OpUnsupported));
        }
        serve(r)
    });
    let mut output = Vec::new();
    let count = sftp.download(common::remote("/a"), &mut output).unwrap();
    assert_eq!(count.end.get(), 7);
    assert_eq!(output, b"content");
}

fn short_reads_are_completed(driver: Driver) {
    let content = pattern(100_000);
    for chunk in [1000, 4097, 32_768] {
        let mut sftp = answering(driver, quick(), &[], file(content.clone(), chunk));
        assert_eq!(
            sftp.read(common::remote("/a"), straumr_sftp::ByteCount::new(100_000))
                .unwrap(),
            content,
            "{chunk}"
        );
    }
}

fn replies_out_of_order_are_put_in_order(driver: Driver) {
    // A full window in reverse order, including a short final request.
    for (chunk, window, size) in [(32_768, 16, 500_000), (997, 3, 2 * 997 + 11)] {
        reverse_window(driver, chunk, window, size);
    }
}

fn reverse_window(driver: Driver, chunk: u32, window: usize, size: usize) {
    let options = SessionOptions {
        chunk_size: straumr_sftp::ChunkSize::new(chunk).unwrap(),
        window: straumr_sftp::TransferWindow::new(window).unwrap(),
        ..quick()
    };
    assert_eq!(size.div_ceil(chunk as usize), window);
    let content = pattern(size);
    let served = content.clone();
    let mut sftp = scripted(driver, options, move |read, write| {
        write.write_all(&version(&[]))?;
        let mut answer = file(served.clone(), usize::MAX);
        let mut held = Vec::new();
        let mut reads = 0;
        while let Some(request) = read_request(read)? {
            let reply = answer(&request).unwrap();
            if request.kind != READ {
                write.write_all(&reply)?;
                continue;
            }
            held.push(reply);
            reads += 1;
            assert!(reads <= window);
            if reads == window {
                for reply in held.drain(..).rev() {
                    write.write_all(&reply)?;
                }
            }
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(
        sftp.read(
            common::remote("/a"),
            straumr_sftp::ByteCount::new(size as u64)
        )
        .unwrap(),
        content
    );
}

fn the_size_limit_holds_for_every_kind_of_file(driver: Driver) {
    for length in [Length::Stat, Length::UntilEof] {
        for (max, fits) in [(9_999, false), (10_000, true), (10_001, true)] {
            let mut sftp = answering(driver, quick(), &[], file(pattern(10_000), usize::MAX));
            let options = DownloadOptions {
                length,
                max_size: Some(straumr_sftp::ByteCount::new(max)),
                ..DownloadOptions::default()
            };
            let mut got = Vec::new();
            let result = sftp.download_with(
                common::remote("/a"),
                &mut got,
                &options,
                &mut DownloadCheckpoint::default(),
            );
            assert!(got.len() as u64 <= max);
            match result {
                Ok(done) => assert!(fits && done.end.get() == 10_000),
                Err(Error::LimitExceeded(Limit::MaxSize { limit, reported })) => {
                    assert!(!fits && max == limit.get());
                    assert_eq!(reported.map(straumr_sftp::ByteCount::get), Some(10_000));
                }
                Err(error) => panic!("{error}"),
            }
            assert!(sftp.is_usable());
        }
    }
}

fn a_file_without_a_meaningful_size_is_read_to_its_end_on_request(driver: Driver) {
    let content = pattern(10_000);
    let reads = Arc::new(Mutex::new(0));
    let count = Arc::clone(&reads);
    let mut inner = file(content.clone(), 997);
    let mut sftp = answering(driver, quick(), &[], move |r| match r.kind {
        FSTAT => Some(attrs(r.id, 0, 1)),
        kind => {
            *count.lock().unwrap() += u32::from(kind == READ);
            inner(r)
        }
    });
    let mut download = |length| {
        let options = DownloadOptions {
            length,
            ..DownloadOptions::default()
        };
        let mut got = Vec::new();
        let receipt = sftp
            .download_with(
                common::remote("/a"),
                &mut got,
                &options,
                &mut DownloadCheckpoint::default(),
            )
            .unwrap();
        assert_eq!(receipt.end.get(), got.len() as u64);
        let straumr_sftp::FileEvidence::Reported(snapshot) = receipt.evidence else {
            panic!("missing initial attributes");
        };
        assert_eq!(snapshot.size.unwrap().get(), 0);
        got
    };
    assert_eq!(download(Length::Stat), b"");
    assert_eq!(*reads.lock().unwrap(), 0);
    assert!(download(Length::UntilEof) == content);
    assert_eq!(download(Length::Stat), b"");
}

fn a_file_that_shrinks_or_changes_is_reported(driver: Driver) {
    // Says 5000 bytes, has 3000.
    let mut inner = file(pattern(3000), usize::MAX);
    let mut sftp = answering(driver, quick(), &[], move |r| match r.kind {
        FSTAT => Some(attrs(r.id, 5000, 1)),
        _ => inner(r),
    });
    let mut checkpoint = DownloadCheckpoint::default();
    let options = DownloadOptions::default();
    let error = sftp
        .download_with(common::remote("/a"), io::sink(), &options, &mut checkpoint)
        .unwrap_err();
    assert!(
        matches!(error, Error::Changed(_, Change::EarlyEof)),
        "{error}"
    );
    assert_eq!(checkpoint, DownloadCheckpoint::default());

    // Gets a new modification time during the transfer.
    let changing = || {
        let mut inner = file(pattern(3000), usize::MAX);
        let mut time = 0;
        answering(driver, quick(), &[], move |r| match r.kind {
            FSTAT => {
                time += 1;
                Some(attrs(r.id, 3000, time))
            }
            _ => inner(r),
        })
    };
    assert!(matches!(
        changing().download(common::remote("/a"), io::sink()),
        Err(Error::Changed(_, Change::DuringTransfer))
    ));
    let options = DownloadOptions {
        changes: straumr_sftp::ChangePolicy::Allow,
        ..DownloadOptions::default()
    };
    let size = changing()
        .download_with(
            common::remote("/a"),
            io::sink(),
            &options,
            &mut DownloadCheckpoint::default(),
        )
        .unwrap();
    assert_eq!(size.end.get(), 3000);
}

/// Accepts a number of bytes, then fails.
struct Full(Vec<u8>, usize);

impl Write for Full {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let room = (self.1 - self.0.len()).min(buf.len()).min(777);
        if room == 0 {
            return Err(io::ErrorKind::StorageFull.into());
        }
        self.0.extend(&buf[..room]);
        Ok(room)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn a_failed_sink_leaves_an_exact_checkpoint_and_a_usable_session(driver: Driver) {
    let content = pattern(300_000);
    let mut sftp = answering(driver, quick(), &[], file(content.clone(), usize::MAX));
    let mut sink = Full(Vec::new(), 123_456);
    let mut checkpoint = DownloadCheckpoint::default();
    let options = DownloadOptions::default();
    let error = sftp
        .download_with(common::remote("/a"), &mut sink, &options, &mut checkpoint)
        .unwrap_err();
    assert!(matches!(error, Error::Local { .. }), "{error}");
    assert_eq!(checkpoint.offset().get(), 123_456);
    assert!(matches!(
        sftp.download_with(common::remote("/b"), &mut sink, &options, &mut checkpoint),
        Err(Error::CheckpointMismatch)
    ));
    sink.1 = usize::MAX;
    let size = sftp
        .download_with(common::remote("/a"), &mut sink, &options, &mut checkpoint)
        .unwrap();
    assert_eq!(size.end.get(), 300_000);
    assert!(sink.0 == content);
}

fn an_empty_file_that_grows_does_not_empty_the_local_one(driver: Driver) {
    let dir = Scratch::new();
    let local = dir.path("local");
    std::fs::write(&local, "precious").unwrap();
    let mut size = 0;
    let mut sftp = answering(driver, quick(), &[], move |r| {
        Some(match r.kind {
            OPEN => handle(r.id, b"h"),
            FSTAT => {
                size += 1;
                attrs(r.id, size - 1, 1)
            }
            _ => status(r.id, StatusCode::Ok),
        })
    });
    let options = DownloadOptions::default();
    let error = sftp
        .download_file(
            common::remote("/a"),
            &common::local(&local),
            &options,
            &mut DownloadCheckpoint::default(),
        )
        .unwrap_err();
    assert!(matches!(error, Error::Changed(_, _)), "{error}");
    assert_eq!(std::fs::read(&local).unwrap(), b"precious");
}

fn until_eof_respects_the_last_representable_offset(driver: Driver) {
    for at_end in [true, false] {
        let mut sftp = answering(driver, quick(), &[], move |r| {
            Some(match r.kind {
                OPEN => handle(r.id, b"h"),
                FSTAT => attrs(r.id, 0, 1),
                READ => {
                    assert_eq!(r.range(), (u64::MAX, 1));
                    if at_end {
                        status(r.id, StatusCode::Eof)
                    } else {
                        data(r.id, b"x")
                    }
                }
                CLOSE => status(r.id, StatusCode::Ok),
                kind => panic!("request {kind}"),
            })
        });
        let mut checkpoint = DownloadCheckpoint::resume(
            remote("/a"),
            straumr_sftp::Offset::new(u64::MAX),
            None,
            None,
        );
        let options = DownloadOptions {
            length: Length::UntilEof,
            ..DownloadOptions::default()
        };
        let mut got = Vec::new();
        let result = sftp.download_with(remote("/a"), &mut got, &options, &mut checkpoint);
        if at_end {
            assert_eq!(result.unwrap().end.get(), u64::MAX);
        } else {
            assert!(matches!(result, Err(Error::LimitExceeded(Limit::Offset))));
        }
        assert!(got.is_empty());
        assert_eq!(checkpoint.offset().get(), u64::MAX);
    }
}

fn the_last_deliverable_byte_is_separate_from_the_eof_probe(driver: Driver) {
    let mut sftp = answering(driver, quick(), &[], |r| {
        Some(match r.kind {
            OPEN => handle(r.id, b"h"),
            FSTAT => attrs(r.id, 0, 1),
            READ => {
                let (offset, len) = r.range();
                assert_eq!(len, 1);
                if offset == u64::MAX {
                    status(r.id, StatusCode::Eof)
                } else {
                    assert_eq!(offset, u64::MAX - 1);
                    data(r.id, b"x")
                }
            }
            CLOSE => status(r.id, StatusCode::Ok),
            kind => panic!("request {kind}"),
        })
    });
    let path = remote("/a");
    let mut checkpoint = DownloadCheckpoint::resume(
        path.clone(),
        straumr_sftp::Offset::new(u64::MAX - 1),
        None,
        None,
    );
    let options = DownloadOptions {
        length: Length::UntilEof,
        ..DownloadOptions::default()
    };
    let mut got = Vec::new();
    sftp.download_with(&path, &mut got, &options, &mut checkpoint)
        .unwrap();
    assert_eq!(got, b"x");
    assert_eq!(checkpoint.offset().get(), u64::MAX);
}

/// EOF follows a short DATA immediately. Deliver every byte of it and advance
/// the checkpoint before reporting the missing remainder.
fn a_short_reply_is_delivered_before_the_last_words(driver: Driver) {
    let options = SessionOptions {
        chunk_size: straumr_sftp::ChunkSize::new(4).unwrap(),
        ..quick()
    };
    let mut sftp = scripted(driver, options, |read, write| {
        write.write_all(&version(&[]))?;
        for (kind, reply) in [
            (OPEN, handle(0, b"h")),
            (FSTAT, attrs(1, 8, 1)),
            (READ, data(2, b"abcd")),
            (READ, data(3, b"ef")),
        ] {
            assert_eq!(expect_request(read)?.kind, kind);
            write.write_all(&reply)?;
        }
        Ok(())
    })
    .unwrap();
    let (mut got, mut checkpoint) = (Vec::new(), DownloadCheckpoint::default());
    let result = sftp.download_with(
        remote("/a"),
        &mut got,
        &DownloadOptions::default(),
        &mut checkpoint,
    );
    assert!(matches!(result, Err(Error::Closed(_))), "{result:?}");
    assert_eq!(
        (got.as_slice(), checkpoint.offset().get()),
        (&b"abcdef"[..], 6)
    );
}
