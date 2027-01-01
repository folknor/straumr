use super::*;

on_both! {
    read_at_accepts_only_eof_at_the_largest_file_size,
    write_at_checks_the_whole_range_before_sending_any_chunk,
    a_dropped_file_is_closed_before_the_next_operation,
    a_refused_close_of_a_dropped_file_is_told_if_it_was_open_for_writing,
    a_file_from_another_session_is_refused,
}

fn read_at_accepts_only_eof_at_the_largest_file_size(driver: Driver) {
    for eof in [true, false] {
        let mut sftp = answering(driver, quick(), &[], move |r| {
            Some(match r.kind {
                OPEN => handle(r.id, b"h"),
                READ if r.range().0 == u64::MAX - 1 => data(r.id, b"a"),
                READ => {
                    assert_eq!(r.range(), (u64::MAX, 1));
                    if eof {
                        status(r.id, StatusCode::Eof)
                    } else {
                        data(r.id, b"b")
                    }
                }
                CLOSE => status(r.id, StatusCode::Ok),
                kind => panic!("request {kind}"),
            })
        });
        let file = sftp
            .open(
                remote("/a"),
                straumr_sftp::OpenOptions::read(),
                &AttrPatch::default(),
            )
            .unwrap();
        let mut buf = [0; 2];
        let result = sftp.read_at(&file, straumr_sftp::Offset::new(u64::MAX - 1), &mut buf);
        if eof {
            assert_eq!(result.unwrap().get(), 1);
        } else {
            assert!(
                matches!(result,Err(Error::PartialRead{delivered,source}) if delivered.get()==1 && matches!(*source,Error::LimitExceeded(Limit::Offset)))
            );
        }
        assert_eq!(&buf, b"a\0");
        sftp.close_file(file).unwrap();
    }
}

fn write_at_checks_the_whole_range_before_sending_any_chunk(driver: Driver) {
    let mut sftp = answering(
        driver,
        SessionOptions {
            chunk_size: straumr_sftp::ChunkSize::new(1).unwrap(),
            ..quick()
        },
        &[],
        |r| {
            Some(match r.kind {
                OPEN => handle(r.id, b"h"),
                WRITE => {
                    assert_eq!(r.range(), (u64::MAX - 1, 1));
                    assert_eq!(r.written(), b"a");
                    status(r.id, StatusCode::Ok)
                }
                CLOSE => status(r.id, StatusCode::Ok),
                kind => panic!("request {kind}"),
            })
        },
    );
    let file = sftp
        .open(
            remote("/a"),
            straumr_sftp::OpenOptions::write(),
            &AttrPatch::default(),
        )
        .unwrap();
    sftp.write_at(&file, straumr_sftp::Offset::new(u64::MAX - 1), b"a")
        .unwrap();
    assert!(matches!(
        sftp.write_at(&file, straumr_sftp::Offset::new(u64::MAX - 1), b"bc"),
        Err(Error::LimitExceeded(Limit::Offset))
    ));
    sftp.close_file(file).unwrap();
}

fn a_dropped_file_is_closed_before_the_next_operation(driver: Driver) {
    let mut closed = false;
    let mut sftp = answering(driver, quick(), &[], move |r| {
        Some(match r.kind {
            OPEN => handle(r.id, b"h"),
            CLOSE => {
                assert!(!closed);
                assert_eq!(r.field().0, b"h");
                closed = true;
                status(r.id, StatusCode::Ok)
            }
            REMOVE => {
                assert!(closed);
                status(r.id, StatusCode::Ok)
            }
            kind => panic!("request {kind}"),
        })
    });
    let file = sftp
        .open(
            remote("/a"),
            straumr_sftp::OpenOptions::read(),
            &AttrPatch::default(),
        )
        .unwrap();
    drop(file);
    sftp.remove_file(remote("/a")).unwrap();
}

/// Some servers store the last of the data only at the close, and report a full
/// disk there. A file opened only to read has nothing to lose.
fn a_refused_close_of_a_dropped_file_is_told_if_it_was_open_for_writing(driver: Driver) {
    use straumr_sftp::{Mutation, OpenOptions, Outcome};
    for options in [
        OpenOptions::read(),
        OpenOptions::write(),
        OpenOptions::read_write(),
        OpenOptions::write().append(),
    ] {
        let mut sftp = answering(driver, quick(), &[], |r| {
            Some(match r.kind {
                OPEN => handle(r.id, b"h"),
                CLOSE => status(r.id, StatusCode::Failure),
                kind => panic!("request {kind}"),
            })
        });
        let file = sftp
            .open(remote("/a"), options, &AttrPatch::default())
            .unwrap();
        drop(file);
        match sftp.close() {
            Ok(()) => assert_eq!(options, OpenOptions::read()),
            Err(Error::Unsettled { dropped, source }) => {
                assert_ne!(options, OpenOptions::read());
                assert!(source.is_none(), "{source:?}");
                let [change] = &dropped.changes[..] else {
                    panic!("{dropped:?}");
                };
                assert_eq!(change.change(), &Mutation::CloseFile { path: remote("/a") });
                assert!(matches!(change.outcome(), Outcome::Refused { .. }));
            }
            Err(error) => panic!("{error}"),
        }
    }
}

fn a_file_from_another_session_is_refused(driver: Driver) {
    let server = || answering(driver, quick(), &[], file(pattern(10), 10));
    let (mut one, mut two) = (server(), server());
    let file = one
        .open(
            common::remote("/a"),
            straumr_sftp::OpenOptions::read(),
            &AttrPatch::default(),
        )
        .unwrap();
    assert!(matches!(two.file_attrs(&file), Err(Error::ForeignHandle)));
    let mut buf = [0; 20];
    assert_eq!(
        one.read_at(&file, straumr_sftp::Offset::new(4), &mut buf)
            .unwrap()
            .get(),
        6
    );
    one.close_file(file).unwrap();
}
