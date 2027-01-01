//! What is said of a change whose request a writer did not take as it should.

use std::io::{self, Write};
use std::sync::mpsc;

use crate::common::{Driver, Served, on_both, quick, remote, version};
use straumr_sftp::{Error, Op};

on_both! {
    only_a_writer_that_is_believed_can_say_that_nothing_was_sent,
}

/// What it says of a write of so many bytes.
type Answer = fn(usize) -> io::Result<usize>;

/// Takes the opening message, and answers the next write with a lie or a refusal.
struct Writer {
    opened: bool,
    answer: Answer,
    /// Tells the server of each write. It stays for as long as this is here.
    server: mpsc::Sender<()>,
}

impl Write for Writer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // The server can have gone.
        let _told = self.server.send(());
        if std::mem::replace(&mut self.opened, true) {
            (self.answer)(buf.len())
        } else {
            Ok(buf.len())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// One that claims more than it was given may well have sent all of it. The request can have
/// been carried out, so nobody may hear that it was not.
fn only_a_writer_that_is_believed_can_say_that_nothing_was_sent(driver: Driver) {
    let answers: [(Answer, bool); 4] = [
        (|offered| Ok(offered + 1), true),
        (|_| Ok(usize::MAX), true),
        (|_| Ok(0), false),
        (|_| Err(io::ErrorKind::BrokenPipe.into()), false),
    ];
    for (answer, may_be_done) in answers {
        let (server, writes) = mpsc::channel();
        let writer = Writer {
            opened: false,
            answer,
            server,
        };
        let mut sftp = Served::with_writer(driver, quick(), writer, move |write| {
            writes.recv().map_err(io::Error::other)?;
            write.write_all(&version(&[]))?;
            while writes.recv().is_ok() {}
            Ok(())
        })
        .unwrap();
        let error = sftp.remove_file(remote("/a")).unwrap_err();
        match &error {
            Error::Unconfirmed { change, .. } => {
                assert!(may_be_done, "{error}");
                assert_eq!(change.operation(), Op::Remove);
            }
            Error::Closed(_) => assert!(!may_be_done, "{error}"),
            _ => panic!("{error}"),
        }
        assert!(!sftp.is_usable());
    }
}
