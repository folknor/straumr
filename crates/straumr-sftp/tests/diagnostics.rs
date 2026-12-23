#![cfg(feature = "tokio")]

use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};
use straumr_diagnostics::Event;
use straumr_sftp::{SessionOptions, Sftp};
use tokio::io::{AsyncRead, ReadBuf};

struct Broken(bool);

impl Broken {
    fn failure(&mut self) -> io::Error {
        if std::mem::take(&mut self.0) {
            return ErrorKind::Interrupted.into();
        }
        io::Error::new(ErrorKind::InvalidData, "private detail")
    }
}

impl io::Read for Broken {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(self.failure())
    }
}

impl AsyncRead for Broken {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(self.failure()))
    }
}

#[test]
fn both_drivers_report_the_failed_read_only() {
    static EVENTS: Mutex<Vec<Event>> = Mutex::new(Vec::new());
    straumr_diagnostics::set_observer(|event| EVENTS.lock().unwrap().push(event)).unwrap();
    let check = |error: straumr_sftp::Error| {
        assert_eq!(
            std::error::Error::source(&error).unwrap().to_string(),
            "private detail"
        );
        assert!(!format!("{error:?}").contains("private detail"));
        assert_eq!(
            std::mem::take(&mut *EVENTS.lock().unwrap()),
            [Event::SftpReadFailed {
                stderr: false,
                kind: ErrorKind::InvalidData,
            }]
        );
    };
    check(Sftp::from_io(Broken(true), io::sink(), None, SessionOptions::default()).unwrap_err());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        for interrupted in [false, true] {
            let result = straumr_sftp::tokio::Sftp::from_io(
                Broken(interrupted),
                tokio::io::sink(),
                SessionOptions::default(),
            )
            .await;
            check(result.unwrap_err());
        }
    });
}
