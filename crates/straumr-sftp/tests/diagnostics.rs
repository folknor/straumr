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
fn both_drivers_report_a_failed_read_and_a_late_close() {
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

    #[cfg(unix)]
    {
        let timeout = std::time::Duration::from_millis(100);
        let options = SessionOptions {
            shutdown_timeout: straumr_sftp::SessionTimeout::new(timeout).unwrap(),
            ..SessionOptions::default()
        };
        // Takes the opening message, answers it, and outlives its input.
        let stays = || {
            let mut command = straumr_test_support::require_peer("sh");
            command.args([
                "-c",
                "dd bs=1 count=9 >/dev/null 2>&1; printf '\\0\\0\\0\\5\\2\\0\\0\\0\\3'; exec sleep 20",
            ]);
            command
        };
        let check = || {
            let events = std::mem::take(&mut *EVENTS.lock().unwrap());
            let late = Event::SftpShutdownTimedOut { timeout };
            assert_eq!(events.iter().filter(|event| **event == late).count(), 1);
        };
        let sftp = Sftp::from_command(stays(), options.clone()).unwrap();
        sftp.close().unwrap();
        check();
        runtime.block_on(async {
            let sftp = straumr_sftp::tokio::Sftp::from_command(stays(), options);
            sftp.await.unwrap().close().await.unwrap();
        });
        check();
    }
}
