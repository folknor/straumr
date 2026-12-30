//! The child and its standard handles have the same contract on either driver.
use crate::common::{self, quick};
use std::{io::Read, process::Command};
use straumr_sftp::{Error, SessionOptions, Sftp};

#[derive(Clone, Copy)]
enum Driver {
    Blocking,
    #[cfg(feature = "tokio")]
    Tokio,
}
const DRIVERS: &[Driver] = &[
    Driver::Blocking,
    #[cfg(feature = "tokio")]
    Driver::Tokio,
];
impl Driver {
    fn failed(self, command: Command, options: SessionOptions) -> Error {
        match self {
            Self::Blocking => Sftp::from_command(command, options).unwrap_err(),
            #[cfg(feature = "tokio")]
            Self::Tokio => {
                crate::on_tokio::run(straumr_sftp::tokio::Sftp::from_command(command, options))
                    .unwrap_err()
            }
        }
    }
}

#[test]
fn a_process_that_fails_says_why() {
    for driver in DRIVERS {
        common::check_failure(driver.failed(common::failure_command(), quick()));
    }
}

#[test]
fn inherited_stderr_does_not_delay_process_failure() {
    for driver in DRIVERS {
        common::inherited_stderr(|cmd, options| driver.failed(cmd, options));
    }
}

/// The child says nothing until EOF on its redirected handle is observed.
#[test]
fn the_file_for_stderr_is_not_kept() {
    for driver in DRIVERS {
        let (scratch, mut stderr, command, file) = common::closes_stderr();
        let marker = scratch.path("closed");
        let _seen = common::Peer::start(move || {
            assert_eq!(stderr.read(&mut [0])?, 0);
            std::fs::write(marker, "")
        });
        match driver {
            Driver::Blocking => Sftp::from_command_with_stderr(command, file, quick())
                .unwrap()
                .close()
                .unwrap(),
            #[cfg(feature = "tokio")]
            Driver::Tokio => crate::on_tokio::run(async {
                straumr_sftp::tokio::Sftp::from_command_with_stderr(command, file, quick())
                    .await
                    .unwrap()
                    .close()
                    .await
                    .unwrap();
            }),
        }
    }
}

#[test]
fn confirmed_answers_survive_an_unsuccessful_child_exit() {
    for driver in DRIVERS {
        let command = common::process(
            "cat >/dev/null; echo final >&2; exit 7",
            std::path::Path::new("."),
        );
        let report = match driver {
            Driver::Blocking => Sftp::from_command(command, quick())
                .unwrap()
                .close_with_report(),
            #[cfg(feature = "tokio")]
            Driver::Tokio => crate::on_tokio::run(async {
                straumr_sftp::tokio::Sftp::from_command(command, quick())
                    .await
                    .unwrap()
                    .close_with_report()
                    .await
            }),
        }
        .unwrap()
        .unwrap();
        assert_eq!(
            report.exit_code().map(straumr_sftp::model::ExitCode::get),
            Some(7)
        );
        assert!(matches!(
            report.capture().unwrap().state,
            straumr_sftp::Collection::Complete
        ));
        assert_eq!(report.message(), "final");
    }
}

#[test]
fn messages_survive_a_closed_session() {
    for driver in DRIVERS {
        let command = common::process(
            "take 1 >/dev/null; echo final >&2; exit 7",
            std::path::Path::new("."),
        );
        let path = common::remote("/x");
        match driver {
            Driver::Blocking => {
                let mut sftp = Sftp::from_command(command, quick()).unwrap();
                assert!(matches!(sftp.stat(path), Err(Error::Closed(_))));
                assert_eq!(sftp.messages(), "final");
            }
            #[cfg(feature = "tokio")]
            Driver::Tokio => crate::on_tokio::run(async {
                let mut sftp = straumr_sftp::tokio::Sftp::from_command(command, quick())
                    .await
                    .unwrap();
                assert!(matches!(sftp.stat(path).await, Err(Error::Closed(_))));
                assert_eq!(sftp.messages(), "final");
            }),
        }
    }
}
