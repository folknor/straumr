//! The child and its standard handles have the same contract on either driver.
use crate::common::{self, Driver, on_both, quick};
use std::{io::Read, process::Command};
use straumr_sftp::{Error, SessionOptions, Sftp};

on_both! {
    a_process_that_fails_says_why,
    inherited_stderr_does_not_delay_process_failure,
    the_file_for_stderr_is_not_kept,
    confirmed_answers_survive_an_unsuccessful_child_exit,
    messages_survive_a_closed_session,
}

fn failed(driver: Driver, command: Command, options: SessionOptions) -> Error {
    match driver {
        Driver::Blocking => Sftp::from_command(command, options).unwrap_err(),
        #[cfg(feature = "tokio")]
        Driver::Tokio => {
            crate::on_tokio::run(straumr_sftp::tokio::Sftp::from_command(command, options))
                .unwrap_err()
        }
    }
}

fn a_process_that_fails_says_why(driver: Driver) {
    common::check_failure(failed(driver, common::failure_command(), quick()));
}

fn inherited_stderr_does_not_delay_process_failure(driver: Driver) {
    common::inherited_stderr(|cmd, options| failed(driver, cmd, options));
}

/// The child says nothing until EOF on its redirected handle is observed.
fn the_file_for_stderr_is_not_kept(driver: Driver) {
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

fn confirmed_answers_survive_an_unsuccessful_child_exit(driver: Driver) {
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
    assert_eq!(report.exit_code().map(straumr_sftp::ExitCode::get), Some(7));
    assert!(matches!(
        report.capture().unwrap().state,
        straumr_sftp::Collection::Complete
    ));
    assert_eq!(report.message(), "final");
}

fn messages_survive_a_closed_session(driver: Driver) {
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
