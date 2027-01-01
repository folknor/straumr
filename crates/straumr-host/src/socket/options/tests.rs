use super::*;
use crate::failure::SocketError;

#[test]
fn setup_shows_the_stage_and_only_known_causes() {
    let setup = |cause| {
        SocketOperation::Set(OptionName::Linger)
            .check::<()>(Err(cause))
            .unwrap_err()
    };
    let error = setup(io::Error::other("foreign text"));
    for text in [
        format!("{error:?}"),
        format!("{:?}", straumr_base::Shown::new(&error)),
    ] {
        assert!(text.contains("operation: Set(Linger)"), "{text}");
        assert!(text.contains("Other"), "{text}");
        assert!(!text.contains("foreign text"), "{text}");
    }
    let count = straumr_base::Transfer::Write.check(1, 2).unwrap_err();
    assert!(format!("{:?}", setup(count.into())).contains("BadCount"));
    let deep = (0..20).fold(error, |cause, _| setup(cause));
    assert!(format!("{deep:?}").contains("..."));
}

#[test]
fn only_eligible_apple_setters_can_report_an_ended_connection() {
    for name in [
        OptionName::NoDelay,
        OptionName::Keepalive,
        OptionName::UserTimeout,
        OptionName::Linger,
    ] {
        assert_eq!(set_option(name, Ok(())).unwrap(), Applied::Set);
        for code in [Errno::INVAL, Errno::CONNRESET, Errno::NOPROTOOPT] {
            for apple in [false, true] {
                let result = classify(name, Err(code.into()), apple);
                if apple
                    && name != OptionName::UserTimeout
                    && (code == Errno::INVAL
                        || code == Errno::CONNRESET && name != OptionName::Linger)
                {
                    assert_eq!(result.unwrap(), Applied::AlreadyOver);
                } else {
                    let failure = result.unwrap_err().downcast::<SocketError>().unwrap();
                    assert_eq!(failure.operation, SocketOperation::Set(name));
                    assert_eq!(failure.cause.raw_os_error(), Some(code.raw_os_error()));
                }
            }
        }
        for kind in [io::ErrorKind::InvalidInput, io::ErrorKind::ConnectionReset] {
            assert_eq!(
                classify(name, Err(kind.into()), true).unwrap_err().kind(),
                kind
            );
        }
    }
    for stage in [
        SocketOperation::ReadTimeout,
        SocketOperation::WriteTimeout,
        SocketOperation::ReadLinger,
        SocketOperation::Nonblocking,
        SocketOperation::Blocking,
    ] {
        let error = stage.check::<()>(Err(Errno::INVAL.into())).unwrap_err();
        assert_eq!(error.downcast::<SocketError>().unwrap().operation, stage);
    }
}
