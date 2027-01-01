use super::*;

#[test]
fn reset_failure_preserves_reply_failure() {
    for sent in [false, true] {
        for reset in [false, true] {
            let reply = sent
                .then_some(ControlFlow::Continue(()))
                .ok_or_else(|| Failed::wire(io::Error::other("reply")));
            let mut secondary = None;
            let result = finish_reset(
                reply,
                reset.then_some(()).ok_or_else(|| io::Error::other("reset")),
                |failure| {
                    let crate::time::Halt::Lost(e) = &failure.error else {
                        panic!("expected the reset error")
                    };
                    secondary = Some(e.to_string());
                },
            );
            assert_eq!(secondary.as_deref(), (!sent && !reset).then_some("reset"));
            if sent && reset {
                assert_eq!(result.unwrap(), ControlFlow::Break(()));
            } else {
                assert_eq!(
                    result.unwrap_err().into_error().to_string(),
                    if sent { "reset" } else { "reply" }
                );
            }
        }
    }
}

#[test]
fn listener_setup_failure_reaches_the_stub_caller() {
    let server = Server::bind(&loopback_addresses()[..], Config::default()).unwrap();
    let fail = |listener: Listen| {
        listener.ready_with(|| {
            Err(crate::blocking::WakeError::wrap(
                crate::blocking::WakeOperation::EventFd,
                io::ErrorKind::OutOfMemory.into(),
            ))
        })
    };
    let error = Stub::start_on(server, Vec::new(), 0, fail).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
    let payload = error.get_ref().unwrap();
    assert_eq!(
        payload
            .downcast_ref::<crate::blocking::WakeError>()
            .unwrap()
            .operation(),
        crate::blocking::WakeOperation::EventFd
    );
    assert_eq!(
        payload
            .source()
            .unwrap()
            .downcast_ref::<io::Error>()
            .unwrap()
            .kind(),
        io::ErrorKind::OutOfMemory
    );
}
