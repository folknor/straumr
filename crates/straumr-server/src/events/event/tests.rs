use super::*;

#[test]
fn fatal_accept_keeps_listener_and_kind() {
    use crate::telemetry::Event;
    use straumr_diagnostics::Level;
    let event = ListenerEvent::AcceptFailed {
        listener: crate::ListenerId(3),
        error: Reported::new(Arc::new(io::ErrorKind::InvalidInput.into())),
    };
    let server = straumr_base::ids::ServerId::next();
    let told = event.diagnostic(Some(server)).unwrap();
    assert!(matches!(
        told,
        Event::ServerAcceptFailed {
            server: Some(id),
            listener: crate::ListenerId(3),
            kind: straumr_base::IoCode { kind: io::ErrorKind::InvalidInput, raw: None },
        } if id==server
    ));
    assert_eq!(told.level(), Level::Error);
}

#[test]
fn listener_address_failure_survives_projection() {
    let kind = io::ErrorKind::NotConnected;
    let transport = ListenerTransport::tcp(Err(kind.into()));
    assert_eq!(
        transport,
        ListenerTransport::Tcp {
            address: Err(kind.into())
        }
    );
    let local = ListensOn {
        listener: crate::ListenerId(1),
        transport,
        security: Security::Plain,
    };
    assert!(
        matches!(local.diagnostic(Some(straumr_base::ids::ServerId::next())), crate::telemetry::Event::ServerListening {
        transport: crate::model::ServerTransport::Tcp { port: Err(k) }, ..
    } if k == kind.into())
    );
}
