use super::*;

#[test]
fn a_buffered_failure_survives_disconnection() {
    let mut end = OutputEnd::default();
    end.advance(Err(io::ErrorKind::NotConnected.into()))
        .unwrap();
    assert_eq!(end, OutputEnd::Flush);
    for kind in [
        io::ErrorKind::Interrupted,
        io::ErrorKind::NotConnected,
        io::ErrorKind::BrokenPipe,
    ] {
        assert_eq!(end.advance(Err(kind.into())).unwrap_err().kind(), kind);
        assert_eq!(end, OutputEnd::Flush);
    }
    end.advance(Ok(())).unwrap();
    assert_eq!(end, OutputEnd::Complete(Delivery::Disconnected));
    let mut above = OutputEnd::default();
    above.advance(Delivery::Disconnected.reported()).unwrap();
    assert_eq!(above, end);
}
