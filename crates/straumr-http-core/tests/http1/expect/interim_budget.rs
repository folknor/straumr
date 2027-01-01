use super::super::*;

#[test]
fn test_client_interim_flood_is_budgeted() {
    // Interim responses are budgeted by count (`max_interim`, 16 by
    // default) and together by bytes (the header budget), so a server
    // cannot keep a client busy forever without ever answering.
    let one = b"HTTP/1.1 100 Continue\r\n\r\n";
    let flood = one.repeat(2000);
    let events = drive_client(
        &Request::get("/").header("host", "a"),
        &[&flood],
        Limits::new(),
    );
    assert_eq!(events.last().and_then(Ev::over), Some(LimitKind::Interim));
    let events = drive_client(
        &Request::get("/").header("host", "a"),
        &[&flood],
        Limits::new().with_max_interim(straumr_http_core::InterimCount(u16::MAX)),
    );
    assert_eq!(
        events.last().and_then(Ev::over),
        Some(LimitKind::InterimBytes)
    );
    // Exactly `max_interim` interim responses are fine; one more is not.
    let mut at = one.repeat(16);
    at.extend_from_slice(b"HTTP/1.1 204 No Content\r\n\r\n");
    let events = drive_client(
        &Request::get("/").header("host", "a"),
        &[&at],
        Limits::new(),
    );
    assert!(events.contains(&Ev::End), "{events:?}");
    let mut over = one.repeat(17);
    over.extend_from_slice(b"HTTP/1.1 204 No Content\r\n\r\n");
    let events = drive_client(
        &Request::get("/").header("host", "a"),
        &[&over],
        Limits::new(),
    );
    assert_eq!(events.last().and_then(Ev::over), Some(LimitKind::Interim));

    // A handful of interim responses is normal (100, 103) and still works.
    let mut ok = one.repeat(3);
    ok.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n");
    ok.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nz");
    let events = drive_client(
        &Request::get("/").header("host", "a"),
        &[&ok],
        Limits::new(),
    );
    assert!(matches!(events[0], Ev::Status { status: 200, .. }));
    assert!(events.contains(&Ev::Body(b"z".to_vec())));
}
