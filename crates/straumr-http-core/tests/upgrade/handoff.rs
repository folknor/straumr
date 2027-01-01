use super::super::*;

#[test]
fn both_engines_agree_on_handoff_and_leave_the_new_protocol_untouched() {
    for (request, response, expected) in [
        (
            Request::get("/").upgrade("chat"),
            Response::switching_protocols("chat").into_wire(),
            HandOff::Upgrade,
        ),
        (
            Request::new(straumr_http_core::Method::CONNECT, "a:443"),
            Response::new(straumr_http_core::FinalStatus::NO_CONTENT).into_wire(),
            HandOff::Tunnel,
        ),
        (
            Request::new(straumr_http_core::Method::CONNECT, "a:443"),
            Response::new(straumr_http_core::FinalStatus::RESET_CONTENT).into_wire(),
            HandOff::Tunnel,
        ),
        (
            Request::new(straumr_http_core::Method::CONNECT, "a:443"),
            Response::new(straumr_http_core::FinalStatus::new(299).unwrap()).into_wire(),
            HandOff::Tunnel,
        ),
    ] {
        let mut client = ClientConn::new();
        let mut server = ServerConn::new();
        let mut wire = Vec::new();
        client
            .send_request(&request.header("host", "a:443"), &mut wire)
            .unwrap();
        assert_eq!(server.feed(&wire), wire.len());
        at_request_end(&mut server);
        server.set_keep_alive(false);
        wire.clear();
        server.respond(&response, &mut wire).unwrap();
        assert!(!closes(&wire));
        assert_eq!(server.persistence(), Persistence::HandOff(expected));
        assert!(matches!(server.poll(), Ok(ServerEvent::Upgraded)));
        wire.extend_from_slice(b"next");
        assert_eq!(client.feed(&wire), wire.len());
        let ClientEvent::Response(head) = client.poll().unwrap() else {
            panic!()
        };
        assert_eq!(head.persistence(), server.persistence());
        assert!(!client.is_reusable());
        assert!(matches!(client.poll(), Ok(ClientEvent::Upgraded)));
        assert_eq!(client.remaining_input(), b"next");
    }
}
