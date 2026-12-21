use straumr_server::{
    BodyLimit, Response,
    web::{App, Reply},
};
use straumr_ws::{self as ws, ServerHandshake};

pub fn echo_route(app: &mut App) {
    app.route("GET", "/ws", BodyLimit(0), |request| async move {
        let head = request.head.view();
        match ServerHandshake::from_request(head.method_str(), head.target(), head.headers()) {
            Ok(handshake) => Reply::upgrade(
                Response::switching_protocols("websocket")
                    .header("sec-websocket-accept", handshake.accept_key().as_bytes()),
                ws::Connection::server(),
            ),
            Err(_) => Response::text(400, "Invalid WebSocket handshake").into(),
        }
    });
}
