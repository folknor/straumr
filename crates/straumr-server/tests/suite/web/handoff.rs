use super::wire;
use std::sync::Arc;
use straumr_server::{Response, web::*};
#[test]
fn handoff_needs_both_state_and_driver_support() {
    for state in [false, true] {
        let mut app = App::default();
        app.routes.layer(move |_, _| async move {
            let r = Response::new(straumr_server::FinalStatus::OK);
            if state {
                Reply::upgrade(Response::tunnel(), ())
            } else {
                r.into()
            }
        });
        let app = Arc::new(app);
        let response = wire(
            &app,
            "CONNECT example:443 HTTP/1.1\r\nHost: example:443\r\n\r\n",
        );
        assert!(response.starts_with("HTTP/1.1 500"), "{response}");
    }
}
