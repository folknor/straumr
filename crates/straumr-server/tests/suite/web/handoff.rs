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

#[test]
fn a_listener_rejects_a_layer_that_requires_the_callers_stream() {
    let mut app = App::default();
    app.routes
        .require_upgrade(straumr_server::UpgradeKind::State, &[]);
    app.routes
        .layer(|_, _| async { Reply::upgrade(Response::tunnel(), ()) });
    assert!(matches!(blocking::Server::new(app).validate(),
        Err(straumr_server::InvalidSetting::UnsupportedUpgrade(group)) if group.state));
}
