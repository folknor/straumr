use super::*;
use crate::web::App;
use futures_lite::future::block_on;

#[test]
fn memory_exchange_bounds_all_wire_output() {
    use crate::{BodyLimit, FinalStatus, Method};
    let app = App::default();
    let request = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".repeat(2);
    let mut bytes = Vec::new();
    block_on(app.exchange_into(&request, Config::default(), &mut bytes)).unwrap();
    assert_eq!(bytes.windows(9).filter(|s| *s == b"HTTP/1.1 ").count(), 2);
    let limit = bytes.len();
    assert_eq!(
        block_on(app.exchange_bounded(&request, Config::default(), limit))
            .unwrap()
            .len(),
        limit
    );
    assert!(block_on(app.exchange_bounded(&request, Config::default(), limit - 1)).is_err());
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(|_| async {
            Reply::stream(FinalStatus::OK, None, futures_lite::io::repeat(1))
        }),
    );
    assert!(block_on(app.exchange_bounded(&request, Config::default(), 4096)).is_err());
}
