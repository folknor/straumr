use super::head;
use straumr_server::web::{headers::*, sse};

#[test]
fn bearer_challenge_covers_every_refusal() {
    for fields in [
        "",
        "Authorization: Bearer abc!\r\n",
        "Authorization: Basic dTpw\r\n",
        "Authorization: Bearer abd\r\n",
        "Authorization: Bearer abc\r\nAuthorization: Bearer abc\r\n",
    ] {
        let reply = require_bearer(&head(fields).view(), b"abc").unwrap_err();
        assert_eq!(reply.response().status(), 401);
        assert_eq!(
            reply.response().header_value("www-authenticate"),
            Some(&b"Bearer"[..])
        );
    }
}

#[test]
fn session_auth() {
    let h = head("Cookie: a=b; sid=123\r\nAuthorization: Bearer abc==\r\n");
    use straumr_server::FieldError;
    let token = bearer(&h.view()).unwrap().unwrap();
    assert_eq!(format!("{token:?}"), "Bearer { .. }");
    assert_eq!(token.expose(), "abc==");
    assert!(token.matches(b"abc=="));
    assert!(!token.matches(b"abd=="));
    assert!(!token.matches(b"abc"));
    assert!(require_bearer(&h.view(), b"abc==").is_ok());
    assert_eq!(cookie(&h.view(), "sid"), Ok(Some("123")));
    assert_eq!(cookie(&h.view(), "absent"), Ok(None));
    assert!(bearer(&head("").view()).unwrap().is_none());
    assert_eq!(basic(&h.view()).unwrap_err(), FieldError::Unsupported);
    let bad = head(
        "Cookie: sid=a\r\nCookie: sid=b\r\nAuthorization: Bearer abc\r\nAuthorization: Basic Zm9vOmJhcg==\r\n",
    );
    assert_eq!(cookie(&bad.view(), "sid"), Err(FieldError::Duplicate));
    assert_eq!(basic(&bad.view()).unwrap_err(), FieldError::Duplicate);
    assert_eq!(bearer(&bad.view()).unwrap_err(), FieldError::Duplicate);
    let login = basic(&head("Authorization: Basic Zm9vOmJhcg==\r\n").view())
        .unwrap()
        .unwrap();
    assert_eq!(login.user(), "foo");
    assert!(login.password_matches(b"bar"));
    assert!(!login.password_matches(b"baz"));
    assert!(!login.password_matches(b"bar!"));
    assert_eq!(format!("{login:?}"), "Basic { .. }");
    assert_eq!(
        basic(&head("Authorization: Basic garbage\r\n").view()).unwrap_err(),
        FieldError::Malformed
    );
    for name in ["__Host-a", "__secure-a"] {
        assert!(matches!(
            SessionCookie::new(name, CookieTransport::Plain, Lifetime::Session),
            Err(CookieError::SecureRequired)
        ));
    }
    assert!(matches!(
        SessionCookie::new("bad name", CookieTransport::Plain, Lifetime::Session),
        Err(CookieError::InvalidName)
    ));
    let policy = SessionCookie::new("sid", CookieTransport::Secure, Lifetime::Delete).unwrap();
    let error = policy.encode("x;sentinel").unwrap_err();
    assert_eq!(error, CookieError::InvalidValue);
    let error = std::io::Error::from(error);
    assert!(!format!("{error} {error:?}").contains("sentinel"));
    assert!(policy.encode("a").unwrap().contains("Secure; Max-Age=0"));
}
#[test]
fn event_fields() {
    assert_eq!(
        sse::Event::new("a\r\nb\rc")
            .id("7")
            .unwrap()
            .name("change")
            .unwrap()
            .encode(),
        "id: 7\nevent: change\ndata: a\ndata: b\ndata: c\n\n"
    );
    let event = || sse::Event::new("");
    assert!(matches!(
        event().name("sentinel\ny"),
        Err(sse::InvalidField::Name)
    ));
    let error = event().id("sentinel\0").err().unwrap();
    assert_eq!(error, sse::InvalidField::Id);
    let converted = std::io::Error::from(error);
    assert!(!format!("{converted} {converted:?}").contains("sentinel"));
}
