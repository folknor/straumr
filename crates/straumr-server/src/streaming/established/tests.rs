use super::*;

#[test]
fn a_selection_is_held_to_the_settings() {
    let is_http2 = |cfg: &Config, selection| {
        Selected::of(cfg, selection).map(|selected| matches!(selected, Selected::Http2(_)))
    };
    let on = Config::default();
    #[cfg(feature = "h2")]
    let off = Config {
        http2: None,
        ..Config::default()
    };
    #[cfg(not(feature = "h2"))]
    let off = Config::default();
    for cfg in [&on, &off] {
        assert_eq!(is_http2(cfg, None), Some(false));
        assert_eq!(is_http2(cfg, Some(b"http/1.1")), Some(false));
        for unknown in [&b""[..], b"h3"] {
            assert_eq!(is_http2(cfg, Some(unknown)), None);
        }
    }
    assert_eq!(is_http2(&off, Some(b"h2")), None);
    assert_eq!(
        is_http2(&on, Some(b"h2")),
        cfg!(feature = "h2").then_some(true)
    );
}

/// Whatever the settings say of cleartext, a client keeps to what its handshake has settled.
#[cfg(all(feature = "h2", feature = "tokio"))]
#[test]
fn prior_knowledge_is_for_cleartext_alone() {
    let cfg = Config {
        http2: Some(Http2::default().with_prior_knowledge(true)),
        ..Config::default()
    };
    let prior = |known: Established| match known.begin(&cfg) {
        Begin::Http1 { prior } => prior.is_some(),
        Begin::Http2(_) => panic!("nobody has agreed on it"),
    };
    assert!(prior(Established::Cleartext));
    assert!(!prior(Established::ForeignTls(Selected::Http1)));
}
