use super::*;

#[test]
fn published_limits_match_the_engines() {
    use alloc::format;

    use straumr_test_support::guide::paragraph_with;
    let readme = paragraph_with(
        include_str!("../../../README.md"),
        "the asynchronous ones all cut off a peer",
    );
    assert_eq!(MAX_QUIET_BYTES.max() % (1024 * 1024), 0);
    let quiet = MAX_QUIET_BYTES.max() / (1024 * 1024);
    assert!(readme.contains(&format!("{quiet} MiB without")));

    let handbook = include_str!("../../../HANDSHAKE.md");
    let hello_limits = paragraph_with(handbook, "Servers and the public peeker");
    let messages = paragraph_with(handbook, "The other handshake messages");
    let records = paragraph_with(handbook, "The receiver permits");
    let output_limit = paragraph_with(handbook, "Once output is queued");
    for (item, bytes, suffix) in [
        (
            paragraph_with(handbook, "A server skips early data"),
            REJECTED_EARLY_DATA_BUDGET,
            ", record headers",
        ),
        (hello_limits, MAX_CLIENT_HELLO.max(), " ClientHello"),
        (
            messages,
            MAX_HANDSHAKE_MESSAGE.max(),
            " for any other message",
        ),
        (
            messages,
            DEFAULT_CERTIFICATE_MESSAGE,
            " for the Certificate",
        ),
        (messages, MAX_CERTIFICATE_MESSAGE, " at most"),
    ] {
        assert_eq!(bytes % 1024, 0);
        assert!(item.contains(&format!("{} KiB{suffix}", bytes / 1024)));
    }
    let certificates = straumr_pki::MAX_CERTIFICATE_ENTRIES;
    assert!(messages.contains(&format!("{certificates} certificates")));
    assert!(records.contains(&format!(
        "{} empty application records without",
        MAX_EMPTY_RECORDS.max()
    )));
    let events = MAX_QUIET_MESSAGES.max();
    assert!(records.contains(&format!("{},{:03}-event", events / 1000, events % 1000)));
    assert!(records.contains(&format!("{} key", MAX_CONSECUTIVE_KEY_UPDATES.max())));

    let connection = include_str!("../connection/mod.rs");
    let errors = include_str!("../error.rs");
    let output = format!("{} MiB", MAX_PENDING_OUTPUT / (1024 * 1024));
    let plaintext = format!("{} MiB", MAX_PENDING_PLAINTEXT.max() / (1024 * 1024));
    assert_eq!(MAX_PENDING_OUTPUT % (1024 * 1024), 0);
    assert_eq!(MAX_PENDING_PLAINTEXT.max() % (1024 * 1024), 0);
    assert!(output_limit.contains(&format!("queue past {output}")));
    assert!(messages.contains(&format!("{plaintext} of plaintext")));
    assert!(
        format!("{}", TlsLimit::UnreadPlaintext)
            .contains(&format!("{} bytes", MAX_PENDING_PLAINTEXT.max()))
    );
    assert!(errors.contains(&format!("queue past {output}")));
    assert!(connection.contains(&format!("queue past {output}")));
    assert!(connection.contains(&format!(
        "{} updates",
        MAX_CONSECUTIVE_KEY_UPDATES.max() + 1
    )));
    let hello = MAX_CLIENT_HELLO.max() / 1024;
    let peek = include_str!("../peek.rs");
    assert!(peek.contains(&format!("header exceeds {hello} KiB")));
    assert!(peek.contains(&format!("more than {} extensions", MAX_EXTENSIONS.max())));
    // The longest buffer without a complete hello, by the rules of `Opening`: alerts, a byte
    // of the hello in each record, and a last record without its end. It is just short of this.
    let wire = usize::from(events) * (RECORD_HEADER_LEN + 2)
        + MAX_CLIENT_HELLO.max() * (RECORD_HEADER_LEN + 1)
        + MAX_PLAINTEXT_FRAGMENT;
    assert_eq!(wire % 1024, 0);
    assert!(peek.contains(&format!("{} KiB or more", wire / 1024)));
    assert!(hello_limits.contains(&format!("can approach {} KiB", wire / 1024)));
    let identity = include_str!("../identity.rs");
    assert!(identity.contains(&format!("{certificates} certificates")));
    assert!(identity.contains(&format!("{} KiB", DEFAULT_CERTIFICATE_MESSAGE / 1024)));
    let config = include_str!("../config.rs");
    let (least, most) = (
        MIN_CERTIFICATE_MESSAGE / 1024,
        MAX_CERTIFICATE_MESSAGE / 1024,
    );
    assert!(
        include_str!("../limits/sizes.rs").contains(&format!("from {least} KiB to {most} KiB"))
    );
    let default = DEFAULT_CERTIFICATE_MESSAGE / 1024;
    assert!(config.contains(&format!("{default} KiB unless")));
    for source in [
        config,
        include_str!("../config/error.rs"),
        include_str!("../config/alpn.rs"),
    ] {
        assert!(source.contains(&format!("{MAX_ALPN_BYTES} bytes")));
    }
}

#[test]
fn a_bound_takes_its_maximum_and_no_more() {
    let over = Err(Error::Limit(TlsLimit::EmptyApplicationRecords));
    for max in [0, 7, u8::MAX - 1, u8::MAX] {
        let bound = Bound::new(max, TlsLimit::EmptyApplicationRecords);
        assert_eq!(bound.max(), max);
        let expected = |fits| if fits { Ok(()) } else { over.clone() };
        for used in 0..=u8::MAX {
            assert_eq!(bound.check(used), expected(used <= max));
            assert_eq!(bound.check_next(used), expected(used < max));
            for more in 0..=u8::MAX {
                let fits = u16::from(used) + u16::from(more) <= u16::from(max);
                assert_eq!(
                    bound.check_add(used, more),
                    expected(fits),
                    "{used} {more} {max}"
                );
            }
        }
    }
}
