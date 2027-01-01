use super::*;
use crate::tls::codec::{CipherSuite, SessionId};

#[test]
fn retry_keeps_unknown_extensions_and_psk_order() {
    let snapshot = |ch: &ClientHello| {
        Ch1Immutable::from_ch(ch.clone(), OfferedHello::parse(ch).identities().unwrap())
    };
    let psk = |id: u8| ext::client_pre_shared_key(&[(&[id], 32)]);
    let mut hello = ClientHello {
        legacy_version: crate::tls::ProtocolVersion::TLSv1_2.into(),
        random: crate::tls::codec::ClientRandom([1; 32]),
        session_id: Default::default(),
        cipher_suites: alloc::vec![CipherSuite::numbered(0x1301)],
        extensions: alloc::vec![(ExtensionType::numbered(0xff11), alloc::vec![7]), psk(3)],
    };
    let first = snapshot(&hello);
    // RFC 8446 §4.1.4. Check the snapshot itself as well, since
    // the later legacy_version check gives the same alert on the wire.
    let mut changed = hello.clone();
    changed.legacy_version = crate::tls::codec::VersionCode::from_u16(0x0302);
    assert_eq!(
        first.verify_ch2_matches(&snapshot(&changed), false, 32),
        Err(Fault::RetryChanged(Field::LegacyVersion).into())
    );
    let lost = || Err(Fault::RetryPskLost.into());
    let left = || Err(Fault::RetryPskLeft.into());
    hello.extensions[1] = psk(4);
    assert_eq!(
        first.verify_ch2_matches(&snapshot(&hello), false, 32),
        lost()
    );
    hello.extensions[1] = (ExtensionType::PADDING, alloc::vec![0;16]);
    assert_eq!(
        first.verify_ch2_matches(&snapshot(&hello), false, 32),
        lost()
    );
    first
        .verify_ch2_matches(&snapshot(&hello), false, 48)
        .unwrap();
    hello.extensions[1] = psk(3);
    first
        .verify_ch2_matches(&snapshot(&hello), false, 32)
        .unwrap();
    let several = |ids: &[u8]| {
        let ids: Vec<[u8; 1]> = ids.iter().map(|&id| [id]).collect();
        let offered: Vec<(&[u8], usize)> = ids.iter().map(|id| (&id[..], 32)).collect();
        ext::client_pre_shared_key(&offered)
    };
    let mut ordered = hello.clone();
    ordered.extensions[1] = several(&[3, 4]);
    let two = snapshot(&ordered);
    two.verify_ch2_matches(&snapshot(&ordered), false, 32)
        .unwrap();
    for (ids, hash_len, expected) in [
        (&[4, 3][..], 32, lost()),
        (&[4, 3], 48, left()),
        (&[3, 4, 5], 32, left()),
        (&[4], 32, lost()),
        (&[4], 48, Ok(())),
    ] {
        ordered.extensions[1] = several(ids);
        assert_eq!(
            two.verify_ch2_matches(&snapshot(&ordered), false, hash_len),
            expected,
            "{ids:?}"
        );
    }
    hello.extensions[0].1[0] = 8;
    let changed = Fault::RetryChanged(Field::Extension(ExtensionType::numbered(0xff11)));
    assert_eq!(
        first.verify_ch2_matches(&snapshot(&hello), false, 32),
        Err(changed.into())
    );
}

/// The field that is named is the first that differs, and an extension only as far as the
/// two lists have the same types.
#[test]
fn the_first_change_is_named() {
    type Change = fn(&mut ClientHello);
    const A: ExtensionType = ExtensionType::numbered(1);
    const B: ExtensionType = ExtensionType::numbered(2);
    let first = ClientHello {
        legacy_version: crate::tls::ProtocolVersion::TLSv1_2.into(),
        random: crate::tls::codec::ClientRandom([1; 32]),
        session_id: Default::default(),
        cipher_suites: alloc::vec![CipherSuite::numbered(1), CipherSuite::numbered(2)],
        extensions: alloc::vec![(A, Vec::new()), (B, Vec::new())],
    };
    assert_eq!(first_change(&first, &first), None);
    // Each is made on top of those behind it, and is the one that is told.
    let changes: [(Change, Field); 9] = [
        (
            |ch| ch.extensions.push((ExtensionType::numbered(3), Vec::new())),
            Field::Extensions,
        ),
        (|ch| ch.extensions.truncate(1), Field::Extensions),
        (
            |ch| ch.extensions = alloc::vec![(A, Vec::new()), (B, alloc::vec![1])],
            Field::Extension(B),
        ),
        (|ch| ch.extensions.swap(0, 1), Field::Extensions),
        (
            |ch| ch.extensions = alloc::vec![(A, alloc::vec![1])],
            Field::Extension(A),
        ),
        (|ch| ch.cipher_suites.reverse(), Field::CipherSuites),
        (
            |ch| ch.session_id = SessionId::of(alloc::vec![1]),
            Field::SessionId,
        ),
        (|ch| ch.random.0[0] ^= 1, Field::Random),
        (
            |ch| ch.legacy_version = crate::tls::codec::VersionCode::from_u16(0x0302),
            Field::LegacyVersion,
        ),
    ];
    let mut second = first.clone();
    for (change, field) in changes {
        change(&mut second);
        assert_eq!(first_change(&first, &second), Some(field));
    }
}
