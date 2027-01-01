use super::rfc_vectors::{C2, C3, C4, C5, C6, Example};
use super::*;

fn fields(list: &HeaderList) -> Vec<(Vec<u8>, Vec<u8>)> {
    list.complete()
        .unwrap()
        .iter()
        .map(|f| (f.name.to_vec(), f.value.to_vec()))
        .collect()
}

fn want(e: &Example) -> Vec<(Vec<u8>, Vec<u8>)> {
    e.headers
        .iter()
        .map(|(n, v)| (n.to_vec(), v.to_vec()))
        .collect()
}

fn table_of(d: &Decoder) -> Vec<(Vec<u8>, Vec<u8>)> {
    (0..d.table().len())
        .map(|i| {
            let (n, v) = d.table().get(62 + i).unwrap();
            (n.to_vec(), v.to_vec())
        })
        .collect()
}

/// Decodes each example in order with one decoder, checking the fields and
/// the dynamic table after each.
fn run_sequence(examples: &[Example], max: usize) {
    let mut d =
        Decoder::new(crate::h2::hpack::TableSize::new(max).expect("valid HPACK table size"));
    let mut list = HeaderList::new(64 * 1024);
    for e in examples {
        d.decode(e.wire, &mut list).unwrap();
        assert_eq!(fields(&list), want(e), "{}", e.id);
        let table: Vec<_> = e
            .table
            .iter()
            .map(|(n, v)| (n.to_vec(), v.to_vec()))
            .collect();
        assert_eq!(table_of(&d), table, "{}", e.id);
        assert_eq!(d.table_size(), e.table_size, "{}", e.id);
    }
}

#[test]
fn test_rfc_7541_c2_independent_examples() {
    for e in C2 {
        run_sequence(std::slice::from_ref(e), 4096);
    }
    // C.2.3 is never indexed, and says so.
    let mut list = HeaderList::new(4096);
    Decoder::new(crate::h2::hpack::TableSize::INITIAL)
        .decode(C2[2].wire, &mut list)
        .unwrap();
    assert!(list.complete().unwrap().iter().next().unwrap().sensitive);
}

#[test]
fn test_rfc_7541_c3_to_c6_sequences() {
    run_sequence(C3, 4096);
    run_sequence(C4, 4096);
    // C.5 and C.6 run with a 256-byte table, so entries are evicted.
    run_sequence(C5, 256);
    run_sequence(C6, 256);
}

/// The RFC's examples index every field the way this encoder does not, so
/// the byte-for-byte check is on the decoder; the encoder's output must
/// decode back to the same fields through the same sequence.
#[test]
fn test_encoder_output_decodes_back_through_the_rfc_sequences() {
    for (examples, max) in [(C3, 4096), (C5, 256)] {
        let mut enc =
            Encoder::new(crate::h2::hpack::TableSize::new(max).expect("valid HPACK table size"));
        enc.set_peer_max_size(max);
        let mut dec =
            Decoder::new(crate::h2::hpack::TableSize::new(max).expect("valid HPACK table size"));
        let mut list = HeaderList::new(64 * 1024);
        for e in examples {
            let mut block = vec![];
            enc.encode(
                &e.headers
                    .iter()
                    .map(|(n, v)| HeaderField::new(n, v))
                    .collect::<Vec<_>>(),
                &mut block,
            )
            .unwrap();
            dec.decode(&block, &mut list).unwrap();
            assert_eq!(fields(&list), want(e), "{}", e.id);
            assert_eq!(enc.table_size(), dec.table_size(), "{}", e.id);
        }
    }
}

#[test]
fn test_hpack_bomb_stops_at_the_budget() {
    // One 4,000-byte entry, then the same one-byte index 1,000 times: 4 MB
    // decoded from a 1 KB block if nothing stops it.
    let mut d = Decoder::new(crate::h2::hpack::TableSize::INITIAL);
    let mut list = HeaderList::new(16 * 1024);
    let mut block = vec![0x40, 0x01, b'x'];
    int::encode(3960, 7, 0, &mut block);
    block.resize(block.len() + 3960, b'v');
    d.decode(&block, &mut list).unwrap();
    assert!(!list.is_oversized());
    let bomb = vec![0xbe; 1000];
    d.decode(&bomb, &mut list).unwrap();
    assert!(list.is_oversized());
    // Stored at most the budget; counted all of it.
    assert!(list.complete().is_none());
    let stored: usize = list.stored_prefix().map(|f| f.size()).sum();
    assert!(stored <= 16 * 1024, "{stored}");
    assert_eq!(list.len(), 4);
    assert_eq!(list.size(), 1000 * (1 + 3960 + 32));
    // The table is still in step: the next block decodes.
    d.decode(b"\x82", &mut list).unwrap();
    assert_eq!(list.complete().unwrap().get(":method"), Some(&b"GET"[..]));
}

#[test]
fn test_oversized_block_still_updates_the_table() {
    let mut d = Decoder::new(crate::h2::hpack::TableSize::INITIAL);
    let mut tiny = HeaderList::new(10);
    // C.3.1 adds ":authority: www.example.com" to the table.
    d.decode(C3[0].wire, &mut tiny).unwrap();
    assert!(tiny.is_oversized());
    assert_eq!(d.table_size(), 57);
    // C.3.2 depends on that entry.
    let mut list = HeaderList::new(4096);
    d.decode(C3[1].wire, &mut list).unwrap();
    assert_eq!(fields(&list), want(&C3[1]));
}

#[test]
fn test_bad_indexes() {
    let mut list = HeaderList::new(4096);
    let mut d = Decoder::new(crate::h2::hpack::TableSize::INITIAL);
    assert_eq!(
        d.decode(b"\x80", &mut list),
        Err(HpackError::BadIndex { index: 0 })
    );
    assert_eq!(
        d.decode(b"\xbe", &mut list),
        Err(HpackError::BadIndex { index: 62 })
    );
    // A literal naming entry 62 of an empty table.
    assert_eq!(
        d.decode(b"\x7e\x01v", &mut list),
        Err(HpackError::BadIndex { index: 62 })
    );
    assert_eq!(
        d.decode(b"\x0f\x2f\x01v", &mut list),
        Err(HpackError::BadIndex { index: 62 })
    );
}

#[test]
fn test_truncated_blocks() {
    let mut d = Decoder::new(crate::h2::hpack::TableSize::INITIAL);
    let mut list = HeaderList::new(4096);
    for cut in 1..C3[0].wire.len() {
        let r = Decoder::new(crate::h2::hpack::TableSize::INITIAL)
            .decode(&C3[0].wire[..cut], &mut list);
        // A cut between whole fields decodes; a cut inside one does not.
        if [1, 2, 3].contains(&cut) {
            assert!(r.is_ok(), "{cut}");
        } else {
            assert_eq!(r, Err(HpackError::Truncated), "{cut}");
        }
    }
    // A string length running past the end.
    assert_eq!(
        d.decode(b"\x40\x7f\x00", &mut list),
        Err(HpackError::Truncated)
    );
}

#[test]
fn test_huffman_errors_in_a_block() {
    let mut list = HeaderList::new(4096);
    // A Huffman value of one byte of ones: padding of 8 bits.
    assert_eq!(
        Decoder::new(crate::h2::hpack::TableSize::INITIAL).decode(b"\x04\x81\xff", &mut list),
        Err(HpackError::Huffman)
    );
}

#[test]
fn test_size_update_rules() {
    let mut list = HeaderList::new(4096);
    // Over the advertised maximum.
    assert_eq!(
        Decoder::new(crate::h2::hpack::TableSize::new(100).expect("valid HPACK table size"))
            .decode(b"\x3f\x46", &mut list),
        Err(HpackError::SizeUpdateTooLarge {
            size: 101,
            max: 100
        })
    );
    // After a field.
    assert_eq!(
        Decoder::new(crate::h2::hpack::TableSize::INITIAL).decode(b"\x82\x20", &mut list),
        Err(HpackError::SizeUpdateMisplaced)
    );
    // At the start, twice: allowed.
    let mut d = Decoder::new(crate::h2::hpack::TableSize::INITIAL);
    d.decode(b"\x20\x3f\xe1\x1f\x82", &mut list).unwrap();
    assert_eq!(d.table_max(), 4096);
    // Lowered maximum: the next block must start with an update under it.
    let mut d = Decoder::new(crate::h2::hpack::TableSize::INITIAL);
    d.decode(b"\x40\x01k\x01v", &mut list).unwrap();
    d.set_max_size(crate::h2::hpack::TableSize::ZERO);
    assert_eq!(
        d.decode(b"\x82", &mut list),
        Err(HpackError::SizeUpdateMissing)
    );
    let mut d = Decoder::new(crate::h2::hpack::TableSize::INITIAL);
    d.set_max_size(crate::h2::hpack::TableSize::new(1000).expect("valid HPACK table size"));
    assert_eq!(
        d.decode(b"\x3f\xe1\x1f\x82", &mut list),
        Err(HpackError::SizeUpdateTooLarge {
            size: 4096,
            max: 1000
        })
    );
    let mut d = Decoder::new(crate::h2::hpack::TableSize::INITIAL);
    d.set_max_size(crate::h2::hpack::TableSize::new(1000).expect("valid HPACK table size"));
    d.decode(b"\x20\x82", &mut list).unwrap();
    assert_eq!(d.table_max(), 0);
    // An empty block also fails the requirement and cannot discharge it.
    let mut d = Decoder::new(crate::h2::hpack::TableSize::INITIAL);
    d.set_max_size(crate::h2::hpack::TableSize::ZERO);
    assert_eq!(d.decode(b"", &mut list), Err(HpackError::SizeUpdateMissing));
    assert_eq!(
        d.decode(b"\x82", &mut list),
        Err(HpackError::SizeUpdateMissing)
    );
}

#[test]
fn test_indexed_name_from_the_dynamic_table_survives_its_eviction() {
    // A 64-byte table holding one 40-byte entry; a literal that names it and
    // is indexed evicts it on insert (RFC 7541 section 4.4).
    let mut d = Decoder::new(crate::h2::hpack::TableSize::new(64).expect("valid HPACK table size"));
    let mut list = HeaderList::new(4096);
    d.decode(b"\x40\x04name\x04abcd", &mut list).unwrap();
    d.decode(b"\x7e\x04wxyz", &mut list).unwrap();
    assert_eq!(fields(&list), [(b"name".to_vec(), b"wxyz".to_vec())]);
    assert_eq!(table_of(&d), [(b"name".to_vec(), b"wxyz".to_vec())]);
}

/// Two bytes add an entry named as the one before it, which they evict. The
/// table's own tests show that this copies no name.
#[test]
fn a_block_can_use_a_long_name_over_and_over() {
    let mut block = vec![0x40];
    int::encode(4000, 7, 0, &mut block);
    block.resize(block.len() + 4000, b'n');
    block.push(0);
    block.extend_from_slice(&b"\x7e\x00".repeat(10_000));
    let mut d = Decoder::new(crate::h2::hpack::TableSize::INITIAL);
    let mut list = HeaderList::new(16 * 1024);
    d.decode(&block, &mut list).unwrap();
    assert!(list.is_oversized());
    assert_eq!(list.size(), 10_001 * 4032);
    assert_eq!(table_of(&d), [(vec![b'n'; 4000], vec![])]);
}

#[test]
fn test_encoder_never_indexes_credentials() {
    let mut enc = Encoder::new(crate::h2::hpack::TableSize::INITIAL);
    let mut block = vec![];
    enc.encode(
        &[
            HeaderField::new(b"authorization", b"Bearer abc"),
            HeaderField::new(b"cookie", b"id=1"),
            HeaderField::new(b"x-api-key", b"1"),
            HeaderField::new(b"x-auth-token", b"2"),
            HeaderField::sensitive(b"x-private", b"3"),
        ],
        &mut block,
    )
    .unwrap();
    assert_eq!(enc.table_size(), 0);
    let mut list = HeaderList::new(4096);
    Decoder::new(crate::h2::hpack::TableSize::INITIAL)
        .decode(&block, &mut list)
        .unwrap();
    assert!(list.complete().unwrap().iter().all(|f| f.sensitive));
    // Twice the same: still a literal, never an index.
    let mut again = vec![];
    enc.encode(
        &[HeaderField::new(b"authorization", b"Bearer abc")],
        &mut again,
    )
    .unwrap();
    assert_ne!(again.first().map(|b| b & 0x80), Some(0x80));
}

#[test]
fn test_encoder_signals_table_size_changes() {
    let mut enc = Encoder::new(crate::h2::hpack::TableSize::INITIAL);
    let mut dec = Decoder::new(crate::h2::hpack::TableSize::INITIAL);
    let mut list = HeaderList::new(4096);
    let mut block = vec![];
    enc.encode(&[HeaderField::new(b"x-a", b"1")], &mut block)
        .unwrap();
    dec.decode(&block, &mut list).unwrap();
    assert_eq!(dec.table_size(), 36);
    // The peer lowers its table to 0, then raises it to 100, before the
    // next block: both are signalled, smallest first.
    enc.set_peer_max_size(0);
    enc.set_peer_max_size(100);
    dec.set_max_size(crate::h2::hpack::TableSize::new(100).expect("valid HPACK table size"));
    block.clear();
    enc.encode(&[HeaderField::new(b"x-b", b"2")], &mut block)
        .unwrap();
    assert_eq!(&block[..2], b"\x20\x3f");
    dec.decode(&block, &mut list).unwrap();
    assert_eq!(dec.table_max(), 100);
    assert_eq!(dec.table_size(), enc.table_size());
    // A limit of 0 never uses the table, and says so before the first field.
    let mut enc = Encoder::new(crate::h2::hpack::TableSize::ZERO);
    block.clear();
    enc.encode(&[HeaderField::new(b"x-a", b"1")], &mut block)
        .unwrap();
    assert_eq!(block[0], 0x20);
    let mut dec = Decoder::new(crate::h2::hpack::TableSize::INITIAL);
    dec.decode(&block, &mut list).unwrap();
    assert_eq!(dec.table_max(), 0);
}

/// Beginning a block spends the size updates that wait for one, and each field can
/// change the table.
#[test]
fn a_refused_list_changes_nothing() {
    let long = vec![0; crate::h2::tuning::MAX_STRING + 1];
    let encoder = || {
        let mut encoder = Encoder::new(crate::h2::hpack::TableSize::INITIAL);
        encoder.set_peer_max_size(0);
        encoder.set_peer_max_size(100);
        encoder
    };
    let (mut refused, mut untouched) = (encoder(), encoder());
    let mut block = b"before".to_vec();
    let first = HeaderField::new(b"x-a", b"1");
    for last in [
        HeaderField::new(b"x-b", &long),
        HeaderField::new(&long, b""),
    ] {
        assert_eq!(
            refused.encode(&[first, last], &mut block),
            Err(crate::h2::HpackError::IntegerOverflow)
        );
        assert_eq!(block, b"before");
    }
    let mut blocks = [vec![], vec![]];
    refused.encode(&[first], &mut blocks[0]).unwrap();
    untouched.encode(&[first], &mut blocks[1]).unwrap();
    assert_eq!(blocks[0], blocks[1]);
    assert_eq!(refused.table_size(), untouched.table_size());
}

#[test]
fn test_header_list_debug_shows_no_value() {
    let mut list = HeaderList::new(4096);
    Decoder::new(crate::h2::hpack::TableSize::INITIAL)
        .decode(
            b"\x10\x08password\x06secret\x00\x06public\x06secret",
            &mut list,
        )
        .unwrap();
    let shown = format!("{list:?}");
    assert!(!shown.contains("secret"), "{shown}");
    assert!(!shown.contains("password"), "{shown}");
    assert!(shown.contains("public"), "{shown}");
}

/// Encodes one field, and checks that the peer decodes it alone, to the same
/// name and value, and that both tables have the same size. Returns the block and the decoded
/// mark.
fn one(enc: &mut Encoder, dec: &mut Decoder, field: HeaderField<'_>) -> (Vec<u8>, bool) {
    let mut block = vec![];
    enc.encode(&[field], &mut block).unwrap();
    let mut list = HeaderList::new(4096);
    dec.decode(&block, &mut list).unwrap();
    assert_eq!(list.len(), 1);
    let got = list.complete().unwrap().iter().next().unwrap();
    assert_eq!((got.name, got.value), (field.name, field.value));
    assert_eq!(enc.table_size(), dec.table_size());
    (block, got.sensitive)
}

/// Whatever the table holds, a field marked sensitive goes out as a
/// never-indexed literal and leaves the table alone.
#[test]
fn test_a_sensitive_field_ignores_what_the_table_holds() {
    let (mut enc, mut dec) = (
        Encoder::new(crate::h2::hpack::TableSize::INITIAL),
        Decoder::new(TableSize::INITIAL),
    );
    let mut send = |field| {
        let (block, sensitive) = one(&mut enc, &mut dec, field);
        (block, sensitive, enc.table_size())
    };
    let name = b"x-private";
    let (ordinary, secret) = (
        HeaderField::new(name, b"a"),
        HeaderField::sensitive(name, b"a"),
    );
    let size = ordinary.size();
    let (block, sensitive, table) = send(ordinary);
    assert_eq!((block[0], sensitive, table), (0x40, false, size));
    // The value is written out, though entry 62 has it; its name may be used.
    assert_eq!(send(secret), (b"\x1f\x2f\x01a".to_vec(), true, size));
    assert_eq!(send(ordinary), (b"\xbe".to_vec(), false, size));

    // A new value under a known name does not enter the table either: sent
    // ordinary afterwards, it is still new.
    let (block, sensitive, table) = send(HeaderField::sensitive(name, b"b"));
    assert_eq!((block[0], sensitive, table), (0x1f, true, size));
    let (block, sensitive, table) = send(HeaderField::new(name, b"b"));
    assert_eq!((block[0], sensitive, table), (0x7e, false, 2 * size));

    // Nor does an exact match in the static table override the mark.
    let known = (b"accept-encoding", b"gzip, deflate");
    let (block, sensitive, _) = send(HeaderField::sensitive(known.0, known.1));
    assert_eq!((&block[..2], sensitive), (&b"\x1f\x01"[..], true));
    let (block, sensitive, _) = send(HeaderField::new(known.0, known.1));
    assert_eq!((block, sensitive), (vec![0x90], false));

    // The exception for pseudo-fields is from the name rule, not the mark.
    let (block, sensitive, table) = send(HeaderField::sensitive(b":authority", b"a"));
    assert_eq!((block[0], sensitive, table), (0x11, true, 2 * size));
    let (block, sensitive, _) = send(HeaderField::new(b":authority", b"a"));
    assert_eq!((block[0], sensitive), (0x41, false));
}

/// The static table holds the standard credential fields with empty values,
/// so an exact match there says nothing about the name.
#[test]
fn test_static_credential_names_are_never_indexed() {
    let names: Vec<&[u8]> = tables::STATIC
        .iter()
        .map(|entry| entry.0)
        .filter(|name| name[0] != b':' && crate::fields::credential_bytes(name))
        .collect();
    let want: [&[u8]; 6] = [
        b"authorization",
        b"cookie",
        b"proxy-authenticate",
        b"proxy-authorization",
        b"set-cookie",
        b"www-authenticate",
    ];
    assert_eq!(names, want);
    assert_eq!(want[2], crate::fields::PROXY_AUTHENTICATE.as_bytes());
    assert_eq!(want[3], crate::fields::PROXY_AUTHORIZATION.as_bytes());
    assert!(want[3].eq_ignore_ascii_case(crate::fields::CONNECT_AUTHORIZATION.as_bytes()));
    let (mut enc, mut dec) = (
        Encoder::new(crate::h2::hpack::TableSize::INITIAL),
        Decoder::new(TableSize::INITIAL),
    );
    for name in want {
        for value in [&b""[..], b"v", b"v"] {
            let (block, sensitive) = one(&mut enc, &mut dec, HeaderField::new(name, value));
            assert_eq!((block[0], sensitive), (0x1f, true));
        }
    }
    assert_eq!(enc.table_size(), 0);
    let (block, _) = one(&mut enc, &mut dec, HeaderField::new(b"authorization", b""));
    assert_eq!(block, b"\x1f\x08\x00");
}

#[test]
fn largest_table_update_round_trips() {
    let mut encoder = Encoder::new(
        crate::h2::hpack::TableSize::new(MAX_TABLE_SIZE as usize).expect("valid HPACK table size"),
    );
    encoder.set_peer_max_size(u32::MAX as usize);
    let mut block = vec![];
    encoder.encode(&[], &mut block).unwrap();
    let mut decoder = Decoder::new(crate::h2::hpack::TableSize::INITIAL);
    decoder.set_max_size(
        crate::h2::hpack::TableSize::new(MAX_TABLE_SIZE as usize).expect("valid HPACK table size"),
    );
    decoder.decode(&block, &mut HeaderList::new(0)).unwrap();
    assert_eq!(decoder.table_max(), encoder.table_max());
    assert_eq!(decoder.table_max(), MAX_TABLE_SIZE as usize);
}

#[test]
fn table_shrink_must_be_the_first_update_after_a_rebound() {
    let mut decoder = Decoder::new(crate::h2::hpack::TableSize::INITIAL);
    decoder.set_max_size(crate::h2::hpack::TableSize::ZERO);
    decoder.set_max_size(crate::h2::hpack::TableSize::INITIAL);
    let mut list = HeaderList::new(4096);
    assert_eq!(
        decoder.clone().decode(&[0x21, 0x20], &mut list),
        Err(HpackError::SizeUpdateMissing)
    );
    decoder.decode(&[0x20, 0x21], &mut list).unwrap();
    assert_eq!(decoder.table_max(), 1);
}

#[test]
fn overflowing_list_size_exceeds_even_the_largest_budget() {
    let mut list = HeaderList::new(usize::MAX);
    list.size = usize::MAX - FIELD_OVERHEAD;
    assert!(!list.push(HeaderField::new(b"x", b"")));
    assert!(list.is_oversized());
    assert!(list.is_empty());
    assert_eq!(list.size(), usize::MAX);
}

#[test]
fn shared_integer_boundaries() {
    assert!(TableSize::new(MAX_TABLE_SIZE as usize + 1).is_none());
    for (width, max) in [
        (5, MAX_TABLE_SIZE as usize),
        (7, crate::h2::tuning::MAX_STRING),
    ] {
        for value in [max, max + 1] {
            let mut bytes = Vec::new();
            int::encode(value, width, 0, &mut bytes);
            let read = int::decode(&bytes, &mut 0, width);
            assert_eq!(
                read,
                if value == max {
                    Ok(value)
                } else {
                    Err(HpackError::IntegerOverflow)
                }
            );
        }
    }
}
