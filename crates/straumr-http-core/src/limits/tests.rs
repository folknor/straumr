use super::*;

#[test]
fn a_field_list_has_room_for_whatever_the_limits_allow() {
    let limits = Limits::new();
    // As many cookies as fields, and as many others.
    let head = 24 * 1024 + 100 * (36 + 28);
    assert_eq!(limits.field_list_size(), head + 8 * 1024 + 256);
    let trailers = limits
        .try_with_max_trailer_bytes(crate::ByteCount(1 << 20))
        .unwrap();
    assert_eq!(trailers.field_list_size(), (1 << 20) + 100 * 28);
    // Many fields of nothing are no reason for a large list.
    let few = limits
        .try_with_max_headers(crate::FieldCount(MAX_FIELDS))
        .and_then(|l| l.try_with_max_header_bytes(crate::ByteCount(400)))
        .and_then(|l| l.try_with_max_head_bytes(crate::ByteCount(400)))
        .unwrap();
    assert_eq!(few.field_list_size(), 400 + 200 * 36 + 400 + 256);
    // Only one line may be all cookies. The rest is for other fields.
    let short = few.try_with_max_field_line(crate::ByteCount(100)).unwrap();
    let worst = 50 * 36 + 60 * 28;
    assert_eq!(short.field_list_size(), 400 + worst + 100 + 256);
    let most = limits
        .try_with_max_start_line(crate::ByteCount(HARD_CAP))
        .and_then(|l| l.try_with_max_header_bytes(crate::ByteCount(HARD_CAP)))
        .and_then(|l| l.try_with_max_field_line(crate::ByteCount(HARD_CAP)))
        .and_then(|l| l.try_with_max_headers(crate::FieldCount(MAX_FIELDS)))
        .unwrap();
    assert_eq!(most.field_list_size(), Limits::ceilings().field_list_size());
    let size = most.field_list_size() as usize;
    assert_eq!(size, 3 * HARD_CAP + MAX_FIELDS * (36 + 28) + 256);
}

#[test]
fn checked_builders_preserve_values_and_refuse_outside_the_range() {
    type Builder = fn(Limits, usize) -> Result<Limits, InvalidLimit>;
    type Getter = fn(&Limits) -> usize;
    let cases: [(Builder, Getter, Setting); 10] = [
        (
            |l, n| l.try_with_max_start_line(ByteCount(n)),
            |l| l.max_start_line().0,
            Setting::START_LINE,
        ),
        (
            |l, n| l.try_with_max_header_bytes(ByteCount(n)),
            |l| l.max_header_bytes().0,
            Setting::HEADER_BYTES,
        ),
        (
            |l, n| l.try_with_max_headers(FieldCount(n)),
            |l| l.max_headers().0,
            Setting::HEADERS,
        ),
        (
            |l, n| l.try_with_max_field_line(ByteCount(n)),
            |l| l.max_field_line().0,
            Setting::FIELD_LINE,
        ),
        (
            |l, n| l.try_with_max_trailer_bytes(ByteCount(n)),
            |l| l.max_trailer_bytes().0,
            Setting::TRAILER_BYTES,
        ),
        (
            |l, n| l.try_with_max_trailer_fields(FieldCount(n)),
            |l| l.max_trailer_fields().0,
            Setting::TRAILER_FIELDS,
        ),
        (
            |l, n| l.try_with_max_head_bytes(ByteCount(n)),
            |l| l.max_head_bytes().0,
            Setting::HEAD_BYTES,
        ),
        (
            |l, n| l.try_with_max_chunk_line(ByteCount(n)),
            |l| l.max_chunk_line().0,
            Setting::CHUNK_LINE,
        ),
        (
            |l, n| l.try_with_max_chunk_extension_bytes(ByteCount(n)),
            |l| l.max_chunk_extension_bytes().0,
            Setting::CHUNK_EXTENSION_BYTES,
        ),
        (
            |l, n| l.try_with_max_interim_bytes(ByteCount(n)),
            |l| l.max_interim_bytes().0,
            Setting::INTERIM_BYTES,
        ),
    ];
    // The effective head budget is also capped by the separate budgets.
    let base = Limits::new()
        .try_with_max_start_line(crate::ByteCount(HARD_CAP))
        .unwrap()
        .try_with_max_header_bytes(crate::ByteCount(HARD_CAP))
        .unwrap();
    for (build, get, setting) in cases {
        let bounds = setting.bounds();
        let [min, max] = [bounds.0, bounds.1].map(|n| usize::try_from(n).unwrap());
        assert_eq!(get(&build(base, min).unwrap()), min);
        assert_eq!(get(&build(base, max).unwrap()), max);
        for supplied in min.checked_sub(1).into_iter().chain([max + 1]) {
            let refused = build(base, supplied).unwrap_err();
            assert_eq!(refused.setting(), setting);
            assert_eq!(refused.supplied(), supplied as u64);
            let text = format!(
                "{setting} must be in {}..={}, got {supplied}",
                bounds.0, bounds.1
            );
            assert_eq!(refused.to_string(), text);
        }
    }
}

#[test]
fn explicit_body_and_interim_budgets_survive_head_limit_changes() {
    let limits = Limits::new()
        .try_with_max_chunk_line(crate::ByteCount(64 * 1024))
        .unwrap()
        .try_with_max_chunk_extension_bytes(crate::ByteCount(0))
        .unwrap()
        .try_with_max_interim_bytes(crate::ByteCount(32))
        .unwrap()
        .try_with_max_start_line(crate::ByteCount(1024))
        .unwrap()
        .try_with_max_header_bytes(crate::ByteCount(4096))
        .unwrap();
    assert_eq!(limits.max_chunk_line().0, 64 * 1024);
    assert_eq!(limits.max_chunk_extension_bytes().0, 0);
    assert_eq!(limits.max_interim_bytes().0, 32);
    assert_eq!(limits.buffer_capacity(), 5120 + 64 * 1024 + 16 * 1024);
}

/// Less for a head is less for the rest. More for it is not more for the rest.
#[test]
fn the_other_budgets_go_down_with_the_head_and_not_up() {
    let rest = |l: &Limits| {
        [
            l.max_trailer_bytes().0,
            l.max_trailer_fields().0,
            l.max_chunk_line().0,
            l.max_chunk_extension_bytes().0,
            l.max_interim_bytes().0,
        ]
    };
    let head = |line, bytes, fields| {
        Limits::new()
            .try_with_max_start_line(crate::ByteCount(line))
            .and_then(|l| l.try_with_max_header_bytes(crate::ByteCount(bytes)))
            .and_then(|l| l.try_with_max_headers(crate::FieldCount(fields)))
            .unwrap()
    };
    let usual = rest(&Limits::new());
    assert_eq!(usual, [16_384, 100, 8192, 16_384, 16_384]);
    assert_eq!(rest(&head(HARD_CAP, HARD_CAP, MAX_FIELDS)), usual);
    assert_eq!(rest(&head(64, 400, 4)), [400, 4, 64, 400, 400]);
}

#[test]
fn one_budget_for_a_head_leaves_the_body_alone() {
    for bytes in [16, 1024, 1 << 20, HARD_CAP] {
        let limits = Limits::for_head(crate::ByteCount(bytes)).unwrap();
        assert_eq!(limits.max_head_bytes().0, bytes);
        assert_eq!(limits.max_interim_bytes().0, bytes);
        assert_eq!(limits.max_chunk_line().0, 8192);
        assert_eq!(limits.max_trailer_bytes().0, bytes.min(16_384));
        assert_eq!(limits.max_trailer_fields().0, 100);
        assert_eq!(limits.max_chunk_extension_bytes().0, bytes.min(16_384));
        assert_eq!(limits.max_body(), Limits::new().max_body());
        assert!(limits.max_headers().0 >= bytes / 4 || bytes / 4 > MAX_FIELDS);
    }
    // The rest of a small head is not made up for by the ceilings.
    let list = Limits::for_head(crate::ByteCount(1024))
        .unwrap()
        .field_list_size();
    assert_eq!(list, 2 * 1024 + 512 * 36 + 256);
    let refused = |bytes| {
        Limits::for_head(crate::ByteCount(bytes))
            .unwrap_err()
            .setting()
    };
    assert_eq!(Setting::HEAD_PRESET.bounds(), (16, HARD_CAP as u64));
    assert_eq!(refused(15), Setting::HEAD_PRESET);
    assert_eq!(refused(HARD_CAP + 1), Setting::HEAD_PRESET);
}

#[test]
fn what_was_too_much_has_its_setting_and_its_number() {
    let limits = Limits::new()
        .try_with_max_trailer_bytes(crate::ByteCount(9))
        .and_then(|l| l.try_with_max_trailer_fields(crate::FieldCount(3)))
        .unwrap();
    for (over, limit, max, text) in [
        (
            limits.over_trailer_bytes(),
            LimitKind::TrailerBytes,
            9,
            "trailer section exceeds the configured byte limit (max_trailer_bytes, 9)",
        ),
        (
            limits.over_trailer_fields(),
            LimitKind::TrailerFields,
            3,
            "more trailer fields than the configured limit (max_trailer_fields, 3)",
        ),
        (
            limits.over_head(),
            LimitKind::HeadBytes,
            24 * 1024,
            "message head exceeds the configured byte limit (max_head_bytes, 24576)",
        ),
    ] {
        assert_eq!((over.limit(), over.max()), (limit, max));
        assert_eq!(over.to_string(), text);
        assert!(!over.message().contains(char::is_numeric));
    }
}

#[test]
fn test_buffer_capacity_covers_a_larger_trailer_section() {
    let base = Limits::new();
    assert_eq!(base.buffer_capacity(), 64 * 1024);
    let big = base
        .try_with_max_trailer_bytes(crate::ByteCount(100 * 1024))
        .unwrap();
    assert_eq!(big.buffer_capacity(), 24 * 1024 + 100 * 1024 + 16 * 1024);
    let small = base
        .try_with_max_trailer_bytes(crate::ByteCount(10))
        .unwrap();
    assert_eq!(small.buffer_capacity(), 64 * 1024);
    let maximum = base
        .try_with_max_start_line(crate::ByteCount(HARD_CAP))
        .unwrap()
        .try_with_max_header_bytes(crate::ByteCount(HARD_CAP))
        .unwrap()
        .try_with_max_trailer_bytes(crate::ByteCount(HARD_CAP))
        .unwrap();
    assert!(maximum.buffer_capacity() <= u32::MAX as usize);
}

#[test]
fn settings_inheritance() {
    let defaults = Limits::new();
    let head = defaults
        .try_with_max_head_bytes(crate::ByteCount(64))
        .unwrap();
    assert_eq!(head.max_header_bytes().0, defaults.max_header_bytes().0);
    assert_eq!(head.max_start_line().0, defaults.max_start_line().0);
    assert_eq!(head.max_trailer_bytes().0, defaults.max_trailer_bytes().0);
    assert_eq!(
        head.max_chunk_extension_bytes().0,
        defaults.max_chunk_extension_bytes().0
    );
    assert_eq!(head.max_interim_bytes().0, defaults.max_interim_bytes().0);
    let base = head
        .try_with_max_headers(crate::FieldCount(20))
        .unwrap()
        .try_with_max_header_bytes(crate::ByteCount(64))
        .unwrap()
        .try_with_max_start_line(crate::ByteCount(48))
        .unwrap();
    for explicit in [None, Some(16), Some(96)] {
        let l = match explicit {
            None => base,
            Some(n) => base
                .try_with_max_chunk_line(crate::ByteCount(n))
                .unwrap()
                .try_with_max_trailer_bytes(crate::ByteCount(n))
                .unwrap()
                .try_with_max_trailer_fields(crate::FieldCount(n))
                .unwrap()
                .try_with_max_chunk_extension_bytes(crate::ByteCount(n))
                .unwrap()
                .try_with_max_interim_bytes(crate::ByteCount(n))
                .unwrap(),
        };
        assert_eq!(l.max_chunk_line().0, explicit.unwrap_or(48));
        assert_eq!(l.max_trailer_fields().0, explicit.unwrap_or(20));
        for value in [
            l.max_trailer_bytes().0,
            l.max_chunk_extension_bytes().0,
            l.max_interim_bytes().0,
        ] {
            assert_eq!(value, explicit.unwrap_or(64));
        }
    }
}

#[test]
fn settings_refusals() {
    let l = Limits::new()
        .try_with_max_head_bytes(crate::ByteCount(100))
        .unwrap()
        .try_with_max_start_line(crate::ByteCount(101))
        .unwrap()
        .try_with_max_header_bytes(crate::ByteCount(102))
        .unwrap()
        .try_with_max_headers(crate::FieldCount(103))
        .unwrap()
        .try_with_max_field_line(crate::ByteCount(104))
        .unwrap()
        .try_with_max_trailer_bytes(crate::ByteCount(105))
        .unwrap()
        .try_with_max_trailer_fields(crate::FieldCount(106))
        .unwrap()
        .try_with_max_chunk_line(crate::ByteCount(107))
        .unwrap()
        .try_with_max_chunk_extension_bytes(crate::ByteCount(108))
        .unwrap()
        .try_with_max_interim_bytes(crate::ByteCount(109))
        .unwrap()
        .with_max_interim(crate::InterimCount(110));
    {
        let e = l.over_head();
        assert_eq!(
            (e.limit(), e.limit().setting(), e.max()),
            (LimitKind::HeadBytes, Setting::HEAD_BYTES, 100)
        );
    }
    {
        let e = l.over_start_line();
        assert_eq!(
            (e.limit(), e.limit().setting(), e.max()),
            (LimitKind::StartLine, Setting::START_LINE, 101)
        );
    }
    {
        let e = l.over_header_bytes();
        assert_eq!(
            (e.limit(), e.limit().setting(), e.max()),
            (LimitKind::HeaderBytes, Setting::HEADER_BYTES, 102)
        );
    }
    {
        let e = l.over_headers();
        assert_eq!(
            (e.limit(), e.limit().setting(), e.max()),
            (LimitKind::Headers, Setting::HEADERS, 103)
        );
    }
    {
        let e = l.over_field_line();
        assert_eq!(
            (e.limit(), e.limit().setting(), e.max()),
            (LimitKind::FieldLine, Setting::FIELD_LINE, 104)
        );
    }
    {
        let e = l.over_trailer_bytes();
        assert_eq!(
            (e.limit(), e.limit().setting(), e.max()),
            (LimitKind::TrailerBytes, Setting::TRAILER_BYTES, 105)
        );
    }
    {
        let e = l.over_trailer_fields();
        assert_eq!(
            (e.limit(), e.limit().setting(), e.max()),
            (LimitKind::TrailerFields, Setting::TRAILER_FIELDS, 106)
        );
    }
    {
        let e = l.over_chunk_line();
        assert_eq!(
            (e.limit(), e.limit().setting(), e.max()),
            (LimitKind::ChunkLine, Setting::CHUNK_LINE, 107)
        );
    }
    {
        let e = l.over_chunk_extensions();
        assert_eq!(
            (e.limit(), e.limit().setting(), e.max()),
            (
                LimitKind::ChunkExtensionBytes,
                Setting::CHUNK_EXTENSION_BYTES,
                108
            )
        );
    }
    {
        let e = l.over_interim_bytes();
        assert_eq!(
            (e.limit(), e.limit().setting(), e.max()),
            (LimitKind::InterimBytes, Setting::INTERIM_BYTES, 109)
        );
    }
    {
        let e = l.over_interim();
        assert_eq!(
            (e.limit(), e.limit().setting(), e.max()),
            (LimitKind::Interim, Setting::INTERIM, 110)
        );
    }
}
