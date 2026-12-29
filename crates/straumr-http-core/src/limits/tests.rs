use super::*;

#[test]
fn a_field_list_has_room_for_whatever_the_limits_allow() {
    let limits = Limits::new();
    // As many cookies as fields, and as many others.
    let head = 24 * 1024 + 100 * (36 + 28);
    assert_eq!(limits.field_list_size(), head + 8 * 1024 + 256);
    let trailers = limits.try_with_max_trailer_bytes(1 << 20).unwrap();
    assert_eq!(trailers.field_list_size(), (1 << 20) + 100 * 28);
    // Many fields of nothing are no reason for a large list.
    let few = limits
        .try_with_max_headers(MAX_FIELDS)
        .and_then(|l| l.try_with_max_header_bytes(400))
        .and_then(|l| l.try_with_max_head_bytes(400))
        .unwrap();
    assert_eq!(few.field_list_size(), 400 + 200 * 36 + 400 + 256);
    // Only one line may be all cookies. The rest is for other fields.
    let short = few.try_with_max_field_line(100).unwrap();
    let worst = 50 * 36 + 60 * 28;
    assert_eq!(short.field_list_size(), 400 + worst + 100 + 256);
    let most = limits
        .try_with_max_start_line(HARD_CAP)
        .and_then(|l| l.try_with_max_header_bytes(HARD_CAP))
        .and_then(|l| l.try_with_max_field_line(HARD_CAP))
        .and_then(|l| l.try_with_max_headers(MAX_FIELDS))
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
            Limits::try_with_max_start_line,
            Limits::max_start_line,
            Setting::StartLine,
        ),
        (
            Limits::try_with_max_header_bytes,
            Limits::max_header_bytes,
            Setting::HeaderBytes,
        ),
        (
            Limits::try_with_max_headers,
            Limits::max_headers,
            Setting::Headers,
        ),
        (
            Limits::try_with_max_field_line,
            Limits::max_field_line,
            Setting::FieldLine,
        ),
        (
            Limits::try_with_max_trailer_bytes,
            Limits::max_trailer_bytes,
            Setting::TrailerBytes,
        ),
        (
            Limits::try_with_max_trailer_fields,
            Limits::max_trailer_fields,
            Setting::TrailerFields,
        ),
        (
            Limits::try_with_max_head_bytes,
            Limits::max_head_bytes,
            Setting::HeadBytes,
        ),
        (
            Limits::try_with_max_chunk_line,
            Limits::max_chunk_line,
            Setting::ChunkLine,
        ),
        (
            Limits::try_with_max_chunk_extension_bytes,
            Limits::max_chunk_extension_bytes,
            Setting::ChunkExtensionBytes,
        ),
        (
            Limits::try_with_max_interim_bytes,
            Limits::max_interim_bytes,
            Setting::InterimBytes,
        ),
    ];
    // The effective head budget is also capped by the separate budgets.
    let base = Limits::new()
        .try_with_max_start_line(HARD_CAP)
        .unwrap()
        .try_with_max_header_bytes(HARD_CAP)
        .unwrap();
    for (build, get, setting) in cases {
        let bounds = setting.bounds();
        let [min, max] = [bounds.0, bounds.1].map(|n| usize::try_from(n).unwrap());
        assert_eq!(get(&build(base, min).unwrap()), min);
        assert_eq!(get(&build(base, max).unwrap()), max);
        for supplied in min.checked_sub(1).into_iter().chain([max + 1]) {
            assert_eq!(
                build(base, supplied),
                Err(InvalidLimit {
                    setting,
                    supplied: supplied as u64,
                    min: bounds.0,
                    max: bounds.1
                })
            );
        }
    }
    for depth in [0, MAX_PIPELINE_DEPTH + 1] {
        assert!(base.try_with_pipeline_depth(depth).is_err());
    }
    assert_eq!(
        base.try_with_pipeline_depth(MAX_PIPELINE_DEPTH)
            .unwrap()
            .pipeline_depth(),
        MAX_PIPELINE_DEPTH
    );
}

#[test]
fn explicit_body_and_interim_budgets_survive_head_limit_changes() {
    let limits = Limits::new()
        .try_with_max_chunk_line(64 * 1024)
        .unwrap()
        .try_with_max_chunk_extension_bytes(0)
        .unwrap()
        .try_with_max_interim_bytes(32)
        .unwrap()
        .try_with_max_start_line(1024)
        .unwrap()
        .try_with_max_header_bytes(4096)
        .unwrap();
    assert_eq!(limits.max_chunk_line(), 64 * 1024);
    assert_eq!(limits.max_chunk_extension_bytes(), 0);
    assert_eq!(limits.max_interim_bytes(), 32);
    assert_eq!(limits.buffer_capacity(), 5120 + 64 * 1024 + 16 * 1024);
}

/// Less for a head is less for the rest. More for it is not more for the rest.
#[test]
fn the_other_budgets_go_down_with_the_head_and_not_up() {
    let rest = |l: &Limits| {
        [
            l.max_trailer_bytes(),
            l.max_trailer_fields(),
            l.max_chunk_line(),
            l.max_chunk_extension_bytes(),
            l.max_interim_bytes(),
        ]
    };
    let head = |line, bytes, fields| {
        Limits::new()
            .try_with_max_start_line(line)
            .and_then(|l| l.try_with_max_header_bytes(bytes))
            .and_then(|l| l.try_with_max_headers(fields))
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
        let limits = Limits::for_head(bytes).unwrap();
        assert_eq!(limits.max_head_bytes(), bytes);
        assert_eq!(limits.max_interim_bytes(), bytes);
        assert_eq!(limits.max_chunk_line(), 8192);
        assert_eq!(limits.max_trailer_bytes(), bytes.min(16_384));
        assert_eq!(limits.max_trailer_fields(), 100);
        assert_eq!(limits.max_chunk_extension_bytes(), bytes.min(16_384));
        assert_eq!(limits.max_body(), Limits::new().max_body());
        assert!(limits.max_headers() >= bytes / 4 || bytes / 4 > MAX_FIELDS);
    }
    // The rest of a small head is not made up for by the ceilings.
    let list = Limits::for_head(1024).unwrap().field_list_size();
    assert_eq!(list, 2 * 1024 + 512 * 36 + 256);
    let refused = |bytes| Limits::for_head(bytes).unwrap_err().setting;
    assert_eq!(Setting::HeadPreset.bounds(), (16, HARD_CAP as u64));
    assert_eq!(refused(15), Setting::HeadPreset);
    assert_eq!(refused(HARD_CAP + 1), Setting::HeadPreset);
}

#[test]
fn what_was_too_much_has_its_setting_and_its_number() {
    let limits = Limits::new()
        .try_with_max_trailer_bytes(9)
        .and_then(|l| l.try_with_max_trailer_fields(3))
        .unwrap();
    for (error, limit, max, text) in [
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
        let PeerError::OverLimit(over) = error else {
            panic!("{error:?}")
        };
        assert_eq!((over.limit(), over.max()), (limit, max));
        assert_eq!(error.to_string(), text);
        assert!(!error.message().contains(char::is_numeric));
    }
}

#[test]
fn test_buffer_capacity_covers_a_larger_trailer_section() {
    let base = Limits::new();
    assert_eq!(base.buffer_capacity(), 64 * 1024);
    let big = base.try_with_max_trailer_bytes(100 * 1024).unwrap();
    assert_eq!(big.buffer_capacity(), 24 * 1024 + 100 * 1024 + 16 * 1024);
    let small = base.try_with_max_trailer_bytes(10).unwrap();
    assert_eq!(small.buffer_capacity(), 64 * 1024);
    let maximum = base
        .try_with_max_start_line(HARD_CAP)
        .unwrap()
        .try_with_max_header_bytes(HARD_CAP)
        .unwrap()
        .try_with_max_trailer_bytes(HARD_CAP)
        .unwrap();
    assert!(maximum.buffer_capacity() <= u32::MAX as usize);
}

#[test]
fn settings_inheritance() {
    let defaults = Limits::new();
    let head = defaults.try_with_max_head_bytes(64).unwrap();
    assert_eq!(head.max_header_bytes(), defaults.max_header_bytes());
    assert_eq!(head.max_start_line(), defaults.max_start_line());
    assert_eq!(head.max_trailer_bytes(), defaults.max_trailer_bytes());
    assert_eq!(
        head.max_chunk_extension_bytes(),
        defaults.max_chunk_extension_bytes()
    );
    assert_eq!(head.max_interim_bytes(), defaults.max_interim_bytes());
    let base = head
        .try_with_max_headers(20)
        .unwrap()
        .try_with_max_header_bytes(64)
        .unwrap()
        .try_with_max_start_line(48)
        .unwrap();
    for explicit in [None, Some(16), Some(96)] {
        let l = match explicit {
            None => base,
            Some(n) => base
                .try_with_max_chunk_line(n)
                .unwrap()
                .try_with_max_trailer_bytes(n)
                .unwrap()
                .try_with_max_trailer_fields(n)
                .unwrap()
                .try_with_max_chunk_extension_bytes(n)
                .unwrap()
                .try_with_max_interim_bytes(n)
                .unwrap(),
        };
        assert_eq!(l.max_chunk_line(), explicit.unwrap_or(48));
        assert_eq!(l.max_trailer_fields(), explicit.unwrap_or(20));
        for value in [
            l.max_trailer_bytes(),
            l.max_chunk_extension_bytes(),
            l.max_interim_bytes(),
        ] {
            assert_eq!(value, explicit.unwrap_or(64));
        }
    }
}

#[test]
fn settings_refusals() {
    let l = Limits::new()
        .try_with_max_head_bytes(100)
        .unwrap()
        .try_with_max_start_line(101)
        .unwrap()
        .try_with_max_header_bytes(102)
        .unwrap()
        .try_with_max_headers(103)
        .unwrap()
        .try_with_max_field_line(104)
        .unwrap()
        .try_with_max_trailer_bytes(105)
        .unwrap()
        .try_with_max_trailer_fields(106)
        .unwrap()
        .try_with_max_chunk_line(107)
        .unwrap()
        .try_with_max_chunk_extension_bytes(108)
        .unwrap()
        .try_with_max_interim_bytes(109)
        .unwrap()
        .with_max_interim(110);
    {
        let PeerError::OverLimit(e) = l.over_head() else {
            panic!()
        };
        assert_eq!(
            (e.limit(), e.limit().setting(), e.max()),
            (LimitKind::HeadBytes, Setting::HeadBytes, 100)
        );
    }
    {
        let PeerError::OverLimit(e) = l.over_start_line() else {
            panic!()
        };
        assert_eq!(
            (e.limit(), e.limit().setting(), e.max()),
            (LimitKind::StartLine, Setting::StartLine, 101)
        );
    }
    {
        let PeerError::OverLimit(e) = l.over_header_bytes() else {
            panic!()
        };
        assert_eq!(
            (e.limit(), e.limit().setting(), e.max()),
            (LimitKind::HeaderBytes, Setting::HeaderBytes, 102)
        );
    }
    {
        let PeerError::OverLimit(e) = l.over_headers() else {
            panic!()
        };
        assert_eq!(
            (e.limit(), e.limit().setting(), e.max()),
            (LimitKind::Headers, Setting::Headers, 103)
        );
    }
    {
        let PeerError::OverLimit(e) = l.over_field_line() else {
            panic!()
        };
        assert_eq!(
            (e.limit(), e.limit().setting(), e.max()),
            (LimitKind::FieldLine, Setting::FieldLine, 104)
        );
    }
    {
        let PeerError::OverLimit(e) = l.over_trailer_bytes() else {
            panic!()
        };
        assert_eq!(
            (e.limit(), e.limit().setting(), e.max()),
            (LimitKind::TrailerBytes, Setting::TrailerBytes, 105)
        );
    }
    {
        let PeerError::OverLimit(e) = l.over_trailer_fields() else {
            panic!()
        };
        assert_eq!(
            (e.limit(), e.limit().setting(), e.max()),
            (LimitKind::TrailerFields, Setting::TrailerFields, 106)
        );
    }
    {
        let PeerError::OverLimit(e) = l.over_chunk_line() else {
            panic!()
        };
        assert_eq!(
            (e.limit(), e.limit().setting(), e.max()),
            (LimitKind::ChunkLine, Setting::ChunkLine, 107)
        );
    }
    {
        let PeerError::OverLimit(e) = l.over_chunk_extensions() else {
            panic!()
        };
        assert_eq!(
            (e.limit(), e.limit().setting(), e.max()),
            (
                LimitKind::ChunkExtensionBytes,
                Setting::ChunkExtensionBytes,
                108
            )
        );
    }
    #[cfg(feature = "client")]
    {
        let PeerError::OverLimit(e) = l.over_interim_bytes() else {
            panic!()
        };
        assert_eq!(
            (e.limit(), e.limit().setting(), e.max()),
            (LimitKind::InterimBytes, Setting::InterimBytes, 109)
        );
    }
    #[cfg(feature = "client")]
    {
        let PeerError::OverLimit(e) = l.over_interim() else {
            panic!()
        };
        assert_eq!(
            (e.limit(), e.limit().setting(), e.max()),
            (LimitKind::Interim, Setting::Interim, 110)
        );
    }
}
