use super::*;

#[test]
fn buffer_limits_leave_frame_room() {
    assert_eq!(
        buffer_limit(i32::MAX as u64),
        i32::MAX as u64 - 16_777_215 - 9
    );
    assert_eq!(buffer_limit(i64::MAX as u64), u32::MAX as u64);
}

#[test]
fn derived_header_list_limits_round_trip() {
    for limits in [
        Limits::new(),
        Limits::new()
            .try_with_max_trailer_bytes(crate::ByteCount(crate::tuning::HARD_CAP))
            .unwrap(),
        Limits::ceilings(),
    ] {
        let cfg = ServerConfig::new().message_limits(limits);
        let size = cfg.get_max_header_list_size();
        assert_eq!(
            cfg.try_max_header_list_size(size)
                .unwrap()
                .get_max_header_list_size(),
            size
        );
    }
}

#[test]
fn server_message_limits_preserve_the_client_interim_cap() {
    let limits = Limits::new().with_max_interim(crate::InterimCount(7));
    let config = ClientConfig::new().max_interim(1).message_limits(limits);
    assert_eq!(config.get_max_interim(), 1);
    assert_eq!(config.get_message_limits(), limits);
}

#[test]
fn documented_config_defaults() {
    let config = ServerConfig::new();
    assert_eq!(config.get_max_concurrent_streams(), 100);
    assert_eq!(config.stream_window.value(), 256 * 1024);
    assert_eq!(config.connection_window.value(), 1024 * 1024);
    assert_eq!(config.max_frame_size.value(), 16_384);
    assert_eq!(config.header_table_size.value(), 4096);
    assert_eq!(config.get_message_limits(), Limits::new());
    assert_eq!(config.get_max_header_list_size(), 39_424);
    assert_eq!(
        ClientConfig::new().get_max_interim(),
        crate::Limits::new().max_interim().0
    );
    assert_eq!(config.get_max_header_block(), 64 * 1024);
    assert_eq!(config.get_max_continuations(), 36);
    for size in [42, 16384, 65536, 100_000, 262144, 1 << 24] {
        let limits = config.try_max_header_list_size(size).unwrap();
        let block = limits.get_max_header_list_size().max(65536);
        assert_eq!(limits.get_max_header_block(), block);
        assert_eq!(limits.get_max_continuations(), 32 + block / 16384);
        let explicit = config
            .try_max_header_block(1)
            .unwrap()
            .max_continuations(0)
            .try_max_header_list_size(size)
            .unwrap();
        assert_eq!(explicit.get_max_header_block(), 1);
        assert_eq!(explicit.get_max_continuations(), 0);
    }
    assert_eq!(config.encoder_table_size.value(), 4096);
    assert_eq!(config.max_output, 256 * 1024);
    assert!(!config.auto_release);
    assert!(!config.get_connect_protocol());
    assert_eq!(config.reset_rate, 4);
    assert_eq!(config.control_rate, 10);
    for streams in [1, 100, 150] {
        let adjusted = config.try_max_concurrent_streams(streams).unwrap();
        assert_eq!(adjusted.reset_burst(), (2 * streams).max(200));
        assert_eq!(adjusted.control_burst(), (10 * streams).max(1000));
        assert_eq!(adjusted.unread_limit(), (10 * streams).max(1000));
    }
}

/// Nothing is made to fit: a value is taken as it is, or refused with the range.
#[test]
fn a_setting_is_taken_or_refused_and_never_changed() {
    type Set = fn(Config, u32) -> Result<Config, InvalidLimit>;
    type Get = fn(&Config) -> u32;
    let cases: [(Set, Get, Setting, u32, u32); 10] = [
        (
            Config::try_max_concurrent_streams,
            Config::get_max_concurrent_streams,
            Setting::CONCURRENT_STREAMS,
            1,
            u32::MAX,
        ),
        (
            Config::try_stream_window,
            Config::get_stream_window,
            Setting::STREAM_WINDOW,
            frame::INITIAL_WINDOW_SIZE,
            MAX_WINDOW,
        ),
        (
            Config::try_connection_window,
            Config::get_connection_window,
            Setting::CONNECTION_WINDOW,
            frame::INITIAL_WINDOW_SIZE,
            MAX_WINDOW,
        ),
        (
            Config::try_max_frame_size,
            Config::get_max_frame_size,
            Setting::FRAME_SIZE,
            16_384,
            (1 << 24) - 1,
        ),
        (
            Config::try_header_table_size,
            Config::get_header_table_size,
            Setting::HEADER_TABLE_SIZE,
            0,
            268_435_486,
        ),
        (
            Config::try_encoder_table_size,
            Config::get_encoder_table_size,
            Setting::ENCODER_TABLE_SIZE,
            0,
            268_435_486,
        ),
        (
            Config::try_max_header_list_size,
            Config::get_max_header_list_size,
            Setting::HEADER_LIST_SIZE,
            u32::try_from(HeaderField::new(b":status", b"200").size()).unwrap(),
            54_526_208,
        ),
        (
            Config::try_max_header_block,
            Config::get_max_header_block,
            Setting::HEADER_BLOCK,
            1,
            if usize::BITS == 32 {
                2_147_483_647 - 16_777_215 - 9
            } else {
                u32::MAX
            },
        ),
        (
            Config::try_max_unread_answers,
            Config::get_max_unread_answers,
            Setting::UNREAD_ANSWERS,
            1,
            u32::MAX,
        ),
        (
            Config::try_max_output,
            Config::get_max_output,
            Setting::OUTPUT,
            10,
            if usize::BITS == 32 {
                2_147_483_647 - 16_777_215 - 9
            } else {
                u32::MAX
            },
        ),
    ];
    for (set, get, setting, min, max) in cases {
        for n in [min, max] {
            assert_eq!(get(&set(ServerConfig::new(), n).unwrap()), n, "{setting}");
        }
        let outside = [min.checked_sub(1), max.checked_add(1)];
        for supplied in outside.into_iter().flatten() {
            let error = set(ServerConfig::new(), supplied).unwrap_err();
            let (min, max) = (u64::from(min), u64::from(max));
            assert_eq!(error.setting(), setting);
            assert_eq!(error.setting().bounds(), (min, max));
            assert_eq!(error.supplied(), u64::from(supplied));
        }
    }
}
