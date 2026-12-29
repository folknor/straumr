use super::test_env::Setting;

/// With fewer pairs the noise that the soak allows is no longer small beside their heap.
pub const SOAK_PAIRS: Setting = Setting {
    name: "STRAUMR_WS_SOAK_PAIRS",
    least: 1000,
    default: 1000,
};

pub const SOAK_ROUNDS: Setting = Setting {
    name: "STRAUMR_WS_SOAK_ROUNDS",
    least: 500,
    default: 1000,
};
