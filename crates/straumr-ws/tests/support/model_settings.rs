use super::test_env::Setting;

/// One seed for each test of the model at least.
pub const MODEL_SEEDS: Setting = Setting {
    name: "STRAUMR_WS_MODEL_SEEDS",
    least: 6,
    default: 3000,
};
