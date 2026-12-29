#![allow(dead_code)] // Each integration binary uses only its own settings.

use std::env::VarError;

/// A whole number from the environment. A test that would show nothing below `least`
/// refuses to run instead.
pub struct Setting {
    pub name: &'static str,
    pub least: u64,
    pub default: u64,
}

/// One seed for each test of the model at least.
pub const MODEL_SEEDS: Setting = Setting {
    name: "STRAUMR_WS_MODEL_SEEDS",
    least: 6,
    default: 3000,
};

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

impl Setting {
    pub fn parse(&self, raw: Result<String, VarError>) -> Result<u64, String> {
        let Self {
            name,
            least,
            default,
        } = self;
        let value = match raw {
            Ok(value) => value
                .parse()
                .map_err(|e| format!("{name} must be a whole number, not {value:?}: {e}"))?,
            Err(VarError::NotPresent) => *default,
            Err(error) => return Err(format!("{name}: {error}")),
        };
        if value < *least {
            return Err(format!("{name} must be at least {least}, not {value}"));
        }
        Ok(value)
    }

    pub fn read(&self) -> u64 {
        self.parse(std::env::var(self.name))
            .unwrap_or_else(|error| panic!("{error}"))
    }
}
