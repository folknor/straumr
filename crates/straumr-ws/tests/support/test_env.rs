#![allow(dead_code)] // Each integration binary uses only its own settings.

fn number<T: std::str::FromStr>(name: &str, default: T) -> T {
    match std::env::var(name) {
        Ok(value) => value
            .parse()
            .unwrap_or_else(|_| panic!("{name} must be a nonnegative integer")),
        Err(std::env::VarError::NotPresent) => default,
        Err(error) => panic!("invalid {name}: {error}"),
    }
}

pub fn model_seeds() -> u64 {
    number("STRAUMR_WS_MODEL_SEEDS", 3000)
}

pub fn soak_pairs() -> usize {
    number("STRAUMR_WS_SOAK_PAIRS", 10_000)
}

pub fn soak_seconds() -> u64 {
    number("STRAUMR_WS_SOAK_SECS", 60)
}
