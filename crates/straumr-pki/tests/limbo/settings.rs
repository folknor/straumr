use std::{path::PathBuf, sync::OnceLock};
use straumr_test_base::required_path;
pub fn limbo_json() -> PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| required_path("STRAUMR_LIMBO_JSON"))
        .clone()
}
