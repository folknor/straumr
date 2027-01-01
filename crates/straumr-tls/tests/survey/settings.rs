use std::{path::PathBuf, sync::OnceLock};
use straumr_test_base::required_path;
pub fn survey_hosts() -> PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| required_path("STRAUMR_SURVEY_HOSTS"))
        .clone()
}

pub fn survey_groups() -> Option<String> {
    static GROUPS: OnceLock<Option<String>> = OnceLock::new();
    GROUPS
        .get_or_init(|| match std::env::var("STRAUMR_SURVEY_GROUPS") {
            Ok(names) => {
                assert!(
                    names.split(',').all(|name| !name.trim().is_empty()),
                    "empty survey group"
                );
                Some(names)
            }
            Err(std::env::VarError::NotPresent) => None,
            Err(error) => panic!("STRAUMR_SURVEY_GROUPS: {error}"),
        })
        .clone()
}
