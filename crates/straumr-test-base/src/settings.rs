use std::env::VarError;
use std::{path::PathBuf, sync::OnceLock};

/// A whole number from the environment. A test that would show nothing below `least`
/// refuses to run instead.
pub struct Setting {
    pub name: &'static str,
    pub least: u64,
    pub default: u64,
}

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

fn selected_path(name: &str, value: std::ffi::OsString) -> PathBuf {
    assert!(
        !value.is_empty(),
        "empty {name}, see docs/test-environment.md"
    );
    std::path::absolute(value).unwrap_or_else(|error| panic!("resolving {name}: {error}"))
}

pub fn required_path(name: &str) -> PathBuf {
    let path = std::env::var_os(name)
        .unwrap_or_else(|| panic!("set {name}, see docs/test-environment.md"));
    selected_path(name, path)
}

pub fn fixtures(manifest_dir: &str) -> PathBuf {
    static ROOT: OnceLock<Option<PathBuf>> = OnceLock::new();
    const NAME: &str = "STRAUMR_TEST_ROOT";
    ROOT.get_or_init(|| std::env::var_os(NAME).map(|root| selected_path(NAME, root)))
        .clone()
        .unwrap_or_else(|| PathBuf::from(manifest_dir))
}

#[test]
fn selected_paths_are_absolute_and_nonempty() {
    assert!(selected_path("fixture", "relative".into()).is_absolute());
    assert!(std::panic::catch_unwind(|| selected_path("fixture", "".into())).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt as _;
        let raw = std::ffi::OsString::from_vec(vec![0xff]);
        assert!(selected_path("fixture", raw.clone()).ends_with(raw));
    }
}
