use std::env::VarError;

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
