/// A DNS label match. Callers normalize names according to their own syntax.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HostPattern {
    Exact(String),
    Domain { name: String, apex: bool },
}

impl HostPattern {
    pub(crate) fn matches(&self, host: &str) -> bool {
        match self {
            Self::Exact(name) => host == name,
            Self::Domain { name, apex } => {
                (*apex && host == name)
                    || host
                        .strip_suffix(name.as_str())
                        .is_some_and(|prefix| prefix.len() > 1 && prefix.ends_with('.'))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apex_policy_and_label_boundary() {
        for apex in [false, true] {
            let pattern = HostPattern::Domain {
                name: "example.test".into(),
                apex,
            };
            assert_eq!(pattern.matches("example.test"), apex);
            assert!(pattern.matches("sub.example.test"));
            assert!(!pattern.matches("notexample.test"));
        }
    }
}
