//! The programs that Unix systems keep their settings behind: what each is asked, what it runs
//! in, and how its answer is read.
pub(crate) use environment::HelperEnvironment;

mod environment;
// The Windows test build needs it only for the WPAD tests.
#[cfg(any(
    all(unix, any(test, not(target_os = "macos"))),
    all(feature = "pac", any(test, not(any(windows, target_os = "macos"))))
))]
pub(crate) mod process;
#[cfg(any(
    test,
    all(unix, not(target_os = "macos")),
    all(feature = "pac", not(any(windows, target_os = "macos")))
))]
pub(crate) mod query;
