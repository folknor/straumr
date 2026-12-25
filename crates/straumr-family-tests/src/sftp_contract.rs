//! What the peer of the SFTP process tests and the tests have to agree on.
use std::time::Duration;

#[derive(Clone, Copy, Debug)]
pub enum Role {
    Fail,
    Flood,
    Chatty,
    Bequeath,
    Late,
    Babble,
    Silent,
    Parent,
    Heir,
}

impl Role {
    pub fn argument(self) -> String {
        format!("{self:?}")
    }

    pub fn parse(name: &str) -> Self {
        [
            Self::Fail,
            Self::Flood,
            Self::Chatty,
            Self::Bequeath,
            Self::Late,
            Self::Babble,
            Self::Silent,
            Self::Parent,
            Self::Heir,
        ]
        .into_iter()
        .find(|role| role.argument() == name)
        .expect("unknown peer role")
    }
}

/// Whatever goes wrong in the test, nothing started by the peer outlives this.
pub const LIFE: Duration = Duration::from_secs(20);
/// How long the heir waits before it looks. A session that was given up is let go of
/// by then, however long it pauses between two looks at its process.
pub const HEIR_PAUSE: Duration = Duration::from_millis(500);
pub const GO: &str = "go";
pub const VERDICT: &str = "verdict";
pub const FAILURE: &str = "went wrong";
pub const LATE: &str = "late";
pub const FINAL: &str = "final";
pub const STILL_HERE: &str = "still here";
pub const EXIT: u8 = 7;
pub const CHUNKS: usize = 500;
pub const WIDTH: usize = 1000;
pub const VERSION: &[u8] = &[0, 0, 0, 5, 2, 0, 0, 0, 3];
