//! What replies have said of the credentials so far.

/// What one complete HTTP reply says about the credentials on the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginVerdict {
    Accepted,
    Refused,
    /// Digest has called one nonce too many stale. The credentials are not sent any
    /// more, unless one that is under way still succeeds.
    Exhausted,
    Unknown,
}

/// The last verdict of a handshake, and whether it was told since.
pub(crate) struct LastVerdict {
    verdict: LoginVerdict,
    fresh: bool,
}
impl LastVerdict {
    pub fn none() -> Self {
        Self {
            verdict: LoginVerdict::Unknown,
            fresh: false,
        }
    }
    /// A reply that says nothing changes nothing.
    pub fn is(&mut self, verdict: LoginVerdict) {
        if verdict != LoginVerdict::Unknown {
            self.verdict = verdict;
            self.fresh = true;
        }
    }
    pub fn verdict(&self) -> LoginVerdict {
        self.verdict
    }
    pub fn take(&mut self) -> Option<LoginVerdict> {
        std::mem::take(&mut self.fresh).then_some(self.verdict)
    }
}
