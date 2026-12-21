//! The drivers' last look for the peer's Close after the engine deadline.

/// What one read counts for at least, whatever it brought, so that a stream
/// that gives a byte at a time, or none, ends the search as well.
const SEARCH_READ: usize = 1024;

/// Input is still read, for a Close only, until there is none or the search
/// has cost its allowance. A late caller can find an answer given in time,
/// and a peer that floods cannot keep the connection.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Ending {
    left: usize,
}

impl Ending {
    pub(crate) const fn new(allowance: usize) -> Self {
        Self { left: allowance }
    }

    /// Accounts for one read of `n` bytes after the deadline.
    pub(crate) fn searched(&mut self, n: usize) {
        self.left = self.left.saturating_sub(n.max(SEARCH_READ));
    }

    /// The maximum size of the next read.
    pub(crate) const fn remaining(&self) -> usize {
        self.left
    }

    /// Whether the search is over.
    pub(crate) const fn exhausted(&self) -> bool {
        self.left == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ending_search_is_bounded_in_bytes_and_reads() {
        for (n, reads) in [(0, 1024), (1, 1024), (64 * 1024, 16)] {
            let mut e = Ending::new(1024 * 1024);
            for _ in 0..reads {
                assert!(!e.exhausted());
                e.searched(n);
            }
            assert!(e.exhausted());
        }
    }
}
