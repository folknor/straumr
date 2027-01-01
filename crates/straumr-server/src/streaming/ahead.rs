//! What a driver has read of the peer's input before anybody asked for it, to
//! learn whether the peer is still there. Nothing but a read tells that on
//! every stream: an end can be behind a pipelined request, and behind TLS.
use super::drive::BLOCK;

/// Input that is still ahead of the parser, as if the system held it. Every
/// read of the connection takes from this first.
#[derive(Default)]
pub(crate) struct Ahead {
    held: Vec<u8>,
    /// How much of `held` was taken.
    at: usize,
    /// There was more, and it is gone. So whatever is held is the last of it,
    /// and no request or other protocol may follow the one in progress.
    pub lost: bool,
}

impl Ahead {
    /// The most to hold.
    pub const MOST: usize = BLOCK;

    pub fn rest(&self) -> &[u8] {
        &self.held[self.at..]
    }
    /// The first `n` bytes of the rest have found their place.
    pub fn consume(&mut self, n: usize) {
        let left = self.rest().len();
        assert!(n <= left, "no more than is there");
        self.at += n;
        if n == left {
            // An idle connection keeps no buffer.
            self.clear();
        }
    }
    pub fn take(&mut self, out: &mut [u8]) -> usize {
        let n = out.len().min(self.rest().len());
        out[..n].copy_from_slice(&self.rest()[..n]);
        self.consume(n);
        n
    }
    pub fn clear(&mut self) {
        self.held = Vec::new();
        self.at = 0;
    }

    /// How much the next look may read. The peer still `owes` this many bytes
    /// of a request body, `None` if nobody can tell. Those may not get lost.
    /// Once all of them are here, what follows may, so that no amount of it
    /// hides the end of the input. Until then there is no more to find out
    /// than there is room for.
    pub fn wants(&self, owes: Option<u64>) -> usize {
        let held = self.rest().len();
        match Self::MOST - held {
            0 if owes.is_some_and(|owes| owes <= held as u64) => usize::MAX,
            room => room,
        }
    }
    /// Take what such a look has read.
    pub fn keep(&mut self, input: &[u8]) {
        let n = input.len().min(Self::MOST - self.rest().len());
        if n > 0 {
            self.held.drain(..self.at);
            self.at = 0;
            self.held.extend_from_slice(&input[..n]);
        }
        self.lost |= n < input.len();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_owed_is_never_lost() {
        const MOST: usize = Ahead::MOST;
        for (owes, more) in [
            (Some(0), usize::MAX),
            (Some(MOST as u64), usize::MAX),
            (Some(MOST as u64 + 1), 0),
            (None, 0),
        ] {
            let mut ahead = Ahead::default();
            assert_eq!(ahead.wants(owes), MOST);
            ahead.keep(&[1; MOST - 1]);
            assert_eq!(ahead.wants(owes), 1);
            ahead.keep(&[2]);
            assert_eq!(ahead.wants(owes), more, "{owes:?}");
            assert!(!ahead.lost);
        }
    }

    #[test]
    fn it_gives_back_what_it_kept_in_order() {
        let mut ahead = Ahead::default();
        ahead.keep(b"abc");
        assert_eq!(ahead.take(&mut [0; 2]), 2);
        ahead.keep(&[b'd'; Ahead::MOST]);
        assert!(ahead.lost);
        assert_eq!(ahead.rest().len(), Ahead::MOST);
        assert!(ahead.rest().starts_with(b"cd"));
        ahead.consume(Ahead::MOST);
        assert_eq!(ahead.held.capacity(), 0);
        assert!(ahead.lost, "it stays lost");
    }
}
