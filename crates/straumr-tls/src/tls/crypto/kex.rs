//! Key exchange: one curve by itself, and the shares of TLS 1.3, which can have ML-KEM too.
pub(crate) mod ecdhe;
pub(crate) mod tls13;
use alloc::vec::Vec;

/// Every key share passes here on its way into a message, before that is hashed or signed,
/// so that a test can have a peer send a bad one that is otherwise in order.
pub(crate) fn outgoing(share: Vec<u8>) -> Vec<u8> {
    #[cfg(test)]
    let share = forged::outgoing(share);
    share
}

#[cfg(test)]
pub(crate) mod forged {
    use alloc::{boxed::Box, vec::Vec};
    use core::cell::RefCell;

    type Forge = Box<dyn Fn(&mut Vec<u8>)>;
    std::thread_local! {
        /// What to do to a share, and how many there were.
        static FORGE: RefCell<Option<(Forge, usize)>> = const { RefCell::new(None) };
    }

    pub(super) fn outgoing(mut share: Vec<u8>) -> Vec<u8> {
        FORGE.with_borrow_mut(|forge| {
            if let Some((forge, count)) = forge {
                forge(&mut share);
                *count += 1;
            }
        });
        share
    }

    /// Runs `sender` with every share it sends changed, and says how many it sent.
    pub(crate) fn sending<T>(
        forge: impl Fn(&mut Vec<u8>) + 'static,
        sender: impl FnOnce() -> T,
    ) -> (T, usize) {
        /// Also when the sender panics.
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                FORGE.set(None);
            }
        }
        let _reset = Reset;
        assert!(FORGE.replace(Some((Box::new(forge), 0))).is_none());
        let done = sender();
        (done, FORGE.take().unwrap().1)
    }
}
