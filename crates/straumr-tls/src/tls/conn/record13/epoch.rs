//! Which keys protect the two directions, and what goes with them.
//!
//! The directions change their keys at different times, but not in any order: only five
//! combinations exist, and [`Epoch`] has no other. It is private to this file, so nobody else can
//! make one or go from one to another but by the transitions of [`Protection`]. Each of them checks
//! where it comes from and who does it, and one that is out of turn changes nothing.

use crate::tls::codec::{KeyUpdate, RECORD_HEADER_LEN};
use crate::tls::conn::records::KeyUpdates;
use crate::tls::crypto::{Opener, RecordCrypter, RecordNumber, Sealer, TrafficSecret};
use crate::tls::limits::{
    KEY_UPDATE_SOFT_LIMIT, MAX_CONSECUTIVE_KEY_UPDATES, MAX_SENT_KEY_UPDATES,
};
use crate::tls::{
    Error, InternalFault, ProtocolVersion, RecordRule, RecordSizeLimit, Role, TlsLimit,
};
use alloc::boxed::Box;

/// What is in use. Whatever has a key in it is in a box, and stays there when the epoch changes, so
/// that handing it on leaves no copy behind.
enum Epoch {
    /// Both directions are in the clear. What a server hears before the first hello, a
    /// `change_cipher_spec` among it, is refused by the opening (`Opening`), so the middlebox
    /// window is open from the start here.
    ///
    /// `skip` is armed by a server whose client offered early data, which is always declined: its
    /// records are discarded within the budget (RFC 8446 §4.2.10). After a
    /// HelloRetryRequest the window ends with the first byte of the second
    /// ClientHello, which the client sends when its early data is out.
    /// Otherwise what is left of the budget goes on into the handshake epoch.
    Plain { skip: Option<usize> },
    /// The ServerHello gave both directions their handshake keys.
    Handshake {
        read: Box<HandshakeRead>,
        write: Box<RecordCrypter<Sealer>>,
    },
    /// A server whose flight is out. The peer's Finished is due, and until then this side may
    /// send alerts, but neither application data nor a `KeyUpdate`.
    ServerFlown {
        read: Box<HandshakeRead>,
        write: Box<ApplicationKey<Sealer>>,
    },
    /// A client that verified the server's Finished and still owes its own flight, for which a
    /// signature can be missing. The server goes on meanwhile, and can ask for a `KeyUpdate`.
    ClientOwes {
        read: ApplicationRead,
        write: Box<RecordCrypter<Sealer>>,
        replies: Replies,
    },
    Application {
        read: ApplicationRead,
        write: ApplicationWrite,
    },
}

/// The peer's handshake traffic key. Application data is refused under it: the
/// peer is not authenticated. Its verified Finished ends this.
struct HandshakeRead {
    crypter: RecordCrypter<Opener>,
    skip: Option<usize>,
    inbound_limit: Option<RecordSizeLimit>,
    /// The client learns the limit only inside EncryptedExtensions.
    /// Cover every record used to reassemble it, including padding.
    largest: usize,
}

/// An application traffic secret and the key of the generation that it is at.
struct ApplicationKey<D> {
    secret: Box<TrafficSecret>,
    crypter: RecordCrypter<D>,
}

impl<D> ApplicationKey<D> {
    fn new(secret: Box<TrafficSecret>) -> Box<Self> {
        Box::new(Self {
            crypter: RecordCrypter::new(&secret),
            secret,
        })
    }

    /// The next generation (RFC 8446 §7.2).
    fn step(&mut self) {
        *self.secret = self.secret.next();
        self.crypter = RecordCrypter::new(&self.secret);
    }
}

/// The peer's application traffic key, stepped by each `KeyUpdate`. The
/// peer uses it right behind its Finished, wherever our own flight is.
struct ApplicationRead {
    key: Box<ApplicationKey<Opener>>,
    /// The `record_size_limit` we advertised and the peer
    /// acknowledged: the largest `TLSInnerPlaintext` (content + type byte +
    /// padding) a record may carry. It survives `KeyUpdate`.
    inbound_limit: Option<RecordSizeLimit>,
    /// Length of the current run of back-to-back `KeyUpdate`s from the
    /// peer (see `MAX_CONSECUTIVE_KEY_UPDATES`). Any other record
    /// under the key an update retires begins it again.
    consecutive: u32,
    /// How many `KeyUpdate`s the peer sent.
    received: u64,
}

/// Our application traffic key, with the right to send data and `KeyUpdate`s.
pub(super) struct ApplicationWrite {
    key: Box<ApplicationKey<Sealer>>,
    /// How many `KeyUpdate`s we sent.
    sent: u64,
    /// We asked the peer for an update and have received none since. We may not
    /// ask again before (RFC 9846 §4.7.3).
    asked: bool,
    replies: Replies,
}

/// The answer to the peer's `KeyUpdate(update_requested)`.
#[derive(Clone, Copy, Default)]
struct Replies {
    /// RFC 9846 §4.7.3: we owe the peer a `KeyUpdate` of our own "prior to sending [our] next
    /// Application Data record", one however many requests arrived. It goes out
    /// at the end of the processing drain, at a client not before its own
    /// Finished, or, while `held`, only right before our next
    /// application record. So whoever is silent answers once. With an answer for each request a
    /// peer could make us queue output without bound while it never reads, and our updates,
    /// with nothing between them, would look like a flood to it. Cleared, and
    /// never set again, once our `close_notify` is queued: a closed write side
    /// sends nothing more.
    owed: bool,
    /// No reply goes out before our next application record, since we have
    /// answered already since the last one, or since our own Finished had to wait
    /// for a signature: see [`ConnectionCore::hold_replies`](super::ConnectionCore::hold_replies).
    held: bool,
}

/// The keys of a connection, and the role that decides which of them come next.
pub(super) struct Protection {
    role: Role,
    epoch: Epoch,
}

fn out_of_turn() -> Error {
    Error::Internal(InternalFault::RecordEpoch)
}

/// The transitions.
impl Protection {
    pub(super) fn new(role: Role) -> Self {
        Self {
            role,
            epoch: Epoch::Plain { skip: None },
        }
    }

    /// Both handshake traffic keys, from the ServerHello on. What is left of the budget for early
    /// data goes along.
    pub(super) fn enter_handshake(
        &mut self,
        read: &TrafficSecret,
        write: &TrafficSecret,
        inbound_limit: Option<RecordSizeLimit>,
    ) -> Result<(), Error> {
        let Epoch::Plain { skip } = self.epoch else {
            return Err(out_of_turn());
        };
        self.epoch = Epoch::Handshake {
            read: Box::new(HandshakeRead {
                crypter: RecordCrypter::new(read),
                skip,
                inbound_limit,
                largest: 0,
            }),
            write: Box::new(RecordCrypter::new(write)),
        };
        Ok(())
    }

    /// The Finished of a server is queued: what follows goes out under `secret`.
    pub(super) fn finish_server_flight(&mut self, secret: Box<TrafficSecret>) -> Result<(), Error> {
        let key = ApplicationKey::new(secret);
        match core::mem::replace(&mut self.epoch, Epoch::Plain { skip: None }) {
            Epoch::Handshake { read, write: _ } if self.role == Role::Server => {
                self.epoch = Epoch::ServerFlown { read, write: key };
                Ok(())
            }
            other => self.refuse(other),
        }
    }

    /// The peer's Finished was verified, and `secret` opens its next record. The client still owes
    /// its flight under the handshake key. The server keeps its key and the number that it is at.
    pub(super) fn read_application(&mut self, secret: Box<TrafficSecret>) -> Result<(), Error> {
        let key = ApplicationKey::new(secret);
        let reader = |old: &HandshakeRead| ApplicationRead {
            key,
            inbound_limit: old.inbound_limit,
            consecutive: 0,
            received: 0,
        };
        match core::mem::replace(&mut self.epoch, Epoch::Plain { skip: None }) {
            Epoch::Handshake { read, write } if self.role == Role::Client => {
                self.epoch = Epoch::ClientOwes {
                    read: reader(&read),
                    write,
                    replies: Replies::default(),
                };
                Ok(())
            }
            Epoch::ServerFlown { read, write } if self.role == Role::Server => {
                self.epoch = Epoch::Application {
                    read: reader(&read),
                    write: ApplicationWrite::new(write, Replies::default()),
                };
                Ok(())
            }
            other => self.refuse(other),
        }
    }

    /// The Finished of a client is queued: what follows goes out under `secret`. The read side
    /// stays as it is. This happens once, since the key would start again with the same nonces.
    pub(super) fn finish_client_flight(&mut self, secret: Box<TrafficSecret>) -> Result<(), Error> {
        let key = ApplicationKey::new(secret);
        match core::mem::replace(&mut self.epoch, Epoch::Plain { skip: None }) {
            Epoch::ClientOwes {
                read,
                write: _,
                replies,
            } if self.role == Role::Client => {
                self.epoch = Epoch::Application {
                    read,
                    write: ApplicationWrite::new(key, replies),
                };
                Ok(())
            }
            other => self.refuse(other),
        }
    }

    /// A transition that is out of turn: everything is as before.
    fn refuse(&mut self, epoch: Epoch) -> Result<(), Error> {
        self.epoch = epoch;
        Err(out_of_turn())
    }

    /// Opens the window in which a server discards what it cannot open. A window that is open is
    /// not opened again.
    pub(super) fn skip_early_data(&mut self, budget: usize) -> Result<(), Error> {
        match (&mut self.epoch, self.role) {
            (Epoch::Plain { skip: skip @ None }, Role::Server) => {
                *skip = Some(budget);
                Ok(())
            }
            _ => Err(out_of_turn()),
        }
    }

    /// A client whose flight had to wait keeps its answer to a `KeyUpdate` for its next data.
    pub(super) fn hold_replies(&mut self) -> Result<(), Error> {
        match &mut self.epoch {
            Epoch::ClientOwes { replies, .. } => {
                replies.held = true;
                Ok(())
            }
            _ => Err(out_of_turn()),
        }
    }
}

/// What the peer's records may be. Every receive rule of TLS 1.3 is a function of the epoch, and
/// one of the role as well.
impl Protection {
    pub(super) fn role(&self) -> Role {
        self.role
    }

    /// Whether records are protected. Both directions begin with that at once.
    pub(super) fn is_keyed(&self) -> bool {
        !matches!(self.epoch, Epoch::Plain { .. })
    }

    /// The peer's Finished was verified.
    pub(super) fn reads_application(&self) -> bool {
        matches!(
            self.epoch,
            Epoch::ClientOwes { .. } | Epoch::Application { .. }
        )
    }

    /// Both directions are past their Finished.
    pub(super) fn is_open(&self) -> bool {
        matches!(self.epoch, Epoch::Application { .. })
    }

    /// RFC 8446 §5: a `change_cipher_spec` record may arrive "at any time
    /// after the first ClientHello message has been sent or received and
    /// before the peer's Finished message has been received".
    pub(super) fn ccs_allowed(&self) -> bool {
        !self.reads_application()
    }

    /// Whether an alert may come in plaintext, which is how a peer sends it that has
    /// no key of its own in use yet (RFC 8446 §6). A server has one before the first
    /// alert that can follow its ServerHello. A client may have none long after we have
    /// the key for its records: it has not got our ServerHello or cannot use it, or it
    /// puts its key to use only for its last flight and refuses our certificate before
    /// that, as OpenSSL does. The first record that opens shows that it has one. Until
    /// then anybody on the path can end the handshake with a reason of his choice, as he
    /// could before the hello. Records that do not open, such as early data, show
    /// nothing, and do not count in `seq`.
    pub(super) fn takes_plain_alert(&self) -> bool {
        match &self.epoch {
            Epoch::Plain { .. } => true,
            Epoch::Handshake { read, .. } | Epoch::ServerFlown { read, .. } => {
                self.role == Role::Server && read.crypter.seq().0 == 0
            }
            Epoch::ClientOwes { .. } | Epoch::Application { .. } => false,
        }
    }

    /// The key for the peer's records.
    pub(super) fn reader(&mut self) -> Option<&mut RecordCrypter<Opener>> {
        match &mut self.epoch {
            Epoch::Plain { .. } => None,
            Epoch::Handshake { read, .. } | Epoch::ServerFlown { read, .. } => {
                Some(&mut read.crypter)
            }
            Epoch::ClientOwes { read, .. } | Epoch::Application { read, .. } => {
                Some(&mut read.key.crypter)
            }
        }
    }

    /// Holds a record that was opened to the limit that we announced.
    pub(super) fn check_record_size(&mut self, len: usize) -> Result<(), Error> {
        let limit = match &mut self.epoch {
            Epoch::Plain { .. } => return Err(out_of_turn()),
            Epoch::Handshake { read, .. } | Epoch::ServerFlown { read, .. } => {
                read.largest = read.largest.max(len);
                read.inbound_limit
            }
            Epoch::ClientOwes { read, .. } | Epoch::Application { read, .. } => read.inbound_limit,
        };
        if limit.is_some_and(|limit| !limit.accepts_inbound(ProtocolVersion::TLSv1_3, len)) {
            return Err(RecordRule::NegotiatedLength.into());
        }
        Ok(())
    }

    /// The server echoed our offer. RFC 8449 section 4 applies to the
    /// complete protected flight, even records preceding this decision.
    pub(super) fn confirm_record_limit(&mut self, limit: RecordSizeLimit) -> Result<(), Error> {
        let Epoch::Handshake { read, .. } = &mut self.epoch else {
            return Err(out_of_turn());
        };
        if !limit.accepts_inbound(ProtocolVersion::TLSv1_3, read.largest) {
            return Err(RecordRule::NegotiatedLength.into());
        }
        read.inbound_limit = Some(limit);
        Ok(())
    }

    pub(super) fn inbound_limit(&self) -> Option<RecordSizeLimit> {
        match &self.epoch {
            Epoch::Plain { .. } => None,
            Epoch::Handshake { read, .. } | Epoch::ServerFlown { read, .. } => read.inbound_limit,
            Epoch::ClientOwes { read, .. } | Epoch::Application { read, .. } => read.inbound_limit,
        }
    }

    /// Spends a record of `len` fragment bytes that could not be opened, with
    /// its header, from the budget for skipping early data, or fails once that
    /// cannot cover it. `Ok(false)` when no skip window is open. What is
    /// skipped need not be early data: nobody can tell.
    pub(super) fn skip_record(&mut self, len: usize) -> Result<bool, Error> {
        let (skip, limit) = match &mut self.epoch {
            // The hello of a client that gets no retry leads to the next epoch at once.
            Epoch::Plain { skip } => (skip, TlsLimit::EarlyDataSkipAfterRetry),
            Epoch::Handshake { read, .. } | Epoch::ServerFlown { read, .. } => {
                (&mut read.skip, TlsLimit::EarlyDataSkip)
            }
            Epoch::ClientOwes { .. } | Epoch::Application { .. } => return Ok(false),
        };
        let Some(budget) = *skip else {
            return Ok(false);
        };
        *skip = budget.checked_sub(RECORD_HEADER_LEN + len);
        if skip.is_none() {
            return Err(Error::Limit(limit));
        }
        Ok(true)
    }

    /// The early data is over, if there was any.
    pub(super) fn end_skip(&mut self) {
        match &mut self.epoch {
            Epoch::Plain { skip } => *skip = None,
            Epoch::Handshake { read, .. } | Epoch::ServerFlown { read, .. } => read.skip = None,
            Epoch::ClientOwes { .. } | Epoch::Application { .. } => {}
        }
    }
}

/// `KeyUpdate`s of the peer.
impl Protection {
    /// Whether a request of ours is unanswered.
    pub(super) fn asked(&self) -> bool {
        matches!(&self.epoch, Epoch::Application { write, .. } if write.asked)
    }

    fn application_read(&mut self) -> Result<&mut ApplicationRead, Error> {
        match &mut self.epoch {
            Epoch::ClientOwes { read, .. } | Epoch::Application { read, .. } => Ok(read),
            _ => Err(out_of_turn()),
        }
    }

    /// Counts an update that can be read. It extends the run if it was the only record under the
    /// key that it retires and is no `reply` to a request of ours.
    pub(super) fn count_update(&mut self, reply: bool) -> Result<(), Error> {
        if let Epoch::Application { write, .. } = &mut self.epoch {
            write.asked = false;
        }
        let read = self.application_read()?;
        if read.key.crypter.seq().0 > 1 {
            read.consecutive = 0;
        }
        if !reply {
            read.consecutive = read.consecutive.saturating_add(1);
        }
        MAX_CONSECUTIVE_KEY_UPDATES.check(read.consecutive)?;
        read.received = read.received.saturating_add(1);
        Ok(())
    }

    /// The next record comes under the next key. If the peer `asks` for the same, we owe it an
    /// update.
    pub(super) fn follow_update(&mut self, asks: bool) -> Result<(), Error> {
        self.application_read()?.key.step();
        if asks && let Some(replies) = self.replies() {
            replies.owed = true;
        }
        Ok(())
    }

    fn replies(&mut self) -> Option<&mut Replies> {
        match &mut self.epoch {
            Epoch::ClientOwes { replies, .. } => Some(replies),
            Epoch::Application { write, .. } => Some(&mut write.replies),
            _ => None,
        }
    }

    /// Nothing more is sent, and so no answer either.
    pub(super) fn drop_reply(&mut self) {
        if let Some(replies) = self.replies() {
            replies.owed = false;
        }
    }

    pub(super) fn key_updates(&self) -> KeyUpdates {
        match &self.epoch {
            Epoch::ClientOwes { read, .. } => KeyUpdates {
                received: read.received,
                sent: 0,
            },
            Epoch::Application { read, write } => KeyUpdates {
                received: read.received,
                sent: write.sent,
            },
            _ => KeyUpdates::default(),
        }
    }
}

/// Our own records.
impl Protection {
    /// The key for our records, whatever they may be.
    pub(super) fn writer(&mut self) -> Option<&mut RecordCrypter<Sealer>> {
        match &mut self.epoch {
            Epoch::Plain { .. } => None,
            Epoch::Handshake { write, .. } | Epoch::ClientOwes { write, .. } => Some(write),
            Epoch::ServerFlown { write, .. } => Some(&mut write.crypter),
            Epoch::Application { write, .. } => Some(&mut write.key.crypter),
        }
    }

    /// The write side, once it may send application data and updates.
    pub(super) fn application_write(&mut self) -> Result<&mut ApplicationWrite, Error> {
        match &mut self.epoch {
            Epoch::Application { write, .. } => Ok(write),
            _ => Err(out_of_turn()),
        }
    }

    /// Whether an answer is owed and can go out without application data.
    pub(super) fn reply_is_due(&self) -> bool {
        match &self.epoch {
            Epoch::Application { write, .. } => write.replies.owed && !write.replies.held,
            _ => false,
        }
    }
}

impl ApplicationWrite {
    fn new(key: Box<ApplicationKey<Sealer>>, replies: Replies) -> Self {
        Self {
            key,
            sent: 0,
            asked: false,
            replies,
        }
    }

    pub(super) fn updates_sent(&self) -> u64 {
        self.sent
    }

    /// Indices of the application fragments that need a KeyUpdate first.
    /// Use the same schedule to size the write and to emit it. A reply
    /// starts a fresh key immediately, otherwise the current one runs to
    /// the soft limit. The last permitted key runs to its hard limit.
    pub(super) fn updates_for_write(
        &self,
        records: usize,
    ) -> Result<impl ExactSizeIterator<Item = usize> + use<>, Error> {
        let RecordNumber(seq) = self.key.crypter.seq();
        // The same for every key: an update keeps the AEAD.
        let cap = crate::tls::limits::write_records_per_key(self.key.secret.aead());
        let first = if self.replies.owed {
            0
        } else {
            KEY_UPDATE_SOFT_LIMIT.saturating_sub(seq)
        };
        let available = MAX_SENT_KEY_UPDATES.max() - self.sent;
        // Anything beyond usize::MAX lies outside this write.
        let index = |n| usize::try_from(n).unwrap_or(usize::MAX);
        let updates = (index(first)..records)
            .step_by(index(KEY_UPDATE_SOFT_LIMIT))
            .take(index(available));

        // The current key must carry at least one record, even for
        // an immediate update. Every intermediate key has room for
        // the soft limit and the update itself. Check the final run
        // before committing any prefix of the caller's data. That
        // run is too long only if no more updates may be sent, but
        // what the write lacks is room under a key.
        match updates.clone().next_back() {
            Some(last) => {
                cap.check_next(seq)?;
                cap.check((records - last) as u64)?;
            }
            None => cap.check_add(seq, records as u64)?,
        }
        Ok(updates)
    }

    /// `update` is queued, and the next record goes out under the next key.
    pub(super) fn update_queued(&mut self, update: KeyUpdate) {
        self.key.step();
        self.sent += 1;
        if update == KeyUpdate::Requested {
            self.asked = true;
        } else {
            // Whatever it was sent for, it answers.
            self.replies = Replies {
                owed: false,
                held: true,
            };
        }
    }

    /// Application data is queued, with the answer that was owed in front of it.
    pub(super) fn data_queued(&mut self) {
        self.replies = Replies::default();
    }
}

/// States that take long to reach.
#[cfg(test)]
impl Protection {
    pub(super) fn is_skipping(&self) -> bool {
        match &self.epoch {
            Epoch::Plain { skip } => skip.is_some(),
            Epoch::Handshake { read, .. } | Epoch::ServerFlown { read, .. } => read.skip.is_some(),
            Epoch::ClientOwes { .. } | Epoch::Application { .. } => false,
        }
    }
    pub(super) fn run_of_updates(&mut self) -> u32 {
        self.application_read().unwrap().consecutive
    }
}
#[cfg(test)]
impl ApplicationWrite {
    pub(super) fn set_sent(&mut self, sent: u64) {
        self.sent = sent;
    }
    pub(super) fn set_asked(&mut self) {
        self.asked = true;
    }
    pub(super) fn set_reply_owed(&mut self) {
        self.replies.owed = true;
    }
}
