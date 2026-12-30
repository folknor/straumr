//! What a server reads before it knows which version is spoken: the plaintext records as
//! far as the end of the first ClientHello.
use super::records::{HandshakeReassembly, ReceiveBudget, RecordBuffers, drop_read};
use crate::tls::InternalFault;
use crate::tls::codec::{
    AlertAction, Framing, InboundAlertPolicy, offer::DecodedHello, read_handshake, read_record_with,
};
use crate::tls::{Alert, ContentType, Error, RecordRule, VersionFault};
use alloc::vec::Vec;

/// Keep the decoded offer paired with the exact message the engine will
/// charge, check for a handshake boundary and add to its transcript.
pub(crate) struct Opened {
    pub(super) offer: DecodedHello,
    pub(super) io: RecordBuffers,
}

/// Reads the records in front of a buffer that grows by appending, each once.
///
/// It keeps the message and none of the records, so whoever owns the buffer may drop what
/// was read ([`compact`](Self::compact)). A hello can be cut into records of a byte each and
/// takes six times its length then. The engine of the version it chooses goes on where this
/// stopped ([`into_buffers`](Self::into_buffers)), as if it had read it all itself.
#[derive(Default)]
pub(crate) struct Opening {
    /// How much of the buffer was read, in whole records.
    at: usize,
    /// Nothing but the first message.
    hello: HandshakeReassembly,
    /// How many bytes the last record that was read has behind that message.
    behind: usize,
    /// Charged for the alerts passed over. The hello is charged by the engine that takes it.
    budget: ReceiveBudget,
    /// One of the records had another major version than 3. That is nothing to TLS 1.3 (RFC
    /// 8446 §5.1), and TLS 1.2 refuses it (RFC 5246 appendix E.1).
    foreign_major: bool,
    /// Work counter.
    #[cfg(test)]
    pub(crate) records: usize,
}

impl Opening {
    /// Goes on in `wire`, whose front is what the last call had. `Ok(None)` while the hello is
    /// incomplete. An incomplete record is looked at again by the next call, which costs its
    /// header alone.
    ///
    /// What cannot open a connection is an error: a record of another kind, a zero-length
    /// fragment, a message that is not a ClientHello, or an alert that ends the connection.
    /// Bytes behind the hello are not judged.
    pub(crate) fn read(&mut self, wire: &[u8]) -> Result<Option<DecodedHello>, Error> {
        loop {
            if let Some(message) = self.hello.first() {
                let (_, body) = read_handshake(message)?;
                return DecodedHello::decode(body).map(Some);
            }
            let rest = wire.get(self.at..).ok_or(InternalFault::OpeningBuffer)?;
            let Some(record) = read_record_with(rest, Framing::Plaintext)? else {
                return Ok(None);
            };
            // Inside of a handshake message no other record may come (RFC 8446 §5.1).
            if record.content_type != ContentType::Handshake && !self.hello.is_empty() {
                return Err(RecordRule::HandshakeInterrupted.into());
            }
            match record.content_type {
                ContentType::Alert => {
                    let alert = Alert::decode(record.fragment)?;
                    if self.budget.alert(
                        InboundAlertPolicy::Unversioned,
                        alert,
                        crate::tls::codec::ReceivePhase::Handshaking,
                    )? != AlertAction::Continue
                    {
                        return Err(Error::AlertReceived(alert.description));
                    }
                }
                // RFC 8446 §5.1: implementations MUST NOT send zero-length handshake
                // fragments. A peer could have us parse them forever.
                ContentType::Handshake if !record.fragment.is_empty() => {
                    self.behind = self.hello.push_client_hello(record.fragment)?.len();
                    #[cfg(test)]
                    {
                        self.records += 1;
                    }
                }
                ContentType::Handshake => return Err(RecordRule::EmptyHandshake.into()),
                ContentType::ApplicationData => {
                    return Err(RecordRule::ApplicationDataWithoutKey.into());
                }
                ContentType::ChangeCipherSpec => {
                    return Err(RecordRule::ChangeCipherSpecTurn.into());
                }
                ContentType::Unknown(_) => return Err(RecordRule::UnknownType.into()),
            }
            self.foreign_major |= !super::records::opening_version(record.version);
            self.at += record.len;
        }
    }

    pub(crate) fn at(&self) -> usize {
        self.at
    }

    /// Drops from `wire` what was read, while the hello is incomplete.
    pub(crate) fn compact(&mut self, wire: &mut Vec<u8>) {
        drop_read(wire, &mut self.at);
    }

    /// Whether TLS 1.2 takes the records of the hello.
    fn check_tls12_records(&self) -> Result<(), Error> {
        if self.foreign_major {
            return Err(VersionFault::OpeningRecord.into());
        }
        Ok(())
    }

    /// The buffers of an engine that has read the records of the hello and not looked at the
    /// message yet. What its last record has behind it is for that engine to judge. `wire` is what [`read`](Self::read) found it in, unchanged.
    fn into_buffers(self, wire: Vec<u8>, offer: DecodedHello) -> Opened {
        let mut hs_pending = self.hello;
        hs_pending.push(&wire[self.at - self.behind..self.at]);
        Opened {
            offer,
            io: RecordBuffers {
                inbuf: wire.into(),
                in_off: self.at,
                hs_pending,
                budget: self.budget,
                ..RecordBuffers::default()
            },
        }
    }
}

/// Own the unread suffix until the engine takes it together with the
/// decoded hello. A chunk can contain records beyond that hello.
#[derive(Default)]
pub(crate) struct ServerOpening {
    wire: Vec<u8>,
    reader: Opening,
}

impl ServerOpening {
    pub(crate) fn feed(
        &mut self,
        chunk: &[u8],
    ) -> Result<Option<(crate::tls::version::ProtocolVersion, Opened)>, Error> {
        use crate::tls::version::ProtocolVersion;
        self.wire.extend_from_slice(chunk);
        let Some(hello) = self.reader.read(&self.wire)? else {
            self.reader.compact(&mut self.wire);
            return Ok(None);
        };
        let version = if hello.offers_tls13()? {
            ProtocolVersion::TLSv1_3
        } else {
            self.reader.check_tls12_records()?;
            ProtocolVersion::TLSv1_2
        };
        let Self { reader, wire } = core::mem::take(self);
        Ok(Some((version, reader.into_buffers(wire, hello))))
    }
}
