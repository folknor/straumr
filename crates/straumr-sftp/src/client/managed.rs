//! The session of a client, which admits no change behind the back of the ledger.

use super::ledger::Ledger;
use super::transfer::upload::CheckpointWrite;
use super::{Error, Result};
use crate::model::{ReplyCount, RequestCount, WriteLength};
use crate::proto::{Extension, Extensions, Status};
use crate::session::{
    Answer, BoundHandle, Call, Changes, Delivery, FileHandle, LimitNegotiation, Link, Session,
    SessionId, Ticket, Writes,
};

/// A session that asks for a change only with a token, and only whoever accounts for the change
/// can make one. Nothing in here gives out the session itself.
pub(crate) struct Managed(Session);

impl Managed {
    pub(super) fn numbered(id: SessionId) -> Self {
        Self(Session::numbered(id))
    }

    /// For tests that are their own transport.
    #[cfg(test)]
    pub(super) fn of(session: Session) -> Self {
        Self(session)
    }

    #[cfg(test)]
    pub(super) fn raw(&mut self) -> &mut Session {
        &mut self.0
    }

    // Requests.

    pub(super) fn request<R>(&mut self, call: Call<'_, R>) -> Result<Ticket<R>> {
        self.0.admit(call).map_err(Error::of_session)
    }

    pub(super) fn record(
        &mut self,
        _: Ledger,
        call: Call<'_, Answer, Changes>,
    ) -> Result<Ticket<Answer>> {
        self.0.admit(call).map_err(Error::of_session)
    }

    pub(super) fn checkpoint(
        &mut self,
        _: CheckpointWrite,
        call: Call<'_, (), Writes>,
    ) -> Result<Ticket<()>> {
        self.0.admit(call).map_err(Error::of_session)
    }

    pub(super) fn cleanup(&mut self, _: Ledger, handle: &BoundHandle) -> Result<()> {
        self.0.close_abandoned(handle).map_err(Error::of_session)
    }

    pub(super) fn abandon_all(&mut self, _: Ledger) -> Result<()> {
        self.0.abandon_all().map_err(Error::of_session)
    }

    // Answers.

    pub(super) fn take_reply<R>(
        &mut self,
        id: Ticket<R>,
    ) -> Result<Option<std::result::Result<R, Status>>> {
        self.0.take_reply(id).map_err(Error::of_session)
    }

    pub(super) fn take_answer(
        &mut self,
        id: Ticket<Answer>,
    ) -> Option<std::result::Result<Answer, Status>> {
        self.0.take_answer(id)
    }

    pub(super) fn has_replies(&self) -> bool {
        self.0.has_replies()
    }

    pub(super) fn was_refused<R>(&self, id: Ticket<R>) -> bool {
        self.0.was_refused(id)
    }

    /// Asked once the output has ended.
    pub(super) fn delivery<R>(&self, id: Ticket<R>) -> Option<Delivery> {
        self.0.delivery(id)
    }

    pub(super) fn recycle(&mut self, data: Vec<u8>) {
        self.0.recycle(data);
    }

    // What is known.

    pub(super) fn id(&self) -> SessionId {
        self.0.id()
    }

    pub(super) fn has_version(&self) -> bool {
        self.0.has_version()
    }

    pub(super) fn limit_negotiation(&self) -> Option<&LimitNegotiation> {
        self.0.limit_negotiation()
    }

    pub(super) fn extensions(&self) -> &Extensions {
        self.0.extensions()
    }

    pub(super) fn require_extension(&self, extension: Extension) -> Result<()> {
        self.0
            .require_extension(extension)
            .map_err(Error::of_session)
    }

    pub(super) fn completed(&self) -> ReplyCount {
        self.0.completed()
    }

    pub(super) fn outstanding(&self) -> RequestCount {
        self.0.outstanding()
    }

    pub(super) fn packet_limit(&self) -> usize {
        self.0.packet_limit()
    }

    pub(super) fn write_room(&self, file: &FileHandle) -> Result<WriteLength> {
        self.0.write_room(file).map_err(Error::of_session)
    }

    /// What the transport needs of it.
    pub(super) fn link(&mut self) -> Link<'_> {
        self.0.link()
    }
}
