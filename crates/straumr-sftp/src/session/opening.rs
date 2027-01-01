//! From the opening message to the first request of a caller.

use crate::limits::MAX_PACKET;
use crate::model::Limits;
use crate::proto::Status;

/// How far the opening has come. Whether the session is still usable is another question: it
/// can end after this, and what was negotiated is still known.
pub(super) enum Opening {
    AwaitingVersion,
    /// The version has come, and the query of the limits has no answer yet.
    AwaitingLimits,
    Ready(LimitNegotiation),
}

/// How the server answered the optional limits query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LimitNegotiation {
    /// No advertisement for this extension.
    Absent,
    /// The server listed only other versions. See the advertised extensions.
    OtherVersion,
    /// The supported query was refused. Transfers use the unstated defaults.
    Declined(Status),
    /// A valid reply, possibly with every limit unstated.
    Reported(Limits),
}

impl LimitNegotiation {
    /// The limits that the server has stated, if any.
    pub fn reported(&self) -> Limits {
        match self {
            Self::Reported(limits) => *limits,
            Self::Absent | Self::OtherVersion | Self::Declined(_) => Limits::default(),
        }
    }
}

impl Limits {
    pub(crate) fn packet_budget(self) -> usize {
        self.packet
            .and_then(|n| usize::try_from(n.get().get()).ok())
            .unwrap_or(MAX_PACKET)
            .min(MAX_PACKET)
    }
}
