//! Protocol adapter and the events it lends to the session.
use super::*;
// An adapter owns protocol state and reports only exchange-level events.
// DATA borrows the engine buffer until the pipe has taken its copy.
pub(super) enum ExchangeEvent<'a> {
    Interim(straumr_http_core::Status),
    Head {
        status: straumr_http_core::Status,
        headers: HeaderMap,
        drain: Option<std::num::NonZeroU64>,
        end: bool,
    },
    Data {
        bytes: &'a [u8],
        end: bool,
    },
    End,
    #[cfg(feature = "h2")]
    Rejected(Error),
    #[cfg(feature = "h2")]
    Reset(Error),
    /// Only a peer reset or GOAWAY can give this assurance.
    #[cfg(feature = "h2")]
    Unprocessed(Error),
}

pub(super) enum Step<'a, K> {
    NeedInput,
    #[cfg(feature = "h2")]
    Control,
    #[cfg(feature = "h2")]
    Retire(Retirement),
    Exchange(K, ExchangeEvent<'a>),
}

/// One pump asks every engine about admission, credit, liveness and
/// shutdown. The defaults describe a connection without those controls.
/// A separate multiplexed interface would make the pump select a protocol
/// at every such step. Each engine must choose its own EOF and dispatch
/// rules because even a silent default there could change a request outcome.
pub(super) trait Engine: Send + 'static {
    type Key: Copy + Ord + Send;
    type Upload: Copy + Send;
    const PROTOCOL: HttpProtocol;
    /// Why a reset of one exchange retires the connection, if it does.
    const RESET: Option<Retirement>;
    fn limit(&self) -> usize;
    /// A serial exchange owns progress and can withdraw pending output.
    fn serial(&mut self) -> Option<(Self::Key, &mut http1::H1Engine)> {
        None
    }
    fn stream(_key: Self::Key) -> Option<StreamId> {
        None
    }
    fn begin_prepared(
        &mut self,
        job: JobId,
        request: &Prepared,
    ) -> Result<(Self::Key, Option<Self::Upload>)>;
    // `last`: the upload ends with these bytes, once all of them are taken.
    fn send(&mut self, upload: Self::Upload, bytes: &[u8], last: bool) -> Result<usize>;
    fn reset(&mut self, key: Self::Key);
    /// Whether `begin` can ever succeed again.
    fn can_begin(&self) -> bool {
        true
    }
    fn release(&mut self, _key: Self::Key, _n: usize) {}
    /// Nonempty input, including control frames between requests.
    fn feed(&mut self, bytes: &[u8], idle: bool, now: Reading) -> Result<usize>;
    /// EOF with exchanges still active. Only a close-delimited response
    /// can complete this way.
    fn feed_eof(&mut self) -> Result<()>;
    /// The last `GOAWAY` of the peer, if the engine still has it.
    fn goaway(&self) -> Option<PeerGoAway> {
        None
    }
    /// An exchange that some input belongs to which is still too short to produce an
    /// event. Asked once `poll` needs input.
    fn receiving(&self) -> Option<Self::Key> {
        None
    }
    /// `seen` hears of every response head, before anything is done with it that
    /// can fail or take its time.
    fn poll<'a>(
        &'a mut self,
        idle: bool,
        now: Reading,
        seen: &mut dyn FnMut(Self::Key),
    ) -> Result<Step<'a, Self::Key>>;
    /// As [`Session::judge`].
    fn tick(&mut self, _asked: Reading, _now: Reading) -> Result<Deadline> {
        Ok(Deadline::Never)
    }
    /// The peer owes a sign of life, and is about to be given up without it.
    fn overdue(&self, _now: Reading) -> bool {
        false
    }
    fn output(&self) -> &[u8];
    fn output_full(&self) -> bool {
        self.output().len() >= OUTPUT_HIGH_WATER
    }
    fn transmission(&self, key: Self::Key, body: bool) -> Transmission;
    /// Whoever wrote has checked `n` against the output. More than that is a bug here, and panics.
    fn consume(&mut self, n: usize, now: Reading);
    /// The connection ends over `error`, which this side has found. Whether there
    /// is something in the output to tell the peer. All else that has not begun to
    /// go out is gone from there: those requests are told that they were not sent.
    fn farewell(&mut self, _error: &Error) -> bool {
        false
    }
}

pub(super) fn header_error(error: straumr_http_core::HeaderMapError) -> Error {
    Error::wire(WireFailure::Header(error))
}
