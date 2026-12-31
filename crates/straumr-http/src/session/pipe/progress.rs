//! Exchange evidence that can outlive the response.
use super::*;
/// What is known of one exchange. The pump writes it down before it tells
/// the caller of a failure, or lets code of others run that can fail. So the
/// caller finds it here also if it gave up first, and no error has to be
/// believed about what it says of a request.
pub(crate) struct Progress {
    /// The one that it was given a place on.
    connection: ClientConnection,
    /// One lock: facts from two moments could together say something that
    /// never was so.
    record: ProgressLock<Record>,
    reused: bool,
}
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Observation {
    #[default]
    Nothing,
    Partial,
    Head,
}

#[derive(Clone, Copy, Default)]
struct Record {
    /// A bodyless request has no upload even before its head is dispatched.
    upload_complete: bool,
    /// Set as soon as it is certain. That nothing was sent is recorded
    /// wherever a request is refused or withdrawn from the queue, and when
    /// the connection ends for all that wait in the output until then.
    dispatch: Option<Dispatch>,
    begun: Option<Begun>,
    /// A partial input excludes silence. A head, including an interim
    /// or rejected head, also rules out an unprocessed request.
    observation: Observation,
    /// The peer gave its word that it did nothing with the request.
    refused: bool,
    /// The last `GOAWAY` on the connection when this was done with the wire.
    #[cfg(feature = "h2")]
    goaway: Option<PeerGoAway>,
    /// When the pool lost the connection, if it had by then.
    retired: Option<Stamp>,
    /// The connection had ended by then without a word.
    ended_without_input: bool,
}
#[derive(Clone, Copy)]
struct Begun {
    #[cfg(feature = "h2")]
    stream: Option<StreamId>,
    ordinal: crate::model::RequestOrdinal,
}
impl Record {
    /// Without a certain answer some of it may have been sent.
    fn dispatch(&self) -> Dispatch {
        self.dispatch.unwrap_or(Dispatch::MaybeSent)
    }
    /// Nobody acted on the request of this one exchange.
    fn unprocessed(&self) -> bool {
        self.observation != Observation::Head
            && (self.refused || self.dispatch() == Dispatch::NotSent)
    }
}
/// What there is to know of an exchange that has failed, for whoever would make
/// its request again.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Loss {
    /// Nothing came that belongs to an answer.
    silent: bool,
    /// Nobody acted on it, whatever became of the redirects before it.
    unprocessed: bool,
    /// When the pool lost the connection, if it has.
    pub retired: Option<Stamp>,
}
impl Loss {
    pub(crate) fn silent(self) -> bool {
        self.silent
    }
    pub(crate) fn unprocessed(self) -> bool {
        self.unprocessed
    }
    #[cfg(test)]
    pub(crate) fn observed(silent: bool, unprocessed: bool) -> Self {
        Self {
            silent,
            unprocessed,
            retired: None,
        }
    }
}
impl Progress {
    fn lock(&self) -> RankedGuard<'_, Record> {
        // Nothing under the lock can panic halfway.
        self.record.lock()
    }
    #[cfg(test)]
    pub(crate) fn new(connection: ClientConnection) -> Self {
        Self::reserved(connection, false)
    }
    pub(crate) fn reused(&self) -> bool {
        self.reused
    }
    pub(super) fn reserved(connection: ClientConnection, reused: bool) -> Self {
        Self {
            connection,
            record: ProgressLock::default(),
            reused,
        }
    }
    pub(crate) fn connection(&self) -> ClientConnection {
        self.connection
    }
    /// The first answer stays.
    pub(crate) fn finish(&self, dispatch: Dispatch) {
        self.lock().dispatch.get_or_insert(dispatch);
    }
    /// The transport took the last byte of the request.
    pub(in crate::session) fn complete(&self) {
        let mut record = self.lock();
        record.dispatch.get_or_insert(Dispatch::Sent);
        record.upload_complete = true;
    }
    pub(in crate::session) fn no_body(&self) {
        self.lock().upload_complete = true;
    }
    pub(crate) fn upload_complete(&self) -> bool {
        self.lock().upload_complete
    }
    /// Whoever waits for the head can give up before it comes, and still
    /// learns the stream.
    pub(in crate::session) fn begun(
        &self,
        #[cfg(feature = "h2")] stream: Option<StreamId>,
        ordinal: crate::model::RequestOrdinal,
    ) {
        self.lock().begun = Some(Begun {
            #[cfg(feature = "h2")]
            stream,
            ordinal,
        });
    }
    /// Only called after the response head, which requires a committed request.
    pub(crate) fn exchange(&self) -> crate::model::HttpExchange {
        let begun = self.lock().begun.expect("response before request");
        crate::model::HttpExchange {
            connection: self.connection,
            ordinal: begun.ordinal,
            #[cfg(not(feature = "h2"))]
            stream: None,
            #[cfg(feature = "h2")]
            stream: begun.stream,
        }
    }
    pub(in crate::session) fn observed_head(&self) {
        self.lock().observation = Observation::Head;
    }
    #[cfg(test)]
    #[cfg(feature = "h2")]
    pub(in crate::session) fn is_answered(&self) -> bool {
        self.lock().observation == Observation::Head
    }
    /// The exchange is done with the wire. What comes there later is not about it.
    pub(super) fn over(&self, connection: &Shared) {
        let mut record = self.lock();
        #[cfg(feature = "h2")]
        {
            record.goaway = connection.goaway;
        }
        record.retired = connection.retired;
        record.ended_without_input = connection.ended_without_input;
    }
    pub(in crate::session) fn partial_input(&self) {
        let mut record = self.lock();
        if record.observation == Observation::Nothing {
            record.observation = Observation::Partial;
        }
    }
    pub(crate) fn loss(&self) -> Loss {
        let record = *self.lock();
        Loss {
            silent: record.observation == Observation::Nothing,
            unprocessed: record.unprocessed(),
            retired: record.retired,
        }
    }
    #[cfg(any(test, feature = "h2"))]
    pub(in crate::session) fn refused(&self) {
        self.lock().refused = true;
    }
    pub(crate) fn dispatch(&self) -> Dispatch {
        self.lock().dispatch()
    }
    /// Only a settled dispatch can be folded permanently into call history.
    pub(crate) fn settled(&self) -> Option<Dispatch> {
        self.lock().dispatch
    }

    pub(crate) fn snapshot(&self) -> Evidence {
        let record = *self.lock();
        let connection = self.connection();
        Evidence {
            phase: match record.begun {
                None => Phase::Reserved(connection),
                Some(Begun {
                    #[cfg(feature = "h2")]
                    stream,
                    ..
                }) => Phase::Begun {
                    connection,
                    reused: self.reused,
                    #[cfg(feature = "h2")]
                    stream,
                },
            },
            dispatch: record.dispatch(),
            unprocessed: record.unprocessed(),
            redirected: false,
            #[cfg(feature = "h2")]
            goaway: record.goaway,
            ended_without_input: record.ended_without_input,
        }
    }
}
