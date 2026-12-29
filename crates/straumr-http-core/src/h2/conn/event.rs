use super::*;

/// Why a stream was reset. What it says about the request is apart from that:
/// see `unprocessed` in [`Event::Reset`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetCause {
    /// This connection found the peer at fault and sent [`StreamError::code`].
    Local(StreamError),
    /// The peer sent `RST_STREAM` with this code.
    Peer(ErrorCode),
    /// Client: the peer sent `GOAWAY`, and the stream is above the last one
    /// that it names. This is the `GOAWAY` that left the stream out, which need
    /// not be the first.
    GoAway {
        /// The code of the `GOAWAY`.
        code: ErrorCode,
        /// The highest stream the peer may have acted on.
        last_stream: StreamId,
    },
}

impl std::fmt::Display for ResetCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Local(error) => write!(
                f,
                "the stream was reset for the peer's fault ({})",
                error.code()
            ),
            Self::Peer(code) => write!(f, "the peer reset the stream ({code})"),
            Self::GoAway { code, last_stream } => write!(
                f,
                "the peer goes away after stream {} ({code})",
                last_stream.value()
            ),
        }
    }
}

impl std::error::Error for ResetCause
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Local(error) => Some(error),
            _ => None,
        }
    }
}

/// What [`Connection::poll`] reports. `Debug` shows the length of the data and
/// of every field's value, and not what is in them.
pub enum Event<'a> {
    /// The peer has opened a stream with a request head. Whatever is in
    /// `request`, the stream is the caller's to end from here on, with an answer
    /// or with [`Connection::reset`]. The connection does so only for a fault that
    /// follows, and tells of that with [`Event::Reset`].
    Request {
        /// The stream to answer on.
        stream: StreamId,
        /// The request, or what is known of one whose head is over a limit. What
        /// follows on the stream comes as events in both cases.
        request: Result<ReceivedRequest<'a>, OversizedHead>,
        /// The request's priority (RFC 9218): from a `PRIORITY_UPDATE`
        /// that arrived before the request, or else its `priority` field,
        /// or else the defaults, also if not all of the head was kept.
        priority: PriorityParams,
        /// No body follows.
        end_stream: bool,
    },
    /// The peer changed a request's priority (`PRIORITY_UPDATE`, RFC
    /// 9218). The scheduling is the driver's; the connection only reports.
    Priority {
        /// The stream.
        stream: StreamId,
        /// The new priority, complete (omitted members are defaults).
        priority: PriorityParams,
    },
    /// Body or tunnel bytes. Call [`Connection::release`] with their length
    /// once it has been dealt with (unless [`Config::auto_release`] is on).
    Data {
        /// The stream.
        stream: StreamId,
        /// The bytes (borrowed until the next call).
        data: &'a [u8],
        /// The body is complete.
        end_stream: bool,
    },
    /// Request or response trailers. The body is complete.
    ///
    /// Fields that trailers may not hold are dropped
    /// ([`is_trailer_forbidden`](crate::fields::is_trailer_forbidden)), and
    /// the event comes even if there are no others. Keep the rest apart from
    /// the head: only the definition of a field can allow it to be merged.
    Trailers {
        /// The stream.
        stream: StreamId,
        /// The fields.
        fields: &'a HeaderList,
    },
    /// A stream ended before its exchange completed. Stop working on it.
    Reset {
        /// The stream.
        stream: StreamId,
        /// Who ended it, and with which code.
        cause: ResetCause,
        /// Client: the peer promises that it did nothing with the request, by
        /// `REFUSED_STREAM` or a `GOAWAY` that leaves the stream out (RFC 9113
        /// section 8.7), and it sent no response head, not even an interim one,
        /// that would contradict it. It rests on the peer's word. Always false
        /// on a server.
        unprocessed: bool,
    },
    /// A field section that broke a rule or a limit. On a server it is that of
    /// a request, which the connection has reset before any [`Event::Request`].
    /// Nothing is left to be done for it. On a client it is a response head or
    /// trailers, and the request may well have been processed; its
    /// [`Event::Reset`] follows, except where there were too many informational
    /// responses ([`LimitKind::Interim`](crate::LimitKind::Interim)).
    Rejected {
        /// The stream.
        stream: StreamId,
        /// Why.
        reason: Rejection,
    },
    /// Retry a partial [`send_data`](ServerConn::send_data) after a window
    /// update or drain, or a field section refused with [`SendError::OutputFull`]
    /// after a drain. Sections can proceed even with both windows shut.
    Writable {
        /// For a refused request head this is the next client stream ID.
        /// No stream has been opened or reserved. Retry `send_request` and
        /// use the ID it returns. Other writes report their open stream.
        stream: StreamId,
    },
    /// The peer sent its first `GOAWAY`: no more streams can be opened. On a
    /// client, every stream above the one it names gets [`Event::Reset`]. A
    /// later `GOAWAY` can leave out more streams. It has no event of its own.
    /// Its code is in the reset of each of them, and in
    /// [`Connection::peer_goaway`].
    GoAway {
        /// The code it sent.
        code: ErrorCode,
    },
    /// The [reset budget](Config::reset_budget) is used up, so the connection takes
    /// no more streams, on a client none of its own. Those that are open go on, and
    /// after them the connection is [done](Connection::is_done). The `GOAWAY` for the
    /// peer has been put into the output. A server should not close the socket before
    /// that was [acknowledged](Connection::acknowledged).
    ///
    /// It comes once, and not if the same frame has also ended the connection with
    /// a [`ConnError`]. The reset that went over the budget has its own event behind
    /// this one, but a request with an [`OversizedHead`] that did comes before.
    /// Whoever counts what an address does can count this, though it proves no bad
    /// intent.
    ResetsSpent,
    /// Client: a final response head. `fields` holds every field,
    /// `:status` first. `end_stream` means no body follows.
    Response {
        /// The stream.
        stream: StreamId,
        /// The status, to be forwarded as it is: it keeps its mark.
        status: StatusField,
        /// The fields, checked by RFC 9113 section 8.
        fields: &'a HeaderList,
        /// No body follows.
        end_stream: bool,
    },
    /// Client: an informational (`1xx`) response head; the final one follows.
    Informational {
        /// The stream.
        stream: StreamId,
        /// The status, `100` to `199` (never `101`), with its mark.
        status: StatusField,
        /// The fields, `:status` first.
        fields: &'a HeaderList,
    },
}

// Every field is named, so that a new one is decided on here.
impl std::fmt::Debug for Event<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Request {
                stream,
                request,
                priority,
                end_stream,
            } => f
                .debug_struct("Request")
                .field("stream", stream)
                .field("request", request)
                .field("priority", priority)
                .field("end_stream", end_stream)
                .finish(),
            Self::Priority { stream, priority } => f
                .debug_struct("Priority")
                .field("stream", stream)
                .field("priority", priority)
                .finish(),
            Self::Data {
                stream,
                data,
                end_stream,
            } => f
                .debug_struct("Data")
                .field("stream", stream)
                .field("data", &Hidden(data))
                .field("end_stream", end_stream)
                .finish(),
            Self::Trailers { stream, fields } => f
                .debug_struct("Trailers")
                .field("stream", stream)
                .field("fields", fields)
                .finish(),
            Self::Reset {
                stream,
                cause,
                unprocessed,
            } => f
                .debug_struct("Reset")
                .field("stream", stream)
                .field("cause", cause)
                .field("unprocessed", unprocessed)
                .finish(),
            Self::Rejected { stream, reason } => f
                .debug_struct("Rejected")
                .field("stream", stream)
                .field("reason", reason)
                .finish(),
            Self::Writable { stream } => {
                f.debug_struct("Writable").field("stream", stream).finish()
            }
            Self::GoAway { code } => f.debug_struct("GoAway").field("code", code).finish(),
            Self::ResetsSpent => f.write_str("ResetsSpent"),
            Self::Response {
                stream,
                status,
                fields,
                end_stream,
            } => f
                .debug_struct("Response")
                .field("stream", stream)
                .field("status", status)
                .field("fields", fields)
                .field("end_stream", end_stream)
                .finish(),
            Self::Informational {
                stream,
                status,
                fields,
            } => f
                .debug_struct("Informational")
                .field("stream", stream)
                .field("status", status)
                .field("fields", fields)
                .finish(),
        }
    }
}
