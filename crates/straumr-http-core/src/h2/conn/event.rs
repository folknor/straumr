use super::*;

/// Why a stream was reset. What it says about the request is apart from that:
/// see [ResetOutcome].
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
        last_stream: Option<StreamId>,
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
                last_stream.map_or(0, StreamId::value)
            ),
        }
    }
}

impl std::error::Error for ResetCause
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Local(error) => Some(error),
            _ => None,
        }
    }
}
impl straumr_base::QuotesNobody for ResetCause {}

/// What [`Connection::poll`] reports. `Debug` shows the length of the data and
/// of every field's value, and not what is in them.
pub enum Event<'a> {
    /// The peer has opened a stream with a request head. Whatever is in
    /// `request`, the stream is the caller's to end from here on, with an answer
    /// or with [`Connection::reset`]. The connection does so only for a fault that
    /// follows, and tells of that with [`Event::Reset`].
    Request {
        /// Identifies the stream and its wire method.
        reply_to: ReplyTo,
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
    /// Request DATA exceeded the body limit. The offending bytes were
    /// discarded. The stream is still available for a 413 response.
    ///
    /// Whatever follows of the body comes as this event again, and so does its
    /// end, with or without trailers. Neither [`Event::Data`] nor
    /// [`Event::Trailers`] ever says that such a body is complete.
    BodyTooLarge {
        stream: StreamId,
        limit: crate::BodyLimit,
        end_stream: bool,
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
        fields: CompleteSection<'a>,
    },
    /// A stream ended before its exchange completed. Stop working on it.
    Reset {
        /// The stream.
        stream: StreamId,
        /// Who ended it, and with which code.
        outcome: ResetOutcome,
    },
    /// Server only. A request refused before any stream was admitted.
    /// Field errors on live streams are reported once, through [Event::Reset].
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
        head: crate::ResponseMessage<'a>,
        /// The fields, checked by RFC 9113 section 8.
        fields: CompleteSection<'a>,
        /// No body follows.
        end_stream: bool,
    },
    /// Client: an informational (`1xx`) response head; the final one follows.
    Informational {
        /// The stream.
        stream: StreamId,
        /// The status, `100` to `199` (never `101`), with its mark.
        status: StatusField,
        head: crate::ResponseMessage<'a>,
        /// The fields, `:status` first.
        fields: CompleteSection<'a>,
    },
}

// Every field is named, so that a new one is decided on here.
impl std::fmt::Debug for Event<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Request {
                reply_to,
                request,
                priority,
                end_stream,
            } => f
                .debug_struct("Request")
                .field("reply_to", reply_to)
                .field("request", request)
                .field("priority", priority)
                .field("end_stream", end_stream)
                .finish(),
            Self::Priority { stream, priority } => f
                .debug_struct("Priority")
                .field("stream", stream)
                .field("priority", priority)
                .finish(),
            Self::BodyTooLarge {
                stream,
                limit,
                end_stream,
            } => f
                .debug_struct("BodyTooLarge")
                .field("stream", stream)
                .field("limit", limit)
                .field("end_stream", end_stream)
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
            Self::Reset { stream, outcome } => f
                .debug_struct("Reset")
                .field("stream", stream)
                .field("outcome", outcome)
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
                head,
                fields,
                end_stream,
            } => f
                .debug_struct("Response")
                .field("stream", stream)
                .field("status", status)
                .field("head", head)
                .field("fields", fields)
                .field("end_stream", end_stream)
                .finish(),
            Self::Informational {
                stream,
                status,
                head,
                fields,
            } => f
                .debug_struct("Informational")
                .field("stream", stream)
                .field("status", status)
                .field("head", head)
                .field("fields", fields)
                .finish(),
        }
    }
}

/// Owned until delivery. A step lending the input or HPACK list is
/// returned immediately, before either buffer can be reused.
pub(super) enum Step {
    ResetsSpent,
    Priority(StreamId, PriorityParams),
    Reset {
        stream: StreamId,
        outcome: ResetOutcome,
    },
    Rejected {
        stream: StreamId,
        reason: Rejection,
    },
    GoAway(ErrorCode),
    Nothing,
    Writable(StreamId),
    BodyTooLarge(StreamId, bool),
    Data {
        stream: StreamId,
        at: usize,
        len: usize,
        end_stream: bool,
    },
    Trailers(StreamId),
    Request {
        reply_to: ReplyTo,
        /// [`ReceivedRequest`] without the list that it lends.
        request: Result<(OwnedRequestHead, fields::Controls), OversizedHead>,
        priority: PriorityParams,
        end_stream: bool,
    },
    Response {
        stream: StreamId,
        status: StatusField,
        kind: crate::status::ResponseKind,
        length: Option<u64>,
        end_stream: bool,
    },
    Informational {
        stream: StreamId,
        status: StatusField,
        kind: crate::status::ResponseKind,
    },
}
impl Step {
    pub(super) fn lend<R: Role>(self, conn: &Connection<R>) -> Event<'_> {
        match self {
            Step::Data {
                stream,
                at,
                len,
                end_stream,
            } => {
                let data = &conn.input.bytes[at..at + len];
                Event::Data {
                    stream,
                    data,
                    end_stream,
                }
            }
            Step::Trailers(stream) => Event::Trailers {
                stream,
                fields: conn.list.complete().expect("accepted section"),
            },
            Step::Request {
                reply_to,
                request,
                priority,
                end_stream,
            } => {
                let request = request.map(|(head, scheme)| {
                    ReceivedRequest::new(
                        head,
                        scheme,
                        conn.list.complete().expect("accepted request"),
                    )
                });
                Event::Request {
                    reply_to,
                    request,
                    priority,
                    end_stream,
                }
            }
            Step::Response {
                stream,
                kind,
                length,
                status,
                end_stream,
            } => {
                let fields = conn.list.complete().expect("accepted section");
                let (bytes, index) = fields.indexed();
                let body = if end_stream || kind != crate::status::ResponseKind::Body {
                    crate::BodySize::Empty
                } else {
                    length.map_or(crate::BodySize::Unmeasured, crate::BodySize::known)
                };
                let head = crate::ResponseMessage::new(
                    bytes,
                    &index[1..],
                    status.status,
                    kind,
                    length,
                    body,
                );
                Event::Response {
                    stream,
                    status,
                    head,
                    fields,
                    end_stream,
                }
            }
            Step::Informational {
                stream,
                status,
                kind,
            } => {
                let fields = conn.list.complete().expect("accepted section");
                let (bytes, index) = fields.indexed();
                let head = crate::ResponseMessage::new(
                    bytes,
                    &index[1..],
                    status.status,
                    kind,
                    None,
                    crate::BodySize::Empty,
                );
                Event::Informational {
                    stream,
                    status,
                    head,
                    fields,
                }
            }
            Step::BodyTooLarge(stream, end_stream) => Event::BodyTooLarge {
                stream,
                end_stream,
                limit: conn.limits.max_body(),
            },
            Step::Writable(stream) => Event::Writable { stream },
            Step::ResetsSpent => Event::ResetsSpent,
            Step::Priority(stream, priority) => Event::Priority { stream, priority },
            Step::Reset { stream, outcome } => Event::Reset { stream, outcome },
            Step::Rejected { stream, reason } => Event::Rejected { stream, reason },
            Step::GoAway(code) => Event::GoAway { code },
            Step::Nothing => unreachable!("empty steps are skipped"),
        }
    }
}
