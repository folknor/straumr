use super::*;

impl<S> Drop for RecvHalf<S> {
    fn drop(&mut self) {
        self.0.wakers.forget(Side::Recv);
    }
}

impl<S> Drop for SendHalf<S> {
    fn drop(&mut self) {
        self.0.wakers.forget(Side::Send);
    }
}

impl<S> fmt::Debug for WebSocket<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSocket")
            .field("connection", &self.core.driver.phase.conn)
            .finish_non_exhaustive()
    }
}

impl<S> fmt::Debug for RecvHalf<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecvHalf").finish_non_exhaustive()
    }
}

impl<S> fmt::Debug for SendHalf<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendHalf").finish_non_exhaustive()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> WebSocket<S> {
    /// Continues on a stream whose handshake was done elsewhere, such as an
    /// HTTP server's upgrade: `leftover` are the bytes it read past the head,
    /// all of which are taken, and `connection` is
    /// [`Decision::into_connection`](crate::Decision::into_connection) or [`ClientHandshake::connection`]. It
    /// goes on in the runtime this is called in, whose clock it keeps.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Runtime`] outside a live runtime with timers.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Connection, Message, tokio::WebSocket};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> Result<(), straumr_ws::Error> {
    /// let (_client, stream) = tokio::io::duplex(1024);
    /// // A masked "Hello" that arrived with the request head.
    /// let leftover = [0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58];
    /// let mut ws = WebSocket::from_upgraded(stream, &leftover, Connection::server()).unwrap();
    /// assert_eq!(ws.recv().await.transpose()?, Some(Message::text("Hello")));
    /// # Ok(())
    /// # }
    /// ```
    pub fn from_upgraded(
        stream: S,
        leftover: &[u8],
        connection: Connection,
    ) -> Result<Self, Error> {
        Ok(Self::from_upgraded_with_clock(
            stream,
            leftover,
            connection,
            own_clock()?,
        ))
    }

    /// Continues an upgraded stream with a caller-supplied [`Clock`] for
    /// both elapsed time and wakeups, including after [`Self::split`].
    ///
    /// Clock calls, sleep polls and drops run without driver locks. They
    /// may inspect the other half, but must never block. The clock must
    /// release its own locks before it wakes a task, which may read the clock
    /// at once.
    pub fn from_upgraded_with_clock(
        stream: S,
        leftover: &[u8],
        connection: Connection,
        clock: straumr_base::Shared<dyn Clock>,
    ) -> Self {
        Self::opened(stream, Session::new(connection, leftover), clock)
    }
    pub(crate) fn opened(
        stream: S,
        driver: Session,
        clock: straumr_base::Shared<dyn Clock>,
    ) -> Self {
        Self {
            core: Box::new(Core {
                stream,
                start: crate::driver::epoch::Epoch::new(
                    &driver.phase.conn,
                    straumr_base::time::now(clock.as_ref()),
                ),
                driver,
                admission: handoff::Admission::Vacant,
                output_end: straumr_host::stream::OutputEnd::default(),
                panicked: None,

                clock,
                timer: None,
                wanted: [None; 2],
                flushing: None,
            }),
            wakers: Arc::default(),
        }
    }

    /// Splits into halves that two tasks can hold. Both work on one
    /// connection. A competing poll waits for a wake without blocking.
    /// If one half finds that the connection is over, or that nothing more can be
    /// written, the other one is woken, whatever it waits for.
    /// Either half can inspect the last completed poll with `stats` and
    /// `state`. Judge rates from counter changes over time, including while
    /// a receive waits. A fixed frame count would reject legitimate long
    /// fragmented messages and idle connections carrying only Pings.
    /// [`RecvHalf::reunite`] returns access to the stream.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{AcceptPolicy, Connection, Message, PreparedMessage, tokio::WebSocket};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let (a, b) = tokio::io::duplex(1024);
    /// let server = WebSocket::from_upgraded(a, &[], Connection::server()).unwrap();
    /// let (recv, send) = server.split();
    /// assert_eq!(send.stats().frames_in, 0);
    /// assert_eq!(recv.state(), send.state());
    /// let server = recv.reunite(send).unwrap();
    /// let (mut recv, mut send) = server.split();
    /// let sender = tokio::spawn(async move {
    ///     send.send(&PreparedMessage::new("tick", &Default::default()).unwrap()).await
    /// });
    /// let receiver = tokio::spawn(async move { recv.recv().await });
    ///
    /// let mut client = WebSocket::from_upgraded(b, &[], Connection::try_client()?).unwrap();
    /// assert_eq!(client.recv().await.transpose()?, Some(Message::text("tick")));
    /// sender.await??;
    /// client.finish().await?;
    /// assert!(matches!(receiver.await?, Some(Ok(Message::Close(_)))));
    /// # Ok(())
    /// # }
    /// ```
    pub fn split(self) -> (RecvHalf<S>, SendHalf<S>) {
        let shared = Arc::new(Shared::new(self));
        (RecvHalf(Arc::clone(&shared)), SendHalf(shared))
    }

    /// Replaces the keepalive and timeout rules of the connection, also while a receive
    /// waits in another task after [`split`](Self::split), where both halves have this.
    /// They count from this call on: see [`Connection::set_keepalive`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    /// use straumr_ws::{Connection, Error, Keepalive, WsError, tokio::WebSocket};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() {
    /// let (stream, _silent) = tokio::io::duplex(64);
    /// let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server()).unwrap();
    /// // The peer has said how often it will be heard from.
    /// ws.set_keepalive(Keepalive::new().with_idle_timeout(Duration::from_millis(20)));
    /// let end = ws.recv().await;
    /// assert!(matches!(end, Some(Err(Error::Protocol(WsError::IdleTimeout)))));
    /// # }
    /// ```
    pub fn set_keepalive(&mut self, keepalive: Keepalive) {
        handoff::set_whole(self, keepalive);
    }

    /// The connection, for its state, counters, and limits.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Connection, tokio::WebSocket};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() {
    /// let (stream, _peer) = tokio::io::duplex(64);
    /// let ws = WebSocket::from_upgraded(stream, &[], Connection::server()).unwrap();
    /// assert!(ws.connection().is_open());
    /// # }
    /// ```
    #[must_use]
    pub fn connection(&self) -> &Connection {
        &self.core.driver.phase.conn
    }

    /// The stream.
    ///
    /// # Examples
    ///
    /// See [`into_inner`](Self::into_inner).
    #[must_use]
    pub fn get_ref(&self) -> &S {
        &self.core.stream
    }

    /// Change transport settings. Direct I/O bypasses framing and invalidates delivery guarantees.
    pub fn get_mut(&mut self) -> &mut S {
        // What is written here is in no flush that began before.
        self.core.flushing = None;
        &mut self.core.stream
    }

    /// Release unused buffers and cached mask material.
    pub fn release_memory(&mut self) {
        self.core.driver.phase.conn.release_memory();
    }

    /// The stream, giving up the connection. Input already read is lost.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{Connection, tokio::WebSocket};
    ///
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() {
    /// let (stream, _peer) = tokio::io::duplex(64);
    /// let ws = WebSocket::from_upgraded(stream, &[], Connection::server()).unwrap();
    /// let _: &tokio::io::DuplexStream = ws.get_ref();
    /// let _: tokio::io::DuplexStream = ws.into_inner();
    /// # }
    /// ```
    #[must_use]
    pub fn into_inner(self) -> S {
        self.core.stream
    }

    pub(super) fn access(&mut self) -> handoff::Access<'_, S> {
        handoff::Access::Whole(self)
    }
}

impl<S> RecvHalf<S> {
    pub(super) fn access(&self) -> handoff::Access<'_, S> {
        handoff::Access::Split(&self.0)
    }
}

impl<S> SendHalf<S> {
    pub(super) fn access(&self) -> handoff::Access<'_, S> {
        handoff::Access::Split(&self.0)
    }
}

/// The receiving methods, on the whole socket and on its receiving half.
macro_rules! receiving {
    ($type:ident) => {
        impl<S: AsyncRead + AsyncWrite + Unpin> $type<S> {
            /// The next message, Ping, Pong, or Close; `None` once the
            /// connection is over. A Ping queues its Pong immediately. If
            /// the stream is busy, the next receive or flush resumes it.
            ///
            /// An error is returned once and ends the connection. The peer's
            /// Close arrives like a message; if the echo could not be written,
            /// the reason follows it.
            ///
            /// # Errors
            ///
            /// [`Error::Protocol`] for a violation or a timeout (this end's
            /// Close was written if it could be), and for a stream that ended
            /// without a Close ([`crate::WsError::UnexpectedEof`]); [`Error::Io`].
            ///
            /// # Examples
            ///
            /// See the [module](crate::tokio).
            pub async fn recv(&mut self) -> Option<Result<Message, Error>> {
                poll_fn(|cx| self.access().receive(cx, |core, turn| core.poll_recv(turn))).await
            }

            /// As [`recv`](Self::recv), with a data message moved into
            /// `into` (cleared first) rather than returned owned. The
            /// connection keeps `into`'s old allocation for the next message,
            /// so a caller that reuses one buffer allocates nothing per
            /// message. Control messages come owned. Cancelled, it has taken
            /// nothing: a message is moved only when the call returns it.
            ///
            /// # Errors
            ///
            /// As [`recv`](Self::recv).
            pub async fn recv_into(
                &mut self,
                into: &mut Vec<u8>,
            ) -> Option<Result<Received, Error>> {
                poll_fn(|cx| {
                    self.access()
                        .receive(cx, |core, turn| core.poll_recv_into(turn, into))
                })
                .await
            }

            /// Completes the closing handshake, starting it with
            /// [`CloseCode::NORMAL`] if nobody has: drops what still arrives
            /// until the peer's Close, and then until the peer closes the
            /// stream, so that nothing this end wrote is lost to a reset. The
            /// close timeout of the [`Keepalive`] ends the wait, by default
            /// [`DEFAULT_CLOSE_TIMEOUT`](crate::Keepalive::DEFAULT_CLOSE_TIMEOUT). It waits for
            /// the peer as long as that and no longer: a stream the peer never
            /// closes is no error. Once both Closes are through, the peer may reset
            /// the connection or leave without a TLS `close_notify`. That says
            /// nothing about whether the peer read everything: an application that has to know needs an answer in its own protocol. A read
            /// that fails otherwise is reported as [`Error::Io`].
            ///
            /// A failure does not cut this short: a peer that broke the protocol
            /// can still be sending, and is to learn why this end gave up. So the
            /// error comes last. Only a write or a shutdown that failed for good
            /// ends the wait for the peer at once.
            ///
            /// # Errors
            ///
            /// As [`recv`](Self::recv), the first failure that it has not returned
            /// yet. If this call is dropped before it returns, `recv` or the next
            /// `finish` has the error, or only `finish` if the stream failed behind
            /// the end of the connection. A shutdown of the stream that takes too
            /// long is [`crate::WsError::CloseTimeout`] if nothing failed before it. Each
            /// later call then tries it once more without waiting, and can fail
            /// again. Otherwise later calls succeed. Drop the stream if shutdown
            /// could flush abandoned bytes.
            ///
            /// # Examples
            ///
            /// See the [module](crate::tokio).
            pub async fn finish(&mut self) -> Result<(), Error> {
                poll_fn(|cx| {
                    self.access()
                        .receive(cx, |core, turn| core.poll_finish(turn))
                })
                .await
            }
        }

        impl<S: AsyncRead + AsyncWrite + Unpin> futures_core::Stream for $type<S> {
            type Item = Result<Message, Error>;

            fn poll_next(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Message, Error>>> {
                self.get_mut()
                    .access()
                    .receive(cx, |core, turn| core.poll_recv(turn))
            }
        }
    };
}

/// The sending methods, on the whole socket and on its sending half.
macro_rules! sending {
    ($type:ident) => {
        impl<S: AsyncRead + AsyncWrite + Unpin> $type<S> {
            async fn feed_item(&mut self, item: Outgoing<'_>) -> Result<(), Error> {
                poll_fn(|cx| {
                    self.access()
                        .send(cx, |core, turn| core.poll_admit(Some(&item), turn))
                })
                .await
            }

            /// Queues a message, waiting for room, and writes it later: with
            /// the next [`flush`](Self::flush) or receive. Dropped before it
            /// returns, it has queued nothing.
            ///
            /// # Errors
            ///
            /// [`Error::Closed`] after a Close; [`Error::Io`] once the stream
            /// failed; [`Error::Send`] with
            /// [`crate::SendRefusal::TooLarge`] for a message larger than
            /// [`Limits::max_output`](crate::Limits::max_output).
            ///
            /// # Examples
            ///
            /// ```
            /// use straumr_ws::{Connection, tokio::WebSocket};
            ///
            /// # #[tokio::main(flavor = "current_thread")]
            /// # async fn main() -> Result<(), straumr_ws::Error> {
            /// let (stream, _peer) = tokio::io::duplex(64);
            /// let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server()).unwrap();
            /// ws.feed("one").await?;
            /// ws.feed("two").await?;
            /// ws.flush().await?; // one write for both
            /// # Ok(())
            /// # }
            /// ```
            pub async fn feed<'a>(
                &mut self,
                message: impl Into<Outgoing<'a>>,
            ) -> Result<(), Error> {
                self.feed_item(message.into()).await
            }

            /// Writes everything queued and flushes the stream, even when the queue was empty.
            ///
            /// # Errors
            ///
            /// [`Error::Io`]; [`crate::WsError::CloseTimeout`] while closing;
            /// [`crate::WsError::WriteTimeout`].
            ///
            /// # Examples
            ///
            /// See [`feed`](Self::feed).
            pub async fn flush(&mut self) -> Result<(), Error> {
                let mut started = false;
                poll_fn(|cx| {
                    self.access().send(cx, |core, turn| {
                        // One that was cancelled is not this one.
                        if !std::mem::replace(&mut started, true) {
                            core.flushing = None;
                        }
                        core.poll_flush(turn)
                    })
                })
                .await
            }

            /// Sends a message: [`feed`](Self::feed), then
            /// [`flush`](Self::flush). Do not send it again because this was
            /// cancelled: it may be queued already.
            ///
            /// # Errors
            ///
            /// As [`feed`](Self::feed) and [`flush`](Self::flush).
            ///
            /// # Examples
            ///
            /// See the [module](crate::tokio).
            pub async fn send<'a>(
                &mut self,
                message: impl Into<Outgoing<'a>>,
            ) -> Result<(), Error> {
                self.feed(message).await?;
                self.flush().await
            }

            /// Starts the closing handshake: queues a Close with a [`CloseCode`],
            /// or with a [`CloseFrame`](crate::CloseFrame) to give a reason as
            /// well, and writes it. The
            /// close timeout runs from this call. The peer may still be
            /// sending: keep receiving until `None`, or call `finish`.
            ///
            /// # Errors
            ///
            /// [`Error::Closed`] if the connection is already closing;
            /// [`Error::Send`] for code 1010 on a server;
            /// [`Error::Io`].
            ///
            /// # Examples
            ///
            /// See the [module](crate::tokio).
            pub async fn close<'a>(
                &mut self,
                frame: impl Into<crate::engine::CloseFrame<'a>>,
            ) -> Result<(), Error> {
                let frame = frame.into();
                let mut started = false;
                poll_fn(|cx| {
                    self.access().send(cx, |core, turn| {
                        // Reject a second explicit close, but resume our own.
                        if !started {
                            let now = core.observe(turn);
                            core.driver.sendable(now)?;
                            started = true;
                        }
                        core.poll_close(turn, frame)
                    })
                })
                .await
            }
        }

        impl<S: AsyncRead + AsyncWrite + Unpin> futures_sink::Sink<Message> for $type<S> {
            type Error = Error;

            /// Ready once nothing is queued: a `Sink` cannot say how large the
            /// next item is. Any item that `max_output` allows then has room,
            /// whatever Pongs and Pings the connection queues meanwhile; it is
            /// refused if the connection ends first.
            fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
                self.get_mut()
                    .access()
                    .send(cx, |core, turn| core.poll_admit(None, turn))
            }

            fn start_send(self: Pin<&mut Self>, item: Message) -> Result<(), Error> {
                self.get_mut().access().start_send(item)
            }

            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
                self.get_mut()
                    .access()
                    .send(cx, |core, turn| core.poll_flush(turn))
            }

            /// Writes a Close ([`CloseCode::NORMAL`]) if none was sent. It does
            /// not wait for the peer's.
            fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
                self.get_mut().access().send(cx, |core, turn| {
                    core.poll_close(turn, CloseCode::NORMAL.into())
                })
            }
        }
    };
}

receiving!(WebSocket);
sending!(WebSocket);
receiving!(RecvHalf);
sending!(SendHalf);

// The stream is never pinned in place: every method asks for `S: Unpin`.
impl<S> Unpin for WebSocket<S> {}
