//! Frame order, shared checks and dispatch to the two endpoints.
use super::*;
impl<R: Role> Connection<R> {
    /// Reads and handles one frame; `None` when the input holds no whole
    /// frame.
    pub(super) fn step(
        &mut self,
        now: Option<straumr_base::time::Reading>,
    ) -> Result<Option<Step>, Fail> {
        if self.state == State::Closed {
            return Ok(None);
        }
        if matches!(self.preface, Preface::Magic(_)) {
            let have = self.input.bytes.get(self.input.start..).unwrap_or_default();
            return match crate::h2_preface(have) {
                crate::PrefaceMatch::Undecided => Ok(None),
                crate::PrefaceMatch::Differs => Err(ConnErrorKind::Preface),
                crate::PrefaceMatch::Matches => {
                    self.input.start += crate::H2_PREFACE.len();
                    self.preface = Preface::FirstSettings;
                    Ok(Some(Step::Nothing))
                }
            };
        }
        // The frame borrows the input while the handler changes the rest of
        // the connection; the handler never touches the input itself.
        let input = std::mem::take(&mut self.input.bytes);
        let result = self.frame_step(&input, now);
        self.input.bytes = input;
        result
    }

    fn frame_step(
        &mut self,
        input: &[u8],
        now: Option<straumr_base::time::Reading>,
    ) -> Result<Option<Step>, Fail> {
        let rest = input.get(self.input.start..).unwrap_or_default();
        let decoded =
            frame::decode(rest, self.config.get_max_frame_size()).map_err(ConnErrorKind::Frame)?;
        if matches!(decoded, Decoded::Incomplete { .. }) {
            return Ok(None);
        }
        let first = self.preface == Preface::FirstSettings;
        if first {
            if !matches!(&decoded, Decoded::Frame { frame: Frame::Settings(s), .. } if !s.is_ack())
            {
                return Err(ConnErrorKind::Protocol(Violation::SettingsFirst));
            }
            self.preface = Preface::Complete;
        }
        if let Some(b) = &self.assembly.active
            && !matches!(
                &decoded,
                Decoded::Frame { frame: Frame::Continuation { stream, .. }, .. }
                    if *stream == b.stream
            )
        {
            return Err(ConnErrorKind::Protocol(Violation::ContinuationExpected));
        }
        let (handled, len) = match decoded {
            Decoded::Frame { frame, len } => {
                (self.handle(frame, self.input.start, now, first)?, len)
            }
            Decoded::StreamError {
                kind,
                stream,
                error,
                len,
            } => (self.stream_error(kind, stream, error)?, len),
            Decoded::Incomplete { .. } => return Ok(None),
        };
        let (step, paid) = handled;
        self.ledger.record(&paid);
        if matches!(step, Step::Data { .. }) {
            self.input.deferred = len;
        } else {
            self.input.start += len;
        }
        Ok(Some(step))
    }

    /// A frame that breaks a rule of its stream only.
    fn stream_error(
        &mut self,
        kind: frame::FrameType,
        stream: StreamId,
        error: FrameError,
    ) -> Handled {
        if let Some(paid) = self.stray(stream, OnStream::Fault(kind, error))? {
            return Ok((Step::Nothing, paid));
        }
        self.reset_for_peer(stream, StreamError::Frame(error), false)
    }

    /// What a frame costs is paid before anything goes out for it.
    #[allow(clippy::too_many_lines)]
    fn handle(
        &mut self,
        f: Frame<'_>,
        at: usize,
        now: Option<straumr_base::time::Reading>,
        first: bool,
    ) -> Handled {
        match f {
            Frame::Data {
                stream,
                end_stream,
                data,
                padding,
            } => {
                let flow = f.flow_len();
                self.recv_window.receive(flow)?;
                self.check_backlog()?;
                let pad = padding.map_or(0, |n| u32::from(n) + 1);
                let Some(s) = self.streams.get_mut(&stream) else {
                    // Not open: the whole frame goes back to the window.
                    let paid = self
                        .stray(
                            stream,
                            OnStream::Data {
                                flow,
                                end: end_stream,
                            },
                        )?
                        .expect("absent stream");
                    self.release_connection(flow);
                    return Ok((Step::Nothing, paid));
                };
                // DATA before the final response head is malformed.
                let early = s.receiving().is_none();
                if s.receiving() == Some(Body::Ended) || early {
                    let error = if s.receiving() == Some(Body::Ended) {
                        StreamError::StreamClosed
                    } else {
                        StreamError::DataBeforeResponse
                    };
                    let handled = self.reset_for_peer(stream, error, end_stream)?;
                    self.release_connection(flow);
                    return Ok(handled);
                }
                s.recv_window.receive(flow)?;
                if let Err(fault) = s.receiving_mut().check(data.len(), end_stream) {
                    let handled = self.reset_for_peer(stream, fault, end_stream)?;
                    self.release_connection(flow);
                    return Ok(handled);
                }
                let over =
                    s.receiving() != Some(Body::Tunnel) && R::over_body(&mut s.role, data.len());
                s.receiving_mut().commit(data.len(), end_stream);
                let paid = if !data.is_empty() {
                    self.ledger.work()
                } else if end_stream {
                    Paid::by(Bound::Stream)
                } else {
                    self.ledger.control()?
                };
                let data_len = flow - pad;
                let parked = s.credit.receive(data_len);
                // Padding is never handed out, so it goes back at once. Even
                // without any, this frame may have used up what the peer had
                // left, so that it needs the credit released before.
                self.stream_released(stream, pad);
                self.release_connection(pad + parked);
                if data.is_empty() && !end_stream {
                    return Ok((Step::Nothing, paid));
                }
                if self.state == State::Open
                    && !self.side.announcing()
                    && let Some(ceiling) = self.config.growth.0
                    && self.windows.minimum() < ceiling
                    && let Some(now) = now
                {
                    self.bdp.get_or_insert_with(|| bdp::Bdp::new(ceiling)).data(
                        data.len(),
                        now,
                        || {
                            self.out.write_frame(
                                &Frame::Ping {
                                    ack: false,
                                    payload: BDP_PING,
                                },
                                self.peer.max_frame_size,
                            );
                            self.out.end()
                        },
                    );
                }
                let payload_at = at + frame::HEADER_LEN + usize::from(padding.is_some());
                if over {
                    self.discard(stream, data.len());
                    if end_stream {
                        self.end_peer(stream);
                    }
                    return Ok((Step::BodyTooLarge(stream, end_stream), paid));
                }
                if self.config.auto_release {
                    self.release(stream, data.len());
                }
                if end_stream {
                    self.end_peer(stream);
                }
                let step = Step::Data {
                    stream,
                    at: payload_at,
                    len: data.len(),
                    end_stream,
                };
                Ok((step, paid))
            }
            Frame::Headers {
                stream,
                end_stream,
                end_headers,
                fragment,
                ..
            } => {
                self.assembly.begin(stream, end_stream);
                self.fragment(fragment, end_headers)
            }
            Frame::Continuation {
                end_headers,
                fragment,
                ..
            } => {
                self.assembly
                    .continuation(self.config.get_max_continuations())?;
                self.fragment(fragment, end_headers)
            }
            Frame::PriorityUpdate { prioritized, field } => {
                R::priority_update(self, prioritized, field)
            }
            Frame::Priority { .. } | Frame::Unknown { .. } => {
                Ok((Step::Nothing, self.ledger.control()?))
            }
            Frame::RstStream { stream, code } => {
                if let Some(paid) = self.stray(stream, OnStream::Cancel)? {
                    return Ok((Step::Nothing, paid));
                }
                let paid = match self.streams.get(&stream) {
                    // A client paid for the stream with a request of its own, and
                    // the server is done with a request that it has answered.
                    Some(s)
                        if s.sending() == Some(Body::Ended)
                            || R::unpaid_response(&s.role).is_none() =>
                    {
                        Paid::by(Bound::Stream)
                    }
                    _ => self.charge_reset(stream),
                };
                let Some(s) = self.streams.remove(&stream) else {
                    return Ok((Step::Nothing, paid));
                };
                if let Some(at) = R::unpaid_response(&s.role) {
                    // Part of the response may still wait in the
                    // output, where no slot stands for it any more.
                    self.count_answer(at)?;
                }
                // Body bytes the application still held go back to
                // the connection window.
                self.release_connection(s.credit.retire());
                self.events.push_back(Step::Reset {
                    stream,
                    outcome: Self::peer_outcome(&s, ResetCause::Peer(code)),
                });
                Ok((Step::Nothing, paid))
            }
            Frame::Settings(s) => {
                if s.is_ack() {
                    if self
                        .settings_unacked
                        .front()
                        .is_none_or(|end| *end > self.out.consumed)
                    {
                        return Err(ConnErrorKind::Protocol(Violation::UnsolicitedSettingsAck));
                    }
                    self.settings_unacked.pop_front();
                    self.side.settings_ack();
                    self.decoder.set_max_size(self.config.header_table_size);
                    return Ok((Step::Nothing, Paid::by(Bound::Once)));
                }
                let paid = if first {
                    Paid::by(Bound::Once)
                } else {
                    self.ledger.control()?
                };
                // A setting may repeat. Preserve intermediate evictions and
                // overflow checks in one pass, then visit each stream once.
                let initial = self.peer.initial_window_size;
                let mut peak = initial;
                let mut low = self.peer.header_table_size;
                for parameter in s.iter() {
                    // Value ranges are frame-local. These constraints depend
                    // on the sender and on all earlier settings, in wire order.
                    match parameter {
                        Parameter::EnablePush(true) if !R::accepts_push() => {
                            return Err(ConnErrorKind::Protocol(Violation::ServerEnabledPush));
                        }
                        Parameter::EnableConnectProtocol(false)
                            if self.peer.enable_connect_protocol =>
                        {
                            return Err(ConnErrorKind::Protocol(Violation::ConnectDisabled));
                        }
                        Parameter::NoRfc7540Priorities(value)
                            if !first && self.peer.no_rfc7540_priorities != value =>
                        {
                            return Err(ConnErrorKind::Protocol(Violation::PrioritiesChanged));
                        }
                        _ => {}
                    }
                    self.peer.apply_parameter(parameter);
                    low = low.min(self.peer.header_table_size);
                    peak = peak.max(self.peer.initial_window_size);
                }
                self.encoder.set_peer_max_size(low as usize);
                self.encoder
                    .set_peer_max_size(self.peer.header_table_size as usize);
                let final_size = self.peer.initial_window_size;
                if final_size != initial || peak != initial {
                    for st in self.streams.values_mut() {
                        st.send_window.shift(initial, peak, final_size)?;
                    }
                }
                self.answer(&Frame::Settings(frame::Settings::ack()))?;
                if final_size > initial {
                    self.check_writable = true;
                }
                Ok((Step::Nothing, paid))
            }
            Frame::PushPromise { .. } => Err(ConnErrorKind::Protocol(Violation::PushPromise)),
            Frame::Ping { ack, payload } => {
                if ack {
                    if self.probes.confirm(payload, self.out.consumed) {
                        return Ok((Step::Nothing, Paid::by(Bound::Once)));
                    }
                    if payload == SHUTDOWN_PING
                        && let Some(at) = self.side.shutdown_ack(self.out.consumed)
                    {
                        self.probes.acknowledged = self.probes.acknowledged.max(at);
                        if !self.is_cut_off() {
                            self.cut_off("");
                        }
                        return Ok((Step::Nothing, Paid::by(Bound::Once)));
                    }
                    // This ACK proves the peer read everything ahead of the
                    // adaptive PING. We use it only for the window sample and
                    // do not count it toward `acknowledged`. Confirming those
                    // same bytes costs the server at most one extra PING.
                    if payload == BDP_PING
                        && let Some(b) = &mut self.bdp
                        && b.can_ack(self.out.consumed)
                    {
                        if let Some(now) = now {
                            if let Some(window) = b.pong(now, self.windows.minimum()) {
                                self.grow_window(window);
                            }
                        } else {
                            b.abandon();
                        }
                        return Ok((Step::Nothing, Paid::by(Bound::Once)));
                    }
                    Ok((Step::Nothing, self.ledger.control()?))
                } else {
                    let paid = self.ledger.control()?;
                    self.answer(&Frame::Ping { ack: true, payload })?;
                    Ok((Step::Nothing, paid))
                }
            }
            Frame::GoAway {
                code, last_stream, ..
            } => {
                let paid = match self.peer_goaway {
                    None => {
                        self.events.push_back(Step::GoAway(code));
                        Paid::by(Bound::Once)
                    }
                    // The requests above the earlier one may have been sent
                    // again already.
                    Some(earlier) if last_stream > earlier.last_stream => {
                        return Err(ConnErrorKind::Protocol(Violation::GoAwayRaised));
                    }
                    Some(_) => self.ledger.control()?,
                };
                self.peer_goaway = Some(PeerGoAway { code, last_stream });
                R::left_out(self, code, last_stream);
                Ok((Step::Nothing, paid))
            }
            Frame::WindowUpdate { stream, increment } => {
                let FlowTarget::Stream(stream) = stream else {
                    let next = self.send_window.credit(increment)?;
                    let paid = self.ledger.update()?;
                    self.send_window = next;
                    self.check_writable = true;
                    return Ok((Step::Nothing, paid));
                };
                if let Some(paid) = self.stray(stream, OnStream::Update)? {
                    return Ok((Step::Nothing, paid));
                }
                let connection = self.send_window.available();
                let room = self.data_room();
                let s = self.streams.get_mut(&stream).expect("open stream");
                let Ok(next) = s.send_window.credit(increment) else {
                    return self.reset_for_peer(stream, StreamError::FlowControl, false);
                };
                let paid = self.ledger.update()?;
                s.send_window = next;
                if s.take_data_waiter(connection, room) {
                    return Ok((Step::Writable(stream), paid));
                }
                Ok((Step::Nothing, paid))
            }
        }
    }

    fn fragment(&mut self, fragment: &[u8], done: bool) -> Handled {
        let Some(Block {
            stream, end_stream, ..
        }) = self
            .assembly
            .append(fragment, self.config.get_max_header_block(), done)?
        else {
            return Ok((Step::Nothing, Paid::by(Bound::Block)));
        };
        // Decode first, whatever happens to the stream: the HPACK table must
        // stay in step with the peer's.
        let overflow = self
            .decoder
            .decode_collect(
                &self.assembly.bytes,
                &mut self.list,
                R::collect(self.streams.contains_key(&stream)),
            )
            .map_err(ConnErrorKind::Hpack)?;
        if let Some(paid) = self.stray(stream, OnStream::Fields(end_stream))? {
            return Ok((Step::Nothing, paid));
        }
        // RFC 9113 section 8.5 forbids HEADERS on a connected stream.
        // As with any stream error, decode the entire block before resetting.
        // After the peer's END_STREAM they are refused as on any stream.
        if self
            .streams
            .get(&stream)
            .is_some_and(|s| s.receiving() == Some(Body::Tunnel))
        {
            return self.reset_for_peer(
                stream,
                StreamError::Fields(Rejection::Malformed(Malformed::TunnelHeaders)),
                end_stream,
            );
        }
        R::headers(self, overflow, stream, end_stream)
    }
}
