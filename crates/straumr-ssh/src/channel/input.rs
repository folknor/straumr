use super::*;
use wire::Reader;

impl<M> Channel<M> {
    /// One authenticated service payload and the mark from its first wire byte.
    /// Keep any later input upstream while ordinary data awaits consumption.
    /// A protocol error seals this service. Diagnostics remain available.
    pub fn input(&mut self, payload: &[u8], mark: M) -> Result<Event> {
        if self.phase == Phase::Failed {
            return Err(Error::Closed);
        }
        let result = self.dispatch(payload, mark);
        if result.is_err() {
            self.phase = Phase::Failed;
        }
        result
    }

    fn dispatch(&mut self, payload: &[u8], mark: M) -> Result<Event> {
        if payload.len() > limits::PACKET {
            return Err(Error::PacketSize);
        }
        let (&number, body) = payload.split_first().ok_or(wire::Error::Short)?;
        match number {
            80 => return global(body),
            90 => return refuse_open(body),
            91 | 92 if self.phase == Phase::Opening => return self.open(number, body),
            _ => {}
        }
        let Phase::Session(s) = &mut self.phase else {
            return Err(Error::Unexpected);
        };
        if self.end.peer_close {
            return Err(Error::Unexpected);
        }
        match number {
            93 => {
                let more = addressed(body, Reader::uint32)?;
                s.credit = s.credit.checked_add(more).ok_or(Error::Window)?;
            }
            94 | 95 if s.subsystem == Subsystem::Running && !self.end.peer_eof => {
                if number == 95 {
                    let (kind, bytes) = addressed(body, |r| Ok((r.uint32()?, r.string()?)))?;
                    self.receive.extended(kind, bytes)?;
                } else {
                    let bytes = addressed(body, Reader::string)?;
                    if !bytes.is_empty() {
                        if self.receive.data.is_some() {
                            return Err(Error::Unexpected);
                        }
                        self.receive.charge(bytes.len())?;
                        self.receive.data = Some(Incoming {
                            bytes: Zeroizing::new(bytes.to_vec()),
                            offset: 0,
                            mark,
                        });
                        return Ok(Event::Data);
                    }
                }
            }
            96 if !self.end.peer_eof => {
                addressed(body, |_| Ok(()))?;
                self.end.peer_eof = true;
                return Ok(Event::Eof);
            }
            97 => {
                addressed(body, |_| Ok(()))?;
                self.end.peer_close = true;
                self.end.close_due = true;
                return Ok(Event::Close);
            }
            98 => {
                let running = s.subsystem == Subsystem::Running;
                let peer = s.peer;
                return self.request(body, peer, running);
            }
            99 | 100 if s.subsystem == Subsystem::Requested => {
                addressed(body, |_| Ok(()))?;
                if number == 99 {
                    s.subsystem = Subsystem::Running;
                    return Ok(Event::Ready);
                }
                s.subsystem = Subsystem::Refused;
                self.end.close_due = true;
                return Ok(Event::Refused);
            }
            _ => return Err(Error::Unexpected),
        }
        Ok(Event::None)
    }

    fn open(&mut self, number: u8, body: &[u8]) -> Result<Event> {
        if number == 92 {
            let (reason, description) = addressed(body, |r| {
                let reason = r.uint32()?;
                let description = diagnostic(r)?;
                r.string()?;
                Ok((reason, description))
            })?;
            return Err(Error::OpenFailed {
                reason,
                description,
            });
        }
        let session = addressed(body, |r| {
            Ok(Session {
                peer: r.uint32()?,
                credit: r.uint32()?,
                maximum: r.uint32()?,
                subsystem: Subsystem::Needed,
            })
        })?;
        if session.maximum == 0 {
            return Err(Error::PacketSize);
        }
        self.phase = Phase::Session(session);
        Ok(Event::None)
    }

    fn request(&mut self, body: &[u8], peer: u32, running: bool) -> Result<Event> {
        let (reply, exit) = addressed(body, |r| {
            let name = r.name()?;
            let reply = r.boolean()?;
            let exit = match name {
                "exit-status" | "exit-signal" if !running || reply => {
                    return Err(wire::Error::Invalid);
                }
                "exit-status" => Some(Exit::Status(r.uint32()?)),
                "exit-signal" => {
                    let name = r.name()?.to_owned();
                    let core_dumped = r.boolean()?;
                    let message = diagnostic(r)?;
                    r.string()?;
                    Some(Exit::Signal {
                        name,
                        core_dumped,
                        message,
                    })
                }
                _ => {
                    r.rest();
                    None
                }
            };
            Ok((reply, exit))
        })?;
        if let Some(exit) = exit {
            if self.end.exit.is_some() {
                return Err(Error::Unexpected);
            }
            self.end.exit = Some(exit);
            return Ok(Event::Exit);
        }
        // Requests crossing our close cannot be answered on a closed channel.
        if reply && !self.end.sent_close && self.pending != Pending::Close {
            let mut failure = vec![100];
            failure.extend(peer.to_be_bytes());
            return Ok(Event::Reply(failure));
        }
        Ok(Event::None)
    }
}

fn addressed<'a, T>(
    body: &'a [u8],
    read: impl FnOnce(&mut Reader<'a>) -> wire::Result<T>,
) -> Result<T> {
    let (id, fields) = body.split_first_chunk::<4>().ok_or(wire::Error::Short)?;
    if *id != [0; 4] {
        return Err(Error::Recipient);
    }
    Ok(wire::decode(fields, read)?)
}

fn diagnostic(r: &mut Reader<'_>) -> wire::Result<Vec<u8>> {
    let text = r.string()?;
    Ok(text[..text.len().min(limits::CHANNEL_DIAGNOSTIC)].to_vec())
}

fn global(body: &[u8]) -> Result<Event> {
    let reply = wire::decode(body, |r| {
        r.name()?;
        let reply = r.boolean()?;
        r.rest();
        Ok(reply)
    })?;
    Ok(if reply {
        Event::Reply(vec![82])
    } else {
        Event::None
    })
}

fn refuse_open(body: &[u8]) -> Result<Event> {
    let (sender, reason) = wire::decode(body, |r| {
        let kind = r.name()?;
        let sender = r.uint32()?;
        r.uint32()?;
        r.uint32()?;
        let reason: u32 = match kind {
            "session" => 1,
            "x11" | "forwarded-tcpip" | "direct-tcpip" | "auth-agent@openssh.com" => {
                r.rest();
                1
            }
            _ => {
                r.rest();
                3
            }
        };
        Ok((sender, reason))
    })?;
    let mut failure = vec![92];
    failure.extend(sender.to_be_bytes());
    failure.extend(reason.to_be_bytes());
    failure.extend([0; 8]);
    Ok(Event::Reply(failure))
}
