//! Transport state for TLS over a ureq transport.
use super::{Failure, Secured, TlsConnector, UreqRole, UreqStage, destination, failure};
use crate::{
    Attempt, TlsStream,
    stream::transport_error,
    tls::{self, Connection},
};
use alloc::{boxed::Box, sync::Arc};
use std::{
    fmt,
    io::{self, Read, Write},
};
use straumr_base::Exclusive;
use ureq::{
    Error, Timeout,
    unversioned::transport::{
        Buffers, ConnectionDetails, Connector, LazyBuffers, NextTimeout, Transport,
        time::{Duration, Instant},
    },
};

impl<T: Transport> Connector<T> for TlsConnector {
    type Out = Box<dyn Transport>;
    fn connect(
        &self,
        d: &ConnectionDetails,
        previous: Option<T>,
    ) -> Result<Option<Self::Out>, Error> {
        let role = self
            .proxy_resolver
            .as_ref()
            .map_or(UreqRole::Unknown, |resolver| resolver.role(d));
        super::check_buffers(d.config, role)?;
        let Some(t) = previous else { return Ok(None) };
        if t.is_tls() {
            return Ok(Some(t.boxed()));
        }
        let Some((name, port)) = destination(d.uri).map_err(|e| e.at(role, UreqStage::Name))?
        else {
            return Ok(Some(t.boxed()));
        };
        let cfg = self.config.with_server_name(name.clone());
        // The host is the caller's to add to an error.
        let conn = Connection::client(&cfg).map_err(tls::Error::into_io);
        let conn = conn.map_err(|error| Failure::Stream(error).at(role, UreqStage::Handshake))?;
        let wire = Wire {
            transport: t.boxed(),
            budget: Budget::connecting(d),
            write_failed: false,
        };
        wire.budget.remaining()?;
        let mut stream = TlsStream::new(wire, conn)
            .map_err(|e| reported(e.into_io(), role, UreqStage::Handshake))?;
        if let Some(observer) = &self.observer
            && let Some(handshake) = stream.connection().handshake_info()
        {
            straumr_base::ambient::foreign(|| {
                observer(&Secured {
                    server_name: &name,
                    port,
                    handshake,
                });
            });
        }
        // Finishing the handshake and reporting it may have taken the last
        // of the connect budget after the final transport operation.
        stream.get_mut().budget.remaining()?;
        Ok(Some(Box::new(Secure {
            role,
            stream: Exclusive::new(stream),
            buffers: LazyBuffers::new(d.config.input_buffer_size(), d.config.output_buffer_size()),
        })))
    }
}
/// ureq's transport as TLS needs it. ureq gives its timeouts the kind `Other`,
/// and what TLS may ask for again goes by the kind.
struct Wire {
    transport: Box<dyn Transport>,
    budget: Budget,
    write_failed: bool,
}

struct Budget {
    clock: Arc<dyn Fn() -> Instant + Send + Sync>,
    started: Instant,
    timeout: NextTimeout,
}

impl Budget {
    fn connecting(d: &ConnectionDetails) -> Self {
        Self {
            clock: Arc::clone(&d.current_time),
            started: d.now,
            timeout: d.timeout,
        }
    }

    /// The clock is that of the agent, and can be the application's.
    fn now(&self) -> Instant {
        straumr_base::ambient::foreign(|| (self.clock)())
    }

    // During setup the start is the one supplied by ureq. Its public
    // TransportAdapter::set_timeout would start the clock over.
    fn remaining(&self) -> Result<NextTimeout, Error> {
        let mut timeout = self.timeout;
        if let Duration::Exact(limit) = timeout.after {
            let now = self.now();
            let elapsed = match (self.started, now) {
                (Instant::Exact(start), Instant::Exact(end)) => {
                    end.saturating_duration_since(start)
                }
                _ if now > self.started => limit,
                _ => core::time::Duration::ZERO,
            };
            if elapsed >= limit {
                return Err(Error::Timeout(timeout.reason));
            }
            timeout.after = Duration::Exact(limit - elapsed);
        }
        Ok(timeout)
    }

    fn begin_operation(&mut self, timeout: NextTimeout) {
        self.started = self.now();
        self.timeout = timeout;
    }
}

/// The limit that ureq's `error` says has run out.
fn timeout(error: &io::Error) -> Option<Timeout> {
    match failure::carried(error)? {
        Error::Timeout(reason) => Some(*reason),
        _ => None,
    }
}

impl Read for Wire {
    /// ureq goes on after some of its timeouts: it sends the body if no `100
    /// Continue` has come in time.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.budget
            .remaining()
            .and_then(|timeout| self.transport.maybe_await_input(timeout))
            .map_err(Error::into_io)
            .map_err(|error| match timeout(&error) {
                Some(reason) => io::Error::new(io::ErrorKind::TimedOut, Error::Timeout(reason)),
                None => error,
            })?;
        let buffers = self.transport.buffers();
        let input = buffers.input();
        let n = input.len().min(buf.len());
        buf[..n].copy_from_slice(&input[..n]);
        buffers.input_consume(n);
        Ok(n)
    }
}
impl Write for Wire {
    /// A transport of ureq is given a block whole and cannot say how much of
    /// it is gone, so no failure of its can be made up for by a second try.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.write_failed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let output = self.transport.buffers().output();
        let n = output.len().min(buf.len());
        output[..n].copy_from_slice(&buf[..n]);
        self.budget
            .remaining()
            .and_then(|timeout| self.transport.transmit_output(n, timeout))
            .map_err(|error| {
                self.write_failed = true;
                let error = error.into_io();
                match straumr_host::stream::after_write(&error) {
                    straumr_host::stream::AfterWrite::Final => error,
                    // TLS would come back with the rest of a block that is given up.
                    straumr_host::stream::AfterWrite::Interrupted
                    | straumr_host::stream::AfterWrite::NoRoom
                    | straumr_host::stream::AfterWrite::Deferred => io::Error::new(
                        straumr_host::stream::lasting(error.kind()),
                        Error::Io(error),
                    ),
                }
            })?;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Only a suspended read can give ureq permission to go on after Await100.
fn project<T>(call: Attempt<T>, role: UreqRole, stage: UreqStage) -> Result<T, Error> {
    match call {
        Attempt::Done(value) => Ok(value),
        Attempt::Later { reason, .. } => match timeout(&reason) {
            Some(limit) => Err(Error::Timeout(limit)),
            None => Err(Failure::Stream(reason).at(role, stage)),
        },
        Attempt::Failed(error) => Err(reported(error.into_io(), role, stage)),
    }
}

fn reported(error: io::Error, role: UreqRole, stage: UreqStage) -> Error {
    match transport_error(&error).and_then(timeout) {
        // An answer to the peer could not be sent in that time. For ureq this
        // limit would be the signal to send the body, on a stream that is over.
        Some(Timeout::Await100) | None => Failure::Stream(error).at(role, stage),
        Some(reason) => Error::Timeout(reason),
    }
}

// An outstanding external signing operation is Send but need not be Sync.
// Transport requires Sync, and all access here is exclusive.
struct Secure {
    role: UreqRole,
    stream: Exclusive<TlsStream<Wire>>,
    buffers: LazyBuffers,
}
impl fmt::Debug for Secure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("straumr TLS")
    }
}
impl Transport for Secure {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }
    fn transmit_output(&mut self, n: usize, timeout: NextTimeout) -> Result<(), Error> {
        let s = self.stream.get_mut();
        s.get_mut().budget.begin_operation(timeout);
        let mut bytes = self
            .buffers
            .output()
            .get(..n)
            .ok_or(io::Error::from(io::ErrorKind::InvalidInput))?;
        while !bytes.is_empty() {
            let sent = project(s.try_write(bytes), self.role, UreqStage::Write)?;
            bytes = &bytes[sent..];
        }
        // The stream has taken the last record even if the transport has not.
        // ureq starts another clock after this.
        project(s.try_flush(), self.role, UreqStage::Flush)
    }
    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, Error> {
        let s = self.stream.get_mut();
        s.get_mut().budget.begin_operation(timeout);
        let n = project(
            s.try_read(self.buffers.input_append_buf()),
            self.role,
            UreqStage::Read,
        )?
        .count();
        self.buffers.input_appended(n);
        Ok(n > 0)
    }
    fn is_open(&mut self) -> bool {
        let s = self.stream.get_mut();
        // ureq probes the socket and checks its HTTP buffer. Account for
        // read-ahead between those two, including the transport under TLS.
        if !self.buffers.input().is_empty() || !s.reusable_client() {
            return false;
        }
        let wire = &mut s.get_mut().transport;
        wire.buffers().input().is_empty() && wire.is_open()
    }
    fn is_tls(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The transport cannot say how much of the block is out, so no mark of its error may grant
    /// another call. The limits of ureq are known as before.
    #[test]
    fn a_block_that_failed_is_not_offered_again() {
        struct Fails(LazyBuffers, Option<Error>);
        impl fmt::Debug for Fails {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("Fails")
            }
        }
        impl Transport for Fails {
            fn buffers(&mut self) -> &mut dyn Buffers {
                &mut self.0
            }
            fn transmit_output(&mut self, _: usize, _: NextTimeout) -> Result<(), Error> {
                Err(self.1.take().expect("one call"))
            }
            fn await_input(&mut self, _: NextTimeout) -> Result<bool, Error> {
                Ok(false)
            }
            fn is_open(&mut self) -> bool {
                true
            }
        }
        for (error, limit) in [
            (Error::Io(straumr_host::stream::deferred()), None),
            (Error::Io(io::ErrorKind::WouldBlock.into()), None),
            (Error::Io(io::ErrorKind::Interrupted.into()), None),
            (Error::Timeout(Timeout::Await100), Some(Timeout::Await100)),
        ] {
            let mut wire = Wire {
                transport: Box::new(Fails(LazyBuffers::new(16, 16), Some(error))),
                budget: Budget {
                    clock: Arc::new(Instant::now),
                    started: Instant::now(),
                    timeout: NextTimeout {
                        after: Duration::NotHappening,
                        reason: Timeout::Global,
                        ..Default::default()
                    },
                },
                write_failed: false,
            };
            let error = wire.write(b"x").unwrap_err();
            assert!(matches!(
                straumr_host::stream::after_write(&error),
                straumr_host::stream::AfterWrite::Final
            ));
            let known = match failure::carried(&error) {
                Some(Error::Timeout(reason)) => Some(*reason),
                _ => None,
            };
            assert_eq!(known, limit);
        }
    }

    #[test]
    fn ureq_budget_boundaries() {
        let start = Instant::now();
        let second = Duration::from_secs(1);
        let remaining = |started, now, after| {
            Budget {
                clock: Arc::new(move || now),
                started,
                timeout: NextTimeout {
                    after,
                    reason: Timeout::Connect,
                    ..Default::default()
                },
            }
            .remaining()
            .map(|t| t.after)
        };
        for (a, b, limit) in [
            (start, start, Duration::from_secs(0)),
            (start, start + second, second),
            (Instant::AlreadyHappened, start, second),
            (start, Instant::NotHappening, second),
        ] {
            assert!(matches!(
                remaining(a, b, limit),
                Err(Error::Timeout(Timeout::Connect))
            ));
        }
        assert_eq!(remaining(start + second, start, second).unwrap(), second);
        assert_eq!(
            remaining(start, Instant::AlreadyHappened, second).unwrap(),
            second
        );
        assert_eq!(
            remaining(start, Instant::NotHappening, Duration::NotHappening).unwrap(),
            Duration::NotHappening
        );
    }
}
