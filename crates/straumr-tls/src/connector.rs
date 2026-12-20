//! ureq 3 transport for use after TCP, a proxy tunnel or a custom transport.
use crate::{
    TlsStream,
    stream::invalid,
    tls::{Config, Connection, RootCertStore},
};
use alloc::{boxed::Box, vec};
use std::{
    fmt,
    io::{self, Read, Write},
    sync::Mutex,
};
use ureq::{
    Error,
    unversioned::transport::{
        Buffers, ConnectionDetails, Connector, LazyBuffers, NextTimeout, Transport,
        TransportAdapter,
        time::{Duration, Instant},
    },
};

/// By default loads the enabled root sets. Use with_roots for explicit trust.
#[derive(Clone, Default)]
pub struct TlsConnector {
    roots: Option<RootCertStore>,
    insecure: bool,
}
impl fmt::Debug for TlsConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsConnector")
            .field("insecure", &self.insecure)
            .finish_non_exhaustive()
    }
}
impl TlsConnector {
    pub fn with_roots(roots: RootCertStore) -> Self {
        Self {
            roots: Some(roots),
            insecure: false,
        }
    }
    /// Disables server authentication, allowing active interception.
    pub fn dangerously_accept_invalid_certificates(mut self) -> Self {
        self.insecure = true;
        self
    }
}
impl<T: Transport> Connector<T> for TlsConnector {
    type Out = Box<dyn Transport>;
    fn connect(
        &self,
        d: &ConnectionDetails,
        previous: Option<T>,
    ) -> Result<Option<Self::Out>, Error> {
        let Some(t) = previous else { return Ok(None) };
        if !d.needs_tls() || t.is_tls() {
            return Ok(Some(t.boxed()));
        }
        let host = d
            .uri
            .host()
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        let host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        let roots = match &self.roots {
            Some(r) => r.clone(),
            None if self.insecure => RootCertStore::new(),
            None => RootCertStore::configured()?,
        };
        let mut cfg = Config::builder()
            .os_rng()
            .roots(roots)
            .server_name(host)
            .alpn(vec![b"http/1.1".to_vec()]);
        if self.insecure {
            cfg = cfg.dangerously_accept_invalid_certificates()
        }
        let conn = Connection::client(&cfg.build()).map_err(invalid)?;
        let mut adapter = TransportAdapter::new(t.boxed(), d.current_time.clone());
        let mut timeout = d.timeout;
        if let (Duration::Exact(limit), Instant::Exact(start), Instant::Exact(now)) =
            (timeout.after, d.now, (d.current_time)())
        {
            let left = limit.saturating_sub(now.saturating_duration_since(start));
            if left.is_zero() {
                return Err(Error::Timeout(timeout.reason));
            }
            timeout.after = Duration::Exact(left);
        }
        adapter.set_timeout(timeout);
        let stream = TlsStream::new(adapter, conn)?;
        Ok(Some(Box::new(Secure {
            stream: Mutex::new(stream),
            buffers: LazyBuffers::new(d.config.input_buffer_size(), d.config.output_buffer_size()),
        })))
    }
}
// An outstanding external signing operation is Send but need not be Sync.
// Transport requires Sync, and all access here is exclusive.
struct Secure {
    stream: Mutex<TlsStream<TransportAdapter>>,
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
        let s = self.stream.get_mut().unwrap();
        s.get_mut().set_timeout(timeout);
        s.write_all(
            self.buffers
                .output()
                .get(..n)
                .ok_or(io::Error::from(io::ErrorKind::InvalidInput))?,
        )?;
        Ok(())
    }
    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, Error> {
        let s = self.stream.get_mut().unwrap();
        s.get_mut().set_timeout(timeout);
        let n = s.read(self.buffers.input_append_buf())?;
        self.buffers.input_appended(n);
        Ok(n > 0)
    }
    fn is_open(&mut self) -> bool {
        let s = self.stream.get_mut().unwrap();
        !s.connection().received_close_notify() && s.get_mut().get_mut().is_open()
    }
    fn is_tls(&self) -> bool {
        true
    }
}
