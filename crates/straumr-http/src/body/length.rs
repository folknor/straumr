use super::*;
pub(super) struct Checked {
    source: Reader,
    left: Option<u64>,
    last: Option<u8>,
    health: Health,
}
/// A source that has given an error can say next that it has ended, and a body that is cut short
/// must never look whole.
enum Health {
    Ready,
    /// If a read begins like this, the one before it panicked.
    Polling,
    /// Every later read gives this as well.
    Failed(Error),
}
impl Checked {
    pub(super) fn confirmed(&self) -> bool {
        self.left == Some(0) && self.last.is_none()
    }
    pub(super) fn new(source: Reader, left: Option<u64>) -> Self {
        Self {
            source,
            left,
            last: None,
            health: Health::Ready,
        }
    }
}
impl BodySource for Checked {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match &self.health {
            Health::Ready => {}
            Health::Polling => {
                return Poll::Ready(Err(Error::request_body(RequestBodyFailure::Panicked)));
            }
            Health::Failed(error) => return Poll::Ready(Err(error.clone())),
        }
        self.health = Health::Polling;
        let read = self.poll_checked(cx, buf);
        self.health = match &read {
            Poll::Ready(Err(error)) => Health::Failed(error.clone()),
            _ => Health::Ready,
        };
        read
    }
}
impl Checked {
    fn poll_checked(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<Result<usize>> {
        // Do not put the last promised byte on the wire until EOF has
        // confirmed the length. Otherwise a fast final could mask an
        // overlong file, including a file embedded in a multipart body.
        let Some(left) = self.left else {
            return self.source.poll_read(cx, buf);
        };
        let missed = |mismatch| {
            Poll::Ready(Err(Error::request_body(RequestBodyFailure::Length(
                mismatch,
            ))))
        };
        if left == 0 && self.last.is_none() {
            let n = std::task::ready!(self.source.poll_read(cx, &mut [0]))?;
            return if n == 0 {
                Poll::Ready(Ok(0))
            } else {
                missed(BodyMismatch::Long)
            };
        }
        if self.last.is_none() {
            let n = std::task::ready!(self.source.poll_read(cx, buf))?;
            if n == 0 {
                return missed(BodyMismatch::Short);
            }
            if n as u64 > left {
                return missed(BodyMismatch::Long);
            }
            self.left = Some(left - n as u64);
            if (n as u64) < left {
                return Poll::Ready(Ok(n));
            }
            self.last = Some(buf[n - 1]);
            if n > 1 {
                return Poll::Ready(Ok(n - 1));
            }
        }
        let n = std::task::ready!(self.source.poll_read(cx, &mut [0]))?;
        if n != 0 {
            return missed(BodyMismatch::Long);
        }
        buf[0] = self.last.take().unwrap();
        self.source = Box::new(Unread::new(Given::new(Bytes::new())));
        Poll::Ready(Ok(1))
    }
}
