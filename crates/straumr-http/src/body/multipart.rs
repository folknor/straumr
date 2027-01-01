use super::*;
use crate::error::Unbuilt;
use straumr_base::entropy::EntropySource as _;
/// Streaming multipart/form-data with per-part length enforcement.
///
/// Its methods do not fail. The first part that cannot be sent takes the place of all
/// others, and [`RequestBuilder::multipart`] returns the error, which is about a request
/// that was never sent, as those of [`RequestBuilder`].
///
/// Names and file names are written as browsers do it, by the HTML standard: `"` is `%22`,
/// CR is `%0D` and LF is `%0A`, and nothing else is escaped, neither a backslash nor `%` itself. So a
/// server cannot tell `"` from `%22`. Every line break in a name, though not in a file name, becomes
/// CR LF first. Any other control character is a mistake.
#[must_use]
pub struct Multipart {
    entropy: straumr_base::entropy::SharedEntropy,
    parts: Result<Vec<(String, Body)>>,
}
impl Default for Multipart {
    fn default() -> Self {
        Self {
            entropy: straumr_base::entropy::SharedEntropy::default(),
            parts: Ok(Vec::new()),
        }
    }
}
impl Multipart {
    pub fn new() -> Self {
        Self::default()
    }
    /// Draws the boundary between the parts from `source` instead of the system's
    /// [`straumr_base::entropy::OsRng`], once, in [`RequestBuilder::multipart`]. Whoever can predict it can end a part
    /// from inside its content.
    // A setting of the client would come too late. The boundary is in the content type,
    // and a request is complete before a client sees it, so that an application can look
    // at its fields or sign them.
    pub fn with_entropy(mut self, source: straumr_base::entropy::SharedEntropy) -> Self {
        self.entropy = source;
        self
    }
    pub fn text(self, name: &str, value: impl Into<Vec<u8>>) -> Self {
        // The conversion is the caller's, and has no use any more.
        if self.parts.is_err() {
            return self;
        }
        self.part(
            name,
            None,
            "text/plain; charset=utf-8",
            Body::bytes(value.into()),
        )
    }
    pub fn part(mut self, name: &str, filename: Option<&str>, mime: &str, body: Body) -> Self {
        self.parts = self.parts.and_then(|mut parts| {
            parts.push((Self::head(name, filename, mime)?, body));
            Ok(parts)
        });
        self
    }
    fn head(name: &str, filename: Option<&str>, mime: &str) -> Result<String> {
        // A server that knows no escapes would take a quote behind a backslash for the end of
        // the name, and what follows for parameters.
        fn quote(s: &str) -> Result<String> {
            if s.chars()
                .any(|c| c.is_control() && !matches!(c, '\r' | '\n'))
            {
                return Err(Unbuilt::Invalid(BuildError::PartName).into());
            }
            Ok(s.replace('"', "%22")
                .replace('\r', "%0D")
                .replace('\n', "%0A"))
        }
        let name = name
            .replace("\r\n", "\n")
            .replace('\r', "\n")
            .replace('\n', "\r\n");
        HeaderValue::from_str(mime).map_err(|_| Unbuilt::Invalid(BuildError::PartType))?;
        let mut head = format!("Content-Disposition: form-data; name=\"{}\"", quote(&name)?);
        if let Some(file) = filename {
            head.push_str(&format!("; filename=\"{}\"", quote(file)?));
        }
        head.push_str(&format!("\r\nContent-Type: {mime}\r\n\r\n"));
        Ok(head)
    }
    pub(crate) fn finish(self) -> Result<(Body, String)> {
        let given = self.parts?;
        let mut salt = [0; 16];
        self.entropy
            .try_fill(&mut salt)
            .inspect_err(|_| {
                straumr_diagnostics::report!(straumr_diagnostics::EntropyEvent::EntropyUnavailable);
            })
            .map_err(Unbuilt::Random)?;
        let boundary = format!("straumr-{:032x}", u128::from_le_bytes(salt));
        let mut len = Some(0u64);
        let mut parts = std::collections::VecDeque::new();
        for (head, body) in given {
            let prefix = format!("--{boundary}\r\n{head}").into_bytes();
            len = len
                .zip(body.length())
                .and_then(|(n, m)| n.checked_add(m)?.checked_add(prefix.len() as u64 + 2));
            let bytes = |bytes| -> Reader { Box::new(Unread::new(bytes)) };
            parts.extend([
                bytes(Given::new(prefix)),
                body.open(),
                bytes(Given::new(&b"\r\n"[..])),
            ]);
        }
        let end = format!("--{boundary}--\r\n").into_bytes();
        len = len.and_then(|n| n.checked_add(end.len() as u64));
        parts.push_back(Box::new(Unread::new(Given::new(end))));
        Ok((
            Body::sourced(Parts(parts), len),
            format!("multipart/form-data; boundary={boundary}"),
        ))
    }
}
struct Parts(std::collections::VecDeque<Reader>);
impl BodySource for Parts {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        while let Some(r) = self.0.front_mut() {
            let n = std::task::ready!(r.poll_read(cx, buf))?;
            if n != 0 {
                return Poll::Ready(Ok(n));
            }
            self.0.pop_front();
        }
        Poll::Ready(Ok(0))
    }
}

#[cfg(test)]
mod tests {
    use super::Multipart;
    use straumr_base::entropy::{EntropyError, EntropySource, SharedEntropy};

    struct Hostile(bool);
    impl EntropySource for Hostile {
        fn try_fill(&self, _: &mut [u8]) -> Result<(), EntropyError> {
            assert!(!self.0, "draw");
            Err(EntropyError::Unavailable)
        }
    }
    impl Drop for Hostile {
        fn drop(&mut self) {
            panic!("drop");
        }
    }

    #[test]
    fn replacement_abandonment_and_failed_draw_contain_the_last_drop() {
        let form = Multipart::new().with_entropy(SharedEntropy::new(Hostile(false)));
        drop(form.with_entropy(SharedEntropy::new(Hostile(false))));
        assert!(
            Multipart::new()
                .with_entropy(SharedEntropy::new(Hostile(false)))
                .finish()
                .is_err()
        );
    }

    const CHILD: straumr_test_wait::child::Case<'static> =
        straumr_test_wait::child::Case::new("body::multipart::tests::draw_unwinds", "");

    #[test]
    fn dropping_the_source_during_unwind_survives() {
        let mut command = CHILD.command();
        command.ignored();
        command.run();
    }

    #[test]
    #[ignore = "double panic would abort the test process"]
    fn draw_unwinds() {
        let Some(entered) = CHILD.enter() else {
            return;
        };
        let panic = std::panic::catch_unwind(|| {
            let _result = Multipart::new()
                .with_entropy(SharedEntropy::new(Hostile(true)))
                .finish();
        })
        .unwrap_err();
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"draw"));
        entered.complete();
    }
}
