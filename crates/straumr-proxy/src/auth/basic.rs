use crate::{Error, Proxy, Result, secret::SecretBuf};

impl Proxy {
    /// The `Proxy-Authorization: Basic` value of these credentials, for a
    /// client that sends absolute-form requests to the proxy itself.
    pub fn basic_authorization(&self) -> Result<Option<http::HeaderValue>> {
        let Some(c) = &self.credentials else {
            return Ok(None);
        };
        // RFC 7617 cannot express these, so the proxy would read another login.
        if c.user.contains(&b':')
            || c.user
                .iter()
                .chain(c.password.iter())
                .any(u8::is_ascii_control)
        {
            return Err(Error::Invalid(crate::InvalidInput::BasicCredentials));
        }
        let mut pair =
            straumr_crypto::Zeroizing::new(Vec::with_capacity(c.user.len() + 1 + c.password.len()));
        pair.extend_from_slice(&c.user);
        pair.push(b':');
        pair.extend_from_slice(&c.password);
        let mut value = SecretBuf::default();
        value.push(super::BASIC.as_bytes());
        value.push(b" ");
        value.push_base64(&pair);
        value
            .into_header()
            .map(Some)
            .map_err(|_| Error::Invalid(crate::InvalidInput::BasicCredentials))
    }
    /// Basic to send before any challenge. A login Basic cannot express is
    /// held back, since the challenge may still offer Digest or NTLM.
    pub(crate) fn preemptive_basic(&self) -> Option<http::HeaderValue> {
        self.basic_authorization().ok().flatten()
    }
}
