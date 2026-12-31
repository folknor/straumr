use crate::{HandshakeError as Error, HandshakeResult as Result, Proxy, secret::SecretBuf};

impl Proxy {
    /// The `Proxy-Authorization: Basic` value of these credentials, for a
    /// client that sends absolute-form requests to the proxy itself.
    /// Returns `None` unless this HTTP(S) proxy has a configured password.
    pub fn basic_authorization(&self) -> Result<Option<http::HeaderValue>> {
        self.http_password()
            .map(crate::Credentials::basic)
            .transpose()
    }
}
impl crate::Credentials {
    pub(crate) fn basic(&self) -> Result<http::HeaderValue> {
        // RFC 7617 cannot express these, so the proxy would read another login.
        if self.user.contains(&b':')
            || self
                .user
                .iter()
                .chain(self.password.iter())
                .any(u8::is_ascii_control)
        {
            return Err(Error::Invalid(crate::HandshakeInput::BasicCredentials));
        }
        let mut pair = straumr_base::wipe::Zeroizing::new(Vec::with_capacity(
            self.user.len() + 1 + self.password.len(),
        ));
        pair.extend_from_slice(&self.user);
        pair.push(b':');
        pair.extend_from_slice(&self.password);
        let mut value = SecretBuf::default();
        value.push(super::BASIC.as_bytes());
        value.push(b" ");
        value.push_base64(&pair);
        value
            .into_header()
            .map_err(|_| Error::Invalid(crate::HandshakeInput::BasicCredentials))
    }
}
