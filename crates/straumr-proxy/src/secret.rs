//! What holds a login, or something made of one, while this crate has it. All of it is
//! overwritten with zeros when it is dropped, replaced or outgrown.
use std::{fmt, ops::Deref};
use straumr_base::base64;
use straumr_base::wipe::Zeroizing;

/// A setting that can have a login in it, such as the URL of a proxy. `Debug` shows
/// nothing of it. The text is overwritten with zeros when this is dropped. That does
/// not reach copies made elsewhere before or after.
#[derive(Clone, Default)]
pub struct SecretText(Zeroizing<String>);

impl PartialEq for SecretText {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}
impl Eq for SecretText {}
impl std::hash::Hash for SecretText {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        (**self).hash(state);
    }
}
impl From<String> for SecretText {
    fn from(text: String) -> Self {
        Self(Zeroizing::new(text))
    }
}
impl From<&str> for SecretText {
    fn from(text: &str) -> Self {
        text.to_owned().into()
    }
}
impl Deref for SecretText {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}
impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretText(..)")
    }
}

/// What an [`Exchange`](crate::Exchange) has for the proxy. `Debug` shows how long it
/// is. The bytes are overwritten with zeros when this is dropped, so make one of the
/// bytes as soon as there are any.
#[derive(Clone)]
pub struct LoginToken(Zeroizing<Vec<u8>>);

impl From<Vec<u8>> for LoginToken {
    fn from(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }
}
impl From<Zeroizing<Vec<u8>>> for LoginToken {
    fn from(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }
}
impl Deref for LoginToken {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}
impl fmt::Debug for LoginToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LoginToken({} bytes)", self.len())
    }
}

/// A message or a header value that is being put together. A `Vec` that grows frees the
/// old block with what is in it. This one overwrites it first.
#[derive(Default)]
pub(crate) struct SecretBuf(Zeroizing<Vec<u8>>);

impl SecretBuf {
    pub fn with_capacity(capacity: usize) -> Self {
        Self(Zeroizing::new(Vec::with_capacity(capacity)))
    }

    fn make_room(&mut self, additional: usize) {
        if self.0.capacity() - self.0.len() < additional {
            let needed = self.0.len() + additional;
            let mut next = Self::with_capacity(needed.max(self.0.capacity() * 2));
            next.0.extend_from_slice(&self.0);
            *self = next;
        }
    }

    pub fn push(&mut self, bytes: &[u8]) {
        self.make_room(bytes.len());
        self.0.extend_from_slice(bytes);
    }

    pub fn push_base64(&mut self, bytes: &[u8]) {
        self.make_room(base64::encoded_len(bytes));
        self.0.extend(base64::groups(bytes).flatten());
    }

    /// For `write!`, which cannot fail here. The text goes straight into the buffer.
    pub fn write_fmt(&mut self, text: fmt::Arguments<'_>) {
        struct Direct<'a>(&'a mut SecretBuf);
        impl fmt::Write for Direct<'_> {
            fn write_str(&mut self, text: &str) -> fmt::Result {
                self.0.push(text.as_bytes());
                Ok(())
            }
        }
        fmt::Write::write_fmt(&mut Direct(self), text).expect("a buffer takes any text");
    }

    /// As the value of a field, marked sensitive. It is not copied, and overwritten when
    /// the last clone of the value goes.
    pub fn into_header(self) -> Result<http::HeaderValue, http::header::InvalidHeaderValue> {
        let mut value = http::HeaderValue::from_maybe_shared(bytes::Bytes::from_owner(self))?;
        value.set_sensitive(true);
        Ok(value)
    }
}
impl Deref for SecretBuf {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}
impl AsRef<[u8]> for SecretBuf {
    fn as_ref(&self) -> &[u8] {
        self
    }
}
impl straumr_http_core::Output for SecretBuf {
    fn put(&mut self, bytes: &[u8]) {
        self.push(bytes);
    }
    fn reserve(&mut self, additional: usize) {
        self.make_room(additional);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_buffer_grows_with_everything_in_it() {
        use ::base64::{Engine, engine::general_purpose::STANDARD};
        use straumr_http_core::Output;
        let mut buf = SecretBuf::default();
        let mut expected = Vec::new();
        for n in 0..200usize {
            let part = vec![b'a' + u8::try_from(n % 26).unwrap(); n % 7];
            buf.put(&part);
            expected.extend_from_slice(&part);
            buf.push_base64(&part);
            expected.extend_from_slice(STANDARD.encode(&part).as_bytes());
            write!(buf, "{n}");
            expected.extend_from_slice(n.to_string().as_bytes());
        }
        assert_eq!(*buf, *expected);
        // What is reserved is not moved again.
        buf.reserve(1000);
        let at = buf.as_ptr();
        buf.push(&[b'x'; 1000]);
        assert_eq!(buf.as_ptr(), at);
    }

    /// The value is the buffer itself, so nothing but the buffer has to be overwritten.
    #[test]
    fn a_header_value_is_the_buffer() {
        let mut buf = SecretBuf::with_capacity(64);
        buf.push(b"Basic ");
        buf.push_base64(b"u:p");
        let at = buf.as_ptr();
        let value = buf.into_header().unwrap();
        let clone = value.clone();
        assert_eq!((value.as_bytes().as_ptr(), &value), (at, &clone));
        assert_eq!(clone.as_bytes().as_ptr(), at);
        assert_eq!(value, "Basic dTpw");
        assert!(value.is_sensitive() && clone.is_sensitive());
        let mut bad = SecretBuf::default();
        bad.push(b"a\nb");
        assert!(bad.into_header().is_err());
    }

    #[test]
    fn nothing_is_shown() {
        let text = SecretText::from("http://user:hunter2@p");
        assert_eq!(format!("{text:?}"), "SecretText(..)");
        let token = LoginToken::from(b"hunter2".to_vec());
        assert_eq!(format!("{token:?}"), "LoginToken(7 bytes)");
    }
}
