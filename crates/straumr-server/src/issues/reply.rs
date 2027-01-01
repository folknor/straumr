//! What can be wrong with a reply, or with what it is made of.
use std::{any::type_name, error::Error, fmt, io};

/// Nobody has attached a value of this type. That is a fault of the application,
/// such as a route outside of the set whose layer attaches it, so it turns into
/// a 500, with this error in [`Reply::outcome`](crate::web::Reply::outcome).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoValue(&'static str);
impl NoValue {
    pub(crate) fn of<T>() -> Self {
        Self(type_name::<T>())
    }
    /// The name of the type, as [`type_name`] gives it.
    pub fn type_name(&self) -> &'static str {
        self.0
    }
}
impl fmt::Display for NoValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "no value of type {} is attached", self.0)
    }
}
impl Error for NoValue
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for NoValue {}
impl From<NoValue> for io::Error {
    fn from(error: NoValue) -> Self {
        Self::other(error)
    }
}
/// A length supplied for HEAD or 304 cannot provide representation bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetadataOnly;
impl fmt::Display for MetadataOnly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("only a representation length was supplied")
    }
}
impl Error for MetadataOnly
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for MetadataOnly {}

/// A filtered upload error exceeded the settlement limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettledErrorTooLarge;
impl fmt::Display for SettledErrorTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("filtered upload error exceeds the settlement limit")
    }
}
impl Error for SettledErrorTooLarge
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for SettledErrorTooLarge {}

/// A single-line field contained a CR, LF or NUL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidField {
    Id,
    Name,
}
impl fmt::Display for InvalidField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let field = match self {
            Self::Id => "id",
            Self::Name => "name",
        };
        write!(f, "event {field} contains CR, LF or NUL")
    }
}
impl Error for InvalidField
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for InvalidField {}
impl From<InvalidField> for io::Error {
    fn from(error: InvalidField) -> Self {
        Self::new(io::ErrorKind::InvalidData, error)
    }
}

/// A producer caught an unwind through a write and tried to continue.
#[derive(Debug, Clone, Copy)]
pub struct ProducerPanicked;
impl std::fmt::Display for ProducerPanicked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a panic has broken off the body")
    }
}
impl std::error::Error for ProducerPanicked
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for ProducerPanicked {}
