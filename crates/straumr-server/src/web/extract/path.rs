//! The captures of a route as a type of the application's.
use super::{FromRequestParts, Params, Parts, Reply};
use crate::{ContentError, Format};
use serde::de::{
    self, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, IntoDeserializer, MapAccess,
    SeqAccess, VariantAccess, Visitor, value::StrDeserializer,
};
use std::{any::type_name, fmt, io};

/// The captures of the route, percent-decoded, as whatever `T` is:
///
/// - of one capture its value: a string, a number, a `bool`, an enum without payloads, or any
///   type that is read from a string, such as an address or an identifier of your own;
/// - a tuple or a list of all captures in the order of the path;
/// - a struct or a map of the captures by their names. A struct can leave some out, but for a
///   type with `deny_unknown_fields`.
///
/// Those of the prefixes that the route is mounted at are captures as well, and come first.
/// So a route that reads one by itself as `Path<u64>` cannot be mounted at `/:tenant` as it is.
/// A type that takes whatever there is, as an untagged enum does, sees a string if there is
/// one capture and a map if there are more.
///
/// The failure is a [`PathError`].
///
/// ```
/// use straumr_server::{BodyLimit, FinalStatus, Method, Response, web::{App, Request}};
/// use straumr_server::web::extract::{Path, typed};
///
/// let mut app = App::default();
/// let row = |Path((table, row)): Path<(String, u32)>| async move {
///     Response::text(FinalStatus::OK, &format!("{row} of {table}"))
/// };
/// app.route(Method::GET, "/tables/:table/:row", BodyLimit(0), typed(&(), row));
///
/// let get = |path| {
///     let request = Request::build(Method::GET, path).header("host", "localhost");
///     app.call_blocking(request.body("").unwrap())
/// };
/// let reply = get("/tables/a%20b/7");
/// assert_eq!(reply.response().body_bytes(), Some(&b"7 of a b"[..]));
/// assert_eq!(get("/tables/a/-7").response().status(), 400);
/// ```
#[derive(Clone, Copy, Debug)]
pub struct Path<T>(pub T);
impl<S: Sync, T: DeserializeOwned> FromRequestParts<S> for Path<T> {
    type Rejection = PathError;
    async fn from_request_parts(parts: &mut Parts<'_>, _: &S) -> Result<Self, PathError> {
        read(parts.params).map(Self)
    }
}

/// The captures of the route are not what [`Path`] was asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PathError {
    /// The client has asked for a path that the handler cannot use, which is a 400: a capture
    /// is no `T`, or is [malformed](ContentError::is_malformed). What a type of the
    /// application's says without naming a reason of the other kind is taken for this.
    Content(ContentError),
    /// The route does not have the captures that the type with this name asks for, or no
    /// capture can be one of its parts. That is a fault of the application, so it is a 500, with
    /// this error in [`Reply::error`].
    Route(TypeName),
}
/// The name of a type that [`Path`] was asked for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TypeName(&'static str);
impl TypeName {
    /// As [`type_name`] gives it.
    pub fn as_str(&self) -> &'static str {
        self.0
    }
}
impl fmt::Display for TypeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl fmt::Debug for TypeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Content(error) => error.fmt(f),
            Self::Route(name) => write!(f, "the captures of the route do not make a {name}"),
        }
    }
}
impl std::error::Error for PathError where Self: Send + Sync + 'static {}
impl From<PathError> for io::Error {
    fn from(error: PathError) -> Self {
        match error {
            PathError::Content(error) => crate::BodyError::from(error).into(),
            PathError::Route(_) => Self::other(error),
        }
    }
}
impl From<PathError> for Reply {
    fn from(error: PathError) -> Self {
        io::Error::from(error).into()
    }
}

fn read<T: DeserializeOwned>(params: &Params) -> Result<T, PathError> {
    // All of them, whichever `T` looks at, so that it does not matter in what order.
    let captures: Option<Vec<_>> = params
        .iter()
        .map(|(name, value)| Some((name, value.decode()?)))
        .collect();
    let captures =
        captures.ok_or_else(|| PathError::Content(ContentError::malformed(Format::Path)))?;
    T::deserialize(Captures(captures)).map_err(|error| match error {
        Error::Route => PathError::Route(TypeName(type_name::<T>())),
        // By now it is about what was made of the captures.
        Error::Captures | Error::Content => PathError::Content(ContentError::other(Format::Path)),
    })
}

/// Whose fault it is. A visitor can only be asked for one of a few reasons, and
/// which names or how many captures there are is known here, so those two are the route's.
/// Everything else can depend on what the client sent, and is taken for that.
#[derive(Debug)]
enum Error {
    Content,
    /// Only this module says so, of what no capture can be.
    Route,
    /// Somebody misses something, or has too much. From the visitor of all captures that is
    /// the route's fault, and from anybody else the value's.
    Captures,
}
impl Error {
    /// From whoever was given one value and nothing else.
    fn of_value(self) -> Self {
        match self {
            Self::Captures => Self::Content,
            other => other,
        }
    }
    /// From a visitor that was given all captures.
    fn of_all(self) -> Self {
        match self {
            Self::Captures => Self::Route,
            other => other,
        }
    }
}
// Nobody gets to see it.
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the path is not the expected one")
    }
}
impl std::error::Error for Error where Self: Send + Sync + 'static {}
impl de::Error for Error {
    fn custom<T: fmt::Display>(_: T) -> Self {
        Self::Content
    }
    fn invalid_length(_: usize, _: &dyn de::Expected) -> Self {
        Self::Captures
    }
    fn missing_field(_: &'static str) -> Self {
        Self::Captures
    }
    fn unknown_field(_: &str, _: &'static [&'static str]) -> Self {
        Self::Captures
    }
    fn duplicate_field(_: &'static str) -> Self {
        Self::Captures
    }
}

/// All captures.
struct Captures<'a>(Vec<(&'a str, String)>);
impl Captures<'_> {
    fn one(mut self) -> Result<Capture, Error> {
        match (self.0.pop(), self.0.pop()) {
            (Some((_, value)), None) => Ok(Capture(value)),
            _ => Err(Error::Route),
        }
    }
    fn list<'de, V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        let mut values = Values(self.0.into_iter());
        let made = visitor.visit_seq(&mut values).map_err(Error::of_all)?;
        // One that has not looked at all of them has asked for fewer.
        if values.0.len() > 0 {
            return Err(Error::Route);
        }
        Ok(made)
    }
    fn map<'de, V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        let fields = Fields {
            list: self.0.into_iter(),
            value: None,
        };
        visitor.visit_map(fields).map_err(Error::of_all)
    }
}
macro_rules! one {
    ($($method:ident)*) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
            self.one()?.$method(visitor)
        }
    )*};
}
impl<'de> Deserializer<'de> for Captures<'_> {
    type Error = Error;
    one! {
        deserialize_bool deserialize_char deserialize_str deserialize_string
        deserialize_bytes deserialize_byte_buf deserialize_identifier
        deserialize_i8 deserialize_i16 deserialize_i32 deserialize_i64 deserialize_i128
        deserialize_u8 deserialize_u16 deserialize_u32 deserialize_u64 deserialize_u128
        deserialize_f32 deserialize_f64
    }
    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        if self.0.len() == 1 {
            self.one()?.deserialize_any(visitor)
        } else {
            self.map(visitor)
        }
    }
    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        if self.0.is_empty() {
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }
    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        if self.0.is_empty() {
            visitor.visit_unit()
        } else {
            Err(Error::Route)
        }
    }
    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.deserialize_unit(visitor)
    }
    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        visitor: V,
    ) -> Result<V::Value, Error> {
        visitor.visit_newtype_struct(self)
    }
    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        self.list(visitor)
    }
    fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, Error> {
        // Before any value is looked at.
        if self.0.len() != len {
            return Err(Error::Route);
        }
        self.list(visitor)
    }
    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.deserialize_tuple(len, visitor)
    }
    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        self.map(visitor)
    }
    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.map(visitor)
    }
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.one()?.deserialize_enum(name, variants, visitor)
    }
    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_unit()
    }
}

struct Values<'a>(std::vec::IntoIter<(&'a str, String)>);
impl<'de> SeqAccess<'de> for &mut Values<'_> {
    type Error = Error;
    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Error> {
        let Some((_, value)) = self.0.next() else {
            return Ok(None);
        };
        seed.deserialize(Capture(value))
            .map(Some)
            .map_err(Error::of_value)
    }
    fn size_hint(&self) -> Option<usize> {
        Some(self.0.len())
    }
}
struct Fields<'a> {
    list: std::vec::IntoIter<(&'a str, String)>,
    value: Option<String>,
}
impl<'de> MapAccess<'de> for Fields<'_> {
    type Error = Error;
    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Error> {
        let Some((name, value)) = self.list.next() else {
            return Ok(None);
        };
        self.value = Some(value);
        let name: StrDeserializer<'_, Error> = name.into_deserializer();
        // The names are the route's, whatever is wrong with one.
        seed.deserialize(name).map(Some).map_err(|_| Error::Route)
    }
    fn next_value_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<T::Value, Error> {
        let value = self.value.take().ok_or(Error::Route)?;
        seed.deserialize(Capture(value)).map_err(Error::of_value)
    }
    fn size_hint(&self) -> Option<usize> {
        Some(self.list.len())
    }
}

/// The value of one capture.
struct Capture(String);
macro_rules! parsed {
    ($($method:ident $visit:ident)*) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
            visitor.$visit(self.0.parse().map_err(|_| Error::Content)?)
        }
    )*};
}
macro_rules! text {
    ($($method:ident)*) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
            visitor.visit_string(self.0)
        }
    )*};
}
/// What no single value can be.
macro_rules! never {
    ($($method:ident($($arg:ty),*))*) => {$(
        fn $method<V: Visitor<'de>>(self, $(_: $arg,)* _: V) -> Result<V::Value, Error> {
            Err(Error::Route)
        }
    )*};
}
impl<'de> Deserializer<'de> for Capture {
    type Error = Error;
    parsed! {
        deserialize_bool visit_bool deserialize_char visit_char
        deserialize_i8 visit_i8 deserialize_i16 visit_i16 deserialize_i32 visit_i32
        deserialize_i64 visit_i64 deserialize_i128 visit_i128
        deserialize_u8 visit_u8 deserialize_u16 visit_u16 deserialize_u32 visit_u32
        deserialize_u64 visit_u64 deserialize_u128 visit_u128
        deserialize_f32 visit_f32 deserialize_f64 visit_f64
    }
    text! { deserialize_any deserialize_str deserialize_string deserialize_identifier }
    never! {
        deserialize_unit() deserialize_unit_struct(&'static str)
        deserialize_seq() deserialize_tuple(usize) deserialize_tuple_struct(&'static str, usize)
        deserialize_map() deserialize_struct(&'static str, &'static [&'static str])
    }
    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_byte_buf(self.0.into_bytes())
    }
    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        self.deserialize_bytes(visitor)
    }
    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_some(self)
    }
    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        visitor: V,
    ) -> Result<V::Value, Error> {
        visitor.visit_newtype_struct(self)
    }
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        visitor.visit_enum(self)
    }
    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_unit()
    }
}
impl<'de> EnumAccess<'de> for Capture {
    type Error = Error;
    type Variant = Bare;
    fn variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<(T::Value, Bare), Error> {
        Ok((seed.deserialize(self)?, Bare))
    }
}
/// A variant that has its name alone. The client has chosen it, and another can be one that
/// needs no more.
struct Bare;
impl<'de> VariantAccess<'de> for Bare {
    type Error = Error;
    fn unit_variant(self) -> Result<(), Error> {
        Ok(())
    }
    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, _: T) -> Result<T::Value, Error> {
        Err(Error::Content)
    }
    fn tuple_variant<V: Visitor<'de>>(self, _: usize, _: V) -> Result<V::Value, Error> {
        Err(Error::Content)
    }
    fn struct_variant<V: Visitor<'de>>(
        self,
        _: &'static [&'static str],
        _: V,
    ) -> Result<V::Value, Error> {
        Err(Error::Content)
    }
}
