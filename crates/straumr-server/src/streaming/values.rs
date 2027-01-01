//! What layers and handlers tell each other beside the message.
use super::Reply;
use std::{
    any::{Any, type_name},
    fmt, io,
};

/// One value for each type, attached to a [`Request`](crate::web::Request) by a layer
/// for what comes after it, or to a [`Reply`] for the layers around it. Give each
/// thing a type of its own, such as a `struct Tenant(String)`.
///
/// ```
/// use straumr_server::{BodyLimit, FinalStatus, Method, Response, web::{App, NoValue, headers}};
///
/// struct User(String);
///
/// let mut app = App::default();
/// app.route(Method::GET, "/me", BodyLimit(0), |req| async move {
///     // Without the layer this is a 500.
///     let user = req.value::<User>()?;
///     Ok::<_, NoValue>(Response::text(FinalStatus::OK, &user.0))
/// })
/// .layer(|mut req, next| async move {
///     if let Err(reply) = headers::require_bearer(&req.head(), b"secret") {
///         return reply;
///     }
///     req.values.insert(User("eve".into()));
///     next.run(req).await
/// });
/// ```
///
/// A reference that an async handler keeps over an `await` needs a value that is
/// [`Sync`]. Otherwise [`remove`](Self::remove) it, or clone what is in it, such as
/// an [`Arc`](std::sync::Arc).
#[derive(Default)]
pub struct Values(Vec<Value>);
struct Value {
    name: &'static str,
    value: Box<dyn Any + Send>,
}
/// Shows the types and none of the values.
impl fmt::Debug for Values {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|v| v.name))
            .finish()
    }
}
impl Values {
    pub fn new() -> Self {
        Self::default()
    }
    /// Attach a value, in place of the one of the same type, which is returned.
    pub fn insert<T: Any + Send>(&mut self, value: T) -> Option<T> {
        let before = self.remove().ok();
        self.0.push(Value {
            name: type_name::<T>(),
            value: Box::new(value),
        });
        before
    }
    pub fn get<T: Any + Send>(&self) -> Result<&T, NoValue> {
        let mut values = self.0.iter();
        values
            .find_map(|v| v.value.downcast_ref())
            .ok_or_else(NoValue::of::<T>)
    }
    pub fn get_mut<T: Any + Send>(&mut self) -> Result<&mut T, NoValue> {
        let mut values = self.0.iter_mut();
        values
            .find_map(|v| v.value.downcast_mut())
            .ok_or_else(NoValue::of::<T>)
    }
    /// Take a value out.
    pub fn remove<T: Any + Send>(&mut self) -> Result<T, NoValue> {
        let missing = NoValue::of::<T>;
        let at = self.0.iter().position(|v| v.value.is::<T>());
        let value = self.0.swap_remove(at.ok_or_else(missing)?).value;
        value.downcast().map(|value| *value).map_err(|_| missing())
    }
}

/// Nobody has attached a value of this type. That is a fault of the application,
/// such as a route outside of the set whose layer attaches it, so it turns into
/// a 500, with this error in [`Reply::error`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoValue(&'static str);
impl NoValue {
    pub(super) fn of<T>() -> Self {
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
impl std::error::Error for NoValue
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
impl From<NoValue> for Reply {
    fn from(error: NoValue) -> Self {
        io::Error::from(error).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn there_is_one_value_of_each_type() {
        struct Tenant(u32);
        let mut values = Values::new();
        assert_eq!(values.insert("a"), None);
        assert_eq!(values.insert("b"), Some("a"));
        assert!(values.insert(Tenant(1)).is_none());
        values.get_mut::<Tenant>().unwrap().0 += 1;
        assert_eq!(values.get::<&str>(), Ok(&"b"));
        assert_eq!(values.remove::<Tenant>().ok().unwrap().0, 2);
        let missing = values.get::<Tenant>().err().unwrap();
        assert!(missing.type_name().ends_with("Tenant"));
        assert_eq!(values.get_mut::<Tenant>().err(), Some(missing));
        assert_eq!(values.remove::<Tenant>().err(), Some(missing));
        assert_eq!(format!("{values:?}"), r#"["&str"]"#);
    }
}
