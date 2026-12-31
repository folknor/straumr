//! Common identity and access to the original typed report.
use std::{any::Any, fmt, sync::Arc};
use straumr_base::ids::*;
/// Severity of a diagnostic, for the log adapter and for observers.
///
/// Errors indicate bugs, panics, fatal listener failures, or a private key or processor that
/// gives wrong results. Warnings call for operator attention to host resources, configuration or
/// data loss, and one of them says that a server has recovered from what another had warned of, so
/// that whoever hears of the one hears of the other. Routine activity and peer-triggered failures
/// stay at debug, including transport timeouts. The more severe is the greater.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Debug,
    Warn,
    Error,
}
impl Level {
    pub(crate) const ALL: &'static [Self] = &[Self::Debug, Self::Warn, Self::Error];
}

/// What an [`Event`] is about, by its number. Each kind counts for itself, and a number says
/// nothing but that two events that have it are about the same thing in this process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EventSubject {
    /// A connection of a client or of a server, which count together.
    Connection(ConnectionId),
    /// A session.
    Session(SessionId),
    /// The judgement of a peer's certificate in one handshake.
    Judgement(JudgementId),
    /// A server as a whole, or one of its listeners.
    Server(ServerId),
    Identity(IdentityGeneration),
    SocketBinding(BindingId),
    KeyLog(KeyLogId),
    /// A single invocation, also on late process reports after PID reuse.
    Helper(HelperId),
}

/// The common fields of a report. A client connection supplies its own subject.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Metadata {
    pub level: Level,
    pub subject: Option<EventSubject>,
    pub judgement: Option<JudgementId>,
    client: Option<ClientConnection>,
}
impl Metadata {
    pub const fn new(level: Level, subject: Option<EventSubject>) -> Self {
        Self {
            level,
            subject,
            judgement: None,
            client: None,
        }
    }
    pub const fn client(level: Level, connection: ClientConnection) -> Self {
        Self {
            client: Some(connection),
            ..Self::new(level, Some(EventSubject::Connection(connection.id)))
        }
    }
    pub const fn judged(mut self, id: Option<JudgementId>) -> Self {
        self.judgement = id;
        self
    }
    pub const fn client_connection(self) -> Option<ClientConnection> {
        self.client
    }
}

/// Implemented by each component's events. Only include facts safe for logs.
pub trait Report: Any + fmt::Debug + Send + Sync {
    fn metadata(&self) -> Metadata;
    fn fields(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result;
    /// A shared typed fact, when different components report the same outcome.
    fn fact(&self) -> Option<&dyn Any> {
        None
    }
}

trait Erased: Report {
    fn retain(&self) -> Event;
    fn equal(&self, other: &dyn Any) -> bool;
}
impl<T: Report + Copy + Eq> Erased for T {
    fn retain(&self) -> Event {
        Event::new(*self)
    }
    fn equal(&self, other: &dyn Any) -> bool {
        other.downcast_ref() == Some(self)
    }
}

macro_rules! view {
    () => {
        pub fn downcast_ref<T: Report>(&self) -> Option<&T> {
            (self.payload() as &dyn Any).downcast_ref()
        }
        pub fn get<T: Report + Copy>(&self) -> Option<T> {
            self.downcast_ref().copied()
        }
        pub fn fact<T: Any + Copy>(&self) -> Option<T> {
            self.payload().fact()?.downcast_ref().copied()
        }
        pub fn level(&self) -> Level {
            self.payload().metadata().level
        }
        pub fn subject(&self) -> Option<EventSubject> {
            self.payload().metadata().subject
        }
        pub fn judgement(&self) -> Option<JudgementId> {
            self.payload().metadata().judgement
        }
        pub fn client_connection(&self) -> Option<ClientConnection> {
            self.payload().metadata().client
        }
        pub fn line(&self) -> impl fmt::Display + '_ {
            line(self.payload())
        }
    };
}

/// An owned observation. Clones share the exact payload, including across threads.
#[derive(Clone)]
pub struct Event(Arc<dyn Erased>);
impl Event {
    pub fn borrow_event(&self) -> EventRef<'_> {
        EventRef(self.payload())
    }
    pub fn new(report: impl Report + Copy + Eq) -> Self {
        Self(Arc::new(report))
    }
    fn payload(&self) -> &dyn Erased {
        &*self.0
    }
    view!();
}

/// A borrowed report, including on paths where allocation has failed.
/// Keep a copy of a typed payload with `get`, or retain the entire event.
#[derive(Debug, Clone, Copy)]
pub struct EventRef<'a>(&'a dyn Erased);
impl<'a> EventRef<'a> {
    #[cfg(feature = "observer")]
    pub(crate) fn new(report: &'a (impl Report + Copy + Eq)) -> Self {
        Self(report)
    }
    fn payload(&self) -> &dyn Erased {
        self.0
    }
    /// Allocate an owned event for delivery on another thread.
    pub fn retain(self) -> Event {
        self.0.retain()
    }
    view!();
}
impl<T: Report + Eq> PartialEq<T> for EventRef<'_> {
    fn eq(&self, other: &T) -> bool {
        self.0.equal(other)
    }
}
impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}
impl PartialEq for Event {
    fn eq(&self, other: &Self) -> bool {
        self.0.equal(&*other.0)
    }
}
impl Eq for Event {}
impl<T: Report + Eq> PartialEq<T> for Event {
    fn eq(&self, other: &T) -> bool {
        self.0.equal(other)
    }
}

/// Bounded single line with identity before detail.
pub fn line(report: &dyn Report) -> impl fmt::Display + '_ {
    straumr_base::Line(fmt::from_fn(move |f| {
        let meta = report.metadata();
        if let Some(subject) = meta.subject {
            write!(f, "{subject:?} ")?;
        }
        if let Some(id) = meta.judgement
            && meta.subject != Some(EventSubject::Judgement(id))
        {
            write!(f, "judgement={id} ")?;
        }
        report.fields(f)
    }))
}

/// Declare facts and their severity and identity together. The optional field
/// after the metadata is also available through [`Event::fact`].
#[doc(hidden)]
#[macro_export]
macro_rules! events {
    ($event:ident {
        $(
            $(#[cfg($cfg:meta)])?
            $(#[doc = $doc:expr])*
            $name:ident $({
                $($(#[$field_doc:meta])* $field:ident: $ty:ty,)*
            })? => $meta:expr $(; $fact:ident)?,
        )+
    }) => {
        /// Reports emitted by this component.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum $event {
            $(
                $(#[cfg($cfg)])?
                $(#[doc = $doc])*
                $name $({ $($(#[$field_doc])* $field: $ty,)* })?,
            )+
        }

        impl $event {
            /// Severity and correlation fields.
            #[allow(unused_variables, reason = "metadata uses only identifying fields")]
            pub fn metadata(self) -> $crate::Metadata {
                match self {
                    $(
                        $(#[cfg($cfg)])?
                        Self::$name $({ $($field,)* })? => $meta,
                    )+
                }
            }
            /// Severity for observers and loggers.
            pub fn level(self) -> $crate::Level { self.metadata().level }
            /// The narrowest known identity.
            pub fn subject(self) -> Option<$crate::EventSubject> { self.metadata().subject }
            /// The judgement behind this observation.
            pub fn judgement(self) -> Option<$crate::JudgementId> { self.metadata().judgement }
            /// Which client dialled the connection.
            pub fn client_connection(self) -> Option<$crate::ClientConnection> {
                self.metadata().client_connection()
            }
            /// Bounded log representation.
            pub fn line(&self) -> impl ::core::fmt::Display + '_ { $crate::line(self) }
        }

        impl $crate::Report for $event {
            fn metadata(&self) -> $crate::Metadata { (*self).metadata() }

            fn fact(&self) -> Option<&dyn ::core::any::Any> {
                match self {
                    $(
                        $(#[cfg($cfg)])?
                        Self::$name { $($fact,)? .. } => $crate::events!(@fact $($fact)?),
                    )+
                }
            }

            fn fields(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                match self {
                    $(
                        $(#[cfg($cfg)])?
                        Self::$name $({ $($field,)* })? => {
                            f.write_str(stringify!($name))?;
                            $($(
                                write!(f, concat!(" ", stringify!($field), "={:?}"), $field)?;
                            )*)?
                            Ok(())
                        }
                    )+
                }
            }
        }
    };
    (@fact $fact:ident) => { Some($fact) };
    (@fact) => { None };
}
