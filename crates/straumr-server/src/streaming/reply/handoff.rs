use super::*;
pub(crate) type Takeover = Box<dyn FnOnce(Upgraded<blocking::Stream>) -> io::Result<()> + Send>;
#[cfg(feature = "tokio")]
pub(crate) type TokioTakeover = Box<
    dyn FnOnce(
            Upgraded<crate::streaming::runtime::Stream>,
        ) -> crate::streaming::Task<io::Result<()>>
        + Send,
>;
pub(crate) type Opening = Box<
    dyn FnOnce(
            Upgraded<blocking::Stream>,
            blocking::Notify,
        ) -> io::Result<Box<dyn blocking::Session>>
        + Send,
>;
/// A driver makes its own [`Handoff`](crate::streaming::drive::Wire::Handoff) of those that it takes, and
/// refuses the others before the head is out.
pub(crate) enum Upgrade {
    State(Box<dyn Any + Send>),
    #[cfg(feature = "tokio")]
    Tokio(TokioTakeover),
    Takeover(Takeover),
    Session(Opening),
}
