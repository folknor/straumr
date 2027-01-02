//! Caller-driven SSH transport and repository stream drivers.

/// What the simplest server answers the opening message with.
#[cfg(test)]
pub(crate) const VERSION: &[u8] = &[0, 0, 0, 5, 2, 0, 0, 0, 3];

/// A session that is ready, with the account of its writer.
#[cfg(test)]
fn opened() -> (crate::session::Session, crate::session::OutputLog) {
    let mut session = crate::session::Session::new();
    session.take_output();
    let mut log = session.output_log().unwrap();
    session.receive_at(&mut &*VERSION, &log.arrival()).unwrap();
    assert!(session.is_ready());
    (session, log)
}

pub(crate) mod blocking;
mod packet;
mod subsystem;
#[cfg(feature = "tokio")]
pub mod tokio;
