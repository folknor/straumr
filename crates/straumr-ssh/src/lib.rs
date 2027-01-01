//! Contracts between the SSH client, its drivers and the SFTP subsystem.
#![forbid(unsafe_code)]

pub mod blocking;
pub mod channel;
pub mod key_file;
pub mod limits;
pub mod login;
pub mod packet;
mod pump;
pub mod settings;
#[cfg(feature = "tokio")]
pub mod tokio;
pub mod wait;

pub mod exchange;
pub mod identification;
pub mod trust;
pub mod wire;
