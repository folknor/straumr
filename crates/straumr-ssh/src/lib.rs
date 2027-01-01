//! Contracts between the SSH client, its drivers and the SFTP subsystem.
#![forbid(unsafe_code)]

pub mod limits;
pub mod packet;
pub mod settings;
pub mod wait;
