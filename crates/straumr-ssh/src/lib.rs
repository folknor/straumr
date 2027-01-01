//! Contracts between the SSH client, its drivers and the SFTP subsystem.
#![forbid(unsafe_code)]

pub mod key_file;
pub mod limits;
pub mod packet;
pub mod settings;
pub mod wait;

pub mod exchange;
pub mod identification;
pub mod trust;
pub mod wire;
