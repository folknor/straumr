//! Instrumentation and input formats shared with the fixture author.

pub mod alloc;
pub mod clock;
pub mod command;
pub mod common;
pub mod figure;
pub mod manifest;
#[cfg(target_os = "linux")]
pub mod mount;
pub mod network;
pub mod plan;
pub mod process;
pub mod procfs;
pub mod runtime;

pub mod fixture;
pub mod records;
pub mod scratch;
pub mod stats;
pub mod tools;
pub mod window;

pub mod wire;
