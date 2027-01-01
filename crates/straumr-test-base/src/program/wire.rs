//! Each operation has a one-byte tag and a length-prefixed operand.
//! Shared by the test library and the standalone target program.
use std::path::{Path, PathBuf};

pub fn plan(path: &Path) -> PathBuf {
    path.with_added_extension("plan")
}

pub const OUT: u8 = 1;
pub const ERR: u8 = 2;
pub const EXIT: u8 = 3;
pub const BLOCK: u8 = 4;
pub const ECHO: u8 = 5;
pub const CLOSE: u8 = 6;
pub const TERMINATE: u8 = 7;
pub const FLOOD: u8 = 8;
pub const ENV: u8 = 9;
pub const PID: u8 = 10;
pub const DELAY: u8 = 11;
pub const REQUIRE_LAST: u8 = 12;
