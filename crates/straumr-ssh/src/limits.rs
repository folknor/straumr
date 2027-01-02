//! SSH protocol, driver and host store limits. Line lengths include terminators.
//! Byte budgets exclude allocator overhead.
use std::time::Duration;

pub const IDENTIFICATION: usize = 255;
pub const PRELINE: usize = 8 * 1024;
pub const PRELINES: usize = 1023;
pub const PRELINE_BYTES: usize = 64 * 1024;
/// SSH packet_length, including padding.
pub const PACKET: usize = 256 * 1024;
pub const TAG: usize = 16;
pub const WIRE: usize = 4 + PACKET + TAG;
/// A request payload and the encoded SHA-256 session identifier.
pub const SIGN_INPUT: usize = PACKET + 4 + 32;
pub const CONTROL_REPLIES: usize = 32;
pub const CONTROL_BYTES: usize = 64 * 1024;
pub const STDERR_TAIL: usize = 16 * 1024;
/// Retained bytes of an open failure or signal message.
pub const CHANNEL_DIAGNOSTIC: usize = 4096;
pub const BANNER_BYTES: usize = 16 * 1024;
pub const ATTEMPTS: usize = 6;
pub const WINDOW: usize = 2 * 1024 * 1024;
pub const CHANNEL_DATA: usize = 32 * 1024;
pub const REKEY_BYTES: u64 = 1 << 30;
/// Leave room for KEXINIT, method, guess, NEWKEYS and crossed traffic.
pub const REKEY_RESERVE: u32 = 64;
pub const KEY_AGE: Duration = Duration::from_secs(3600);
pub const SIGNER_RETRY: Duration = Duration::from_millis(10);
pub const READ_BUFFER: usize = 8192;
pub const HANDSHAKE: Duration = Duration::from_secs(30);
pub const LOGIN: Duration = Duration::from_secs(60);
pub const REKEY: Duration = Duration::from_secs(30);

/// Across all imports into one store, including comments and skipped entries.
pub const HOST_FILE: usize = 8 * 1024 * 1024;
pub const HOST_LINES: usize = 65536;
pub const HOST_LINE: usize = 128 * 1024;
pub const HOST_BLOB: usize = 64 * 1024;
pub const HOST_PATTERNS: usize = 65536;
pub const HOST_TOKEN: usize = 1024;
pub const HOST_NAME: usize = 253;
