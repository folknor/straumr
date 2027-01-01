//! Fixed engine and driver budgets for sizing connections. Sizes are in bytes
//! unless the name counts records, messages, extensions or key updates.
use crate::{stream::limits as driver, tls::limits as engine};
use core::{num::NonZeroU32, time::Duration};

pub const DEFAULT_CERTIFICATE_MESSAGE: usize = engine::DEFAULT_CERTIFICATE_MESSAGE;
pub const MIN_CERTIFICATE_MESSAGE: usize = engine::MIN_CERTIFICATE_MESSAGE;
pub const MAX_CERTIFICATE_MESSAGE: usize = engine::MAX_CERTIFICATE_MESSAGE;
pub const MAX_HANDSHAKE_MESSAGE: usize = engine::MAX_HANDSHAKE_MESSAGE.max();
pub const MAX_CLIENT_HELLO: usize = engine::MAX_CLIENT_HELLO.max();
pub const MAX_VERSION_SELECTION: usize = engine::MAX_VERSION_SELECTION.max();
pub const MAX_HRR_COOKIE_LEN: usize = engine::MAX_HRR_COOKIE_LEN.max();
pub const MAX_EXTENSIONS: usize = engine::MAX_EXTENSIONS.max();
pub const MAX_QUIET_BYTES: usize = engine::MAX_QUIET_BYTES.max();
pub const MAX_QUIET_MESSAGES: u16 = engine::MAX_QUIET_MESSAGES.max();
pub const MAX_EMPTY_RECORDS: u8 = engine::MAX_EMPTY_RECORDS.max();
pub const MAX_CONSECUTIVE_KEY_UPDATES: u32 = engine::MAX_CONSECUTIVE_KEY_UPDATES.max();
pub const MAX_PENDING_PLAINTEXT: usize = engine::MAX_PENDING_PLAINTEXT.max();
pub const MAX_PENDING_OUTPUT: usize = engine::MAX_PENDING_OUTPUT;
pub const REJECTED_EARLY_DATA_BUDGET: usize = engine::REJECTED_EARLY_DATA_BUDGET;
pub const SIGNER_LISTEN_BYTES: usize = driver::SIGNER_LISTEN_BYTES;
pub const SIGNER_FIRST_PAUSE: Duration = driver::SIGNER_FIRST_PAUSE;
pub const SIGNER_LONGEST_PAUSE: Duration = driver::SIGNER_LONGEST_PAUSE;
pub const SIGNER_PAUSE_PART: NonZeroU32 = driver::SIGNER_PAUSE_PART;
