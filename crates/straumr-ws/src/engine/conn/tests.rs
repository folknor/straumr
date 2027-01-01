//! Keep the capacity, mask failure and diagnostics checks beside the
//! private state. The public delivery, closing and timer cases run in suite.
use crate::engine::frame::{FrameHeader, Opcode};
use crate::engine::{CloseCode, Keepalive, MessageKind, Moment, SendRefusal, Tick, WsError};
use core::time::Duration;
use std::vec;
use straumr_base::entropy::{EntropyError, entropy_source};

use super::*;

use straumr_test_ws::frames::client_frame as masked;

mod output;
mod storage;
mod timing;
