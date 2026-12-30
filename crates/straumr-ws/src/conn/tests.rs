use super::lifecycle::{Phase, TransportEnd};
use crate::{
    CloseCode, Keepalive, MessageKind, Millis, SendRefusal, Tick, WsError,
    frame::{FrameHeader, Opcode, apply_mask},
};
use core::time::Duration;
use std::vec;
use straumr_crypto::rng::{RngError, entropy_source};

use super::*;

fn masked(opcode: u8, fin: bool, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let opcode = Opcode::from_u8(opcode).unwrap();
    FrameHeader::new(opcode, fin, payload.len() as u64)
        .with_mask([1, 2, 3, 4])
        .encode(&mut out)
        .unwrap();
    let start = out.len();
    out.extend_from_slice(payload);
    apply_mask(&mut out[start..], [1, 2, 3, 4], 0);
    out
}

mod delivery;
mod ending;
mod output;
mod storage;
mod timing;
