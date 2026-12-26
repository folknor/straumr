//! NEON, for the ChaCha20 kernel; the rules are those of the x86 list.
use super::isa_ops;
use core::arch::aarch64 as arch;
use core::arch::aarch64::*;

isa_ops! { Neon:
    fn vdupq_n_u32(a: u32) -> uint32x4_t;
    fn vaddq_u32(a: uint32x4_t, b: uint32x4_t) -> uint32x4_t;
    fn veorq_u32(a: uint32x4_t, b: uint32x4_t) -> uint32x4_t;
    fn vtrn1q_u32(a: uint32x4_t, b: uint32x4_t) -> uint32x4_t;
    fn vtrn2q_u32(a: uint32x4_t, b: uint32x4_t) -> uint32x4_t;
    fn vtrn1q_u64(a: uint64x2_t, b: uint64x2_t) -> uint64x2_t;
    fn vtrn2q_u64(a: uint64x2_t, b: uint64x2_t) -> uint64x2_t;
    fn veorq_u8(a: uint8x16_t, b: uint8x16_t) -> uint8x16_t;
    fn vqtbl1q_u8(a: uint8x16_t, b: uint8x16_t) -> uint8x16_t;
    fn vshlq_n_u32<const N: i32>(a: uint32x4_t) -> uint32x4_t;
    fn vsriq_n_u32<const N: i32>(a: uint32x4_t, b: uint32x4_t) -> uint32x4_t;
    fn vrev32q_u16(a: uint16x8_t) -> uint16x8_t;
    fn vreinterpretq_u16_u32(a: uint32x4_t) -> uint16x8_t;
    fn vreinterpretq_u32_u16(a: uint16x8_t) -> uint32x4_t;
    fn vreinterpretq_u8_u32(a: uint32x4_t) -> uint8x16_t;
    fn vreinterpretq_u32_u8(a: uint8x16_t) -> uint32x4_t;
    fn vreinterpretq_u64_u32(a: uint32x4_t) -> uint64x2_t;
    fn vreinterpretq_u8_u64(a: uint64x2_t) -> uint8x16_t;
}
