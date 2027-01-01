//! Minimal ASN.1 DER (Distinguished Encoding Rules) reader and writer.
//!
//! Reads and writes key and certificate fields, including integers, booleans,
//! strings, object identifiers, sequences and sets. The [`Reader`] borrows
//! its input. Encoding helpers return owned buffers.

mod algorithm;
mod oid;
mod pem;
mod writer;
pub use writer::encode_unsigned;
pub use writer::{Encoded, Fields};
pub(crate) use writer::{SecretElement, SecretWriter};

pub use algorithm::{AlgorithmIdentifier, Parameters, algorithm_identifier};
pub use oid::{InvalidOidArcs, Oid, OidBuf};
pub(crate) use pem::private_candidate;
pub use pem::{
    CheckedPemLabel, CrlBoundary, InvalidPemLabel, PemBlock, PemBlocks, PemError, PemLabel,
    base64_decode, base64_decode_secret, base64_encode, pem_blocks, pem_decode, pem_decode_secret,
    pem_encode, pem_encode_secret,
};
pub use writer::{
    encode_bit_string, encode_boolean, encode_context, encode_enumerated, encode_integer,
    encode_null, encode_octet_string, encode_oid, encode_sequence, encode_string, encode_tlv,
};

mod error;
mod integer;
mod reader;
/// DER tag bytes for the supported types.
pub mod tag;
pub use error::{Error, Fault};
pub use integer::{SmallCode, UnsignedInteger, integer_magnitude, unsigned_integer, unsigned_u32};
pub(crate) use integer::{unsigned_at, unsigned_magnitude};
pub use reader::{DerElement, Reader, is_canonical_bit_string};
#[cfg(test)]
mod tests;
