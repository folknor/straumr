use super::{H384, H512, Sha512Compression};
use crate::hash::{Digest, merkle_damgard::MdBuffer};
/// Generates a SHA-512-variant type with the given IV and output length.
macro_rules! sha512_variant {
    ($(#[$meta:meta])* $name:ident, $iv:expr, $out:literal, $fn_name:ident, $fn_doc:literal) => {
        $(#[$meta])*
        #[derive(Clone)]
        pub struct $name {
            state: MdBuffer<128, Sha512Compression>,
        }

        crate::hash::merkle_damgard::keyed_digest!($name, Sha512Compression, $iv, 128, [u64;8], $out);

        impl Digest for $name {
            type Output = [u8; $out];
            type Block = [u8; 128];

            #[inline]
            fn new() -> Self {
                $name {
                    state: MdBuffer::new($iv),
                }
            }



            #[inline]
            fn update(&mut self, data: &[u8]) {
                self.state.update(data);
            }

            #[inline]
            fn finalize_into(self, out: &mut [u8; $out]) {
                self.state.finalize_into(out);
            }
        }

        #[doc = $fn_doc]
        #[inline]
        pub fn $fn_name(data: &[u8]) -> [u8; $out] {
            $name::digest(data)
        }

    };
}

sha512_variant!(
    /// The SHA-512 hash function.
    Sha512,
    H512,
    64,
    sha512,
    "Computes the SHA-512 digest of `data`."
);
sha512_variant!(
    /// The SHA-384 hash function (SHA-512 with a different IV, truncated to 384 bits).
    Sha384,
    H384,
    48,
    sha384,
    "Computes the SHA-384 digest of `data`."
);
