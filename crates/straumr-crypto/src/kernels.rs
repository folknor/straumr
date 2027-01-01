//! Which kernels this process runs its primitives on.
//!
//! A guest whose hypervisor hides a CPU feature falls back to slower code, and nothing
//! else tells. What is told here comes from the decisions that the operations make, for
//! a key or a state made now.
//!
//! ```
//! use straumr_crypto::kernels::Primitive;
//!
//! for primitive in Primitive::ALL {
//!     println!("{primitive}: {}", primitive.selected());
//! }
//! ```
pub use crate::cpu::Isa;

use crate::cpu::observed::uncounted;
use core::fmt;

/// What a primitive runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Selection {
    /// Code for any CPU of the architecture.
    Portable,
    /// No kernel does both halves of the AEAD at once, so each runs on what
    /// [`selected`](Primitive::selected) says of it.
    TwoPass,
    /// A kernel for this instruction set.
    Kernel(Isa),
}

impl Selection {
    /// That of something that runs on a kernel for `token`, or else portably.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub(crate) fn of(token: Option<impl crate::cpu::Capability>) -> Self {
        token.map_or(Self::Portable, |token| Self::Kernel(Isa::of(token)))
    }
}

/// `portable`, `two-pass` or the [name](Isa::name) of the instruction set.
impl fmt::Display for Selection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Self::Portable => "portable",
            Self::TwoPass => "two-pass",
            Self::Kernel(isa) => isa.name(),
        })
    }
}

macro_rules! primitives {
    ($($(#[$doc:meta])+ $name:ident = $label:literal => $selected:expr,)+) => {
        /// What has kernels of its own. Each is asked for long inputs, but for those that
        /// name another size. Short inputs may take a weaker kernel or none.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Primitive {
            $($(#[$doc])+ $name,)+
        }

        impl Primitive {
            /// Each of them.
            pub const ALL: &'static [Self] = &[$(Self::$name),+];

            /// A name for logs, in lower case.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self { $(Self::$name => $label,)+ }
            }

            /// What it runs on, if a key or a state for it is made now.
            #[must_use]
            pub fn selected(self) -> Selection {
                uncounted(|| match self { $(Self::$name => $selected,)+ })
            }
        }
    };
}

primitives! {
    /// AES alone.
    Aes = "aes" => crate::cipher::selected::aes(),
    /// AES-GCM. The kernels of GHASH go with those of the whole: where this says
    /// `two-pass`, GHASH is portable.
    Gcm = "gcm" => crate::cipher::selected::gcm(),
    /// ChaCha20 alone.
    ChaCha20 = "chacha20" => crate::cipher::selected::chacha20(usize::MAX),
    /// Poly1305 alone.
    Poly1305 = "poly1305" => crate::cipher::selected::poly1305(usize::MAX),
    /// ChaCha20-Poly1305.
    ChaCha20Poly1305 = "chacha20poly1305" => crate::cipher::selected::chacha20poly1305(),
    /// SHA-1.
    Sha1 = "sha1" => crate::hash::selected::sha1(),
    /// SHA-256.
    Sha256 = "sha256" => crate::hash::selected::sha256(),
    /// SHA-512 and SHA-384.
    Sha512 = "sha512" => crate::hash::selected::sha512(usize::MAX),
    /// SHA-512 and SHA-384 over one block at a time, as HMAC and short messages need it.
    Sha512OneBlock = "sha512_one_block" => crate::hash::selected::sha512(1),
    /// The widest kernel for the independent SHAKE streams of ML-KEM and ML-DSA. Fewer
    /// streams can take a narrower one.
    KeccakWidest = "keccak_widest" => crate::hash::selected::keccak_widest(),
    /// Exponentiation modulo a prime of an RSA-2048 key.
    Montgomery = "montgomery" => crate::bignum::montgomery_selected(),
    /// X25519, the key pair as well as the agreement.
    X25519 = "x25519" => crate::ec::x25519_selected(),
}

impl fmt::Display for Primitive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.name())
    }
}

#[cfg(test)]
mod tests;
