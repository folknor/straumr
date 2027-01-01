use super::{Digest, Sha256, Sha384, Sha512};
/// Evaluates an expression with the type of the digest that a [`HashId`](crate::hash::HashId)
/// stands for, which is how a digest known only at run time gets to a function that is generic
/// over it. The expression is compiled for each of them and has the same type for all.
///
/// ```
/// use straumr_crypto::{hash::{Digest, HashId}, with_digest};
///
/// let length = |hash: HashId| with_digest!(hash, D => D::digest(b"").as_ref().len());
/// assert_eq!(length(HashId::Sha384), 48);
/// ```
#[macro_export]
macro_rules! with_digest {
    ($hash:expr, $digest:ident => $body:expr) => {
        $crate::with_digest!(@rows dispatch ($hash, $digest, $body))
    };
    (@rows $action:ident $args:tt) => {
        $crate::with_digest! { @$action $args Sha256, Sha384, Sha512 }
    };
    (@dispatch ($hash:expr, $digest:ident, $body:expr) $($name:ident),+) => {
        match $hash {
            $($crate::hash::HashId::$name => {
                type $digest = $crate::hash::$name;
                $body
            })+
        }
    };
    (@declare ($callback:ident) $($name:ident),+) => {
        $callback! { $($name),+ }
    };
}

/// Associates a concrete digest with its registry identity.
pub trait IdentifiedDigest: Digest {
    /// The registry identity of this digest.
    const ID: HashId;
}

macro_rules! sha2_identities {
    ($($name:ident),+ $(,)?) => {
        /// Identified SHA-2 digests.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum HashId { $(#[doc = stringify!($name)] $name,)+ }
        impl HashId {
            /// All registered digests.
            pub const ALL: &'static [Self] = &[$(Self::$name),+];

            /// Compare digest identities in a constant expression.
            pub const fn same(self, other: Self) -> bool {
                match self {
                    $(Self::$name => matches!(other, Self::$name),)+
                }
            }

        }
        $(
            impl IdentifiedDigest for $name {
                const ID: HashId = HashId::$name;
            }
        )+

        impl HashId {
            /// Digest output length in bytes.
            pub const fn output_len(self) -> usize {
                match self {
                    $(Self::$name => $name::OUTPUT_LEN,)+
                }
            }
        }
    };
}

with_digest! { @rows declare (sha2_identities) }
