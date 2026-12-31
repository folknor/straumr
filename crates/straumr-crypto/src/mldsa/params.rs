//! FIPS 204 parameter rows and the dimensions derived from them.
use super::poly::{N, Q};

#[derive(Clone, Copy)]
pub(super) enum Eta {
    Two,
    Four,
}

impl Eta {
    pub(super) const fn value(self) -> i32 {
        match self {
            Self::Two => 2,
            Self::Four => 4,
        }
    }

    pub(super) const fn bits(self) -> usize {
        match self {
            Self::Two => 3,
            Self::Four => 4,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Gamma2 {
    Div88,
    Div32,
}

impl Gamma2 {
    pub(super) const fn value(self) -> i32 {
        match self {
            Self::Div88 => (Q - 1) / 88,
            Self::Div32 => (Q - 1) / 32,
        }
    }

    pub(super) const fn bits(self) -> usize {
        match self {
            Self::Div88 => 6,
            Self::Div32 => 4,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Params {
    pub(super) k: usize,
    pub(super) l: usize,
    pub(super) eta: Eta,
    pub(super) tau: u8,
    pub(super) z_bits: usize,
    pub(super) gamma2: Gamma2,
    pub(super) omega: usize,
    pub(super) commitment: usize,
}

macro_rules! parameter_sets {
    ($($set:ident, $oid:ident => $params:expr;)+) => {
        /// FIPS 204 parameter sets.
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
        pub enum ParameterSet { $(#[doc = stringify!($set)] $set,)+ }

        impl ParameterSet {
            pub(crate) const ALL: &'static [Self] = &[$(Self::$set,)+];

            pub(super) const fn params(self) -> Params {
                match self { $(Self::$set => $params,)+ }
            }

            /// RFC 9881 identifier shared by keys and signatures.
            pub const fn oid(self) -> crate::der::Oid<'static> {
                match self { $(Self::$set => crate::algorithm_oid::$oid,)+ }
            }
        }
    }
}

parameter_sets! {
    MlDsa44, ID_ML_DSA_44 => Params {
        k: 4, l: 4, eta: Eta::Two, tau: 39, z_bits: 18,
        gamma2: Gamma2::Div88, omega: 80, commitment: 32,
    };
    MlDsa65, ID_ML_DSA_65 => Params {
        k: 6, l: 5, eta: Eta::Four, tau: 49, z_bits: 20,
        gamma2: Gamma2::Div32, omega: 55, commitment: 48,
    };
    MlDsa87, ID_ML_DSA_87 => Params {
        k: 8, l: 7, eta: Eta::Two, tau: 60, z_bits: 20,
        gamma2: Gamma2::Div32, omega: 75, commitment: 64,
    };
}

impl ParameterSet {
    /// Raw public key size in bytes.
    pub const fn public_key_len(self) -> usize {
        self.params().public().t1.end
    }
    /// Expanded private key size in bytes.
    pub const fn expanded_key_len(self) -> usize {
        self.params().expanded().low.end
    }
    /// Exact signature size in bytes.
    pub const fn signature_len(self) -> usize {
        self.params().signature().ends.end
    }
}

pub(super) const ROUND_BITS: usize = 13;
pub(super) const LOW_OFFSET: i32 = 1 << (ROUND_BITS - 1);
pub(super) const T1_BITS: usize = (i32::BITS - Q.leading_zeros()) as usize - ROUND_BITS;
pub(super) const T1_BYTES: usize = N * T1_BITS / 8;
pub(super) const T0_BYTES: usize = N * ROUND_BITS / 8;
pub(super) const W1_MAX_BYTES: usize = scratch_sizes().0;
pub(super) const Z_MAX_BYTES: usize = scratch_sizes().1;
/// The longest vector of masks.
pub(super) const L_MAX: usize = scratch_sizes().2;

const fn scratch_sizes() -> (usize, usize, usize) {
    let (mut w, mut z, mut l) = (0, 0, 0);
    let mut sets = ParameterSet::ALL;
    while let [set, rest @ ..] = sets {
        let p = set.params();
        if p.w_bytes() > w {
            w = p.w_bytes();
        }
        if p.z_bytes() > z {
            z = p.z_bytes();
        }
        if p.l > l {
            l = p.l;
        }
        sets = rest;
    }
    (w, z, l)
}

impl Params {
    pub(super) const fn noise_bytes(self) -> usize {
        N * self.eta.bits() / 8
    }
    pub(super) const fn z_bytes(self) -> usize {
        N * self.z_bits / 8
    }
    pub(super) const fn w_bytes(self) -> usize {
        N * self.gamma2.bits() / 8
    }
    pub(super) fn gamma1(self) -> i32 {
        1 << (self.z_bits - 1)
    }
    pub(super) fn response_limit(self) -> i32 {
        self.gamma1() - self.beta()
    }
    pub(super) fn beta(self) -> i32 {
        self.eta.value() * i32::from(self.tau)
    }
}
