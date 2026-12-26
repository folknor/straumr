//! Pure ML-DSA over the exact signed bytes, with the empty context (RFC 9881 §3).
use super::{AlgorithmId, AnyPublicKey, Error, SignatureAlgorithm};
use straumr_crypto::der::Oid;
use straumr_crypto::mldsa::ParameterSet;

macro_rules! entries {
    ($($set:ident),+) => {
        pub(super) fn parameter_set(id: AlgorithmId) -> Option<ParameterSet> {
            match id {
                $(AlgorithmId::$set => Some(ParameterSet::$set),)+
                _ => None,
            }
        }
        $(
            pub(super) struct $set;

            impl SignatureAlgorithm for $set {
                fn id(&self) -> AlgorithmId {
                    AlgorithmId::$set
                }

                fn x509_oids(&self) -> &'static [Oid<'static>] {
                    const OIDS: &[Oid<'_>] = &[ParameterSet::$set.oid()];
                    OIDS
                }

                fn verify(&self, key: &AnyPublicKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
                    let AnyPublicKey::MlDsa(key) = key else {
                        return Err(Error::UnsupportedAlgorithm);
                    };
                    if key.parameter_set() != ParameterSet::$set {
                        return Err(Error::UnsupportedAlgorithm);
                    }
                    key.verify(message, signature).map_err(|_| Error::Verification)
                }
            }
        )+
    };
}

entries!(MlDsa44, MlDsa65, MlDsa87);
