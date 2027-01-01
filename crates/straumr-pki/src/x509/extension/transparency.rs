//! The extensions of Certificate Transparency (RFC 6962 §§3.1, 3.3). The list itself is read in
//! [`sct`](crate::x509::sct).
use super::{Extension, Kind};
use crate::x509::{Error, SctList, sct::serialize_sct_list};
use straumr_crypto::der::{OidBuf, encode_null, encode_octet_string};

/// Non-critical embedded SCT list (RFC 6962 §3.3).
pub fn sct_list(list: &SctList) -> Result<Extension, Error> {
    Ok(Extension {
        oid: OidBuf::from_static(Kind::Sct.oid()),
        critical: Kind::Sct.write_critical(),
        value: encode_octet_string(&serialize_sct_list(list)?),
    })
}

/// `CT Precertificate Poison` extension (1.3.6.1.4.1.11129.2.4.3, RFC 6962
/// §3.1). Critical, value is `DER NULL`. Marks a precertificate.
pub fn ct_poison() -> Extension {
    Extension {
        oid: OidBuf::from_static(Kind::Poison.oid()),
        critical: Kind::Poison.write_critical(),
        value: encode_null(),
    }
}
