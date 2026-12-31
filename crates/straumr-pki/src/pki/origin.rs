//! What the way in which a root came here says of its trust.
use crate::CertSha256;
use crate::x509::NameConstraints;

/// The source of a root determines its grant, together with the fingerprint of the certificate.
pub(crate) enum Origin {
    /// Whoever runs the program named it. It is trusted as its certificate says.
    Manual,
    /// A collection of public roots, compiled in or installed. They all come from Mozilla.
    #[cfg(any(
        feature = "native-roots",
        feature = "system-trust",
        feature = "webpki-roots"
    ))]
    Bundle,
}

impl Origin {
    /// The names that a root is trusted for beyond what its certificate says of them. `None`
    /// is no limit.
    pub(crate) fn imposed(self, digest: CertSha256) -> Option<NameConstraints> {
        match self {
            Self::Manual => {
                // Nothing else reads it in a build without a bundle.
                let _ = digest;
                None
            }
            #[cfg(any(
                feature = "native-roots",
                feature = "system-trust",
                feature = "webpki-roots"
            ))]
            Self::Bundle => mozilla_names(digest),
        }
    }
}

/// The names that Mozilla trusts a root for, where that is not all of them. NSS has this in
/// its code, and neither the certificate nor a file of roots says it. So it goes by the
/// SHA-256 fingerprint, for each bundle that a root comes from. The tests compare
/// this with what `webpki-roots` publishes.
#[cfg(any(
    feature = "native-roots",
    feature = "system-trust",
    feature = "webpki-roots"
))]
fn mozilla_names(digest: CertSha256) -> Option<NameConstraints> {
    use crate::x509::NameSubtrees;
    /// TUBITAK Kamu SM SSL Kok Sertifikasi - Surum 1, of the Turkish government.
    const TUBITAK: [u8; 32] = [
        0x46, 0xed, 0xc3, 0x68, 0x90, 0x46, 0xd5, 0x3a, 0x45, 0x3f, 0xb3, 0x10, 0x4a, 0xb8, 0x0d,
        0xca, 0xec, 0x65, 0x8b, 0x26, 0x60, 0xea, 0x16, 0x29, 0xdd, 0x7e, 0x86, 0x79, 0x90, 0x64,
        0x87, 0x16,
    ];
    (digest.as_bytes() == &TUBITAK).then(|| NameConstraints {
        permitted: NameSubtrees {
            dns: alloc::vec![".tr".into()],
            ..NameSubtrees::default()
        },
        ..NameConstraints::default()
    })
}
