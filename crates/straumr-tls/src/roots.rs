use crate::tls::{ConfigBuilder, RootCertStore};
impl ConfigBuilder {
    /// Disables authentication of the peer. Exposes traffic to active interception.
    pub fn dangerously_accept_invalid_certificates(self) -> Self {
        self.verify_certificates(false)
    }
}
impl RootCertStore {
    /// The bundled Mozilla server roots alone.
    #[cfg(feature = "webpki-roots")]
    pub fn mozilla() -> Self {
        static MOZILLA: std::sync::OnceLock<RootCertStore> = std::sync::OnceLock::new();
        MOZILLA
            .get_or_init(|| {
                let mut roots = Self::new();
                roots.add_webpki_roots();
                roots
            })
            .clone()
    }

    /// The installed Linux system store alone, without bundled roots.
    #[cfg(any(feature = "native-roots", feature = "system-trust"))]
    pub fn native() -> std::io::Result<Self> {
        let mut roots = Self::new();
        roots.add_native_roots()?;
        Ok(roots)
    }

    /// Union of enabled sources. Feature unification may add sources.
    /// Use a source-specific constructor for a fixed trust policy.
    #[cfg_attr(not(feature = "native-roots"), allow(unused_mut))]
    pub fn configured() -> std::io::Result<Self> {
        #[cfg(feature = "webpki-roots")]
        let mut roots = Self::mozilla();
        #[cfg(not(feature = "webpki-roots"))]
        let mut roots = Self::new();
        #[cfg(feature = "native-roots")]
        roots.add_native_roots()?;
        Ok(roots)
    }

    /// Add all parseable Mozilla trust anchors and return the number loaded.
    #[cfg(feature = "webpki-roots")]
    pub fn add_webpki_roots(&mut self) -> usize {
        webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .filter(|der| self.add_der(der.as_ref().to_vec()).is_ok())
            .count()
    }
    /// Load the first installed Linux CA bundle, skipping unsupported certificates.
    #[cfg(any(feature = "native-roots", feature = "system-trust"))]
    pub fn add_native_roots(&mut self) -> std::io::Result<usize> {
        use std::io::{Error, ErrorKind};
        for path in [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/ca-bundle.pem",
            "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
            "/etc/ca-certificates/extracted/tls-ca-bundle.pem",
            "/etc/ssl/cert.pem",
        ] {
            let pem = match std::fs::read_to_string(path) {
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                other => other?,
            };
            let n = pem
                .split_inclusive("-----END CERTIFICATE-----")
                .filter_map(|s| s.find("-----BEGIN CERTIFICATE-----").map(|i| &s[i..]))
                .filter(|s| self.add_pem(s).is_ok())
                .count();
            return if n > 0 {
                Ok(n)
            } else {
                Err(Error::new(ErrorKind::InvalidData, path))
            };
        }
        Err(ErrorKind::NotFound.into())
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "webpki-roots")]
    #[test]
    fn mozilla_bundle() {
        let mut store = super::RootCertStore::new();
        let loaded = store.add_webpki_roots();
        assert_eq!(loaded, store.len());
        assert!(loaded > 100);
        std::eprintln!(
            "loaded {loaded} of {} Mozilla certificates",
            webpki_root_certs::TLS_SERVER_ROOT_CERTS.len()
        );
    }

    #[cfg(all(feature = "native-roots", target_os = "linux"))]
    #[test]
    fn native_bundle() {
        let mut store = super::RootCertStore::new();
        match store.add_native_roots() {
            Ok(loaded) => {
                std::eprintln!("loaded {loaded} native certificates");
                assert!(loaded > 0);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => panic!("{e}"),
        }
    }
}
