//! The connectors that a process has one of.
use super::ProxyConnector;
use crate::resolver::Resolver;
#[cfg(feature = "system-trust")]
use std::sync::Arc;
use std::sync::OnceLock;
#[cfg(feature = "system-trust")]
use straumr_dial::TlsPolicy;

#[cfg(feature = "system-trust")]
fn copy_trust_error(error: &std::io::Error) -> std::io::Error {
    if let Some(roots) = error
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<straumr_pki::RootsError>())
    {
        return roots.clone().into();
    }
    std::io::Error::new(error.kind(), error.to_string())
}

/// Publish one success. Wait for a concurrent attempt without holding a
/// ranked lock over filesystem work. Waiters share a failure, but a
/// later call can retry. The loader retains the original error.
#[cfg(feature = "system-trust")]
type TrustAttempt = OnceLock<std::io::Result<()>>;

#[cfg(feature = "system-trust")]
struct FirstTrust<T> {
    value: OnceLock<T>,
    attempt: crate::locks::TrustLoadLock<Option<Arc<TrustAttempt>>>,
}

#[cfg(feature = "system-trust")]
impl<T> FirstTrust<T> {
    const fn new() -> Self {
        Self {
            value: OnceLock::new(),
            attempt: crate::locks::TrustLoadLock::new(None),
        }
    }

    fn get(&self, load: impl Fn() -> std::io::Result<T>) -> std::io::Result<&T> {
        loop {
            if let Some(value) = self.value.get() {
                return Ok(value);
            }
            let attempt = {
                let mut slot = self.attempt.lock();
                if slot.as_ref().is_some_and(|attempt| attempt.get().is_some()) {
                    *slot = None;
                }
                Arc::clone(slot.get_or_insert_with(Default::default))
            };
            let mut original = None;
            // A logger may need this connector itself. Publish first.
            let result = straumr_diagnostics::told_after(|| {
                attempt.get_or_init(|| {
                    if self.value.get().is_some() {
                        return Ok(());
                    }
                    match load() {
                        Ok(value) => {
                            drop(self.value.set(value));
                            Ok(())
                        }
                        Err(error) => {
                            let shared = copy_trust_error(&error);
                            original = Some(error);
                            Err(shared)
                        }
                    }
                })
            });
            if let Err(error) = result {
                return Err(original.unwrap_or_else(|| copy_trust_error(error)));
            }
        }
    }
}

impl ProxyConnector {
    /// The one of this process, for the proxy settings of the environment and the system
    /// ([`Resolver::default`]). Every call gives a clone of the same connector, so what one
    /// part of the program learns of a refused login or of a proxy that is down holds for
    /// all of them. It trusts the roots that are compiled in, see [`TlsPolicy::default`](straumr_dial::TlsPolicy).
    ///
    /// The environment is read by the first call, and never again. The settings of the
    /// system are read again as they age.
    ///
    /// [`Self::clear_refusals`] is for the whole process here. Whoever wants to be the
    /// only one to decide about that makes one connector with [`Self::new`] and
    /// hands out clones of it.
    pub fn shared() -> Self {
        static SHARED: OnceLock<ProxyConnector> = OnceLock::new();
        if let Some(shared) = SHARED.get() {
            return shared.clone();
        }
        // A logger can want this one for its own lookup.
        straumr_diagnostics::told_after(|| {
            SHARED.get_or_init(|| ProxyConnector::new(Resolver::default()))
        })
        .clone()
    }

    /// The same as [`Self::shared`], with the trust of this machine for proxies, origins and
    /// the servers of PAC scripts alike, see [`Trust::system`](straumr_tls::tls::Trust::system).
    /// It has the settings in common with that one, and the scripts that this crate fetches for
    /// itself.
    ///
    /// Where the trust is a bundle of roots, this reads it, and fails if there is none. The
    /// first bundle that could be read is kept for the process. Concurrent callers
    /// wait for that read. After a failure the next caller retries just the trust
    /// load. The environment snapshot survives the failure. Call this at startup
    /// to initialize both eagerly. To read it again, keeping what is known of the proxies:
    ///
    /// ```no_run
    /// use straumr_proxy::straumr_dial::TlsPolicy;
    /// use straumr_proxy::{ProxyConnector, straumr_tls::{straumr_pki::SystemTrust, tls::Trust}};
    ///
    /// # fn main() -> std::io::Result<()> {
    /// let trust = TlsPolicy::with_trust(Trust::system(&SystemTrust::new()?));
    /// let proxies = ProxyConnector::shared().with_tls(trust);
    /// # let _ = proxies;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// With the `pac` feature, `with_pac_tls` does the same for the servers of scripts.
    #[cfg(feature = "system-trust")]
    pub fn shared_system() -> std::io::Result<Self> {
        /// The resolver too, or every call would begin without the scripts.
        static TRUST: FirstTrust<(TlsPolicy, Resolver)> = FirstTrust::new();
        // First, so that the environment is that of the first call even if this fails.
        let shared = Self::shared();
        let (trust, resolver) = TRUST.get(|| {
            let read = straumr_pki::SystemTrust::new()?; // machine trust
            let trust = TlsPolicy::with_trust(straumr_tls::tls::Trust::system(&read));
            #[cfg(feature = "pac")]
            let resolver = shared.config.resolver.trusting(trust.clone());
            #[cfg(not(feature = "pac"))]
            let resolver = shared.config.resolver.clone();
            Ok((trust, resolver))
        })?;
        let mut connector = shared.with_tls(trust.clone());
        Arc::make_mut(&mut connector.config).resolver = resolver.clone();
        Ok(connector)
    }
}

#[cfg(all(test, feature = "system-trust"))]
mod tests {
    use super::*;
    #[test]
    fn first_trust_serializes_competing_loaders() {
        use std::sync::Barrier;
        let shared = FirstTrust::new();
        let entered = Barrier::new(2);
        let ready = Barrier::new(2);
        std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                shared.get(|| {
                    entered.wait();
                    ready.wait();
                    Ok(17)
                })
            });
            entered.wait();
            ready.wait();
            let second = shared
                .get(|| Err(std::io::ErrorKind::NotFound.into()))
                .unwrap();
            assert!(std::ptr::eq(first.join().unwrap().unwrap(), second));
        });
    }

    #[test]
    fn first_trust_waiter_shares_failure() {
        let shared = FirstTrust::<usize>::new();
        std::thread::scope(|scope| {
            // Wait for the first caller to enter the initializer. Seeing the
            // attempt in the slot alone does not establish who won get_or_init.
            let (loading, started) = std::sync::mpsc::channel();
            let shared = &shared;
            let first = scope.spawn(move || {
                shared.get(|| {
                    loading.send(()).unwrap();
                    while Arc::strong_count(shared.attempt.lock().as_ref().unwrap()) < 3 {
                        std::thread::yield_now();
                    }
                    Err(straumr_pki::RootsError::NoSource.into())
                })
            });
            started.recv().unwrap();
            let second = shared.get(|| panic!("duplicate load"));
            for error in [second.unwrap_err(), first.join().unwrap().unwrap_err()] {
                assert!(matches!(
                    error
                        .get_ref()
                        .unwrap()
                        .downcast_ref::<straumr_pki::RootsError>(),
                    Some(straumr_pki::RootsError::NoSource)
                ));
            }
        });
    }

    #[test]
    fn first_trust_retries_failure_and_shares_success() {
        let shared = super::FirstTrust::new();
        assert!(
            shared
                .get(|| Err(std::io::ErrorKind::NotFound.into()))
                .is_err()
        );
        let first = shared.get(|| Ok(17)).unwrap();
        let again = shared.get(|| panic!("already initialized")).unwrap();
        assert!(std::ptr::eq(first, again));
    }
}
