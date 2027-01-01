use super::*;
impl From<&Config> for session::SessionConfig {
    fn from(c: &Config) -> Self {
        Self {
            h1: c.limits.http1(),
            #[cfg(feature = "h2")]
            h2: c.limits.http2(),
            h1_read_ahead: c.limits.h1_read_ahead,
            #[cfg(feature = "h2")]
            ping_timeout: c.ping_timeout,
            #[cfg(feature = "h2")]
            ping_interval: c.ping_interval,
            head_timeout: c.head_timeout,
            idle_timeout: c.idle_timeout,
            continue_timeout: c.continue_timeout,
            idle_pool: c.idle_pool.map(|pool| pool.timeout.get()),
        }
    }
}
pub(crate) struct Settings {
    pub(in crate::client) session: Arc<session::SessionConfig>,
    config: Config,
}

impl Settings {
    pub(in crate::client) fn local_pin(&self, host: &str) -> Option<policy::LocalAddress> {
        self.addresses.0.get(host).and_then(|pin| pin.local)
    }
    pub(crate) fn new(config: Config) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            session: Arc::new((&config).into()),
            config,
        })
    }
}

impl std::ops::Deref for Settings {
    type Target = Config;

    fn deref(&self) -> &Config {
        &self.config
    }
}
