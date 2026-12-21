use super::*;
use crate::tls::opts::EngineCommon;
use alloc::sync::Arc;

macro_rules! fixture_options {
    ($($ty:ty),*) => { $(
        impl $ty {
            pub(in crate::tls::conn) fn options(&mut self) -> &mut EngineCommon {
                Arc::make_mut(&mut self.common)
            }
            pub(in crate::tls::conn) fn configure(mut self, change: impl FnOnce(&mut EngineCommon)) -> Self {
                change(self.options());
                self
            }
        }
    )* };
}
fixture_options!(ClientConfig, ClientConfig12, ServerConfig, ServerConfig12);
