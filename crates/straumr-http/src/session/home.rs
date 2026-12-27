//! Where the task of a connection runs.
use super::*;

/// What runs the task of a connection: a thread of its own, or a Tokio
/// runtime, which has to be run itself for the connection to go on.
#[derive(Clone)]
pub(crate) enum Home {
    #[cfg(feature = "blocking")]
    Thread,
    #[cfg(feature = "tokio")]
    Runtime(tokio::runtime::Handle),
}

/// The pool key for a runtime, without keeping the runtime alive.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum HomeId {
    #[cfg(feature = "blocking")]
    Thread,
    #[cfg(feature = "tokio")]
    Runtime(tokio::runtime::Id),
}

impl Home {
    pub(crate) fn id(&self) -> HomeId {
        match self {
            #[cfg(feature = "blocking")]
            Self::Thread => HomeId::Thread,
            #[cfg(feature = "tokio")]
            Self::Runtime(runtime) => HomeId::Runtime(runtime.id()),
        }
    }

    pub(crate) fn current(driver: Driver) -> crate::Result<Self> {
        match driver {
            #[cfg(feature = "blocking")]
            Driver::Blocking => Ok(Self::Thread),
            #[cfg(feature = "tokio")]
            Driver::Tokio => tokio::runtime::Handle::try_current()
                .map(Self::Runtime)
                .map_err(|_| crate::Error::invalid(crate::InvalidRequest::Runtime)),
        }
    }

    /// The driver's own clock, that of this runtime.
    pub(crate) fn clock(&self) -> Arc<dyn Clock> {
        match self {
            #[cfg(feature = "blocking")]
            Self::Thread => Driver::Blocking.clock(),
            #[cfg(feature = "tokio")]
            Self::Runtime(runtime) => Arc::new(straumr_time::TokioClock::from(runtime.clone())),
        }
    }

    /// Runs `work` here whatever thread polls it: a socket is served by the
    /// runtime it was opened in, which has to be the one with its task.
    pub(crate) async fn run<T>(&self, work: impl Future<Output = T>) -> T {
        let mut work = std::pin::pin!(work);
        std::future::poll_fn(|cx| {
            #[cfg(feature = "tokio")]
            let _entered = match self {
                #[cfg(feature = "blocking")]
                Self::Thread => None,
                Self::Runtime(runtime) => Some(runtime.enter()),
            };
            work.as_mut().poll(cx)
        })
        .await
    }

    /// The caller may have been moved to another runtime since.
    pub(super) fn spawn(
        &self,
        #[cfg(feature = "blocking")] id: u64,
        task: impl Future<Output = ()> + Send + 'static,
    ) -> Result<()> {
        match self {
            #[cfg(feature = "blocking")]
            Self::Thread => {
                // Whoever opens it waits for its first answer. Until that one gathers events
                // no more, those of other requests on it wait as well.
                let run = straumr_diagnostics::carry(|| futures_lite::future::block_on(task));
                straumr_diagnostics::NamedThread::new("http")
                    .with_id(id)
                    .spawn(run)
                    .map_err(|e| Error::with_source(ErrorKind::Local(LocalKind::Thread), e))?;
            }
            #[cfg(feature = "tokio")]
            Self::Runtime(runtime) => {
                runtime.spawn(task);
            }
        }
        Ok(())
    }
}
