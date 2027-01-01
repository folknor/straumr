//! Where the task of a connection runs.
use super::*;
#[cfg(feature = "tokio")]
use std::panic::AssertUnwindSafe;
#[cfg(feature = "tokio")]
use straumr_base::panics::{Contained, discard};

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
                .map_err(|_| crate::Error::context(crate::ContextError::Runtime)),
            _ => Err(crate::Error::invariant()),
        }
    }

    /// The driver's own clock, that of this runtime.
    pub(crate) fn clock(&self) -> crate::Result<Arc<dyn Clock>> {
        match self {
            #[cfg(feature = "blocking")]
            Self::Thread => Ok(Arc::clone(straumr_host::SystemClock::shared())),
            #[cfg(feature = "tokio")]
            Self::Runtime(runtime) => straumr_host::TokioClock::try_new(runtime.clone())
                .map(|clock| Arc::new(clock) as Arc<dyn Clock>)
                .map_err(|_| crate::Error::context(crate::ContextError::Runtime)),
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
            // It can be a connector's.
            straumr_base::nothing_locked();
            work.as_mut().poll(cx)
        })
        .await
    }

    /// The caller may have been moved to another runtime since.
    pub(super) fn spawn(
        &self,
        #[cfg(feature = "blocking")] id: straumr_base::ids::ConnectionId,
        task: impl Future<Output = ()> + Send + 'static,
    ) -> Result<()> {
        match self {
            #[cfg(feature = "blocking")]
            Self::Thread => {
                // Whoever opens it waits for its first answer. Until that one gathers events
                // no more, those of other requests on it wait as well.
                let run = straumr_diagnostics::carry(|| futures_lite::future::block_on(task));
                straumr_host::NamedThread::new(straumr_host::ThreadRole::Http(id))
                    .spawn(run)
                    .map_err(Error::thread)?;
            }
            #[cfg(feature = "tokio")]
            Self::Runtime(runtime) => run_on(runtime, task),
        }
        Ok(())
    }

    /// Runs what sees to callers that may not be polled. Those of the blocking client are
    /// threads that wait for their own request, so nothing is made for them. `make` can say
    /// that there is no need.
    #[cfg_attr(not(feature = "tokio"), expect(unused_variables))]
    pub(crate) fn attend<T: Future<Output = ()> + Send + 'static>(
        &self,
        make: impl FnOnce() -> Option<T>,
    ) {
        match self {
            #[cfg(feature = "blocking")]
            Self::Thread => {}
            #[cfg(feature = "tokio")]
            Self::Runtime(runtime) => {
                if let Some(task) = make() {
                    run_on(runtime, task);
                }
            }
        }
    }
}

#[cfg(feature = "tokio")]
fn run_on(runtime: &tokio::runtime::Handle, task: impl Future<Output = ()> + Send + 'static) {
    let mut task = Contained::new(Box::pin(task));
    runtime.spawn(async move {
        let run = AssertUnwindSafe(std::future::poll_fn(|cx| task.as_mut().poll(cx)));
        // Nobody waits for the task, and Tokio can end the process over what a panic
        // carries. `NamedThread` sees to that itself.
        // panic: is dropped here.
        if let Err(panic) = futures_lite::FutureExt::catch_unwind(run).await {
            discard(panic);
        }
    });
}

#[cfg(all(test, feature = "tokio"))]
mod tests {
    use super::*;
    use straumr_test_support::hostile::Payload;

    /// Neither as it runs nor as it is taken down. Tokio would end the process over the second
    /// one, which the first throws when it is dropped.
    #[test]
    fn what_a_task_panics_with_stays_with_it() {
        fn throw(bomb: Payload) {
            std::panic::panic_any(bomb)
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let home = Home::Runtime(runtime.handle().clone());
        let tasks = [false, true].map(|waits| {
            let (bomb, dropped) = Payload::counted();
            let (begun, begins) = tokio::sync::oneshot::channel();
            let task = async move {
                begun.send(()).unwrap();
                if waits {
                    std::future::pending::<()>().await;
                }
                throw(bomb);
            };
            home.spawn(
                #[cfg(feature = "blocking")]
                straumr_base::ids::ConnectionId::next(),
                task,
            )
            .unwrap();
            (begins, dropped)
        });
        let dropped = tasks.map(|(begins, dropped)| {
            runtime.block_on(begins).unwrap();
            dropped
        });
        assert_eq!(
            dropped
                .each_ref()
                .map(straumr_test_support::hostile::Dropped::count),
            [1, 0]
        );
        drop(runtime);
        assert_eq!(
            dropped
                .each_ref()
                .map(straumr_test_support::hostile::Dropped::count),
            [1, 1]
        );
    }
}
