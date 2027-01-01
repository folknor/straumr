use super::*;
/// A Unix socket with cleanup at shutdown. Reserve the persistent sibling
/// `.NAME.straumr-lock`. Cleanup requires this lock.
/// See [`blocking::Server::bind_unix`](crate::web::blocking::Server::bind_unix) for directory
/// permissions, locking, stale socket replacement and binding errors.
#[cfg(unix)]
pub struct Local {
    pub(super) listener: tokio::net::UnixListener,
    // Drop the socket before releasing the path owner, including on cancellation.
    _release: std::sync::mpsc::Sender<()>,
    pub(super) retired: async_channel::Receiver<()>,
    binding: straumr_base::ids::BindingId,
}
#[cfg(unix)]
impl Local {
    /// Diagnostic number for path locking and cleanup.
    pub fn binding(&self) -> straumr_base::ids::BindingId {
        self.binding
    }

    /// Requires a Tokio runtime with I/O enabled. Resolve a relative name
    /// at this call. One dedicated thread per listener binds and later cleans
    /// up the path. Normal shutdown starts the drain clock before waiting
    /// for cleanup. Cancellation releases the same owner without waiting for
    /// filesystem operations.
    pub fn bind(path: impl Into<std::path::PathBuf>) -> impl Future<Output = io::Result<Self>> {
        let path = std::path::absolute(path.into());
        async move {
            let path = path?;
            let runtime = tokio::runtime::Handle::try_current()
                .map_err(straumr_host::TokioUnavailable::NoRuntime)?;
            let (ready, bound) = tokio::sync::oneshot::channel();
            let (done, retired) = async_channel::bounded::<()>(1);
            let (release, wait) = std::sync::mpsc::channel();
            let owner = straumr_host::NamedThread::new(straumr_host::ThreadRole::Reaper);
            drop(owner.spawn(move || {
                let result = crate::local::bind(path).and_then(|(listener, file)| {
                    if let Err(error) = listener.set_nonblocking(true) {
                        drop(listener);
                        return Err(error);
                    }
                    let _entered = runtime.enter();
                    let listener =
                        TokioClock::register(|| tokio::net::UnixListener::from_std(listener))??;
                    Ok((
                        Self {
                            listener,
                            _release: release,
                            retired,
                            binding: file.binding,
                        },
                        file,
                    ))
                });
                drop(runtime);
                match result {
                    Ok((local, file)) => {
                        drop(ready.send(Ok(local)));
                        // The sender has no other owner, even if bind was cancelled.
                        let _released = wait.recv();
                        drop(file);
                    }
                    Err(error) => drop(ready.send(Err(error))),
                }
                drop(done);
            })?);
            bound
                .await
                .map_err(|_| io::Error::other(crate::DriverFault::ListenerOwnerEnded))?
        }
    }
}

#[cfg(all(test, unix))]
#[tokio::test(flavor = "current_thread")]
async fn a_locked_path_does_not_delay_the_stop() {
    let scratch = straumr_test_support::Scratch::new("stop-before-cleanup");
    let path = scratch.path().join("s.sock");
    let local = Local::bind(&path).await.unwrap();
    let name = crate::local::lock_name(&path).unwrap();
    let lock = std::fs::OpenOptions::new().write(true).open(name).unwrap();
    lock.try_lock().unwrap();
    let (tx, events) = std::sync::mpsc::sync_channel(8);
    let server = Server::new(App::default()).with_events(tx);
    let mut serving = Box::pin(local.serve(server, async {}));
    assert!(poll_once(serving.as_mut()).await.is_none());
    assert!(events.try_iter().any(|event| matches!(
        event,
        ListenerEvent::Stopping {
            kind: crate::StopKind::Graceful
        }
    )));
    assert!(path.exists());
    drop(lock);
    serving.await.unwrap();
    assert!(!path.exists());
}
