//! Stack discipline of a synchronous stream operation.
use super::*;
/// Takes the entry of its scope away, after a panic too.
struct Scope;

impl Drop for Scope {
    fn drop(&mut self) {
        // A watch is somebody else's, and is dropped outside of the borrow.
        let entry = SUSPENDED.try_with(|all| all.borrow_mut().pop());
        drop(entry);
    }
}

/// What `work` gives, and the silence that it left. None, with `work` not done, if there
/// are no scopes any more.
pub(super) fn scoped<T>(
    waits: &Arc<()>,
    scope: Kind,
    work: impl FnOnce() -> T,
) -> Option<(T, Option<Silence>)> {
    let entry = Entry {
        waits: Arc::clone(waits),
        scope,
    };
    SUSPENDED
        .try_with(|all| all.borrow_mut().push(entry))
        .ok()?;
    let _scope = Scope;
    let done = work();
    let silence = SUSPENDED.try_with(|all| match all.borrow_mut().last_mut() {
        Some(Entry {
            scope: Kind::Exchange(silence),
            ..
        }) => silence.take(),
        _ => None,
    });
    Some((done, silence.ok().flatten()))
}
