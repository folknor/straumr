//! The order in which the locks of this crate are taken. Every lock is of one of these classes.
crate::lock_classes! {
    /// The task behind a [relay](crate::wakers::relayed).
    Relayed: RelayedLock under [];
}
