//! Helping a suspended job while a caller waits for its current grant.
#[derive(Debug, Default, Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub(crate) struct TurnId(pub(crate) u64);

pub(crate) trait Notify: Send + Sync {
    fn call(&self);
}
/// A turn, for the attempt that has it and for those who wait for it.
#[derive(Clone)]
pub(crate) struct PasswordTurn {
    pub board: std::sync::Arc<dyn Notify>,
    pub number: TurnId,
}
impl PasswordTurn {
    /// The attempt can go on, and any of those who wait for the turn may see to that.
    pub fn call(&self) {
        self.board.call();
    }
    pub fn is(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.board, &other.board) && self.number == other.number
    }
}
/// An attempt that goes on also while its own caller is not polled, as long as somebody waits
/// for its turn.
pub(crate) trait Helped: Send + Sync {
    /// It has this turn now, or none any more. Told by the poll of the attempt itself.
    fn serve(&self, turn: Option<PasswordTurn>);
    /// Polls it once if it can go on and still has this turn. Whether it did.
    fn help(&self, turn: &PasswordTurn) -> bool;
}
