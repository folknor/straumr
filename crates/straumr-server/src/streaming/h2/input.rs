use super::*;
thread_local! {
    /// The block that input is read into. All connections of a thread share it: each has it only
    /// while it takes in what it has read. One that waits with input that its engine has no
    /// room for keeps it, and the next makes another.
    pub(super) static READ_INTO: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}

/// What was read, until the engine has taken it.
#[derive(Default)]
pub(super) struct Input {
    /// Empty if there is no input and no read under way.
    pub(super) block: Vec<u8>,
    /// What is left lies between these two.
    at: usize,
    end: usize,
}
impl From<Vec<u8>> for Input {
    /// As long as it may be: the driver has read this before, by its own measure.
    fn from(block: Vec<u8>) -> Self {
        let end = block.len();
        Self { block, at: 0, end }
    }
}
impl Input {
    pub(super) fn rest(&self) -> &[u8] {
        &self.block[self.at..self.end]
    }
    pub(super) fn is_empty(&self) -> bool {
        self.at == self.end
    }
    pub(super) fn take(&mut self, n: usize) {
        self.at += n;
    }
    /// For one read, once nothing is left of the last. Say [how much](Self::came) that has given,
    /// or [let go](Self::release) of it.
    pub(super) fn room(&mut self) -> &mut [u8] {
        debug_assert!(self.is_empty());
        if self.block.len() != H2_READ {
            // There is none on a thread that ends.
            self.block = READ_INTO.try_with(Cell::take).unwrap_or_default();
            self.block.resize(H2_READ, 0);
        }
        &mut self.block
    }
    pub(super) fn came(&mut self, n: usize) {
        self.end = n;
    }
    /// Leave the block to the next connection of the thread, if there is nothing in it.
    pub(super) fn release(&mut self) {
        if !self.is_empty() {
            return;
        }
        let Self { mut block, end, .. } = std::mem::take(self);
        if block.len() == H2_READ {
            // No stream is to find in it what the client of another one has said.
            block[..end].fill(0);
            let _ending = READ_INTO.try_with(|shared| shared.set(block));
        }
    }
}
