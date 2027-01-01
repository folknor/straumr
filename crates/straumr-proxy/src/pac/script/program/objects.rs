//! Environments, arrays and records share an arena. Only globals survive a
//! question, together with the graph they reach through properties and closures.
use super::{END, Heap, Id, List, Run, Text, Value};

pub(super) struct Object {
    pub parent: Id,
    pub frozen: bool,
    pub sealed: bool,
    pub buffer: Option<super::memory::Ticket>,
    pub fields: List<(Text, Value)>,
    pub array: Option<usize>,
    marked: bool,
    link: Id,
}
impl Object {
    fn empty(link: Id) -> Self {
        Self {
            buffer: None,
            parent: END,
            frozen: false,
            sealed: false,
            fields: List::default(),
            array: None,
            marked: false,
            link,
        }
    }
    pub fn get(&self, k: &str) -> Option<&Value> {
        if self.array.is_some()
            && let Ok(index) = k.parse::<usize>()
            && let Some((key, v)) = self.fields.get(index)
            && **key == *k
        {
            return Some(v);
        }
        self.fields
            .iter()
            .rev()
            .find(|(name, _)| &**name == k)
            .map(|(_, v)| v)
    }
    pub fn put(&mut self, heap: &Heap, key: Text, value: Value) -> Run<()> {
        // Assignment to a non-writable property in the non-strict PAC dialect.
        if self.frozen || (self.sealed && self.get(&key).is_none()) {
            return Ok(());
        }
        if let Some(len) = &mut self.array
            && let Ok(index) = key.parse::<u32>()
            && index < u32::MAX
        {
            *len = (*len).max(index as usize + 1);
        }
        if let Some((_, v)) = self
            .fields
            .iter_mut()
            .rev()
            .find(|(name, _)| **name == *key)
        {
            *v = value;
        } else {
            self.fields.push(heap, (key, value))?;
        }
        Ok(())
    }
}
pub(super) struct Objects {
    pub slots: List<Object>,
    free: Id,
}
impl Objects {
    pub fn new() -> Self {
        Self {
            slots: List::default(),
            free: END,
        }
    }
    pub fn alloc(&mut self, heap: &Heap) -> Run<Id> {
        if self.free == END {
            return self.slots.push(heap, Object::empty(END));
        }
        let id = self.free;
        self.free = self.slots[id].link;
        self.slots[id] = Object::empty(END);
        Ok(id)
    }
    fn mark(&mut self, id: Id, next: &mut Id) {
        if id != END && !self.slots[id].marked {
            self.slots[id].marked = true;
            self.slots[id].link = *next;
            *next = id;
        }
    }
    // No scratch allocation, even after exhausting the heap. The first
    // slot is globalThis. Free slots themselves stay charged for reuse.
    pub fn collect(&mut self) {
        let mut next = END;
        self.mark(0, &mut next);
        while next != END {
            let id = next;
            next = self.slots[id].link;
            self.mark(self.slots[id].parent, &mut next);
            for i in 0..self.slots[id].fields.len() {
                if let Value::Object(child) | Value::Function(_, child) | Value::Getter(_, child) =
                    self.slots[id].fields[i].1
                {
                    self.mark(child, &mut next);
                }
            }
        }
        self.free = END;
        for (id, slot) in self.slots.iter_mut().enumerate().rev() {
            if slot.marked {
                slot.marked = false;
            } else {
                *slot = Object::empty(self.free);
                self.free = id;
            }
        }
    }
}
