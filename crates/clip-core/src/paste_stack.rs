use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasteStackEntry {
    pub item_id: i64,
    pub preview: String,
}

/// FIFO sequential paste queue (`Paste Stack`) for filling forms and batch pasting.
#[derive(Debug, Default)]
pub struct PasteStack {
    inner: Mutex<VecDeque<Arc<PasteStackEntry>>>,
    consumer: Mutex<()>,
}

impl PasteStack {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&self, item_id: i64, preview: String) {
        let mut q = self.inner.lock();
        if q.len() >= 100 {
            q.pop_front();
        }
        q.push_back(Arc::new(PasteStackEntry { item_id, preview }));
    }

    // Keep the head on a failed write. Never hold the UI queue lock over I/O,
    // and don't accidentally consume a replacement after a clear or overflow.
    pub fn try_consume<T, E>(
        &self,
        paste: impl FnOnce(&PasteStackEntry) -> Result<T, E>,
    ) -> Result<Option<T>, E> {
        let _single = self.consumer.lock();
        let Some(entry) = self.inner.lock().front().cloned() else {
            return Ok(None);
        };
        let outcome = paste(&entry)?;
        let mut queue = self.inner.lock();
        if queue.front().is_some_and(|e| Arc::ptr_eq(e, &entry)) {
            queue.pop_front();
        }
        Ok(Some(outcome))
    }

    pub fn snapshot(&self) -> Vec<PasteStackEntry> {
        self.inner
            .lock()
            .iter()
            .map(|e| e.as_ref().clone())
            .collect()
    }

    pub fn remove_at(&self, index: usize) -> Option<PasteStackEntry> {
        let mut q = self.inner.lock();
        if index < q.len() {
            q.remove(index).map(|e| e.as_ref().clone())
        } else {
            None
        }
    }

    pub fn clear(&self) {
        self.inner.lock().clear();
    }

    /// Replace the temporary sequential queue atomically (from multi-select "依次粘贴").
    pub fn replace_all(&self, entries: Vec<PasteStackEntry>) {
        let mut q = self.inner.lock();
        q.clear();
        for e in entries.into_iter().take(100) {
            q.push_back(Arc::new(e));
        }
    }

    pub fn len(&self) -> usize {
        self.inner.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.lock().is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failure_or_replacement_does_not_consume_the_next_item() {
        let q = PasteStack::new();
        q.push(7, "text".into());
        assert!(q.try_consume(|_| Err::<(), _>("busy")).is_err());
        assert_eq!(q.len(), 1);
        assert_eq!(
            q.try_consume(|e| {
                q.clear();
                q.push(7, "text".into());
                Ok::<_, ()>(e.item_id)
            }),
            Ok(Some(7))
        );
        assert_eq!(q.len(), 1);
        assert_eq!(q.try_consume(|e| Ok::<_, ()>(e.item_id)), Ok(Some(7)));
        assert!(q.is_empty());
    }
}
