use clip_win32::ClipboardPayload;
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
///
/// Preserves an optional pre-session clipboard snapshot so Stealth Paste can restore the
/// user's original clipboard cleanly across rapid sequential pops without capturing an
/// intermediate queue item as the "original" clipboard.
#[derive(Debug, Default)]
pub struct PasteStack {
    inner: Mutex<VecDeque<Arc<PasteStackEntry>>>,
    consumer: Mutex<()>,
    session_restore: Mutex<Option<Vec<ClipboardPayload>>>,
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

    pub fn set_session_restore(&self, payloads: Option<Vec<ClipboardPayload>>) {
        *self.session_restore.lock() = payloads;
    }

    pub fn session_restore(&self) -> Option<Vec<ClipboardPayload>> {
        self.session_restore.lock().clone()
    }

    pub fn take_session_restore(&self) -> Option<Vec<ClipboardPayload>> {
        self.session_restore.lock().take()
    }

    // Keep the head on a failed write. Never hold the UI queue lock over I/O,
    // and don't accidentally consume a replacement after a clear or overflow.
    pub fn try_consume<T, E>(
        &self,
        paste: impl FnOnce(&PasteStackEntry) -> Result<T, E>,
    ) -> Result<Option<T>, E> {
        Ok(self.try_consume_with_remaining(paste)?.map(|(out, _)| out))
    }

    /// Consume the head entry atomically, returning `(outcome, remaining_len)`.
    /// If `paste` returns `Err`, the head entry is preserved untouched for retry.
    pub fn try_consume_with_remaining<T, E>(
        &self,
        paste: impl FnOnce(&PasteStackEntry) -> Result<T, E>,
    ) -> Result<Option<(T, usize)>, E> {
        let _single = self.consumer.lock();
        let Some(entry) = self.inner.lock().front().cloned() else {
            return Ok(None);
        };
        let outcome = paste(&entry)?;
        let mut queue = self.inner.lock();
        if queue.front().is_some_and(|e| Arc::ptr_eq(e, &entry)) {
            queue.pop_front();
        }
        let remaining = queue.len();
        Ok(Some((outcome, remaining)))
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
            let removed = q.remove(index).map(|e| e.as_ref().clone());
            if q.is_empty() {
                *self.session_restore.lock() = None;
            }
            removed
        } else {
            None
        }
    }

    pub fn clear(&self) {
        self.inner.lock().clear();
        *self.session_restore.lock() = None;
    }

    /// Replace the temporary sequential queue atomically (from multi-select "依次粘贴").
    pub fn replace_all(&self, entries: Vec<PasteStackEntry>) {
        let mut q = self.inner.lock();
        q.clear();
        for e in entries.into_iter().take(100) {
            q.push_back(Arc::new(e));
        }
        *self.session_restore.lock() = None;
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
    use clip_win32::ClipboardFormatKind;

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

    #[test]
    fn session_restore_snapshot_persists_across_pops_and_clears_on_reset() {
        let q = PasteStack::new();
        q.replace_all(vec![
            PasteStackEntry {
                item_id: 1,
                preview: "a".into(),
            },
            PasteStackEntry {
                item_id: 2,
                preview: "b".into(),
            },
        ]);
        let orig = vec![ClipboardPayload {
            kind: ClipboardFormatKind::PlainText,
            bytes: b"original-clipboard".to_vec(),
        }];
        q.set_session_restore(Some(orig.clone()));
        assert_eq!(q.session_restore(), Some(orig.clone()));

        let (_, rem1) = q
            .try_consume_with_remaining(|e| Ok::<_, ()>(e.item_id))
            .unwrap()
            .unwrap();
        assert_eq!(rem1, 1);
        assert_eq!(q.session_restore(), Some(orig.clone()));

        let (_, rem2) = q
            .try_consume_with_remaining(|e| Ok::<_, ()>(e.item_id))
            .unwrap()
            .unwrap();
        assert_eq!(rem2, 0);
        assert_eq!(q.take_session_restore(), Some(orig));
        assert!(q.session_restore().is_none());
    }
}
