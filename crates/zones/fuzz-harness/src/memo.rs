//! Process-wide memos of pure, costly work that mutated inputs repeat unchanged.

use std::{
    collections::HashMap,
    hash::Hash,
    sync::{LazyLock, Mutex, MutexGuard},
};

/// Up to `cap` values by key, cleared once full.
pub(crate) struct Memo<K, V> {
    cap: usize,
    map: LazyLock<Mutex<HashMap<K, V>>>,
}

impl<K: Eq + Hash, V: Clone> Memo<K, V> {
    pub(crate) const fn new(cap: usize) -> Self {
        Self {
            cap,
            map: LazyLock::new(|| Mutex::new(HashMap::new())),
        }
    }

    /// The value memoized for `key`, else what `make` returns, memoized when it is `Ok`.
    pub(crate) fn get_or_try_insert<E>(
        &self,
        key: K,
        make: impl FnOnce() -> Result<V, E>,
    ) -> Result<V, E> {
        if let Some(value) = self.lock().get(&key) {
            return Ok(value.clone());
        }
        let value = make()?;
        let mut map = self.lock();
        if map.len() >= self.cap {
            map.clear();
        }
        map.insert(key, value.clone());
        Ok(value)
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<K, V>> {
        self.map
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}
