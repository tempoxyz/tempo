use alloy_primitives::map::HashMap;
use std::{
    cell::{OnceCell, RefCell},
    hash::Hash,
};

const CACHE_THRESHOLD: usize = 100;

#[derive(Debug)]
pub(crate) struct LinearCache<K, H> {
    entries: Vec<(K, Box<H>)>,
}

impl<K, H> Default for LinearCache<K, H> {
    #[inline]
    fn default() -> Self {
        Self {
            entries: Vec::new(),
        }
    }
}

impl<K: Eq + Clone, H> LinearCache<K, H> {
    #[inline]
    fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    fn find(&self, key: &K) -> Option<*const H> {
        self.entries
            .iter()
            .find(|(candidate, _)| candidate == key)
            .map(|(_, boxed)| boxed.as_ref() as *const H)
    }

    #[inline]
    fn find_mut(&mut self, key: &K) -> Option<*mut H> {
        self.entries
            .iter_mut()
            .find(|(candidate, _)| candidate == key)
            .map(|(_, boxed)| boxed.as_mut() as *mut H)
    }

    #[inline]
    fn insert(&mut self, key: &K, f: impl FnOnce() -> H) -> *const H {
        self.entries.push((key.clone(), Box::new(f())));
        self.entries
            .last()
            .expect("just pushed handler cache entry")
            .1
            .as_ref() as *const H
    }

    #[inline]
    fn insert_mut(&mut self, key: &K, f: impl FnOnce() -> H) -> *mut H {
        self.entries.push((key.clone(), Box::new(f())));
        self.entries
            .last_mut()
            .expect("just pushed handler cache entry")
            .1
            .as_mut() as *mut H
    }

    #[inline]
    fn drain_into_map(&mut self, map: &mut MapCache<K, H>)
    where
        K: Hash,
    {
        for (key, value) in self.entries.drain(..) {
            map.insert_boxed(key, value);
        }
    }
}

#[derive(Debug)]
pub(crate) struct MapCache<K, H> {
    entries: HashMap<K, Box<H>>,
}

impl<K, H> Default for MapCache<K, H> {
    #[inline]
    fn default() -> Self {
        Self {
            entries: HashMap::default(),
        }
    }
}

impl<K: Hash + Eq + Clone, H> MapCache<K, H> {
    #[inline]
    fn reserve(&mut self, additional: usize) {
        self.entries.reserve(additional);
    }

    #[inline]
    fn insert_boxed(&mut self, key: K, value: Box<H>) {
        self.entries.insert(key, value);
    }

    #[inline]
    fn get_or_insert(&mut self, key: &K, f: impl FnOnce() -> H) -> *const H {
        if let Some(boxed) = self.entries.get(key) {
            boxed.as_ref() as *const H
        } else {
            self.entries
                .entry(key.clone())
                .or_insert_with(|| Box::new(f()))
                .as_ref() as *const H
        }
    }

    #[inline]
    fn get_or_insert_mut(&mut self, key: &K, f: impl FnOnce() -> H) -> *mut H {
        if let Some(boxed) = self.entries.get_mut(key) {
            boxed.as_mut() as *mut H
        } else {
            self.entries
                .entry(key.clone())
                .or_insert_with(|| Box::new(f()))
                .as_mut() as *mut H
        }
    }
}

#[derive(Debug)]
enum HandlerCacheState<K, H> {
    Linear(LinearCache<K, H>),
    Mapped(MapCache<K, H>),
}

/// Hybrid linear/map cache for lazily computed handlers with stable references.
///
/// Enables `Index` implementations on handlers by storing child handlers and
/// returning references that remain valid across insertions.
///
/// Uses `RefCell` for interior mutability with runtime borrow checking.
/// Re-entrant access will panic rather than cause undefined behavior.
#[derive(Debug)]
pub(crate) struct HandlerCache<K, H, const THRESHOLD: usize = CACHE_THRESHOLD> {
    /// The first handler, stored inline. Most handlers are indexed with a single key during their
    /// lifetime, so this avoids the vector and box allocations for that case.
    first: OnceCell<(K, H)>,
    inner: RefCell<HandlerCacheState<K, H>>,
}

impl<K, H, const THRESHOLD: usize> HandlerCache<K, H, THRESHOLD> {
    /// Creates a new empty handler cache.
    #[inline]
    pub(crate) fn new() -> Self {
        Self {
            first: OnceCell::new(),
            inner: RefCell::new(HandlerCacheState::Linear(LinearCache::default())),
        }
    }
}

impl<K, H, const THRESHOLD: usize> HandlerCache<K, H, THRESHOLD>
where
    K: Eq + Hash + Clone,
{
    #[inline]
    fn promote_to_map(linear: &mut LinearCache<K, H>) -> MapCache<K, H> {
        let mut map = MapCache::default();
        map.reserve(THRESHOLD * 2);
        linear.drain_into_map(&mut map);
        map
    }

    /// Returns a reference to a lazily initialized handler for the given key.
    #[inline]
    pub(crate) fn get_or_insert(&self, key: &K, f: impl FnOnce() -> H) -> &H {
        match self.first.get() {
            Some((first_key, handler)) if first_key == key => return handler,
            Some(_) => {}
            None => return &self.first.get_or_init(|| (key.clone(), f())).1,
        }
        let mut cache = self.inner.borrow_mut();
        let ptr = match &mut *cache {
            HandlerCacheState::Linear(linear) => {
                if let Some(ptr) = linear.find(key) {
                    ptr
                } else if linear.len() < THRESHOLD {
                    linear.insert(key, f)
                } else {
                    let map = Self::promote_to_map(linear);
                    *cache = HandlerCacheState::Mapped(map);
                    match &mut *cache {
                        HandlerCacheState::Mapped(map) => map.get_or_insert(key, f),
                        HandlerCacheState::Linear(_) => unreachable!("handler cache was promoted"),
                    }
                }
            }
            HandlerCacheState::Mapped(map) => map.get_or_insert(key, f),
        };
        // SAFETY: Box provides stable heap address. Cache is append-only.
        unsafe { &*ptr }
    }

    /// Returns a mutable reference to a lazily initialized handler for the given key.
    #[inline]
    pub(crate) fn get_or_insert_mut(&mut self, key: &K, f: impl FnOnce() -> H) -> &mut H {
        match self.first.get() {
            Some((first_key, _)) if first_key == key => {
                return &mut self.first.get_mut().expect("first handler is set").1;
            }
            Some(_) => {}
            None => {
                self.first.get_or_init(|| (key.clone(), f()));
                return &mut self.first.get_mut().expect("first handler was just set").1;
            }
        }
        // `&mut self` already guarantees exclusive access, so skip the `RefCell` borrow tracking.
        let cache = self.inner.get_mut();
        let ptr = match cache {
            HandlerCacheState::Linear(linear) => {
                if let Some(ptr) = linear.find_mut(key) {
                    ptr
                } else if linear.len() < THRESHOLD {
                    linear.insert_mut(key, f)
                } else {
                    let map = Self::promote_to_map(linear);
                    *cache = HandlerCacheState::Mapped(map);
                    match cache {
                        HandlerCacheState::Mapped(map) => map.get_or_insert_mut(key, f),
                        HandlerCacheState::Linear(_) => unreachable!("handler cache was promoted"),
                    }
                }
            }
            HandlerCacheState::Mapped(map) => map.get_or_insert_mut(key, f),
        };
        // SAFETY: Box provides stable heap address. Cache is append-only. `&mut self` ensures exclusive access.
        unsafe { &mut *ptr }
    }
}

impl<K, H, const THRESHOLD: usize> Clone for HandlerCache<K, H, THRESHOLD> {
    /// Creates a new empty cache (cached handlers are not cloned).
    fn clone(&self) -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use test_case::test_case;

    /// Looks up `key`, through `get_or_insert_mut` when `mutable`, counting calls to `f`.
    fn lookup<const T: usize>(
        cache: &mut HandlerCache<u64, u64, T>,
        mutable: bool,
        key: u64,
        calls: &Cell<usize>,
    ) -> *const u64 {
        let f = || {
            calls.set(calls.get() + 1);
            key * 10
        };
        if mutable {
            cache.get_or_insert_mut(&key, f) as *const u64
        } else {
            cache.get_or_insert(&key, f) as *const u64
        }
    }

    fn inner_len<const T: usize>(cache: &mut HandlerCache<u64, u64, T>) -> usize {
        match cache.inner.get_mut() {
            HandlerCacheState::Linear(linear) => linear.len(),
            HandlerCacheState::Mapped(map) => map.entries.len(),
        }
    }

    #[test_case(false ; "get_or_insert")]
    #[test_case(true ; "get_or_insert_mut")]
    fn first_key_is_cached_inline(mutable: bool) {
        let mut cache = HandlerCache::<u64, u64>::new();
        let calls = Cell::new(0);

        let a = lookup(&mut cache, mutable, 1, &calls);
        let b = lookup(&mut cache, mutable, 1, &calls);

        assert_eq!(a, b);
        assert_eq!(calls.get(), 1);
        assert_eq!(unsafe { *a }, 10);
        assert_eq!(inner_len(&mut cache), 0);
    }

    #[test_case(false ; "get_or_insert")]
    #[test_case(true ; "get_or_insert_mut")]
    fn other_keys_use_the_inner_cache(mutable: bool) {
        let mut cache = HandlerCache::<u64, u64>::new();
        let calls = Cell::new(0);

        let first = lookup(&mut cache, mutable, 1, &calls);
        let second = lookup(&mut cache, mutable, 2, &calls);

        assert_ne!(first, second);
        assert_eq!(lookup(&mut cache, mutable, 1, &calls), first);
        assert_eq!(lookup(&mut cache, mutable, 2, &calls), second);
        assert_eq!(calls.get(), 2);
        assert_eq!(unsafe { *second }, 20);
        assert_eq!(inner_len(&mut cache), 1);
    }

    #[test_case(false ; "get_or_insert")]
    #[test_case(true ; "get_or_insert_mut")]
    fn handlers_stay_put_across_promotion(mutable: bool) {
        let mut cache = HandlerCache::<u64, u64, 2>::new();
        let calls = Cell::new(0);

        let before: Vec<_> = (0..3)
            .map(|k| lookup(&mut cache, mutable, k, &calls))
            .collect();
        // Keys 1 and 2 fill the linear cache; key 3 promotes it to a map.
        lookup(&mut cache, mutable, 3, &calls);
        assert!(matches!(
            cache.inner.get_mut(),
            HandlerCacheState::Mapped(_)
        ));

        let after: Vec<_> = (0..3)
            .map(|k| lookup(&mut cache, mutable, k, &calls))
            .collect();
        assert_eq!(before, after);
        assert_eq!(calls.get(), 4);
    }
}
