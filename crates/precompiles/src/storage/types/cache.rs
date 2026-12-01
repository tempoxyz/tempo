use alloy_primitives::map::HashMap;
use std::{
    cell::{OnceCell, RefCell},
    hash::Hash,
};

const CACHE_THRESHOLD: usize = 100;

/// Number of handlers a cache stores in its single allocation before boxing each further one.
///
/// Contract structs are built on every call and most mappings are indexed with one or two keys
/// per instance, such as a transfer's sender and recipient balances.
const INLINE_HANDLERS: usize = 2;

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

/// The allocation behind a [`HandlerCache`], created on its first lookup.
#[derive(Debug)]
struct CacheState<K, H> {
    /// The first handlers, filled in order and never cleared.
    inline: [OnceCell<(K, H)>; INLINE_HANDLERS],
    /// Handlers past the inline ones, each boxed.
    overflow: RefCell<HandlerCacheState<K, H>>,
}

impl<K, H> CacheState<K, H> {
    #[inline]
    fn new() -> Box<Self> {
        // Allocating first lets the fields be written in place instead of copied into the box.
        Box::write(
            Box::new_uninit(),
            Self {
                inline: [const { OnceCell::new() }; INLINE_HANDLERS],
                overflow: RefCell::new(HandlerCacheState::Linear(LinearCache::default())),
            },
        )
    }
}

/// Hybrid inline/linear/map cache for lazily computed handlers with stable references.
///
/// Enables `Index` implementations on handlers by storing child handlers and
/// returning references that remain valid across insertions.
///
/// An unused cache is a null pointer, so building and dropping one costs a store and a check.
/// The first lookup allocates the state, which holds the first [`INLINE_HANDLERS`] handlers.
///
/// Uses `RefCell` for interior mutability with runtime borrow checking.
/// Re-entrant access will panic rather than cause undefined behavior.
#[derive(Debug)]
pub(crate) struct HandlerCache<K, H, const THRESHOLD: usize = CACHE_THRESHOLD> {
    state: OnceCell<Box<CacheState<K, H>>>,
}

impl<K, H, const THRESHOLD: usize> HandlerCache<K, H, THRESHOLD> {
    /// Creates a new empty handler cache.
    #[inline]
    pub(crate) const fn new() -> Self {
        Self {
            state: OnceCell::new(),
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
        let state = self.state.get_or_init(CacheState::new);

        // Inline cells fill in order, so the first cell that is empty or holds `key` is its slot.
        if let Some(cell) = state
            .inline
            .iter()
            .find(|cell| cell.get().is_none_or(|(cached, _)| cached == key))
        {
            if cell.get().is_none() {
                // `OnceCell::get_or_init` keeps its initializer out of line as cold, but most
                // lookups land here. Handler factories never touch their own cache.
                assert!(
                    cell.set((key.clone(), f())).is_ok(),
                    "handler cache initialized re-entrantly"
                );
            }
            return &cell.get().expect("inline handler is set").1;
        }

        let mut cache = state.overflow.borrow_mut();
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
        if self.state.get().is_none() {
            self.state = OnceCell::from(CacheState::new());
        }
        let state = self.state.get_mut().expect("cache state was just set");

        if let Some(cell) = state
            .inline
            .iter_mut()
            .find(|cell| cell.get().is_none_or(|(cached, _)| cached == key))
        {
            if cell.get().is_none() {
                *cell = OnceCell::from((key.clone(), f()));
            }
            return &mut cell.get_mut().expect("inline handler is set").1;
        }

        // `&mut self` already guarantees exclusive access, so skip the `RefCell` borrow tracking.
        let cache = state.overflow.get_mut();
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

    /// Returns the number of boxed overflow handlers, or `None` if the state was never allocated.
    fn overflow_len<const T: usize>(cache: &mut HandlerCache<u64, u64, T>) -> Option<usize> {
        cache
            .state
            .get_mut()
            .map(|state| match state.overflow.get_mut() {
                HandlerCacheState::Linear(linear) => linear.len(),
                HandlerCacheState::Mapped(map) => map.entries.len(),
            })
    }

    #[test]
    fn unused_cache_allocates_nothing() {
        let mut cache = HandlerCache::<u64, u64>::new();
        assert_eq!(overflow_len(&mut cache), None);
    }

    #[test_case(false ; "get_or_insert")]
    #[test_case(true ; "get_or_insert_mut")]
    fn first_keys_are_cached_inline(mutable: bool) {
        let mut cache = HandlerCache::<u64, u64>::new();
        let calls = Cell::new(0);

        let first: Vec<_> = (0..INLINE_HANDLERS as u64)
            .map(|k| lookup(&mut cache, mutable, k, &calls))
            .collect();
        let again: Vec<_> = (0..INLINE_HANDLERS as u64)
            .map(|k| lookup(&mut cache, mutable, k, &calls))
            .collect();

        assert_eq!(first, again);
        assert_eq!(calls.get(), INLINE_HANDLERS);
        assert_eq!(unsafe { *first[1] }, 10);
        assert_eq!(overflow_len(&mut cache), Some(0));
    }

    #[test_case(false ; "get_or_insert")]
    #[test_case(true ; "get_or_insert_mut")]
    fn later_keys_use_the_overflow_cache(mutable: bool) {
        let mut cache = HandlerCache::<u64, u64>::new();
        let calls = Cell::new(0);
        let keys = 0..INLINE_HANDLERS as u64 + 1;

        let before: Vec<_> = keys
            .clone()
            .map(|k| lookup(&mut cache, mutable, k, &calls))
            .collect();
        let after: Vec<_> = keys
            .map(|k| lookup(&mut cache, mutable, k, &calls))
            .collect();

        assert_eq!(before, after);
        assert_eq!(calls.get(), INLINE_HANDLERS + 1);
        assert_eq!(
            unsafe { *before[INLINE_HANDLERS] },
            INLINE_HANDLERS as u64 * 10
        );
        assert_eq!(overflow_len(&mut cache), Some(1));
    }

    #[test_case(false ; "get_or_insert")]
    #[test_case(true ; "get_or_insert_mut")]
    fn handlers_stay_put_across_promotion(mutable: bool) {
        let mut cache = HandlerCache::<u64, u64, 2>::new();
        let calls = Cell::new(0);
        let keys = 0..INLINE_HANDLERS as u64 + 2;

        let before: Vec<_> = keys
            .clone()
            .map(|k| lookup(&mut cache, mutable, k, &calls))
            .collect();
        // The inline cells and two overflow entries are full; the next key promotes to a map.
        lookup(&mut cache, mutable, INLINE_HANDLERS as u64 + 2, &calls);
        assert!(matches!(
            cache.state.get_mut().map(|state| state.overflow.get_mut()),
            Some(HandlerCacheState::Mapped(_))
        ));

        let after: Vec<_> = keys
            .map(|k| lookup(&mut cache, mutable, k, &calls))
            .collect();
        assert_eq!(before, after);
        assert_eq!(calls.get(), INLINE_HANDLERS + 3);
    }
}
