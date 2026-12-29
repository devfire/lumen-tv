//! Bounded in-memory slideshow caches, validated against SQLite's
//! `library_generation`.
//!
//! Uses `std::sync::Mutex` with microsecond-short critical sections (never
//! held across `.await`).

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::db::albums::AlbumSummary;

/// Maximum number of cached ordered id lists (whole-library + per-album across
/// devices) retained in memory at once.
const MAX_CACHED_LISTS: usize = 64;
/// Maximum number of cached per-device album summary lists retained at once.
const MAX_CACHED_ALBUM_LISTS: usize = 64;
/// Soft upper bound on total cached photo IDs (~16 MiB of `i64`s).
const MAX_CACHED_IDS: usize = 2_000_000;

/// LRU of values computed at a library generation, bounded by entry count and
/// total weight. A value is served only at its own generation, and inserting a
/// newer generation drops every older one.
struct GenerationLru<K, V> {
    entries: HashMap<K, Slot<V>>,
    max_entries: usize,
    max_weight: usize,
    weigh: fn(&V) -> usize,
    total_weight: usize,
    tick: u64,
    newest_generation: i64,
}

struct Slot<V> {
    generation: i64,
    value: V,
    last_used: u64,
}

impl<K: Clone + Eq + Hash, V> GenerationLru<K, V> {
    fn new(max_entries: usize, max_weight: usize, weigh: fn(&V) -> usize) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries,
            max_weight,
            weigh,
            total_weight: 0,
            tick: 0,
            newest_generation: 0,
        }
    }

    /// The value for `key` at `generation`, without marking it as used.
    fn peek(&self, key: &K, generation: i64) -> Option<&V> {
        self.entries
            .get(key)
            .filter(|slot| slot.generation == generation)
            .map(|slot| &slot.value)
    }

    /// The value for `key` at `generation`, marked as most recently used.
    fn get(&mut self, key: &K, generation: i64) -> Option<&V> {
        let slot = self
            .entries
            .get_mut(key)
            .filter(|slot| slot.generation == generation)?;
        self.tick = self.tick.saturating_add(1);
        slot.last_used = self.tick;
        Some(&slot.value)
    }

    /// Store `value`, evicting least recently used entries to make room. A
    /// late arrival from an older generation is dropped.
    fn insert(&mut self, key: K, generation: i64, value: V) {
        if generation < self.newest_generation {
            return;
        }
        if generation > self.newest_generation {
            self.newest_generation = generation;
            self.entries.retain(|_, slot| slot.generation >= generation);
            self.total_weight = self
                .entries
                .values()
                .map(|slot| (self.weigh)(&slot.value))
                .sum();
        }
        self.remove(&key);
        let weight = (self.weigh)(&value);
        while self.entries.len() >= self.max_entries
            || self.total_weight.saturating_add(weight) > self.max_weight
        {
            let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, slot)| slot.last_used)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            self.remove(&oldest);
        }
        self.tick = self.tick.saturating_add(1);
        self.total_weight = self.total_weight.saturating_add(weight);
        self.entries.insert(
            key,
            Slot {
                generation,
                value,
                last_used: self.tick,
            },
        );
    }

    fn remove(&mut self, key: &K) {
        if let Some(old) = self.entries.remove(key) {
            self.total_weight = self.total_weight.saturating_sub((self.weigh)(&old.value));
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum SlideshowScope {
    All,
    Album {
        account_id: i64,
        collection_key: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ListKey {
    device_id: i64,
    scope: SlideshowScope,
}

/// Eligible photo IDs pre-sorted by `(shuffle_hash(seed, id), id)`.
struct OrderedIds {
    seed: u64,
    ids: Arc<[i64]>,
}

/// Pre-sorted eligible photo ID lists per `(device_id, scope)` and album
/// summaries per device.
pub(crate) struct SlideshowCache {
    lists: Mutex<GenerationLru<ListKey, OrderedIds>>,
    albums: Mutex<GenerationLru<i64, Arc<[AlbumSummary]>>>,
}

impl Default for SlideshowCache {
    fn default() -> Self {
        Self {
            lists: Mutex::new(GenerationLru::new(
                MAX_CACHED_LISTS,
                MAX_CACHED_IDS,
                |list| list.ids.len(),
            )),
            albums: Mutex::new(GenerationLru::new(
                MAX_CACHED_ALBUM_LISTS,
                usize::MAX,
                |_| 0,
            )),
        }
    }
}

impl SlideshowCache {
    pub(super) fn ordered_ids(
        &self,
        device_id: i64,
        seed: u64,
        scope: &SlideshowScope,
        generation: i64,
    ) -> Option<Arc<[i64]>> {
        let key = ListKey {
            device_id,
            scope: scope.clone(),
        };
        lock(&self.lists)
            .get(&key, generation)
            .filter(|list| list.seed == seed)
            .map(|list| Arc::clone(&list.ids))
    }

    pub(super) fn insert_ordered_ids(
        &self,
        device_id: i64,
        seed: u64,
        scope: SlideshowScope,
        generation: i64,
        ids: Arc<[i64]>,
    ) {
        let key = ListKey { device_id, scope };
        lock(&self.lists).insert(key, generation, OrderedIds { seed, ids });
    }

    /// Size of the cached whole-library list for `device_id`, if current.
    pub(super) fn library_len(&self, device_id: i64, generation: i64) -> Option<usize> {
        let key = ListKey {
            device_id,
            scope: SlideshowScope::All,
        };
        lock(&self.lists)
            .peek(&key, generation)
            .map(|list| list.ids.len())
    }

    pub(super) fn albums(&self, device_id: i64, generation: i64) -> Option<Arc<[AlbumSummary]>> {
        lock(&self.albums).get(&device_id, generation).cloned()
    }

    pub(super) fn insert_albums(
        &self,
        device_id: i64,
        generation: i64,
        albums: Arc<[AlbumSummary]>,
    ) {
        lock(&self.albums).insert(device_id, generation, albums);
    }

    #[cfg(test)]
    pub(super) fn list_count(&self) -> usize {
        lock(&self.lists).entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_lru_bounds_and_generation_monotonicity() {
        let cache = SlideshowCache::default();
        let newest = i64::try_from(MAX_CACHED_LISTS + 5).unwrap();
        for device_id in 1..=newest {
            cache.insert_ordered_ids(
                device_id,
                42,
                SlideshowScope::All,
                10,
                Arc::from([device_id]),
            );
        }
        assert_eq!(cache.list_count(), MAX_CACHED_LISTS);
        // Oldest devices (1..=5) were evicted; newest device is retained.
        assert!(cache.ordered_ids(1, 42, &SlideshowScope::All, 10).is_none());
        assert!(
            cache
                .ordered_ids(newest, 42, &SlideshowScope::All, 10)
                .is_some()
        );

        // Inserting a newer generation prunes older-generation entries.
        cache.insert_ordered_ids(999, 42, SlideshowScope::All, 11, Arc::from([1, 2, 3]));
        assert_eq!(cache.list_count(), 1);

        // A late-arriving older generation must never overwrite or pollute the cache.
        cache.insert_ordered_ids(1, 42, SlideshowScope::All, 10, Arc::from([1]));
        assert!(cache.ordered_ids(1, 42, &SlideshowScope::All, 10).is_none());
        assert!(
            cache
                .ordered_ids(999, 42, &SlideshowScope::All, 11)
                .is_some()
        );
    }
}
