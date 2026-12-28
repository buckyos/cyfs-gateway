//! Last-known-good cache for lookups that sit on the per-connection path.
//!
//! A relay answers "which device serves this hostname" and "which key does this
//! peer name map to" once per forwarded connection. Both answers change rarely
//! and cost a remote round trip (or several) to recompute, so a plain TTL cache
//! makes one connection in every TTL window wait for the refresh. This cache
//! keeps serving the previous answer while one caller refreshes it off the
//! connection path, and only stops serving it once it is older than
//! `usable_for`.
//!
//! The cache never refreshes by itself: there is no timer. An entry is
//! revalidated only when it is used, so an idle key costs nothing and simply
//! ages out.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A refresh that neither stored a new value nor removed the entry within this
/// time is treated as lost, so another caller may claim the refresh.
const REFRESH_CLAIM_TIMEOUT: Duration = Duration::from_secs(30);

/// A value read from a [`RevalidatingCache`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedValue<V> {
    pub value: V,
    /// The value is older than `fresh_for`. It is still good to use, but the
    /// caller should claim the refresh with [`RevalidatingCache::begin_refresh`]
    /// and recompute it in the background.
    pub stale: bool,
}

struct Entry<V> {
    value: V,
    stored_at: Instant,
    refresh_claimed_at: Option<Instant>,
}

pub struct RevalidatingCache<V> {
    entries: Mutex<HashMap<String, Entry<V>>>,
    fresh_for: Duration,
    usable_for: Duration,
    capacity: usize,
}

impl<V: Clone> RevalidatingCache<V> {
    /// `fresh_for`: how long a stored value is used without revalidation.
    /// `usable_for`: how long it may still be served while a refresh runs;
    /// past that the entry is gone and the caller has to compute the value
    /// before answering. `capacity` bounds the number of keys.
    pub fn new(fresh_for: Duration, usable_for: Duration, capacity: usize) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            fresh_for,
            usable_for: usable_for.max(fresh_for),
            capacity,
        }
    }

    pub fn get(&self, key: &str) -> Option<CachedValue<V>> {
        self.get_at(key, Instant::now())
    }

    /// Claims the background refresh of `key`. Returns true for exactly one
    /// caller per refresh; that caller must finish with [`Self::store`] or
    /// [`Self::remove`].
    pub fn begin_refresh(&self, key: &str) -> bool {
        self.begin_refresh_at(key, Instant::now())
    }

    pub fn store(&self, key: impl Into<String>, value: V) {
        self.store_at(key.into(), value, Instant::now())
    }

    pub fn remove(&self, key: &str) {
        self.lock().remove(key);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Entry<V>>> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn get_at(&self, key: &str, now: Instant) -> Option<CachedValue<V>> {
        let mut entries = self.lock();
        let age = now.saturating_duration_since(entries.get(key)?.stored_at);
        if age >= self.usable_for {
            entries.remove(key);
            return None;
        }
        let entry = entries.get(key)?;
        Some(CachedValue {
            value: entry.value.clone(),
            stale: age >= self.fresh_for,
        })
    }

    fn begin_refresh_at(&self, key: &str, now: Instant) -> bool {
        let mut entries = self.lock();
        let Some(entry) = entries.get_mut(key) else {
            return false;
        };
        let claimed = entry.refresh_claimed_at.is_some_and(|claimed_at| {
            now.saturating_duration_since(claimed_at) < REFRESH_CLAIM_TIMEOUT
        });
        if claimed {
            return false;
        }
        entry.refresh_claimed_at = Some(now);
        true
    }

    fn store_at(&self, key: String, value: V, now: Instant) {
        if self.capacity == 0 {
            return;
        }
        let mut entries = self.lock();
        if entries.len() >= self.capacity && !entries.contains_key(&key) {
            let usable_for = self.usable_for;
            entries.retain(|_, entry| now.saturating_duration_since(entry.stored_at) < usable_for);
        }
        if entries.len() >= self.capacity && !entries.contains_key(&key) {
            if let Some(oldest_key) = entries
                .iter()
                .min_by_key(|(_, entry)| entry.stored_at)
                .map(|(key, _)| key.clone())
            {
                entries.remove(oldest_key.as_str());
            }
        }
        entries.insert(
            key,
            Entry {
                value,
                stored_at: now,
                refresh_claimed_at: None,
            },
        );
    }
}

impl<V: Clone + Send + 'static> RevalidatingCache<V> {
    /// The cached value of `key`, or what `resolve` returns when nothing usable
    /// is cached. A stale value is returned at once while `resolve` runs in a
    /// background task, one at a time per key.
    ///
    /// `None` from `resolve` is never stored, so only positive answers are
    /// served from the cache. A background `None` drops the entry: the next
    /// caller waits for a real answer instead of getting the old one again.
    pub async fn get_or_resolve<F, Fut>(self: &Arc<Self>, key: &str, resolve: F) -> Option<V>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Option<V>> + Send + 'static,
    {
        if let Some(cached) = self.get(key) {
            if cached.stale && self.begin_refresh(key) {
                let cache = self.clone();
                let key = key.to_string();
                let refresh = resolve();
                tokio::spawn(async move {
                    match refresh.await {
                        Some(value) => cache.store(key, value),
                        None => cache.remove(&key),
                    }
                });
            }
            return Some(cached.value);
        }
        let value = resolve().await?;
        self.store(key, value.clone());
        Some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use tokio::sync::Notify;

    const FRESH: Duration = Duration::from_secs(5);
    const USABLE: Duration = Duration::from_secs(600);

    fn cache(capacity: usize) -> RevalidatingCache<u32> {
        RevalidatingCache::new(FRESH, USABLE, capacity)
    }

    #[test]
    fn value_is_fresh_then_stale_then_gone() {
        let cache = cache(4);
        let t0 = Instant::now();
        cache.store_at("a".to_string(), 1, t0);

        assert_eq!(
            cache.get_at("a", t0 + FRESH - Duration::from_millis(1)),
            Some(CachedValue {
                value: 1,
                stale: false
            })
        );
        assert_eq!(
            cache.get_at("a", t0 + FRESH),
            Some(CachedValue {
                value: 1,
                stale: true
            })
        );
        assert_eq!(
            cache.get_at("a", t0 + USABLE - Duration::from_millis(1)),
            Some(CachedValue {
                value: 1,
                stale: true
            })
        );
        assert_eq!(cache.get_at("a", t0 + USABLE), None);
        // The expired entry is dropped, not just hidden.
        assert_eq!(cache.get_at("a", t0), None);
    }

    #[test]
    fn only_one_caller_claims_a_refresh_until_it_finishes() {
        let cache = cache(4);
        let t0 = Instant::now();
        cache.store_at("a".to_string(), 1, t0);
        let stale_at = t0 + FRESH;

        assert!(cache.begin_refresh_at("a", stale_at));
        assert!(!cache.begin_refresh_at("a", stale_at));
        // The old value keeps being served while the refresh runs.
        assert_eq!(cache.get_at("a", stale_at).map(|v| v.value), Some(1));

        cache.store_at("a".to_string(), 2, stale_at);
        assert_eq!(
            cache.get_at("a", stale_at),
            Some(CachedValue {
                value: 2,
                stale: false
            })
        );
        // A finished refresh frees the claim for the next stale period.
        assert!(cache.begin_refresh_at("a", stale_at + FRESH));
    }

    #[test]
    fn lost_refresh_claim_can_be_taken_over() {
        let cache = cache(4);
        let t0 = Instant::now();
        cache.store_at("a".to_string(), 1, t0);

        assert!(cache.begin_refresh_at("a", t0 + FRESH));
        let just_before = t0 + FRESH + REFRESH_CLAIM_TIMEOUT - Duration::from_millis(1);
        assert!(!cache.begin_refresh_at("a", just_before));
        assert!(cache.begin_refresh_at("a", t0 + FRESH + REFRESH_CLAIM_TIMEOUT));
    }

    #[test]
    fn refresh_of_a_missing_key_is_not_claimed() {
        let cache = cache(4);
        assert!(!cache.begin_refresh("missing"));
    }

    #[test]
    fn removed_entry_is_a_miss() {
        let cache = cache(4);
        cache.store("a", 1);
        cache.remove("a");
        assert_eq!(cache.get("a"), None);
    }

    #[test]
    fn full_cache_drops_expired_entries_before_live_ones() {
        let cache = cache(2);
        let t0 = Instant::now();
        cache.store_at("expired".to_string(), 1, t0);
        cache.store_at("live".to_string(), 2, t0 + USABLE - Duration::from_secs(1));
        let now = t0 + USABLE;

        cache.store_at("new".to_string(), 3, now);

        assert_eq!(cache.get_at("expired", now), None);
        assert_eq!(cache.get_at("live", now).map(|v| v.value), Some(2));
        assert_eq!(cache.get_at("new", now).map(|v| v.value), Some(3));
    }

    #[test]
    fn full_cache_evicts_the_oldest_live_entry() {
        let cache = cache(2);
        let t0 = Instant::now();
        cache.store_at("older".to_string(), 1, t0);
        cache.store_at("newer".to_string(), 2, t0 + Duration::from_secs(1));
        let now = t0 + Duration::from_secs(2);

        cache.store_at("new".to_string(), 3, now);

        assert_eq!(cache.get_at("older", now), None);
        assert_eq!(cache.get_at("newer", now).map(|v| v.value), Some(2));
        assert_eq!(cache.get_at("new", now).map(|v| v.value), Some(3));
    }

    #[test]
    fn overwriting_a_key_at_capacity_evicts_nothing() {
        let cache = cache(2);
        let t0 = Instant::now();
        cache.store_at("a".to_string(), 1, t0);
        cache.store_at("b".to_string(), 2, t0);

        cache.store_at("a".to_string(), 3, t0);

        assert_eq!(cache.get_at("a", t0).map(|v| v.value), Some(3));
        assert_eq!(cache.get_at("b", t0).map(|v| v.value), Some(2));
    }

    #[test]
    fn zero_capacity_disables_the_cache() {
        let cache = cache(0);
        cache.store("a", 1);
        assert_eq!(cache.get("a"), None);
    }

    // Resolver whose answer and call count the test controls.
    struct Source {
        calls: AtomicU32,
        answer: Mutex<Option<u32>>,
    }

    impl Source {
        fn new(answer: Option<u32>) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicU32::new(0),
                answer: Mutex::new(answer),
            })
        }

        fn set(&self, answer: Option<u32>) {
            *self.answer.lock().unwrap() = answer;
        }

        fn calls(&self) -> u32 {
            self.calls.load(Ordering::SeqCst)
        }

        fn resolve(self: &Arc<Self>) -> impl Future<Output = Option<u32>> + Send + 'static {
            let this = self.clone();
            async move {
                this.calls.fetch_add(1, Ordering::SeqCst);
                *this.answer.lock().unwrap()
            }
        }
    }

    async fn wait_until(what: &str, condition: impl Fn() -> bool) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !condition() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting until {what}"));
    }

    #[tokio::test]
    async fn fresh_answer_is_served_without_resolving_again() {
        let cache = Arc::new(cache(4));
        let source = Source::new(Some(1));

        assert_eq!(cache.get_or_resolve("a", || source.resolve()).await, Some(1));
        source.set(Some(2));
        assert_eq!(cache.get_or_resolve("a", || source.resolve()).await, Some(1));

        assert_eq!(source.calls(), 1);
    }

    #[tokio::test]
    async fn stale_answer_is_served_at_once_and_refreshed_behind_the_caller() {
        let cache = Arc::new(RevalidatingCache::new(Duration::ZERO, USABLE, 4));
        let source = Source::new(Some(1));
        assert_eq!(cache.get_or_resolve("a", || source.resolve()).await, Some(1));
        source.set(Some(2));

        // The refresh cannot finish before the test lets it, so the caller
        // getting an answer shows it did not wait for it.
        let release = Arc::new(Notify::new());
        let gated = || {
            let refresh = source.resolve();
            let release = release.clone();
            async move {
                release.notified().await;
                refresh.await
            }
        };
        assert_eq!(cache.get_or_resolve("a", gated).await, Some(1));
        // Callers arriving while it runs get the old answer and start nothing.
        assert_eq!(cache.get_or_resolve("a", || source.resolve()).await, Some(1));
        assert_eq!(source.calls(), 1);

        release.notify_one();
        wait_until("the refreshed answer is cached", || {
            cache.get("a").map(|cached| cached.value) == Some(2)
        })
        .await;
        assert_eq!(source.calls(), 2);
    }

    #[tokio::test]
    async fn refresh_without_an_answer_drops_the_entry() {
        let cache = Arc::new(RevalidatingCache::new(Duration::ZERO, USABLE, 4));
        let source = Source::new(Some(1));
        assert_eq!(cache.get_or_resolve("a", || source.resolve()).await, Some(1));
        source.set(None);

        assert_eq!(cache.get_or_resolve("a", || source.resolve()).await, Some(1));
        wait_until("the entry is dropped", || cache.get("a").is_none()).await;

        assert_eq!(cache.get_or_resolve("a", || source.resolve()).await, None);
    }

    #[tokio::test]
    async fn missing_answer_is_looked_up_every_time() {
        let cache = Arc::new(cache(4));
        let source = Source::new(None);

        assert_eq!(cache.get_or_resolve("a", || source.resolve()).await, None);
        assert_eq!(cache.get_or_resolve("a", || source.resolve()).await, None);
        assert_eq!(source.calls(), 2);

        // It shows up as soon as it exists; no negative answer was kept.
        source.set(Some(1));
        assert_eq!(cache.get_or_resolve("a", || source.resolve()).await, Some(1));
    }
}
