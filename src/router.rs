use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwapOption;
use bytes::Bytes;
use serde::Serialize;
use tokio::sync::mpsc;

use crate::protocol::{Digest32, KeyId, OfferId, ValidatedOffer, ct_eq_32, format_key_id};

/// Number of independent shards for subscriber routing and offer TTL caching.
const SHARDS: usize = 64;
/// Bounded outbound SSE frame queue per connected agent.
pub const STREAM_QUEUE_SIZE: usize = 32;
/// Maximum cached offer dedup entries per shard (`64 * 1024 = 65_536` global).
const MAX_OFFERS_PER_SHARD: usize = 1024;

/// Zero-overhead identity hasher for pre-hashed/random 64-bit `KeyId`s.
#[derive(Default)]
pub struct IdentityHasher(u64);

impl Hasher for IdentityHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        // Fallback for non-u64 writes (e.g., `(KeyId, OfferId)`).
        let mut h = self.0;
        for chunk in bytes.chunks(8) {
            let mut buf = [0u8; 8];
            buf[..chunk.len()].copy_from_slice(chunk);
            h = h.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ u64::from_le_bytes(buf);
        }
        self.0 = h;
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = i;
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

pub type FastBuildHasher = BuildHasherDefault<IdentityHasher>;
pub type KeyMap = HashMap<KeyId, Digest32, FastBuildHasher>;

#[inline]
fn shard_index(key_id: KeyId) -> usize {
    ((key_id.wrapping_mul(0x9E37_79B9_7F4A_7C15)) >> 58) as usize & (SHARDS - 1)
}

#[inline]
pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

struct SubscriberHandle {
    id: u64,
    tx: mpsc::Sender<Bytes>,
    connected_at_ms: u64,
    offers_sent: Arc<AtomicU64>,
}

struct CachedOffer {
    fingerprint: Digest32,
    expires_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishOutcome {
    Accepted,
    Duplicate,
    ConfigUnavailable,
    UnknownKey,
    Conflict,
    AgentUnavailable,
    QueueFull,
}

#[derive(Debug, Serialize)]
pub struct AgentPresence {
    pub key_id: String,
    pub connected_ms_ago: u64,
    pub offers_sent: u64,
}

/// Guard returned to an active SSE stream; removes the subscriber on drop if still current.
pub struct SubscriptionGuard {
    router: Arc<OfferRouter>,
    key_id: KeyId,
    sub_id: u64,
}

impl Drop for SubscriptionGuard {
    fn drop(&mut self) {
        self.router.unsubscribe(self.key_id, self.sub_id);
    }
}

type SubscriberShard = RwLock<HashMap<KeyId, SubscriberHandle, FastBuildHasher>>;
type OfferCacheShard = Mutex<HashMap<(KeyId, OfferId), CachedOffer, FastBuildHasher>>;

/// Wait-free key store + 64-way sharded subscriber router & offer TTL dedup cache.
pub struct OfferRouter {
    keys: ArcSwapOption<KeyMap>,
    subscribers: [SubscriberShard; SHARDS],
    offers: [OfferCacheShard; SHARDS],
    next_sub_id: AtomicU64,
}

impl OfferRouter {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            keys: ArcSwapOption::empty(),
            subscribers: std::array::from_fn(|_| RwLock::new(HashMap::default())),
            offers: std::array::from_fn(|_| Mutex::new(HashMap::default())),
            next_sub_id: AtomicU64::new(1),
        })
    }

    /// Returns `true` once at least one valid key snapshot has been loaded.
    #[inline]
    pub fn is_ready(&self) -> bool {
        self.keys.load().is_some()
    }

    /// Atomically swaps the key snapshot and disconnects subscribers whose keys rotated or vanished.
    pub fn update_keys(&self, updated: KeyMap) {
        let previous = self.keys.swap(Some(Arc::new(updated)));
        let current = self.keys.load();
        let Some(current) = current.as_ref() else {
            return;
        };

        for shard in &self.subscribers {
            let mut map = shard.write().expect("subscriber shard lock poisoned");
            map.retain(|key_id, _| {
                let Some(new_cred) = current.get(key_id) else {
                    return false;
                };
                match previous.as_ref().and_then(|prev| prev.get(key_id)) {
                    Some(old_cred) => ct_eq_32(new_cred, old_cred),
                    None => true,
                }
            });
        }
    }

    /// Authenticates an agent credential (`key_id`, `sha256(secret)`) without locking.
    #[inline]
    pub fn authenticate_agent(&self, key_id: KeyId, secret_sha256: &Digest32) -> Result<bool, ()> {
        let guard = self.keys.load();
        let Some(keys) = guard.as_ref() else {
            return Err(());
        };
        Ok(keys
            .get(&key_id)
            .is_some_and(|expected| ct_eq_32(expected, secret_sha256)))
    }

    /// Registers an SSE subscriber for `key_id`, superseding any previous stream for that key.
    pub fn subscribe(
        self: &Arc<Self>,
        key_id: KeyId,
    ) -> (mpsc::Receiver<Bytes>, SubscriptionGuard) {
        let (tx, rx) = mpsc::channel(STREAM_QUEUE_SIZE);
        let sub_id = self.next_sub_id.fetch_add(1, Ordering::Relaxed);
        let handle = SubscriberHandle {
            id: sub_id,
            tx,
            connected_at_ms: now_millis(),
            offers_sent: Arc::new(AtomicU64::new(0)),
        };

        let shard = &self.subscribers[shard_index(key_id)];
        {
            let mut map = shard.write().expect("subscriber shard lock poisoned");
            // Dropping the old handle closes its `mpsc::Sender`, cleanly ending the old SSE stream.
            map.insert(key_id, handle);
        }

        (
            rx,
            SubscriptionGuard {
                router: Arc::clone(self),
                key_id,
                sub_id,
            },
        )
    }

    fn unsubscribe(&self, key_id: KeyId, sub_id: u64) {
        let shard = &self.subscribers[shard_index(key_id)];
        let mut map = shard.write().expect("subscriber shard lock poisoned");
        if map.get(&key_id).is_some_and(|active| active.id == sub_id) {
            map.remove(&key_id);
        }
    }

    /// Hot-path O(1) identification-wise offer routing + TTL dedup + bounded non-blocking enqueue.
    pub fn publish(&self, offer: ValidatedOffer, now_ms: u64) -> PublishOutcome {
        // 1. Wait-free key existence check.
        let keys_guard = self.keys.load();
        let Some(keys) = keys_guard.as_ref() else {
            return PublishOutcome::ConfigUnavailable;
        };
        if !keys.contains_key(&offer.key_id) {
            return PublishOutcome::UnknownKey;
        }

        let shard_idx = shard_index(offer.key_id);
        let dedup_key = (offer.key_id, offer.id);

        // 2. Per-shard TTL dedup check.
        {
            let mut cache = self.offers[shard_idx]
                .lock()
                .expect("offer cache shard lock poisoned");
            if let Some(prev) = cache.get(&dedup_key)
                && prev.expires_at > now_ms
            {
                return if ct_eq_32(&prev.fingerprint, &offer.fingerprint) {
                    PublishOutcome::Duplicate
                } else {
                    PublishOutcome::Conflict
                };
            }
            if cache.len() >= MAX_OFFERS_PER_SHARD {
                cache.retain(|_, entry| entry.expires_at > now_ms);
                if cache.len() >= MAX_OFFERS_PER_SHARD {
                    return PublishOutcome::QueueFull;
                }
            }
        }

        // 3. Direct O(1) shard read-lock lookup + non-blocking bounded queue push.
        let delivered = {
            let subs = self.subscribers[shard_idx]
                .read()
                .expect("subscriber shard lock poisoned");
            let Some(sub) = subs.get(&offer.key_id) else {
                return PublishOutcome::AgentUnavailable;
            };
            match sub.tx.try_send(offer.sse_frame) {
                Ok(()) => {
                    sub.offers_sent.fetch_add(1, Ordering::Relaxed);
                    true
                }
                Err(mpsc::error::TrySendError::Full(_)) => return PublishOutcome::QueueFull,
                Err(mpsc::error::TrySendError::Closed(_)) => false,
            }
        };

        if !delivered {
            return PublishOutcome::AgentUnavailable;
        }

        // 4. Record TTL entry after successful enqueue.
        let mut cache = self.offers[shard_idx]
            .lock()
            .expect("offer cache shard lock poisoned");
        cache.insert(
            dedup_key,
            CachedOffer {
                fingerprint: offer.fingerprint,
                expires_at: offer.expires_at,
            },
        );
        PublishOutcome::Accepted
    }

    /// Removes expired offer TTL entries across all shards.
    pub fn prune_expired_offers(&self, now_ms: u64) -> usize {
        let mut removed = 0usize;
        for shard in &self.offers {
            let mut cache = shard.lock().expect("offer cache shard lock poisoned");
            let before = cache.len();
            cache.retain(|_, entry| entry.expires_at > now_ms);
            removed += before - cache.len();
        }
        removed
    }

    /// Returns active agent presence snapshots for `GET /v1/agents`.
    pub fn list_agents(&self, now_ms: u64) -> Vec<AgentPresence> {
        let mut out = Vec::new();
        for shard in &self.subscribers {
            let map = shard.read().expect("subscriber shard lock poisoned");
            for (&key_id, sub) in map.iter() {
                out.push(AgentPresence {
                    key_id: format_key_id(key_id),
                    connected_ms_ago: now_ms.saturating_sub(sub.connected_at_ms),
                    offers_sent: sub.offers_sent.load(Ordering::Relaxed),
                });
            }
        }
        out
    }

    /// Gracefully closes all active SSE streams (e.g. on SIGTERM).
    pub fn close_all(&self) {
        for shard in &self.subscribers {
            shard
                .write()
                .expect("subscriber shard lock poisoned")
                .clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{OfferPayload, parse_key_id, sha256, validate_offer};

    fn make_router_with_key(key_hex: &str, secret_hex: &str) -> (Arc<OfferRouter>, KeyId) {
        let router = OfferRouter::new();
        let key_id = parse_key_id(key_hex).unwrap();
        let mut map = KeyMap::default();
        map.insert(key_id, sha256(secret_hex.as_bytes()));
        router.update_keys(map);
        (router, key_id)
    }

    fn make_offer(
        id_hex: &str,
        key_hex: &str,
        tunnel_ip: &str,
        expires_at: u64,
        now: u64,
    ) -> ValidatedOffer {
        validate_offer(
            OfferPayload {
                token: id_hex.to_string(),
                key_id: key_hex.to_string(),
                tunnel_ip: tunnel_ip.to_string(),
                expires_at,
            },
            now,
        )
        .unwrap()
    }

    #[test]
    fn publish_routes_dedups_detects_conflicts_and_prunes_ttl() {
        let now = 1_700_000_000_000u64;
        let key_hex = "0102030405060708";
        let secret_hex = "11".repeat(32);
        let (router, key_id) = make_router_with_key(key_hex, &secret_hex);

        let id_hex = "aa".repeat(32);
        // No subscriber yet -> AgentUnavailable
        assert_eq!(
            router.publish(
                make_offer(&id_hex, key_hex, "127.0.0.1:25565", now + 5_000, now),
                now
            ),
            PublishOutcome::AgentUnavailable
        );

        let (mut rx, _guard) = router.subscribe(key_id);
        // First publish -> Accepted
        assert_eq!(
            router.publish(
                make_offer(&id_hex, key_hex, "127.0.0.1:25565", now + 5_000, now),
                now
            ),
            PublishOutcome::Accepted
        );
        let frame = rx.try_recv().expect("SSE frame enqueued");
        assert!(frame.starts_with(b"id: "));

        // Identical replay -> Duplicate
        assert_eq!(
            router.publish(
                make_offer(&id_hex, key_hex, "127.0.0.1:25565", now + 5_000, now),
                now
            ),
            PublishOutcome::Duplicate
        );

        // Same ID with different payload -> Conflict
        assert_eq!(
            router.publish(
                make_offer(&id_hex, key_hex, "127.0.0.1:25566", now + 5_000, now),
                now
            ),
            PublishOutcome::Conflict
        );

        // After TTL expiry -> pruned and accepted again
        assert_eq!(router.prune_expired_offers(now + 5_001), 1);
        assert_eq!(
            router.publish(
                make_offer(
                    &id_hex,
                    key_hex,
                    "127.0.0.1:25566",
                    now + 10_000,
                    now + 5_001
                ),
                now + 5_001
            ),
            PublishOutcome::Accepted
        );
    }

    #[test]
    fn subscription_guard_does_not_evict_newer_subscriber() {
        let key_hex = "0102030405060708";
        let (router, key_id) = make_router_with_key(key_hex, &"11".repeat(32));

        let (_rx1, guard1) = router.subscribe(key_id);
        let (mut rx2, _guard2) = router.subscribe(key_id);

        // Dropping superseded guard1 must NOT remove guard2
        drop(guard1);
        let now = 1_700_000_000_000u64;
        assert_eq!(
            router.publish(
                make_offer(
                    &"bb".repeat(32),
                    key_hex,
                    "127.0.0.1:25565",
                    now + 5_000,
                    now
                ),
                now
            ),
            PublishOutcome::Accepted
        );
        assert!(rx2.try_recv().is_ok());
    }

    #[test]
    fn key_rotation_disconnects_affected_subscriber() {
        let key_hex = "0102030405060708";
        let (router, key_id) = make_router_with_key(key_hex, &"11".repeat(32));

        let (mut rx, _guard) = router.subscribe(key_id);
        let mut rotated = KeyMap::default();
        rotated.insert(key_id, sha256("22".repeat(32).as_bytes()));
        router.update_keys(rotated);

        assert!(rx.try_recv().is_err());
        assert_eq!(router.list_agents(now_millis()).len(), 0);
    }
}
