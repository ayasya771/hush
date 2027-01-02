#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

pub const JOIN_BURST: u32 = 100;
pub const JOIN_REFILL_EVERY: Duration = Duration::from_secs(2);
pub const NEW_SLOT_BURST: u32 = 100;
pub const NEW_SLOT_REFILL_EVERY: Duration = Duration::from_secs(3);
pub const MAX_LIVE_SLOTS_PER_SOURCE: usize = 256;
pub const MAX_TRACKED_SOURCES: usize = 262_144;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub join_burst: u32,
    pub join_refill_every: Duration,
    pub new_slot_burst: u32,
    pub new_slot_refill_every: Duration,
    pub max_live_slots_per_source: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            join_burst: JOIN_BURST,
            join_refill_every: JOIN_REFILL_EVERY,
            new_slot_burst: NEW_SLOT_BURST,
            new_slot_refill_every: NEW_SLOT_REFILL_EVERY,
            max_live_slots_per_source: MAX_LIVE_SLOTS_PER_SOURCE,
        }
    }
}

impl Limits {
    pub fn from_env() -> Self {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        let defaults = Self::default();
        let positive = |name: &str| {
            lookup(name)
                .and_then(|value| value.trim().parse::<u64>().ok())
                .filter(|&value| value > 0)
        };
        Self {
            join_burst: positive("HUSH_RELAY_JOIN_BURST")
                .and_then(|value| u32::try_from(value).ok())
                .unwrap_or(defaults.join_burst),
            join_refill_every: positive("HUSH_RELAY_JOIN_REFILL_MS")
                .map(Duration::from_millis)
                .unwrap_or(defaults.join_refill_every),
            new_slot_burst: positive("HUSH_RELAY_SLOT_BURST")
                .and_then(|value| u32::try_from(value).ok())
                .unwrap_or(defaults.new_slot_burst),
            new_slot_refill_every: positive("HUSH_RELAY_SLOT_REFILL_MS")
                .map(Duration::from_millis)
                .unwrap_or(defaults.new_slot_refill_every),
            max_live_slots_per_source: positive("HUSH_RELAY_MAX_LIVE_SLOTS")
                .and_then(|value| usize::try_from(value).ok())
                .unwrap_or(defaults.max_live_slots_per_source),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceKey {
    V4([u8; 4]),
    V6Prefix([u8; 8]),
}

impl SourceKey {
    pub fn of(addr: SocketAddr) -> Self {
        match addr.ip() {
            IpAddr::V4(v4) => Self::V4(v4.octets()),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => Self::V4(v4.octets()),
                None => {
                    let mut prefix = [0u8; 8];
                    prefix.copy_from_slice(&v6.octets()[..8]);
                    Self::V6Prefix(prefix)
                }
            },
        }
    }
}

struct Bucket {
    tokens: u32,
    refilled_at: Instant,
}

pub struct SourceLimiter {
    burst: u32,
    refill_every: Duration,
    buckets: HashMap<SourceKey, Bucket>,
}

impl SourceLimiter {
    pub fn new(burst: u32, refill_every: Duration) -> Self {
        Self {
            burst: burst.max(1),
            refill_every: refill_every.max(Duration::from_millis(1)),
            buckets: HashMap::new(),
        }
    }

    pub fn allow(&mut self, key: SourceKey, now: Instant) -> bool {
        if self.buckets.len() >= MAX_TRACKED_SOURCES && !self.buckets.contains_key(&key) {
            return false;
        }
        let burst = self.burst;
        let every = self.refill_every;
        let bucket = self.buckets.entry(key).or_insert(Bucket {
            tokens: burst,
            refilled_at: now,
        });
        let elapsed = now.saturating_duration_since(bucket.refilled_at);
        if elapsed >= every {
            let earned = u32::try_from(elapsed.as_nanos() / every.as_nanos()).unwrap_or(u32::MAX);
            bucket.tokens = bucket.tokens.saturating_add(earned).min(burst);
            bucket.refilled_at = if bucket.tokens == burst {
                now
            } else {
                bucket.refilled_at + every * earned
            };
        }
        if bucket.tokens == 0 {
            return false;
        }
        bucket.tokens -= 1;
        true
    }

    pub fn forget_full(&mut self, now: Instant) {
        let burst = self.burst;
        let every = self.refill_every;
        self.buckets.retain(|_, bucket| {
            now.saturating_duration_since(bucket.refilled_at) < every * (burst - bucket.tokens)
        });
    }

    #[cfg(test)]
    pub fn tracked(&self) -> usize {
        self.buckets.len()
    }
}

pub struct SourceGuards {
    admits: SourceLimiter,
    joins: SourceLimiter,
    new_slots: SourceLimiter,
    max_live_slots: usize,
    live_slots: HashMap<SourceKey, usize>,
}

impl SourceGuards {
    pub fn new(limits: Limits) -> Self {
        Self {
            admits: SourceLimiter::new(limits.join_burst.max(256), Duration::from_secs(1)),
            joins: SourceLimiter::new(limits.join_burst, limits.join_refill_every),
            new_slots: SourceLimiter::new(limits.new_slot_burst, limits.new_slot_refill_every),
            max_live_slots: limits.max_live_slots_per_source.max(1),
            live_slots: HashMap::new(),
        }
    }

    pub fn allow_admit(&mut self, source: SocketAddr, now: Instant) -> bool {
        self.admits.allow(SourceKey::of(source), now)
    }

    pub fn allow_join(&mut self, source: SocketAddr, now: Instant) -> bool {
        self.joins.allow(SourceKey::of(source), now)
    }

    pub fn allow_new_slot(&mut self, source: SocketAddr, now: Instant) -> bool {
        let key = SourceKey::of(source);
        if self.live_slots.get(&key).copied().unwrap_or(0) >= self.max_live_slots {
            return false;
        }
        if !self.new_slots.allow(key, now) {
            return false;
        }
        *self.live_slots.entry(key).or_insert(0) += 1;
        true
    }

    pub fn recount(&mut self, slot_hosts: impl IntoIterator<Item = SocketAddr>, now: Instant) {
        self.live_slots.clear();
        for host in slot_hosts {
            *self.live_slots.entry(SourceKey::of(host)).or_insert(0) += 1;
        }
        self.admits.forget_full(now);
        self.joins.forget_full(now);
        self.new_slots.forget_full(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};

    fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::new(a, b, c, d), port))
    }

    fn v6(text: &str, port: u16) -> SocketAddr {
        SocketAddr::V6(SocketAddrV6::new(
            text.parse::<Ipv6Addr>().unwrap(),
            port,
            0,
            0,
        ))
    }

    #[test]
    fn a_source_gets_its_burst_then_one_request_per_period() {
        let t0 = Instant::now();
        let key = SourceKey::of(v4(192, 0, 2, 1, 4000));
        let mut limiter = SourceLimiter::new(3, Duration::from_secs(1));
        assert!((0..3).all(|_| limiter.allow(key, t0)));
        assert!(!limiter.allow(key, t0));
        assert!(!limiter.allow(key, t0 + Duration::from_millis(999)));
        assert!(limiter.allow(key, t0 + Duration::from_secs(1)));
        assert!(!limiter.allow(key, t0 + Duration::from_millis(1_500)));
        assert!(limiter.allow(key, t0 + Duration::from_millis(2_000)));
        let later = t0 + Duration::from_secs(60);
        assert!((0..3).all(|_| limiter.allow(key, later)));
        assert!(!limiter.allow(key, later));
    }

    #[test]
    fn sources_are_keyed_by_ipv4_address_and_ipv6_slash_64() {
        assert_eq!(
            SourceKey::of(v4(192, 0, 2, 1, 1000)),
            SourceKey::of(v4(192, 0, 2, 1, 2000))
        );
        assert_ne!(
            SourceKey::of(v4(192, 0, 2, 1, 1000)),
            SourceKey::of(v4(192, 0, 2, 2, 1000))
        );
        assert_eq!(
            SourceKey::of(v6("2001:db8:1:2::1", 1)),
            SourceKey::of(v6("2001:db8:1:2:ffff:ffff:ffff:9", 2))
        );
        assert_ne!(
            SourceKey::of(v6("2001:db8:1:2::1", 1)),
            SourceKey::of(v6("2001:db8:1:3::1", 1))
        );
        assert_eq!(
            SourceKey::of(v6("::ffff:192.0.2.1", 7)),
            SourceKey::of(v4(192, 0, 2, 1, 9))
        );
    }

    #[test]
    fn one_source_cannot_spend_another_sources_requests() {
        let t0 = Instant::now();
        let mut limiter = SourceLimiter::new(2, Duration::from_secs(3600));
        let busy = SourceKey::of(v4(198, 51, 100, 7, 1));
        let quiet = SourceKey::of(v4(198, 51, 100, 8, 1));
        assert!(limiter.allow(busy, t0) && limiter.allow(busy, t0));
        assert!(!limiter.allow(busy, t0));
        assert!(limiter.allow(quiet, t0));
    }

    #[test]
    fn full_buckets_are_forgotten_and_spent_ones_are_kept() {
        let t0 = Instant::now();
        let mut limiter = SourceLimiter::new(2, Duration::from_secs(10));
        let a = SourceKey::of(v4(203, 0, 113, 1, 1));
        let b = SourceKey::of(v4(203, 0, 113, 2, 1));
        assert!(limiter.allow(a, t0));
        assert!(limiter.allow(b, t0) && limiter.allow(b, t0));
        limiter.forget_full(t0 + Duration::from_secs(9));
        assert_eq!(limiter.tracked(), 2);
        limiter.forget_full(t0 + Duration::from_secs(10));
        assert_eq!(limiter.tracked(), 1);
        limiter.forget_full(t0 + Duration::from_secs(20));
        assert_eq!(limiter.tracked(), 0);
        assert!(limiter.allow(b, t0 + Duration::from_secs(20)));
    }

    #[test]
    fn the_source_table_fails_closed_when_full_and_recovers_after_expiry() {
        let t0 = Instant::now();
        let mut limiter = SourceLimiter::new(1, Duration::from_secs(3600));
        for i in 0..MAX_TRACKED_SOURCES as u32 {
            let [a, b, c, d] = i.to_be_bytes();
            assert!(limiter.allow(SourceKey::V4([a, b, c, d]), t0));
        }
        assert_eq!(limiter.tracked(), MAX_TRACKED_SOURCES);
        let newcomer = SourceKey::of(v6("2001:db8:ffff::1", 1));
        assert!(!limiter.allow(newcomer, t0));
        assert_eq!(limiter.tracked(), MAX_TRACKED_SOURCES);
        assert!(!limiter.allow(SourceKey::V4([0, 0, 0, 5]), t0));
        limiter.forget_full(t0 + Duration::from_secs(3600));
        assert!(limiter.allow(newcomer, t0 + Duration::from_secs(3600)));
    }

    #[test]
    fn the_live_slot_cap_counts_the_slots_a_source_hosts() {
        let t0 = Instant::now();
        let mut guards = SourceGuards::new(Limits {
            new_slot_burst: 100,
            max_live_slots_per_source: 3,
            ..Limits::default()
        });
        let host = v4(192, 0, 2, 50, 5000);
        let other_port = v4(192, 0, 2, 50, 6000);
        assert!(guards.allow_new_slot(host, t0));
        assert!(guards.allow_new_slot(other_port, t0));
        assert!(guards.allow_new_slot(host, t0));
        assert!(!guards.allow_new_slot(host, t0));
        assert!(guards.allow_new_slot(v4(192, 0, 2, 51, 5000), t0));
        guards.recount([host], t0);
        assert!(guards.allow_new_slot(host, t0));
        assert!(guards.allow_new_slot(host, t0));
        assert!(!guards.allow_new_slot(other_port, t0));
    }

    #[test]
    fn new_slots_and_joins_have_separate_budgets() {
        let t0 = Instant::now();
        let mut guards = SourceGuards::new(Limits {
            join_burst: 2,
            join_refill_every: Duration::from_secs(3600),
            new_slot_burst: 1,
            new_slot_refill_every: Duration::from_secs(3600),
            max_live_slots_per_source: 10,
        });
        let source = v4(192, 0, 2, 60, 1);
        assert!(guards.allow_new_slot(source, t0));
        assert!(!guards.allow_new_slot(source, t0));
        assert!(guards.allow_join(source, t0));
        assert!(guards.allow_join(source, t0));
        assert!(!guards.allow_join(source, t0));
    }

    #[test]
    fn limits_come_from_the_environment_and_bad_values_keep_the_defaults() {
        let set: HashMap<&str, &str> = [
            ("HUSH_RELAY_JOIN_BURST", "5"),
            ("HUSH_RELAY_JOIN_REFILL_MS", "250"),
            ("HUSH_RELAY_SLOT_BURST", " 7 "),
            ("HUSH_RELAY_SLOT_REFILL_MS", "60000"),
            ("HUSH_RELAY_MAX_LIVE_SLOTS", "9"),
        ]
        .into_iter()
        .collect();
        let limits = Limits::from_lookup(|name| set.get(name).map(|v| v.to_string()));
        assert_eq!(
            limits,
            Limits {
                join_burst: 5,
                join_refill_every: Duration::from_millis(250),
                new_slot_burst: 7,
                new_slot_refill_every: Duration::from_secs(60),
                max_live_slots_per_source: 9,
            }
        );
        for bad in ["0", "-3", "abc", "", "99999999999"] {
            let limits = Limits::from_lookup(|name| {
                (name == "HUSH_RELAY_JOIN_BURST").then(|| bad.to_string())
            });
            assert_eq!(limits, Limits::default(), "value {bad:?}");
        }
        assert_eq!(Limits::from_lookup(|_| None), Limits::default());
    }
}
