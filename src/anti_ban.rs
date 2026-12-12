use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use malabar_core::{CoreError, PolicyAdapter, Result, SandboxLimits};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use tracing::{debug, warn};

const CHAT_PACING_PRUNE_THRESHOLD: usize = 512;
const CHAT_PACING_HARD_CAP: usize = 2048;
const INBOUND_PRUNE_THRESHOLD: usize = 1024;
const INBOUND_HARD_CAP: usize = 4096;

/// Classification of outbound WhatsApp actions for risk-aware rate limiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundActionKind {
    Message,
    Dm,
    React,
    Poll,
    Delete,
}

impl OutboundActionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Message => "message",
            Self::Dm => "dm",
            Self::React => "reaction",
            Self::Poll => "poll",
            Self::Delete => "delete",
        }
    }
}

/// Configuration for outbound WhatsApp anti-ban pacing, rate limiting, and backoff.
#[derive(Debug, Clone)]
pub struct OutboundRateLimitConfig {
    pub enabled: bool,
    /// Sustained global outbound actions per minute across the session (0 denies all).
    pub global_max_per_min: u32,
    /// Short burst allowance for global outbound actions.
    pub global_burst: u32,
    /// Minimum gap between any two outbound actions across all chats.
    pub global_min_interval: Duration,
    /// Minimum gap between consecutive outbound actions targeting the same chat.
    pub per_chat_interval: Duration,
    /// Lower bound of random human-like pacing jitter.
    pub jitter_min: Duration,
    /// Upper bound of random human-like pacing jitter.
    pub jitter_max: Duration,
    /// Strict hourly cap for high-risk `SendDm` initiations (0 blocks all DMs).
    pub dm_max_per_hour: u32,
    /// Burst allowance for `SendDm`.
    pub dm_burst: u32,
    /// Dedicated per-minute cap for `React` bursts (0 blocks reactions).
    pub reaction_max_per_min: u32,
    /// Burst allowance for `React`.
    pub reaction_burst: u32,
    /// Dedicated per-minute cap for `SendPoll` bursts (0 blocks polls).
    pub poll_max_per_min: u32,
    /// Burst allowance for `SendPoll`.
    pub poll_burst: u32,
    /// Maximum concurrent in-flight outbound HTTP calls to WAHA.
    pub max_concurrent: usize,
    /// Maximum queued callers waiting for a pacing/concurrency slot before fast-failing.
    pub max_queue_depth: usize,
    /// Maximum time an outbound call may wait in the pacing/backoff queue.
    /// Must stay below `malabar-core`'s `SandboxLimits::max_wall_clock_ms` (default 15s).
    pub max_queue_wait: Duration,
    /// Initial backoff delay on HTTP 429 / 503 / rate-limit errors.
    pub backoff_initial: Duration,
    /// Maximum backoff delay ceiling.
    pub backoff_max: Duration,
}

impl Default for OutboundRateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            global_max_per_min: 15,
            global_burst: 4,
            global_min_interval: Duration::from_millis(400),
            per_chat_interval: Duration::from_millis(1_200),
            jitter_min: Duration::from_millis(150),
            jitter_max: Duration::from_millis(650),
            dm_max_per_hour: 10,
            dm_burst: 2,
            reaction_max_per_min: 10,
            reaction_burst: 3,
            poll_max_per_min: 4,
            poll_burst: 2,
            max_concurrent: 2,
            max_queue_depth: 16,
            max_queue_wait: Duration::from_millis(8_000),
            backoff_initial: Duration::from_millis(5_000),
            backoff_max: Duration::from_millis(60_000),
        }
    }
}

impl OutboundRateLimitConfig {
    /// Disable outbound pacing and rate limiting (primarily for tests or explicit opt-out).
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }
}

/// Optional best-effort typing presence configuration before sending text/media messages.
#[derive(Debug, Clone, Copy)]
pub struct TypingConfig {
    pub enabled: bool,
    pub duration: Duration,
}

impl Default for TypingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            duration: Duration::from_millis(800),
        }
    }
}

/// Permit returned by [`OutboundRateLimiter::acquire`], releasing concurrency capacity on drop.
pub struct RateLimitPermit {
    _permit: Option<OwnedSemaphorePermit>,
    deadline: Option<Instant>,
}

impl RateLimitPermit {
    /// Remaining wait budget before `max_queue_wait` is reached (used to bound optional typing).
    pub fn remaining_budget(&self) -> Option<Duration> {
        self.deadline
            .map(|d| d.saturating_duration_since(Instant::now()))
    }
}

/// Thread-safe outbound anti-ban pacer, token-bucket limiter, and backoff coordinator.
pub struct OutboundRateLimiter {
    config: OutboundRateLimitConfig,
    state: Arc<Mutex<LimiterState>>,
    in_flight: Arc<Semaphore>,
    jitter: JitterSource,
}

struct LimiterState {
    global_bucket: GcraBucket,
    dm_bucket: GcraBucket,
    reaction_bucket: GcraBucket,
    poll_bucket: GcraBucket,
    next_global_send_at: Option<Instant>,
    chat_next_send_at: HashMap<String, Instant>,
    pending: usize,
    backoff_until: Option<Instant>,
    consecutive_rate_limits: u32,
}

struct PendingGuard {
    state: Arc<Mutex<LimiterState>>,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.pending = state.pending.saturating_sub(1);
    }
}

impl OutboundRateLimiter {
    pub fn new(config: OutboundRateLimitConfig) -> Self {
        Self::with_jitter(config, JitterSource::new())
    }

    #[cfg(test)]
    fn with_seed(config: OutboundRateLimitConfig, seed: u64) -> Self {
        Self::with_jitter(config, JitterSource::with_seed(seed))
    }

    fn with_jitter(mut config: OutboundRateLimitConfig, jitter: JitterSource) -> Self {
        config.max_concurrent = config.max_concurrent.max(1);
        config.max_queue_depth = config.max_queue_depth.max(1);
        if config.jitter_max < config.jitter_min {
            config.jitter_max = config.jitter_min;
        }
        if config.backoff_max < config.backoff_initial {
            config.backoff_max = config.backoff_initial;
        }
        let max_concurrent = config.max_concurrent;
        let state = LimiterState {
            global_bucket: GcraBucket::from_rate(
                config.global_max_per_min,
                Duration::from_secs(60),
                config.global_burst,
            ),
            dm_bucket: GcraBucket::from_rate(
                config.dm_max_per_hour,
                Duration::from_secs(3600),
                config.dm_burst,
            ),
            reaction_bucket: GcraBucket::from_rate(
                config.reaction_max_per_min,
                Duration::from_secs(60),
                config.reaction_burst,
            ),
            poll_bucket: GcraBucket::from_rate(
                config.poll_max_per_min,
                Duration::from_secs(60),
                config.poll_burst,
            ),
            next_global_send_at: None,
            chat_next_send_at: HashMap::new(),
            pending: 0,
            backoff_until: None,
            consecutive_rate_limits: 0,
        };
        Self {
            config,
            state: Arc::new(Mutex::new(state)),
            in_flight: Arc::new(Semaphore::new(max_concurrent)),
            jitter,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Reserve an outbound pacing slot and acquire an in-flight execution permit.
    ///
    /// Never holds a `std::sync::Mutex` across `.await`. Fast-fails immediately if the queue is
    /// full, an action class is denied, or the required pacing/backoff wait exceeds
    /// `max_queue_wait`.
    pub async fn acquire(
        &self,
        chat_id: &str,
        kind: OutboundActionKind,
    ) -> Result<RateLimitPermit> {
        if !self.config.enabled {
            return Ok(RateLimitPermit {
                _permit: None,
                deadline: None,
            });
        }

        let start = Instant::now();
        let deadline = start + self.config.max_queue_wait;
        let (mut scheduled_at, pending_guard) =
            self.reserve_slot(start, deadline, chat_id, kind)?;

        loop {
            let now = Instant::now();
            if scheduled_at > now {
                let wait = scheduled_at.saturating_duration_since(now);
                debug!(
                    chat_id,
                    action = kind.as_str(),
                    wait_ms = wait.as_millis() as u64,
                    "pacing outbound WAHA action"
                );
                tokio::time::sleep_until(scheduled_at).await;
            }

            // Re-check global backoff after waking in case another request hit 429 while we slept.
            // Re-space against global/per-chat pacing so multiple waking waiters do not thundering-herd.
            if let Some(rescheduled) =
                self.reschedule_if_backed_off(Instant::now(), deadline, chat_id)?
            {
                scheduled_at = rescheduled;
                continue;
            }

            let permit = match tokio::time::timeout_at(
                deadline,
                Arc::clone(&self.in_flight).acquire_owned(),
            )
            .await
            {
                Ok(Ok(permit)) => permit,
                Ok(Err(_)) => {
                    return Err(CoreError::Platform(
                        "WAHA outbound rate limiter closed".into(),
                    ));
                }
                Err(_) => {
                    return Err(CoreError::Platform(format!(
                        "WAHA outbound {} timed out waiting for send slot after {}ms",
                        kind.as_str(),
                        self.config.max_queue_wait.as_millis()
                    )));
                }
            };

            // Final backoff check after acquiring permit (previous permit holder may have tripped 429).
            if let Some(rescheduled) =
                self.reschedule_if_backed_off(Instant::now(), deadline, chat_id)?
            {
                drop(permit);
                scheduled_at = rescheduled;
                continue;
            }

            drop(pending_guard);
            return Ok(RateLimitPermit {
                _permit: Some(permit),
                deadline: Some(deadline),
            });
        }
    }

    fn reserve_slot(
        &self,
        now: Instant,
        deadline: Instant,
        chat_id: &str,
        kind: OutboundActionKind,
    ) -> Result<(Instant, PendingGuard)> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());

        if state.pending >= self.config.max_queue_depth {
            warn!(
                chat_id,
                action = kind.as_str(),
                pending = state.pending,
                max_queue_depth = self.config.max_queue_depth,
                "rejecting outbound WAHA action: pacing queue full"
            );
            return Err(CoreError::Platform(format!(
                "WAHA outbound queue full ({}/{})",
                state.pending, self.config.max_queue_depth
            )));
        }

        if state.chat_next_send_at.len() >= CHAT_PACING_PRUNE_THRESHOLD {
            state.chat_next_send_at.retain(|_, next_at| *next_at > now);
            if state.chat_next_send_at.len() >= CHAT_PACING_HARD_CAP
                && let Some(oldest_key) = state
                    .chat_next_send_at
                    .iter()
                    .min_by_key(|(_, next_at)| **next_at)
                    .map(|(k, _)| k.clone())
            {
                state.chat_next_send_at.remove(&oldest_key);
            }
        }

        let mut earliest = now;

        if let Some(backoff_until) = state.backoff_until
            && backoff_until > earliest
        {
            if backoff_until > deadline {
                return Err(backoff_error(backoff_until));
            }
            earliest = backoff_until;
        }

        let global_ready = state.global_bucket.ready_at(now).ok_or_else(|| {
            CoreError::Platform("WAHA outbound sends are disabled by global rate limit (0)".into())
        })?;
        earliest = earliest.max(global_ready);

        if let Some(next_global) = state.next_global_send_at {
            earliest = earliest.max(next_global);
        }

        if let Some(&next_chat) = state.chat_next_send_at.get(chat_id) {
            earliest = earliest.max(next_chat);
        }

        let action_ready = match kind {
            OutboundActionKind::Dm => state.dm_bucket.ready_at(now).ok_or_else(|| {
                CoreError::Platform(
                    "WAHA outbound DMs are disabled by anti-ban policy (dm_max_per_hour=0)".into(),
                )
            })?,
            OutboundActionKind::React => state.reaction_bucket.ready_at(now).ok_or_else(|| {
                CoreError::Platform(
                    "WAHA outbound reactions are disabled by anti-ban policy (reaction_max_per_min=0)"
                        .into(),
                )
            })?,
            OutboundActionKind::Poll => state.poll_bucket.ready_at(now).ok_or_else(|| {
                CoreError::Platform(
                    "WAHA outbound polls are disabled by anti-ban policy (poll_max_per_min=0)"
                        .into(),
                )
            })?,
            OutboundActionKind::Message | OutboundActionKind::Delete => now,
        };
        earliest = earliest.max(action_ready);

        let jitter = self
            .jitter
            .next_duration(self.config.jitter_min, self.config.jitter_max);
        let scheduled_at = earliest + jitter;

        if scheduled_at > deadline {
            let needed = scheduled_at.saturating_duration_since(now);
            warn!(
                chat_id,
                action = kind.as_str(),
                needed_ms = needed.as_millis() as u64,
                max_wait_ms = self.config.max_queue_wait.as_millis() as u64,
                "rejecting outbound WAHA action: rate limit wait exceeds max_queue_wait"
            );
            return Err(CoreError::Platform(format!(
                "WAHA outbound {} rate-limited (required wait {}ms exceeds max {}ms)",
                kind.as_str(),
                needed.as_millis(),
                self.config.max_queue_wait.as_millis()
            )));
        }

        // All checks passed: commit reservations atomically.
        state.global_bucket.commit(scheduled_at);
        match kind {
            OutboundActionKind::Dm => state.dm_bucket.commit(scheduled_at),
            OutboundActionKind::React => state.reaction_bucket.commit(scheduled_at),
            OutboundActionKind::Poll => state.poll_bucket.commit(scheduled_at),
            OutboundActionKind::Message | OutboundActionKind::Delete => {}
        }
        state.next_global_send_at = Some(scheduled_at + self.config.global_min_interval);
        state.chat_next_send_at.insert(
            chat_id.to_string(),
            scheduled_at + self.config.per_chat_interval,
        );
        state.pending += 1;

        Ok((
            scheduled_at,
            PendingGuard {
                state: Arc::clone(&self.state),
            },
        ))
    }

    /// If global backoff is active at `now`, compute a new paced send instant after backoff
    /// (preventing a thundering herd of waking tasks), or fast-fail if it would exceed `deadline`.
    fn reschedule_if_backed_off(
        &self,
        now: Instant,
        deadline: Instant,
        chat_id: &str,
    ) -> Result<Option<Instant>> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(backoff_until) = state.backoff_until.filter(|&until| until > now) else {
            return Ok(None);
        };
        if backoff_until > deadline {
            return Err(backoff_error(backoff_until));
        }

        let mut earliest = backoff_until;
        if let Some(next_global) = state.next_global_send_at {
            earliest = earliest.max(next_global);
        }
        if let Some(&next_chat) = state.chat_next_send_at.get(chat_id) {
            earliest = earliest.max(next_chat);
        }
        let jitter = self
            .jitter
            .next_duration(self.config.jitter_min, self.config.jitter_max);
        let rescheduled = earliest + jitter;
        if rescheduled > deadline {
            return Err(backoff_error(rescheduled));
        }

        state.next_global_send_at = Some(rescheduled + self.config.global_min_interval);
        state.chat_next_send_at.insert(
            chat_id.to_string(),
            rescheduled + self.config.per_chat_interval,
        );
        Ok(Some(rescheduled))
    }

    /// Reject immediately if global backoff was engaged while this caller was preparing (e.g. typing).
    pub fn check_backoff(&self) -> Result<()> {
        if !self.config.enabled {
            return Ok(());
        }
        let now = Instant::now();
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(until) = state.backoff_until.filter(|&u| u > now) {
            return Err(backoff_error(until));
        }
        Ok(())
    }

    /// Record an upstream rate-limit / overload error (HTTP 429, 503, or rate-limit 5xx),
    /// engaging shared exponential backoff (honoring `Retry-After` up to `backoff_max`).
    pub fn record_backoff(&self, retry_after: Option<Duration>) -> Duration {
        if !self.config.enabled {
            return Duration::ZERO;
        }
        let now = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let exp = state.consecutive_rate_limits.min(10);
        let max_backoff = self.config.backoff_max.max(self.config.backoff_initial);
        let computed = self
            .config
            .backoff_initial
            .saturating_mul(1u32 << exp)
            .min(max_backoff);
        let delay = retry_after
            .map_or(computed, |ra| ra.max(computed))
            .min(max_backoff);
        state.consecutive_rate_limits = state.consecutive_rate_limits.saturating_add(1);
        let until = now + delay;
        state.backoff_until = Some(state.backoff_until.map_or(until, |prev| prev.max(until)));
        warn!(
            backoff_ms = delay.as_millis() as u64,
            consecutive = state.consecutive_rate_limits,
            "engaged WAHA outbound anti-ban backoff"
        );
        delay
    }

    /// Record a successful outbound WAHA response, resetting consecutive backoff escalation.
    pub fn record_success(&self) {
        if !self.config.enabled {
            return;
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.consecutive_rate_limits = 0;
    }
}

fn backoff_error(backoff_until: Instant) -> CoreError {
    let remaining_ms = backoff_until
        .saturating_duration_since(Instant::now())
        .as_millis();
    CoreError::Platform(format!(
        "WAHA outbound in rate-limit backoff ({remaining_ms}ms remaining)"
    ))
}

/// Configuration for inbound webhook anti-spam cooldowns.
#[derive(Debug, Clone, Copy)]
pub struct InboundCooldownConfig {
    pub enabled: bool,
    /// Minimum refill interval per `(chat_id, sender_id)`.
    pub user_cooldown: Duration,
    /// Burst allowance per `(chat_id, sender_id)` before throttling.
    pub user_burst: u32,
    /// Minimum refill interval per `chat_id` across all senders.
    pub room_cooldown: Duration,
    /// Burst allowance per `chat_id` before throttling.
    pub room_burst: u32,
}

impl Default for InboundCooldownConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            user_cooldown: Duration::from_millis(2_000),
            user_burst: 3,
            room_cooldown: Duration::from_millis(1_000),
            room_burst: 8,
        }
    }
}

impl InboundCooldownConfig {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThrottleDecision {
    Allowed,
    DroppedUser,
    DroppedRoom,
}

/// Inbound per-user and per-room anti-spam throttler for WAHA webhooks.
pub struct InboundCooldown {
    config: InboundCooldownConfig,
    state: Mutex<InboundState>,
}

#[derive(Default)]
struct InboundState {
    per_user: HashMap<(String, String), GcraBucket>,
    per_room: HashMap<String, GcraBucket>,
}

impl Default for InboundCooldown {
    fn default() -> Self {
        Self::new(InboundCooldownConfig::default())
    }
}

impl InboundCooldown {
    pub fn new(config: InboundCooldownConfig) -> Self {
        Self {
            config,
            state: Mutex::new(InboundState::default()),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Check whether an inbound event from `sender_id` in `chat_id` should be processed.
    ///
    /// Evaluates per-user and per-room buckets before mutating either so a single spammer cannot
    /// drain a group's shared room budget for other participants.
    pub fn check(&self, chat_id: &str, sender_id: &str) -> ThrottleDecision {
        if !self.config.enabled {
            return ThrottleDecision::Allowed;
        }

        let now = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        prune_inbound_map(&mut state.per_user, now);
        prune_inbound_map(&mut state.per_room, now);

        let user_key = (chat_id.to_string(), sender_id.to_string());
        if !self.config.user_cooldown.is_zero()
            && let Some(bucket) = state.per_user.get(&user_key)
            && !bucket.can_acquire_now(now)
        {
            return ThrottleDecision::DroppedUser;
        }

        if !self.config.room_cooldown.is_zero()
            && let Some(bucket) = state.per_room.get(chat_id)
            && !bucket.can_acquire_now(now)
        {
            return ThrottleDecision::DroppedRoom;
        }

        // Both buckets allow this event; commit both atomically.
        if !self.config.user_cooldown.is_zero() {
            state
                .per_user
                .entry(user_key)
                .or_insert_with(|| {
                    GcraBucket::from_interval(self.config.user_cooldown, self.config.user_burst)
                })
                .commit(now);
        }
        if !self.config.room_cooldown.is_zero() {
            state
                .per_room
                .entry(chat_id.to_string())
                .or_insert_with(|| {
                    GcraBucket::from_interval(self.config.room_cooldown, self.config.room_burst)
                })
                .commit(now);
        }

        ThrottleDecision::Allowed
    }
}

fn prune_inbound_map<K: Eq + std::hash::Hash + Clone>(
    map: &mut HashMap<K, GcraBucket>,
    now: Instant,
) {
    if map.len() < INBOUND_PRUNE_THRESHOLD {
        return;
    }
    map.retain(|_, bucket| !bucket.is_idle_at(now));
    if map.len() >= INBOUND_HARD_CAP
        && let Some(oldest_key) = map
            .iter()
            .min_by_key(|(_, bucket)| bucket.tat())
            .map(|(k, _)| k.clone())
    {
        map.remove(&oldest_key);
    }
}

/// Tighter `malabar-core` `PolicyAdapter` defaults tailored for WhatsApp anti-ban safety.
#[derive(Debug, Clone, Copy)]
pub struct WhatsAppPolicyConfig {
    /// Maximum outbound platform actions per plugin invocation (core default is 10).
    pub max_outbound_actions: usize,
    /// Maximum scheduled jobs allowed per `(room, plugin)` (core AllowAllPolicy is unlimited).
    pub max_jobs_per_plugin: usize,
}

impl Default for WhatsAppPolicyConfig {
    fn default() -> Self {
        Self {
            max_outbound_actions: 4,
            max_jobs_per_plugin: 5,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct WhatsAppPolicy {
    config: WhatsAppPolicyConfig,
}

impl WhatsAppPolicy {
    pub fn new(config: WhatsAppPolicyConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl PolicyAdapter for WhatsAppPolicy {
    async fn allow_schedule_job(
        &self,
        _room_id: &str,
        plugin_id: &str,
        current_jobs: usize,
    ) -> Result<()> {
        if current_jobs >= self.config.max_jobs_per_plugin {
            return Err(CoreError::PolicyDenied(format!(
                "plugin '{plugin_id}' reached WhatsApp scheduled job limit ({})",
                self.config.max_jobs_per_plugin
            )));
        }
        Ok(())
    }

    fn sandbox_limits(&self, _room_id: &str, _plugin_id: &str) -> SandboxLimits {
        SandboxLimits {
            max_outbound_actions: self.config.max_outbound_actions,
            ..SandboxLimits::default()
        }
    }
}

/// Generic Cell Rate Algorithm (GCRA) bucket using monotonic `tokio::time::Instant`.
#[derive(Debug, Clone)]
enum GcraBucket {
    DenyAll,
    Active {
        emission_interval: Duration,
        burst_tolerance: Duration,
        tat: Option<Instant>,
    },
}

impl GcraBucket {
    fn from_rate(max_per_window: u32, window: Duration, burst: u32) -> Self {
        if max_per_window == 0 {
            return Self::DenyAll;
        }
        let emission_interval = window / max_per_window;
        Self::from_interval(emission_interval, burst)
    }

    fn from_interval(emission_interval: Duration, burst: u32) -> Self {
        let burst = burst.max(1);
        let burst_tolerance = emission_interval.saturating_mul(burst - 1);
        Self::Active {
            emission_interval,
            burst_tolerance,
            tat: None,
        }
    }

    /// Earliest instant at or after `now` when the next token is available, without mutating state.
    /// Returns `None` if this bucket denies all requests.
    fn ready_at(&self, now: Instant) -> Option<Instant> {
        match self {
            Self::DenyAll => None,
            Self::Active {
                burst_tolerance,
                tat,
                ..
            } => {
                let Some(tat) = *tat else {
                    return Some(now);
                };
                // Equivalent to `max(now, tat - burst_tolerance)` without underflow near boot.
                let wait = tat.saturating_duration_since(now + *burst_tolerance);
                Some(now + wait)
            }
        }
    }

    fn can_acquire_now(&self, now: Instant) -> bool {
        self.ready_at(now).is_some_and(|ready| ready <= now)
    }

    fn commit(&mut self, scheduled_at: Instant) {
        if let Self::Active {
            emission_interval,
            tat,
            ..
        } = self
        {
            let base = tat.map_or(scheduled_at, |prev| prev.max(scheduled_at));
            *tat = Some(base + *emission_interval);
        }
    }

    fn is_idle_at(&self, now: Instant) -> bool {
        match self {
            Self::DenyAll => false,
            Self::Active { tat, .. } => tat.is_none_or(|t| t <= now),
        }
    }

    fn tat(&self) -> Option<Instant> {
        match self {
            Self::DenyAll => None,
            Self::Active { tat, .. } => *tat,
        }
    }
}

/// Lock-free xorshift64 jitter generator seeded from OS entropy via `RandomState`.
struct JitterSource {
    state: AtomicU64,
}

impl JitterSource {
    fn new() -> Self {
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u64(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos() as u64),
        );
        Self::with_seed(hasher.finish())
    }

    fn with_seed(seed: u64) -> Self {
        let non_zero = if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        };
        Self {
            state: AtomicU64::new(non_zero),
        }
    }

    fn next_u64(&self) -> u64 {
        self.state
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |mut x| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                Some(x)
            })
            .expect("closure always returns Some")
    }

    fn next_duration(&self, min: Duration, max: Duration) -> Duration {
        if max <= min {
            return min;
        }
        let span = (max - min).as_nanos().min(u128::from(u64::MAX)) as u64;
        let offset = if span == u64::MAX {
            self.next_u64()
        } else {
            self.next_u64() % (span + 1)
        };
        min + Duration::from_nanos(offset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_no_jitter_config() -> OutboundRateLimitConfig {
        OutboundRateLimitConfig {
            enabled: true,
            global_max_per_min: 60, // 1/sec
            global_burst: 3,
            global_min_interval: Duration::from_millis(200),
            per_chat_interval: Duration::from_secs(2),
            jitter_min: Duration::ZERO,
            jitter_max: Duration::ZERO,
            dm_max_per_hour: 60, // 1/min
            dm_burst: 2,
            reaction_max_per_min: 30, // 1/2s
            reaction_burst: 2,
            poll_max_per_min: 12, // 1/5s
            poll_burst: 1,
            max_concurrent: 2,
            max_queue_depth: 8,
            max_queue_wait: Duration::from_secs(5),
            backoff_initial: Duration::from_secs(2),
            backoff_max: Duration::from_secs(10),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn global_burst_and_sustained_refill_are_enforced() {
        let limiter = OutboundRateLimiter::with_seed(fast_no_jitter_config(), 1);
        let t0 = Instant::now();

        // 3 different chats consume the global burst of 3, spaced by global_min_interval (200ms).
        let _p1 = limiter
            .acquire("chat-1", OutboundActionKind::Message)
            .await
            .unwrap();
        assert_eq!(t0.elapsed(), Duration::ZERO);

        let _p2 = limiter
            .acquire("chat-2", OutboundActionKind::Message)
            .await
            .unwrap();
        assert_eq!(t0.elapsed(), Duration::from_millis(200));

        drop(_p1);
        drop(_p2);

        let _p3 = limiter
            .acquire("chat-3", OutboundActionKind::Message)
            .await
            .unwrap();
        assert_eq!(t0.elapsed(), Duration::from_millis(400));

        // 4th send exceeds burst of 3 -> must wait for GCRA refill.
        // At t=0: tat=1s; t=0.2: tat=2s; t=0.4: tat=3s. With burst=3 (tau=2s), ready_at = 3s - 2s = 1s.
        let _p4 = limiter
            .acquire("chat-4", OutboundActionKind::Message)
            .await
            .unwrap();
        assert_eq!(t0.elapsed(), Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn per_chat_pacing_isolates_different_chats() {
        let limiter = Arc::new(OutboundRateLimiter::with_seed(fast_no_jitter_config(), 1));
        let t0 = Instant::now();

        let p1 = limiter
            .acquire("chat-a", OutboundActionKind::Message)
            .await
            .unwrap();
        drop(p1);
        assert_eq!(t0.elapsed(), Duration::ZERO);

        // Sending to chat-b immediately only waits global_min_interval (200ms), NOT chat-a's 2s.
        let p2 = limiter
            .acquire("chat-b", OutboundActionKind::Message)
            .await
            .unwrap();
        drop(p2);
        assert_eq!(t0.elapsed(), Duration::from_millis(200));

        // Second message to chat-a must wait until t=2s.
        let p3 = limiter
            .acquire("chat-a", OutboundActionKind::Message)
            .await
            .unwrap();
        drop(p3);
        assert_eq!(t0.elapsed(), Duration::from_secs(2));
    }

    #[tokio::test(start_paused = true)]
    async fn jitter_stays_within_configured_bounds() {
        let mut cfg = fast_no_jitter_config();
        cfg.global_min_interval = Duration::ZERO;
        cfg.per_chat_interval = Duration::ZERO;
        cfg.global_burst = 20;
        cfg.jitter_min = Duration::from_millis(100);
        cfg.jitter_max = Duration::from_millis(300);
        let limiter = OutboundRateLimiter::with_seed(cfg, 42);

        let mut saw_variation = false;
        let mut first_delay = None;
        for i in 0..10 {
            let start = Instant::now();
            let p = limiter
                .acquire(&format!("chat-{i}"), OutboundActionKind::Message)
                .await
                .unwrap();
            let elapsed = start.elapsed();
            drop(p);
            assert!(
                elapsed >= Duration::from_millis(100) && elapsed <= Duration::from_millis(300),
                "jitter {elapsed:?} outside [100ms, 300ms]"
            );
            match first_delay {
                None => first_delay = Some(elapsed),
                Some(prev) if prev != elapsed => saw_variation = true,
                _ => {}
            }
        }
        assert!(saw_variation, "jitter should vary across sends");
    }

    #[tokio::test(start_paused = true)]
    async fn high_risk_dm_and_poll_buckets_enforce_stricter_limits() {
        let limiter = OutboundRateLimiter::with_seed(fast_no_jitter_config(), 1);

        // DM burst is 2 (refill 1/min, max_queue_wait is 5s -> 3rd DM must fast-fail).
        let p1 = limiter
            .acquire("user-1@c.us", OutboundActionKind::Dm)
            .await
            .unwrap();
        drop(p1);
        let p2 = limiter
            .acquire("user-2@c.us", OutboundActionKind::Dm)
            .await
            .unwrap();
        drop(p2);

        let err = limiter
            .acquire("user-3@c.us", OutboundActionKind::Dm)
            .await
            .err()
            .expect("3rd DM in burst should exceed max_queue_wait");
        assert!(err.to_string().contains("rate-limited"), "err was: {err}");

        // Normal group message still works while DM bucket is exhausted!
        let p_msg = limiter
            .acquire("group-1@g.us", OutboundActionKind::Message)
            .await
            .unwrap();
        drop(p_msg);

        // Poll bucket (burst=1, 1/5s) allows 1 poll immediately; 2nd poll waits ~5s or fails.
        let mut poll_cfg = fast_no_jitter_config();
        poll_cfg.poll_max_per_min = 6; // 1/10s
        poll_cfg.poll_burst = 1;
        poll_cfg.max_queue_wait = Duration::from_secs(3);
        let poll_limiter = OutboundRateLimiter::with_seed(poll_cfg, 1);
        let p_poll = poll_limiter
            .acquire("group-1@g.us", OutboundActionKind::Poll)
            .await
            .unwrap();
        drop(p_poll);
        assert!(
            poll_limiter
                .acquire("group-2@g.us", OutboundActionKind::Poll)
                .await
                .is_err()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn zero_limit_fails_closed() {
        let mut cfg = fast_no_jitter_config();
        cfg.dm_max_per_hour = 0;
        let limiter = OutboundRateLimiter::with_seed(cfg, 1);

        let err = limiter
            .acquire("user-1@c.us", OutboundActionKind::Dm)
            .await
            .err()
            .expect("dm_max_per_hour=0 should deny SendDm");
        assert!(err.to_string().contains("disabled"), "err was: {err}");
    }

    #[tokio::test(start_paused = true)]
    async fn queue_depth_cap_fast_fails_and_recovers_on_cancellation() {
        let mut cfg = fast_no_jitter_config();
        cfg.max_queue_depth = 2;
        cfg.max_queue_wait = Duration::from_secs(10);
        let limiter = Arc::new(OutboundRateLimiter::with_seed(cfg, 1));

        // First call goes immediately to chat-a, setting chat-a next_send_at = t+2s.
        let p0 = limiter
            .acquire("chat-a", OutboundActionKind::Message)
            .await
            .unwrap();
        drop(p0);

        // Spawn 2 waiters targeting chat-a (they will sleep at t+2s and t+4s).
        let l1 = Arc::clone(&limiter);
        let h1 =
            tokio::spawn(async move { l1.acquire("chat-a", OutboundActionKind::Message).await });
        let l2 = Arc::clone(&limiter);
        let h2 =
            tokio::spawn(async move { l2.acquire("chat-a", OutboundActionKind::Message).await });
        tokio::task::yield_now().await;

        // 3rd waiter sees queue full (2/2) and fast-fails immediately without sleeping.
        let err = limiter
            .acquire("chat-b", OutboundActionKind::Message)
            .await
            .err()
            .expect("should reject when queue full");
        assert!(err.to_string().contains("queue full"), "err was: {err}");

        // Cancel both waiters -> PendingGuard must release pending count cleanly.
        h1.abort();
        h2.abort();
        let _ = h1.await;
        let _ = h2.await;

        // Now a new call succeeds cleanly!
        let p_after = limiter
            .acquire("chat-c", OutboundActionKind::Message)
            .await
            .unwrap();
        drop(p_after);
    }

    #[tokio::test(start_paused = true)]
    async fn exponential_backoff_retry_after_and_post_wake_recheck() {
        let limiter = Arc::new(OutboundRateLimiter::with_seed(fast_no_jitter_config(), 1));

        // 1st rate-limit error -> initial 2s backoff.
        assert_eq!(limiter.record_backoff(None), Duration::from_secs(2));
        // 2nd consecutive -> 4s backoff.
        assert_eq!(limiter.record_backoff(None), Duration::from_secs(4));
        // 3rd with Retry-After=9s -> honors 9s (clamped by backoff_max=10s).
        assert_eq!(
            limiter.record_backoff(Some(Duration::from_secs(9))),
            Duration::from_secs(9)
        );
        // Active backoff (9s) > max_queue_wait (5s) -> fast-fails immediately!
        let start = Instant::now();
        let err = limiter
            .acquire("chat-1", OutboundActionKind::Message)
            .await
            .err()
            .expect("active backoff exceeding max_queue_wait must fast-fail");
        assert!(err.to_string().contains("backoff"), "err was: {err}");
        assert_eq!(start.elapsed(), Duration::ZERO);

        // Advance past backoff and record success -> resets consecutive counter back to 2s.
        tokio::time::advance(Duration::from_secs(10)).await;
        let p = limiter
            .acquire("chat-1", OutboundActionKind::Message)
            .await
            .unwrap();
        drop(p);
        limiter.record_success();
        assert_eq!(limiter.record_backoff(None), Duration::from_secs(2));

        // Test post-wake recheck: task sleeps for per-chat spacing (2s), and while sleeping,
        // another task triggers a 9s backoff -> waking task must fast-fail instead of sending.
        tokio::time::advance(Duration::from_secs(3)).await;
        let p = limiter
            .acquire("chat-x", OutboundActionKind::Message)
            .await
            .unwrap();
        drop(p);

        let l_wait = Arc::clone(&limiter);
        let waiter =
            tokio::spawn(
                async move { l_wait.acquire("chat-x", OutboundActionKind::Message).await },
            );
        tokio::task::yield_now().await;

        // Trigger huge backoff while `waiter` is asleep.
        limiter.record_backoff(Some(Duration::from_secs(10)));
        let res = waiter.await.unwrap();
        assert!(
            res.is_err(),
            "sleeping waiter must fast-fail after waking into a long backoff"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn inbound_cooldown_isolates_spammer_from_group_and_caps_room_flood() {
        let cooldown = InboundCooldown::new(InboundCooldownConfig {
            enabled: true,
            user_cooldown: Duration::from_secs(2),
            user_burst: 2,
            room_cooldown: Duration::from_secs(1),
            room_burst: 4,
        });

        // Spammer sends 5 messages immediately: first 2 allowed, next 3 dropped by user limit.
        assert_eq!(
            cooldown.check("group@g.us", "spammer@c.us"),
            ThrottleDecision::Allowed
        );
        assert_eq!(
            cooldown.check("group@g.us", "spammer@c.us"),
            ThrottleDecision::Allowed
        );
        assert_eq!(
            cooldown.check("group@g.us", "spammer@c.us"),
            ThrottleDecision::DroppedUser
        );
        assert_eq!(
            cooldown.check("group@g.us", "spammer@c.us"),
            ThrottleDecision::DroppedUser
        );
        assert_eq!(
            cooldown.check("group@g.us", "spammer@c.us"),
            ThrottleDecision::DroppedUser
        );

        // Because dropped user events did NOT consume room tokens, legitimate members still get
        // the remaining 2 room burst tokens (total 4).
        assert_eq!(
            cooldown.check("group@g.us", "alice@c.us"),
            ThrottleDecision::Allowed
        );
        assert_eq!(
            cooldown.check("group@g.us", "bob@c.us"),
            ThrottleDecision::Allowed
        );

        // 5th message in the room hits the room burst cap.
        assert_eq!(
            cooldown.check("group@g.us", "carol@c.us"),
            ThrottleDecision::DroppedRoom
        );

        // Another room is unaffected.
        assert_eq!(
            cooldown.check("other@g.us", "carol@c.us"),
            ThrottleDecision::Allowed
        );

        // After 2s, both room and spammer recover a token.
        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(
            cooldown.check("group@g.us", "spammer@c.us"),
            ThrottleDecision::Allowed
        );
    }

    #[tokio::test(start_paused = true)]
    async fn inbound_zero_cooldown_disables_scope_even_if_burst_is_zero() {
        let cooldown = InboundCooldown::new(InboundCooldownConfig {
            enabled: true,
            user_cooldown: Duration::ZERO,
            user_burst: 0,
            room_cooldown: Duration::from_secs(5),
            room_burst: 2,
        });

        assert_eq!(
            cooldown.check("group@g.us", "u1@c.us"),
            ThrottleDecision::Allowed
        );
        assert_eq!(
            cooldown.check("group@g.us", "u1@c.us"),
            ThrottleDecision::Allowed
        );
        // 3rd hits room burst, never DroppedUser.
        assert_eq!(
            cooldown.check("group@g.us", "u1@c.us"),
            ThrottleDecision::DroppedRoom
        );
    }

    #[tokio::test(start_paused = true)]
    async fn backoff_reschedule_prevents_thundering_herd() {
        let mut cfg = fast_no_jitter_config();
        cfg.global_burst = 10;
        cfg.global_min_interval = Duration::from_millis(500);
        cfg.per_chat_interval = Duration::from_millis(500);
        cfg.max_queue_wait = Duration::from_secs(10);
        cfg.backoff_initial = Duration::from_secs(3);
        let limiter = Arc::new(OutboundRateLimiter::with_seed(cfg, 1));
        let t0 = Instant::now();

        // Prime chat-a and chat-b so next sends sleep until t=500ms and t=1000ms.
        drop(
            limiter
                .acquire("chat-a", OutboundActionKind::Message)
                .await
                .unwrap(),
        );
        drop(
            limiter
                .acquire("chat-b", OutboundActionKind::Message)
                .await
                .unwrap(),
        );

        let l1 = Arc::clone(&limiter);
        let h1 = tokio::spawn(async move {
            let p = l1
                .acquire("chat-a", OutboundActionKind::Message)
                .await
                .unwrap();
            let done = t0.elapsed();
            drop(p);
            done
        });
        let l2 = Arc::clone(&limiter);
        let h2 = tokio::spawn(async move {
            let p = l2
                .acquire("chat-b", OutboundActionKind::Message)
                .await
                .unwrap();
            let done = t0.elapsed();
            drop(p);
            done
        });
        tokio::task::yield_now().await;

        // Trigger a 3s backoff while both tasks are asleep.
        limiter.record_backoff(None);

        let d1 = h1.await.unwrap();
        let d2 = h2.await.unwrap();
        assert!(d1 >= Duration::from_secs(3), "d1={d1:?}");
        assert!(d2 >= Duration::from_secs(3), "d2={d2:?}");
        let gap = d1.abs_diff(d2);
        assert!(
            gap >= Duration::from_millis(500),
            "rescheduled tasks should be spaced by global_min_interval (500ms), got gap={gap:?} (d1={d1:?}, d2={d2:?})"
        );
    }

    #[tokio::test]
    async fn whatsapp_policy_enforces_tighter_outbound_and_job_limits() {
        let policy = WhatsAppPolicy::new(WhatsAppPolicyConfig {
            max_outbound_actions: 3,
            max_jobs_per_plugin: 2,
        });

        let limits = policy.sandbox_limits("room-1", "plug-1");
        assert_eq!(limits.max_outbound_actions, 3);
        assert_eq!(
            limits.max_wall_clock_ms,
            SandboxLimits::default().max_wall_clock_ms
        );

        assert!(
            policy
                .allow_schedule_job("room-1", "plug-1", 0)
                .await
                .is_ok()
        );
        assert!(
            policy
                .allow_schedule_job("room-1", "plug-1", 1)
                .await
                .is_ok()
        );
        let err = policy
            .allow_schedule_job("room-1", "plug-1", 2)
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::PolicyDenied(_)));
    }
}
