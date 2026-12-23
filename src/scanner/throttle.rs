//! Makes sure we send packets at the correct rate.
//!
//! Uses a token bucket with a bounded burst (about 10 ms worth of packets) so
//! the rate can be changed dynamically by the bandwidth monitor and drops to
//! zero almost immediately when the network is saturated.

use std::{
    collections::VecDeque,
    thread,
    time::{Duration, Instant},
};

/// Maximum time to sleep in one call. Keeping this short lets the caller
/// re-check the dynamically changing network limit and scan duration.
const MAX_SLEEP: Duration = Duration::from_millis(50);
/// Target batch size is this much of the current rate, bounded below/above.
const BATCH_WINDOW_SECS: f64 = 0.010;
const MIN_BATCH_SIZE: f64 = 1.0;
const MAX_BATCH_SIZE: f64 = 10_000.0;
const BATCH_BUFFER_LEN: usize = 256;

pub struct Throttler {
    max_rate: u64,

    batch_buffer: VecDeque<Batch>,

    /// Packet tokens accumulated since the last send.
    tokens: f64,

    last_refill: Instant,

    total_packets_sent: u64,
}

pub struct Batch {
    pub time: Instant,
    pub total_packets_sent_before: u64,
    pub batch_size: u64,
}

impl Throttler {
    pub fn new(max_packets_per_second: u64) -> Self {
        Self {
            max_rate: max_packets_per_second,
            batch_buffer: VecDeque::new(),
            tokens: 0.0,
            last_refill: Instant::now(),
            total_packets_sent: 0,
        }
    }

    pub fn max_rate(&self) -> u64 {
        self.max_rate
    }

    /// Change the rate limit. Used by the adaptive network bandwidth limiter.
    pub fn set_max_rate(&mut self, max_packets_per_second: u64) {
        self.refill();
        self.max_rate = max_packets_per_second;
        if max_packets_per_second == 0 {
            self.tokens = 0.0;
            self.last_refill = Instant::now();
        } else {
            let capacity = self.target_batch_size();
            self.tokens = self.tokens.min(capacity);
        }
    }

    fn target_batch_size(&self) -> f64 {
        ((self.max_rate as f64 * BATCH_WINDOW_SECS) as f64)
            .clamp(MIN_BATCH_SIZE, MAX_BATCH_SIZE)
    }

    fn refill(&mut self) {
        let now = Instant::now();
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.last_refill = now;
        if self.max_rate == 0 {
            self.tokens = 0.0;
        } else {
            let capacity = self.target_batch_size();
            self.tokens = (self.tokens + elapsed * self.max_rate as f64).min(capacity);
        }
    }

    /// Returns the number of packets that should be sent in the next batch.
    ///
    /// May sleep briefly to pace packets or when the current rate limit is 0.
    /// Returns 0 when no packets should be sent right now.
    pub fn next_batch(&mut self) -> u64 {
        if self.max_rate == 0 {
            self.tokens = 0.0;
            self.last_refill = Instant::now();
            thread::sleep(MAX_SLEEP);
            return 0;
        }

        self.refill();

        let target = self.target_batch_size();
        if self.tokens < target {
            let needed = target - self.tokens;
            let wait = Duration::from_secs_f64(needed / self.max_rate as f64).min(MAX_SLEEP);
            if !wait.is_zero() {
                thread::sleep(wait);
            }
            self.refill();
        }

        let batch_size = self.tokens.floor() as u64;
        if batch_size == 0 {
            return 0;
        }
        self.tokens -= batch_size as f64;

        self.batch_buffer.push_back(Batch {
            time: Instant::now(),
            total_packets_sent_before: self.total_packets_sent,
            batch_size,
        });
        if self.batch_buffer.len() > BATCH_BUFFER_LEN {
            self.batch_buffer.pop_front();
        }
        self.total_packets_sent += batch_size;

        batch_size
    }

    pub fn estimated_packets_per_second(&self) -> u64 {
        // compare the total_packets_sent_before of the oldest and newest batch

        if self.batch_buffer.len() < 2 {
            return 0;
        }

        let oldest_batch = self.batch_buffer.front().unwrap();
        let newest_batch = self.batch_buffer.back().unwrap();
        let elapsed = (newest_batch.time - oldest_batch.time).as_secs_f64();
        if elapsed <= 0.0 {
            return 0;
        }

        ((newest_batch.total_packets_sent_before - oldest_batch.total_packets_sent_before) as f64
            / elapsed) as u64
    }
}
