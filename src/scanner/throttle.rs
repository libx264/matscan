//! Makes sure we send packets at the correct rate.
//!
//! Packets are paced one at a time: the throttler never releases a burst of
//! packets, even at high rates. This keeps the kernel transmit queue and CPU
//! available to other programs (such as sing-box) between every individual
//! matscan packet.

use std::{
    collections::VecDeque,
    thread,
    time::{Duration, Instant},
};

/// Maximum time to sleep in one call. Keeping this short lets the caller
/// re-check the dynamically changing network limit and scan duration.
const MAX_SLEEP: Duration = Duration::from_millis(10);
const BATCH_BUFFER_LEN: usize = 256;

pub struct Throttler {
    max_rate: u64,

    /// Earliest time at which the next packet may be sent.
    next_send: Instant,

    batch_buffer: VecDeque<Batch>,

    total_packets_sent: u64,
}

pub struct Batch {
    pub time: Instant,
    pub total_packets_sent_before: u64,
}

impl Throttler {
    pub fn new(max_packets_per_second: u64) -> Self {
        Self {
            max_rate: max_packets_per_second,
            next_send: Instant::now(),
            batch_buffer: VecDeque::new(),
            total_packets_sent: 0,
        }
    }

    pub fn max_rate(&self) -> u64 {
        self.max_rate
    }

    /// Change the rate limit. Used by the adaptive packet priority and network
    /// bandwidth limiter.
    pub fn set_max_rate(&mut self, max_packets_per_second: u64) {
        if max_packets_per_second == self.max_rate {
            return;
        }
        self.max_rate = max_packets_per_second;
        let now = Instant::now();
        if max_packets_per_second == 0 {
            self.next_send = now;
        } else {
            // Apply rate increases promptly, but never allow more than one
            // packet to be released at once (no catch-up burst).
            let interval = packet_interval(max_packets_per_second);
            self.next_send = self.next_send.min(now + interval);
            if self.next_send < now {
                self.next_send = now;
            }
        }
    }

    fn refill_sleep(&self) -> bool {
        let now = Instant::now();
        if now >= self.next_send {
            return true;
        }
        let wait = (self.next_send - now).min(MAX_SLEEP);
        if !wait.is_zero() {
            thread::sleep(wait);
        }
        Instant::now() >= self.next_send
    }

    /// Wait until the next single packet may be sent.
    ///
    /// Returns `true` when the caller should send exactly one packet now.
    /// Returns `false` when the current rate limit is 0 or when the wait was
    /// capped by `MAX_SLEEP`; in that case the caller should re-check its
    /// dynamic limits and call again.
    pub fn next_packet(&mut self) -> bool {
        if self.max_rate == 0 {
            self.next_send = Instant::now();
            thread::sleep(MAX_SLEEP);
            return false;
        }

        if !self.refill_sleep() {
            return false;
        }

        let now = Instant::now();
        // Schedule from the actual send time rather than accumulating missed
        // deadlines, so slow wakeups never turn into a catch-up burst.
        self.next_send = now + packet_interval(self.max_rate);

        self.batch_buffer.push_back(Batch {
            time: now,
            total_packets_sent_before: self.total_packets_sent,
        });
        if self.batch_buffer.len() > BATCH_BUFFER_LEN {
            self.batch_buffer.pop_front();
        }
        self.total_packets_sent += 1;

        true
    }

    pub fn estimated_packets_per_second(&self) -> u64 {
        if self.batch_buffer.len() < 2 {
            return 0;
        }

        let oldest_batch = self.batch_buffer.front().unwrap();
        let newest_batch = self.batch_buffer.back().unwrap();
        if Instant::now()
            .saturating_duration_since(newest_batch.time)
            > Duration::from_secs(2)
        {
            return 0;
        }
        let elapsed = (newest_batch.time - oldest_batch.time).as_secs_f64();
        if elapsed <= 0.0 {
            return 0;
        }

        ((newest_batch.total_packets_sent_before - oldest_batch.total_packets_sent_before)
            as f64
            / elapsed) as u64
    }
}

fn packet_interval(rate: u64) -> Duration {
    Duration::from_secs_f64(1.0 / rate as f64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paces_single_packets_at_zero_rate() {
        let mut throttler = Throttler::new(0);
        let start = Instant::now();
        assert!(!throttler.next_packet());
        assert!(start.elapsed() >= MAX_SLEEP);
    }

    #[test]
    fn schedules_one_packet_without_burst() {
        let mut throttler = Throttler::new(1000);
        assert!(throttler.next_packet());
        // The next call must wait for the next interval instead of sending a
        // second packet immediately.
        let start = Instant::now();
        assert!(throttler.next_packet());
        assert!(start.elapsed() >= Duration::from_micros(800));
    }

    #[test]
    fn changing_rate_does_not_catch_up() {
        let mut throttler = Throttler::new(10);
        assert!(throttler.next_packet());
        throttler.set_max_rate(1000);
        assert!(throttler.next_packet());
        let start = Instant::now();
        assert!(throttler.next_packet());
        assert!(start.elapsed() >= Duration::from_micros(800));
    }
}
