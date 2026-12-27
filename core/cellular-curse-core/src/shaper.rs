use crate::config::{JitterMode, MAX_THROTTLE_BPS, MIN_THROTTLE_BPS};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::time::{sleep, Duration, Instant};

static PRNG_SEQ: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);

#[derive(Debug, Clone)]
pub struct FastRng {
    state: u64,
}

impl FastRng {
    pub fn new() -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0xCAFE_BABE);
        let seq = PRNG_SEQ.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
        let seed = (now ^ seq).max(1);
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn next_f64(&mut self) -> f64 {
        let bits = self.next_u64() >> 11;
        (bits as f64) * (1.0 / ((1u64 << 53) as f64))
    }
}

impl Default for FastRng {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug)]
pub struct TokenBucket {
    raw_rate_bps: u64,
    rate_bps: f64,
    capacity: f64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn compute_capacity(clamped_f: f64) -> f64 {
        if clamped_f <= 64.0 {
            clamped_f.max(1.0)
        } else if clamped_f < 4096.0 {
            (clamped_f * 0.5).max(64.0)
        } else {
            (clamped_f * 0.25).clamp(4096.0, 262_144.0)
        }
    }

    pub fn new(rate_bps: u64) -> Self {
        let clamped_u64 = rate_bps.clamp(MIN_THROTTLE_BPS, MAX_THROTTLE_BPS);
        let clamped = clamped_u64 as f64;
        let capacity = Self::compute_capacity(clamped);
        Self {
            raw_rate_bps: clamped_u64,
            rate_bps: clamped,
            capacity,
            tokens: capacity.min(clamped),
            last_refill: Instant::now(),
        }
    }

    pub fn rate_bps(&self) -> u64 {
        self.raw_rate_bps
    }

    pub fn update_rate(&mut self, rate_bps: u64) {
        let clamped_u64 = rate_bps.clamp(MIN_THROTTLE_BPS, MAX_THROTTLE_BPS);
        if clamped_u64 == self.raw_rate_bps {
            return;
        }
        let clamped = clamped_u64 as f64;
        let capacity = Self::compute_capacity(clamped);
        self.raw_rate_bps = clamped_u64;
        self.rate_bps = clamped;
        self.capacity = capacity;
        self.tokens = self.tokens.min(capacity);
        self.last_refill = Instant::now();
    }

    pub fn reset_clock(&mut self) {
        self.last_refill = Instant::now();
    }

    pub fn recommended_chunk_size(&self) -> usize {
        if self.rate_bps <= 16.0 {
            1
        } else if self.rate_bps <= 64.0 {
            4
        } else if self.rate_bps <= 256.0 {
            16
        } else if self.rate_bps <= 1024.0 {
            64
        } else if self.rate_bps <= 4096.0 {
            256
        } else if self.rate_bps <= 65_536.0 {
            2048
        } else if self.rate_bps <= 1_048_576.0 {
            8192
        } else {
            32_768
        }
    }

    pub fn recommended_rcvbuf(rate_bps: u64) -> i32 {
        if rate_bps <= 1024 {
            4096
        } else if rate_bps <= 65_536 {
            16_384
        } else if rate_bps <= 1_048_576 {
            65_536
        } else {
            524_288
        }
    }

    pub fn take_wait_duration(&mut self, bytes: usize) -> Duration {
        if bytes == 0 {
            return Duration::ZERO;
        }
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * self.rate_bps).min(self.capacity);

        let needed = bytes as f64;
        if self.tokens >= needed {
            self.tokens -= needed;
            return Duration::ZERO;
        }

        let deficit = needed - self.tokens;
        self.tokens = 0.0;
        let wait_secs = (deficit / self.rate_bps).min(10.0);
        if wait_secs > 0.0005 {
            Duration::from_secs_f64(wait_secs)
        } else {
            Duration::ZERO
        }
    }

    pub async fn consume(&mut self, bytes: usize) {
        let wait_dur = self.take_wait_duration(bytes);
        if wait_dur > Duration::ZERO {
            sleep(wait_dur).await;
            self.last_refill = Instant::now();
        }
    }
}

pub fn sample_jitter_ms(rng: &mut FastRng, max_jitter_ms: u32, mode: JitterMode) -> u64 {
    if max_jitter_ms == 0 {
        return 0;
    }
    let max_f = max_jitter_ms as f64;
    let ms = match mode {
        JitterMode::Uniform => rng.next_f64() * max_f,
        JitterMode::Gaussian => {
            let u = (rng.next_f64() + rng.next_f64() + rng.next_f64()) / 3.0;
            u * max_f
        }
        JitterMode::Burst => {
            if rng.next_f64() < 0.20 {
                (0.75 + 0.25 * rng.next_f64()) * max_f
            } else {
                0.15 * rng.next_f64() * max_f
            }
        }
    };
    ms.round().clamp(0.0, 2000.0) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn token_bucket_throttles_low_rate() {
        let mut tb = TokenBucket::new(500);
        tb.consume(500).await;
        let start = Instant::now();
        tb.consume(50).await;
        assert!(start.elapsed() >= Duration::from_millis(70));
    }

    #[test]
    fn token_bucket_supports_one_byte_per_sec_and_live_update() {
        let mut tb = TokenBucket::new(1);
        assert_eq!(tb.rate_bps(), 1);
        assert_eq!(tb.recommended_chunk_size(), 1);
        assert_eq!(tb.take_wait_duration(1), Duration::ZERO);
        let wait = tb.take_wait_duration(1);
        assert!(wait >= Duration::from_millis(900));
        tb.update_rate(50 * 1024 * 1024);
        assert_eq!(tb.rate_bps(), 50 * 1024 * 1024);
        assert_eq!(tb.recommended_chunk_size(), 32_768);
    }
}
