//! Límite de peticiones por objetivo y presupuesto por revisión.
//!
//! Centinela hace revisiones de bajo impacto: nunca más de unas pocas
//! peticiones por segundo al mismo host, y un tope fijo por revisión. El reloj
//! lo pasa quien llama, así las reglas se prueban sin esperar.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Peticiones por segundo a un mismo host.
pub const PER_SECOND: f64 = 2.0;
/// Peticiones seguidas permitidas antes de empezar a espaciarlas.
pub const BURST: f64 = 3.0;
/// Tope de peticiones de una revisión completa.
pub const MAX_PER_SCAN: u32 = 50;

/// Cubeta de fichas por host: cada petición gasta una ficha y las fichas se
/// recargan a `per_second`.
#[derive(Debug)]
pub struct RateLimiter {
    per_second: f64,
    burst: f64,
    hosts: HashMap<String, (f64, Instant)>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new(PER_SECOND, BURST)
    }
}

impl RateLimiter {
    pub fn new(per_second: f64, burst: f64) -> Self {
        Self {
            per_second: per_second.max(0.01),
            burst: burst.max(1.0),
            hosts: HashMap::new(),
        }
    }

    /// Reserva una petición a `host` y devuelve cuánto hay que esperar antes de
    /// enviarla (cero si hay fichas).
    pub fn reserve(&mut self, host: &str, now: Instant) -> Duration {
        let (tokens, last) = self.hosts.entry(host.to_ascii_lowercase()).or_insert((self.burst, now));
        let elapsed = now.saturating_duration_since(*last).as_secs_f64();
        let available = (*tokens + elapsed * self.per_second).min(self.burst);
        let after = available - 1.0;
        *last = now;
        *tokens = after;
        if after >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-after / self.per_second)
        }
    }
}

/// Peticiones que le quedan a una revisión.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget(u32);

impl Default for Budget {
    fn default() -> Self {
        Self(MAX_PER_SCAN)
    }
}

impl Budget {
    pub fn new(requests: u32) -> Self {
        Self(requests)
    }

    /// Gasta una petición; `false` si ya no quedan.
    pub fn spend(&mut self) -> bool {
        if self.0 == 0 {
            return false;
        }
        self.0 -= 1;
        true
    }

    pub fn remaining(&self) -> u32 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_a_short_burst_then_spaces_requests() {
        let mut l = RateLimiter::new(2.0, 3.0);
        let t0 = Instant::now();
        for _ in 0..3 {
            assert_eq!(l.reserve("example.com", t0), Duration::ZERO);
        }
        // La cuarta espera media ficha a 2 por segundo: 0,5 s.
        assert_eq!(l.reserve("example.com", t0), Duration::from_millis(500));
        // La quinta, ya reservada la anterior, espera 1 s.
        assert_eq!(l.reserve("example.com", t0), Duration::from_secs(1));
    }

    #[test]
    fn refills_over_time_and_counts_each_host_apart() {
        let mut l = RateLimiter::new(2.0, 1.0);
        let t0 = Instant::now();
        assert_eq!(l.reserve("a.example.com", t0), Duration::ZERO);
        assert!(l.reserve("a.example.com", t0) > Duration::ZERO);
        // Otro host tiene su propia cubeta; el nombre no distingue mayúsculas.
        assert_eq!(l.reserve("B.example.com", t0), Duration::ZERO);
        assert!(l.reserve("b.example.com", t0) > Duration::ZERO);
        // Pasados dos segundos la cubeta vuelve a estar llena (sin pasar del tope).
        let t2 = t0 + Duration::from_secs(2);
        assert_eq!(l.reserve("b.example.com", t2), Duration::ZERO);
        assert!(l.reserve("b.example.com", t2) > Duration::ZERO);
    }

    #[test]
    fn budget_runs_out() {
        let mut b = Budget::new(2);
        assert!(b.spend());
        assert!(b.spend());
        assert!(!b.spend());
        assert_eq!(b.remaining(), 0);
        assert_eq!(Budget::default().remaining(), MAX_PER_SCAN);
    }
}
