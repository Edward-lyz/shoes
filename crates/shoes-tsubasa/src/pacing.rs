//! Optional per-session wire budget. Only a sender constrained by its pacing
//! clock may raise the rate. Short or idle application writes get no vote.
use std::time::Duration;

#[derive(Clone, Copy)]
pub(crate) struct Feedback {
    pub number: u64,
    pub delivered: u64,
    pub bytes: u64,
    pub micros: u64,
}

pub(crate) struct Budget {
    ceiling: u64,
    target: u64,
    adaptive: bool,
    limited: bool,
    previous: Option<Feedback>,
    min_rtt: Duration,
}

impl Budget {
    pub fn new(max_rate: u64, adaptive: bool) -> Self {
        // The home PPPoE sweep delivered useful data fastest near 24–30
        // Mbit/s. Probe upwards from its low end when adaptive mode is on.
        Self {
            ceiling: max_rate,
            target: if adaptive {
                max_rate.min(24_000_000)
            } else {
                max_rate
            },
            adaptive,
            limited: false,
            previous: None,
            min_rtt: Duration::MAX,
        }
    }
    pub fn bytes_per_sec(&self) -> usize {
        (self.target / 8) as usize
    }
    pub fn limited(&mut self) {
        self.limited = true;
    }
    pub fn observe(&mut self, now: Feedback, rtt: Duration) {
        if !self.adaptive {
            return;
        }
        let Some(prev) = self.previous else {
            self.previous = Some(now);
            return;
        };
        if now.number <= prev.number
            || now.delivered < prev.delivered
            || now.bytes < prev.bytes
            || now.micros <= prev.micros
        {
            return;
        }
        let us = now.micros - prev.micros;
        let span = now.number - prev.number;
        // At least one feedback round and a useful volume per decision.
        // Use the receiver's timestamps so bunching of returning ACKs does
        // not look like a sudden increase in link capacity.
        let period = rtt.clamp(Duration::from_millis(120), Duration::from_millis(500));
        if us < period.as_micros() as u64 {
            return;
        }
        self.previous = Some(now);
        let limited = std::mem::take(&mut self.limited);
        if !limited || us > 1_500_000 || span < 48 || now.bytes - prev.bytes < 32_768 {
            return;
        }
        let received = now.bytes - prev.bytes;
        let delivery = received.saturating_mul(8_000_000) / us;
        let loss = span
            .saturating_sub(now.delivered - prev.delivered)
            .saturating_mul(100)
            / span;
        self.min_rtt = self.min_rtt.min(rtt);
        let queued = rtt > self.min_rtt + self.min_rtt / 3 + Duration::from_millis(10);
        let sending = self.target;
        let ratio = delivery.saturating_mul(100) / sending;
        // Random loss without a growing queue is handled by repair traffic.
        // Only cut hard when a substantial part of the budget goes missing.
        let next = if loss >= 25 && ratio < 72 {
            (delivery + delivery / 10).clamp(sending / 2, sending * 4 / 5)
        } else if (queued && ratio < 86) || (loss >= 15 && ratio < 80) {
            sending * 85 / 100
        } else if !queued && loss < 6 && ratio >= 78 {
            sending * 5 / 4
        } else if !queued && loss <= 12 && ratio >= 75 {
            sending * 108 / 100
        } else {
            sending
        };
        // A floor for video during noisy samples, bounded by the operator's
        // own ceiling even on a narrow uplink.
        // The WAN trials still lost over 35% after dropping to 6 Mbit/s.
        // Preserve useful video throughput while a bad path is retired.
        self.target = next.clamp(self.ceiling.min(18_000_000), self.ceiling);
        if self.target != sending {
            tracing::debug!(
                from_bps = sending,
                to_bps = self.target,
                delivered_bps = delivery,
                loss_pct = loss,
                rtt_ms = rtt.as_millis() as u64,
                "Tsubasa wire budget"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sustained_delivery_probes_then_congestion_reduces_but_idle_does_not() {
        let mut p = Budget::new(40_000_000, true);
        let mut a = Feedback {
            number: 1,
            delivered: 1,
            bytes: 1200,
            micros: 100,
        };
        let rtt = Duration::from_millis(200);
        p.observe(a, rtt);
        for _ in 0..4 {
            p.limited();
            a.number += 900;
            a.delivered += 900;
            a.bytes += 1_100_000;
            a.micros += 210_000;
            p.observe(a, rtt);
        }
        assert_eq!(p.target, 40_000_000);
        p.limited();
        a.number += 900;
        a.delivered += 220;
        a.bytes += 200_000;
        a.micros += 410_000;
        p.observe(a, rtt * 2);
        assert_eq!(p.target, 20_000_000);
        p.limited();
        a.number += 800;
        a.delivered += 800;
        a.bytes += 1_000_000;
        a.micros += 3_000_000;
        p.observe(a, rtt);
        assert_eq!(p.target, 20_000_000);
        a.number += 800;
        a.delivered += 800;
        a.bytes += 1_000_000;
        a.micros += 300_000;
        p.observe(a, rtt);
        assert_eq!(p.target, 20_000_000);
        assert_eq!(Budget::new(1_000_000, true).bytes_per_sec(), 125_000);
        assert_eq!(Budget::new(120_000_000, false).bytes_per_sec(), 15_000_000);
    }
}
