//! Low-overhead WG-link counters used to localize loss by hop. Counts are cumulative
//! and timestamped; no packet contents, credentials, or stream-protocol changes.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[derive(Default)]
pub struct LinkCounters {
    pub rx_packets: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tx_packets: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub rx_errors: AtomicU64,
    pub tx_errors: AtomicU64,
}

impl LinkCounters {
    pub fn rx(&self, bytes: usize) {
        self.rx_packets.fetch_add(1, Ordering::Relaxed);
        self.rx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn tx(&self, bytes: usize, result: bool) {
        if result {
            self.tx_packets.fetch_add(1, Ordering::Relaxed);
            self.tx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        } else {
            self.tx_errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn rx_error(&self) {
        self.rx_errors.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn spawn_logger(
    role: &'static str,
    counters: Arc<LinkCounters>,
    peer: impl Fn() -> String + Send + 'static,
    stop: Option<Arc<AtomicBool>>,
) {
    std::thread::spawn(move || {
        let mut last = (0u64, 0u64, 0u64, 0u64);
        loop {
            std::thread::sleep(Duration::from_secs(2));
            if stop.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)) {
                return;
            }
            let now = (
                counters.rx_packets.load(Ordering::Relaxed),
                counters.tx_packets.load(Ordering::Relaxed),
                counters.rx_errors.load(Ordering::Relaxed),
                counters.tx_errors.load(Ordering::Relaxed),
            );
            if now == last {
                continue;
            }
            last = now;
            let unix_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis();
            eprintln!(
                "link_telemetry role={role} peer={} unix_ms={unix_ms} rx_packets={} rx_bytes={} tx_packets={} tx_bytes={} rx_errors={} tx_errors={}",
                peer(),
                now.0,
                counters.rx_bytes.load(Ordering::Relaxed),
                now.1,
                counters.tx_bytes.load(Ordering::Relaxed),
                now.2,
                now.3,
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_accumulate_packets_bytes_and_errors() {
        let c = LinkCounters::default();
        c.rx(148);
        c.tx(92, true);
        c.tx(1200, false);
        c.rx_error();
        assert_eq!(c.rx_packets.load(Ordering::Relaxed), 1);
        assert_eq!(c.rx_bytes.load(Ordering::Relaxed), 148);
        assert_eq!(c.tx_packets.load(Ordering::Relaxed), 1);
        assert_eq!(c.tx_bytes.load(Ordering::Relaxed), 92);
        assert_eq!(c.rx_errors.load(Ordering::Relaxed), 1);
        assert_eq!(c.tx_errors.load(Ordering::Relaxed), 1);
    }
}
