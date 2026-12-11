use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use crate::snapshot::Snapshot;

/// How many samples of combined throughput to keep for the sparkline.
pub const HISTORY_LEN: usize = 120;

#[derive(Clone, Debug, Default)]
pub struct IfaceRate {
    pub name: String,
    pub rx_bytes_per_sec: f64,
    pub tx_bytes_per_sec: f64,
}

#[derive(Default)]
pub struct NetSampler {
    prev: HashMap<String, (u64, u64)>,
    prev_time: Option<Instant>,
    pub ifaces: Vec<IfaceRate>,
    /// Combined download rate (bytes/s) per sample, oldest first.
    pub rx_history: VecDeque<u64>,
    /// Combined upload rate (bytes/s) per sample, oldest first.
    pub tx_history: VecDeque<u64>,
}

impl NetSampler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads /proc/net/dev and converts byte counters into rates since the last call. Loopback
    /// is skipped because it is not useful as a throughput figure.
    pub fn sample(&mut self, snap: &Snapshot) {
        let now = Instant::now();
        let elapsed = self
            .prev_time
            .map(|t| now.duration_since(t).as_secs_f64())
            .unwrap_or(0.0);

        let counters = parse_counters(&snap.netdev);
        let mut ifaces = Vec::new();
        let mut next_prev = HashMap::new();

        for (name, rx, tx) in &counters {
            let (rate_rx, rate_tx) = match self.prev.get(name) {
                Some(&(prx, ptx)) if elapsed > 0.0 => (
                    rx.saturating_sub(prx) as f64 / elapsed,
                    tx.saturating_sub(ptx) as f64 / elapsed,
                ),
                _ => (0.0, 0.0),
            };
            ifaces.push(IfaceRate {
                name: name.clone(),
                rx_bytes_per_sec: rate_rx,
                tx_bytes_per_sec: rate_tx,
            });
            next_prev.insert(name.clone(), (*rx, *tx));
        }

        let total_rx: f64 = ifaces.iter().map(|i| i.rx_bytes_per_sec).sum();
        let total_tx: f64 = ifaces.iter().map(|i| i.tx_bytes_per_sec).sum();
        push_capped(&mut self.rx_history, total_rx as u64);
        push_capped(&mut self.tx_history, total_tx as u64);

        self.ifaces = ifaces;
        self.prev = next_prev;
        self.prev_time = Some(now);
    }
}

fn push_capped(history: &mut VecDeque<u64>, value: u64) {
    if history.len() == HISTORY_LEN {
        history.pop_front();
    }
    history.push_back(value);
}

/// Returns (interface, rx_bytes, tx_bytes) for every non-loopback interface.
fn parse_counters(text: &str) -> Vec<(String, u64, u64)> {
    text.lines()
        .skip(2) // two header lines
        .filter_map(|line| {
            let (name, rest) = line.split_once(':')?;
            let name = name.trim();
            if name == "lo" {
                return None;
            }
            let f: Vec<u64> = rest
                .split_whitespace()
                .filter_map(|v| v.parse().ok())
                .collect();
            // rx_bytes is field 0; tx_bytes is field 8 (after 8 receive fields).
            if f.len() < 9 {
                return None;
            }
            Some((name.to_string(), f[0], f[8]))
        })
        .collect()
}
