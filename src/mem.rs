use std::collections::HashMap;

use crate::snapshot::Snapshot;

/// RAM and swap figures from /proc/meminfo, all in KiB.
#[derive(Clone, Copy, Default)]
pub struct MemInfo {
    pub total_kib: u64,
    /// Memory that can be given to new work without swapping (MemAvailable).
    pub available_kib: u64,
    pub buffers_kib: u64,
    pub cached_kib: u64,
    pub swap_total_kib: u64,
    pub swap_free_kib: u64,
}

impl MemInfo {
    pub fn used_kib(&self) -> u64 {
        self.total_kib.saturating_sub(self.available_kib)
    }

    pub fn swap_used_kib(&self) -> u64 {
        self.swap_total_kib.saturating_sub(self.swap_free_kib)
    }
}

pub fn parse(snap: &Snapshot) -> MemInfo {
    let text = snap.meminfo.as_str();
    let values: HashMap<&str, u64> = text
        .lines()
        .filter_map(|line| {
            let (key, rest) = line.split_once(':')?;
            let kib = rest.split_whitespace().next()?.parse().ok()?;
            Some((key, kib))
        })
        .collect();

    let get = |k: &str| values.get(k).copied().unwrap_or(0);
    MemInfo {
        total_kib: get("MemTotal"),
        available_kib: get("MemAvailable"),
        buffers_kib: get("Buffers"),
        cached_kib: get("Cached"),
        swap_total_kib: get("SwapTotal"),
        swap_free_kib: get("SwapFree"),
    }
}
