use std::collections::HashMap;
use std::time::Instant;

use crate::snapshot::Snapshot;

/// A mounted filesystem with its usage and the read/write rate of its underlying disk.
#[derive(Clone, Debug, Default)]
pub struct MountUsage {
    pub mount: String,
    pub fs_type: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    /// Read/write throughput of the underlying physical disk, bytes per second.
    pub read_bytes_per_sec: f64,
    pub write_bytes_per_sec: f64,
}

#[derive(Default)]
pub struct DiskSampler {
    /// Previous (sectors_read, sectors_written) per block-device name.
    prev: HashMap<String, (u64, u64)>,
    prev_time: Option<Instant>,
}

impl DiskSampler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn sample(&mut self, snap: &Snapshot) -> Vec<MountUsage> {
        let now = Instant::now();
        let elapsed = self
            .prev_time
            .map(|t| now.duration_since(t).as_secs_f64())
            .unwrap_or(0.0);

        let stats = parse_diskstats(&snap.diskstats);

        let mounts = snap
            .mounts
            .iter()
            .map(|m| {
                let (read_rate, write_rate) = match (stats.get(&m.disk), self.prev.get(&m.disk)) {
                    (Some(&(r, w)), Some(&(pr, pw))) if elapsed > 0.0 => (
                        r.saturating_sub(pr) as f64 * 512.0 / elapsed,
                        w.saturating_sub(pw) as f64 * 512.0 / elapsed,
                    ),
                    _ => (0.0, 0.0),
                };
                MountUsage {
                    mount: m.mount.clone(),
                    fs_type: m.fs_type.clone(),
                    total_bytes: m.total_bytes,
                    used_bytes: m.used_bytes,
                    read_bytes_per_sec: read_rate,
                    write_bytes_per_sec: write_rate,
                }
            })
            .collect();

        self.prev = stats;
        self.prev_time = Some(now);
        mounts
    }
}

/// Returns (name, (sectors_read, sectors_written)) for each block device in /proc/diskstats.
fn parse_diskstats(text: &str) -> HashMap<String, (u64, u64)> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 {
                return None;
            }
            // Fields: major minor name reads rd_merges rd_sectors rd_ticks writes wr_merges wr_sectors
            let read_sectors: u64 = f[5].parse().ok()?;
            let write_sectors: u64 = f[9].parse().ok()?;
            Some((f[2].to_string(), (read_sectors, write_sectors)))
        })
        .collect()
}
