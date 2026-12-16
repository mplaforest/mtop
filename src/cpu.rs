use crate::snapshot::Snapshot;

/// Cumulative jiffy counters for one CPU line in /proc/stat.
#[derive(Clone, Copy, Default)]
struct Times {
    idle: u64,
    total: u64,
}

/// One point-in-time view of CPU load, ready for the UI.
#[derive(Clone, Default)]
pub struct CpuSnapshot {
    pub model: String,
    /// Overall busy percentage across all cores, 0.0..=100.0.
    pub overall: f64,
    /// Busy percentage per logical core.
    pub cores: Vec<f64>,
    /// Average current frequency across cores, in MHz, if cpufreq is available.
    pub avg_mhz: Option<u64>,
    /// Package temperature in degrees Celsius, if a known hwmon sensor exists.
    pub temp_c: Option<f64>,
    /// System load averages over 1, 5 and 15 minutes, if /proc/loadavg could be read.
    pub load_avg: Option<[f64; 3]>,
    /// Total CPU ticks across all cores since the previous sample (for per-process CPU %).
    pub ticks_delta: u64,
}

/// Keeps the previous /proc/stat counters so usage can be computed as a delta.
#[derive(Default)]
pub struct CpuSampler {
    prev_overall: Option<Times>,
    prev_cores: Vec<Times>,
}

impl CpuSampler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Computes usage since the previous call. The first call has no baseline, so it reports
    /// 0% until the second sample.
    pub fn sample(&mut self, snap: &Snapshot) -> CpuSnapshot {
        let (overall_now, cores_now) = parse_stat(&snap.stat);

        let (overall, ticks_delta) = match (self.prev_overall, overall_now) {
            (Some(prev), Some(now)) => (busy_percent(prev, now), now.total.saturating_sub(prev.total)),
            _ => (0.0, 0),
        };

        let cores = cores_now
            .iter()
            .enumerate()
            .map(|(i, now)| match self.prev_cores.get(i) {
                Some(prev) => busy_percent(*prev, *now),
                None => 0.0,
            })
            .collect();

        self.prev_overall = overall_now;
        self.prev_cores = cores_now;

        let avg_mhz = if snap.cpu_freq_khz.is_empty() {
            None
        } else {
            let sum: u64 = snap.cpu_freq_khz.iter().sum();
            Some(sum / snap.cpu_freq_khz.len() as u64 / 1000)
        };

        CpuSnapshot {
            model: snap.cpu_model.clone(),
            overall,
            cores,
            avg_mhz,
            temp_c: snap.temp_c,
            load_avg: parse_loadavg(&snap.loadavg),
            ticks_delta,
        }
    }
}

fn busy_percent(prev: Times, now: Times) -> f64 {
    let total = now.total.saturating_sub(prev.total);
    let idle = now.idle.saturating_sub(prev.idle);
    if total == 0 {
        return 0.0;
    }
    (total.saturating_sub(idle) as f64 / total as f64 * 100.0).clamp(0.0, 100.0)
}

/// Parses the aggregate "cpu" line and the per-core "cpuN" lines from /proc/stat text.
fn parse_stat(text: &str) -> (Option<Times>, Vec<Times>) {
    let mut overall = None;
    let mut cores = Vec::new();

    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(label) = parts.next() else { continue };
        if !label.starts_with("cpu") {
            continue;
        }
        // Fields: user nice system idle iowait irq softirq steal [guest guest_nice].
        // Guest time is already counted inside user, so only the first 8 are summed.
        let v: Vec<u64> = parts.take(8).filter_map(|p| p.parse().ok()).collect();
        if v.len() < 4 {
            continue;
        }
        let idle = v[3] + v.get(4).copied().unwrap_or(0); // idle + iowait
        let total: u64 = v.iter().sum();
        let times = Times { idle, total };

        if label == "cpu" {
            overall = Some(times);
        } else {
            cores.push(times);
        }
    }
    (overall, cores)
}

/// Reads the three load averages from the first fields of /proc/loadavg.
fn parse_loadavg(text: &str) -> Option<[f64; 3]> {
    let mut fields = text.split_whitespace().map(|f| f.parse::<f64>().ok());
    Some([fields.next()??, fields.next()??, fields.next()??])
}
