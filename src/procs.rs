use std::collections::HashMap;

use crate::snapshot::Snapshot;

#[derive(Clone, Debug, Default)]
pub struct ProcInfo {
    pub pid: u32,
    pub name: String,
    pub state: char,
    pub threads: u64,
    /// Share of total machine CPU time, 0.0..=100.0 (all cores counted together).
    pub cpu_pct: f64,
    pub rss_kib: u64,
    /// Share of total RAM, 0.0..=100.0.
    pub mem_pct: f64,
}

#[derive(Default)]
pub struct ProcSampler {
    /// Previous (utime + stime) in clock ticks, keyed by PID.
    prev_ticks: HashMap<u32, u64>,
}

impl ProcSampler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds the process table from the snapshot's per-process stat lines.
    ///
    /// `total_ticks_delta` is how many CPU ticks the whole machine spent since the last call
    /// (summed over all cores, as read from /proc/stat). A process's percentage is its own tick
    /// delta divided by that, so the figures add up to 100% across the machine, as in btop.
    pub fn sample(&mut self, snap: &Snapshot, total_ticks_delta: u64, mem_total_kib: u64) -> Vec<ProcInfo> {
        let page_kib = page_size_kib();
        let mut procs = Vec::new();
        let mut next_prev = HashMap::new();

        for line in &snap.proc_stats {
            let Some(stat) = parse_stat(line) else { continue };

            let ticks = stat.utime + stat.stime;
            next_prev.insert(stat.pid, ticks);

            let cpu_pct = match self.prev_ticks.get(&stat.pid) {
                Some(&prev) if total_ticks_delta > 0 => {
                    (ticks.saturating_sub(prev) as f64 / total_ticks_delta as f64 * 100.0)
                        .clamp(0.0, 100.0)
                }
                _ => 0.0,
            };

            let rss_kib = stat.rss_pages * page_kib;
            let mem_pct = if mem_total_kib > 0 {
                rss_kib as f64 / mem_total_kib as f64 * 100.0
            } else {
                0.0
            };

            procs.push(ProcInfo {
                pid: stat.pid,
                name: stat.name,
                state: stat.state,
                threads: stat.threads,
                cpu_pct,
                rss_kib,
                mem_pct,
            });
        }

        self.prev_ticks = next_prev;
        procs
    }
}

struct Stat {
    pid: u32,
    name: String,
    state: char,
    utime: u64,
    stime: u64,
    threads: u64,
    rss_pages: u64,
}

/// Parses one /proc/<pid>/stat line. The command name sits in parentheses and can itself
/// contain spaces or parentheses, so the fields are read from after the last ')'.
fn parse_stat(line: &str) -> Option<Stat> {
    let open = line.find('(')?;
    let close = line.rfind(')')?;
    let pid: u32 = line[..open].trim().parse().ok()?;
    let name = line[open + 1..close].to_string();

    // Fields after ')' start at field 3 ("state"), so field N is index N - 3.
    let f: Vec<&str> = line[close + 1..].split_whitespace().collect();
    if f.len() < 22 {
        return None;
    }
    Some(Stat {
        pid,
        name,
        state: f[0].chars().next().unwrap_or('?'),
        utime: f[11].parse().ok()?,     // field 14
        stime: f[12].parse().ok()?,     // field 15
        threads: f[17].parse().ok()?,   // field 20
        rss_pages: f[21].parse().ok()?, // field 24
    })
}

fn page_size_kib() -> u64 {
    // SAFETY: sysconf has no preconditions for _SC_PAGESIZE.
    let bytes = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if bytes > 0 { bytes as u64 / 1024 } else { 4 }
}
