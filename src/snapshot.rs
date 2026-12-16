//! One point-in-time copy of everything mtop reads from a Linux machine.
//!
//! The local machine fills a snapshot from /proc and /sys. A remote host fills the same
//! structure from the output of one read-only shell command run over SSH. The samplers only
//! ever see a `Snapshot`, so they work the same way for both.

use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::path::Path;

use crate::gpu::{self, GpuInfo};
use crate::weblog::LogText;

/// How much of each access log is read: the most recent megabyte, roughly the last few
/// thousand requests.
const LOG_TAIL_BYTES: u64 = 1024 * 1024;

/// Filesystem types worth showing. Pseudo filesystems (proc, sysfs, tmpfs, cgroup, overlay…)
/// are excluded.
const REAL_FS: &[&str] = &[
    "ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "jfs", "reiserfs", "zfs", "vfat", "exfat",
    "ntfs", "ntfs3", "fuseblk", "hfsplus", "apfs",
];

/// One real, mounted filesystem.
#[derive(Clone, Debug, Default)]
pub struct MountEntry {
    pub mount: String,
    pub fs_type: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    /// Kernel block-device name whose I/O counters describe this mount (e.g. "dm-0",
    /// "nvme0n1"). Partitions resolve to their whole disk.
    pub disk: String,
}

#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    /// Raw /proc/stat.
    pub stat: String,
    /// Raw /proc/meminfo.
    pub meminfo: String,
    /// Raw /proc/net/dev.
    pub netdev: String,
    /// Raw /proc/diskstats.
    pub diskstats: String,
    pub cpu_model: String,
    /// Raw /proc/loadavg: the 1, 5 and 15 minute load averages.
    pub loadavg: String,
    /// Current frequency of each logical CPU, in kHz, when cpufreq is available.
    pub cpu_freq_khz: Vec<u64>,
    /// CPU package temperature in °C, when a known hwmon sensor exists.
    pub temp_c: Option<f64>,
    pub mounts: Vec<MountEntry>,
    /// One raw /proc/<pid>/stat line per process.
    pub proc_stats: Vec<String>,
    pub gpus: Vec<GpuInfo>,
    /// Raw output of `ss -H -tunapi`: every socket, with its owner and TCP byte counters.
    pub sockets: String,
    /// The end of each nginx or Apache access log that could be read.
    pub web_logs: Vec<LogText>,
}

impl Snapshot {
    /// Reads the local machine.
    pub fn local() -> Self {
        let proc_stats = fs::read_dir("/proc")
            .map(|entries| {
                entries
                    .flatten()
                    .filter(|e| e.file_name().to_string_lossy().chars().all(|c| c.is_ascii_digit()))
                    .filter_map(|e| fs::read_to_string(e.path().join("stat")).ok())
                    .collect()
            })
            .unwrap_or_default();

        Self {
            stat: read(Path::new("/proc/stat")),
            meminfo: read(Path::new("/proc/meminfo")),
            netdev: read(Path::new("/proc/net/dev")),
            diskstats: read(Path::new("/proc/diskstats")),
            cpu_model: local_cpu_model(),
            loadavg: read(Path::new("/proc/loadavg")),
            cpu_freq_khz: local_cpu_freqs(),
            temp_c: local_package_temperature(),
            mounts: local_mounts(),
            proc_stats,
            gpus: gpu::read_gpus(),
            sockets: local_sockets(),
            web_logs: local_web_logs(),
        }
    }

    /// Builds a snapshot from the output of the remote collector script. Sections are
    /// introduced by lines of the form `@@name`; everything until the next header belongs to
    /// that section.
    pub fn from_remote(output: &str) -> Self {
        let sections = split_sections(output);
        let get = |k: &str| sections.get(k).cloned().unwrap_or_default();

        Self {
            stat: get("stat"),
            meminfo: get("meminfo"),
            netdev: get("netdev"),
            diskstats: get("diskstats"),
            cpu_model: get("cpumodel").trim().to_string(),
            loadavg: get("loadavg"),
            cpu_freq_khz: get("cpufreq")
                .lines()
                .filter_map(|l| l.trim().parse().ok())
                .collect(),
            temp_c: get("temp").trim().parse::<f64>().ok().map(|m| m / 1000.0),
            mounts: parse_remote_mounts(&get("mounts")),
            proc_stats: get("procs").lines().map(str::to_string).collect(),
            gpus: gpu::parse_nvidia_smi(&get("gpu")),
            sockets: get("sockets"),
            web_logs: sections
                .iter()
                .filter_map(|(key, text)| {
                    // Logs arrive as "@@log <server> <path>" headers.
                    let (server, path) = key.strip_prefix("log ")?.split_once(' ')?;
                    Some(LogText {
                        server: server.to_string(),
                        path: path.to_string(),
                        text: text.clone(),
                    })
                })
                .collect(),
        }
    }
}

/// The remote shell script. It prints every input the snapshot needs, each under a `@@` header,
/// and changes nothing on the remote machine. Missing files or tools produce empty sections,
/// never errors.
pub const REMOTE_SCRIPT: &str = r#"
echo "@@stat"; cat /proc/stat 2>/dev/null
echo "@@meminfo"; cat /proc/meminfo 2>/dev/null
echo "@@netdev"; cat /proc/net/dev 2>/dev/null
echo "@@diskstats"; cat /proc/diskstats 2>/dev/null
echo "@@loadavg"; cat /proc/loadavg 2>/dev/null
echo "@@cpumodel"; grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2-
echo "@@cpufreq"; cat /sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_cur_freq 2>/dev/null
echo "@@temp"
for h in /sys/class/hwmon/hwmon*; do
  case "$(cat "$h/name" 2>/dev/null)" in
    coretemp|k10temp|zenpower) cat "$h/temp1_input" 2>/dev/null; break;;
  esac
done
echo "@@gpu"; nvidia-smi --query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw,clocks.gr --format=csv,noheader,nounits 2>/dev/null
echo "@@mounts"
df -P -T -B1 2>/dev/null | tail -n +2 | while read dev type total used avail cap mnt; do
  case "$dev" in
    /dev/*)
      k=$(basename "$(readlink -f "$dev")")
      if [ -e "/sys/class/block/$k/partition" ]; then
        k=$(basename "$(dirname "$(readlink -f "/sys/class/block/$k")")")
      fi
      echo "$type|$total|$used|$mnt|$k";;
  esac
done
echo "@@procs"
for d in /proc/[0-9]*; do cat "$d/stat" 2>/dev/null; done
echo "@@sockets"; ss -H -tunapi 2>/dev/null
for d in /proc/[0-9]*; do
  c=$(cat "$d/comm" 2>/dev/null)
  case "$c" in nginx|httpd|apache2)
    for f in "$d"/fd/*; do
      t=$(readlink "$f" 2>/dev/null)
      case "$t" in /*access*) echo "$c|$t";; esac
    done;;
  esac
done | sort -u | while IFS='|' read -r c p; do
  echo "@@log $c $p"
  if [ "$(stat -c %s "$p" 2>/dev/null || echo 0)" -gt 1048576 ]; then
    tail -c 1048576 "$p" | tail -n +2
  else
    cat "$p" 2>/dev/null
  fi
done
echo "@@end"
"#;

fn split_sections(output: &str) -> HashMap<String, String> {
    let mut sections: HashMap<String, String> = HashMap::new();
    let mut current: Option<String> = None;
    for line in output.lines() {
        if let Some(name) = line.strip_prefix("@@") {
            current = Some(name.trim().to_string());
            continue;
        }
        if let Some(name) = &current {
            let buf = sections.entry(name.clone()).or_default();
            buf.push_str(line);
            buf.push('\n');
        }
    }
    sections
}

/// Parses the `type|total|used|mount|disk` lines the remote script prints for `df`.
fn parse_remote_mounts(text: &str) -> Vec<MountEntry> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.splitn(5, '|').collect();
            if f.len() != 5 || !REAL_FS.contains(&f[0]) {
                return None;
            }
            Some(MountEntry {
                fs_type: f[0].to_string(),
                total_bytes: f[1].parse().ok()?,
                used_bytes: f[2].parse().ok()?,
                mount: f[3].to_string(),
                disk: f[4].to_string(),
            })
        })
        .collect()
}

// ------------------------------------------------------------------ local readers

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

fn local_cpu_model() -> String {
    fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|text| {
            text.lines()
                .find(|l| l.starts_with("model name"))
                .and_then(|l| l.split_once(':'))
                .map(|(_, v)| v.trim().to_string())
        })
        .unwrap_or_else(|| "Unknown CPU".to_string())
}

fn local_cpu_freqs() -> Vec<u64> {
    let Ok(entries) = fs::read_dir("/sys/devices/system/cpu") else {
        return Vec::new();
    };
    let mut cpus: Vec<(u32, u64)> = entries
        .flatten()
        .filter_map(|e| {
            let idx: u32 = e.file_name().to_str()?.strip_prefix("cpu")?.parse().ok()?;
            let khz = read(&e.path().join("cpufreq/scaling_cur_freq")).trim().parse().ok()?;
            Some((idx, khz))
        })
        .collect();
    cpus.sort();
    cpus.into_iter().map(|(_, khz)| khz).collect()
}

/// Package temperature from a known hwmon driver (Intel coretemp, AMD k10temp or zenpower).
fn local_package_temperature() -> Option<f64> {
    let entries = fs::read_dir("/sys/class/hwmon").ok()?;
    for entry in entries.flatten() {
        let dir = entry.path();
        let name = read(&dir.join("name"));
        if matches!(name.trim(), "coretemp" | "k10temp" | "zenpower") {
            let raw: f64 = read(&dir.join("temp1_input")).trim().parse().ok()?;
            return Some(raw / 1000.0);
        }
    }
    None
}

fn local_mounts() -> Vec<MountEntry> {
    let text = read(Path::new("/proc/mounts"));
    let mut seen = std::collections::HashSet::new();
    text.lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            let device = f.next()?;
            let mount = unescape_mount(f.next()?);
            let fs_type = f.next()?;
            if !device.starts_with("/dev/") || !REAL_FS.contains(&fs_type) {
                return None;
            }
            if !seen.insert(mount.clone()) {
                return None;
            }
            let (total, used) = statvfs_usage(&mount)?;
            if total == 0 {
                return None;
            }
            Some(MountEntry {
                mount,
                fs_type: fs_type.to_string(),
                total_bytes: total,
                used_bytes: used,
                disk: whole_disk_name(device),
            })
        })
        .collect()
}

/// /proc/mounts escapes spaces and similar characters as octal, e.g. \040.
fn unescape_mount(s: &str) -> String {
    let mut out = String::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4].iter().all(|b| (b'0'..=b'7').contains(b))
        {
            let code = u8::from_str_radix(&s[i + 1..i + 4], 8).unwrap_or(b'?');
            out.push(code as char);
            i += 4;
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

/// The kernel name a device resolves to, and the whole-disk name for it.
///
/// LVM and LUKS volumes appear as /dev/mapper/<name>, a symlink to /dev/dm-N, and that is the
/// name /proc/diskstats uses - so the symlink is resolved first. For a partition such as
/// /dev/nvme0n1p2 the whole disk (nvme0n1) is returned, since that is where its I/O counters
/// live.
fn whole_disk_name(device: &str) -> String {
    let kernel_name = fs::canonicalize(device)
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| device.trim_start_matches("/dev/").to_string());

    let sys = Path::new("/sys/class/block").join(&kernel_name);
    if sys.join("partition").exists()
        && let Ok(real) = fs::canonicalize(&sys)
        && let Some(parent) = real.parent().and_then(|p| p.file_name())
    {
        return parent.to_string_lossy().into_owned();
    }
    kernel_name
}

/// (total, used) bytes for the filesystem at `mount`, from statvfs.
fn statvfs_usage(mount: &str) -> Option<(u64, u64)> {
    let path = CString::new(mount).ok()?;
    let mut buf: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is a valid NUL-terminated string and `buf` is a valid out-pointer.
    if unsafe { libc::statvfs(path.as_ptr(), &mut buf) } != 0 {
        return None;
    }
    let frsize = buf.f_frsize as u64;
    let total = buf.f_blocks as u64 * frsize;
    let free = buf.f_bfree as u64 * frsize;
    // Same "used" figure as `df`: total minus free blocks.
    Some((total, total.saturating_sub(free)))
}

/// Every socket on this machine, as `ss` prints it. Empty if `ss` is not installed.
fn local_sockets() -> String {
    std::process::Command::new("ss")
        .args(["-H", "-tunapi"])
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
        .unwrap_or_default()
}

/// The end of each access log that a running nginx or Apache has open. Found through
/// /proc/<pid>/fd, so custom log locations work. Logs owned by another user are skipped
/// unless this runs as root.
fn local_web_logs() -> Vec<LogText> {
    let mut found: Vec<(String, String)> = Vec::new();
    for entry in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let pid_dir = entry.path();
        let Ok(comm) = fs::read_to_string(pid_dir.join("comm")) else {
            continue;
        };
        let comm = comm.trim().to_string();
        if !crate::sockets::WEB_SERVERS.contains(&comm.as_str()) {
            continue;
        }
        let Ok(fds) = fs::read_dir(pid_dir.join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            let is_access_log = target.is_absolute()
                && target.file_name().is_some_and(|n| n.to_string_lossy().contains("access"));
            if is_access_log {
                found.push((comm.clone(), target.to_string_lossy().into_owned()));
            }
        }
    }
    found.sort();
    found.dedup();
    found
        .into_iter()
        .filter_map(|(server, path)| {
            let text = read_log_tail(&path)?;
            Some(LogText { server, path, text })
        })
        .collect()
}

/// The last `LOG_TAIL_BYTES` of a file, starting at a whole line.
fn read_log_tail(path: &str) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let start = len.saturating_sub(LOG_TAIL_BYTES);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    if start > 0 {
        // The first line was cut in the middle; drop it.
        Some(text.split_once('\n').map(|(_, rest)| rest.to_string()).unwrap_or_default())
    } else {
        Some(text)
    }
}
