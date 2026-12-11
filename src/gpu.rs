use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// One GPU, with whatever metrics its driver makes available. `None` means "not exposed",
/// which the UI shows as n/a rather than 0.
#[derive(Clone, Debug, Default)]
pub struct GpuInfo {
    pub name: String,
    pub driver: String,
    /// Core/engine utilization, 0.0..=100.0.
    pub util: Option<f64>,
    pub vram_used_mib: Option<u64>,
    pub vram_total_mib: Option<u64>,
    pub temp_c: Option<f64>,
    pub power_w: Option<f64>,
    pub freq_mhz: Option<u64>,
}

/// Collects every GPU this machine exposes. NVIDIA cards are read through nvidia-smi, since
/// the nvidia kernel driver publishes no utilization in sysfs. Other drivers (amdgpu, i915)
/// are read from /sys/class/drm.
pub fn read_gpus() -> Vec<GpuInfo> {
    let mut gpus = read_nvidia_smi();
    gpus.extend(read_sysfs_gpus());
    gpus
}

fn read_nvidia_smi() -> Vec<GpuInfo> {
    let output = Command::new("nvidia-smi")
        .args([
            "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw,clocks.gr",
            "--format=csv,noheader,nounits",
        ])
        .output();
    let Ok(output) = output else { return Vec::new() };
    if !output.status.success() {
        return Vec::new();
    }
    parse_nvidia_smi(&String::from_utf8_lossy(&output.stdout))
}

/// Parses `nvidia-smi --query-gpu=name,utilization.gpu,memory.used,memory.total,
/// temperature.gpu,power.draw,clocks.gr --format=csv,noheader,nounits` output. Used for both
/// the local machine and the remote collector.
pub fn parse_nvidia_smi(text: &str) -> Vec<GpuInfo> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split(',').map(str::trim).collect();
            if f.len() < 7 {
                return None;
            }
            Some(GpuInfo {
                name: f[0].to_string(),
                driver: "nvidia".to_string(),
                util: parse_f64(f[1]),
                vram_used_mib: parse_f64(f[2]).map(|v| v as u64),
                vram_total_mib: parse_f64(f[3]).map(|v| v as u64),
                temp_c: parse_f64(f[4]),
                power_w: parse_f64(f[5]),
                freq_mhz: parse_f64(f[6]).map(|v| v as u64),
            })
        })
        .collect()
}

fn read_sysfs_gpus() -> Vec<GpuInfo> {
    let Ok(entries) = fs::read_dir("/sys/class/drm") else {
        return Vec::new();
    };

    let mut cards: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            // Only top-level cardN nodes; connectors look like card1-DP-1.
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("card") && !n.contains('-'))
        })
        .collect();
    cards.sort();

    cards
        .iter()
        .filter_map(|card| {
            let dev = card.join("device");
            let driver = driver_name(&dev)?;
            // NVIDIA is already covered by nvidia-smi above.
            if driver == "nvidia" {
                return None;
            }
            Some(match driver.as_str() {
                "amdgpu" => read_amdgpu(card, &dev),
                "i915" | "xe" => read_intel(card, &dev, &driver),
                _ => GpuInfo {
                    name: pci_id(&dev).unwrap_or_else(|| card_name(card)),
                    driver,
                    ..Default::default()
                },
            })
        })
        .collect()
}

fn read_amdgpu(card: &Path, dev: &Path) -> GpuInfo {
    let vram_total = read_u64(&dev.join("mem_info_vram_total")).map(bytes_to_mib);
    let vram_used = read_u64(&dev.join("mem_info_vram_used")).map(bytes_to_mib);
    GpuInfo {
        name: pci_id(dev).unwrap_or_else(|| card_name(card)),
        driver: "amdgpu".to_string(),
        util: read_u64(&dev.join("gpu_busy_percent")).map(|v| v as f64),
        vram_used_mib: vram_used,
        vram_total_mib: vram_total,
        temp_c: hwmon_value(dev, "temp1_input").map(|v| v / 1000.0),
        // power1_average is in microwatts.
        power_w: hwmon_value(dev, "power1_average").map(|v| v / 1_000_000.0),
        // freq1_input is the current core clock in Hz.
        freq_mhz: hwmon_value(dev, "freq1_input").map(|hz| (hz / 1_000_000.0) as u64),
    }
}

fn read_intel(card: &Path, dev: &Path, driver: &str) -> GpuInfo {
    // i915 exposes frequency in the card directory, but no utilization in sysfs. Utilization
    // would need perf counters, so it is reported as unavailable here.
    let freq = read_u64(&card.join("gt_act_freq_mhz"))
        .or_else(|| read_u64(&card.join("gt_cur_freq_mhz")));
    GpuInfo {
        name: pci_id(dev).unwrap_or_else(|| card_name(card)),
        driver: driver.to_string(),
        freq_mhz: freq,
        ..Default::default()
    }
}

fn driver_name(dev: &Path) -> Option<String> {
    let link = fs::read_link(dev.join("driver")).ok()?;
    link.file_name()?.to_str().map(str::to_string)
}

/// PCI vendor:device ID from the uevent file, e.g. "PCI 8086:A780". Used as the display
/// name because sysfs does not carry a human-readable product name.
fn pci_id(dev: &Path) -> Option<String> {
    let uevent = fs::read_to_string(dev.join("uevent")).ok()?;
    uevent
        .lines()
        .find_map(|l| l.strip_prefix("PCI_ID="))
        .map(|id| format!("PCI {id}"))
}

fn card_name(card: &Path) -> String {
    card.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("GPU")
        .to_string()
}

fn hwmon_value(dev: &Path, file: &str) -> Option<f64> {
    let entries = fs::read_dir(dev.join("hwmon")).ok()?;
    for entry in entries.flatten() {
        if let Some(v) = read_f64(&entry.path().join(file)) {
            return Some(v);
        }
    }
    None
}

fn read_u64(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn read_f64(path: &Path) -> Option<f64> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn parse_f64(s: &str) -> Option<f64> {
    // nvidia-smi prints "[N/A]" or "[Not Supported]" for unavailable fields.
    s.parse().ok()
}

fn bytes_to_mib(bytes: u64) -> u64 {
    bytes / (1024 * 1024)
}
