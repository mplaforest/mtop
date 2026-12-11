use std::fs;
use std::process::Command;

/// Everything mtop shows about one process in the detail view.
#[derive(Clone, Debug, Default)]
pub struct ProcDetail {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub user: String,
    pub state: String,
    pub threads: u64,
    pub started: String,
    pub vsz_kib: u64,
    pub rss_kib: u64,
    pub cmdline: String,
    pub exe: String,
    pub cwd: String,
    /// None when /proc/<pid>/fd is not readable (another user's process).
    pub open_files: Option<usize>,
}

/// Reads the process's details from /proc. Returns None if the process no longer exists.
pub fn load(pid: u32, name: &str) -> Option<ProcDetail> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let fields = parse_status(&status);

    let uid: u32 = fields.get("Uid").and_then(|v| v.split_whitespace().next()?.parse().ok())?;

    Some(ProcDetail {
        pid,
        ppid: fields.get("PPid").and_then(|v| v.parse().ok()).unwrap_or(0),
        name: name.to_string(),
        user: user_for_uid(uid).unwrap_or_else(|| uid.to_string()),
        state: fields.get("State").cloned().unwrap_or_default(),
        threads: fields.get("Threads").and_then(|v| v.parse().ok()).unwrap_or(0),
        started: start_time(pid).unwrap_or_else(|| "unknown".into()),
        vsz_kib: kib_field(&fields, "VmSize"),
        rss_kib: kib_field(&fields, "VmRSS"),
        cmdline: read_cmdline(pid),
        exe: fs::read_link(format!("/proc/{pid}/exe"))
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "(not accessible)".into()),
        cwd: fs::read_link(format!("/proc/{pid}/cwd"))
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "(not accessible)".into()),
        open_files: fs::read_dir(format!("/proc/{pid}/fd")).ok().map(|d| d.count()),
    })
}

/// Splits /proc/<pid>/status into "Key: value" pairs. Values keep their inner spacing, so the
/// caller can pull out the parts it needs.
fn parse_status(text: &str) -> std::collections::HashMap<String, String> {
    text.lines()
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            Some((key.to_string(), value.trim().to_string()))
        })
        .collect()
}

fn kib_field(fields: &std::collections::HashMap<String, String>, key: &str) -> u64 {
    fields
        .get(key)
        .and_then(|v| v.split_whitespace().next()?.parse().ok())
        .unwrap_or(0)
}

/// The command line with its NUL separators turned back into spaces.
fn read_cmdline(pid: u32) -> String {
    match fs::read(format!("/proc/{pid}/cmdline")) {
        Ok(bytes) if !bytes.is_empty() => bytes
            .split(|b| *b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect::<Vec<_>>()
            .join(" "),
        // Kernel threads have an empty cmdline.
        _ => "(no command line)".into(),
    }
}

/// Looks up the account name for a numeric UID in /etc/passwd.
fn user_for_uid(uid: u32) -> Option<String> {
    let text = fs::read_to_string("/etc/passwd").ok()?;
    text.lines().find_map(|line| {
        let mut f = line.split(':');
        let name = f.next()?;
        f.next()?; // password placeholder
        let id: u32 = f.next()?.parse().ok()?;
        (id == uid).then(|| name.to_string())
    })
}

/// Process start time as local wall-clock time. /proc/<pid>/stat holds the start in clock ticks
/// since boot (field 22), and /proc/stat holds the boot time (btime) in epoch seconds.
fn start_time(pid: u32) -> Option<String> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = stat.rfind(')')?;
    let start_ticks: u64 = stat[close + 1..].split_whitespace().nth(19)?.parse().ok()?;

    let boot_epoch: u64 = fs::read_to_string("/proc/stat")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("btime ").and_then(|v| v.trim().parse().ok()))?;

    // SAFETY: sysconf(_SC_CLK_TCK) has no preconditions.
    let ticks_per_sec = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
    let epoch = (boot_epoch + start_ticks / ticks_per_sec) as libc::time_t;

    // SAFETY: localtime_r and strftime are called with valid, sized buffers that outlive
    // the calls.
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&epoch, &mut tm).is_null() {
            return None;
        }
        let mut buf = [0u8; 32];
        let fmt = b"%Y-%m-%d %H:%M:%S\0";
        let n = libc::strftime(
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            fmt.as_ptr() as *const libc::c_char,
            &tm,
        );
        Some(String::from_utf8_lossy(&buf[..n]).into_owned())
    }
}

/// Recent journal entries for one PID, oldest first. Errors carry a message for the UI.
pub fn journal(pid: u32) -> Result<Vec<String>, String> {
    let output = Command::new("journalctl")
        .args([
            &format!("_PID={pid}"),
            "-n",
            "200",
            "--no-pager",
            "-o",
            "short-iso",
        ])
        .output()
        .map_err(|e| format!("journalctl not available: {e}"))?;

    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if err.is_empty() {
            "journalctl failed".into()
        } else {
            err
        });
    }

    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        // journalctl prints a "-- No entries --" marker when there is nothing to show.
        .filter(|l| !l.starts_with("-- "))
        .map(str::to_string)
        .collect())
}
