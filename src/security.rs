//! Security scan of the machine mtop is watching.
//!
//! The scan is one read-only shell script, run locally or over SSH the same way the monitor's
//! collector is, so nothing is installed. It checks every listening port (exposure, banner,
//! TLS), certificates on TLS ports, SSH login history and sshd settings, and whether the package
//! manager has security updates available from its cache.
//!
//! This is not a CVE scanner: matching versions to known vulnerabilities needs a vulnerability
//! database, which is not available here. The patch panel shows the advisories the package
//! manager already knows about.

use std::collections::HashMap;

use crate::nvd::Lookup;
use crate::sockets;

/// The scan. Prints each result under an `@@name` header, the same convention as the monitor's
/// collector. Missing tools produce empty sections, never errors.
pub const SCAN_SCRIPT: &str = r#"
echo "@@ports"
ss -H -tulnp 2>/dev/null
echo "@@banners"
ss -H -tlnp 2>/dev/null | awk '{print $4}' | grep -v -E '^(127\.|\[::1\]|::1)' | rev | cut -d: -f1 | rev | sort -un | head -n 30 | while read -r p; do
  b=$(timeout 3 bash -c "exec 3<>/dev/tcp/127.0.0.1/$p; head -c 120 <&3" 2>/dev/null | tr -d '\r\n' | cut -c1-80)
  echo "$p|$b"
done
echo "@@tls"
for p in $(ss -H -tln 2>/dev/null | awk '{print $4}' | rev | cut -d: -f1 | rev | sort -un); do
  case "$p" in 443|8443|9443|465|636|993|995|5986|6443) ;; *) continue;; esac
  c=$(timeout 5 openssl s_client -connect "127.0.0.1:$p" -servername localhost </dev/null 2>/dev/null)
  if [ -z "$c" ]; then echo "$p|nohandshake"; continue; fi
  end=$(echo "$c" | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2)
  exp=$(date -d "$end" +%s 2>/dev/null)
  days=""
  [ -n "$exp" ] && days=$(( (exp - $(date +%s)) / 86400 ))
  subj=$(echo "$c" | openssl x509 -noout -subject 2>/dev/null | sed 's/^subject=//')
  iss=$(echo "$c" | openssl x509 -noout -issuer 2>/dev/null | sed 's/^issuer=//')
  proto=$(echo "$c" | awk -F': ' '/Protocol  :/{print $2}')
  echo "$p|cert|$days|$subj|$iss|$proto"
  for v in tls1 tls1_1; do
    got=$(timeout 5 openssl s_client -connect "127.0.0.1:$p" -servername localhost -$v </dev/null 2>/dev/null | awk -F': ' '/Protocol  :/{print $2}')
    case "$got" in TLSv1|TLSv1.1) echo "$p|weak|$got";; esac
  done
done
echo "@@last"
last -n 10 -w -F 2>/dev/null | grep -v -E '^(reboot|wtmp|btmp|$)' | head -n 10
echo "@@sshlog"
journalctl _COMM=sshd --since "24 hours ago" -o cat --no-pager 2>/dev/null | grep -E "Failed password|Invalid user|Accepted " | tail -n 3000
echo "@@sshd"
sshd -T 2>/dev/null | grep -E '^(permitrootlogin|passwordauthentication|permitemptypasswords) '
echo "@@accounts"
awk -F: '$3==0 && $1!="root" {print "uid0:"$1} $2=="" {print "emptypw:"$1}' /etc/shadow 2>/dev/null
echo "@@patches"
if command -v dnf >/dev/null 2>&1; then
  timeout 60 dnf -q -C updateinfo list --security --available 2>/dev/null | head -n 400
elif command -v apt-get >/dev/null 2>&1; then
  timeout 60 apt list --upgradable 2>/dev/null | grep -i secur | head -n 400
fi
echo "@@nmap"
if command -v nmap >/dev/null 2>&1; then
  ADDRS="127.0.0.1 $(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | tr '\n' ' ')"
  for opt in "-sS -p-" "-sT -p-" "-sU --top-ports 1000" "-sA --top-ports 1000" "-sW --top-ports 1000" "-sM --top-ports 1000" "-sN --top-ports 1000" "-sF --top-ports 1000" "-sX --top-ports 1000"; do
    timeout 900 nmap -Pn -n $opt $ADDRS -oN - 2>/dev/null
  done
  echo "@@nmap-vuln"
  timeout 1500 nmap -Pn -n -sV -O --script "vuln and not dos and not brute" $ADDRS -oN - 2>/dev/null
else
  echo "@@nmap-missing"
fi
echo "@@end"
"#;

/// How serious a finding is. Sorted from most to least serious.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
            Severity::Info => "INFO",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub severity: Severity,
    pub area: &'static str,
    pub text: String,
}

/// One listening port, with what the scan learned about it.
#[derive(Clone, Debug)]
pub struct PortRow {
    pub proto: String,
    pub address: String,
    pub process: String,
    pub exposed: bool,
    pub banner: String,
    pub risk: Option<&'static str>,
}

#[derive(Clone, Debug)]
pub struct CertRow {
    pub port: String,
    pub subject: String,
    pub issuer: String,
    /// Days until expiry; negative when already expired. `None` if it could not be read.
    pub days_left: Option<i64>,
    pub protocol: String,
    pub self_signed: bool,
}

#[derive(Clone, Debug, Default)]
pub struct LoginSummary {
    /// The last few logins from `last`.
    pub recent: Vec<String>,
    /// Successful logins in the last 24 hours: (user, source address).
    pub accepted: Vec<(String, String)>,
    /// Failed attempts per source address in the last 24 hours, busiest first.
    pub failed_by_ip: Vec<(String, u64)>,
}

#[derive(Clone, Debug, Default)]
pub struct PatchSummary {
    /// Advisories with their severity and package, as the package manager reports them.
    pub items: Vec<(String, String, String)>,
    pub critical: usize,
    pub important: usize,
}

/// What nmap reported, when it is installed.
#[derive(Clone, Debug, Default)]
pub struct NmapSummary {
    pub installed: bool,
    /// How many scan types ran (SYN, connect, UDP, ACK, Window, Maimon, Null, FIN, Xmas).
    pub scans_run: usize,
    /// Distinct open TCP and UDP ports found by the SYN, connect and UDP scans.
    pub open_ports: usize,
}

/// A service the scan identified by name and version, to look up in NVD. `query` is what is
/// sent to NVD, such as "OpenSSH 10.2".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Software {
    pub port: String,
    pub query: String,
}

/// Everything one scan found.
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub nmap: NmapSummary,
    /// Services to look up in NVD, one per distinct product and version.
    pub software: Vec<Software>,
    pub ports: Vec<PortRow>,
    pub certs: Vec<CertRow>,
    pub logins: LoginSummary,
    pub patches: PatchSummary,
    pub findings: Vec<Finding>,
}

/// Turns the scan's output into a report, and works out the findings from it.
pub fn parse(text: &str) -> Report {
    let sections = split(text);
    let get = |k: &str| sections.get(k).cloned().unwrap_or_default();

    let banners: HashMap<String, String> = get("banners")
        .lines()
        .filter_map(|l| l.split_once('|'))
        .map(|(p, b)| (p.to_string(), b.to_string()))
        .collect();

    let ports: Vec<PortRow> = sockets::parse(&get("ports"))
        .iter()
        .filter(|s| s.is_listening())
        .map(|s| {
            let port = s.local.rsplit(':').next().unwrap_or("").to_string();
            PortRow {
                proto: s.proto.clone(),
                address: s.local.clone(),
                process: s.process.clone(),
                exposed: !is_loopback(&s.local),
                banner: banners.get(&port).cloned().unwrap_or_default(),
                risk: port_risk(&port, s.proto == "tcp" && !is_loopback(&s.local)),
            }
        })
        .collect();

    let certs: Vec<CertRow> = get("tls")
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.splitn(6, '|').collect();
            if f.len() == 6 && f[1] == "cert" {
                Some(CertRow {
                    port: f[0].to_string(),
                    subject: f[3].to_string(),
                    issuer: f[4].to_string(),
                    days_left: f[2].parse().ok(),
                    protocol: f[5].to_string(),
                    self_signed: !f[3].is_empty() && f[3] == f[4],
                })
            } else {
                None
            }
        })
        .collect();
    let weak_tls: Vec<(String, String)> = get("tls")
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('|').collect();
            (f.len() == 3 && f[1] == "weak").then(|| (f[0].to_string(), f[2].to_string()))
        })
        .collect();

    let logins = parse_logins(&get("last"), &get("sshlog"));
    let patches = parse_patches(&get("patches"));

    let mut findings = Vec::new();
    let (nmap, software) = if sections.contains_key("nmap") && !sections.contains_key("nmap-missing") {
        parse_nmap(&get("nmap"), &get("nmap-vuln"), &mut findings)
    } else {
        findings.push(Finding {
            severity: Severity::Info,
            area: "Scanner",
            text: "nmap is not installed: install it (dnf install nmap) for full port scans and vulnerability checks".into(),
        });
        (NmapSummary::default(), Vec::new())
    };

    let sshd = get("sshd");
    let setting = |name: &str| {
        sshd.lines()
            .find_map(|l| l.strip_prefix(name).map(|v| v.trim().to_string()))
            .unwrap_or_default()
    };
    let accounts = get("accounts");

    for p in ports.iter().filter(|p| p.exposed) {
        if let Some(risk) = p.risk {
            findings.push(Finding {
                severity: risk_severity(risk),
                area: "Ports",
                text: format!("{} {} exposed to the network: {risk}", p.proto, p.address),
            });
        }
    }
    for (port, what) in &weak_tls {
        findings.push(Finding {
            severity: Severity::High,
            area: "TLS",
            text: format!("port {port} still accepts {what}"),
        });
    }
    for c in &certs {
        match c.days_left {
            Some(d) if d < 0 => findings.push(Finding {
                severity: Severity::Critical,
                area: "TLS",
                text: format!("certificate on port {} expired {} days ago", c.port, -d),
            }),
            Some(d) if d <= 30 => findings.push(Finding {
                severity: Severity::High,
                area: "TLS",
                text: format!("certificate on port {} expires in {d} days", c.port),
            }),
            _ => {}
        }
        if c.self_signed {
            findings.push(Finding {
                severity: Severity::Medium,
                area: "TLS",
                text: format!("certificate on port {} is self-signed", c.port),
            });
        }
    }
    for (ip, n) in logins.failed_by_ip.iter().filter(|(_, n)| *n >= 20) {
        findings.push(Finding {
            severity: Severity::High,
            area: "Logins",
            text: format!("{n} failed SSH logins from {ip} in 24 hours"),
        });
    }
    for (user, ip) in &logins.accepted {
        if logins.failed_by_ip.iter().any(|(f, n)| f == ip && *n >= 3) {
            findings.push(Finding {
                severity: Severity::High,
                area: "Logins",
                text: format!("{user} logged in from {ip}, which had failed attempts"),
            });
        }
        if user == "root" {
            findings.push(Finding {
                severity: Severity::Medium,
                area: "Logins",
                text: format!("root logged in from {ip}"),
            });
        }
    }
    if setting("permitemptypasswords") == "yes" {
        findings.push(Finding {
            severity: Severity::Critical,
            area: "SSH",
            text: "sshd allows empty passwords".into(),
        });
    }
    if setting("permitrootlogin") == "yes" {
        findings.push(Finding {
            severity: Severity::High,
            area: "SSH",
            text: "sshd allows root to log in".into(),
        });
    }
    if setting("passwordauthentication") == "yes" {
        findings.push(Finding {
            severity: Severity::Medium,
            area: "SSH",
            text: "sshd accepts passwords (keys are safer)".into(),
        });
    }
    for line in accounts.lines() {
        let text = if let Some(u) = line.strip_prefix("uid0:") {
            format!("account {u} has UID 0 besides root")
        } else if let Some(u) = line.strip_prefix("emptypw:") {
            format!("account {u} has an empty password")
        } else {
            continue;
        };
        findings.push(Finding {
            severity: Severity::Critical,
            area: "Accounts",
            text,
        });
    }
    if patches.critical > 0 {
        findings.push(Finding {
            severity: Severity::Critical,
            area: "Patches",
            text: format!("{} critical security update(s) available", patches.critical),
        });
    } else if patches.important > 0 {
        findings.push(Finding {
            severity: Severity::High,
            area: "Patches",
            text: format!("{} important security update(s) available", patches.important),
        });
    }
    findings.sort_by_key(|f| f.severity);

    Report {
        nmap,
        software,
        ports,
        certs,
        logins,
        patches,
        findings,
    }
}

/// Reads nmap's normal output. The scan blocks give open ports and how many scan types ran; the
/// vulnerability block gives service versions and any "VULNERABLE" script results.
fn parse_nmap(scans: &str, vuln: &str, findings: &mut Vec<Finding>) -> (NmapSummary, Vec<Software>) {
    let mut summary = NmapSummary {
        installed: true,
        ..Default::default()
    };
    let mut open: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    // Each scan block starts with nmap's header, which records the arguments it ran with.
    let mut kind = "";
    for line in scans.lines() {
        if line.starts_with("# Nmap ") {
            summary.scans_run += 1;
            let args: Vec<&str> = line.split_whitespace().collect();
            kind = if args.contains(&"-sS") {
                "syn"
            } else if args.contains(&"-sT") {
                "connect"
            } else if args.contains(&"-sU") {
                "udp"
            } else {
                "firewall-map"
            };
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 2 && f[0].contains('/') && f[1] == "open" && matches!(kind, "syn" | "connect" | "udp") {
            open.insert(f[0].to_string());
        }
    }
    summary.open_ports = open.len();

    let lines: Vec<&str> = vuln.lines().collect();
    let mut port = String::new();
    let mut software: Vec<Software> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 3 && f[0].contains('/') && f[1] == "open" {
            port = f[0].to_string();
            if let Some(query) = product_query(&f[3..])
                && !software.iter().any(|s| s.query == query)
            {
                software.push(Software {
                    port: port.clone(),
                    query,
                });
            }
        }
        if line.contains("VULNERABLE") && !line.contains("NOT VULNERABLE") {
            let title = lines
                .get(i + 1)
                .map(|l| l.trim_start_matches('|').trim().to_string())
                .unwrap_or_default();
            let risk = lines[i..lines.len().min(i + 15)]
                .iter()
                .find_map(|l| l.split("Risk factor:").nth(1).map(|r| r.trim().to_string()));
            let severity = match risk.as_deref().and_then(|r| r.split_whitespace().next()) {
                Some("Critical") => Severity::Critical,
                Some("Medium") => Severity::Medium,
                Some("Low") => Severity::Low,
                _ => Severity::High,
            };
            findings.push(Finding {
                severity,
                area: "Vulnerabilities",
                text: format!("port {port}: {title}"),
            });
        }
    }
    (summary, software)
}

/// The product and version nmap printed for a service, such as "OpenSSH 10.2" from
/// "OpenSSH 10.2 (protocol 2.0)". Returns None for things that are not a product name.
fn product_query(words: &[&str]) -> Option<String> {
    let name: Vec<&str> = words.iter().take_while(|w| !w.starts_with('(')).copied().collect();
    let query = name.join(" ");
    let starts_with_letter = query.chars().next().is_some_and(|c| c.is_ascii_alphabetic());
    (starts_with_letter && query.len() >= 3).then_some(query)
}

/// Findings from NVD: one per product whose highest-scoring CVE is high or critical.
pub fn cve_findings(software: &[Software], results: &HashMap<String, Lookup>) -> Vec<Finding> {
    let mut out = Vec::new();
    for sw in software {
        let Some(lookup) = results.get(&sw.query) else { continue };
        let Some(top) = lookup.cves.first() else { continue };
        let Some(score) = top.score else { continue };
        let severity = if score >= 9.0 {
            Severity::Critical
        } else if score >= 7.0 {
            Severity::High
        } else {
            continue;
        };
        out.push(Finding {
            severity,
            area: "NVD",
            text: format!(
                "{} (port {}): {} known CVEs, highest {} ({score:.1})",
                sw.query, sw.port, lookup.total, top.id
            ),
        });
    }
    out
}

/// Splits `@@name` sections, as the monitor's collector output is split.
fn split(output: &str) -> HashMap<String, String> {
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

fn is_loopback(addr: &str) -> bool {
    addr.starts_with("127.") || addr.starts_with("[::1]") || addr.starts_with("::1") || addr.starts_with("localhost")
}

/// A short name for a service that should not be reachable from the network, if this port is
/// one. `exposed_tcp` says whether it is a TCP listener on a non-loopback address.
fn port_risk(port: &str, exposed_tcp: bool) -> Option<&'static str> {
    if !exposed_tcp {
        return None;
    }
    Some(match port {
        "23" => "telnet (plain text login)",
        "512" | "513" | "514" => "rlogin/rsh (no encryption, host trust)",
        "21" => "FTP (plain text login)",
        "2375" => "Docker API without TLS",
        "5900" => "VNC remote desktop",
        "3389" => "RDP remote desktop",
        "445" | "139" => "SMB file sharing",
        "111" | "2049" => "NFS / RPC",
        "3306" => "MySQL / MariaDB database",
        "5432" => "PostgreSQL database",
        "1433" => "Microsoft SQL database",
        "27017" => "MongoDB database",
        "6379" => "Redis (often no password)",
        "9200" => "Elasticsearch",
        "11211" => "Memcached",
        _ => return None,
    })
}

/// How serious an exposed risky service is.
fn risk_severity(risk: &str) -> Severity {
    if risk.starts_with("telnet") || risk.starts_with("rlogin") || risk.starts_with("Docker") {
        Severity::Critical
    } else if risk.starts_with("Redis") || risk.starts_with("Memcached") || risk.contains("database")
        || risk.starts_with("Elasticsearch") || risk.starts_with("VNC") || risk.starts_with("RDP")
        || risk.starts_with("SMB") || risk.starts_with("FTP")
    {
        Severity::High
    } else {
        Severity::Medium
    }
}

/// Reads `last` and sshd journal lines into the login summary.
fn parse_logins(last: &str, sshlog: &str) -> LoginSummary {
    let recent: Vec<String> = last
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|l| !l.is_empty())
        .take(10)
        .collect();

    let mut accepted = Vec::new();
    let mut failed: HashMap<String, u64> = HashMap::new();
    for line in sshlog.lines() {
        let ip = line.split(" from ").nth(1).and_then(|r| r.split_whitespace().next());
        let Some(ip) = ip else { continue };
        if line.starts_with("Accepted ") {
            let user = line
                .split(" for ")
                .nth(1)
                .and_then(|r| r.split_whitespace().next())
                .unwrap_or("?");
            accepted.push((user.to_string(), ip.to_string()));
        } else if line.contains("Failed password") || line.contains("Invalid user") {
            *failed.entry(ip.to_string()).or_default() += 1;
        }
    }
    let mut failed_by_ip: Vec<(String, u64)> = failed.into_iter().collect();
    failed_by_ip.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    failed_by_ip.truncate(10);

    LoginSummary {
        recent,
        accepted,
        failed_by_ip,
    }
}

/// Reads `dnf updateinfo` lines ("RHSA-2026:0001 Important/Sec. kernel-5.14") or apt lines.
fn parse_patches(text: &str) -> PatchSummary {
    let mut items = Vec::new();
    let mut critical = 0;
    let mut important = 0;
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 3 && f[1].contains("/Sec") {
            let severity = f[1].split('/').next().unwrap_or("").to_string();
            match severity.as_str() {
                "Critical" => critical += 1,
                "Important" => important += 1,
                _ => {}
            }
            items.push((f[0].to_string(), severity, f[2].to_string()));
        }
    }
    PatchSummary {
        items,
        critical,
        important,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OUTPUT: &str = "\
@@ports
tcp LISTEN 0 128 0.0.0.0:23 0.0.0.0:* users:((\"telnetd\",pid=5,fd=3))
tcp LISTEN 0 128 127.0.0.1:6379 0.0.0.0:* users:((\"redis\",pid=6,fd=3))
tcp LISTEN 0 128 0.0.0.0:443 0.0.0.0:* users:((\"nginx\",pid=7,fd=3))
@@banners
23|
443|
@@tls
443|cert|12|CN = example|CN = example|TLSv1.3
443|weak|TLSv1
@@last
mark pts/0 10.0.0.9 Fri Dec 11 15:00 still logged in
@@sshlog
Failed password for root from 203.0.113.5 port 1 ssh2
Failed password for root from 203.0.113.5 port 2 ssh2
Failed password for root from 203.0.113.5 port 3 ssh2
Accepted password for mark from 203.0.113.5 port 4 ssh2
Accepted publickey for mark from 10.0.0.9 port 5 ssh2
@@sshd
permitrootlogin yes
passwordauthentication yes
permitemptypasswords no
@@accounts
uid0:toor
@@patches
RHSA-2026:0001 Critical/Sec. kernel-5.14.0-1
RHSA-2026:0002 Important/Sec. openssl-3.0.7-1
@@end
";

    #[test]
    fn finds_exposed_risky_ports_but_not_loopback() {
        let r = parse(OUTPUT);
        assert_eq!(r.ports.len(), 3);
        assert!(r.findings.iter().any(|f| f.severity == Severity::Critical && f.text.contains("telnet")));
        assert!(!r.findings.iter().any(|f| f.text.contains("6379")));
    }

    #[test]
    fn reports_tls_and_login_problems() {
        let r = parse(OUTPUT);
        assert!(r.findings.iter().any(|f| f.text.contains("still accepts TLSv1")));
        assert!(r.findings.iter().any(|f| f.text.contains("203.0.113.5") && f.text.contains("failed")));
        assert!(r.findings.iter().any(|f| f.text.contains("root logged in")) == false);
        assert!(r.findings.iter().any(|f| f.text.contains("mark logged in from 203.0.113.5")));
    }

    #[test]
    fn reports_patches_and_sshd_settings() {
        let r = parse(OUTPUT);
        assert_eq!(r.patches.critical, 1);
        assert_eq!(r.patches.important, 1);
        assert!(r.findings.iter().any(|f| f.text.contains("1 critical security update")));
        assert!(r.findings.iter().any(|f| f.text.contains("root to log in")));
        assert!(r.findings.iter().any(|f| f.text.contains("UID 0")));
        assert_eq!(r.findings[0].severity, Severity::Critical);
    }
}
