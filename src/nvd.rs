//! Vulnerability lookups in the NVD (National Vulnerability Database) API, version 2.0.
//!
//! Each query is a product name and version taken from the scan, such as "OpenSSH 10.2". It
//! goes from this machine to services.nvd.nist.gov and never includes the name of the host that
//! was scanned. Without an API key NVD allows about five requests per 30 seconds; set
//! NVD_API_KEY to raise that. Keyword search is loose, so a hit does not always mean the exact
//! version is affected.

use std::io::Write;
use std::process::{Command, Stdio};

pub const NVD_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";

/// Most CVEs kept per product. NVD reports the total separately.
pub const MAX_PER_QUERY: usize = 50;

#[derive(Clone, Debug)]
pub struct Cve {
    pub id: String,
    /// CVSS base score, when NVD has one.
    pub score: Option<f64>,
    /// "CRITICAL", "HIGH", "MEDIUM", "LOW", or empty when unknown.
    pub severity: String,
    pub summary: String,
}

/// The answer to one product query.
#[derive(Clone, Debug, Default)]
pub struct Lookup {
    /// How many CVEs NVD matched in total.
    pub total: usize,
    /// The highest-scoring ones, highest first.
    pub cves: Vec<Cve>,
}

/// Looks up one product and version. Blocks for the length of the HTTP request.
pub fn lookup(query: &str) -> Result<Lookup, String> {
    let mut child = Command::new("curl")
        .args([
            "-sS",
            "-f",
            "-m",
            "60",
            "-K",
            "-",
            "-G",
            "--data-urlencode",
            &format!("keywordSearch={query}"),
            "--data",
            &format!("resultsPerPage={MAX_PER_QUERY}"),
            NVD_URL,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("could not run curl: {e}"))?;

    // The API key goes in through stdin, so it never appears in the process list.
    let mut config = String::new();
    if let Ok(key) = std::env::var("NVD_API_KEY")
        && !key.is_empty()
    {
        config.push_str(&format!("header = \"apiKey: {key}\"\n"));
    }
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(config.as_bytes());
    }

    let out = child
        .wait_with_output()
        .map_err(|e| format!("curl did not finish: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() { "NVD request failed".into() } else { err });
    }
    parse(&out.stdout)
}

/// Reads an NVD 2.0 reply. Unknown or missing fields are skipped, not treated as errors.
pub fn parse(body: &[u8]) -> Result<Lookup, String> {
    let value: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| format!("NVD reply not understood: {e}"))?;
    let total = value.get("totalResults").and_then(|t| t.as_u64()).unwrap_or(0) as usize;

    let mut cves: Vec<Cve> = value
        .get("vulnerabilities")
        .and_then(|v| v.as_array())
        .map(|items| items.iter().filter_map(parse_item).collect())
        .unwrap_or_default();
    cves.sort_by(|a, b| {
        b.score
            .unwrap_or(0.0)
            .partial_cmp(&a.score.unwrap_or(0.0))
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.id.cmp(&b.id))
    });
    Ok(Lookup { total, cves })
}

fn parse_item(item: &serde_json::Value) -> Option<Cve> {
    let cve = item.get("cve")?;
    let id = cve.get("id")?.as_str()?.to_string();

    let summary = cve
        .get("descriptions")
        .and_then(|d| d.as_array())
        .and_then(|ds| {
            ds.iter()
                .find(|d| d.get("lang").and_then(|l| l.as_str()) == Some("en"))
                .and_then(|d| d.get("value"))
                .and_then(|v| v.as_str())
        })
        .unwrap_or("")
        .to_string();

    // Prefer the newest CVSS version NVD has for this CVE.
    let metric = ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]
        .iter()
        .find_map(|key| cve.get("metrics")?.get(key)?.as_array()?.first())?;
    let data = metric.get("cvssData");
    let score = data.and_then(|d| d.get("baseScore")).and_then(|s| s.as_f64());
    let severity = data
        .and_then(|d| d.get("baseSeverity"))
        .or_else(|| metric.get("baseSeverity"))
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();

    Some(Cve {
        id,
        score,
        severity,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPLY: &str = r#"{
      "totalResults": 2,
      "vulnerabilities": [
        {"cve": {"id": "CVE-2000-0001", "descriptions": [{"lang": "en", "value": "old one"}],
                 "metrics": {"cvssMetricV2": [{"cvssData": {"baseScore": 5.0}, "baseSeverity": "MEDIUM"}]}}},
        {"cve": {"id": "CVE-2024-0002", "descriptions": [{"lang": "es", "value": "otro"}, {"lang": "en", "value": "new one"}],
                 "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}}}
      ]
    }"#;

    #[test]
    fn reads_scores_and_sorts_highest_first() {
        let l = parse(REPLY.as_bytes()).expect("valid");
        assert_eq!(l.total, 2);
        assert_eq!(l.cves[0].id, "CVE-2024-0002");
        assert_eq!(l.cves[0].score, Some(9.8));
        assert_eq!(l.cves[0].severity, "CRITICAL");
        assert_eq!(l.cves[0].summary, "new one");
        assert_eq!(l.cves[1].severity, "MEDIUM");
    }

    #[test]
    fn empty_reply_is_fine() {
        let l = parse(br#"{"totalResults":0,"vulnerabilities":[]}"#).expect("valid");
        assert_eq!(l.total, 0);
        assert!(l.cves.is_empty());
    }

    #[test]
    fn garbage_is_an_error() {
        assert!(parse(b"<html>").is_err());
    }
}
