//! Listening and connected sockets, read from `ss`.
//!
//! `ss -H -tunapi` prints one line per socket, and for TCP an indented line after it with the
//! kernel's byte counters. Both the local machine and a remote host are read with that command,
//! so the parsing is shared.

use std::collections::HashSet;

/// Whether a connection came in to a listening port here, or went out from this machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Accepted on a port that this machine listens on.
    Incoming,
    /// Opened from this machine to somewhere else.
    Outgoing,
    /// A listening socket, so there is no direction yet.
    None,
}

#[derive(Clone, Debug)]
pub struct Socket {
    /// "tcp" or "udp".
    pub proto: String,
    /// "LISTEN", "ESTAB", "UNCONN", and so on.
    pub state: String,
    pub local: String,
    /// The remote address, or `*` for a listening socket.
    pub peer: String,
    /// "name(pid)", or "-" when the owner is not visible to this user.
    pub process: String,
    /// Bytes this side has sent and received since the connection opened (TCP only).
    pub bytes_sent: Option<u64>,
    pub bytes_received: Option<u64>,
    pub direction: Direction,
}

impl Socket {
    pub fn is_listening(&self) -> bool {
        self.direction == Direction::None
    }
}

/// Parses the output of `ss -H -tunapi`. Lines that do not parse are skipped.
pub fn parse(text: &str) -> Vec<Socket> {
    let mut sockets: Vec<Socket> = Vec::new();

    for line in text.lines() {
        if line.starts_with(char::is_whitespace) {
            // Continuation line: the TCP counters of the socket above it.
            if let Some(last) = sockets.last_mut() {
                for field in line.split_whitespace() {
                    if let Some(v) = field.strip_prefix("bytes_sent:") {
                        last.bytes_sent = v.parse().ok();
                    } else if let Some(v) = field.strip_prefix("bytes_received:") {
                        last.bytes_received = v.parse().ok();
                    }
                }
            }
            continue;
        }

        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }
        let proto = fields[0];
        if proto != "tcp" && proto != "udp" {
            continue;
        }
        let state = fields[1];
        let local = fields[4];
        let peer = fields[5];
        let listening = state == "LISTEN" || peer.ends_with(":*") || peer == "*:*";

        sockets.push(Socket {
            proto: proto.to_string(),
            state: state.to_string(),
            local: local.to_string(),
            peer: peer.to_string(),
            process: process_name(&fields[6..].join(" ")),
            bytes_sent: None,
            bytes_received: None,
            direction: if listening { Direction::None } else { Direction::Outgoing },
        });
    }

    // A connection whose local port is one we listen on was accepted here: it is incoming.
    let listening_ports: HashSet<String> = sockets
        .iter()
        .filter(|s| s.is_listening())
        .map(|s| port_of(&s.local).to_string())
        .collect();
    for s in sockets.iter_mut().filter(|s| !s.is_listening()) {
        if listening_ports.contains(port_of(&s.local)) {
            s.direction = Direction::Incoming;
        }
    }

    // Listeners first, then connections; each group by protocol and port.
    sockets.sort_by_key(|s| {
        (
            !s.is_listening(),
            s.proto.clone(),
            port_of(&s.local).parse::<u16>().unwrap_or(0),
            s.peer.clone(),
        )
    });
    sockets
}

/// Process names of the web servers this panel knows about.
const WEB_SERVERS: &[&str] = &["nginx", "httpd", "apache2"];

/// One client connected to a web server on this machine.
#[derive(Clone, Debug)]
pub struct WebClient {
    pub ip: String,
    /// Established connections from this address.
    pub connections: usize,
    /// Local ports the connections arrived on, such as 80 and 443.
    pub ports: Vec<String>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}

/// What the web-server panel shows: which servers run here and who is connected to them.
#[derive(Clone, Debug)]
pub struct WebSummary {
    /// Server process names found, such as "nginx" or "httpd".
    pub servers: Vec<String>,
    /// Established incoming connections in total.
    pub connections: usize,
    /// Clients, busiest first.
    pub clients: Vec<WebClient>,
}

/// Summarises incoming connections to nginx or Apache. Returns `None` when neither runs here,
/// so the caller can leave the panel out. A server with no connections still counts.
pub fn web_summary(sockets: &[Socket]) -> Option<WebSummary> {
    let server_of = |s: &Socket| -> Option<String> {
        let name = s.process.split('(').next().unwrap_or("");
        WEB_SERVERS.iter().find(|w| **w == name).map(|w| w.to_string())
    };

    let mut servers: Vec<String> = sockets.iter().filter_map(server_of).collect();
    if servers.is_empty() {
        return None;
    }
    servers.sort();
    servers.dedup();

    let mut clients: Vec<WebClient> = Vec::new();
    let mut connections = 0;
    for s in sockets.iter().filter(|s| s.direction == Direction::Incoming && server_of(s).is_some()) {
        connections += 1;
        let ip = peer_ip(&s.peer);
        let client = match clients.iter_mut().find(|c| c.ip == ip) {
            Some(c) => c,
            None => {
                clients.push(WebClient {
                    ip,
                    connections: 0,
                    ports: Vec::new(),
                    bytes_sent: 0,
                    bytes_received: 0,
                });
                clients.last_mut().expect("just pushed")
            }
        };
        client.connections += 1;
        let port = port_of(&s.local).to_string();
        if !client.ports.contains(&port) {
            client.ports.push(port);
        }
        client.bytes_sent += s.bytes_sent.unwrap_or(0);
        client.bytes_received += s.bytes_received.unwrap_or(0);
    }
    clients.sort_by(|a, b| b.connections.cmp(&a.connections).then(a.ip.cmp(&b.ip)));

    Some(WebSummary { servers, connections, clients })
}

/// The address part of a peer, without its port. Handles `[2001:db8::1]:443` and `1.2.3.4:80`.
fn peer_ip(peer: &str) -> String {
    let host = match peer.rsplit_once(':') {
        Some((host, _)) => host,
        None => peer,
    };
    host.trim_start_matches('[').trim_end_matches(']').to_string()
}

/// The port after the last colon. Works for `1.2.3.4:22`, `[::]:22` and `*:22`.
fn port_of(addr: &str) -> &str {
    addr.rsplit(':').next().unwrap_or("")
}

/// Turns `users:(("sshd",pid=1234,fd=3))` into `sshd(1234)`. Returns "-" when there is none.
fn process_name(users: &str) -> String {
    let name = users.split('"').nth(1);
    let pid = users.split("pid=").nth(1).and_then(|rest| rest.split(',').next());
    match (name, pid) {
        (Some(name), Some(pid)) => format!("{name}({pid})"),
        (Some(name), None) => name.to_string(),
        _ => "-".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1234,fd=3))
tcp ESTAB 0 0 192.168.1.5:22 10.0.0.9:51322 users:((\"sshd-session\",pid=5678,fd=4))
\t cubic wscale:7,7 bytes_sent:4321 bytes_acked:4321 bytes_received:1234 segs_out:9
tcp ESTAB 0 0 192.168.1.5:40000 93.184.216.34:443 users:((\"firefox\",pid=99,fd=20))
\t cubic bytes_sent:100 bytes_received:200
udp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:* users:((\"avahi\",pid=7,fd=12))
";

    fn find<'a>(sockets: &'a [Socket], local: &str) -> &'a Socket {
        sockets.iter().find(|s| s.local == local).expect("socket in sample")
    }

    #[test]
    fn classifies_listening_incoming_and_outgoing() {
        let s = parse(SAMPLE);
        assert_eq!(s.len(), 4);
        assert_eq!(find(&s, "0.0.0.0:22").direction, Direction::None);
        assert_eq!(find(&s, "0.0.0.0:5353").direction, Direction::None);
        assert_eq!(find(&s, "192.168.1.5:22").direction, Direction::Incoming);
        assert_eq!(find(&s, "192.168.1.5:40000").direction, Direction::Outgoing);
    }

    #[test]
    fn listeners_sort_first() {
        let s = parse(SAMPLE);
        assert!(s[..2].iter().all(|x| x.is_listening()));
        assert!(s[2..].iter().all(|x| !x.is_listening()));
    }

    #[test]
    fn reads_byte_counters_and_process() {
        let s = parse(SAMPLE);
        let incoming = find(&s, "192.168.1.5:22");
        assert_eq!(incoming.bytes_sent, Some(4321));
        assert_eq!(incoming.bytes_received, Some(1234));
        assert_eq!(incoming.process, "sshd-session(5678)");
        assert_eq!(find(&s, "0.0.0.0:22").process, "sshd(1234)");
        assert_eq!(find(&s, "0.0.0.0:5353").bytes_sent, None);
    }

    #[test]
    fn summarises_web_clients() {
        let text = "\
tcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:((\"nginx\",pid=10,fd=6))
tcp LISTEN 0 511 [::]:80 [::]:* users:((\"nginx\",pid=10,fd=7))
tcp ESTAB 0 0 10.0.0.2:443 203.0.113.7:50001 users:((\"nginx\",pid=11,fd=9))
\t bytes_sent:100 bytes_received:50
tcp ESTAB 0 0 10.0.0.2:443 203.0.113.7:50002 users:((\"nginx\",pid=11,fd=10))
\t bytes_sent:300 bytes_received:70
tcp ESTAB 0 0 10.0.0.2:80 [2001:db8::9]:40000 users:((\"nginx\",pid=12,fd=11))
\t bytes_sent:5 bytes_received:6
tcp ESTAB 0 0 10.0.0.9:22 198.51.100.1:40001 users:((\"sshd\",pid=13,fd=3))
";
        let summary = web_summary(&parse(text)).expect("nginx is running");
        assert_eq!(summary.servers, vec!["nginx".to_string()]);
        assert_eq!(summary.connections, 3);
        assert_eq!(summary.clients[0].ip, "203.0.113.7");
        assert_eq!(summary.clients[0].connections, 2);
        assert_eq!(summary.clients[0].ports, vec!["443".to_string()]);
        assert_eq!(summary.clients[0].bytes_sent, 400);
        assert_eq!(summary.clients[1].ip, "2001:db8::9");
    }

    #[test]
    fn no_web_server_means_no_summary() {
        assert!(web_summary(&parse(SAMPLE)).is_none());
    }

    #[test]
    fn missing_owner_is_a_dash() {
        assert_eq!(process_name(""), "-");
    }
}
