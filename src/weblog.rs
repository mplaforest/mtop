//! Who is sending requests to nginx or Apache, counted from their access logs.
//!
//! The access log has one line per request, and the client address is its first field. The
//! sockets show which clients are connected right now. The panel shows both: requests from the
//! log, and live connections from `ss`.

use std::collections::HashMap;

use crate::sockets::{self, Direction, Socket};

/// The end of one access log, read as text: the most recent requests.
#[derive(Clone, Debug, Default)]
pub struct LogText {
    /// The web server that has the log open, such as "nginx" or "httpd".
    pub server: String,
    pub path: String,
    pub text: String,
}

/// One client address in a server's summary.
#[derive(Clone, Debug)]
pub struct ClientCount {
    pub ip: String,
    /// Requests from this address in the log window.
    pub requests: u64,
    /// Established connections from this address right now.
    pub connections: usize,
}

/// Everything the panel shows for one web server.
#[derive(Clone, Debug)]
pub struct ServerClients {
    pub server: String,
    /// The access logs read for this server. Empty when none could be read.
    pub log_paths: Vec<String>,
    /// Requests across this server's logs in the window.
    pub requests: u64,
    /// Established connections right now, from any client.
    pub connections: usize,
    /// Busiest clients first, at most `top` of them.
    pub clients: Vec<ClientCount>,
}

/// Builds one summary per web server that is running or has a readable log. Returns an empty
/// list when no web server is found.
pub fn summarize(logs: &[LogText], sockets: &[Socket], top: usize) -> Vec<ServerClients> {
    let mut names: Vec<String> = logs.iter().map(|l| l.server.clone()).collect();
    names.extend(sockets.iter().filter_map(sockets::server_name));
    names.sort();
    names.dedup();

    names
        .into_iter()
        .map(|server| {
            let mut counts: HashMap<String, u64> = HashMap::new();
            let mut log_paths = Vec::new();
            let mut requests = 0;
            for log in logs.iter().filter(|l| l.server == server) {
                log_paths.push(log.path.clone());
                for line in log.text.lines() {
                    if let Some(ip) = line.split_whitespace().next()
                        && ip != "-"
                    {
                        *counts.entry(ip.to_string()).or_default() += 1;
                        requests += 1;
                    }
                }
            }

            let mut live: HashMap<String, usize> = HashMap::new();
            let mut connections = 0;
            for s in sockets.iter().filter(|s| {
                s.direction == Direction::Incoming && sockets::server_name(s).as_deref() == Some(server.as_str())
            }) {
                connections += 1;
                *live.entry(sockets::peer_ip(&s.peer)).or_default() += 1;
            }

            let mut clients: Vec<ClientCount> = counts
                .into_iter()
                .map(|(ip, requests)| ClientCount {
                    connections: live.get(&ip).copied().unwrap_or(0),
                    ip,
                    requests,
                })
                .collect();
            clients.sort_by(|a, b| b.requests.cmp(&a.requests).then(a.ip.cmp(&b.ip)));
            clients.truncate(top);

            ServerClients {
                server,
                log_paths,
                requests,
                connections,
                clients,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sockets::parse;

    const SOCKETS: &str = "\
tcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:((\"nginx\",pid=10,fd=6))
tcp ESTAB 0 0 10.0.0.2:443 203.0.113.7:50001 users:((\"nginx\",pid=11,fd=9))
tcp ESTAB 0 0 10.0.0.2:443 203.0.113.7:50002 users:((\"nginx\",pid=11,fd=10))
";

    fn log(server: &str, text: &str) -> LogText {
        LogText {
            server: server.into(),
            path: format!("/var/log/{server}/access.log"),
            text: text.into(),
        }
    }

    #[test]
    fn counts_requests_per_client_and_adds_live_connections() {
        let logs = vec![log(
            "nginx",
            "203.0.113.7 - - [x] \"GET / HTTP/1.1\" 200 1\n\
             203.0.113.7 - - [x] \"GET /a HTTP/1.1\" 200 1\n\
             198.51.100.4 - - [x] \"GET / HTTP/1.1\" 200 1\n",
        )];
        let out = summarize(&logs, &parse(SOCKETS), 5);
        assert_eq!(out.len(), 1);
        let nginx = &out[0];
        assert_eq!(nginx.requests, 3);
        assert_eq!(nginx.connections, 2);
        assert_eq!(nginx.clients[0].ip, "203.0.113.7");
        assert_eq!(nginx.clients[0].requests, 2);
        assert_eq!(nginx.clients[0].connections, 2);
        assert_eq!(nginx.clients[1].connections, 0);
    }

    #[test]
    fn top_limits_the_list() {
        let logs = vec![log("nginx", "1.1.1.1 x\n2.2.2.2 x\n3.3.3.3 x\n")];
        assert_eq!(summarize(&logs, &[], 2)[0].clients.len(), 2);
    }

    #[test]
    fn no_web_server_gives_nothing() {
        assert!(summarize(&[], &parse("tcp LISTEN 0 1 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))"), 5).is_empty());
    }
}
