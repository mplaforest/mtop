//! Connects to a remote Linux host over SSH and collects the same data as the local view.
//!
//! The connection lives on a background thread with its own async runtime. The UI sends a
//! request on each refresh and picks up the reply without blocking, so a slow network never
//! freezes the screen. Each request runs one read-only shell script on the remote host (see
//! `snapshot::REMOTE_SCRIPT`); nothing is installed there.

use std::path::PathBuf;
use std::sync::{mpsc as std_mpsc, Arc, Mutex};
use std::time::Duration;

use russh::client::{self, Handle, KeyboardInteractiveAuthResponse, Msg};
use russh::keys::agent::client::AgentClient;
use russh::keys::agent::AgentIdentity;
use russh::keys::{self, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{Channel, ChannelMsg, Disconnect};
use tokio::sync::mpsc::UnboundedReceiver;

use crate::security::SCAN_SCRIPT;
use crate::snapshot::{Snapshot, REMOTE_SCRIPT};

/// Where to connect. Written on the command line as `user@host` or `user@host:port`.
#[derive(Clone, Debug)]
pub struct Target {
    pub user: String,
    pub host: String,
    pub port: u16,
}

impl Target {
    pub fn parse(arg: &str) -> Result<Self, String> {
        let (user, rest) = match arg.split_once('@') {
            Some((user, rest)) => (user.to_string(), rest),
            None => {
                let user = std::env::var("USER")
                    .or_else(|_| std::env::var("LOGNAME"))
                    .map_err(|_| "no user given: write the target as user@host".to_string())?;
                (user, arg)
            }
        };
        let (host, port) = match rest.rsplit_once(':') {
            Some((host, port)) => (
                host,
                port.parse::<u16>()
                    .map_err(|_| format!("invalid port '{port}'"))?,
            ),
            None => (rest, 22),
        };
        if user.is_empty() || host.is_empty() {
            return Err("expected user@host[:port]".into());
        }
        Ok(Self {
            user,
            host: host.to_string(),
            port,
        })
    }

    pub fn label(&self) -> String {
        if self.port == 22 {
            format!("{}@{}", self.user, self.host)
        } else {
            format!("{}@{}:{}", self.user, self.host, self.port)
        }
    }
}

/// Commands the UI sends to the connection thread.
pub enum Cmd {
    /// Collect a fresh snapshot of the host.
    Snapshot,
    /// Open an interactive shell with a terminal of this size.
    OpenShell { cols: u16, rows: u16 },
    /// Input or resize for the open shell.
    Shell(ShellCmd),
    /// Run the security scan. Its output comes back on `RemoteLink::security`.
    Security,
    /// Run a short command (kill or renice) and send its output back on `reply`.
    Run {
        script: String,
        reply: std_mpsc::Sender<Result<String, String>>,
    },
}

/// Actions for the open interactive shell.
pub enum ShellCmd {
    Input(Vec<u8>),
    Resize { cols: u16, rows: u16 },
}

/// What the shell sends back: terminal output, or the news that it has ended.
pub enum ShellEvent {
    Output(Vec<u8>),
    Closed,
}

/// The UI's side of a live connection.
pub struct RemoteLink {
    pub label: String,
    requests: tokio::sync::mpsc::UnboundedSender<Cmd>,
    pub results: std_mpsc::Receiver<Result<Snapshot, String>>,
    pub shell_events: std_mpsc::Receiver<ShellEvent>,
    /// Raw output of the security scan, once it has finished.
    pub security: std_mpsc::Receiver<Result<String, String>>,
}

impl RemoteLink {
    /// Asks the background thread for a fresh snapshot. Returns false if the connection is gone.
    pub fn request(&self) -> bool {
        self.send(Cmd::Snapshot)
    }

    /// Sends any command to the connection thread. Returns false if the connection is gone.
    pub fn send(&self, cmd: Cmd) -> bool {
        self.requests.send(cmd).is_ok()
    }
}

/// Why a connection attempt did not produce a link.
#[derive(Debug)]
pub enum ConnectError {
    /// No key worked and no password was supplied yet. The caller should ask for one and
    /// connect again. The note explains a rejected password, if one was tried.
    PasswordRequired(Option<String>),
    /// The attempt failed for good: unknown host key, unreachable host, and so on.
    Failed(String),
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectError::PasswordRequired(Some(note)) => write!(f, "{note}"),
            ConnectError::PasswordRequired(None) => write!(f, "a password is required"),
            ConnectError::Failed(e) => write!(f, "{e}"),
        }
    }
}

/// Connects and authenticates, then starts the background thread. Keys are tried first; if
/// none works, the password (when given) is tried by password and keyboard-interactive
/// authentication. Returns an error without starting the UI if the host key is not trusted
/// or authentication fails.
pub fn connect(target: Target, password: Option<String>) -> Result<RemoteLink, ConnectError> {
    let label = target.label();
    let (ready_tx, ready_rx) = std_mpsc::channel::<Result<(), ConnectError>>();
    let (req_tx, mut req_rx) = tokio::sync::mpsc::unbounded_channel::<Cmd>();
    let (res_tx, res_rx) = std_mpsc::channel::<Result<Snapshot, String>>();
    let (shell_tx, shell_rx) = std_mpsc::channel::<ShellEvent>();
    let (sec_tx, sec_rx) = std_mpsc::channel::<Result<String, String>>();

    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                let _ = ready_tx.send(Err(ConnectError::Failed(format!("could not start async runtime: {e}"))));
                return;
            }
        };

        rt.block_on(async move {
            let reason = Arc::new(Mutex::new(None::<String>));
            let mut handle = match open(&target, reason.clone(), password.as_deref()).await {
                Ok(h) => {
                    let _ = ready_tx.send(Ok(()));
                    h
                }
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                    return;
                }
            };

            // Input for the open shell, if there is one. Dropped when the shell ends.
            let mut shell_input: Option<tokio::sync::mpsc::UnboundedSender<ShellCmd>> = None;

            while let Some(cmd) = req_rx.recv().await {
                match cmd {
                    Cmd::Snapshot => {
                        let result = match run(&mut handle, REMOTE_SCRIPT).await {
                            Ok(text) => Ok(Snapshot::from_remote(&text)),
                            Err(e) => Err(e),
                        };
                        let failed = result.is_err();
                        if res_tx.send(result).is_err() || failed {
                            break;
                        }
                    }
                    Cmd::OpenShell { cols, rows } => {
                        match open_shell(&handle, cols, rows).await {
                            Ok(channel) => {
                                let (input_tx, input_rx) = tokio::sync::mpsc::unbounded_channel();
                                shell_input = Some(input_tx);
                                tokio::spawn(pump_shell(channel, input_rx, shell_tx.clone()));
                            }
                            Err(e) => {
                                let msg = format!("\r\n[could not open terminal: {e}]\r\n");
                                let _ = shell_tx.send(ShellEvent::Output(msg.into_bytes()));
                                let _ = shell_tx.send(ShellEvent::Closed);
                            }
                        }
                    }
                    Cmd::Security => {
                        // Runs on its own channel, so snapshots keep flowing during the scan.
                        let result = match handle.channel_open_session().await {
                            Ok(channel) => {
                                let tx = sec_tx.clone();
                                tokio::spawn(async move {
                                    let _ = tx.send(exec_channel(channel, SCAN_SCRIPT).await);
                                });
                                continue;
                            }
                            Err(e) => Err(format!("could not start scan: {e}")),
                        };
                        let _ = sec_tx.send(result);
                    }
                    Cmd::Run { script, reply } => match handle.channel_open_session().await {
                        Ok(channel) => {
                            tokio::spawn(async move {
                                let _ = reply.send(exec_channel(channel, &script).await);
                            });
                        }
                        Err(e) => {
                            let _ = reply.send(Err(format!("could not run command: {e}")));
                        }
                    },
                    Cmd::Shell(shell_cmd) => {
                        if let Some(tx) = &shell_input {
                            if tx.send(shell_cmd).is_err() {
                                shell_input = None;
                            }
                        }
                    }
                }
            }
            let _ = handle
                .disconnect(Disconnect::ByApplication, "", "English")
                .await;
        });
    });

    match ready_rx.recv() {
        Ok(Ok(())) => Ok(RemoteLink {
            label,
            requests: req_tx,
            results: res_rx,
            shell_events: shell_rx,
            security: sec_rx,
        }),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(ConnectError::Failed("connection thread stopped unexpectedly".into())),
    }
}

/// Holds the host-key verdict so the caller can report why a connection was refused.
struct Verifier {
    host: String,
    port: u16,
    reason: Arc<Mutex<Option<String>>>,
}

impl Verifier {
    fn refuse(&self, why: String) {
        if let Ok(mut slot) = self.reason.lock() {
            *slot = Some(why);
        }
    }
}

impl client::Handler for Verifier {
    type Error = russh::Error;

    /// Accepts the host only if its key is already in ~/.ssh/known_hosts. Unknown and changed
    /// keys are both refused. mtop never adds keys on its own.
    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let PublicKeyOrCertificate::PublicKey { key: public, .. } = key else {
            self.refuse("the server presented a certificate host key, which mtop does not support".into());
            return Ok(false);
        };
        match keys::check_known_hosts(&self.host, self.port, public) {
            Ok(true) => Ok(true),
            Ok(false) => {
                let ssh_cmd = if self.port == 22 {
                    format!("ssh {}", self.host)
                } else {
                    format!("ssh -p {} {}", self.port, self.host)
                };
                self.refuse(format!(
                    "{} is not in ~/.ssh/known_hosts. Connect once with `{ssh_cmd}` to record its key, then try again.",
                    self.host
                ));
                Ok(false)
            }
            Err(e) => {
                self.refuse(format!("host key check failed for {}: {e}", self.host));
                Ok(false)
            }
        }
    }
}

async fn open(
    target: &Target,
    reason: Arc<Mutex<Option<String>>>,
    password: Option<&str>,
) -> Result<Handle<Verifier>, ConnectError> {
    let config = Arc::new(client::Config {
        inactivity_timeout: Some(Duration::from_secs(60)),
        keepalive_interval: Some(Duration::from_secs(15)),
        keepalive_max: 3,
        ..Default::default()
    });
    let verifier = Verifier {
        host: target.host.clone(),
        port: target.port,
        reason: reason.clone(),
    };

    let mut handle = match client::connect(config, (target.host.as_str(), target.port), verifier).await {
        Ok(h) => h,
        Err(e) => {
            let refused = reason.lock().ok().and_then(|r| r.clone());
            return Err(ConnectError::Failed(refused.unwrap_or_else(|| {
                format!("could not connect to {}:{}: {e}", target.host, target.port)
            })));
        }
    };

    authenticate(&mut handle, &target.user, password).await?;
    Ok(handle)
}

/// Tries the SSH agent first, then the default key files in ~/.ssh. Keys with a passphrase
/// are only usable through the agent, since mtop does not ask for passphrases yet. If no key
/// works, the password is tried; without one, the caller is asked for it.
async fn authenticate(
    handle: &mut Handle<Verifier>,
    user: &str,
    password: Option<&str>,
) -> Result<(), ConnectError> {
    let mut notes: Vec<String> = Vec::new();

    match AgentClient::connect_env().await {
        Ok(mut agent) => match agent.request_identities().await {
            Ok(identities) => {
                for identity in identities {
                    let AgentIdentity::PublicKey { key, .. } = identity else { continue };
                    let hash = rsa_hash(handle, &key).await;
                    match handle.authenticate_publickey_with(user, key, hash, &mut agent).await {
                        Ok(result) if result.success() => return Ok(()),
                        Ok(_) => {}
                        Err(e) => notes.push(format!("agent key: {e}")),
                    }
                }
            }
            Err(e) => notes.push(format!("ssh-agent: {e}")),
        },
        Err(_) => notes.push("no ssh-agent (SSH_AUTH_SOCK not set)".into()),
    }

    if let Some(ssh_dir) = std::env::home_dir().map(|h| h.join(".ssh")) {
        for name in ["id_ed25519", "id_ecdsa", "id_rsa"] {
            let path: PathBuf = ssh_dir.join(name);
            if !path.exists() {
                continue;
            }
            match keys::load_secret_key(&path, None) {
                Ok(key) => {
                    let hash = rsa_hash(handle, key.public_key()).await;
                    let with_alg = PrivateKeyWithHashAlg::new(Arc::new(key), hash);
                    match handle.authenticate_publickey(user, with_alg).await {
                        Ok(result) if result.success() => return Ok(()),
                        Ok(_) => notes.push(format!("{name}: rejected by server")),
                        Err(e) => notes.push(format!("{name}: {e}")),
                    }
                }
                Err(e) => notes.push(format!(
                    "{name}: {e} (passphrase-protected keys need ssh-agent)"
                )),
            }
        }
    }

    let Some(password) = password else {
        return Err(ConnectError::PasswordRequired(None));
    };

    // Whatever goes wrong here, ask again rather than give up, so a typo does not mean
    // starting over. Esc in the prompt is the way out.
    if let Ok(result) = handle.authenticate_password(user, password).await
        && result.success()
    {
        return Ok(());
    }
    if let Ok(true) = keyboard_interactive(handle, user, password).await {
        return Ok(());
    }
    Err(ConnectError::PasswordRequired(Some(format!(
        "Password rejected for {user}. Try again."
    ))))
}

/// Keyboard-interactive login, for servers (PAM, typically) that do not accept plain password
/// authentication. Prompts that ask for a password get the password; others get an empty answer.
async fn keyboard_interactive(handle: &mut Handle<Verifier>, user: &str, password: &str) -> Result<bool, String> {
    let mut response = handle
        .authenticate_keyboard_interactive_start(user, None)
        .await
        .map_err(|e| e.to_string())?;
    // A handful of rounds is plenty; a server that keeps asking is not going to accept us.
    for _ in 0..5 {
        match response {
            KeyboardInteractiveAuthResponse::Success => return Ok(true),
            KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                let answers = prompts
                    .iter()
                    .map(|p| {
                        if p.prompt.to_ascii_lowercase().contains("password") {
                            password.to_string()
                        } else {
                            String::new()
                        }
                    })
                    .collect();
                response = handle
                    .authenticate_keyboard_interactive_respond(answers)
                    .await
                    .map_err(|e| e.to_string())?;
            }
        }
    }
    Ok(false)
}

/// RSA keys need a signature hash the server supports. Other key types do not use one.
async fn rsa_hash(handle: &Handle<Verifier>, key: &keys::PublicKey) -> Option<keys::HashAlg> {
    if key.algorithm().is_rsa() {
        handle.best_supported_rsa_hash().await.ok().flatten().flatten()
    } else {
        None
    }
}

/// Opens a session channel with a pseudo-terminal and starts the user's login shell on it.
async fn open_shell(handle: &Handle<Verifier>, cols: u16, rows: u16) -> Result<Channel<Msg>, String> {
    let channel = handle
        .channel_open_session()
        .await
        .map_err(|e| format!("connection lost ({e})"))?;
    channel
        .request_pty(false, "xterm-256color", cols as u32, rows as u32, 0, 0, &[])
        .await
        .map_err(|e| format!("no terminal on the remote host ({e})"))?;
    channel
        .request_shell(false)
        .await
        .map_err(|e| format!("could not start a shell ({e})"))?;
    Ok(channel)
}

/// Moves bytes between the remote shell and the UI until either side ends. Reading and writing
/// use the two halves of the channel, so typing is not held up by output.
async fn pump_shell(
    channel: Channel<Msg>,
    mut input: UnboundedReceiver<ShellCmd>,
    events: std_mpsc::Sender<ShellEvent>,
) {
    let (mut read_half, write_half) = channel.split();
    loop {
        tokio::select! {
            msg = read_half.wait() => match msg {
                Some(ChannelMsg::Data { data }) => {
                    if events.send(ShellEvent::Output(data.to_vec())).is_err() {
                        break;
                    }
                }
                Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => break,
                Some(_) => {}
            },
            cmd = input.recv() => match cmd {
                Some(ShellCmd::Input(bytes)) => {
                    if write_half.data_bytes(bytes).await.is_err() {
                        break;
                    }
                }
                Some(ShellCmd::Resize { cols, rows }) => {
                    let _ = write_half.window_change(cols as u32, rows as u32, 0, 0).await;
                }
                None => {
                    let _ = write_half.close().await;
                    break;
                }
            },
        }
    }
    let _ = events.send(ShellEvent::Closed);
}

/// Runs the script on the remote host and returns its standard output.
async fn run(handle: &mut Handle<Verifier>, script: &str) -> Result<String, String> {
    let channel = handle
        .channel_open_session()
        .await
        .map_err(|e| format!("connection lost ({e})"))?;
    exec_channel(channel, script).await
}

/// Runs `script` on an open session channel and returns everything it printed.
async fn exec_channel(mut channel: Channel<Msg>, script: &str) -> Result<String, String> {
    channel
        .exec(true, script)
        .await
        .map_err(|e| format!("could not run collector: {e}"))?;

    let mut out: Vec<u8> = Vec::new();
    while let Some(msg) = channel.wait().await {
        if let ChannelMsg::Data { data } = msg {
            out.extend_from_slice(&data);
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}
