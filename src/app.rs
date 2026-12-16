use std::cmp::Ordering;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::widgets::TableState;

use std::collections::HashMap;
use std::sync::mpsc::{self, Receiver, TryRecvError};

use crate::cpu::{CpuSampler, CpuSnapshot};
use crate::detail::{self, ProcDetail};
use crate::disk::{DiskSampler, MountUsage};
use crate::gpu::GpuInfo;
use crate::mem::{self, MemInfo};
use crate::net::NetSampler;
use crate::procs::{ProcInfo, ProcSampler};
use crate::nvd::{self, Lookup};
use crate::security::{self, Report};
use crate::sockets::{self, Socket};
use crate::weblog::{self, ServerClients};
use crate::snapshot::Snapshot;
use crate::ssh::{self, Cmd, ConnectError, RemoteLink, ShellCmd, ShellEvent, Target};

pub const DEFAULT_INTERVAL_SECS: u64 = 1;
pub const MAX_INTERVAL_SECS: u64 = 3600;

/// How many clients the web-server panel lists for each server.
pub const WEB_TOP: usize = 5;

/// What the keyboard is currently doing. Normal keys act on the current view; while setting
/// the interval, digits go into a buffer instead.
pub enum Mode {
    Normal,
    /// Asking whether to quit after q; y or Enter quits, n or Esc goes back.
    ConfirmQuit,
    SetInterval(String),
    /// Typing a `user@host[:port]` target to connect to.
    SshInput(String),
    /// Choosing a signal for a process: type 9 (KILL) or 15 (TERM), then Enter.
    KillSignal { pid: u32, name: String, buf: String },
    /// Typing a nice value (-20 to 19) for a process, then Enter.
    Renice { pid: u32, name: String, buf: String },
    /// No key worked for `target`; typing its password. `buf` is shown as asterisks, and
    /// `note` explains why the prompt came back (for example, a rejected password).
    SshPassword {
        target: Target,
        buf: String,
        note: Option<String>,
    },
    /// The M menu, with the highlighted entry.
    Menu(usize),
}

/// One line of the M menu. `key` is the shortcut it runs; choosing an entry presses that key.
pub struct MenuEntry {
    pub label: &'static str,
    pub key: char,
    /// True when the entry only works while connected to a remote host.
    pub needs_remote: bool,
}

pub const MENU: &[MenuEntry] = &[
    MenuEntry { label: "Processes", key: 'P', needs_remote: false },
    MenuEntry { label: "Network connections", key: 'N', needs_remote: false },
    MenuEntry { label: "Security scan", key: 'C', needs_remote: false },
    MenuEntry { label: "Connect to a host (SSH)", key: 'S', needs_remote: false },
    MenuEntry { label: "Open terminal", key: 'T', needs_remote: true },
    MenuEntry { label: "Disconnect", key: 'D', needs_remote: true },
    MenuEntry { label: "Set refresh interval", key: 't', needs_remote: false },
    MenuEntry { label: "Quit", key: 'q', needs_remote: false },
];

pub enum Action {
    None,
    Quit,
}

/// Where the security scan stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanState {
    Idle,
    Running,
    Failed(String),
}

/// Which screen is showing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum View {
    /// CPU, GPU, memory, network, disks and a short process list.
    Dashboard,
    /// Only the process list, full screen.
    Processes,
    /// Details and journal entries for one process.
    Detail,
    /// Listening and connected sockets, with traffic counters, full screen.
    Network,
    /// Results of the security scan, in panels.
    Security,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SortKey {
    Cpu,
    Mem,
    Pid,
    Name,
}

impl SortKey {
    pub fn label(self) -> &'static str {
        match self {
            SortKey::Cpu => "CPU%",
            SortKey::Mem => "MEM%",
            SortKey::Pid => "PID",
            SortKey::Name => "NAME",
        }
    }
}

/// Height of the terminal panel, including its border.
pub const SHELL_PANEL_ROWS: u16 = 5;

/// A remote interactive shell shown in the bottom panel.
pub struct ShellView {
    pub parser: vt100::Parser,
    /// True when keys go to the remote shell rather than to mtop.
    pub focused: bool,
    /// Terminal size last sent to the remote side, as (rows, cols).
    size: (u16, u16),
}

/// vt100 requires non-zero dimensions. `shell_text_size` never returns zero, so this only
/// guards the type.
fn nz(v: u16) -> std::num::NonZero<u16> {
    std::num::NonZero::new(v.max(1)).unwrap_or(std::num::NonZero::<u16>::MIN)
}

/// Size of the shell's text area for a screen of the given width.
fn shell_text_size(screen_width: u16) -> (u16, u16) {
    let rows = SHELL_PANEL_ROWS - 2;
    let cols = screen_width.saturating_sub(2).max(10);
    (rows, cols)
}

pub struct App {
    pub view: View,
    pub cpu: CpuSnapshot,
    pub gpus: Vec<GpuInfo>,
    pub mem: MemInfo,
    pub mounts: Vec<MountUsage>,
    pub procs: Vec<ProcInfo>,
    pub interval: Duration,
    pub mode: Mode,
    /// Short feedback shown in the status bar, such as a rejected interval.
    pub message: Option<String>,
    pub last_update: Option<Instant>,
    pub sort_key: SortKey,
    /// True when sorting is descending. Pressing the same sort key again flips it.
    pub sort_desc: bool,
    /// PID of the highlighted process. Tracked by PID rather than row, so the highlight stays
    /// on the same process when the list re-sorts on each refresh.
    pub selected_pid: Option<u32>,
    /// Scroll position of the process table, kept between frames.
    pub table_state: TableState,
    /// Sockets from the last refresh, shown in the network view.
    pub sockets: Vec<Socket>,
    /// Per-server client summaries from the last refresh. Empty when no nginx or Apache runs here.
    pub web: Vec<ServerClients>,
    /// The most recent security scan, if one has finished.
    pub security: Option<Report>,
    pub scan: ScanState,
    /// Output of a scan running on this machine. Scans over SSH come back on the link instead.
    scan_local: Option<Receiver<Result<String, String>>>,
    /// NVD answers by product query, kept for the whole run so each product is looked up once.
    pub nvd_cache: HashMap<String, Lookup>,
    /// Queries NVD refused or could not answer, with the reason.
    pub nvd_errors: HashMap<String, String>,
    /// Lookups still running in the background.
    nvd_pending: Option<Receiver<(String, Result<Lookup, String>)>>,
    /// Scroll position and highlighted row of the network view.
    pub socket_table: TableState,
    /// A kill or renice running on the remote host: its label and the reply.
    pending_action: Option<(String, Receiver<Result<String, String>>)>,
    /// The process shown in the detail view, if any.
    pub detail: Option<ProcDetail>,
    /// Journal lines for `detail`, or the reason they could not be read.
    pub detail_logs: Result<Vec<String>, String>,

    /// Set when mtop is showing a remote host instead of this machine.
    pub remote: Option<RemoteLink>,
    /// True while a snapshot request is waiting for its reply.
    in_flight: bool,
    /// Why the remote connection stopped working, if it has.
    pub connection_error: Option<String>,
    /// Interactive shell on the remote host, if one is open.
    pub shell: Option<ShellView>,
    /// Terminal size of the whole screen, as last drawn.
    pub screen: (u16, u16),
    /// A connection attempt running on its own thread, waiting to finish.
    /// A connection attempt running in the background, with the target it is for.
    pending_connect: Option<(Target, Receiver<Result<RemoteLink, ConnectError>>)>,

    cpu_sampler: CpuSampler,
    pub net: NetSampler,
    disk_sampler: DiskSampler,
    proc_sampler: ProcSampler,
}

impl App {
    pub fn new(remote: Option<RemoteLink>) -> Self {
        Self {
            remote,
            in_flight: false,
            connection_error: None,
            pending_connect: None,
            shell: None,
            screen: (80, 24),
            view: View::Dashboard,
            cpu: CpuSnapshot::default(),
            gpus: Vec::new(),
            mem: MemInfo::default(),
            mounts: Vec::new(),
            procs: Vec::new(),
            interval: Duration::from_secs(DEFAULT_INTERVAL_SECS),
            mode: Mode::Normal,
            message: None,
            last_update: None,
            sort_key: SortKey::Cpu,
            sort_desc: true,
            selected_pid: None,
            table_state: TableState::default(),
            sockets: Vec::new(),
            web: Vec::new(),
            security: None,
            scan: ScanState::Idle,
            scan_local: None,
            nvd_cache: HashMap::new(),
            nvd_errors: HashMap::new(),
            nvd_pending: None,
            socket_table: TableState::default(),
            pending_action: None,
            detail: None,
            detail_logs: Ok(Vec::new()),
            cpu_sampler: CpuSampler::new(),
            net: NetSampler::new(),
            disk_sampler: DiskSampler::new(),
            proc_sampler: ProcSampler::new(),
        }
    }

    /// Called when a refresh is due. Local data is read right away. For a remote host, a
    /// request is sent to the connection thread and the reply is picked up by `pump`.
    pub fn tick(&mut self) {
        match &self.remote {
            None => {
                let snap = Snapshot::local();
                self.apply(&snap);
            }
            Some(link) => {
                if self.in_flight {
                    return;
                }
                if link.request() {
                    self.in_flight = true;
                } else {
                    self.connection_error.get_or_insert_with(|| "connection closed".into());
                }
            }
        }
    }

    /// Applies any remote replies that have arrived. Never blocks.
    pub fn pump(&mut self) {
        self.pump_shell();
        self.poll_scan();
        self.poll_nvd();
        self.poll_action();

        if let Some((target, rx)) = self.pending_connect.take() {
            match rx.try_recv() {
                Ok(Ok(link)) => self.use_remote(Some(link)),
                Ok(Err(ConnectError::PasswordRequired(note))) => {
                    if matches!(self.mode, Mode::Normal) {
                        self.mode = Mode::SshPassword {
                            target,
                            buf: String::new(),
                            note,
                        };
                        self.message = None;
                    } else {
                        self.message = Some(format!("Password needed for {}: press S to connect again", target.label()));
                    }
                }
                Ok(Err(e)) => self.message = Some(format!("Connection failed: {e}")),
                Err(TryRecvError::Empty) => self.pending_connect = Some((target, rx)),
                Err(TryRecvError::Disconnected) => {
                    self.message = Some("Connection attempt ended unexpectedly".into())
                }
            }
        }

        let Some(link) = &self.remote else { return };
        let mut replies = Vec::new();
        let mut closed = false;
        loop {
            match link.results.try_recv() {
                Ok(reply) => replies.push(reply),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    closed = true;
                    break;
                }
            }
        }

        for reply in replies {
            self.in_flight = false;
            match reply {
                Ok(snap) => {
                    self.connection_error = None;
                    self.apply(&snap);
                }
                Err(e) => self.connection_error = Some(e),
            }
        }
        if closed {
            self.in_flight = false;
            self.connection_error
                .get_or_insert_with(|| "connection closed".into());
        }
    }

    /// Switches the data source. `None` returns to this machine. Samplers are reset so that
    /// rates and CPU deltas are not computed across two different machines.
    fn use_remote(&mut self, link: Option<RemoteLink>) {
        let label = link.as_ref().map(|l| l.label.clone());
        self.message = Some(match &label {
            Some(l) => format!("Connected to {l}"),
            None => "Showing this machine".into(),
        });
        self.remote = link;
        self.shell = None;
        self.in_flight = false;
        // A scan belongs to the machine it ran on; start over for the new one.
        self.scan = ScanState::Idle;
        self.scan_local = None;
        self.connection_error = None;
        self.cpu_sampler = CpuSampler::new();
        self.net = NetSampler::new();
        self.disk_sampler = DiskSampler::new();
        self.proc_sampler = ProcSampler::new();
        self.procs.clear();
        self.selected_pid = None;
        self.detail = None;
        if self.view == View::Detail {
            self.view = View::Processes;
        }
        self.tick();
    }

    /// Whether a menu entry can run now (entries that need a host need a connection).
    pub fn menu_entry_enabled(&self, entry: &MenuEntry) -> bool {
        !entry.needs_remote || self.remote.is_some()
    }

    fn on_menu_key(&mut self, key: KeyEvent, selected: usize) -> Action {
        let last = MENU.len() - 1;
        match key.code {
            KeyCode::Esc | KeyCode::Char('M') | KeyCode::Char('m') => self.mode = Mode::Normal,
            KeyCode::Up => self.mode = Mode::Menu(selected.saturating_sub(1)),
            KeyCode::Down => self.mode = Mode::Menu((selected + 1).min(last)),
            KeyCode::Enter => return self.run_menu_entry(selected),
            KeyCode::Char(c) => {
                if let Some(i) = MENU.iter().position(|e| e.key.eq_ignore_ascii_case(&c)) {
                    return self.run_menu_entry(i);
                }
            }
            _ => {}
        }
        Action::None
    }

    /// Runs a menu entry by pressing its shortcut, so the menu and the keys share one code path.
    fn run_menu_entry(&mut self, index: usize) -> Action {
        let entry = &MENU[index];
        if !self.menu_entry_enabled(entry) {
            self.mode = Mode::Normal;
            self.message = Some(format!("{} needs a connection (S connects)", entry.label));
            return Action::None;
        }
        let key = KeyCode::Char(entry.key);
        self.mode = Mode::Normal;
        self.on_key(KeyEvent::new(key, KeyModifiers::NONE))
    }

    /// Drops the SSH connection and goes back to showing this machine.
    fn disconnect(&mut self) {
        let label = self.host_label().unwrap_or_default().to_string();
        self.use_remote(None);
        self.message = Some(format!("Disconnected from {label}"));
    }

    /// Starts connecting in the background from the `S` prompt. The result is picked up by `pump`.
    fn start_connect(&mut self, text: &str) {
        match Target::parse(text) {
            Ok(target) => self.begin_connect(target, None),
            Err(e) => self.message = Some(e),
        }
    }

    /// Starts one connection attempt in the background, with an optional password.
    fn begin_connect(&mut self, target: Target, password: Option<String>) {
        let label = target.label();
        let (tx, rx) = mpsc::channel();
        let attempt = target.clone();
        std::thread::spawn(move || {
            let _ = tx.send(ssh::connect(attempt, password));
        });
        self.pending_connect = Some((target, rx));
        self.message = Some(format!("Connecting to {label} ..."));
    }

    /// Opens the remote shell, or focuses it if it is already open.
    fn open_shell(&mut self) {
        if let Some(shell) = &mut self.shell {
            shell.focused = true;
            return;
        }
        let (rows, cols) = shell_text_size(self.screen.0);
        let sent = self
            .remote
            .as_ref()
            .is_some_and(|r| r.send(Cmd::OpenShell { cols, rows }));
        if !sent {
            self.message = Some("Not connected".into());
            return;
        }
        self.shell = Some(ShellView {
            parser: vt100::Parser::new(nz(rows), nz(cols), 0),
            focused: true,
            size: (rows, cols),
        });
        self.message = None;
    }

    fn send_shell(&self, cmd: ShellCmd) {
        if let Some(link) = &self.remote {
            link.send(Cmd::Shell(cmd));
        }
    }

    /// Feeds shell output into the terminal emulator, keeps the remote PTY the same size as the
    /// panel, and closes the panel when the shell exits.
    fn pump_shell(&mut self) {
        let mut closed = false;
        if let Some(link) = &self.remote {
            loop {
                match link.shell_events.try_recv() {
                    Ok(ShellEvent::Output(bytes)) => {
                        if let Some(shell) = &mut self.shell {
                            shell.parser.process(&bytes);
                        }
                    }
                    Ok(ShellEvent::Closed) => {
                        closed = true;
                        break;
                    }
                    Err(_) => break,
                }
            }
        }
        if closed {
            self.shell = None;
            self.message = Some("Terminal closed".into());
            return;
        }

        let wanted = shell_text_size(self.screen.0);
        let needs_resize = self.shell.as_ref().is_some_and(|s| s.size != wanted);
        if needs_resize {
            if let Some(shell) = &mut self.shell {
                shell.parser.set_size(nz(wanted.0), nz(wanted.1));
                shell.size = wanted;
            }
            self.send_shell(ShellCmd::Resize {
                cols: wanted.1,
                rows: wanted.0,
            });
        }
    }

    /// Host label for the title bar, when connected to a remote host.
    pub fn host_label(&self) -> Option<&str> {
        self.remote.as_ref().map(|r| r.label.as_str())
    }

    /// Updates every panel from one snapshot, local or remote.
    fn apply(&mut self, snap: &Snapshot) {
        self.sockets = sockets::parse(&snap.sockets);
        self.web = weblog::summarize(&snap.web_logs, &self.sockets, WEB_TOP);
        self.cpu = self.cpu_sampler.sample(snap);
        self.gpus = snap.gpus.clone();
        self.mem = mem::parse(snap);
        self.net.sample(snap);
        self.mounts = self.disk_sampler.sample(snap);
        self.procs = self
            .proc_sampler
            .sample(snap, self.cpu.ticks_delta, self.mem.total_kib);
        self.sort_procs();
        self.refresh_detail();
        self.last_update = Some(Instant::now());
    }

    /// Keeps the open detail view current. If the process has exited, go back to the process
    /// list and say so.
    fn refresh_detail(&mut self) {
        if self.view != View::Detail || self.remote.is_some() {
            return;
        }
        let Some(current) = self.detail.as_ref() else { return };
        let (pid, name) = (current.pid, current.name.clone());
        match detail::load(pid, &name) {
            Some(fresh) => self.detail = Some(fresh),
            None => {
                self.detail = None;
                self.view = View::Processes;
                self.message = Some(format!("Process {pid} exited"));
            }
        }
    }

    pub fn sort_procs(&mut self) {
        let key = self.sort_key;
        let desc = self.sort_desc;
        self.procs.sort_by(|a, b| {
            let ord = match key {
                SortKey::Cpu => a.cpu_pct.partial_cmp(&b.cpu_pct).unwrap_or(Ordering::Equal),
                SortKey::Mem => a.mem_pct.partial_cmp(&b.mem_pct).unwrap_or(Ordering::Equal),
                SortKey::Pid => a.pid.cmp(&b.pid),
                SortKey::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
            };
            // Tie-break on PID so the order is stable between refreshes.
            let ord = ord.then(a.pid.cmp(&b.pid));
            if desc { ord.reverse() } else { ord }
        });
        // Keep the highlight on the same PID; if that process has gone, fall back to the top.
        if self.selected_pid.is_none_or(|pid| !self.procs.iter().any(|p| p.pid == pid)) {
            self.selected_pid = self.procs.first().map(|p| p.pid);
        }
    }

    /// Row index of the highlighted process, for the table widget.
    pub fn selected_index(&self) -> Option<usize> {
        let pid = self.selected_pid?;
        self.procs.iter().position(|p| p.pid == pid)
    }

    fn set_sort(&mut self, key: SortKey) {
        if self.sort_key == key {
            self.sort_desc = !self.sort_desc;
        } else {
            self.sort_key = key;
            // Numbers and names read naturally in different default directions.
            self.sort_desc = matches!(key, SortKey::Cpu | SortKey::Mem);
        }
        self.sort_procs();
    }

    fn move_selection(&mut self, delta: isize) {
        if self.procs.is_empty() {
            return;
        }
        let current = self.selected_index().unwrap_or(0) as isize;
        let max = self.procs.len() as isize - 1;
        let next = (current + delta).clamp(0, max) as usize;
        self.selected_pid = Some(self.procs[next].pid);
    }

    fn select_edge(&mut self, last: bool) {
        let target = if last { self.procs.last() } else { self.procs.first() };
        self.selected_pid = target.map(|p| p.pid);
    }

    /// Opens the detail view for the highlighted process and loads its journal.
    fn open_detail(&mut self) {
        if self.remote.is_some() {
            self.message = Some("Process details are only available for the local machine".into());
            return;
        }
        let Some(pid) = self.selected_pid else { return };
        let name = self
            .procs
            .iter()
            .find(|p| p.pid == pid)
            .map(|p| p.name.clone())
            .unwrap_or_default();
        match detail::load(pid, &name) {
            Some(d) => {
                self.detail = Some(d);
                self.detail_logs = detail::journal(pid);
                self.view = View::Detail;
                self.message = None;
            }
            None => self.message = Some(format!("Process {pid} has exited")),
        }
    }

    fn reload_logs(&mut self) {
        if let Some(d) = &self.detail {
            self.detail_logs = detail::journal(d.pid);
            self.message = Some("Journal reloaded".into());
        }
    }

    /// Asks before quitting. The question is shown in the status line.
    fn ask_quit(&mut self) -> Action {
        self.mode = Mode::ConfirmQuit;
        Action::None
    }

    fn back(&mut self) {
        match self.view {
            View::Detail => {
                self.detail = None;
                self.view = View::Processes;
            }
            View::Processes | View::Network | View::Security => self.view = View::Dashboard,
            View::Dashboard => {}
        }
        self.message = None;
    }

    /// Opens the security view and starts a scan, unless one is already running.
    fn open_security(&mut self) {
        self.message = None;
        self.view = View::Security;
        self.start_scan();
    }

    /// Starts the scan on the connected host, or on this machine. Results arrive in `poll_scan`.
    fn start_scan(&mut self) {
        if self.scan == ScanState::Running {
            return;
        }
        if let Some(link) = &self.remote {
            if link.send(Cmd::Security) {
                self.scan = ScanState::Running;
            } else {
                self.scan = ScanState::Failed("the connection is gone".into());
            }
            return;
        }
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let result = std::process::Command::new("bash")
                .arg("-c")
                .arg(security::SCAN_SCRIPT)
                .output()
                .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
                .map_err(|e| format!("could not run scan: {e}"));
            let _ = tx.send(result);
        });
        self.scan_local = Some(rx);
        self.scan = ScanState::Running;
    }

    /// Picks up a finished scan, from this machine or from the connected host.
    fn poll_scan(&mut self) {
        if self.scan != ScanState::Running {
            return;
        }
        let reply = if let Some(link) = &self.remote {
            match link.security.try_recv() {
                Ok(r) => Some(r),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => Some(Err("the connection is gone".into())),
            }
        } else if let Some(rx) = &self.scan_local {
            match rx.try_recv() {
                Ok(r) => Some(r),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => Some(Err("the scan stopped unexpectedly".into())),
            }
        } else {
            None
        };
        if let Some(reply) = reply {
            self.scan_local = None;
            match reply {
                Ok(text) => {
                    self.security = Some(security::parse(&text));
                    self.scan = ScanState::Idle;
                    self.start_nvd_lookups();
                }
                Err(e) => self.scan = ScanState::Failed(e),
            }
        }
    }

    /// Looks up every product in the scan that is not already known, one request at a time and
    /// spaced to stay within NVD's rate limit.
    fn start_nvd_lookups(&mut self) {
        let Some(report) = &self.security else { return };
        let mut queries: Vec<String> = Vec::new();
        for sw in &report.software {
            if !self.nvd_cache.contains_key(&sw.query)
                && !self.nvd_errors.contains_key(&sw.query)
                && !queries.contains(&sw.query)
            {
                queries.push(sw.query.clone());
            }
        }
        if queries.is_empty() || self.nvd_pending.is_some() {
            return;
        }
        // Without a key NVD allows about 5 requests per 30 seconds; with one, 50.
        let keyed = std::env::var("NVD_API_KEY").is_ok_and(|k| !k.is_empty());
        let gap = Duration::from_millis(if keyed { 700 } else { 7000 });
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for (i, query) in queries.into_iter().enumerate() {
                if i > 0 {
                    std::thread::sleep(gap);
                }
                let result = nvd::lookup(&query);
                if tx.send((query, result)).is_err() {
                    break;
                }
            }
        });
        self.nvd_pending = Some(rx);
    }

    /// Whether NVD lookups are still running.
    pub fn nvd_busy(&self) -> bool {
        self.nvd_pending.is_some()
    }

    /// Stores lookups that have finished.
    fn poll_nvd(&mut self) {
        let Some(rx) = self.nvd_pending.take() else { return };
        loop {
            match rx.try_recv() {
                Ok((query, Ok(lookup))) => {
                    self.nvd_cache.insert(query, lookup);
                }
                Ok((query, Err(e))) => {
                    self.nvd_errors.insert(query, e);
                }
                Err(TryRecvError::Empty) => {
                    self.nvd_pending = Some(rx);
                    break;
                }
                Err(TryRecvError::Disconnected) => break,
            }
        }
    }

    /// Opens the network view, with the first socket highlighted.
    fn open_network(&mut self) {
        self.message = None;
        self.view = View::Network;
        self.socket_table.select(if self.sockets.is_empty() { None } else { Some(0) });
    }

    pub fn on_key(&mut self, key: KeyEvent) -> Action {
        // While the remote shell has focus, keys belong to it. Ctrl+] hands them back to mtop.
        let shell_focused = self.shell.as_ref().is_some_and(|s| s.focused);
        if shell_focused && matches!(self.mode, Mode::Normal) {
            // Ctrl+] arrives from the terminal as byte 0x1D, which crossterm reports as Ctrl+5.
            let leave = matches!(key.code, KeyCode::Char(']') | KeyCode::Char('5'))
                && key.modifiers.contains(KeyModifiers::CONTROL);
            if leave {
                if let Some(shell) = &mut self.shell {
                    shell.focused = false;
                }
                self.message = Some("Terminal unfocused (T returns to it)".into());
            } else if let Some(bytes) = key_bytes(key) {
                self.send_shell(ShellCmd::Input(bytes));
            }
            return Action::None;
        }

        // Ctrl+C always quits, whatever mode we are in.
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return Action::Quit;
        }

        if matches!(self.mode, Mode::ConfirmQuit) {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => return Action::Quit,
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => self.mode = Mode::Normal,
                _ => {}
            }
            return Action::None;
        }

        if let Mode::Menu(selected) = self.mode {
            return self.on_menu_key(key, selected);
        }

        if let Mode::KillSignal { pid, name, buf } = &mut self.mode {
            let (pid, name) = (*pid, name.clone());
            match key.code {
                KeyCode::Char(c) if c.is_ascii_digit() && buf.len() < 2 => buf.push(c),
                KeyCode::Backspace => {
                    buf.pop();
                }
                KeyCode::Esc => self.mode = Mode::Normal,
                KeyCode::Enter => {
                    let choice = buf.clone();
                    self.mode = Mode::Normal;
                    self.send_signal(pid, &name, &choice);
                }
                _ => {}
            }
            return Action::None;
        }

        if let Mode::Renice { pid, name, buf } = &mut self.mode {
            let (pid, name) = (*pid, name.clone());
            match key.code {
                KeyCode::Char(c) if (c.is_ascii_digit() || (c == '-' && buf.is_empty())) && buf.len() < 3 => {
                    buf.push(c)
                }
                KeyCode::Backspace => {
                    buf.pop();
                }
                KeyCode::Esc => self.mode = Mode::Normal,
                KeyCode::Enter => {
                    let value = buf.clone();
                    self.mode = Mode::Normal;
                    self.set_nice(pid, &name, &value);
                }
                _ => {}
            }
            return Action::None;
        }

        if let Mode::SshInput(buf) = &mut self.mode {
            match key.code {
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) && buf.len() < 255 => {
                    buf.push(c)
                }
                KeyCode::Backspace => {
                    buf.pop();
                }
                KeyCode::Esc => self.mode = Mode::Normal,
                KeyCode::Enter => {
                    let text = std::mem::take(buf);
                    self.mode = Mode::Normal;
                    self.start_connect(text.trim());
                }
                _ => {}
            }
            return Action::None;
        }

        if let Mode::SshPassword { buf, .. } = &mut self.mode {
            match key.code {
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) && buf.len() < 1024 => {
                    buf.push(c)
                }
                KeyCode::Backspace => {
                    buf.pop();
                }
                KeyCode::Esc => {
                    self.mode = Mode::Normal;
                    self.message = Some("Connection cancelled".into());
                }
                KeyCode::Enter => {
                    if let Mode::SshPassword { target, buf, .. } =
                        std::mem::replace(&mut self.mode, Mode::Normal)
                        && !buf.is_empty()
                    {
                        self.begin_connect(target, Some(buf));
                    } else {
                        self.message = Some("Connection cancelled: no password entered".into());
                    }
                }
                _ => {}
            }
            return Action::None;
        }

        if let Mode::SetInterval(buf) = &mut self.mode {
            match key.code {
                KeyCode::Char(c) if c.is_ascii_digit() && buf.len() < 4 => buf.push(c),
                KeyCode::Backspace => {
                    buf.pop();
                }
                KeyCode::Esc => self.mode = Mode::Normal,
                KeyCode::Enter => {
                    let text = std::mem::take(buf);
                    self.mode = Mode::Normal;
                    self.apply_interval(&text);
                }
                _ => {}
            }
            return Action::None;
        }

        // Keys that mean the same thing on every screen.
        match key.code {
            KeyCode::Char('T') if self.remote.is_some() => {
                self.open_shell();
                return Action::None;
            }
            KeyCode::Char('T') => {
                self.message = Some("The terminal needs a connection (S connects)".into());
                return Action::None;
            }
            KeyCode::Char('M') => {
                self.message = None;
                self.mode = Mode::Menu(0);
                return Action::None;
            }
            KeyCode::Char('t') => {
                self.message = None;
                self.mode = Mode::SetInterval(String::new());
                return Action::None;
            }
            KeyCode::Char('s') | KeyCode::Char('S') => {
                self.message = None;
                self.mode = Mode::SshInput(String::new());
                return Action::None;
            }
            KeyCode::Char('l') | KeyCode::Char('L') | KeyCode::Char('d') | KeyCode::Char('D')
                if self.remote.is_some() =>
            {
                self.disconnect();
                return Action::None;
            }
            _ => {}
        }

        match self.view {
            View::Dashboard => match key.code {
                KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Esc => return self.ask_quit(),
                KeyCode::Char('p') | KeyCode::Char('P') => {
                    self.message = None;
                    self.view = View::Processes;
                }
                KeyCode::Char('N') => self.open_network(),
                KeyCode::Char('C') => self.open_security(),
                _ => self.process_list_key(key.code),
            },
            View::Processes => match key.code {
                KeyCode::Char('q') | KeyCode::Char('Q') => return self.ask_quit(),
                KeyCode::Char('b') | KeyCode::Char('B') | KeyCode::Esc | KeyCode::Backspace => self.back(),
                KeyCode::Enter => self.open_detail(),
                KeyCode::Char('N') => self.open_network(),
                KeyCode::Char('C') => self.open_security(),
                KeyCode::Char('k') | KeyCode::Char('K') => self.begin_kill(),
                KeyCode::Char('r') => self.begin_renice(),
                _ => self.process_list_key(key.code),
            },
            View::Network => match key.code {
                KeyCode::Char('q') | KeyCode::Char('Q') => return self.ask_quit(),
                KeyCode::Char('b') | KeyCode::Char('B') | KeyCode::Esc | KeyCode::Backspace | KeyCode::Char('N') => {
                    self.back()
                }
                KeyCode::Up => self.move_socket(-1),
                KeyCode::Down => self.move_socket(1),
                KeyCode::PageUp => self.move_socket(-10),
                KeyCode::PageDown => self.move_socket(10),
                KeyCode::Home => self.socket_table.select(Some(0)),
                KeyCode::End => self.socket_table.select(self.sockets.len().checked_sub(1)),
                KeyCode::Char('C') => self.open_security(),
                _ => {}
            },
            View::Security => match key.code {
                KeyCode::Char('q') | KeyCode::Char('Q') => return self.ask_quit(),
                KeyCode::Char('b') | KeyCode::Char('B') | KeyCode::Esc | KeyCode::Backspace => self.back(),
                KeyCode::Char('r') | KeyCode::Char('R') => self.start_scan(),
                _ => {}
            },
            View::Detail => match key.code {
                KeyCode::Char('q') | KeyCode::Char('Q') => return self.ask_quit(),
                KeyCode::Char('b') | KeyCode::Char('B') | KeyCode::Esc | KeyCode::Backspace => self.back(),
                KeyCode::Char('k') | KeyCode::Char('K') => self.begin_kill(),
                KeyCode::Char('r') | KeyCode::Char('R') => self.begin_renice(),
                KeyCode::Char('j') | KeyCode::Char('J') => self.reload_logs(),
                _ => {}
            },
        }
        Action::None
    }

    /// Moves the highlight in the network view, stopping at the first and last socket.
    fn move_socket(&mut self, delta: isize) {
        if self.sockets.is_empty() {
            return;
        }
        let current = self.socket_table.selected().unwrap_or(0) as isize;
        let max = self.sockets.len() as isize - 1;
        self.socket_table.select(Some((current + delta).clamp(0, max) as usize));
    }

    /// Sort and selection keys, shared by the dashboard and the process view.
    fn process_list_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Char('c') | KeyCode::Char('C') => self.set_sort(SortKey::Cpu),
            KeyCode::Char('m') | KeyCode::Char('M') => self.set_sort(SortKey::Mem),
            KeyCode::Char('i') | KeyCode::Char('I') => self.set_sort(SortKey::Pid),
            KeyCode::Char('n') => self.set_sort(SortKey::Name),
            KeyCode::Up => self.move_selection(-1),
            KeyCode::Down => self.move_selection(1),
            KeyCode::PageUp => self.move_selection(-10),
            KeyCode::PageDown => self.move_selection(10),
            KeyCode::Home => self.select_edge(false),
            KeyCode::End => self.select_edge(true),
            _ => {}
        }
    }

    /// The selected process, as (pid, name), or a message saying why there is none.
    fn selected_process(&mut self) -> Option<(u32, String)> {
        // In the detail view, act on the process being shown.
        if self.view == View::Detail
            && let Some(d) = &self.detail
        {
            return Some((d.pid, d.name.clone()));
        }
        let Some(pid) = self.selected_pid else {
            self.message = Some("Select a process first".into());
            return None;
        };
        if pid <= 1 {
            self.message = Some("Refusing to change PID 1 (init)".into());
            return None;
        }
        let name = self.procs.iter().find(|p| p.pid == pid).map(|p| p.name.clone()).unwrap_or_default();
        Some((pid, name))
    }

    fn begin_kill(&mut self) {
        if let Some((pid, name)) = self.selected_process() {
            self.mode = Mode::KillSignal { pid, name, buf: String::new() };
        }
    }

    fn begin_renice(&mut self) {
        if let Some((pid, name)) = self.selected_process() {
            self.mode = Mode::Renice { pid, name, buf: String::new() };
        }
    }

    /// Sends SIGKILL (9) or SIGTERM (15) to a process, here or on the remote host.
    fn send_signal(&mut self, pid: u32, name: &str, choice: &str) {
        let (sig, label) = match choice {
            "9" => (9, "KILL"),
            "15" => (15, "TERM"),
            _ => {
                self.message = Some("Not sent: type 9 (KILL) or 15 (TERM)".into());
                return;
            }
        };
        let what = format!("SIG{label} to PID {pid} ({name})");
        if self.remote.is_some() {
            let script = format!(
                "if out=$(kill -{sig} {pid} 2>&1); then echo 'sent'; else echo \"failed: $out\"; fi"
            );
            self.run_remote(what, script);
            return;
        }
        // SAFETY: plain system call with integers from the process list.
        let rc = unsafe { libc::kill(pid as libc::pid_t, sig) };
        self.message = Some(if rc == 0 {
            format!("Sent {what}")
        } else {
            format!("Not sent {what}: {}", std::io::Error::last_os_error())
        });
    }

    /// Sets the nice value of a process, here or on the remote host. Values outside -20..=19
    /// are refused before anything runs.
    fn set_nice(&mut self, pid: u32, name: &str, value: &str) {
        let nice: i32 = match value.parse() {
            Ok(n) if (-20..=19).contains(&n) => n,
            _ => {
                self.message = Some("Not changed: enter a nice value from -20 to 19".into());
                return;
            }
        };
        let what = format!("nice {nice} for PID {pid} ({name})");
        if self.remote.is_some() {
            let script = format!(
                "if out=$(renice -n {nice} -p {pid} 2>&1); then echo 'set'; else echo \"failed: $out\"; fi"
            );
            self.run_remote(what, script);
            return;
        }
        // SAFETY: plain system call with integers from the process list.
        let rc = unsafe { libc::setpriority(libc::PRIO_PROCESS, pid as libc::id_t, nice) };
        self.message = Some(if rc == 0 {
            format!("Set {what}")
        } else {
            format!("Not set {what}: {}", std::io::Error::last_os_error())
        });
    }

    fn run_remote(&mut self, what: String, script: String) {
        let Some(link) = &self.remote else { return };
        let (tx, rx) = mpsc::channel();
        if link.send(Cmd::Run { script, reply: tx }) {
            self.pending_action = Some((what, rx));
            self.message = Some("Sending to the remote host…".into());
        } else {
            self.message = Some("Not sent: the connection is closed".into());
        }
    }

    /// Shows the reply to a remote kill or renice when it arrives.
    fn poll_action(&mut self) {
        let Some((what, rx)) = self.pending_action.take() else { return };
        match rx.try_recv() {
            Ok(Ok(text)) => self.message = Some(format!("{what}: {}", text.trim())),
            Ok(Err(e)) => self.message = Some(format!("{what}: {e}")),
            Err(TryRecvError::Empty) => self.pending_action = Some((what, rx)),
            Err(TryRecvError::Disconnected) => self.message = Some(format!("{what}: connection lost")),
        }
    }

    fn apply_interval(&mut self, text: &str) {
        match text.parse::<u64>() {
            Ok(secs) if (1..=MAX_INTERVAL_SECS).contains(&secs) => {
                self.interval = Duration::from_secs(secs);
                self.message = Some(format!("Refresh set to {secs}s"));
            }
            _ => {
                self.message = Some(format!(
                    "Refresh not changed: enter a whole number from 1 to {MAX_INTERVAL_SECS}"
                ));
            }
        }
    }
}

/// Bytes a terminal would send for this key, so the remote shell receives what was typed.
fn key_bytes(key: KeyEvent) -> Option<Vec<u8>> {
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    let bytes: &[u8] = match key.code {
        KeyCode::Char(c) if ctrl => {
            let lower = c.to_ascii_lowercase();
            return if lower.is_ascii_lowercase() || ('@'..='_').contains(&lower) {
                Some(vec![(lower as u8) & 0x1f])
            } else {
                None
            };
        }
        KeyCode::Char(c) => return Some(c.to_string().into_bytes()),
        KeyCode::Enter => b"\r",
        KeyCode::Backspace => b"\x7f",
        KeyCode::Tab => b"\t",
        KeyCode::BackTab => b"\x1b[Z",
        KeyCode::Esc => b"\x1b",
        KeyCode::Up => b"\x1b[A",
        KeyCode::Down => b"\x1b[B",
        KeyCode::Right => b"\x1b[C",
        KeyCode::Left => b"\x1b[D",
        KeyCode::Home => b"\x1b[H",
        KeyCode::End => b"\x1b[F",
        KeyCode::PageUp => b"\x1b[5~",
        KeyCode::PageDown => b"\x1b[6~",
        KeyCode::Delete => b"\x1b[3~",
        KeyCode::Insert => b"\x1b[2~",
        _ => return None,
    };
    Some(bytes.to_vec())
}
