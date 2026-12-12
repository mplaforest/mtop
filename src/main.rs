mod app;
mod cpu;
mod detail;
mod disk;
mod gpu;
mod mem;
mod net;
mod nvd;
mod procs;
mod security;
mod snapshot;
mod sockets;
mod ssh;
mod ui;
mod weblog;

use std::io;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyEventKind};

use app::{Action, App};
use ssh::{ConnectError, RemoteLink, Target};

const USAGE: &str = "usage: mtop [user@host[:port]]\n\
  With no argument, shows this machine. With a target, connects over SSH and shows that host.";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let remote = match args.next() {
        None => None,
        Some(arg) if arg == "-h" || arg == "--help" => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Some(arg) => {
            let target = match Target::parse(&arg) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("mtop: {e}\n{USAGE}");
                    return ExitCode::FAILURE;
                }
            };
            match connect_from_command_line(target) {
                Ok(link) => Some(link),
                Err(e) => {
                    eprintln!("mtop: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
    };

    // ratatui::init enables raw mode and the alternate screen, and installs a panic hook
    // that restores the terminal first. ratatui::restore undoes both on normal exit.
    let mut terminal = ratatui::init();
    let result = run(&mut terminal, remote);
    ratatui::restore();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("mtop: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Connects before the TUI starts. If no key works, asks for a password on the terminal.
fn connect_from_command_line(target: Target) -> Result<RemoteLink, String> {
    eprintln!("Connecting to {} ...", target.label());
    let mut password = None;
    loop {
        match ssh::connect(target.clone(), password.take()) {
            Ok(link) => return Ok(link),
            Err(ConnectError::PasswordRequired(note)) => {
                if let Some(note) = note {
                    eprintln!("mtop: {note}");
                }
                let entered = read_password(&format!("Password for {}: ", target.user))
                    .map_err(|e| format!("could not read password: {e}"))?;
                if entered.is_empty() {
                    return Err("no password entered".into());
                }
                password = Some(entered);
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// Reads one line from the terminal with echo turned off, so the typed password is hidden.
/// Reads /dev/tty directly so it still works when stdin is redirected.
fn read_password(prompt: &str) -> io::Result<String> {
    use std::io::{BufRead, Write};
    use std::os::fd::AsRawFd;

    let tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    let fd = tty.as_raw_fd();
    let mut saved: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut saved) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut quiet = saved;
    quiet.c_lflag &= !libc::ECHO;
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &quiet) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut out = tty.try_clone()?;
    write!(out, "{prompt}")?;
    out.flush()?;
    let mut line = String::new();
    let read = io::BufReader::new(&tty).read_line(&mut line);
    unsafe { libc::tcsetattr(fd, libc::TCSANOW, &saved) };
    writeln!(out)?;
    read?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn run(terminal: &mut ratatui::DefaultTerminal, remote: Option<RemoteLink>) -> io::Result<()> {
    let mut app = App::new(remote);
    // Fetch once right away so the first frame is not empty, then on every interval.
    app.tick();
    let mut next_refresh = Instant::now() + app.interval;

    loop {
        app.pump();
        terminal.draw(|frame| ui::draw(frame, &mut app))?;

        // Wait for input until the next refresh is due. The cap keeps the window responsive
        // to resizes, to replies from a remote host and to a changed interval.
        let wait = next_refresh
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(100));

        if event::poll(wait)?
            && let Event::Key(key) = event::read()?
            && key.kind == KeyEventKind::Press
            && let Action::Quit = app.on_key(key)
        {
            return Ok(());
        }

        if Instant::now() >= next_refresh {
            app.tick();
            next_refresh = Instant::now() + app.interval;
        }
    }
}
