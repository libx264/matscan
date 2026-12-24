//! Runtime control socket and `matscanctl` client.
//!
//! The running service listens on a Unix socket and lets `matscanctl` toggle
//! the scanner and web interface independently. State changes are applied to
//! the running process and persisted to the config file.

use std::{
    env,
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::{fs::PermissionsExt, net::{UnixListener, UnixStream}},
    path::{Path, PathBuf},
    process,
    thread,
    time::Duration,
};

use eyre::{Result, eyre};
use tokio::sync::{mpsc::UnboundedSender, oneshot};

use crate::{
    config::Config,
    system::{self, CONTROL_SOCKET_PATH, DEFAULT_CONFIG_PATH},
};

pub enum ControlCommand {
    SetWeb {
        enabled: bool,
        reply: oneshot::Sender<Result<String, String>>,
    },
    SetScanner {
        enabled: bool,
        reply: oneshot::Sender<Result<String, String>>,
    },
    Status {
        reply: oneshot::Sender<String>,
    },
}

pub fn control_socket_path() -> PathBuf {
    env::var_os("MATSCAN_CONTROL_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(CONTROL_SOCKET_PATH))
}

pub struct ControlServer {
    path: PathBuf,
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Start the Unix-socket control server. Commands are forwarded to the
/// controller loop in `main`.
pub fn spawn_server(
    path: PathBuf,
    sender: UnboundedSender<ControlCommand>,
) -> Result<ControlServer> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    let listener = UnixListener::bind(&path)?;
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));

    thread::Builder::new()
        .name("matscan-control".to_string())
        .spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else {
                    continue;
                };
                let sender = sender.clone();
                thread::spawn(move || {
                    let _ = handle_connection(stream, sender);
                });
            }
        })?;

    Ok(ControlServer { path })
}

fn handle_connection(mut stream: UnixStream, sender: UnboundedSender<ControlCommand>) -> Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;

    let parts: Vec<&str> = line.split_whitespace().collect();
    let response = match parts.as_slice() {
        ["web", state] => match parse_state(state) {
            Some(enabled) => dispatch(
                sender,
                |reply| ControlCommand::SetWeb { enabled, reply },
            ),
            None => "ERR expected: web on|off\n".to_string(),
        },
        ["scanner", state] => match parse_state(state) {
            Some(enabled) => dispatch(
                sender,
                |reply| ControlCommand::SetScanner { enabled, reply },
            ),
            None => "ERR expected: scanner on|off\n".to_string(),
        },
        ["status"] => dispatch_status(sender),
        _ => "ERR usage: web on|off | scanner on|off | status\n".to_string(),
    };

    stream.write_all(response.as_bytes())?;
    stream.flush()?;
    Ok(())
}

fn parse_state(state: &str) -> Option<bool> {
    match state {
        "on" | "enable" | "enabled" | "true" => Some(true),
        "off" | "disable" | "disabled" | "false" => Some(false),
        _ => None,
    }
}

fn dispatch<F>(sender: UnboundedSender<ControlCommand>, make: F) -> String
where
    F: FnOnce(oneshot::Sender<Result<String, String>>) -> ControlCommand,
{
    let (reply_sender, reply_receiver) = oneshot::channel();
    if sender.send(make(reply_sender)).is_err() {
        return "ERR matscan controller is not running\n".to_string();
    }
    match reply_receiver.blocking_recv() {
        Ok(Ok(message)) => format!("OK {message}\n"),
        Ok(Err(error)) => format!("ERR {error}\n"),
        Err(_) => "ERR matscan controller did not reply\n".to_string(),
    }
}

fn dispatch_status(sender: UnboundedSender<ControlCommand>) -> String {
    let (reply_sender, reply_receiver) = oneshot::channel();
    if sender
        .send(ControlCommand::Status {
            reply: reply_sender,
        })
        .is_err()
    {
        return "ERR matscan controller is not running\n".to_string();
    }
    match reply_receiver.blocking_recv() {
        Ok(message) => format!("OK {message}\n"),
        Err(_) => "ERR matscan controller did not reply\n".to_string(),
    }
}

fn print_help() {
    println!(
        "Usage: matscanctl [--config PATH] <command>\n\
         \n\
         Commands:\n  \
           status             show scanner and web interface state\n  \
           scanner on|off     start or stop scanning (and its iptables rules)\n  \
           web on|off         start or stop the web interface\n\
         \n\
         --config PATH is used when the service is not running."
    );
}

enum Action {
    Web(bool),
    Scanner(bool),
    Status,
}

pub async fn run_cli(args: &[String]) -> Result<()> {
    let mut positionals = Vec::new();
    let mut config_path = PathBuf::from(DEFAULT_CONFIG_PATH);

    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--config" {
            index += 1;
            let path = args
                .get(index)
                .ok_or_else(|| eyre!("--config requires a path"))?;
            config_path = PathBuf::from(path);
        } else if let Some(path) = arg.strip_prefix("--config=") {
            config_path = PathBuf::from(path);
        } else if arg == "-h" || arg == "--help" || arg == "help" {
            print_help();
            return Ok(());
        } else {
            positionals.push(arg.as_str());
        }
        index += 1;
    }

    let action = match positionals.as_slice() {
        ["status"] => Action::Status,
        ["web", state] => Action::Web(
            parse_state(state).ok_or_else(|| eyre!("expected 'web on' or 'web off'"))?,
        ),
        ["scanner", state] => Action::Scanner(
            parse_state(state).ok_or_else(|| eyre!("expected 'scanner on' or 'scanner off'"))?,
        ),
        [] => {
            print_help();
            return Ok(());
        }
        _ => {
            print_help();
            return Err(eyre!("invalid arguments"));
        }
    };

    let request = match action {
        Action::Web(true) => "web on".to_string(),
        Action::Web(false) => "web off".to_string(),
        Action::Scanner(true) => "scanner on".to_string(),
        Action::Scanner(false) => "scanner off".to_string(),
        Action::Status => "status".to_string(),
    };

    let socket_path = control_socket_path();
    match send_request(&socket_path, &request)? {
        Some(response) => {
            print_response(&response);
            Ok(())
        }
        None => handle_without_service(action, &config_path),
    }
}

fn send_request(socket_path: &Path, request: &str) -> Result<Option<String>> {
    let mut stream = match UnixStream::connect(socket_path) {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            return Ok(None);
        }
        Err(error) => {
            return Err(eyre!(
                "failed to connect to {}: {error}",
                socket_path.display()
            ));
        }
    };

    stream.write_all(request.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.flush()?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;

    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    Ok(Some(response.trim().to_string()))
}

fn print_response(response: &str) {
    if let Some(message) = response.strip_prefix("OK ") {
        println!("{message}");
    } else if let Some(message) = response.strip_prefix("ERR ") {
        eprintln!("matscanctl: {message}");
        process::exit(1);
    } else {
        println!("{response}");
    }
}

fn handle_without_service(action: Action, config_path: &Path) -> Result<()> {
    system::ensure_system_files(config_path)?;
    match action {
        Action::Status => {
            println!("matscan service is not running");
            if let Ok(contents) = fs::read_to_string(config_path) {
                if let Ok(config) = toml::from_str::<Config>(&contents) {
                    println!(
                        "config {}: scanner.enabled = {}, web.enabled = {}",
                        config_path.display(),
                        config.scanner.enabled,
                        config.web.enabled
                    );
                }
            }
        }
        Action::Web(enabled) => {
            system::set_config_enabled(config_path, "web", enabled)?;
            println!(
                "matscan service is not running; saved web.enabled = {enabled} to {}",
                config_path.display()
            );
        }
        Action::Scanner(enabled) => {
            system::set_config_enabled(config_path, "scanner", enabled)?;
            println!(
                "matscan service is not running; saved scanner.enabled = {enabled} to {}",
                config_path.display()
            );
        }
    }
    Ok(())
}
