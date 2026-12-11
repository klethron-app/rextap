//! Discover the local control endpoint for a running Rex server.

use std::{
    borrow::Cow,
    env,
    path::{Path, PathBuf},
    process::{Command, ExitStatus},
};

use serde::Deserialize;

use crate::transport::endpoint_path;

#[cfg(unix)]
const LOCAL_TRANSPORT: &str = "unix";
#[cfg(windows)]
const LOCAL_TRANSPORT: &str = "named_pipe";

/// Why the local Rex endpoint could not be discovered.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DiscoveryError {
    /// Rex's configured destination requires a host lookup or remote connection.
    #[error("local Rex discovery requires a local socket or named pipe")]
    NonLocalServer,
    /// The operating system could not execute the `rex` command on `PATH`.
    #[error("running rex server status: {0}")]
    Command(#[from] std::io::Error),
    /// The CLI reported a failure, for example when Rex is not running.
    #[error("rex server status failed ({status}): {message}")]
    CommandFailed {
        /// How the CLI process exited.
        status: ExitStatus,
        /// Diagnostic from the CLI's standard error.
        message: String,
    },
    /// The command's output did not match the Rex status JSON format.
    #[error("reading rex server status JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// Rex reported no control listener usable on this machine.
    #[error("Rex reported no local control listener")]
    NoLocalListener,
}

/// Find the Unix socket or Windows named pipe for the local Rex server.
///
/// An explicit local `REX_SERVER` returns its path directly, even if the
/// server is offline. With no override, this runs
/// `rex --autostart=false server status --json` using the executable on `PATH`.
/// It prefers the primary listener, then the first usable local control listener.
///
/// # Errors
/// Returns an error for a remote destination or host label, a failed status
/// command, malformed status JSON, or a status with no usable local endpoint.
pub fn discover_endpoint() -> Result<PathBuf, DiscoveryError> {
    if let Some(target) = env::var_os("REX_SERVER").filter(|target| !target.is_empty()) {
        return local_path(Path::new(&target))
            .map(Cow::into_owned)
            .ok_or(DiscoveryError::NonLocalServer);
    }
    let output = Command::new("rex")
        .args(["--autostart=false", "server", "status", "--json"])
        .env_remove("REX_SERVER")
        .output()?;
    if !output.status.success() {
        return Err(DiscoveryError::CommandFailed {
            status: output.status,
            message: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    status_path(&output.stdout)
}

#[derive(Deserialize)]
struct Status {
    listeners: Option<Vec<Listener>>,
    you: Option<Caller>,
}

#[derive(Deserialize)]
struct Caller {
    transport: Option<String>,
}

#[derive(Deserialize)]
struct Listener {
    endpoint: String,
    addresses: Option<Vec<String>>,
    transport: Option<String>,
    admission: Option<String>,
    #[serde(default)]
    primary: bool,
}

fn local_path(endpoint: &Path) -> Option<Cow<'_, Path>> {
    endpoint_path(endpoint).ok().filter(|path| {
        path.is_absolute()
            && path.file_name().is_some()
            && !path.as_os_str().as_encoded_bytes().contains(&0)
    })
}

impl Listener {
    fn path(&self) -> Option<Cow<'_, Path>> {
        if self.admission.as_deref() == Some("login_server")
            || self
                .transport
                .as_deref()
                .is_some_and(|t| t != LOCAL_TRANSPORT)
        {
            return None;
        }
        let endpoint = local_path(Path::new(&self.endpoint))?;
        self.addresses
            .as_ref()
            .and_then(|addresses| addresses.first())
            .and_then(|address| local_path(Path::new(address)))
            .or(Some(endpoint))
    }
}

fn status_path(output: &[u8]) -> Result<PathBuf, DiscoveryError> {
    let status: Status = serde_json::from_slice(output)?;
    if status
        .you
        .and_then(|caller| caller.transport)
        .is_some_and(|t| t != LOCAL_TRANSPORT)
    {
        return Err(DiscoveryError::NonLocalServer);
    }
    let listeners = status.listeners.unwrap_or_default();
    listeners
        .iter()
        .filter(|listener| listener.primary)
        .chain(listeners.iter().filter(|listener| !listener.primary))
        .find_map(Listener::path)
        .map(Cow::into_owned)
        .ok_or(DiscoveryError::NoLocalListener)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[cfg(unix)]
    const ENDPOINT: &str = "unix:///tmp/rex.sock";
    #[cfg(windows)]
    const ENDPOINT: &str = "npipe:////./pipe/rex";

    #[cfg(unix)]
    const PATH: &str = "/tmp/rex.sock";
    #[cfg(windows)]
    const PATH: &str = r"\\.\pipe\rex";

    #[cfg(unix)]
    const ADDRESS: &str = "/run/spaces $var %20 ü.sock";
    #[cfg(windows)]
    const ADDRESS: &str = r"\\.\pipe\spaces $var %20 ü";

    #[test]
    fn primary_local_control_listener_prefers_its_first_bound_address() {
        let sockets = json!({"listeners": [
            {"endpoint": ENDPOINT, "transport": LOCAL_TRANSPORT},
            {"primary": true, "endpoint": ENDPOINT, "admission": "login_server"},
            {"primary": true, "endpoint": "https://example.test", "addresses": [PATH]},
            {"primary": true, "endpoint": ENDPOINT, "transport": "tcp", "addresses": [PATH]},
            {"primary": true, "endpoint": ENDPOINT, "transport": LOCAL_TRANSPORT, "addresses": [ADDRESS, PATH]}
        ]});
        assert_eq!(
            status_path(&serde_json::to_vec(&sockets).unwrap()).unwrap(),
            Path::new(ADDRESS)
        );
    }

    #[test]
    fn first_local_control_listener_falls_back_to_its_endpoint() {
        for addresses in [json!([]), json!(null)] {
            let status = json!({"listeners": [
                {"primary": true, "endpoint": "login-server:///run/login.sock", "addresses": [ADDRESS]},
                {"endpoint": ENDPOINT, "addresses": addresses},
                {"endpoint": ADDRESS},
            ]});
            assert_eq!(
                status_path(&serde_json::to_vec(&status).unwrap()).unwrap(),
                Path::new(PATH)
            );
        }
    }

    #[test]
    fn remote_and_missing_endpoints_are_rejected() {
        for target in ["https://127.0.0.1:7297", "ssh://example.test", "studio"] {
            assert!(local_path(Path::new(target)).is_none());
        }
        let remote = json!({"you": {"transport":"tcp"}, "listeners":[{"endpoint": ENDPOINT}]});
        assert!(matches!(
            status_path(&serde_json::to_vec(&remote).unwrap()),
            Err(DiscoveryError::NonLocalServer)
        ));
        let no_listener = json!({"endpoint": ENDPOINT});
        assert!(matches!(
            status_path(&serde_json::to_vec(&no_listener).unwrap()),
            Err(DiscoveryError::NoLocalListener)
        ));
        assert!(matches!(
            status_path(b"not status JSON"),
            Err(DiscoveryError::Json(_))
        ));
    }
}
