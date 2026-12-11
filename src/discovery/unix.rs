use std::{
    env, fs, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use super::{DiscoveryError, cli_endpoint, configured_path};

#[cfg(target_os = "macos")]
const APP_SERVER: &str = "Library/Application Support/com.superlogical.rex/RexServer/Versions/Current/Rex Server.app/Contents/MacOS/rex";

pub(super) fn discover() -> Result<PathBuf, DiscoveryError> {
    let home = env::home_dir().filter(|p| p.is_absolute());
    if let Some(home) = &home {
        if let Some(path) = cli_endpoint(&home.join(".local/bin/rex"))? {
            return Ok(path);
        }
        #[cfg(target_os = "macos")]
        if let Some(path) = cli_endpoint(&home.join(APP_SERVER))? {
            return Ok(path);
        }
    }

    let runtime = if let Some(dir) = configured_path("REX_RUNTIME_DIR") {
        std::path::absolute(dir).map_err(DiscoveryError::Platform)?
    } else if let Some(dir) = configured_path("XDG_RUNTIME_DIR").filter(|p| private_runtime_dir(p))
    {
        dir.join("rex")
    } else {
        default_runtime(home.as_deref())?
    };
    Ok(runtime.join("server.sock"))
}

fn private_runtime_dir(dir: &Path) -> bool {
    dir.is_absolute()
        && fs::metadata(dir).is_ok_and(|m| {
            m.is_dir() && m.uid() == rustix::process::getuid().as_raw() && m.mode() & 0o777 == 0o700
        })
}

fn home_directory(home: Option<&Path>) -> Result<&Path, DiscoveryError> {
    home.ok_or_else(|| {
        DiscoveryError::Platform(io::Error::new(io::ErrorKind::NotFound, "no home directory"))
    })
}

#[cfg(target_os = "macos")]
fn default_runtime(home: Option<&Path>) -> Result<PathBuf, DiscoveryError> {
    Ok(home_directory(home)?.join("Library/Application Support/rex"))
}

#[cfg(not(target_os = "macos"))]
fn default_runtime(home: Option<&Path>) -> Result<PathBuf, DiscoveryError> {
    let uid = rustix::process::getuid().as_raw();
    let run_user = PathBuf::from(format!("/run/user/{uid}"));
    if private_runtime_dir(&run_user) {
        return Ok(run_user.join("rex"));
    }
    let state = match configured_path("XDG_STATE_HOME").filter(|p| p.is_absolute()) {
        Some(dir) => dir,
        None => home_directory(home)?.join(".local/state"),
    };
    Ok(state.join("rex/run"))
}
