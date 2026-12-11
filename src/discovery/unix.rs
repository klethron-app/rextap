use std::{
    env, io,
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

    let runtime = match configured_path("REX_RUNTIME_DIR") {
        Some(dir) => std::path::absolute(dir).map_err(DiscoveryError::Platform)?,
        None => default_runtime(home.as_deref())?,
    };
    Ok(runtime.join("server.sock"))
}

fn home_directory(home: Option<&Path>) -> Result<&Path, DiscoveryError> {
    home.ok_or_else(|| {
        DiscoveryError::Platform(io::Error::new(io::ErrorKind::NotFound, "no home directory"))
    })
}

#[cfg(target_os = "macos")]
fn default_runtime(home: Option<&Path>) -> Result<PathBuf, DiscoveryError> {
    if let Some(xdg) = configured_path("XDG_RUNTIME_DIR") {
        return std::path::absolute(xdg.join("rex")).map_err(DiscoveryError::Platform);
    }
    Ok(home_directory(home)?.join("Library/Application Support/rex"))
}

#[cfg(not(target_os = "macos"))]
fn default_runtime(home: Option<&Path>) -> Result<PathBuf, DiscoveryError> {
    use std::{fs, os::unix::fs::MetadataExt};

    let uid = rustix::process::getuid().as_raw();
    let private_runtime_dir = |dir: &Path| {
        dir.is_absolute()
            && fs::metadata(dir)
                .is_ok_and(|m| m.is_dir() && m.uid() == uid && m.mode() & 0o777 == 0o700)
    };
    if let Some(dir) = configured_path("XDG_RUNTIME_DIR").filter(|p| private_runtime_dir(p)) {
        return Ok(dir.join("rex"));
    }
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
