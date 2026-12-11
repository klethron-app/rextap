//! Rex's per-account pipe name when the CLI is unavailable.

use std::{
    fmt::Write,
    io,
    path::{Component, Path, PathBuf},
};

use sha2::{Digest, Sha256};
use windows_permissions::{utilities::current_process_sid, wrappers::ConvertSidToStringSid};

use super::{DiscoveryError, configured_path};

pub(super) fn fallback_endpoint() -> Result<PathBuf, DiscoveryError> {
    let sid = current_process_sid()
        .and_then(|sid| ConvertSidToStringSid(&sid))
        .map_err(DiscoveryError::Platform)?;
    let mut pipe = format!(r"\\.\pipe\rex-{}", sid.display());
    if let Some(runtime) = configured_path("REX_RUNTIME_DIR") {
        let suffix = runtime_suffix(&runtime).map_err(DiscoveryError::Platform)?;
        let _ = write!(pipe, "-{suffix:08x}");
    }
    Ok(PathBuf::from(pipe))
}

// Rex revision 41 hashes the UTF-8 bytes of Go's filepath.Clean(runtimeRoot).
// Keep the drive letter's case and normalize lexically without resolving links.
fn runtime_suffix(path: &Path) -> io::Result<u32> {
    let text = path
        .to_str()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "REX_RUNTIME_DIR contains invalid Unicode",
            )
        })?
        .replace('/', r"\");
    let prefix_len = match Path::new(&text).components().next() {
        Some(Component::Prefix(prefix)) => prefix.as_os_str().len(),
        _ => 0,
    };
    let (volume, tail) = text.split_at(prefix_len);
    let rooted = tail.starts_with('\\');
    let mut parts = Vec::new();
    for part in tail.split('\\') {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|last| *last != "..") => {
                parts.pop();
            }
            ".." if rooted => {}
            part => parts.push(part),
        }
    }
    let mut cleaned = volume.to_owned();
    if rooted {
        cleaned.push('\\');
    } else if parts.is_empty() && !volume.starts_with(r"\\") {
        cleaned.push('.');
    }
    cleaned.push_str(&parts.join(r"\"));
    let digest = Sha256::digest(cleaned.as_bytes());
    Ok(u32::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3],
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rex_pipe_suffix_preserves_case_and_cleans_runtime_paths() {
        // Captured from Rex 1.0.2-snapshot.3133 on a Windows runner.
        let runtime = r"C:\Users\RUNNER~1\AppData\Local\Temp\rextap-live-to27vxm0\runtime";
        let alternate =
            r"C:/Users/RUNNER~1/AppData/Local/Temp/./rextap-live-to27vxm0/tmp/../runtime/";
        assert_eq!(runtime_suffix(Path::new(runtime)).unwrap(), 0xeba2_73c1);
        assert_eq!(runtime_suffix(Path::new(alternate)).unwrap(), 0xeba2_73c1);
        assert_eq!(
            runtime_suffix(Path::new(&runtime.to_lowercase())).unwrap(),
            0x984c_ce4f
        );
    }
}
