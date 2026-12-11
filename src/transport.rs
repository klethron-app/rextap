use std::{borrow::Cow, io, path::Path};

/// The connected, blocking handle accepted by [`crate::Tap::from_stream`].
#[cfg(unix)]
pub type LocalStream = std::os::unix::net::UnixStream;

/// An open, synchronous, read/write handle to a Rex named pipe.
#[cfg(windows)]
pub type LocalStream = std::fs::File;

#[cfg(unix)]
pub(crate) fn endpoint_path(path: &Path) -> io::Result<Cow<'_, Path>> {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    let Some(bytes) = path.as_os_str().as_bytes().strip_prefix(b"unix://") else {
        return Ok(Cow::Borrowed(path));
    };
    let path = Path::new(OsStr::from_bytes(bytes));
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected an absolute unix:// socket path",
        ));
    }
    Ok(Cow::Borrowed(path))
}

#[cfg(unix)]
pub(crate) fn connect(path: &Path) -> io::Result<LocalStream> {
    LocalStream::connect(endpoint_path(path)?)
}

#[cfg(windows)]
pub(crate) fn is_pipe_path(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    let prefix = br"\\.\pipe\";
    let Some((head, name)) = bytes.split_at_checked(prefix.len()) else {
        return false;
    };
    head.eq_ignore_ascii_case(prefix)
        && !name.contains(&0)
        && !name.contains(&b'/')
        && name
            .split(|&b| b == b'\\')
            .all(|part| !matches!(part, b"" | b"." | b".."))
}

#[cfg(windows)]
pub(crate) fn endpoint_path(path: &Path) -> io::Result<Cow<'_, Path>> {
    use std::path::PathBuf;

    let path = match path
        .to_str()
        .and_then(|s| s.strip_prefix("npipe:////./pipe/"))
    {
        Some(name) => Cow::Owned(PathBuf::from(format!(
            r"\\.\pipe\{}",
            name.replace('/', r"\")
        ))),
        None => Cow::Borrowed(path),
    };
    if !is_pipe_path(&path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            r"expected a local Rex named pipe such as \\.\pipe\rex-<SID>",
        ));
    }
    Ok(path)
}

#[cfg(windows)]
pub(crate) fn connect(path: &Path) -> io::Result<LocalStream> {
    use miow::pipe::NamedPipe;
    use std::{
        os::windows::fs::OpenOptionsExt,
        time::{Duration, Instant},
    };
    use windows_sys::Win32::{
        Foundation::ERROR_PIPE_BUSY, Storage::FileSystem::SECURITY_IDENTIFICATION,
    };

    let path = endpoint_path(path)?;
    let mut options = LocalStream::options();
    options
        .read(true)
        .write(true)
        .security_qos_flags(SECURITY_IDENTIFICATION);

    // Another client can take the available instance between waiting and opening it.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match options.open(&path) {
            Err(e) if e.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_PIPE_BUSY) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.as_millis() == 0 {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                NamedPipe::wait(path.as_os_str(), Some(remaining))?;
            }
            result => return result,
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn only_local_named_pipes_can_receive_a_handshake() {
        for invalid in [
            r"C:\file",
            r"\\remote\pipe\rex",
            r"\\.\pipe\",
            r"\\.\pipe\..\disk",
            "npipe:////./pipe/../disk",
        ] {
            assert_eq!(
                endpoint_path(Path::new(invalid)).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        let pipe = Path::new(r"\\.\pipe\rex-é");
        assert_eq!(&*endpoint_path(pipe).unwrap(), pipe);
        assert_eq!(
            &*endpoint_path(Path::new("npipe:////./pipe/rex-é")).unwrap(),
            pipe
        );
    }
}
