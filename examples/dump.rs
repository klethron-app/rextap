//! Write one Rex control event per line to stdout.

use std::{
    error::Error,
    io::{self, Write},
};

use rextap::{Subscription, Tap};

const USAGE: &str = "usage: dump [ENDPOINT [SESSION_ID]] or dump --session SESSION_ID";

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args_os().skip(1);
    let first = args.next();
    let (endpoint, session_id) = if first.as_deref() == Some(std::ffi::OsStr::new("--session")) {
        (None, Some(args.next().ok_or(USAGE)?))
    } else {
        (first, args.next())
    };
    if args.next().is_some() {
        return Err(USAGE.into());
    }
    let subscription = match session_id.as_deref() {
        Some(id) => Subscription::Session(id.to_str().ok_or("session ID must be UTF-8")?),
        None => Subscription::All,
    };

    let mut tap = match endpoint {
        Some(path) => Tap::subscribe(path, subscription)?,
        None => Tap::subscribe_local(subscription)?,
    };
    let mut output = io::stdout().lock();
    let mut line = Vec::new();
    while let Some(event) = tap.next_event()? {
        line.clear();
        serde_json::to_writer(&mut line, &event)?;
        line.push(b'\n');
        if let Err(error) = output.write_all(&line).and_then(|()| output.flush()) {
            if error.kind() == io::ErrorKind::BrokenPipe {
                break;
            }
            return Err(error.into());
        }
    }
    Ok(())
}
