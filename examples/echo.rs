//! Advertise an action and return its arguments to the invoking Rex client.

use rextap::{ActionErrorCode, Subscription, Tap};
use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args_os().skip(1);
    let usage = "usage: echo [ENDPOINT] SESSION_ID";
    let first = args.next().ok_or(usage)?;
    let (endpoint, session) = match args.next() {
        Some(session) => (Some(first), session),
        None => (None, first),
    };
    if args.next().is_some() {
        return Err(usage.into());
    }
    let id = session.to_str().ok_or("session ID must be UTF-8")?;
    let mut tap = match endpoint {
        Some(path) => Tap::connect(path, id)?,
        None => Tap::subscribe_local(Subscription::Session(id))?,
    };
    tap.set_actions(&["example.echo"])?;
    println!("{}", tap.client_id());

    while let Some(event) = tap.next_event()? {
        if let Some(action) = event.action() {
            if action.name == "example.echo" {
                tap.reply(action.call_id, &action.args)?;
            } else {
                tap.reply_error(
                    action.call_id,
                    ActionErrorCode::NotSupported,
                    "Unknown action",
                )?;
            }
        }
    }
    Ok(())
}
