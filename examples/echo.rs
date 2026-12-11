//! Advertise an action and return its arguments to the invoking Rex client.

use rextap::{ActionErrorCode, Tap};
use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args_os().skip(1);
    let path = args.next().ok_or("expected a Unix socket path")?;
    let session = args.next().ok_or("expected a full Rex session ID")?;
    let mut tap = Tap::connect(path, session.to_str().ok_or("session ID must be UTF-8")?)?;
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
