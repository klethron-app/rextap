# rextap

An unofficial Rust client for watching a local Rex server and answering client actions. It uses a blocking Unix socket and requires Rust 1.100.1 or later.

A Rex **session** holds a workspace. Its **windows** arrange **blocks**, such as terminals running a shell. Each block has a **creator** that defines what it does and which events it emits. A **client** is a program connected to the server. Your program becomes a client when it opens a `Tap`.

## See the events

Run `rex server status` and set `REX_SOCKET` to the path after `unix://` in the local endpoint. The dump example prints one JSON object per line, including each event’s sequence number, type, and payload.

```sh
cargo run --quiet --example dump -- "$REX_SOCKET"
```

To watch one session, list its full ID with `rex -S "unix://$REX_SOCKET" ls -q --short=false`, then pass that ID as the second argument.

```sh
cargo run --quiet --example dump -- "$REX_SOCKET" "$SESSION_ID"
```

## Handle a typed event

This watcher prints the terminal and exit code whenever a terminal’s main program exits.

```rust,no_run
use std::{error::Error, path::Path};
use rextap::{Subscription, Tap, TerminalEvent};

fn watch(socket: &Path) -> Result<(), Box<dyn Error>> {
    let mut tap = Tap::subscribe(socket, Subscription::All)?;
    while let Some(event) = tap.next_event()? {
        if let Some(report) = event.terminal()?
            && let TerminalEvent::ChildExited { exit_code, .. } = report.event
        {
            println!("{} in {} exited with {exit_code}", report.block_id, report.session_id);
        }
    }
    Ok(())
}
```

Choose the subscription to match the job.

| Subscription | What it receives |
| --- | --- |
| `Subscription::Session(id)` | Join one session and follow its windows, blocks, and attached clients. `Tap::connect(socket, id)` is a shortcut. |
| `Subscription::Sessions` | Follow session lifecycles and layout changes across the server. |
| `Subscription::All` | Also receive block reports and server-wide client activity. |

For a general event handler, match `event.view()?` against `EventView`. A `SessionEvent` describes what changed inside a session. Its `Block` variant carries a `BlockEvent`, whose `view()` interprets reports from the terminal, audio, onboarding, and tunnel creators. Typed views borrow from the event. Unknown event names retain their raw payloads.

## Answer an action

An **action** is a named operation your client offers to other clients. Advertise its name with `Tap::set_actions`. When `event.action()` yields a request, read its arguments with `args_as` and answer on the same tap with `reply` or `reply_error`.

The echo example advertises `example.echo`, prints its client ID, and returns each caller’s arguments. Start it in one shell, then substitute its printed ID for `$CLIENT_ID` in another.

```sh
cargo run --example echo -- "$REX_SOCKET" "$SESSION_ID"
```

```sh
rex -S "unix://$REX_SOCKET" api call client.perform \
    "{\"client_id\":\"$CLIENT_ID\",\"action\":\"example.echo\",\"args\":{\"value\":42}}"
```

## Connection lifetime

`next_event` blocks until an event arrives or the peer closes. Events received while subscribing or waiting for a reply stay in delivery order. If they exceed 8 MiB of queued wire data, the call returns `Error::BacklogFull` and closes the connection.

A clean close yields `Ok(None)`. Call `Tap::close` to disconnect explicitly. To interrupt a blocked worker, pass a blocking `UnixStream` to `Tap::subscribe_stream`, keep a clone, and call `shutdown(Shutdown::Both)` on it from another thread.

Run `cargo doc --open` to browse the Rust API. Rex also maintains an [event catalog](https://www.superlogical.com/rex/docs/reference/events) and a [control API reference](https://www.superlogical.com/rex/docs/reference/api).
