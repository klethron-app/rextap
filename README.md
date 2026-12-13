# rextap

[![crates.io](https://img.shields.io/crates/v/rextap.svg)](https://crates.io/crates/rextap)
[![docs.rs](https://docs.rs/rextap/badge.svg)](https://docs.rs/rextap)

An unofficial Rust client for watching a local Rex server and answering client actions. It uses a blocking Unix socket or Windows named pipe and requires Rust 1.100.1 or later.

Add rextap to your project with `cargo add rextap`. The [API documentation](https://docs.rs/rextap) covers the client, event types, and subscriptions.

A Rex **session** holds a workspace. Its **windows** arrange **blocks**, such as terminals running a shell. Each block has a **creator** that defines what it does and which events it emits. A **client** is a program connected to the server. Your program becomes a client when it opens a `Tap`.

## See the events

Start a local Rex server, then run the dump example from the [rextap repository](https://github.com/klethron-app/rextap). It prints one JSON object per line, including each event’s sequence number, type, and payload.

```sh
cargo run --quiet --example dump
```

To watch one session, find its full ID with `rex ls -q --short=false`, then run `cargo run --quiet --example dump -- --session SESSION_ID`.

Both examples use `discover_endpoint()` when you omit the endpoint. Set `REX_SERVER` to a local socket or pipe to choose it directly. Otherwise rextap asks Rex for its primary local listener with `rex --autostart=false server status --json`. It looks for the CLI on `PATH`, in `REX_BIN_DIR`, then in `~/.local/bin` on Unix. On macOS it also checks the current server installed by Rex.app.

If the CLI is missing, rextap uses the personal server’s expected endpoint. On Unix, `REX_RUNTIME_DIR` takes precedence and names the directory containing `server.sock`.

| Platform | Personal endpoint without the CLI |
| --- | --- |
| macOS | `~/Library/Application Support/rex/server.sock`, or `$XDG_RUNTIME_DIR/rex/server.sock` when `XDG_RUNTIME_DIR` is set. |
| Linux and other Unix | `$XDG_RUNTIME_DIR/rex/server.sock` or `/run/user/<uid>/rex/server.sock`. Without a usable runtime directory, Rex uses `$XDG_STATE_HOME/rex/run/server.sock` or `~/.local/state/rex/run/server.sock`. |
| Windows | `\\.\pipe\rex-<SID>`, using the Windows account’s security identifier. A custom `REX_RUNTIME_DIR` adds a directory-specific suffix. |

You can also pass a native path or the local endpoint URI printed by `rex server status` directly.

```sh
cargo run --quiet --example dump -- /run/user/1000/rex/server.sock
```

On Windows the default pipe name includes the account’s security identifier. In PowerShell, for a server using the default runtime directory:

```powershell
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
cargo run --quiet --example dump -- "\\.\pipe\rex-$sid"
```

## Handle a typed event

This watcher prints the terminal and exit code whenever a terminal’s main program exits.

```rust,no_run
use std::error::Error;
use rextap::{Subscription, Tap, TerminalEvent};

fn watch() -> Result<(), Box<dyn Error>> {
    let mut tap = Tap::subscribe_local(Subscription::All)?;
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
| `Subscription::Session(id)` | Join one session and follow its windows, blocks, and attached clients. `Tap::connect(endpoint, id)` is a shortcut. |
| `Subscription::Sessions` | Follow session lifecycles and layout changes across the server. |
| `Subscription::All` | Also receive block reports and server-wide client activity. |

For a general event handler, match `event.view()?` against `EventView`. A `SessionEvent` describes what changed inside a session. Its `Block` variant carries a `BlockEvent`, whose `view()` interprets reports from the terminal, audio, onboarding, and tunnel creators. Typed views borrow from the event. Unknown event names retain their raw payloads.

## Answer an action

An **action** is a named operation your client offers to other clients. Advertise its name with `Tap::set_actions`. When `event.action()` yields a request, read its arguments with `args_as` and answer on the same tap with `reply` or `reply_error`.

The echo example advertises `example.echo`, prints its client ID, and returns each caller’s arguments. Start it in one shell, then substitute its printed ID for `$CLIENT_ID` in another.

```sh
cargo run --example echo -- "$SESSION_ID"
```

```sh
rex api call client.perform \
    "{\"client_id\":\"$CLIENT_ID\",\"action\":\"example.echo\",\"args\":{\"value\":42}}"
```

## Connection lifetime

`next_event` blocks until an event arrives or the peer closes. Events received while subscribing or waiting for a reply stay in delivery order. If they exceed 8 MiB of queued wire data, the call returns `Error::BacklogFull` and closes the connection.

A clean close yields `Ok(None)`. Call `Tap::close` to disconnect explicitly. On Unix, to interrupt a blocked worker, pass a blocking `UnixStream` to `Tap::subscribe_stream`, keep a clone, and call `shutdown(Shutdown::Both)` on it from another thread.

On Windows, `Tap::subscribe_stream` also accepts an already-open, synchronous read/write pipe handle as a `std::fs::File`.

Run `cargo doc --open` to browse the Rust API. Rex also maintains an [event catalog](https://www.superlogical.com/rex/docs/reference/events) and a [control API reference](https://www.superlogical.com/rex/docs/reference/api).

## License

You may use rextap under either the [MIT License](https://github.com/klethron-app/rextap/blob/main/LICENSE-MIT) or the [Apache License 2.0](https://github.com/klethron-app/rextap/blob/main/LICENSE-APACHE).
