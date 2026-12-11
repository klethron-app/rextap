# rextap

An unofficial Rust client for subscribing to Rex session events and answering client actions over a Unix socket. One `Tap` owns one blocking connection. The library runs on the calling thread and requires Rust 1.100.1 or later.

```rust,no_run
use rextap::Tap;

fn watch(socket: &std::path::Path, session_id: &str) -> Result<(), rextap::Error> {
    let mut tap = Tap::connect(socket, session_id)?;
    while let Some(event) = tap.next_event()? {
        println!("{} {} {}", event.seq, event.kind, event.payload);
    }
    Ok(())
}
```

Supply the socket path and a full session ID. To list IDs on that server, run `rex -S "unix://$REX_SOCKET" ls -q --short=false`, with `REX_SOCKET` set to the absolute socket path.

## Answer an action

The echo example advertises `example.echo`, prints its client ID, and returns each caller's arguments as its result.

```sh
cargo run --example echo -- "$REX_SOCKET" "$SESSION_ID"
```

From another shell, substitute the printed ID for `client:…` and use the same socket.

```sh
rex -S "unix://$REX_SOCKET" api call client.perform \
    '{"client_id":"client:…","action":"example.echo","args":{"value":42}}'
```

Use `Tap::set_actions` to replace the advertised names. When `event.action()` yields a request, call `reply` or `reply_error` on the tap that received it. Both wait for Rex to acknowledge the reply. A caller can include a session or block ID with an action request. Those IDs and the requester are available in `event.payload`. [Rex control API](https://www.superlogical.com/rex/docs/reference/api)

## Blocking behavior

Ordinary session events retain their Rex envelope. For a `session_event`, the inner event is in `event.payload["event"]`. Events received while attaching, advertising actions, or acknowledging a reply are queued in arrival order. If the queue would exceed 8 MiB of wire data, the operation returns `Error::BacklogFull` and closes the connection.

A clean peer close ends the event loop with `Ok(None)`. To disconnect explicitly, call `Tap::close`. For a cancellable worker thread, open a blocking `UnixStream`, keep a `try_clone()` handle, and pass the stream to `Tap::from_stream`. Calling `shutdown(Shutdown::Both)` on the retained handle interrupts the worker's socket I/O.
