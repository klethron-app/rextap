//! Exercise the public client against a local Rex control peer.

use std::{
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};

#[cfg(windows)]
use miow::pipe::{NamedPipe as PeerStream, NamedPipeBuilder};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream as PeerStream};

use rextap::{Error, EventView, SessionEvent, Tap};
use serde_json::{Value, json};
use tungstenite::{
    Message, WebSocket,
    handshake::server::{Request, Response},
    http::header::SEC_WEBSOCKET_PROTOCOL,
};

const MESSAGE_LIMIT: usize = 1 << 20;

struct Peer(WebSocket<PeerStream>);

impl Peer {
    fn accept(stream: PeerStream) -> Self {
        let ws = tungstenite::accept_hdr(stream, |req: &Request, mut res: Response| {
            assert_eq!(req.uri().path(), "/api/control");
            assert_eq!(req.headers()[SEC_WEBSOCKET_PROTOCOL], "rex.control.v1");
            res.headers_mut()
                .insert(SEC_WEBSOCKET_PROTOCOL, "rex.control.v1".parse().unwrap());
            Ok(res)
        })
        .unwrap();
        let mut peer = Peer(ws);
        let hello = peer.read();
        assert_eq!(hello["type"], "hello");
        peer.send(&json!({
            "type":"welcome", "protocol":"rex.control.v1", "api_revision":hello["api_revision"],
            "client":{"id":"client:tap", "reconnect_token":"test-token", "resumed":false},
            "limits":{"max_message_bytes":MESSAGE_LIMIT}, "features":[]
        }));
        peer
    }

    fn read(&mut self) -> Value {
        let frame = self.0.read().unwrap();
        serde_json::from_str(frame.to_text().unwrap()).unwrap()
    }

    fn send(&mut self, message: &Value) {
        self.0.send(Message::text(message.to_string())).unwrap();
    }

    fn request(&mut self, method: &str) -> Value {
        let request = self.read();
        assert_eq!(request["type"], "request");
        assert_eq!(request["method"], method);
        assert!(request["id"].is_string());
        request
    }

    fn ack(&mut self, request: &Value, seq: u64) {
        self.send(&json!({"type":"response", "id":request["id"], "seq":seq, "payload":{}}));
    }

    fn event(&mut self, seq: u64, kind: &str, payload: &Value) {
        self.send(&json!({"type":"event", "seq":seq, "payload":{"type":kind, "payload":payload}}));
    }
}

#[cfg(unix)]
fn listen(id: usize) -> (PathBuf, impl FnOnce() -> PeerStream) {
    use std::time::Duration;

    let path = std::env::temp_dir().join(format!("rextap-{}-{id}.sock", std::process::id()));
    let listener = UnixListener::bind(&path).unwrap();
    let socket_path = path.clone();
    (path, move || {
        let (stream, _) = listener.accept().unwrap();
        std::fs::remove_file(socket_path).unwrap();
        let timeout = Some(Duration::from_secs(5));
        stream.set_read_timeout(timeout).unwrap();
        stream.set_write_timeout(timeout).unwrap();
        stream
    })
}

#[cfg(windows)]
fn listen(id: usize) -> (PathBuf, impl FnOnce() -> PeerStream) {
    let path = PathBuf::from(format!(r"\\.\pipe\rextap-{}-{id}", std::process::id()));
    let pipe = NamedPipeBuilder::new(&path)
        .accept_remote(false)
        .create()
        .unwrap();
    (path, move || {
        pipe.connect().unwrap();
        pipe
    })
}

fn with_peer(server: impl FnOnce(&mut Peer) + Send + 'static, client: impl FnOnce(&Path)) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let (path, accept) = listen(NEXT.fetch_add(1, Ordering::Relaxed));
    let worker = thread::spawn(move || {
        let stream = accept();
        server(&mut Peer::accept(stream));
    });
    client(&path);
    worker.join().unwrap();
}

#[test]
fn interleaved_events_and_action_replies_share_one_connection() {
    with_peer(
        |peer| {
            let attach = peer.request("session.attach");
            assert_eq!(attach["payload"]["session_id"], "session:test");
            peer.event(
                1,
                "session_event",
                &json!({"session_id":"session:test", "event":{"type":"window_label_changed","payload":{"window_id":"w1","label":"build"}}}),
            );
            peer.ack(&attach, 1);

            let keymap = peer.request("client.keymap");
            assert_eq!(
                keymap["payload"],
                json!({"server_actions":"none","actions":[{"name":"probe.echo"},{"name":"probe.open"}]})
            );
            peer.event(
                2,
                "client_perform_requested",
                &json!({"call_id":"c1", "action":"probe.echo", "args":{"value":42}}),
            );
            peer.ack(&keymap, 2);

            let reply = peer.request("client.reply");
            assert_eq!(reply["payload"], json!({"call_id":"c1","result":null}));
            peer.0
                .send(Message::Ping(b"alive".as_slice().into()))
                .unwrap();
            assert_eq!(
                peer.0.read().unwrap(),
                Message::Pong(b"alive".as_slice().into())
            );
            peer.event(3, "new_server_event", &json!({"future_field":true}));
            peer.ack(&reply, 3);

            peer.0.close(None).unwrap();
            assert!(matches!(peer.0.read().unwrap(), Message::Close(_)));
        },
        |path| {
            let mut tap = Tap::connect(path, "session:test").unwrap();
            assert_eq!(tap.client_id(), "client:tap");
            tap.set_actions(&["probe.echo", "probe.open"]).unwrap();
            let event = tap.next_event().unwrap().unwrap();
            assert_eq!(event.seq, 1);
            assert_eq!(event.kind, "session_event");
            assert_eq!(event.payload["event"]["type"], "window_label_changed");
            assert!(matches!(
                event.view(),
                Ok(EventView::Session {
                    session_id: "session:test",
                    event: SessionEvent::WindowLabelChanged {
                        window_id: "w1",
                        label: "build"
                    }
                })
            ));
            assert!(event.action().is_none());

            let event = tap.next_event().unwrap().unwrap();
            let action = event.action().unwrap();
            assert_eq!(event.seq, 2);
            assert_eq!(action.name, "probe.echo");
            assert_eq!(event.payload["args"]["value"], 42);
            tap.reply(action.call_id, &Value::Null).unwrap();

            let event = tap.next_event().unwrap().unwrap();
            assert_eq!(event.seq, 3);
            assert_eq!(event.kind, "new_server_event");
            assert_eq!(event.payload, json!({"future_field":true}));
            assert!(tap.next_event().unwrap().is_none());
            assert!(tap.next_event().unwrap().is_none());
        },
    );
}

#[test]
fn reports_rejected_replies_and_keeps_delivering_events() {
    with_peer(
        |peer| {
            let attach = peer.request("session.attach");
            peer.ack(&attach, 0);
            peer.event(
                1,
                "client_perform_requested",
                &json!({"action":"probe.echo","call_id":"expired"}),
            );

            let reply = peer.request("client.reply");
            assert_eq!(
                reply["payload"],
                json!({"call_id":"expired","error":{"code":"refused","message":"disabled"}})
            );
            peer.event(2, "next_event", &json!({}));
            peer.send(&json!({
                "type":"response", "id":reply["id"], "seq":2,
                "error":{"code":"not_found", "message":"action already expired", "status":404}
            }));
        },
        |path| {
            let mut tap = Tap::connect(path, "session:test").unwrap();
            let event = tap.next_event().unwrap().unwrap();
            let call_id = event.action().unwrap().call_id;
            let error = tap.reply_error(call_id, "refused", "disabled").unwrap_err();
            assert!(
                matches!(error, Error::Server { method: "client.reply", code, message }
                if code == "not_found" && message == "action already expired")
            );
            assert_eq!(tap.next_event().unwrap().unwrap().kind, "next_event");
        },
    );
}

#[test]
fn an_oversized_reply_can_be_retried_on_the_same_call() {
    with_peer(
        |peer| {
            let attach = peer.request("session.attach");
            peer.ack(&attach, 0);
            peer.event(
                1,
                "client_perform_requested",
                &json!({"action":"probe.echo","call_id":"c1"}),
            );

            let reply = peer.request("client.reply");
            assert_eq!(reply["payload"], json!({"call_id":"c1","result":"short"}));
            peer.ack(&reply, 1);
        },
        |path| {
            let mut tap = Tap::connect(path, "session:test").unwrap();
            let event = tap.next_event().unwrap().unwrap();
            let call_id = event.action().unwrap().call_id;
            let large_result = Value::String("x".repeat(MESSAGE_LIMIT));
            assert!(
                matches!(tap.reply(call_id, &large_result), Err(Error::RequestTooLarge {
                size, limit: MESSAGE_LIMIT
            }) if size > MESSAGE_LIMIT)
            );
            tap.reply(call_id, &json!("short")).unwrap();
        },
    );
}

#[test]
fn attach_fails_when_events_exceed_the_backlog_budget() {
    with_peer(
        |peer| {
            peer.request("session.attach");
            let payload = json!({"data":"x".repeat(1_000_000)});
            for seq in 1..=9 {
                peer.event(seq, "block_event", &payload);
            }
            // The connection must end before a response to session.attach arrives.
            let ended = peer.0.read();
            assert!(
                matches!(
                    &ended,
                    Ok(Message::Close(_))
                        | Err(tungstenite::Error::Protocol(
                            tungstenite::error::ProtocolError::ResetWithoutClosingHandshake
                        ))
                ) || matches!(&ended, Err(tungstenite::Error::Io(e))
                        if e.kind() == std::io::ErrorKind::BrokenPipe),
                "expected the peer to disconnect, got {ended:?}"
            );
        },
        |path| {
            assert!(matches!(
                Tap::connect(path, "session:test"),
                Err(Error::BacklogFull)
            ));
        },
    );
}

#[test]
fn closing_the_tap_sends_a_websocket_close() {
    with_peer(
        |peer| {
            let attach = peer.request("session.attach");
            peer.ack(&attach, 0);
            assert!(matches!(peer.0.read().unwrap(), Message::Close(_)));
            // A client that has already dropped the socket may no longer be listening.
            let _ = peer.0.flush();
        },
        |path| Tap::connect(path, "session:test").unwrap().close().unwrap(),
    );
}

#[test]
fn server_wide_subscriptions_deliver_events_received_during_attach() {
    use rextap::Subscription;

    for (scope, subscription) in [
        ("session", Subscription::Sessions),
        ("all", Subscription::All),
    ] {
        with_peer(
            move |peer| {
                let attach = peer.request("session.attach_all");
                assert_eq!(attach["payload"], json!({ "event_scope": scope }));
                peer.event(
                    1,
                    "session_created",
                    &json!({"session":{"session_id":"s","label":"work"}}),
                );
                peer.ack(&attach, 1);
            },
            |path| {
                let mut tap = Tap::subscribe(path, subscription).unwrap();
                assert_eq!(tap.next_event().unwrap().unwrap().kind, "session_created");
            },
        );
    }
}

#[test]
fn a_result_that_cannot_encode_can_be_answered_on_the_same_connection() {
    use rextap::ActionErrorCode;
    use std::collections::BTreeMap;

    #[derive(serde::Serialize)]
    struct Output {
        value: u8,
    }

    with_peer(
        |peer| {
            let attach = peer.request("session.attach");
            peer.ack(&attach, 0);
            for (seq, call_id, expected) in [
                (1, "c1", json!({"call_id":"c1","result":{"value":42}})),
                (
                    2,
                    "c2",
                    json!({"call_id":"c2","error":{"code":"internal","message":"failed"}}),
                ),
            ] {
                peer.event(
                    seq,
                    "client_perform_requested",
                    &json!({"call_id":call_id,"action":"probe.echo"}),
                );
                let reply = peer.request("client.reply");
                assert_eq!(reply["payload"], expected);
                peer.ack(&reply, seq);
            }
            let clear = peer.request("client.keymap");
            assert_eq!(
                clear["payload"],
                json!({"server_actions":"none","actions":[]})
            );
            peer.ack(&clear, 2);
        },
        |path| {
            let mut tap = Tap::connect(path, "session:test").unwrap();
            let event = tap.next_event().unwrap().unwrap();
            let call_id = event.action().unwrap().call_id;
            let invalid = BTreeMap::from([((1, 2), 3)]);
            assert!(matches!(tap.reply(call_id, &invalid), Err(Error::Json(_))));
            tap.reply(call_id, &Output { value: 42 }).unwrap();

            let event = tap.next_event().unwrap().unwrap();
            tap.reply_error(
                event.action().unwrap().call_id,
                ActionErrorCode::Internal,
                "failed",
            )
            .unwrap();
            tap.set_actions(&[]).unwrap();
        },
    );
}

#[cfg(windows)]
#[test]
fn a_busy_named_pipe_accepts_a_waiting_uri_subscriber() {
    use std::{fs::OpenOptions, sync::mpsc, time::Duration};

    let name = format!("rextap-busy-{}", std::process::id());
    let path = format!(r"\\.\pipe\{name}");
    let pipe = NamedPipeBuilder::new(&path)
        .accept_remote(false)
        .max_instances(1)
        .create()
        .unwrap();
    let occupant = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    pipe.connect().unwrap();

    let (start_tx, start_rx) = mpsc::channel();
    let subscriber = thread::spawn(move || {
        start_tx.send(()).unwrap();
        Tap::subscribe(
            format!("npipe:////./pipe/{name}"),
            rextap::Subscription::All,
        )
    });
    start_rx.recv().unwrap();
    thread::sleep(Duration::from_millis(100));
    assert!(
        !subscriber.is_finished(),
        "tap gave up while the only pipe instance was busy"
    );

    drop(occupant);
    pipe.disconnect().unwrap();
    pipe.connect().unwrap();
    let mut peer = Peer::accept(pipe);
    let attach = peer.request("session.attach_all");
    peer.ack(&attach, 0);
    let tap = subscriber.join().unwrap().unwrap();
    assert_eq!(tap.client_id(), "client:tap");
}
