#![doc = include_str!("../README.md")]
#![cfg(unix)]

mod wire;

use std::collections::VecDeque;
use std::os::unix::net::UnixStream;
use std::path::Path;

use serde::Serialize;
use tungstenite::Utf8Bytes;

pub use serde_json::Value;
use serde_json::json;
use wire::{Connection, Incoming};

/// An error opening the control socket, reading an event, or sending a request.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Opening the Unix socket failed.
    #[error("opening Rex socket: {0}")]
    Io(#[from] std::io::Error),
    /// The WebSocket transport failed.
    #[error(transparent)]
    WebSocket(#[from] tungstenite::Error),
    /// Rex sent malformed JSON or a message missing required fields.
    #[error("Rex control JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// The peer sent an unexpected Rex control message.
    #[error("{0}")]
    Protocol(&'static str),
    /// The connection closed before a request could complete.
    #[error("Rex connection closed")]
    Closed,
    /// The peer closed the connection with an error.
    #[error("Rex closed the connection ({code}): {reason}")]
    PeerClosed {
        /// WebSocket close code.
        code: u16,
        /// Explanation supplied by the peer.
        reason: String,
    },
    /// More than 8 MiB of events accumulated while waiting for Rex to acknowledge
    /// requests. The connection is closed because some events could not be delivered.
    #[error("Rex event backlog exceeded 8 MiB while waiting for a response")]
    BacklogFull,
    /// The encoded request exceeds the limit advertised by Rex.
    #[error("Rex request is {size} bytes, exceeding the {limit}-byte limit")]
    RequestTooLarge {
        /// Encoded request size in bytes.
        size: usize,
        /// Maximum request size in bytes.
        limit: usize,
    },
    /// The server rejected a request. The connection is still usable.
    #[error("{method}: {code}: {message}")]
    Server {
        /// Rex method that failed.
        method: &'static str,
        /// Machine-readable server error code.
        code: String,
        /// Human-readable server error message.
        message: String,
    },
}

/// A Rex event in wire order, including event kinds introduced by newer servers.
#[derive(Debug)]
pub struct Event {
    /// Server-assigned event sequence number.
    pub seq: u64,
    /// Outer event type, for example `session_event`.
    pub kind: String,
    /// The original event payload, or JSON null when absent.
    pub payload: Value,
}

/// A borrowed view of a `client_perform_requested` event.
#[derive(Clone, Copy, Debug)]
pub struct ActionRequest<'a> {
    /// Pass this ID to [`Tap::reply`] or [`Tap::reply_error`] on the receiving tap.
    pub call_id: &'a str,
    /// Name of the action to perform.
    pub name: &'a str,
    /// Arguments supplied by the caller. Rex may omit them for a no-argument action.
    pub args: Option<&'a Value>,
}

impl Event {
    /// Read this event as an action request. The full payload, including the
    /// requester and optional session and block IDs, is available in [`Self::payload`].
    #[must_use]
    pub fn action(&self) -> Option<ActionRequest<'_>> {
        if self.kind != "client_perform_requested" {
            return None;
        }
        Some(ActionRequest {
            call_id: self.payload.get("call_id")?.as_str()?,
            name: self.payload.get("action")?.as_str()?,
            args: self.payload.get("args"),
        })
    }
}

/// Which changes a [`Tap`] receives from a Rex server.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Subscription<'a> {
    /// Join one session by its full ID and receive its layout, client, and block events.
    Session(&'a str),
    /// Watch session lifecycles and layout changes across the server.
    Sessions,
    /// Watch every session, including block events and server-wide client activity.
    All,
}

/// A blocking stream of events from a Rex server, read on the calling thread.
pub struct Tap {
    connection: Option<Connection>,
    client_id: String,
    next_id: u64,
    events: VecDeque<Utf8Bytes>,
    queued_bytes: usize,
}

impl Tap {
    /// Open a local Rex socket and subscribe to the given session ID.
    /// Events received while attaching are delivered by [`Self::next_event`].
    ///
    /// # Errors
    /// Returns an error if connecting, negotiating, or attaching fails.
    pub fn connect(socket: impl AsRef<Path>, session_id: &str) -> Result<Self, Error> {
        Self::subscribe(socket, Subscription::Session(session_id))
    }

    /// Open a local Unix socket and start receiving the selected events.
    ///
    /// # Errors
    /// Returns an error if connecting, negotiating, or subscribing fails.
    pub fn subscribe(
        socket: impl AsRef<Path>,
        subscription: Subscription<'_>,
    ) -> Result<Self, Error> {
        Self::subscribe_stream(UnixStream::connect(socket)?, subscription)
    }

    /// Subscribe using an already-connected, blocking Unix stream.
    /// A caller running the tap on a worker thread can retain a cloned stream
    /// and call [`UnixStream::shutdown`] on it to interrupt a blocked read.
    ///
    /// # Errors
    /// Returns an error if negotiating the connection or attaching fails.
    pub fn from_stream(stream: UnixStream, session_id: &str) -> Result<Self, Error> {
        Self::subscribe_stream(stream, Subscription::Session(session_id))
    }

    /// Subscribe on an already-connected, blocking Unix stream.
    /// Keep a cloned stream if another thread needs to interrupt a blocked read.
    ///
    /// # Errors
    /// Returns an error if negotiating the connection or subscribing fails.
    pub fn subscribe_stream(
        stream: UnixStream,
        subscription: Subscription<'_>,
    ) -> Result<Self, Error> {
        let (connection, client_id) = Connection::open(stream)?;
        let mut tap = Self {
            connection: Some(connection),
            client_id,
            next_id: 0,
            events: VecDeque::new(),
            queued_bytes: 0,
        };
        match subscription {
            Subscription::Session(session_id) => {
                tap.request("session.attach", json!({ "session_id": session_id }))?;
            }
            Subscription::Sessions => {
                tap.request("session.attach_all", json!({ "event_scope": "session" }))?;
            }
            Subscription::All => {
                tap.request("session.attach_all", json!({ "event_scope": "all" }))?;
            }
        }
        Ok(tap)
    }

    /// The ID other clients can use to target this connection.
    #[must_use]
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// Block for the next event. Returns `None` after a clean WebSocket close.
    ///
    /// # Errors
    /// Reports an unexpected disconnect, malformed message, or transport failure.
    pub fn next_event(&mut self) -> Result<Option<Event>, Error> {
        let text = if let Some(text) = self.events.pop_front() {
            self.queued_bytes -= text.len();
            text
        } else {
            match self.receive()? {
                Some(Incoming::Event(text)) => text,
                None => return Ok(None),
                Some(Incoming::Response { .. }) => {
                    self.connection = None;
                    return Err(Error::Protocol("unsolicited Rex response"));
                }
            }
        };
        wire::decode_event(&text)
            .map(Some)
            .inspect_err(|_| self.connection = None)
    }

    /// Send a normal WebSocket close frame and release the socket.
    ///
    /// # Errors
    /// Returns an error if writing the close frame fails.
    pub fn close(self) -> Result<(), Error> {
        if let Some(connection) = self.connection {
            connection.close()?;
        }
        Ok(())
    }

    /// Replace the action names advertised by this client. Other clients can
    /// discover them with `client.inspect` and invoke them with `client.perform`.
    ///
    /// # Errors
    /// Returns an error if Rex rejects the declaration or communication fails.
    pub fn set_actions(&mut self, names: &[&str]) -> Result<(), Error> {
        let actions: Vec<_> = names.iter().map(|name| json!({"name": name})).collect();
        self.request(
            "client.keymap",
            json!({"server_actions": "none", "actions": actions}),
        )
    }

    /// Answer an action on this connection and wait for Rex to acknowledge it.
    /// Use [`Value::Null`] for an action with no result.
    ///
    /// # Errors
    /// Returns an error if the call expired, Rex rejects the result, or communication fails.
    pub fn reply(&mut self, call_id: &str, result: &Value) -> Result<(), Error> {
        #[derive(Serialize)]
        struct Reply<'a> {
            call_id: &'a str,
            result: &'a Value,
        }
        self.request("client.reply", Reply { call_id, result })
    }

    /// Decline an action with a Rex error code and a message for the caller.
    /// Rex accepts `refused`, `not_supported`, and `internal` for action failures.
    ///
    /// # Errors
    /// Returns an error if the call expired, Rex rejects the reply, or communication fails.
    pub fn reply_error(&mut self, call_id: &str, code: &str, message: &str) -> Result<(), Error> {
        self.request(
            "client.reply",
            json!({"call_id": call_id, "error": {"code": code, "message": message}}),
        )
    }

    fn receive(&mut self) -> Result<Option<Incoming>, Error> {
        let Some(connection) = &mut self.connection else {
            return Ok(None);
        };
        let result = connection.receive();
        if !matches!(result, Ok(Some(_))) {
            self.connection = None;
        }
        result
    }

    fn request(&mut self, method: &'static str, payload: impl Serialize) -> Result<(), Error> {
        #[derive(Serialize)]
        struct Request<'a, P> {
            r#type: &'static str,
            id: &'a str,
            method: &'static str,
            payload: P,
        }
        let connection = self.connection.as_mut().ok_or(Error::Closed)?;
        self.next_id += 1;
        let id = self.next_id.to_string();
        let request = Request {
            r#type: "request",
            id: &id,
            method,
            payload,
        };
        if let Err(error) = connection.send(&request) {
            if !matches!(error, Error::RequestTooLarge { .. }) {
                self.connection = None;
            }
            return Err(error);
        }
        loop {
            match self.receive()?.ok_or(Error::Closed)? {
                Incoming::Event(text) => {
                    if self.queued_bytes + text.len() > 8 * 1024 * 1024 {
                        self.connection = None;
                        self.events.clear();
                        self.queued_bytes = 0;
                        return Err(Error::BacklogFull);
                    }
                    self.queued_bytes += text.len();
                    self.events.push_back(text);
                }
                Incoming::Response {
                    id: response_id,
                    error,
                } => {
                    if id != response_id {
                        self.connection = None;
                        return Err(Error::Protocol(
                            "Rex response ID does not match the outstanding request",
                        ));
                    }
                    return match error {
                        Some(e) => Err(Error::Server {
                            method,
                            code: e.code,
                            message: e.message,
                        }),
                        None => Ok(()),
                    };
                }
            }
        }
    }
}
