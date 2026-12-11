//! A blocking client for Rex session events and action replies over Unix sockets.
#![cfg(unix)]

mod wire;

use std::collections::VecDeque;
use std::path::Path;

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

/// A single blocking control connection attached to one session.
pub struct Tap {
    connection: Option<Connection>,
    client_id: String,
    next_id: u64,
    events: VecDeque<Event>,
}

impl Tap {
    /// Open a local Rex socket and subscribe to the given session ID.
    /// Events received while attaching are delivered by [`Self::next_event`].
    ///
    /// # Errors
    /// Returns an error if connecting, negotiating, or attaching fails.
    pub fn connect(socket: impl AsRef<Path>, session_id: &str) -> Result<Self, Error> {
        let (connection, client_id) = Connection::open(socket.as_ref())?;
        let mut tap = Self {
            connection: Some(connection),
            client_id,
            next_id: 0,
            events: VecDeque::new(),
        };
        tap.request("session.attach", json!({ "session_id": session_id }))?;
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
        if let Some(event) = self.events.pop_front() {
            return Ok(Some(event));
        }
        match self.receive()? {
            Some(Incoming::Event(event)) => Ok(Some(event)),
            None => Ok(None),
            Some(Incoming::Response { .. }) => {
                self.connection = None;
                Err(Error::Protocol("unsolicited Rex response"))
            }
        }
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

    fn request(&mut self, method: &'static str, payload: Value) -> Result<(), Error> {
        let connection = self.connection.as_mut().ok_or(Error::Closed)?;
        self.next_id += 1;
        let id = self.next_id.to_string();
        let mut request = json!({ "type": "request", "id": id, "method": method });
        request["payload"] = payload;
        if let Err(error) = connection.send(&request) {
            if !matches!(error, Error::RequestTooLarge { .. }) {
                self.connection = None;
            }
            return Err(error);
        }
        loop {
            match self.receive()?.ok_or(Error::Closed)? {
                Incoming::Event(event) => self.events.push_back(event),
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
