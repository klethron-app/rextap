#![doc = include_str!("../README.md")]
//!
//! [`Tap`] receives owned [`Event`]s. [`Event::view`] borrows a typed [`EventView`].
//! [`Event::terminal`] and [`Event::action`] select two common cases.
//! See [`session`] for layout changes, [`block`] for creator reports, and
//! [`client`] for the programs attached to the server.
#![cfg(any(unix, windows))]

mod reply;
#[macro_use]
mod wire_enum;

pub mod block;
pub mod client;
mod discovery;
mod event;
mod fields;
pub mod session;
mod transport;
mod wire;

pub use block::{BlockEvent, BlockEventView, TerminalEvent};
pub use client::{Client, ConnectionState, Principal};
pub use discovery::{DiscoveryError, discover_endpoint};
pub use event::{
    ActionFailure, ActionOrigin, ActionOutcome, ActionRequest, Event, EventView, RawEvent,
    TerminalReport,
};
pub use fields::EventDecodeError;
pub use session::SessionEvent;
pub use transport::LocalStream;

use std::collections::VecDeque;
use std::path::Path;

use serde::Serialize;
use tungstenite::Utf8Bytes;

pub use reply::ActionErrorCode;
pub use serde_json::Value;
use serde_json::json;
use wire::{Connection, Incoming};

/// An error opening the control socket, reading an event, or sending a request.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Looking up the local endpoint with [`discover_endpoint`] failed.
    #[error(transparent)]
    Discovery(#[from] DiscoveryError),
    /// Opening the local socket or named pipe failed.
    #[error("opening Rex endpoint: {0}")]
    Io(#[from] std::io::Error),
    /// The WebSocket transport failed.
    #[error(transparent)]
    WebSocket(#[from] tungstenite::Error),
    /// Encoding a request or decoding a Rex message failed.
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
    /// Join one session by its full ID, such as `session:<uuid>`, on the local Rex server.
    /// Events received while attaching are delivered by [`Self::next_event`].
    ///
    /// # Errors
    /// Returns an error if connecting, negotiating, or attaching fails.
    pub fn connect(endpoint: impl AsRef<Path>, session_id: &str) -> Result<Self, Error> {
        Self::subscribe(endpoint, Subscription::Session(session_id))
    }

    /// Start receiving events over a Unix socket or a Windows named pipe.
    /// Pass a native path or the local `unix://` or `npipe://` endpoint from
    /// `rex server status`. Delivery starts at subscription time.
    ///
    /// # Errors
    /// Returns an error if connecting, negotiating, or subscribing fails.
    pub fn subscribe(
        endpoint: impl AsRef<Path>,
        subscription: Subscription<'_>,
    ) -> Result<Self, Error> {
        Self::subscribe_stream(transport::connect(endpoint.as_ref())?, subscription)
    }

    /// Discover a running local Rex server and subscribe to its events.
    /// See [`discover_endpoint`] for how Rex’s endpoint is selected.
    ///
    /// # Errors
    /// Returns an error if endpoint discovery, connection, or subscription fails.
    pub fn subscribe_local(subscription: Subscription<'_>) -> Result<Self, Error> {
        Self::subscribe(discover_endpoint()?, subscription)
    }

    /// Join one session on an already-connected [`LocalStream`].
    /// On Windows, supply a synchronous pipe handle opened for reading and writing.
    ///
    /// # Errors
    /// Returns an error if negotiating the connection or attaching fails.
    pub fn from_stream(stream: LocalStream, session_id: &str) -> Result<Self, Error> {
        Self::subscribe_stream(stream, Subscription::Session(session_id))
    }

    /// Subscribe on an already-connected, blocking [`LocalStream`].
    /// On Unix, another thread can interrupt a blocked read by calling
    /// `shutdown(Shutdown::Both)` on a cloned socket.
    ///
    /// # Errors
    /// Returns an error if negotiating the connection or subscribing fails.
    pub fn subscribe_stream(
        stream: LocalStream,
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

    /// The ID another client passes to `client.perform` to invoke an action on this tap.
    #[must_use]
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// Read the next event in delivery order, blocking until one arrives.
    /// Match [`Event::view`] to handle it. A clean peer close returns `None`.
    ///
    /// # Errors
    /// Reports an unexpected disconnect, malformed message, or transport failure.
    pub fn next_event(&mut self) -> Result<Option<Event>, Error> {
        if let Some(text) = self.events.pop_front() {
            self.queued_bytes -= text.len();
            wire::decode_event(&text)
                .map(Some)
                .inspect_err(|_| self.connection = None)
        } else {
            self.receive(wire::read_event)
        }
    }

    /// Send a normal WebSocket close frame and release the connection.
    ///
    /// # Errors
    /// Returns an error if writing the close frame fails.
    pub fn close(self) -> Result<(), Error> {
        if let Some(connection) = self.connection {
            connection.close()?;
        }
        Ok(())
    }

    fn receive<T>(
        &mut self,
        decode: impl Fn(Utf8Bytes) -> Result<Option<T>, Error>,
    ) -> Result<Option<T>, Error> {
        let Some(connection) = &mut self.connection else {
            return Ok(None);
        };
        let result = connection.receive(decode);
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
            if !matches!(error, Error::RequestTooLarge { .. } | Error::Json(_)) {
                self.connection = None;
            }
            return Err(error);
        }
        loop {
            match self.receive(wire::read_incoming)?.ok_or(Error::Closed)? {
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
