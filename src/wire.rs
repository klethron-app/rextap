use std::num::NonZeroU64;
use std::os::unix::net::UnixStream;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tungstenite::client::{ClientRequestBuilder, client_with_config};
use tungstenite::http::Uri;
use tungstenite::protocol::{WebSocketConfig, frame::coding::CloseCode};
use tungstenite::{HandshakeError, Message, Utf8Bytes, WebSocket};

use crate::{Error, Event};

const PROTOCOL: &str = "rex.control.v1";
const REVISION: u32 = 41;

pub(crate) struct Connection {
    socket: WebSocket<UnixStream>,
    max_request_bytes: usize,
}

#[derive(Deserialize)]
struct Welcome {
    #[serde(rename = "type")]
    kind: String,
    protocol: String,
    #[serde(default)]
    api_revision: u32,
    client: Client,
    limits: Limits,
}

#[derive(Deserialize)]
struct Client {
    id: String,
}

#[derive(Deserialize)]
struct Limits {
    max_message_bytes: usize,
}

#[derive(Deserialize)]
pub(crate) struct ServerError {
    pub code: String,
    pub message: String,
}

pub(crate) enum Incoming {
    Event(Utf8Bytes),
    Response {
        id: String,
        error: Option<ServerError>,
    },
}

// Inspect the envelope without allocating the session view returned by session.attach.
#[derive(Deserialize)]
struct Header {
    #[serde(rename = "type")]
    kind: Kind,
    id: Option<String>,
    error: Option<ServerError>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Event,
    Response,
    Welcome,
    #[serde(other)]
    Unknown,
}

#[derive(Deserialize)]
struct WireEvent {
    seq: NonZeroU64,
    payload: EventBody,
}

#[derive(Deserialize)]
struct EventBody {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    payload: Value,
}

pub(crate) fn decode_event(text: &str) -> Result<Event, Error> {
    let WireEvent { seq, payload } = serde_json::from_str(text)?;
    Ok(Event {
        seq: seq.get(),
        kind: payload.kind,
        payload: payload.payload,
    })
}

impl Connection {
    pub(crate) fn open(stream: UnixStream) -> Result<(Self, String), Error> {
        let request = ClientRequestBuilder::new(Uri::from_static("ws://localhost/api/control"))
            .with_sub_protocol(PROTOCOL);
        let config = WebSocketConfig::default()
            .read_buffer_size(8192)
            .write_buffer_size(0);
        let (socket, _) =
            client_with_config(request, stream, Some(config)).map_err(|e| match e {
                HandshakeError::Failure(error) => Error::WebSocket(error),
                HandshakeError::Interrupted(_) => {
                    Error::Protocol("blocking WebSocket handshake interrupted")
                }
            })?;
        let mut connection = Self {
            socket,
            max_request_bytes: 512,
        };
        connection.send(&json!({
            "type": "hello", "api_revision": REVISION, "api_min_revision": 0,
            "client": {"kind": "other", "name": "rextap", "version": env!("CARGO_PKG_VERSION")}
        }))?;
        let text = connection.read()?.ok_or(Error::Closed)?;
        let welcome: Welcome = serde_json::from_str(&text)?;
        if welcome.kind != "welcome" {
            return Err(Error::Protocol("expected Rex welcome"));
        }
        if welcome.protocol != PROTOCOL || welcome.api_revision > REVISION {
            return Err(Error::Protocol(
                "incompatible Rex control protocol or API revision",
            ));
        }
        if welcome.client.id.is_empty() || welcome.limits.max_message_bytes == 0 {
            return Err(Error::Protocol("invalid Rex welcome"));
        }
        connection.max_request_bytes = welcome.limits.max_message_bytes;
        Ok((connection, welcome.client.id))
    }

    pub(crate) fn send(&mut self, value: &impl Serialize) -> Result<(), Error> {
        let text = serde_json::to_string(value)?;
        if text.len() > self.max_request_bytes {
            return Err(Error::RequestTooLarge {
                size: text.len(),
                limit: self.max_request_bytes,
            });
        }
        self.socket.send(Message::text(text))?;
        Ok(())
    }

    fn read(&mut self) -> Result<Option<Utf8Bytes>, Error> {
        loop {
            match self.socket.read()? {
                Message::Text(text) => return Ok(Some(text)),
                Message::Ping(_) | Message::Pong(_) => {}
                Message::Close(frame) => {
                    // tungstenite queues the close acknowledgement when it reads the frame.
                    self.socket.flush()?;
                    if let Some(frame) = frame
                        && !matches!(frame.code, CloseCode::Normal | CloseCode::Away)
                    {
                        return Err(Error::PeerClosed {
                            code: frame.code.into(),
                            reason: frame.reason.to_string(),
                        });
                    }
                    return Ok(None);
                }
                _ => {
                    return Err(Error::Protocol(
                        "expected a text frame on the Rex control socket",
                    ));
                }
            }
        }
    }

    pub(crate) fn receive(&mut self) -> Result<Option<Incoming>, Error> {
        while let Some(text) = self.read()? {
            let header: Header = serde_json::from_str(&text)?;
            match header.kind {
                Kind::Event => return Ok(Some(Incoming::Event(text))),
                Kind::Response => {
                    return Ok(Some(Incoming::Response {
                        id: header
                            .id
                            .ok_or(Error::Protocol("Rex response is missing its ID"))?,
                        error: header.error,
                    }));
                }
                Kind::Welcome => return Err(Error::Protocol("unexpected second Rex welcome")),
                Kind::Unknown => {}
            }
        }
        Ok(None)
    }

    pub(crate) fn close(mut self) -> Result<(), Error> {
        use tungstenite::protocol::CloseFrame;
        self.socket.close(Some(CloseFrame {
            code: CloseCode::Normal,
            reason: Utf8Bytes::default(),
        }))?;
        Ok(())
    }
}
