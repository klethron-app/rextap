use std::num::NonZeroU64;
use std::os::unix::net::UnixStream;
use std::path::Path;

use serde::Deserialize;
use serde_json::{Value, json};
use tungstenite::client::{ClientRequestBuilder, client_with_config};
use tungstenite::http::Uri;
use tungstenite::protocol::{WebSocketConfig, frame::coding::CloseCode};
use tungstenite::{HandshakeError, Message, WebSocket};

use crate::{Error, Event};

const PROTOCOL: &str = "rex.control.v1";
const REVISION: u32 = 41;

pub(crate) struct Connection {
    socket: WebSocket<UnixStream>,
    max_request_bytes: usize,
}

#[derive(Deserialize)]
struct Welcome {
    protocol: String,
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
    Event(Event),
    Response {
        id: String,
        error: Option<ServerError>,
    },
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Envelope {
    Welcome(Welcome),
    Event {
        seq: NonZeroU64,
        payload: EventBody,
    },
    Response {
        id: String,
        error: Option<ServerError>,
    },
    #[serde(other)]
    Unknown,
}

#[derive(Deserialize)]
struct EventBody {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    payload: Value,
}

impl Connection {
    pub(crate) fn open(path: &Path) -> Result<(Self, String), Error> {
        let stream = UnixStream::connect(path)?;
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
        let Some(Envelope::Welcome(welcome)) = connection.read()? else {
            return Err(Error::Protocol("expected Rex welcome"));
        };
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

    pub(crate) fn send(&mut self, value: &Value) -> Result<(), Error> {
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

    fn read(&mut self) -> Result<Option<Envelope>, Error> {
        loop {
            match self.socket.read()? {
                Message::Text(text) => return Ok(Some(serde_json::from_str(&text)?)),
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
        loop {
            return Ok(match self.read()? {
                Some(Envelope::Event { seq, payload }) => Some(Incoming::Event(Event {
                    seq: seq.get(),
                    kind: payload.kind,
                    payload: payload.payload,
                })),
                Some(Envelope::Response { id, error }) => Some(Incoming::Response { id, error }),
                Some(Envelope::Unknown) => continue,
                Some(Envelope::Welcome(_)) => {
                    return Err(Error::Protocol("unexpected second Rex welcome"));
                }
                None => None,
            });
        }
    }
}
