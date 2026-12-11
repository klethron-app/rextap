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
    #[serde(rename = "type")]
    _tag: EventTag,
    seq: NonZeroU64,
    payload: EventBody,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum EventTag {
    Event,
}

#[derive(Deserialize)]
struct EventBody {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    payload: Value,
}

pub(crate) fn decode_event(text: &str) -> Result<Event, Error> {
    let WireEvent { seq, payload, .. } = serde_json::from_str(text)?;
    Ok(Event {
        seq: seq.get(),
        kind: payload.kind,
        payload: payload.payload,
    })
}

// Direct reads usually deliver an event. Decode its envelope and payload together,
// and only inspect the header separately for other message types or invalid events.
pub(crate) fn read_event(text: Utf8Bytes) -> Result<Option<Event>, Error> {
    match decode_event(&text) {
        Ok(event) => Ok(Some(event)),
        Err(error) => match read_incoming(text)? {
            Some(Incoming::Event(_)) => Err(error),
            Some(Incoming::Response { .. }) => Err(Error::Protocol("unsolicited Rex response")),
            None => Ok(None),
        },
    }
}

pub(crate) fn read_incoming(text: Utf8Bytes) -> Result<Option<Incoming>, Error> {
    let header: Header = serde_json::from_str(&text)?;
    match header.kind {
        Kind::Event => Ok(Some(Incoming::Event(text))),
        Kind::Response => Ok(Some(Incoming::Response {
            id: header
                .id
                .ok_or(Error::Protocol("Rex response is missing its ID"))?,
            error: header.error,
        })),
        Kind::Welcome => Err(Error::Protocol("unexpected second Rex welcome")),
        Kind::Unknown => Ok(None),
    }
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

    pub(crate) fn receive<T>(
        &mut self,
        decode: impl Fn(Utf8Bytes) -> Result<Option<T>, Error>,
    ) -> Result<Option<T>, Error> {
        while let Some(text) = self.read()? {
            if let Some(message) = decode(text)? {
                return Ok(Some(message));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_reads_identify_frames_with_reordered_fields() {
        let read = |s: &'static str| read_event(Utf8Bytes::from_static(s));
        let event = read(r#"{"payload":{"type":"future_event"},"seq":1,"type":"event"}"#)
            .unwrap()
            .unwrap();
        assert_eq!(
            (event.seq, event.kind.as_str(), event.payload),
            (1, "future_event", Value::Null)
        );
        assert!(
            read(r#"{"payload":{"type":"future_event"},"seq":1,"type":"future_frame"}"#)
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            read(r#"{"payload":{"type":"future_event"},"seq":1,"id":"1","type":"response"}"#),
            Err(Error::Protocol("unsolicited Rex response"))
        ));
    }

    #[test]
    fn direct_reads_report_malformed_events() {
        for text in [
            r#"{"type":"event","seq":0,"payload":{"type":"future_event"}}"#,
            r#"{"type":"event","seq":1,"payload":{}}"#,
            r#"{"seq":1,"payload":{"type":"future_event"}}"#,
        ] {
            assert!(matches!(
                read_event(Utf8Bytes::from_static(text)),
                Err(Error::Json(_))
            ));
        }
    }
}
