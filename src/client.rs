//! Programs connected to Rex and the identities assigned to them by the server.

use crate::{
    EventDecodeError, Value,
    fields::{optional_string, string, value},
};

wire_enum! {
    /// Whether a client currently has a live connection to the server.
    pub enum ConnectionState {
        /// The client is connected.
        Connected => "connected",
        /// The connection dropped and Rex is allowing time to reconnect.
        Lost => "lost",
    }
}

wire_enum! {
    /// How Rex identified the program or person on a connection.
    pub enum PrincipalKind {
        /// A local process identified by its Unix socket credentials.
        Peer => "peer",
        /// A local process identified by Windows named pipe credentials.
        WindowsPeer => "windows_peer",
        /// A device or user identified through Tailscale.
        Tailscale => "tailscale",
        /// A device previously paired with Rex.
        PairedDevice => "paired_device",
        /// A connection without an authenticated identity.
        Anonymous => "anonymous",
    }
}

wire_enum! {
    /// How a client reached the server.
    pub enum Transport {
        /// A local Unix socket.
        Unix => "unix",
        /// A Windows named pipe.
        NamedPipe => "named_pipe",
        /// A TCP connection.
        Tcp => "tcp",
        /// A Tailscale connection.
        Tailscale => "tailscale",
        /// A paired device connection.
        Pairing => "pairing",
    }
}

/// The identity Rex established for a connection.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Principal<'a> {
    /// How Rex identified this client.
    pub kind: PrincipalKind<'a>,
    /// How the connection reached Rex.
    pub transport: Transport<'a>,
    /// A readable name, such as `uid 501`. Multiple clients may share it.
    pub display: &'a str,
    /// Full identity record, including transport-specific fields such as Unix `uid`.
    pub raw: &'a Value,
}

impl<'a> Principal<'a> {
    pub(crate) fn decode(p: &'a Value) -> Result<Self, EventDecodeError> {
        Ok(Self {
            kind: string(p, "kind")?.into(),
            transport: string(p, "transport")?.into(),
            display: string(p, "display")?,
            raw: p,
        })
    }
}

wire_enum! {
    /// What kind of program opened a client connection.
    pub enum ClientKind {
        /// An interactive Rex application.
        App => "app",
        /// A command-line tool such as `rex`.
        Cli => "cli",
        /// A program that acts on a user's behalf.
        Agent => "agent",
        /// A program that identifies itself as another kind.
        Other => "other",
    }
}

wire_enum! {
    /// The environment in which a connected client is running.
    pub enum ClientPlatform {
        /// An Apple Mac.
        MacOs => "macos",
        /// An Apple mobile device.
        Ios => "ios",
        /// A Linux system.
        Linux => "linux",
        /// A Windows system.
        Windows => "windows",
        /// A FreeBSD system.
        FreeBsd => "freebsd",
        /// A web browser.
        Web => "web",
        /// A client that identifies its platform as other.
        Other => "other",
    }
}

/// Details a client supplies about its program. Each field is optional.
/// For the identity established by Rex, see [`Client::principal`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct ClientInfo<'a> {
    /// Category of the program, such as a command-line tool or an agent.
    pub kind: Option<ClientKind<'a>>,
    /// Platform on which the client runs.
    pub platform: Option<ClientPlatform<'a>>,
    /// Name the program uses for itself.
    pub name: Option<&'a str>,
    /// Version as reported by the program.
    pub version: Option<&'a str>,
    /// Human-readable label. Multiple clients can share a label.
    pub label: Option<&'a str>,
}

/// A program connected to Rex, such as a terminal UI or the `rex` command.
/// Rex also includes this record when identifying who requested an action.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Client<'a> {
    /// Stable identifier used to address this client.
    pub client_id: &'a str,
    /// Identity established by the server.
    pub principal: Principal<'a>,
    /// First connection time in RFC 3339 format, when included.
    pub connected_at: Option<&'a str>,
    /// Current connectivity, when included.
    pub connection_state: Option<ConnectionState<'a>>,
    /// Full client record. Use [`Self::info`] to read its program details.
    pub raw: &'a Value,
}

impl<'a> Client<'a> {
    /// Read the program details supplied by this client. Returns `None` if
    /// the program supplied no information. Returned strings borrow the event.
    ///
    /// # Errors
    /// Returns an error if `info` is malformed or a field has an unexpected type.
    pub fn info(&self) -> Result<Option<ClientInfo<'a>>, EventDecodeError> {
        let Some(info) = self.raw.get("info").filter(|info| !info.is_null()) else {
            return Ok(None);
        };
        if !info.is_object() {
            return Err(EventDecodeError::new("info", "an object"));
        }
        Ok(Some(ClientInfo {
            kind: optional_string(info, "kind")?.map(ClientKind::from),
            platform: optional_string(info, "platform")?.map(ClientPlatform::from),
            name: optional_string(info, "name")?,
            version: optional_string(info, "version")?,
            label: optional_string(info, "label")?,
        }))
    }

    pub(crate) fn decode(p: &'a Value) -> Result<Self, EventDecodeError> {
        Ok(Self {
            client_id: string(p, "client_id")?,
            principal: Principal::decode(value(p, "principal")?)?,
            connected_at: optional_string(p, "connected_at")?,
            connection_state: optional_string(p, "connection_state")?.map(ConnectionState::from),
            raw: p,
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn client_program_details_are_decoded_on_demand() {
        let mut record = json!({
            "client_id": "c1",
            "principal": {"kind": "peer", "transport": "unix", "display": "uid 1000"}
        });
        assert_eq!(Client::decode(&record).unwrap().info(), Ok(None));

        record["info"] = json!({
            "kind": "cli", "platform": "future_os", "name": "rex", "label": "work"
        });
        assert_eq!(
            Client::decode(&record).unwrap().info(),
            Ok(Some(ClientInfo {
                kind: Some(ClientKind::Cli),
                platform: Some(ClientPlatform::Unknown("future_os")),
                name: Some("rex"),
                version: None,
                label: Some("work"),
            }))
        );

        for (invalid, field) in [(json!([1]), "info"), (json!({"version": 1}), "version")] {
            record["info"] = invalid;
            let client = Client::decode(&record).unwrap();
            assert_eq!(client.info().unwrap_err().field, field);
        }
    }
}
