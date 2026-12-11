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
    /// Full client record, including the program's self-reported `info`.
    pub raw: &'a Value,
}

impl<'a> Client<'a> {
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
