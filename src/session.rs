//! Changes to the windows, blocks, and clients in a session.

//! Changes to the windows, blocks, and attached clients in a Rex session.

use crate::{
    BlockEvent, ConnectionState, EventDecodeError, Principal, RawEvent, Value,
    fields::{optional_string, string, unsigned, value},
};

wire_enum! {
    /// Why a block closed. A block is a running component, such as a terminal.
    pub enum BlockCloseReason {
        /// A client asked Rex to close the block or its containing window or layer.
        Request => "request",
        /// The block finished on its own.
        Exit => "exit",
        /// The session ended or the server shut down.
        Session => "session",
    }
}

wire_enum! {
    /// Why a block gained or lost an owner. When clients request different terminal
    /// sizes, for example, Rex uses the owner's size.
    pub enum BlockOwnerReason {
        /// Rex assigned the block to its creator.
        Create => "create",
        /// A client took ownership of the block.
        Take => "take",
        /// A client requested ownership of the block.
        Request => "request",
        /// A client gave up its claim on the block.
        Disown => "disown",
        /// Rex lost the connection to the owner.
        Lost => "lost",
        /// The owner disconnected.
        Disconnect => "disconnect",
        /// Rex restored ownership.
        Restore => "restore",
    }
}

/// A block at the time Rex announced its creation or closure.
/// Older servers supply only the block ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct BlockDetails<'a> {
    /// ID that Rex assigned to this block.
    pub block_id: &'a str,
    /// Name of the component that provides the block, such as `com.superlogical.terminal`.
    pub creator_name: Option<&'a str>,
    /// Kind of block supplied by that creator, such as `com.superlogical.terminal.shell`.
    pub flavor: Option<&'a str>,
    /// Human-readable label at the time of the event.
    pub label: Option<&'a str>,
}

impl<'a> BlockDetails<'a> {
    fn decode(payload: &'a Value) -> Result<Self, EventDecodeError> {
        Ok(Self {
            block_id: string(payload, "block_id")?,
            creator_name: optional_string(payload, "creator_name")?,
            flavor: optional_string(payload, "flavor")?,
            label: optional_string(payload, "label")?,
        })
    }
}

/// A change inside a Rex session. A session groups windows, the blocks they
/// display, and the clients attached to them. Each variant borrows its event's data.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum SessionEvent<'a> {
    /// A window opened in this session.
    WindowCreated {
        /// ID of the new window.
        window_id: &'a str,
        /// Human-readable name of the window.
        label: &'a str,
    },
    /// A window closed.
    WindowClosed {
        /// ID of the window that closed.
        window_id: &'a str,
    },
    /// A window was renamed.
    WindowLabelChanged {
        /// ID of the renamed window.
        window_id: &'a str,
        /// New window label.
        label: &'a str,
    },
    /// The session switched to a different window.
    ActiveWindowChanged {
        /// ID of the newly active window.
        window_id: &'a str,
    },
    /// Rex created a block in the session.
    BlockCreated(BlockDetails<'a>),
    /// A block closed, including a terminal whose program exited.
    BlockClosed {
        /// The block as it was when it closed.
        block: BlockDetails<'a>,
        /// Why the block closed, when reported by Rex.
        reason: Option<BlockCloseReason<'a>>,
    },
    /// A client gained or lost ownership of a block.
    BlockOwnerChanged {
        /// ID of the block whose owner changed.
        block_id: &'a str,
        /// New owning client, if any.
        owner: Option<&'a str>,
        /// Previous owning client, if any.
        previous: Option<&'a str>,
        /// Operation or connection change that affected ownership.
        reason: BlockOwnerReason<'a>,
    },
    /// The session was renamed.
    SessionLabelChanged {
        /// New session label.
        label: &'a str,
    },
    /// The layout changed. The `session.view` method reads the updated layout.
    SessionViewChanged {
        /// Server-assigned layout revision.
        revision: u64,
    },
    /// A client attached to this session.
    ClientConnected {
        /// ID of the client that attached.
        client_id: &'a str,
        /// Identity Rex assigned to the connection.
        principal: Principal<'a>,
        /// Time the client attached, as an RFC 3339 timestamp.
        connected_at: &'a str,
    },
    /// A client detached from this session.
    ClientDisconnected {
        /// ID of the client that detached.
        client_id: &'a str,
        /// Identity Rex assigned to the connection.
        principal: Principal<'a>,
    },
    /// An attached client lost or recovered its connection.
    ClientConnectionChanged {
        /// ID of the affected client.
        client_id: &'a str,
        /// Identity Rex assigned to the connection.
        principal: Principal<'a>,
        /// Updated connectivity of the attached client.
        connection_state: ConnectionState<'a>,
        /// When Rex noticed the loss, as an RFC 3339 timestamp, while disconnected.
        connection_lost_at: Option<&'a str>,
    },
    /// The set of creators available to make blocks in the session changed.
    CreatorChanged,
    /// A block reported an event, such as a terminal bell.
    Block(BlockEvent<'a>),
    /// A session event with a name this library does not recognize.
    Unknown(RawEvent<'a>),
}

pub(crate) fn decode(raw: RawEvent<'_>) -> Result<SessionEvent<'_>, EventDecodeError> {
    let payload = raw.payload;
    Ok(match raw.kind {
        "window_created" => SessionEvent::WindowCreated {
            window_id: string(payload, "window_id")?,
            label: string(payload, "label")?,
        },
        "window_closed" => SessionEvent::WindowClosed {
            window_id: string(payload, "window_id")?,
        },
        "window_label_changed" => SessionEvent::WindowLabelChanged {
            window_id: string(payload, "window_id")?,
            label: string(payload, "label")?,
        },
        "active_window_changed" => SessionEvent::ActiveWindowChanged {
            window_id: string(payload, "window_id")?,
        },
        "block_created" => SessionEvent::BlockCreated(BlockDetails::decode(payload)?),
        "block_closed" => SessionEvent::BlockClosed {
            block: BlockDetails::decode(payload)?,
            reason: optional_string(payload, "reason")?.map(BlockCloseReason::from),
        },
        "block_owner_changed" => SessionEvent::BlockOwnerChanged {
            block_id: string(payload, "block_id")?,
            owner: optional_string(payload, "owner")?,
            previous: optional_string(payload, "previous")?,
            reason: string(payload, "reason")?.into(),
        },
        "session_label_changed" => SessionEvent::SessionLabelChanged {
            label: string(payload, "label")?,
        },
        "session_view_changed" => SessionEvent::SessionViewChanged {
            revision: unsigned(payload, "revision")?,
        },
        "client_connected" => SessionEvent::ClientConnected {
            client_id: string(payload, "client_id")?,
            principal: Principal::decode(value(payload, "principal")?)?,
            connected_at: string(payload, "connected_at")?,
        },
        "client_disconnected" => SessionEvent::ClientDisconnected {
            client_id: string(payload, "client_id")?,
            principal: Principal::decode(value(payload, "principal")?)?,
        },
        "client_connection_changed" => SessionEvent::ClientConnectionChanged {
            client_id: string(payload, "client_id")?,
            principal: Principal::decode(value(payload, "principal")?)?,
            connection_state: string(payload, "connection_state")?.into(),
            connection_lost_at: optional_string(payload, "connection_lost_at")?,
        },
        "creator_changed" => SessionEvent::CreatorChanged,
        "block_event" => SessionEvent::Block(crate::block::decode(payload)?),
        _ => SessionEvent::Unknown(raw),
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn block_lifecycle_accepts_id_only_and_detailed_events() {
        let minimal = json!({"block_id": "b1"});
        for kind in ["block_created", "block_closed"] {
            let block = match decode(RawEvent {
                kind,
                payload: &minimal,
            })
            .unwrap()
            {
                SessionEvent::BlockCreated(block)
                | SessionEvent::BlockClosed {
                    block,
                    reason: None,
                } => block,
                event => panic!("unexpected event {event:?}"),
            };
            assert_eq!(
                block,
                BlockDetails {
                    block_id: "b1",
                    creator_name: None,
                    flavor: None,
                    label: None,
                }
            );
        }

        let close = json!({
            "block_id": "b1", "creator_name": "com.superlogical.terminal",
            "flavor": "com.superlogical.terminal.shell", "label": "shell", "reason": "exit"
        });
        assert!(matches!(
            decode(RawEvent {
                kind: "block_closed",
                payload: &close
            })
            .unwrap(),
            SessionEvent::BlockClosed {
                block: BlockDetails {
                    block_id: "b1",
                    creator_name: Some("com.superlogical.terminal"),
                    flavor: Some("com.superlogical.terminal.shell"),
                    label: Some("shell")
                },
                reason: Some(BlockCloseReason::Exit)
            }
        ));
    }

    #[test]
    fn ownership_change_preserves_unrecognized_reasons_and_absent_owners() {
        let change = json!({"block_id": "b1", "previous": "c1", "reason": "new_reason"});
        let decoded = decode(RawEvent {
            kind: "block_owner_changed",
            payload: &change,
        })
        .unwrap();
        assert!(matches!(
            decoded,
            SessionEvent::BlockOwnerChanged {
                block_id: "b1",
                owner: None,
                previous: Some("c1"),
                reason: BlockOwnerReason::Unknown("new_reason")
            }
        ));
    }

    #[test]
    fn window_changes_and_session_revisions() {
        let window = json!({"label": "editor", "window_id": "win"});
        let raw = |kind| RawEvent {
            kind,
            payload: &window,
        };
        assert!(matches!(
            decode(raw("window_created")),
            Ok(SessionEvent::WindowCreated {
                window_id: "win",
                label: "editor"
            })
        ));
        assert!(matches!(
            decode(raw("window_label_changed")),
            Ok(SessionEvent::WindowLabelChanged {
                window_id: "win",
                label: "editor"
            })
        ));
        assert!(matches!(
            decode(raw("window_closed")),
            Ok(SessionEvent::WindowClosed { window_id: "win" })
        ));
        assert!(matches!(
            decode(raw("active_window_changed")),
            Ok(SessionEvent::ActiveWindowChanged { window_id: "win" })
        ));
        assert!(matches!(
            decode(raw("session_label_changed")),
            Ok(SessionEvent::SessionLabelChanged { label: "editor" })
        ));
        assert!(matches!(
            decode(RawEvent {
                kind: "creator_changed",
                payload: &Value::Null
            }),
            Ok(SessionEvent::CreatorChanged)
        ));
        let revision = json!({"revision": 42});
        assert!(matches!(
            decode(RawEvent {
                kind: "session_view_changed",
                payload: &revision
            }),
            Ok(SessionEvent::SessionViewChanged { revision: 42 })
        ));
    }

    #[test]
    fn client_attachment_and_connection_state_are_separate_events() {
        let payload = json!({
            "client_id": "c1",
            "principal": {"kind":"peer","transport":"unix","display":"uid 1000","uid":1000},
            "connected_at": "2026-12-11T12:43:17Z",
            "connection_state": "lost",
            "connection_lost_at": "2026-12-11T12:45:37Z"
        });
        let raw = |kind| RawEvent {
            kind,
            payload: &payload,
        };
        assert!(matches!(
            decode(raw("client_connected")),
            Ok(SessionEvent::ClientConnected {
                client_id: "c1",
                connected_at: "2026-12-11T12:43:17Z",
                ..
            })
        ));
        assert!(matches!(
            decode(raw("client_disconnected")),
            Ok(SessionEvent::ClientDisconnected {
                client_id: "c1",
                ..
            })
        ));
        assert!(matches!(
            decode(raw("client_connection_changed")),
            Ok(SessionEvent::ClientConnectionChanged {
                client_id: "c1",
                connection_state: ConnectionState::Lost,
                connection_lost_at: Some("2026-12-11T12:45:37Z"),
                ..
            })
        ));
    }

    #[test]
    fn unknown_events_retain_payloads_and_invalid_known_fields_fail() {
        let payload = json!({"label": true, "revision": -1, "block_id": "b1", "owner": 42, "reason": "disown"});
        let raw = |kind| RawEvent {
            kind,
            payload: &payload,
        };
        let SessionEvent::Unknown(unknown) = decode(raw("new_kind")).unwrap() else {
            panic!()
        };
        assert_eq!(unknown.kind, "new_kind");
        assert!(std::ptr::eq(unknown.payload, &raw const payload));
        for kind in [
            "window_closed",
            "session_label_changed",
            "session_view_changed",
            "block_created",
            "block_owner_changed",
            "client_connected",
        ] {
            assert!(decode(raw(kind)).is_err(), "{kind}");
        }
    }
}
