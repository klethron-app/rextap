use serde::{Serialize, Serializer};

use crate::{
    Client, EventDecodeError, SessionEvent, TerminalEvent, Value, block,
    fields::{optional_string, string, unsigned, value},
    session,
};

/// An event received from Rex. Call [`Self::view`] to match on its meaning.
/// Keeping the event also keeps its original JSON fields available. Serializing it
/// writes the Rex control envelope, including its sequence number. An omitted
/// payload is serialized as JSON null.
#[derive(Debug)]
pub struct Event {
    /// Sequence number on this connection, in delivery order.
    pub seq: u64,
    /// Rex's name for the outer event, such as `session_event`.
    pub kind: String,
    /// Contents of the event, or JSON null for an omitted payload.
    pub payload: Value,
}

impl Serialize for Event {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Envelope<'a> {
            r#type: &'static str,
            seq: u64,
            payload: RawEvent<'a>,
        }

        Envelope {
            r#type: "event",
            seq: self.seq,
            payload: self.raw(),
        }
        .serialize(serializer)
    }
}

/// A Rex event name and its payload, including names this library does not recognize.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct RawEvent<'a> {
    /// Event name within its server, session, or block creator.
    #[serde(rename = "type")]
    pub kind: &'a str,
    /// Original fields as received from Rex.
    pub payload: &'a Value,
}

wire_enum! {
    /// What prompted a client to request an action.
    pub enum ActionOrigin {
        /// Another program invoked the control API.
        Api => "api",
        /// A keyboard shortcut triggered the action.
        Key => "key",
        /// A user selected the action from a command palette.
        Palette => "palette",
        /// The Rex command-line client invoked the action.
        Cli => "cli",
    }
}

wire_enum! {
    /// How an action request ended, as reported to server-wide observers.
    pub enum ActionOutcome {
        /// The target client completed the action.
        Performed => "performed",
        /// The target client declined the action.
        Refused => "refused",
        /// An error prevented the action from completing.
        Failed => "failed",
        /// The client did not answer before the request expired.
        Timeout => "timeout",
    }
}

/// A request for this tap to perform a named action. Answer it once with
/// [`crate::Tap::reply`] or [`crate::Tap::reply_error`] on the tap that received it.
#[derive(Clone, Copy, Debug)]
pub struct ActionRequest<'a> {
    /// Identifies this invocation when replying.
    pub call_id: &'a str,
    /// Name advertised by the target client.
    pub name: &'a str,
    /// Caller-supplied arguments, when present.
    pub args: Option<&'a Value>,
}

impl<'a> ActionRequest<'a> {
    fn decode(p: &'a Value) -> Result<Self, EventDecodeError> {
        Ok(Self {
            call_id: string(p, "call_id")?,
            name: string(p, "action")?,
            args: p.get("args"),
        })
    }

    /// Read the arguments as a Rust type. An omitted `args` field yields `None`.
    ///
    /// # Errors
    /// Returns a JSON error when the supplied arguments do not fit `T`.
    pub fn args_as<T: serde::Deserialize<'a>>(&self) -> Result<Option<T>, serde_json::Error> {
        self.args.map(T::deserialize).transpose()
    }
}

/// An error Rex reported to the program that invoked an action.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct ActionFailure<'a> {
    /// Machine-readable error code.
    pub code: &'a str,
    /// Explanation from Rex or the target client.
    pub message: &'a str,
}

/// A change reported by the server, or a request addressed to this tap.
/// Changes inside a particular session carry a [`SessionEvent`].
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum EventView<'a> {
    /// A window, block, or attached client changed inside one session.
    Session {
        /// Session where the change occurred.
        session_id: &'a str,
        /// What changed within the session.
        event: SessionEvent<'a>,
    },
    /// A new session is ready to use.
    SessionCreated {
        /// ID assigned to the new session.
        session_id: &'a str,
        /// Human-readable name of the session.
        label: &'a str,
    },
    /// A session ended and its resources were released.
    SessionDestroyed {
        /// ID of the session that ended.
        session_id: &'a str,
    },
    /// A session changed position in the server's ordered list.
    SessionMoved {
        /// Session that moved.
        session_id: &'a str,
        /// Session it now precedes, or `None` if it moved to the end.
        before_session_id: Option<&'a str>,
    },
    /// A client connected to the server.
    ClientJoined(Client<'a>),
    /// The details of a connected client changed.
    ClientChanged(Client<'a>),
    /// A client left the server.
    ClientLeft {
        /// ID of the departing client.
        client_id: &'a str,
    },
    /// Another client wants this tap to perform an action.
    ActionRequested {
        /// Invocation to answer on the receiving tap.
        request: ActionRequest<'a>,
        /// Session the caller wants the action to affect, when specified.
        session_id: Option<&'a str>,
        /// Block the caller wants the action to affect, when specified.
        block_id: Option<&'a str>,
        /// What triggered the request.
        origin: ActionOrigin<'a>,
        /// Client that invoked the action, when supplied by Rex.
        requester: Option<Client<'a>>,
    },
    /// A request for a client action finished.
    ActionPerformed {
        /// Client asked to perform the action.
        client_id: &'a str,
        /// Name of the action.
        name: &'a str,
        /// Client that made the request.
        requester: Client<'a>,
        /// Outcome reported by the server.
        outcome: ActionOutcome<'a>,
        /// Error details when the invocation failed.
        error: Option<ActionFailure<'a>>,
    },
    /// Rex reloaded the configuration that defines actions and key bindings.
    KeymapChanged {
        /// Configuration load counter for this server process.
        generation: u64,
        /// Hash identifying the keymap contents.
        hash: &'a str,
    },
    /// The list of hosts configured in Rex changed.
    HostsChanged {
        /// Hash identifying this version of the host list.
        hash: &'a str,
    },
    /// The server's Tailscale connectivity changed.
    TailscaleStatusChanged,
    /// Rex substituted a notice for an event too large to deliver.
    EventDropped {
        /// Name of the original event.
        event_type: &'a str,
        /// Encoded size of the original event in bytes.
        size: u64,
        /// Session associated with the event, when known.
        session_id: Option<&'a str>,
    },
    /// An event name introduced by another Rex version.
    Unknown(RawEvent<'a>),
}

/// A terminal event together with the session and block where it happened.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct TerminalReport<'a> {
    /// Session that contains the terminal.
    pub session_id: &'a str,
    /// ID of the terminal block.
    pub block_id: &'a str,
    /// Change reported by the terminal.
    pub event: TerminalEvent<'a>,
}

fn nested_event(payload: &Value) -> Result<RawEvent<'_>, EventDecodeError> {
    let inner = value(payload, "event")?;
    Ok(RawEvent {
        kind: string(inner, "type")?,
        payload: &inner["payload"],
    })
}

impl Event {
    /// Borrow a terminal report with its source IDs, or `None` for unrelated events.
    /// Use [`crate::BlockEvent::terminal`] when already matching on a block event.
    ///
    /// # Errors
    /// Returns an error if the session envelope or terminal fields are malformed.
    pub fn terminal(&self) -> Result<Option<TerminalReport<'_>>, EventDecodeError> {
        if self.kind != "session_event" {
            return Ok(None);
        }
        let inner = nested_event(&self.payload)?;
        if inner.kind != "block_event" {
            return Ok(None);
        }
        let block = block::decode(inner.payload)?;
        let Some(event) = block.terminal()? else {
            return Ok(None);
        };
        Ok(Some(TerminalReport {
            session_id: string(&self.payload, "session_id")?,
            block_id: block.block_id,
            event,
        }))
    }

    /// Borrow the outer event name and payload. Serializing this view gives the
    /// compact event object printed by `rex events --json`.
    #[must_use]
    pub fn raw(&self) -> RawEvent<'_> {
        RawEvent {
            kind: &self.kind,
            payload: &self.payload,
        }
    }

    /// Borrow the typed contents of this event. New event names retain their raw fields.
    ///
    /// ```
    /// use rextap::{Event, EventDecodeError, EventView, SessionEvent};
    ///
    /// fn show_rename(event: &Event) -> Result<(), EventDecodeError> {
    ///     if let EventView::Session {
    ///         session_id, event: SessionEvent::WindowLabelChanged { window_id, label },
    ///     } = event.view()? {
    ///         println!("{session_id} renamed {window_id} to {label}");
    ///     }
    ///     Ok(())
    /// }
    /// ```
    ///
    /// # Errors
    /// A known event with missing or malformed fields returns [`EventDecodeError`].
    /// The tap can continue receiving events.
    pub fn view(&self) -> Result<EventView<'_>, EventDecodeError> {
        let p = &self.payload;
        Ok(match self.kind.as_str() {
            "session_event" => EventView::Session {
                session_id: string(p, "session_id")?,
                event: session::decode(nested_event(p)?)?,
            },
            "session_created" => {
                let session = value(p, "session")?;
                EventView::SessionCreated {
                    session_id: string(session, "session_id")?,
                    label: string(session, "label")?,
                }
            }
            "session_destroyed" => EventView::SessionDestroyed {
                session_id: string(p, "session_id")?,
            },
            "session_moved" => EventView::SessionMoved {
                session_id: string(p, "session_id")?,
                before_session_id: optional_string(p, "before_session_id")?,
            },
            "client_joined" => EventView::ClientJoined(Client::decode(value(p, "client")?)?),
            "client_changed" => EventView::ClientChanged(Client::decode(value(p, "client")?)?),
            "client_left" => EventView::ClientLeft {
                client_id: string(p, "client_id")?,
            },
            "client_perform_requested" => EventView::ActionRequested {
                request: ActionRequest::decode(p)?,
                session_id: optional_string(p, "session_id")?,
                block_id: optional_string(p, "block_id")?,
                origin: optional_string(p, "origin")?
                    .filter(|s| !s.is_empty())
                    .unwrap_or("api")
                    .into(),
                requester: p
                    .get("requester")
                    .filter(|v| !v.is_null())
                    .map(Client::decode)
                    .transpose()?,
            },
            "client_performed" => EventView::ActionPerformed {
                client_id: string(p, "client_id")?,
                name: string(p, "action")?,
                requester: Client::decode(value(p, "requester")?)?,
                outcome: string(p, "outcome")?.into(),
                error: p
                    .get("error")
                    .filter(|v| !v.is_null())
                    .map(|v| -> Result<_, EventDecodeError> {
                        Ok(ActionFailure {
                            code: string(v, "code")?,
                            message: string(v, "message")?,
                        })
                    })
                    .transpose()?,
            },
            "keymap_changed" => EventView::KeymapChanged {
                generation: unsigned(p, "generation")?,
                hash: string(p, "hash")?,
            },
            "hosts_changed" => EventView::HostsChanged {
                hash: string(p, "hash")?,
            },
            "tailscale_status_changed" => EventView::TailscaleStatusChanged,
            "event_dropped" => EventView::EventDropped {
                event_type: string(p, "event_type")?,
                size: unsigned(p, "size")?,
                session_id: optional_string(p, "session_id")?,
            },
            _ => EventView::Unknown(self.raw()),
        })
    }

    /// Borrow the call ID, action name, and arguments of an action addressed to this tap.
    /// Use [`Self::view`] for the requester, session, block, origin, and any decode errors.
    #[must_use]
    pub fn action(&self) -> Option<ActionRequest<'_>> {
        (self.kind == "client_perform_requested")
            .then(|| ActionRequest::decode(&self.payload).ok())
            .flatten()
    }
}
