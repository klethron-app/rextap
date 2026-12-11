//! Events emitted by Rex block creators, including the built-in terminal.

mod creators;

pub use creators::{
    AudioBackend, AudioFlavor, AudioProblem, AudioSource, AudioStatus, BlockEventView,
};

use std::{iter::FusedIterator, marker::PhantomData};

use serde::Deserialize;

use crate::{
    EventDecodeError, Principal, RawEvent, Value,
    fields::{optional_string, string, unsigned, value},
};

/// A block creator's named event. A session can contain blocks from different creators.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct BlockEvent<'a> {
    /// Block that emitted the event.
    pub block_id: &'a str,
    /// Creator that defines the event name and payload.
    pub creator_name: &'a str,
    /// Event name within the creator's namespace.
    pub name: &'a str,
    /// Creator-specific fields, or JSON null for an omitted payload.
    pub payload: &'a Value,
}

pub(crate) fn decode(payload: &Value) -> Result<BlockEvent<'_>, EventDecodeError> {
    Ok(BlockEvent {
        block_id: string(payload, "block_id")?,
        creator_name: string(payload, "creator_name")?,
        name: string(payload, "name")?,
        payload: &payload["payload"],
    })
}

wire_enum! {
    /// How much of the terminal's listening-port scan succeeded.
    pub enum PortScanStatus {
        /// Every process was scanned.
        Ok => "ok",
        /// Some process information was unavailable.
        Partial => "partial",
        /// This server cannot scan the terminal's ports.
        Unsupported => "unsupported",
    }
}

wire_enum! {
    /// A program's request to update its terminal progress indicator.
    pub enum ProgressState {
        /// Show a progress value.
        Set => "set",
        /// Show ongoing work without a percentage.
        Indeterminate => "indeterminate",
        /// Show paused work.
        Pause => "pause",
        /// Show a failure.
        Error => "error",
        /// Clear the indicator.
        Remove => "remove",
    }
}

wire_enum! {
    /// State of a program status record.
    pub enum ProgramState {
        /// The program is idle.
        Idle => "idle",
        /// Work is underway.
        Working => "working",
        /// Work completed.
        Done => "done",
        /// The program needs user input.
        Blocked => "blocked",
        /// Work failed.
        Error => "error",
    }
}

wire_enum! {
    /// Input requested by a blocked program.
    pub enum BlockedKind {
        /// Approval to perform an operation.
        Permission => "permission",
        /// An answer to a question.
        Question => "question",
        /// Authentication or credentials.
        Auth => "auth",
    }
}

wire_enum! {
    /// Why a terminal updated its program status or resume records.
    pub enum ProgramChangeReason {
        /// A program sent a report.
        Report => "report",
        /// A program cleared its report.
        Clear => "clear",
        /// Rex rejected a report.
        Rejected => "rejected",
        /// The process that owned a resume record exited.
        OwnerExited => "owner_exited",
        /// A change to the configuration affected resume rules.
        RulesChanged => "rules_changed",
        /// Rex detected a change to the foreground program.
        Detected => "detected",
        /// The terminal's child process exited.
        ChildExited => "child_exited",
        /// The terminal was reset.
        Reset => "reset",
        /// The shell showed a new prompt.
        Prompt => "prompt",
        /// The reporting process left the foreground.
        Foreground => "foreground",
        /// An older record made room for a new one.
        Evicted => "evicted",
    }
}

/// Process responsible for a terminal report.
#[derive(Clone, Copy, Debug, Deserialize)]
#[non_exhaustive]
pub struct ProcessOwner<'a> {
    /// OS process ID.
    pub pid: u32,
    /// Name Rex observed for that process.
    pub name: &'a str,
}

/// Process observed in a terminal.
#[derive(Clone, Copy, Debug, Deserialize)]
#[non_exhaustive]
pub struct TerminalProcess<'a> {
    /// OS process ID.
    pub pid: u32,
    /// Numeric user ID on Unix, or zero on Windows.
    pub user_id: u32,
    /// OS account name when available.
    pub user: Option<&'a str>,
    /// Executable or process name.
    pub name: &'a str,
    /// Resolved executable path.
    pub path: Option<&'a str>,
    /// Path used to start the executable.
    pub invoked_path: Option<&'a str>,
    /// First argument reported by the process.
    pub argv0: Option<&'a str>,
    /// Script path for an interpreter.
    pub script: Option<&'a str>,
    /// Working directory, when Rex can read it.
    pub cwd: Option<&'a str>,
}

/// Socket found by the terminal's listening-port scan.
#[derive(Clone, Copy, Debug, Deserialize)]
#[non_exhaustive]
pub struct ListeningPort<'a> {
    /// Local port number.
    pub port: u16,
    /// IP address the socket is bound to.
    pub address: &'a str,
    /// Transport name, currently `tcp`.
    pub protocol: &'a str,
    /// RFC 3339 timestamp of the first observation.
    pub first_seen_at: &'a str,
    /// Process holding the socket, when identifiable.
    pub pid: Option<u32>,
}

/// Content or retrieval information for a selection or clipboard copy.
#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[non_exhaustive]
pub struct CopiedText<'a> {
    /// Text included inline when available.
    pub text: Option<&'a str>,
    /// Stored copy ID for `clipboard_read` or `blob_read`, depending on the event.
    pub id: Option<u64>,
    /// Original UTF-8 length when reported by Rex.
    pub bytes: Option<u64>,
}

/// A program's status for one task. The root task has an empty event ID.
#[derive(Clone, Copy, Debug, Deserialize)]
#[non_exhaustive]
pub struct ProgramStatus<'a> {
    /// Path of this task within the program's status tree, omitted for the root.
    pub id: Option<&'a str>,
    /// Current task state.
    #[serde(borrow)]
    pub state: ProgramState<'a>,
    /// Input the program needs while blocked.
    #[serde(borrow)]
    pub kind: Option<BlockedKind<'a>>,
    /// Percentage complete, when reported.
    pub progress: Option<u8>,
    /// Application name as reported.
    pub app: Option<&'a str>,
    /// Application name after inheritance from parent tasks.
    pub effective_app: Option<&'a str>,
    /// Task label.
    pub title: Option<&'a str>,
    /// Status message.
    pub msg: Option<&'a str>,
    /// RFC 3339 timestamp when Rex received the report.
    pub updated_at: &'a str,
    /// Foreground process at the time of the report.
    #[serde(borrow)]
    pub owner: Option<ProcessOwner<'a>>,
}

/// Metadata about a program Rex could resume after a terminal restart.
#[derive(Clone, Copy, Debug, Deserialize)]
#[non_exhaustive]
pub struct ProgramResumeRecord<'a> {
    /// Process this record belongs to.
    #[serde(borrow)]
    pub owner: ProcessOwner<'a>,
    /// Name of the program to resume.
    pub program: &'a str,
    /// Working directory to start in, when known.
    pub cwd: Option<&'a str>,
    /// RFC 3339 timestamp of the report or detection.
    pub reported_at: &'a str,
    /// Origin such as `detected`, omitted for program reports.
    pub source: Option<&'a str>,
    /// Whether Rex would choose this record for a restart.
    #[serde(default)]
    pub chosen: bool,
    /// Whether a rule allows Rex to resume this program without prompting.
    #[serde(default)]
    pub trusted: bool,
    /// Name of the matching trust rule.
    pub rule: Option<&'a str>,
    /// Reason Rex would ask before resuming the program.
    pub untrusted_reason: Option<&'a str>,
}

/// Borrowed entries of a block report, decoded as the caller iterates.
/// Each item is a `Result` so a malformed entry can be handled independently.
#[derive(Clone, Copy, Debug)]
pub struct BlockItems<'a, T> {
    items: &'a [Value],
    field: &'static str,
    marker: PhantomData<fn() -> T>,
}

/// Borrowed entries of a terminal report.
pub type TerminalItems<'a, T> = BlockItems<'a, T>;

impl<'a, T> BlockItems<'a, T> {
    fn new(items: &'a Value, field: &'static str) -> Result<Self, EventDecodeError> {
        Ok(Self {
            items: items
                .as_array()
                .ok_or(EventDecodeError::new(field, "an array"))?,
            field,
            marker: PhantomData,
        })
    }
}

impl<'a, T: Deserialize<'a>> Iterator for BlockItems<'a, T> {
    type Item = Result<T, EventDecodeError>;

    fn next(&mut self) -> Option<Self::Item> {
        let item = self.items.split_off_first()?;
        Some(read(item, self.field, "a valid array entry"))
    }

    fn nth(&mut self, n: usize) -> Option<Self::Item> {
        self.items = self.items.get(n..).unwrap_or_default();
        self.next()
    }

    fn last(self) -> Option<Self::Item> {
        self.items
            .last()
            .map(|item| read(item, self.field, "a valid array entry"))
    }

    fn count(self) -> usize {
        self.items.len()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.items.len(), Some(self.items.len()))
    }
}

impl<'a, T: Deserialize<'a>> ExactSizeIterator for BlockItems<'a, T> {}
impl<'a, T: Deserialize<'a>> FusedIterator for BlockItems<'a, T> {}

/// An event emitted by `com.superlogical.terminal`.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum TerminalEvent<'a> {
    /// The terminal rang its bell.
    Bell,
    /// The terminal's child process exited.
    ChildExited {
        /// Process exit code, or -1 when terminated without a code.
        exit_code: i32,
        /// Explanation when available.
        error: Option<&'a str>,
    },
    /// A program copied text using OSC 52.
    ClipboardWritten(CopiedText<'a>),
    /// A program requested a desktop notification.
    DesktopNotification {
        /// Notification title, which may be empty.
        title: &'a str,
        /// Notification message.
        body: &'a str,
    },
    /// Replacement snapshot of listening ports and processes.
    PortsChanged {
        /// Completeness of this scan.
        status: PortScanStatus<'a>,
        /// Listening sockets found in this scan.
        ports: BlockItems<'a, ListeningPort<'a>>,
        /// Processes holding the sockets.
        processes: BlockItems<'a, TerminalProcess<'a>>,
        /// Whether Rex left entries out to fit the message.
        truncated: bool,
        /// Stored full scan ID for `blob_read`, when available.
        id: Option<u64>,
    },
    /// The terminal's foreground process changed.
    ProcessChanged {
        /// Per-terminal counter for process changes.
        generation: u64,
        /// New foreground process, when known.
        foreground: Option<TerminalProcess<'a>>,
        /// Ancestors between the foreground process and the terminal's program.
        ancestors: Option<BlockItems<'a, TerminalProcess<'a>>>,
    },
    /// Rex replaced the terminal's list of resumable programs.
    ProgramResumeChanged {
        /// Entire new list of resume records.
        records: BlockItems<'a, ProgramResumeRecord<'a>>,
        /// Cause of the update.
        reason: ProgramChangeReason<'a>,
    },
    /// A program status record was added or updated.
    ProgramStatusChanged {
        /// Task ID, empty for the root task.
        id: &'a str,
        /// Updated status record.
        record: ProgramStatus<'a>,
        /// Cause of the update.
        reason: ProgramChangeReason<'a>,
    },
    /// Rex removed program status records.
    ProgramStatusRemoved {
        /// IDs of the removed tasks.
        ids: BlockItems<'a, &'a str>,
        /// Cause of the removal.
        reason: ProgramChangeReason<'a>,
    },
    /// A program updated its progress indicator.
    ProgressReport {
        /// Requested display state.
        state: ProgressState<'a>,
        /// Percentage complete, when supplied.
        progress: Option<u8>,
    },
    /// A program reported a new working directory.
    PwdChanged {
        /// Directory URL or path reported by the program.
        pwd: &'a str,
        /// Reporting process, when known.
        owner: Option<ProcessOwner<'a>>,
    },
    /// The user copied a terminal selection.
    SelectionCopied(CopiedText<'a>),
    /// The terminal's dimensions changed.
    SizeChanged {
        /// Width in character cells.
        columns: u32,
        /// Height in character cells.
        rows: u32,
        /// Pixel width of one character cell.
        cell_width_px: u32,
        /// Pixel height of one character cell.
        cell_height_px: u32,
        /// Client ID whose dimensions Rex applied, if any.
        owner: Option<&'a str>,
        /// Identity of the client that requested the change, when available.
        principal: Option<Principal<'a>>,
    },
    /// A program changed the terminal title.
    TitleChanged {
        /// New terminal title.
        title: &'a str,
        /// Reporting process, when known.
        owner: Option<ProcessOwner<'a>>,
    },
    /// The user clicked a link printed by a program.
    UrlClicked {
        /// URL as printed by the program.
        url: &'a str,
    },
    /// An event name introduced by a newer terminal creator.
    Unknown(RawEvent<'a>),
}

// A serde struct also accepts a positional array. Rex only sends named records.
fn read<'a, T: Deserialize<'a>>(
    val: &'a Value,
    field: &'static str,
    expected: &'static str,
) -> Result<T, EventDecodeError> {
    if val.is_array() {
        return Err(EventDecodeError::new(field, expected));
    }
    T::deserialize(val).map_err(|_| EventDecodeError::new(field, expected))
}

fn required<'a, T: Deserialize<'a>>(
    p: &'a Value,
    name: &'static str,
    expected: &'static str,
) -> Result<T, EventDecodeError> {
    read(value(p, name)?, name, expected)
}

fn optional<'a, T: Deserialize<'a>>(
    p: &'a Value,
    name: &'static str,
    expected: &'static str,
) -> Result<Option<T>, EventDecodeError> {
    p.get(name)
        .filter(|v| !v.is_null())
        .map(|v| read(v, name, expected))
        .transpose()
}

fn items<'a, T>(p: &'a Value, name: &'static str) -> Result<BlockItems<'a, T>, EventDecodeError> {
    BlockItems::new(value(p, name)?, name)
}

fn optional_items<'a, T>(
    p: &'a Value,
    name: &'static str,
) -> Result<Option<BlockItems<'a, T>>, EventDecodeError> {
    p.get(name)
        .filter(|v| !v.is_null())
        .map(|v| BlockItems::new(v, name))
        .transpose()
}

fn copied(p: &Value) -> Result<CopiedText<'_>, EventDecodeError> {
    if p.is_null() {
        return Ok(CopiedText::default());
    }
    read(p, "payload", "a clipboard or selection object")
}

impl<'a> BlockEvent<'a> {
    /// Interpret a terminal event, returning `Ok(None)` for another block creator.
    /// New terminal names yield [`TerminalEvent::Unknown`].
    ///
    /// # Errors
    /// Reports fields of known events with missing or malformed data. Variable-length
    /// lists decode their entries on demand through [`BlockItems`].
    pub fn terminal(&self) -> Result<Option<TerminalEvent<'a>>, EventDecodeError> {
        if self.creator_name != "com.superlogical.terminal" {
            return Ok(None);
        }
        let p = self.payload;
        let event = match self.name {
            "bell" => {
                if !p.is_null() && !p.is_object() {
                    return Err(EventDecodeError::new("payload", "a bell object"));
                }
                TerminalEvent::Bell
            }
            "child_exited" => TerminalEvent::ChildExited {
                exit_code: required(p, "exit_code", "a signed 32-bit exit code")?,
                error: optional_string(p, "error")?,
            },
            "clipboard_written" => TerminalEvent::ClipboardWritten(copied(p)?),
            "desktop_notification" => TerminalEvent::DesktopNotification {
                title: string(p, "title")?,
                body: string(p, "body")?,
            },
            "ports_changed" => TerminalEvent::PortsChanged {
                status: string(p, "status")?.into(),
                ports: items(p, "ports")?,
                processes: items(p, "processes")?,
                truncated: optional(p, "truncated", "a boolean")?.unwrap_or(false),
                id: optional(p, "id", "an unsigned integer")?,
            },
            "process_changed" => TerminalEvent::ProcessChanged {
                generation: unsigned(p, "generation")?,
                foreground: required(p, "foreground", "a process record or null")?,
                ancestors: optional_items(p, "ancestors")?,
            },
            "program_resume_changed" => TerminalEvent::ProgramResumeChanged {
                records: items(p, "records")?,
                reason: string(p, "reason")?.into(),
            },
            "program_status_changed" => TerminalEvent::ProgramStatusChanged {
                id: string(p, "id")?,
                record: required(p, "record", "a program status record")?,
                reason: string(p, "reason")?.into(),
            },
            "program_status_removed" => TerminalEvent::ProgramStatusRemoved {
                ids: items(p, "ids")?,
                reason: string(p, "reason")?.into(),
            },
            "progress_report" => TerminalEvent::ProgressReport {
                state: string(p, "state")?.into(),
                progress: optional(p, "progress", "an unsigned byte")?,
            },
            "pwd_changed" => TerminalEvent::PwdChanged {
                pwd: string(p, "pwd")?,
                owner: optional(p, "owner", "a process owner")?,
            },
            "selection_copied" => TerminalEvent::SelectionCopied(copied(p)?),
            "size_changed" => TerminalEvent::SizeChanged {
                columns: required(p, "columns", "an unsigned 32-bit integer")?,
                rows: required(p, "rows", "an unsigned 32-bit integer")?,
                cell_width_px: required(p, "cell_width_px", "an unsigned 32-bit integer")?,
                cell_height_px: required(p, "cell_height_px", "an unsigned 32-bit integer")?,
                owner: required(p, "owner", "a client ID or null")?,
                principal: p
                    .get("principal")
                    .filter(|v| !v.is_null())
                    .map(Principal::decode)
                    .transpose()?,
            },
            "title_changed" => TerminalEvent::TitleChanged {
                title: string(p, "title")?,
                owner: optional(p, "owner", "a process owner")?,
            },
            "url_clicked" => TerminalEvent::UrlClicked {
                url: string(p, "url")?,
            },
            name => TerminalEvent::Unknown(RawEvent {
                kind: name,
                payload: p,
            }),
        };
        Ok(Some(event))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn terminal<'a>(
        name: &'a str,
        payload: &'a Value,
    ) -> Result<TerminalEvent<'a>, EventDecodeError> {
        Ok(BlockEvent {
            block_id: "block:1",
            creator_name: "com.superlogical.terminal",
            name,
            payload,
        }
        .terminal()?
        .unwrap())
    }

    #[test]
    fn distinguishes_creators_unknown_names_and_bad_payloads() {
        let custom = json!({"block_id":"b","creator_name":"other","name":"bell","payload":17});
        let block = decode(&custom).unwrap();
        assert_eq!(block.payload, &17);
        assert!(block.terminal().unwrap().is_none());

        let data = json!([1, 2]);
        assert!(
            matches!(terminal("new_event", &data).unwrap(), TerminalEvent::Unknown(raw)
            if raw.kind == "new_event" && raw.payload == &data)
        );
        assert!(terminal("bell", &data).is_err());
        assert!(terminal("title_changed", &json!({"title":1})).is_err());

        let empty =
            json!({"block_id":"b","creator_name":"com.superlogical.terminal","name":"bell"});
        assert!(matches!(
            decode(&empty).unwrap().terminal().unwrap(),
            Some(TerminalEvent::Bell)
        ));
        assert!(decode(&json!({"block_id":"b","name":"bell"})).is_err());
    }

    #[test]
    fn reports_exit_status_copies_and_notifications() {
        assert!(matches!(
            terminal("child_exited", &json!({"exit_code":-1,"error":"signal"})).unwrap(),
            TerminalEvent::ChildExited {
                exit_code: -1,
                error: Some("signal")
            }
        ));
        assert!(matches!(
            terminal("clipboard_written", &Value::Null).unwrap(),
            TerminalEvent::ClipboardWritten(CopiedText {
                text: None,
                bytes: None,
                ..
            })
        ));
        assert!(matches!(
            terminal("clipboard_written", &json!({"text":"résumé","bytes":8})).unwrap(),
            TerminalEvent::ClipboardWritten(CopiedText {
                text: Some("résumé"),
                bytes: Some(8),
                ..
            })
        ));
        assert!(matches!(
            terminal("selection_copied", &json!({"bytes":50000,"id":3})).unwrap(),
            TerminalEvent::SelectionCopied(CopiedText {
                text: None,
                bytes: Some(50000),
                id: Some(3)
            })
        ));
        assert!(matches!(
            terminal("desktop_notification", &json!({"title":"","body":"ready"})).unwrap(),
            TerminalEvent::DesktopNotification {
                title: "",
                body: "ready"
            }
        ));
        assert!(matches!(
            terminal("url_clicked", &json!({"url":"https://example.org"})).unwrap(),
            TerminalEvent::UrlClicked {
                url: "https://example.org"
            }
        ));
        assert!(terminal("clipboard_written", &json!({"bytes":-1})).is_err());
    }

    #[test]
    fn distinguishes_process_and_client_ownership() {
        let dir = json!({"pwd":"file:///tmp","owner":{"pid":51,"name":"sh"}});
        assert!(matches!(
            terminal("pwd_changed", &dir).unwrap(),
            TerminalEvent::PwdChanged {
                pwd: "file:///tmp",
                owner: Some(ProcessOwner {
                    pid: 51,
                    name: "sh"
                })
            }
        ));
        assert!(matches!(
            terminal("title_changed", &json!({"title":"shell","owner":null})).unwrap(),
            TerminalEvent::TitleChanged {
                title: "shell",
                owner: None
            }
        ));
        let size = json!({"columns":43,"rows":11,"cell_width_px":8,"cell_height_px":16,
            "owner":"client:a","principal":{"kind":"peer","transport":"unix","display":"uid 1000"}});
        assert!(matches!(
            terminal("size_changed", &size).unwrap(),
            TerminalEvent::SizeChanged {
                columns: 43,
                rows: 11,
                owner: Some("client:a"),
                principal: Some(_),
                ..
            }
        ));
        assert!(matches!(
            terminal(
                "progress_report",
                &json!({"state":"busy_soon","progress":null})
            )
            .unwrap(),
            TerminalEvent::ProgressReport {
                state: ProgressState::Unknown("busy_soon"),
                progress: None
            }
        ));
        let mut server_size = size;
        server_size["owner"] = Value::Null;
        server_size.as_object_mut().unwrap().remove("principal");
        assert!(matches!(
            terminal("size_changed", &server_size).unwrap(),
            TerminalEvent::SizeChanged {
                owner: None,
                principal: None,
                ..
            }
        ));
        server_size.as_object_mut().unwrap().remove("owner");
        assert_eq!(
            terminal("size_changed", &server_size).unwrap_err().field,
            "owner"
        );

        assert!(terminal("progress_report", &json!({"state":"set","progress":256})).is_err());
    }

    #[test]
    fn decodes_ports_processes_and_nullable_foreground() {
        let process = json!({"pid":72,"user_id":42,"name":"node"});
        let data = json!({"status":"partial","ports":[{"port":8080,"address":"::","protocol":"tcp",
            "first_seen_at":"2026-01-01T10:00:00Z","pid":72}],"processes":[process]});
        let TerminalEvent::PortsChanged {
            status,
            mut ports,
            mut processes,
            truncated,
            ..
        } = terminal("ports_changed", &data).unwrap()
        else {
            panic!()
        };
        assert_eq!(status, PortScanStatus::Partial);
        assert_eq!(ports.next().unwrap().unwrap().port, 8080);
        assert_eq!(processes.next().unwrap().unwrap().pid, 72);
        assert!(!truncated);

        let change = json!({"generation":3,"foreground":process});
        assert!(matches!(
            terminal("process_changed", &change).unwrap(),
            TerminalEvent::ProcessChanged {
                generation: 3,
                foreground: Some(TerminalProcess { name: "node", .. }),
                ancestors: None
            }
        ));
        assert!(matches!(
            terminal(
                "process_changed",
                &json!({"generation":3,"foreground":null})
            )
            .unwrap(),
            TerminalEvent::ProcessChanged {
                foreground: None,
                ..
            }
        ));
        assert!(terminal("process_changed", &json!({"generation":4})).is_err());
    }

    #[test]
    fn decodes_program_reports_and_validates_list_entries_on_demand() {
        let record =
            json!({"state":"blocked","kind":"permission","updated_at":"2026-12-01T00:00:00Z"});
        let data = json!({"id":"","record":record,"reason":"report"});
        assert!(matches!(
            terminal("program_status_changed", &data).unwrap(),
            TerminalEvent::ProgramStatusChanged {
                id: "",
                record: ProgramStatus {
                    state: ProgramState::Blocked,
                    kind: Some(BlockedKind::Permission),
                    ..
                },
                reason: ProgramChangeReason::Report
            }
        ));

        let removed = json!({"ids":["", false, "build/test"],"reason":"foreground"});
        let TerminalEvent::ProgramStatusRemoved { mut ids, reason } =
            terminal("program_status_removed", &removed).unwrap()
        else {
            panic!()
        };
        assert_eq!(reason, ProgramChangeReason::Foreground);
        assert_eq!(ids.count(), 3);
        assert_eq!(ids.last().unwrap().unwrap(), "build/test");
        let mut tail = ids;
        assert_eq!(tail.nth(2).unwrap().unwrap(), "build/test");
        assert!(tail.next().is_none());
        let mut exhausted = ids;
        assert!(exhausted.nth(usize::MAX).is_none());
        assert_eq!(exhausted.len(), 0);
        assert_eq!(ids.len(), 3);
        assert_eq!(ids.next().unwrap().unwrap(), "");
        assert!(ids.next().unwrap().is_err());
        assert_eq!(ids.next().unwrap().unwrap(), "build/test");
        assert!(ids.next().is_none());

        let resumed = json!({"reason":"detected","records":[{"owner":{"pid":7,"name":"test"},
            "program":"test","reported_at":"2026-12-01T00:00:00Z","chosen":true}]});
        let TerminalEvent::ProgramResumeChanged {
            mut records,
            reason,
        } = terminal("program_resume_changed", &resumed).unwrap()
        else {
            panic!()
        };
        assert_eq!(reason, ProgramChangeReason::Detected);
        let record = records.next().unwrap().unwrap();
        assert_eq!(record.owner.pid, 7);
        assert!(record.chosen);
        assert!(!record.trusted);
    }
}
