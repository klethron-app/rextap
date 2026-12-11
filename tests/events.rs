//! Exercise the public event views with revision 41 control payloads.

use rextap::{
    ActionOrigin, ActionOutcome, ActionRequest, Event, EventView, RawEvent, SessionEvent, Value,
    client::Transport,
};
use serde::Deserialize;
use serde_json::json;

fn event(kind: &str, payload: Value) -> Event {
    Event {
        seq: 1,
        kind: kind.to_owned(),
        payload,
    }
}

#[test]
fn action_context_and_arguments_borrow_from_the_event() {
    #[derive(Deserialize)]
    struct Args<'a> {
        text: &'a str,
    }

    let client = json!({"client_id":"c1","info":{"name":"rex"},
        "principal":{"kind":"peer","transport":"unix","display":"uid 1000","uid":1000}});
    let invoked = event(
        "client_perform_requested",
        json!({
            "action":"echo","call_id":"42","requester":client,"args":{"text":"hello"},"block_id":"b","session_id":"s","origin":"palette"
        }),
    );
    let EventView::ActionRequested {
        request: call,
        session_id,
        block_id,
        origin,
        requester,
    } = invoked.view().unwrap()
    else {
        panic!()
    };
    assert_eq!(call.args_as::<Args>().unwrap().unwrap().text, "hello");
    assert_eq!(requester.unwrap().principal.transport, Transport::Unix);
    assert_eq!(
        (block_id, session_id, origin),
        (Some("b"), Some("s"), ActionOrigin::Palette)
    );
    assert!(call.args_as::<u32>().is_err());

    let result = event(
        "client_performed",
        json!({"client_id":"target","action":"echo",
        "requester":client,"outcome":"refused","error":{"code":"refused","message":"disabled"}}),
    );
    assert!(matches!(result.view(), Ok(EventView::ActionPerformed {
        client_id: "target", outcome: ActionOutcome::Refused, error: Some(f), ..
    }) if f.code == "refused" && f.message == "disabled"));

    let invoked = event(
        "client_perform_requested",
        json!({"action":"ping","call_id":"43"}),
    );
    let call = invoked.action().unwrap();
    assert!(call.args_as::<Args>().unwrap().is_none());
    assert!(matches!(
        invoked.view(),
        Ok(EventView::ActionRequested {
            origin: ActionOrigin::Api,
            requester: None,
            ..
        })
    ));
}

#[test]
fn action_remains_answerable_when_optional_metadata_is_incomplete() {
    let ev = event(
        "client_perform_requested",
        json!({
            "action":"echo", "call_id":"c1", "args":{"message":"hello"},
            "requester":{"client_id":"c2"}
        }),
    );
    let ActionRequest {
        call_id,
        name,
        args,
    } = ev.action().unwrap();
    assert_eq!((call_id, name), ("c1", "echo"));
    assert_eq!(args.unwrap()["message"], "hello");
    assert_eq!(ev.view().unwrap_err().field, "principal");
}

#[test]
fn server_wide_lifecycle_and_settings_events() {
    let created = event(
        "session_created",
        json!({"session":{"session_id":"s","label":"work"}}),
    );
    assert!(matches!(
        created.view(),
        Ok(EventView::SessionCreated {
            session_id: "s",
            label: "work"
        })
    ));
    for before in [None, Some("next")] {
        let moved = event(
            "session_moved",
            json!({"session_id":"s","before_session_id":before}),
        );
        assert!(
            matches!(moved.view(), Ok(EventView::SessionMoved{session_id:"s", before_session_id}) if before_session_id == before)
        );
    }
    let destroyed = event("session_destroyed", json!({"session_id":"s"}));
    assert!(matches!(
        destroyed.view(),
        Ok(EventView::SessionDestroyed { session_id: "s" })
    ));
    let client = json!({"client":{"client_id":"c","connected_at":"2026-12-11T12:00:00Z",
        "principal":{"kind":"peer","transport":"unix","display":"uid 1000"},"connection_state":"lost"}});
    for kind in ["client_joined", "client_changed"] {
        let ev = event(kind, client.clone());
        assert!(
            matches!(ev.view(), Ok(EventView::ClientJoined(c) | EventView::ClientChanged(c)) if c.client_id == "c" && c.connection_state == Some(rextap::ConnectionState::Lost))
        );
    }
    assert!(matches!(
        event("client_left", json!({"client_id":"c"})).view(),
        Ok(EventView::ClientLeft { client_id: "c" })
    ));
    assert!(matches!(
        event("keymap_changed", json!({"generation":3,"hash":"abc"})).view(),
        Ok(EventView::KeymapChanged {
            generation: 3,
            hash: "abc"
        })
    ));
    assert!(matches!(
        event("hosts_changed", json!({"hash":"ef"})).view(),
        Ok(EventView::HostsChanged { hash: "ef" })
    ));
    assert!(matches!(
        event("tailscale_status_changed", Value::Null).view(),
        Ok(EventView::TailscaleStatusChanged)
    ));
    assert!(matches!(
        event(
            "event_dropped",
            json!({"event_type":"block_event","size":20})
        )
        .view(),
        Ok(EventView::EventDropped {
            event_type: "block_event",
            size: 20,
            session_id: None
        })
    ));
}

#[test]
fn unknowns_survive_at_each_level_and_malformed_fields_are_named() {
    let ev = event("future", json!([1, 2]));
    assert!(
        matches!(ev.view(), Ok(EventView::Unknown(RawEvent{kind:"future",payload})) if payload == &ev.payload)
    );
    let ev = event(
        "session_event",
        json!({"session_id":"s","event":{"type":"future","payload":42}}),
    );
    assert!(
        matches!(ev.view(), Ok(EventView::Session{event:SessionEvent::Unknown(raw),..}) if raw.payload == 42)
    );
    let ev = event(
        "session_event",
        json!({"session_id":"s","event":{"type":"block_event","payload":{
            "block_id":"b","creator_name":"other","name":"repaint","payload":{"frame":7}
        }}}),
    );
    let EventView::Session {
        event: SessionEvent::Block(block),
        ..
    } = ev.view().unwrap()
    else {
        panic!()
    };
    assert!(block.terminal().unwrap().is_none());
    assert_eq!(block.payload["frame"], 7);
    let broken = event(
        "session_created",
        json!({"session":{"session_id":"s","label":true}}),
    );
    assert_eq!(broken.view().unwrap_err().field, "label");
    assert_eq!(broken.payload["session"]["label"], true);
}

#[test]
fn json_output_keeps_the_control_envelope_and_unknown_payload() {
    let ev = event("future", json!({"message":"one\ntwo","extra":[42]}));
    let line = serde_json::to_string(&ev).unwrap();
    assert_eq!(line.lines().count(), 1);
    assert_eq!(
        serde_json::from_str::<Value>(&line).unwrap(),
        json!({"type":"event","seq":1,"payload":{"type":"future","payload":ev.payload}})
    );
}

#[test]
fn terminal_shortcut_keeps_source_ids_and_filters_unrelated_events() {
    fn report(creator: &str, name: &str) -> Event {
        event(
            "session_event",
            json!({"session_id":"s","event":{"type":"block_event","payload":{
                "block_id":"b","creator_name":creator,"name":name
            }}}),
        )
    }
    let bell = report("com.superlogical.terminal", "bell");
    let report_view = bell.terminal().unwrap().unwrap();
    assert_eq!((report_view.session_id, report_view.block_id), ("s", "b"));
    assert!(matches!(report_view.event, rextap::TerminalEvent::Bell));
    assert!(
        report("other.creator", "bell")
            .terminal()
            .unwrap()
            .is_none()
    );
    assert!(
        event("client_joined", Value::Null)
            .terminal()
            .unwrap()
            .is_none()
    );
    assert!(
        report("com.superlogical.terminal", "child_exited")
            .terminal()
            .is_err()
    );
}
