use serde::Deserialize;

use super::{
    BlockEvent, BlockItems, EventDecodeError, TerminalEvent, optional, optional_items, required,
};
use crate::{
    Value,
    fields::{optional_string, string, unsigned},
};

wire_enum! {
    /// Kind of audio device the block provides on the server.
    pub enum AudioFlavor {
        /// Receives audio from the owner for a server-side program to record.
        Microphone => "microphone",
        /// Sends audio from a server-side program to the owner.
        Speaker => "speaker",
    }
}

wire_enum! {
    /// Audio implementation selected by the server.
    pub enum AudioBackend {
        /// Rex has yet to report a backend.
        Unspecified => "",
        /// Rex uses the macOS audio driver.
        CoreAudioDriver => "coreaudio_driver",
        /// Rex uses an audio pipe.
        PipeSource => "pipe_source",
        /// No audio backend is available.
        None => "none",
    }
}

/// The client that owns an audio block and can open its audio stream.
#[derive(Clone, Copy, Debug, Deserialize)]
#[non_exhaustive]
pub struct AudioSource<'a> {
    /// ID of the owner.
    pub client_id: &'a str,
    /// Whether the owner's audio stream is open.
    pub streaming: bool,
}

/// An issue affecting the audio device.
#[derive(Clone, Copy, Debug, Deserialize)]
#[non_exhaustive]
pub struct AudioProblem<'a> {
    /// Server-defined problem code, such as `driver_not_installed`.
    pub code: &'a str,
    /// Description the client can show to a person.
    pub message: &'a str,
}

/// Current state of a Rex microphone or speaker on the server.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct AudioStatus<'a> {
    /// Device and audio direction.
    pub flavor: AudioFlavor<'a>,
    /// Whether audio can reach the device.
    pub ready: bool,
    /// Audio implementation in use.
    pub backend: AudioBackend<'a>,
    /// Device name visible to programs on the server, when available.
    pub device: Option<&'a str>,
    /// Whether a program is recording from the device.
    pub listening: bool,
    /// Whether a program is playing audio into the device.
    pub playing: bool,
    /// Current owner and stream state, when an owner exists.
    pub source: Option<AudioSource<'a>>,
    /// Issues affecting readiness, when reported.
    pub problems: Option<BlockItems<'a, AudioProblem<'a>>>,
}

impl<'a> AudioStatus<'a> {
    fn decode(p: &'a Value) -> Result<Self, EventDecodeError> {
        Ok(Self {
            flavor: string(p, "flavor")?.into(),
            ready: required(p, "ready", "a boolean")?,
            backend: string(p, "backend")?.into(),
            device: optional_string(p, "device")?,
            listening: required(p, "listening", "a boolean")?,
            playing: optional(p, "playing", "a boolean")?.unwrap_or(false),
            source: optional(p, "source", "an audio source")?,
            problems: optional_items(p, "problems")?,
        })
    }
}

/// An event interpreted according to the block creator that emitted it.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum BlockEventView<'a> {
    /// A terminal reported a change such as a bell, title, or program exit.
    Terminal(TerminalEvent<'a>),
    /// The state of a microphone or speaker changed.
    AudioStatusChanged(AudioStatus<'a>),
    /// The onboarding walkthrough moved to a different step.
    OnboardingStepChanged {
        /// Walkthrough generation after the change.
        generation: u64,
        /// Step name, or `None` for the beginning of the walkthrough.
        step: Option<&'a str>,
    },
    /// A listening tunnel accepted a connection for its owner to handle.
    TunnelConnectionRequested {
        /// Reference the owner can pass to `data.connect` to open the byte stream.
        stream_ref: &'a str,
        /// Remote address and port, or the empty string for a Unix socket.
        peer: &'a str,
        /// ID of the client Rex selected to open the stream.
        client_id: &'a str,
    },
    /// Event from another creator, or a new event name in a non-terminal creator.
    Unknown(BlockEvent<'a>),
}

impl<'a> BlockEvent<'a> {
    /// Decode this creator's event while borrowing its payload.
    /// Terminal extensions use [`TerminalEvent::Unknown`]. Other unrecognized
    /// events keep their creator, name, and payload in [`BlockEventView::Unknown`].
    ///
    /// # Errors
    /// Reports missing or malformed fields of a known event. List entries are
    /// validated when read from [`BlockItems`].
    pub fn view(&self) -> Result<BlockEventView<'a>, EventDecodeError> {
        if let Some(terminal) = self.terminal()? {
            return Ok(BlockEventView::Terminal(terminal));
        }
        let p = self.payload;
        Ok(match (self.creator_name, self.name) {
            ("com.superlogical.audio", "status_changed") => {
                BlockEventView::AudioStatusChanged(AudioStatus::decode(p)?)
            }
            ("com.superlogical.onboarding", "step_changed") => {
                BlockEventView::OnboardingStepChanged {
                    generation: unsigned(p, "generation")?,
                    step: optional_string(p, "step")?.filter(|s| !s.is_empty()),
                }
            }
            ("com.superlogical.tunnel", "connection_requested") => {
                BlockEventView::TunnelConnectionRequested {
                    stream_ref: string(p, "ref")?,
                    peer: string(p, "peer")?,
                    client_id: string(p, "client")?,
                }
            }
            _ => BlockEventView::Unknown(*self),
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn view<'a>(
        creator: &'a str,
        name: &'a str,
        payload: &'a Value,
    ) -> Result<BlockEventView<'a>, EventDecodeError> {
        BlockEvent {
            block_id: "block:1",
            creator_name: creator,
            name,
            payload,
        }
        .view()
    }

    #[test]
    fn audio_status_borrows_its_owner_and_problems() {
        let p = json!({"flavor":"microphone","ready":false,"backend":"","listening":false,
            "source":{"client_id":"client:1","streaming":false},
            "problems":[{"code":"starting","message":"Rex is setting up the microphone."}]});
        let BlockEventView::AudioStatusChanged(audio) =
            view("com.superlogical.audio", "status_changed", &p).unwrap()
        else {
            panic!()
        };
        assert_eq!(audio.flavor, AudioFlavor::Microphone);
        assert_eq!(audio.backend, AudioBackend::Unspecified);
        assert!(!audio.playing);
        assert_eq!(audio.source.unwrap().client_id, "client:1");
        assert_eq!(
            audio.problems.unwrap().next().unwrap().unwrap().code,
            "starting"
        );

        let mut p = json!({"flavor":"speaker","ready":true,"backend":"future","listening":false,
            "playing":true,"source":null,"problems":null});
        let BlockEventView::AudioStatusChanged(audio) =
            view("com.superlogical.audio", "status_changed", &p).unwrap()
        else {
            panic!()
        };
        assert!(audio.playing);
        assert_eq!(audio.backend, AudioBackend::Unknown("future"));
        assert!(audio.source.is_none() && audio.problems.is_none());
        p["playing"] = json!(1);
        assert_eq!(
            view("com.superlogical.audio", "status_changed", &p)
                .unwrap_err()
                .field,
            "playing"
        );
    }

    #[test]
    fn onboarding_and_tunnel_events_match_their_creator() {
        for p in [json!({"generation":2}), json!({"generation":2,"step":""})] {
            assert!(matches!(
                view("com.superlogical.onboarding", "step_changed", &p).unwrap(),
                BlockEventView::OnboardingStepChanged {
                    generation: 2,
                    step: None
                }
            ));
        }
        assert!(matches!(
            view(
                "com.superlogical.onboarding",
                "step_changed",
                &json!({"generation":3,"step":"theme"})
            )
            .unwrap(),
            BlockEventView::OnboardingStepChanged {
                generation: 3,
                step: Some("theme")
            }
        ));
        assert!(matches!(
            view(
                "com.superlogical.tunnel",
                "connection_requested",
                &json!({"ref":"conn:r","peer":"","client":"client:1"})
            )
            .unwrap(),
            BlockEventView::TunnelConnectionRequested {
                stream_ref: "conn:r",
                peer: "",
                client_id: "client:1"
            }
        ));
        assert!(
            view(
                "com.superlogical.tunnel",
                "connection_requested",
                &json!({"ref":"conn:r"})
            )
            .is_err()
        );

        assert!(
            matches!(view("custom","status_changed",&Value::Null).unwrap(),
            BlockEventView::Unknown(block) if block.creator_name == "custom" && block.name == "status_changed")
        );
        assert!(matches!(
            view("com.superlogical.terminal", "bell", &Value::Null).unwrap(),
            BlockEventView::Terminal(TerminalEvent::Bell)
        ));
    }
}
