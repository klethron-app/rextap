use serde::{Serialize, Serializer};

use crate::{Error, Tap};

/// A Rex error code for declining a client action with [`Tap::reply_error`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum ActionErrorCode {
    /// The client chose to decline the action.
    Refused,
    /// The client cannot perform this action.
    NotSupported,
    /// The client encountered an internal error while performing the action.
    Internal,
}

impl ActionErrorCode {
    /// The code transmitted in a `client.reply` request.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::NotSupported => "not_supported",
            Self::Internal => "internal",
        }
    }
}

impl AsRef<str> for ActionErrorCode {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

fn serialize_action_names<S: Serializer>(names: &[&str], serializer: S) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Action<'a> {
        name: &'a str,
    }

    serializer.collect_seq(names.iter().map(|&name| Action { name }))
}

impl Tap {
    /// Replace the action names advertised by this client. Other clients can
    /// discover them with `client.inspect` and invoke them with `client.perform`.
    /// An empty slice clears the declaration.
    ///
    /// # Errors
    /// Returns an error if Rex rejects the declaration or communication fails.
    pub fn set_actions(&mut self, names: &[&str]) -> Result<(), Error> {
        #[derive(Serialize)]
        struct Keymap<'a> {
            server_actions: &'static str,
            #[serde(serialize_with = "serialize_action_names")]
            actions: &'a [&'a str],
        }

        self.request(
            "client.keymap",
            Keymap {
                server_actions: "none",
                actions: names,
            },
        )
    }

    /// Answer an action with a JSON-serializable result and wait for Rex to acknowledge it.
    /// Use `&()` for an action with no result.
    ///
    /// # Errors
    /// A result that cannot be encoded as JSON returns [`Error::Json`]. The call can be retried.
    /// Also returns an error if the call expired, Rex rejects the result, or communication fails.
    pub fn reply<T: Serialize + ?Sized>(&mut self, call_id: &str, result: &T) -> Result<(), Error> {
        #[derive(Serialize)]
        struct Reply<'a, T: ?Sized> {
            call_id: &'a str,
            result: &'a T,
        }
        self.request("client.reply", Reply { call_id, result })
    }

    /// Decline an action with an [`ActionErrorCode`] and a message for the caller.
    /// A wire-format code can also be supplied as a string.
    ///
    /// # Errors
    /// Returns an error if the call expired, Rex rejects the reply, or communication fails.
    pub fn reply_error(
        &mut self,
        call_id: &str,
        code: impl AsRef<str>,
        message: &str,
    ) -> Result<(), Error> {
        #[derive(Serialize)]
        struct Failure<'a> {
            code: &'a str,
            message: &'a str,
        }

        #[derive(Serialize)]
        struct Reply<'a> {
            call_id: &'a str,
            error: Failure<'a>,
        }

        self.request(
            "client.reply",
            Reply {
                call_id,
                error: Failure {
                    code: code.as_ref(),
                    message,
                },
            },
        )
    }
}
