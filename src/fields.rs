use crate::Value;

/// A field in a known event was missing or had an unexpected JSON type.
/// The original [`crate::Event`] remains available for inspection.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("expected {expected} in Rex event field `{field}`")]
pub struct EventDecodeError {
    /// Rex field name, such as `window_id`.
    pub field: &'static str,
    /// Description of the value the field should hold.
    pub expected: &'static str,
}

impl EventDecodeError {
    pub(crate) const fn new(field: &'static str, expected: &'static str) -> Self {
        Self { field, expected }
    }
}

pub(crate) fn value<'a>(p: &'a Value, field: &'static str) -> Result<&'a Value, EventDecodeError> {
    p.get(field).ok_or(EventDecodeError::new(field, "a value"))
}

pub(crate) fn string<'a>(p: &'a Value, field: &'static str) -> Result<&'a str, EventDecodeError> {
    p.get(field)
        .and_then(Value::as_str)
        .ok_or(EventDecodeError::new(field, "a string"))
}

pub(crate) fn optional_string<'a>(
    p: &'a Value,
    field: &'static str,
) -> Result<Option<&'a str>, EventDecodeError> {
    match p.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_str()
            .map(Some)
            .ok_or(EventDecodeError::new(field, "a string")),
    }
}

pub(crate) fn unsigned(p: &Value, field: &'static str) -> Result<u64, EventDecodeError> {
    p.get(field)
        .and_then(Value::as_u64)
        .ok_or(EventDecodeError::new(field, "an unsigned integer"))
}
