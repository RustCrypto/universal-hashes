//! Software implementations of the Poly1305 state machine.

#[cfg(any(test, not(target_pointer_width = "64")))]
mod soft32;

#[cfg(target_pointer_width = "64")]
mod soft64;

#[cfg(not(target_pointer_width = "64"))]
pub(crate) use soft32::State;

#[cfg(target_pointer_width = "64")]
pub(crate) use soft64::State;
