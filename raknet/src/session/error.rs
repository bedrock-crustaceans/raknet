use crate::protocol::error::RakCodecError;
use std::time::SystemTimeError;
use thiserror::Error;

#[derive(Debug, Error)]
/// Errors returned by [`RakSession`](crate::prelude::RakSession).
pub enum RakSessionError {
    #[error("RakCodecError: {0}")]
    /// A received packet could not be decoded.
    RakCodecError(#[from] RakCodecError),
    #[error("SystemTimeError: {0}")]
    /// The supplied time was before the Unix epoch.
    SystemTimeError(#[from] SystemTimeError),
    #[error("Closed")]
    /// The session is disconnected, or closing and no longer accepting sends.
    Closed,
    #[error("message of {0} bytes exceeds the send limit")]
    /// The message is larger than `RakSession::max_message_len`.
    MessageSizeExceeded(usize),
    #[error("ordering channel {0} exceeds the 32 channels")]
    /// The ordering channel is not in `0..32`.
    OrderChannelExceeded(u8),
    #[error("frame of {0} bytes exceeds the datagram size")]
    /// A frame does not fit in one datagram.
    FrameSizeExceeded(usize),
    #[error("message is empty")]
    /// The message has no bytes.
    EmptyMessage,
    #[error("message id {0:#04x} is reserved for RakNet, user ids start at 0x86")]
    /// The first byte is in the reserved range `0x00..=0x85`.
    ReservedPacketId(u8),
}
