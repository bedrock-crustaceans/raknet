use crate::protocol::error::RakCodecError;
use crate::session::error::RakSessionError;
use std::time::SystemTimeError;
use thiserror::Error;

#[derive(Debug, Error)]
/// Errors returned by [`RakServer`](crate::prelude::RakServer).
pub enum RakServerError {
    #[error("Refusing connection, reason: {0}")]
    /// A connection request was refused for a port mismatch or an MTU outside the configured range.
    RefusingConnection(String),
    #[error("Unexpected: {0}")]
    /// Catch-all with a message; not currently returned by the server.
    Unexpected(String),
    #[error("RakSessionError: {0}")]
    /// A pending session failed.
    RakSessionError(#[from] RakSessionError),
    #[error("RakCodecError: {0}")]
    /// A received packet could not be decoded.
    RakCodecError(#[from] RakCodecError),
    #[error("SystemTimeError: {0}")]
    /// The supplied time was before the Unix epoch.
    SystemTimeError(#[from] SystemTimeError),
}
