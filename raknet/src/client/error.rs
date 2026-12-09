use crate::prelude::RakSessionError;
use crate::protocol::error::RakCodecError;
use std::net::SocketAddr;
use std::time::SystemTimeError;
use thiserror::Error;

#[derive(Debug, Error)]
/// Errors returned by [`RakClient`](crate::prelude::RakClient) and its transports.
pub enum RakClientError {
    #[error("RakCodecError: {0}")]
    /// A received packet could not be decoded.
    RakCodecError(#[from] RakCodecError),
    #[error("RakSessionError: {0}")]
    /// The underlying session failed.
    RakSessionError(#[from] RakSessionError),
    #[error("SystemTimeError: {0}")]
    /// The supplied time was before the Unix epoch.
    SystemTimeError(#[from] SystemTimeError),
    #[error("Security Unsupported")]
    /// The server requires RakNet's encrypted connections, which are not supported.
    SecurityUnsupported,
    #[error("Connection Failed")]
    /// The connect timed out, ran out of attempts, or the session closed before connecting.
    ConnectionFailed,
    #[error("Connection Attempt Failed")]
    /// The server rejected the connection request.
    ConnectionAttemptFailed,
    #[error("Incompatible Protocol")]
    /// The server does not support the offered protocol version.
    IncompatibleProtocol,
    #[error("Already Connected")]
    /// A connect was requested while not idle, or the server reports this address is already connected.
    AlreadyConnected,
    #[error("Recently Connected")]
    /// The server refused because this address disconnected moments ago.
    RecentlyConnected,
    #[error("Connection Banned")]
    /// The server has banned this address.
    ConnectionBanned,
    #[error("Invalid Password")]
    /// The server expects a different password.
    InvalidPassword,
    #[error("No Free Incoming Connections")]
    /// The server is full.
    NoFreeIncomingConnections,
    #[error("Invalid MTU: {0}")]
    /// The server's MTU is below the client's minimum.
    InvalidMtu(u16),
    #[error("Timeout")]
    /// Returned by transports when an operation did not finish in time.
    Timeout,
    #[error("Closed")]
    /// Returned by transports when the client has shut down.
    Closed,
    #[error("{0} is not reachable from the bound socket")]
    /// Returned by transports when the target address cannot be reached from the bound socket.
    UnreachableAddress(SocketAddr),
}
