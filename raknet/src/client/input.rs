use bytes::Bytes;
use std::net::SocketAddr;
use std::time::SystemTime;

/// Commands accepted by [`RakClient`](crate::prelude::RakClient).
pub enum RakClientInput {
    /// Send an unconnected ping to the address; ignored unless idle. The reply arrives as `Pong`.
    Ping(SocketAddr, SystemTime),
    /// Start the handshake with the address; fails with `AlreadyConnected` unless idle.
    Connect(SocketAddr, SystemTime),
    /// A datagram received from the given address.
    Datagram(Bytes, SocketAddr, SystemTime),
    /// Run timers: handshake retries, the connect timeout and the session's updates.
    Update(SystemTime),
    /// Return to idle, discarding any handshake or session without notifying the peer.
    Disconnect,
}
