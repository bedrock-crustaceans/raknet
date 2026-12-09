use crate::session::RakSession;
use bytes::Bytes;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime};

#[derive(Clone, Debug)]
/// Events produced by [`RakClient`](crate::prelude::RakClient), drained with `poll()`.
pub enum RakClientOutput {
    /// A datagram the caller must send to this address.
    SocketDatagram(Bytes, SocketAddr),
    /// A datagram that was not consumed by the handshake and belongs to the established session.
    SessionDatagram(Bytes),
    /// The handshake finished; the session is handed over and the client no longer drives it.
    SessionConnected(Box<RakSession>),
    /// How long the caller may wait before sending the next `Update`.
    Wait(Duration),
    /// Reply to a ping: sender, its advertised payload and the ping timestamp.
    Pong(SocketAddr, Bytes, SystemTime),
}
