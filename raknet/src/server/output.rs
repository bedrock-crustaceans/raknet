use crate::session::{RakSession, RakSessionId};
use bytes::Bytes;
use std::net::SocketAddr;

#[derive(Clone, Debug)]
/// Events produced by [`RakServer`](crate::prelude::RakServer), drained with `poll()`.
pub enum RakServerOutput {
    /// A datagram the caller must send to this address.
    SocketDatagram(Bytes, SocketAddr),
    /// A datagram from an established session, to be fed to that session.
    SessionDatagram(Bytes, RakSessionId),
    /// A handshake finished; the session is handed over and the server no longer drives it.
    SessionConnected(Box<RakSession>),
}
