use crate::types::RakReliability;
use crate::types::priority::RakPriority;
use std::time::SystemTime;

#[derive(Clone, Debug)]
/// Commands accepted by [`RakSession`](crate::prelude::RakSession). Every variant carries the current time.
pub enum RakSessionInput {
    /// A datagram received from the peer.
    Datagram(Box<[u8]>, SystemTime),
    /// Queue a message; fails on an empty message, a reserved first byte (`0x00..=0x85`), a message above the size limit, or a closing session.
    Send(Box<[u8]>, RakReliability, RakPriority, SystemTime),
    /// Like `Send`, but skips the reserved id check (`0x00..=0x85`).
    #[cfg(feature = "unchecked")]
    #[cfg_attr(docsrs, doc(cfg(feature = "unchecked")))]
    SendUnchecked(Box<[u8]>, RakReliability, RakPriority, SystemTime),
    /// Run timers: timeout checks, autoflush, resends and keepalive pings.
    Update(SystemTime),
    /// Graceful close: stop accepting sends, flush pending data, then notify the peer.
    Disconnect(SystemTime),
    /// Flush once, notify the peer and close immediately.
    DisconnectNow(SystemTime),
}
