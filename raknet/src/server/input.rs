use crate::session::RakSessionId;
use crate::types::RakIpRange;
use bytes::Bytes;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime};

/// Commands accepted by [`RakServer`](crate::prelude::RakServer).
pub enum RakServerInput {
    /// Replace the payload returned to unconnected pings.
    SetMessage(Bytes),
    /// Replace the maximum number of simultaneous sessions.
    SetMaxConnections(usize),
    /// A datagram received from the given address; dropped if the address is blocked.
    Datagram(Bytes, SocketAddr, SystemTime),
    /// Forget a session and refuse reconnects from its address for 5 s.
    RemoveSession(RakSessionId, SystemTime),
    /// Run timers: cookie rotation, block expiry and pending handshakes.
    Update(SystemTime),
    /// Ban the addresses in the range for the duration: their connection attempts and pings are answered with a ban notice, and everything else they send is dropped. `Duration::MAX` bans permanently.
    Block(RakIpRange, Duration, SystemTime),
    /// Lift a block set with `Block` on the same range.
    Unblock(RakIpRange),
}
