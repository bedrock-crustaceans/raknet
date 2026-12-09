use crate::types::RakSendOptions;
use bytes::Bytes;
use std::time::SystemTime;

#[derive(Clone, Debug)]
/// Commands accepted by [`RakSession`](crate::prelude::RakSession). Every variant carries the current time.
pub enum RakSessionInput {
    /// A datagram received from the peer.
    Datagram(Bytes, SystemTime),
    /// Queue a message; fails on an empty message, a reserved first byte (`0x00..=0x85`), an ordering channel above 31, a message above the size limit, or a closing session.
    Send(Bytes, RakSendOptions, SystemTime),
    /// Like `Send`, but skips the reserved id check (`0x00..=0x85`).
    #[cfg(feature = "unchecked")]
    #[cfg_attr(docsrs, doc(cfg(feature = "unchecked")))]
    SendUnchecked(Bytes, RakSendOptions, SystemTime),
    /// Run timers: timeout checks, autoflush, resends and keepalive pings.
    Update(SystemTime),
    /// Graceful close: stop accepting sends, flush pending data, then notify the peer.
    Disconnect(SystemTime),
    /// Flush once, notify the peer and close immediately.
    DisconnectNow(SystemTime),
}

impl RakSessionInput {
    pub(crate) fn time(&self) -> SystemTime {
        match self {
            RakSessionInput::Datagram(_, now) | RakSessionInput::Send(_, _, now) => *now,
            #[cfg(feature = "unchecked")]
            RakSessionInput::SendUnchecked(_, _, now) => *now,
            RakSessionInput::Update(now)
            | RakSessionInput::Disconnect(now)
            | RakSessionInput::DisconnectNow(now) => *now,
        }
    }
}
