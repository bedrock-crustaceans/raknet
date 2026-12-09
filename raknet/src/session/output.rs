use crate::session::RakSessionId;
use bytes::Bytes;
use std::net::SocketAddr;
use std::time::Duration;

#[derive(Clone, Debug)]
/// Events produced by [`RakSession`](crate::prelude::RakSession), drained with `poll()`.
pub enum RakSessionOutput {
    /// A complete message received from the peer, after reassembly and ordering.
    Packet(Bytes),
    /// A datagram the caller must send to this address.
    Datagram(Bytes, SocketAddr),
    /// The session has closed; further input returns `Closed`.
    Disconnected(RakSessionId, RakDisconnectReason),
    /// How long the caller may wait before sending the next `Update`.
    Wait(Duration),
    /// The outcome of a message sent with a receipt id.
    Receipt(RakReceipt),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// The outcome of a message sent with [`RakSendOptions::receipt`](crate::prelude::RakSendOptions::receipt).
pub enum RakReceipt {
    /// The peer acknowledged every datagram carrying the message.
    Acked(u32),
    /// The message was not acknowledged in time, or the session closed first.
    Lost(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Why a session closed.
pub enum RakDisconnectReason {
    /// The local side asked to close (`Disconnect` once flushed or after `close_timeout`, or `DisconnectNow`).
    Requested,
    /// No datagram within `RakSessionConfig::timeout`, a split never completed, or a reliable gap was never filled.
    Timeout,
    /// The peer sent a disconnect notification.
    Remote,
    /// The peer exceeded a limit: an invalid or oversized split, or buffered inbound bytes above `max_queued_bytes`.
    ProtocolViolation,
    /// A send would have queued more than `max_outbound_bytes`.
    OutboundBytesExceeded,
}
