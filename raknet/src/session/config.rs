use crate::util::constants::{
    AUTOFLUSH, AUTOFLUSH_INTERVAL_MS, CLOSE_TIMEOUT, MAX_ORDERING_CHANNELS, MAX_QUEUED_BYTES,
    RELIABLE_WINDOW, SESSION_TIMEOUT,
};
use std::time::Duration;

#[derive(Clone, Debug, facet::Facet)]
/// Per-session limits and timers, set through the closure passed to `RakSession::new`.
pub struct RakSessionConfig {
    /// Number of ordering channels accepted, capped at `32`; ordered and sequenced frames on higher channels are dropped. Default `32`.
    pub ordering_channels: i32,
    /// Whether `Update` flushes queued frames every `autoflush_interval_ms`. Default `true`.
    pub autoflush: bool,
    /// Interval between automatic flushes, despite the name a `Duration`. Default 10 ms.
    pub autoflush_interval_ms: Duration,
    /// Bytes allowed in inbound reassembly and ordering buffers, and the cap on one outgoing message. Exceeding it on the inbound side ends the session with `ProtocolViolation`. Default `67108864` (64 MiB).
    pub max_queued_bytes: i32,
    /// Bytes allowed queued for sending; exceeding it ends the session with `OutboundBytesExceeded`. Default `67108864` (64 MiB).
    pub max_outbound_bytes: i32,
    /// Maximum distance in reliable indices between a frame and the oldest unacknowledged reliable frame; frames beyond it wait in the queue. Clamped to `1..=4194304`. Default `512`.
    pub reliable_window: i32,
    /// How long a graceful `Disconnect` may spend flushing pending data before the session closes anyway. Default 5 s.
    pub close_timeout: Duration,
    /// How long an unreliable message may wait in the send queue before it is dropped; `None` keeps it until sent. Default `None`.
    pub unreliable_timeout: Option<Duration>,
    /// How long the session may go without receiving a datagram, or wait on an incomplete split or reliable gap, before it closes with `Timeout`. Default 15 s.
    pub timeout: Duration,
    /// Bytes per second of new data the session may send; once the last second's total reaches it, queued messages wait. Retransmissions are not limited. `None` leaves only congestion control. Default `None`.
    pub max_outgoing_bytes_per_second: Option<u64>,
}

impl Default for RakSessionConfig {
    fn default() -> Self {
        Self {
            ordering_channels: MAX_ORDERING_CHANNELS,
            autoflush: AUTOFLUSH,
            autoflush_interval_ms: Duration::from_millis(AUTOFLUSH_INTERVAL_MS as u64),
            max_queued_bytes: MAX_QUEUED_BYTES,
            max_outbound_bytes: MAX_QUEUED_BYTES,
            reliable_window: RELIABLE_WINDOW,
            close_timeout: CLOSE_TIMEOUT,
            unreliable_timeout: None,
            timeout: SESSION_TIMEOUT,
            max_outgoing_bytes_per_second: None,
        }
    }
}
