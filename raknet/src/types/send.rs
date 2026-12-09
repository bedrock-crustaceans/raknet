use crate::types::{RakPriority, RakReliability};

/// How a message is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RakSendOptions {
    /// The delivery guarantee.
    pub reliability: RakReliability,
    /// The send queue the message goes into.
    pub priority: RakPriority,
    /// The ordering channel, `0..32`. Ordered and sequenced messages are ordered independently on
    /// each channel; other reliabilities ignore it. Default `0`.
    pub channel: u8,
    /// An id reported back once the message is acknowledged or lost. Reliable messages are only
    /// lost if the session closes first; unreliable ones are lost when not acknowledged within the
    /// retransmission timeout. Reliable messages sharing an id are reported once, when all of them
    /// are acknowledged, so give each message its own id to track it separately. Default `None`.
    pub receipt: Option<u32>,
}

impl RakSendOptions {
    /// Options with `reliability` and `priority` on channel `0`.
    pub fn new(reliability: RakReliability, priority: RakPriority) -> Self {
        Self {
            reliability,
            priority,
            channel: 0,
            receipt: None,
        }
    }

    /// Sets the ordering channel.
    pub fn channel(mut self, channel: u8) -> Self {
        self.channel = channel;
        self
    }

    /// Requests a receipt with this id.
    pub fn receipt(mut self, id: u32) -> Self {
        self.receipt = Some(id);
        self
    }
}

impl Default for RakSendOptions {
    fn default() -> Self {
        Self::new(RakReliability::ReliableOrdered, RakPriority::Normal)
    }
}
