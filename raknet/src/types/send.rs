use crate::types::{RakPriority, RakReliability};

/// How a message is sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RakSendOptions {
    /// The delivery guarantee.
    pub reliability: RakReliability,
    /// The send queue the message goes into.
    pub priority: RakPriority,
    /// The ordering channel, `0..32`. Ordered and sequenced messages are ordered independently on
    /// each channel; other reliabilities ignore it. Default `0`.
    pub channel: u8,
}

impl RakSendOptions {
    /// Options with `reliability` and `priority` on channel `0`.
    pub fn new(reliability: RakReliability, priority: RakPriority) -> Self {
        Self {
            reliability,
            priority,
            channel: 0,
        }
    }

    /// Sets the ordering channel.
    pub fn channel(mut self, channel: u8) -> Self {
        self.channel = channel;
        self
    }
}

impl Default for RakSendOptions {
    fn default() -> Self {
        Self::new(RakReliability::ReliableOrdered, RakPriority::Normal)
    }
}
