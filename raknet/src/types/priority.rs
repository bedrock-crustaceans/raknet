#[derive(Clone, Copy, Debug, Ord, PartialOrd, Eq, PartialEq)]
/// Queue a message is placed in; lower priorities are only sent when bandwidth remains after higher ones.
pub enum RakPriority {
    /// Sent and flushed at once instead of waiting for the next flush.
    Immediate,
    /// Queued ahead of `Normal` and `Low`, sent on the next flush.
    High,
    /// Queued after `High`, sent on the next flush.
    Normal,
    /// Queued last, the first to wait when bandwidth is limited.
    Low,
}
