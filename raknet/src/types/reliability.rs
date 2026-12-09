#[derive(Copy, Clone, Debug, PartialEq, Eq, facet::Facet)]
#[repr(u8)]
/// Delivery guarantee for a message. A message too large for one datagram is split, and an unreliable kind is promoted to its reliable equivalent.
pub enum RakReliability {
    /// May be lost or duplicated, delivered in whatever order it arrives.
    Unreliable,
    /// May be lost, but a frame older than one already delivered on its channel is dropped.
    UnreliableSequenced,
    /// Retransmitted until acknowledged and never delivered twice, in arrival order.
    Reliable,
    /// Retransmitted until acknowledged and delivered in send order per channel.
    ReliableOrdered,
    /// Retransmitted until acknowledged, but a frame older than one already delivered on its channel is dropped.
    ReliableSequenced,
}

impl RakReliability {
    pub fn is_reliable(&self) -> bool {
        matches!(
            self,
            RakReliability::Reliable
                | RakReliability::ReliableOrdered
                | RakReliability::ReliableSequenced
        )
    }

    pub fn is_sequenced(&self) -> bool {
        matches!(
            self,
            RakReliability::ReliableSequenced | RakReliability::UnreliableSequenced
        )
    }

    pub fn is_ordered(&self) -> bool {
        matches!(self, RakReliability::ReliableOrdered)
    }
}

impl TryFrom<u8> for RakReliability {
    type Error = ();

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 | 5 => Ok(RakReliability::Unreliable),
            1 => Ok(RakReliability::UnreliableSequenced),
            2 | 6 => Ok(RakReliability::Reliable),
            3 | 7 => Ok(RakReliability::ReliableOrdered),
            4 => Ok(RakReliability::ReliableSequenced),
            _ => Err(()),
        }
    }
}

impl From<RakReliability> for u8 {
    fn from(value: RakReliability) -> Self {
        value as u8
    }
}
