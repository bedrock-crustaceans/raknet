#[derive(Copy, Clone, Debug, PartialEq, Eq, facet::Facet)]
#[repr(u8)]
/// Delivery guarantee for a message. A message too large for one datagram is split, and an unreliable kind is promoted to its reliable equivalent. The `WithAckReceipt` kinds behave like their plain counterparts, since no acknowledgement receipt is surfaced.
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
    /// Same as `Unreliable`.
    UnreliableWithAckReceipt,
    /// Same as `Reliable`.
    ReliableWithAckReceipt,
    /// Same as `ReliableOrdered`.
    ReliableOrderedWithAckReceipt,
}

impl RakReliability {
    pub fn is_reliable(&self) -> bool {
        matches!(
            self,
            RakReliability::Reliable
                | RakReliability::ReliableOrdered
                | RakReliability::ReliableSequenced
                | RakReliability::ReliableWithAckReceipt
                | RakReliability::ReliableOrderedWithAckReceipt
        )
    }

    pub fn is_sequenced(&self) -> bool {
        matches!(
            self,
            RakReliability::ReliableSequenced | RakReliability::UnreliableSequenced
        )
    }

    pub fn is_ordered(&self) -> bool {
        matches!(
            self,
            RakReliability::ReliableOrdered | RakReliability::ReliableOrderedWithAckReceipt
        )
    }
}

impl TryFrom<u8> for RakReliability {
    type Error = ();

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(RakReliability::Unreliable),
            1 => Ok(RakReliability::UnreliableSequenced),
            2 => Ok(RakReliability::Reliable),
            3 => Ok(RakReliability::ReliableOrdered),
            4 => Ok(RakReliability::ReliableSequenced),
            5 => Ok(RakReliability::UnreliableWithAckReceipt),
            6 => Ok(RakReliability::ReliableWithAckReceipt),
            7 => Ok(RakReliability::ReliableOrderedWithAckReceipt),
            _ => Err(()),
        }
    }
}

impl From<RakReliability> for u8 {
    fn from(value: RakReliability) -> Self {
        match value {
            RakReliability::Unreliable => 0,
            RakReliability::UnreliableSequenced => 1,
            RakReliability::Reliable => 2,
            RakReliability::ReliableOrdered => 3,
            RakReliability::ReliableSequenced => 4,
            RakReliability::UnreliableWithAckReceipt => 5,
            RakReliability::ReliableWithAckReceipt => 6,
            RakReliability::ReliableOrderedWithAckReceipt => 7,
        }
    }
}
