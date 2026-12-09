use arbitrary::Arbitrary;
use raknet::prelude::*;

#[derive(Arbitrary, Debug, Clone)]
pub struct Message {
    pub payload: Vec<u8>,
    pub padding: u16,
    pub reliability: u8,
    pub priority: u8,
    pub channel: u8,
    pub receipt: Option<u32>,
}

impl Message {
    pub fn bytes(&self) -> Bytes {
        let mut buf = Vec::with_capacity(1 + self.payload.len() + self.padding as usize);
        buf.push(0xFE);
        buf.extend_from_slice(&self.payload);
        buf.resize(buf.len() + self.padding as usize, 0);
        buf.into()
    }

    pub fn options(&self) -> RakSendOptions {
        let reliability =
            RakReliability::try_from(self.reliability % 8).unwrap_or(RakReliability::Unreliable);
        let priority = match self.priority % 4 {
            0 => RakPriority::Immediate,
            1 => RakPriority::High,
            2 => RakPriority::Normal,
            _ => RakPriority::Low,
        };
        let options = RakSendOptions::new(reliability, priority).channel(self.channel % 34);
        match self.receipt {
            Some(id) => options.receipt(id),
            None => options,
        }
    }
}
