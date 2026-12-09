use crate::protocol::codec::RakCodec;
use crate::protocol::error::RakCodecError;
use crate::util::constants::MAGIC;
use crate::util::packet_id::UNCONNECTED_PONG;
use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
use bytes::Bytes;
use std::io::{Read, Write};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnconnectedPong {
    pub timestamp: u64,
    pub guid: u64,
    pub message: Bytes,
}

impl RakCodec for UnconnectedPong {
    fn serialize<W: Write>(&self, writer: &mut W) -> Result<(), RakCodecError> {
        writer.write_u8(UNCONNECTED_PONG)?;
        writer.write_u64::<BigEndian>(self.timestamp)?;
        writer.write_u64::<BigEndian>(self.guid)?;
        writer.write_all(&MAGIC)?;
        writer.write_u16::<BigEndian>(self.message.len() as u16)?;
        writer.write_all(&self.message)?;

        Ok(())
    }

    fn deserialize<R: Read>(reader: &mut R) -> Result<Self, RakCodecError> {
        let id = reader.read_u8()?;
        if id != UNCONNECTED_PONG {
            return Err(RakCodecError::UnexpectedPacketID(UNCONNECTED_PONG, id));
        }

        let timestamp = reader.read_u64::<BigEndian>()?;
        let guid = reader.read_u64::<BigEndian>()?;

        let mut magic = [0u8; MAGIC.len()];
        reader.read_exact(&mut magic)?;
        if magic != MAGIC {
            return Err(RakCodecError::UnexpectedMagic);
        }

        let message_len = reader.read_u16::<BigEndian>()?;
        let mut message = vec![0u8; message_len as usize];
        reader.read_exact(&mut message)?;

        Ok(Self {
            timestamp,
            guid,
            message: message.into(),
        })
    }

    fn size_hint(&self) -> usize {
        size_of::<u8>()
            + size_of::<u64>()
            + size_of::<u64>()
            + MAGIC.len()
            + size_of::<u16>()
            + self.message.len()
    }
}
