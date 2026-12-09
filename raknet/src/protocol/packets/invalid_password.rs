use crate::protocol::codec::RakCodec;
use crate::protocol::error::RakCodecError;
use crate::util::packet_id::INVALID_PASSWORD;
use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
use std::io::{Read, Write};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidPassword {
    pub guid: u64,
}

impl RakCodec for InvalidPassword {
    fn serialize<W: Write>(&self, writer: &mut W) -> Result<(), RakCodecError> {
        writer.write_u8(INVALID_PASSWORD)?;
        writer.write_u64::<BigEndian>(self.guid)?;

        Ok(())
    }

    fn deserialize<R: Read>(reader: &mut R) -> Result<Self, RakCodecError> {
        let id = reader.read_u8()?;
        if id != INVALID_PASSWORD {
            return Err(RakCodecError::UnexpectedPacketID(INVALID_PASSWORD, id));
        }

        let guid = reader.read_u64::<BigEndian>()?;

        Ok(Self { guid })
    }

    fn size_hint(&self) -> usize {
        size_of::<u8>() + size_of::<u64>()
    }
}
