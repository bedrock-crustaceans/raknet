use crate::protocol::codec::RakCodec;
use crate::protocol::error::RakCodecError;
use crate::util::constants::MAGIC;
use crate::util::packet_id::{UNCONNECTED_PING, UNCONNECTED_PING_OPEN_CONNECTIONS};
use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
use std::io::{Read, Write};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnconnectedPing {
    pub timestamp: u64,
    pub client: u64,
    pub open_connections_only: bool,
}

impl RakCodec for UnconnectedPing {
    fn serialize<W: Write>(&self, writer: &mut W) -> Result<(), RakCodecError> {
        writer.write_u8(match self.open_connections_only {
            true => UNCONNECTED_PING_OPEN_CONNECTIONS,
            false => UNCONNECTED_PING,
        })?;
        writer.write_u64::<BigEndian>(self.timestamp)?;
        writer.write_all(&MAGIC)?;
        writer.write_u64::<BigEndian>(self.client)?;

        Ok(())
    }

    fn deserialize<R: Read>(reader: &mut R) -> Result<Self, RakCodecError> {
        let id = reader.read_u8()?;
        let open_connections_only = match id {
            UNCONNECTED_PING => false,
            UNCONNECTED_PING_OPEN_CONNECTIONS => true,
            _ => return Err(RakCodecError::UnexpectedPacketID(UNCONNECTED_PING, id)),
        };

        let timestamp = reader.read_u64::<BigEndian>()?;
        let mut magic = [0u8; MAGIC.len()];
        reader.read_exact(&mut magic)?;

        if magic != MAGIC {
            return Err(RakCodecError::UnexpectedMagic);
        }

        let client = reader.read_u64::<BigEndian>()?;

        Ok(Self {
            timestamp,
            client,
            open_connections_only,
        })
    }

    fn size_hint(&self) -> usize {
        size_of::<u8>() + size_of::<u64>() + MAGIC.len() + size_of::<u64>()
    }
}
