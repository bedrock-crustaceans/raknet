use crate::protocol::codec::RakCodec;
use crate::protocol::error::RakCodecError;
use crate::util::constants::MAGIC;
use crate::util::packet_id::OPEN_CONNECTION_REPLY_1;
use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
use std::io::{Read, Write};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenConnectionReply1 {
    pub guid: u64,
    pub cookie: Option<i32>,
    pub public_key: Option<[u8; 64]>,
    pub mtu: u16,
}

impl RakCodec for OpenConnectionReply1 {
    fn serialize<W: Write>(&self, writer: &mut W) -> Result<(), RakCodecError> {
        writer.write_u8(OPEN_CONNECTION_REPLY_1)?;
        writer.write_all(&MAGIC)?;
        writer.write_u64::<BigEndian>(self.guid)?;
        match self.cookie {
            Some(cookie) => {
                writer.write_u8(1)?;
                writer.write_i32::<BigEndian>(cookie)?;
                if let Some(key) = &self.public_key {
                    writer.write_all(key)?;
                }
            }
            None => writer.write_u8(0)?,
        }
        writer.write_u16::<BigEndian>(self.mtu)?;

        Ok(())
    }

    fn deserialize<R: Read>(reader: &mut R) -> Result<Self, RakCodecError> {
        let id = reader.read_u8()?;
        if id != OPEN_CONNECTION_REPLY_1 {
            return Err(RakCodecError::UnexpectedPacketID(
                OPEN_CONNECTION_REPLY_1,
                id,
            ));
        }

        let mut magic = [0u8; MAGIC.len()];
        reader.read_exact(&mut magic)?;

        if magic != MAGIC {
            return Err(RakCodecError::UnexpectedMagic);
        }

        let guid = reader.read_u64::<BigEndian>()?;
        let cookie = if reader.read_u8()? != 0 {
            Some(reader.read_i32::<BigEndian>()?)
        } else {
            None
        };
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest)?;
        let (public_key, mut rest) = match rest.split_first_chunk::<64>() {
            Some((key, after)) if cookie.is_some() && after.len() >= size_of::<u16>() => {
                (Some(*key), after)
            }
            _ => (None, rest.as_slice()),
        };
        let mtu = rest.read_u16::<BigEndian>()?;

        Ok(Self {
            guid,
            cookie,
            public_key,
            mtu,
        })
    }

    fn size_hint(&self) -> usize {
        size_of::<u8>()
            + MAGIC.len()
            + size_of::<u64>()
            + size_of::<u8>()
            + if self.cookie.is_some() {
                size_of::<i32>() + self.public_key.map_or(0, |key| key.len())
            } else {
                0
            }
            + size_of::<u16>()
    }
}
