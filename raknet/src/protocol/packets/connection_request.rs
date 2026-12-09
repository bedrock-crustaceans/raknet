use crate::protocol::codec::RakCodec;
use crate::protocol::error::RakCodecError;
use crate::util::packet_id::CONNECTION_REQUEST;
use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
use bytes::Bytes;
use std::io::{Read, Write};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionRequest {
    pub client_guid: u64,
    pub client_timestamp: u64,
    pub security: bool,
    pub password: Bytes,
}

impl RakCodec for ConnectionRequest {
    fn serialize<W: Write>(&self, writer: &mut W) -> Result<(), RakCodecError> {
        writer.write_u8(CONNECTION_REQUEST)?;
        writer.write_u64::<BigEndian>(self.client_guid)?;
        writer.write_u64::<BigEndian>(self.client_timestamp)?;
        writer.write_u8(self.security as u8)?;
        writer.write_all(&self.password)?;

        Ok(())
    }

    fn deserialize<R: Read>(reader: &mut R) -> Result<Self, RakCodecError> {
        let id = reader.read_u8()?;
        if id != CONNECTION_REQUEST {
            return Err(RakCodecError::UnexpectedPacketID(CONNECTION_REQUEST, id));
        }

        let client_guid = reader.read_u64::<BigEndian>()?;
        let client_timestamp = reader.read_u64::<BigEndian>()?;
        let security = reader.read_u8()? != 0;
        let mut password = Vec::new();
        reader.read_to_end(&mut password)?;

        Ok(Self {
            client_guid,
            client_timestamp,
            security,
            password: password.into(),
        })
    }

    fn size_hint(&self) -> usize {
        size_of::<u8>()
            + size_of::<u64>()
            + size_of::<u64>()
            + size_of::<u8>()
            + self.password.len()
    }
}
