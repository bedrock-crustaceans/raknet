use crate::protocol::error::RakCodecError;
use bytes::Bytes;
use std::io::{Read, Write};

pub trait RakCodec: Sized {
    fn serialize<W: Write>(&self, writer: &mut W) -> Result<(), RakCodecError>;

    fn deserialize<R: Read>(reader: &mut R) -> Result<Self, RakCodecError>;

    fn size_hint(&self) -> usize;
}

pub trait RakCodecHelper {
    fn serialized(&self) -> Result<Bytes, RakCodecError>;
}

impl<T: RakCodec> RakCodecHelper for T {
    fn serialized(&self) -> Result<Bytes, RakCodecError> {
        let mut buf = Vec::with_capacity(T::size_hint(self));
        T::serialize(self, &mut buf)?;
        Ok(buf.into())
    }
}
