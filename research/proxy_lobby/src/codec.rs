use std::io;

use bytes::{Buf as _, Bytes, BytesMut};
use panama::Panama;
use panama::cipher::StreamCipher as _;
use tokio_util::codec::{Decoder, Encoder};

pub use tokio_util::codec::Framed;

pub struct Codec {
    pub encryptor: Panama,
    pub decryptor: Panama,
    pub decrypted: usize,
}

impl Encoder<Bytes> for Codec {
    type Error = io::Error;

    fn encode(&mut self, src: Bytes, dst: &mut BytesMut) -> io::Result<()> {
        let start = dst.len();

        dst.reserve(3 + src.len());
        dst.extend_from_slice(&(src.len() as u32).to_be_bytes()[1..]);
        dst.extend_from_slice(&src);

        self.encryptor.apply_keystream(&mut dst[start..]);

        Ok(())
    }
}

impl Decoder for Codec {
    type Item = Bytes;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> io::Result<Option<Bytes>> {
        self.decryptor.apply_keystream(&mut src[self.decrypted..]);
        self.decrypted = src.len();

        if src.len() < 3 {
            return Ok(None);
        }

        let len = (&src[..3]).get_uint(3) as usize;

        if src.len() < 3 + len {
            return Ok(None);
        }

        src.advance(3);
        self.decrypted -= 3 + len;

        Ok(Some(src.split_to(len).freeze()))
    }
}
