use std::io::Write;
use std::net::SocketAddr;
use std::time::Instant;
use std::{fs, io};

use bitstream_io::{BitRead, BitReader, BitWrite, BitWriter, LittleEndian};
use bytes::{Buf as _, BufMut as _, Bytes, BytesMut};
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, KeyInit, Mac};
use panama::Panama;
use panama::cipher::{KeyIvInit, StreamCipher};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::codec::{Decoder, Encoder, Framed};
use windows::Win32::NetworkManagement::IpHelper::{
    CreateUnicastIpAddressEntry, InitializeUnicastIpAddressEntry, MIB_UNICASTIPADDRESS_ROW,
};

use crate::jam::Value;
use crate::jam::schema::{Field, Message};
use crate::{C2S, S2C, game, jam, socket};

pub async fn proxy(server_addr: SocketAddr, cid: u64, keys: [[u8; 64]; 4]) -> SocketAddr {
    let protocols = jam::schema::parse(&fs::read_to_string("research/jam.xml").unwrap());

    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    unsafe {
        InitializeUnicastIpAddressEntry(&mut row);
        row.InterfaceIndex = 1;
        row.Address = server_addr.into();
        row.OnLinkPrefixLength = 32;
        row.SkipAsSource = true;

        let _ = CreateUnicastIpAddressEntry(&row);
    };

    let listener = TcpListener::bind(server_addr).await.unwrap();

    tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();

        let start = Instant::now();

        let mut server = socket().connect(server_addr).await.unwrap();

        let client_hello = forward::<17>(&mut client, &mut server).await;
        assert_eq!(&client_hello, b"HELLO PRO CLIENT\0");

        let server_hello = forward::<17>(&mut server, &mut client).await;
        assert_eq!(&server_hello, b"HELLO PRO SERVER\0");

        let client_challenge = forward::<40>(&mut client, &mut server).await;
        assert_eq!(
            u64::from_le_bytes(client_challenge[..8].try_into().unwrap()),
            cid
        );
        let cn = &client_challenge[8..];

        let server_challenge = forward::<65>(&mut server, &mut client).await;
        let sn = &server_challenge[33..];

        let client_response = forward::<40>(&mut client, &mut server).await;
        assert_eq!(
            u64::from_le_bytes(client_response[..8].try_into().unwrap()),
            pow(&server_challenge[..32], u32::from(server_challenge[32]))
        );
        assert_eq!(
            &client_response[8..],
            hmac_sha256(&keys[0], &[cn, sn]).as_slice()
        );

        let server_response = forward::<32>(&mut server, &mut client).await;
        assert_eq!(
            &server_response,
            hmac_sha256(&keys[1], &[sn, cn]).as_slice()
        );

        let s2c_key = hmac_sha256(&keys[2], &[cn, sn]);
        let mut s2c_encryptor = Panama::new_from_slices(&s2c_key, &s2c_key).unwrap();
        let mut s2c_decryptor = Panama::new_from_slices(&s2c_key, &s2c_key).unwrap();

        let c2s_key = hmac_sha256(&keys[3], &[sn, cn]);
        let c2s_encryptor = Panama::new_from_slices(&c2s_key, &c2s_key).unwrap();
        let c2s_decryptor = Panama::new_from_slices(&c2s_key, &c2s_key).unwrap();

        let mut bytes = [0; 467];
        server.read_exact(&mut bytes).await.unwrap();
        s2c_decryptor.apply_keystream(&mut bytes);
        s2c_encryptor.apply_keystream(&mut bytes);
        client.write_all(&bytes).await.unwrap();

        let client = Framed::new(
            client,
            Codec {
                encryptor: s2c_encryptor,
                decryptor: c2s_decryptor,
                decrypted: 0,
            },
        );

        let server = Framed::new(
            server,
            Codec {
                encryptor: c2s_encryptor,
                decryptor: s2c_decryptor,
                decrypted: 0,
            },
        );

        let (mut client_tx, mut client_rx) = client.split();
        let (mut server_tx, mut server_rx) = server.split();

        let mut channels = vec![protocols.first().unwrap()];

        loop {
            let (mut bytes, from_server) = tokio::select! {
                packet = client_rx.next() => {
                    let Some(packet) = packet else { break };
                    (packet.unwrap(), false)
                }

                packet = server_rx.next() => {
                    let Some(packet) = packet else { break };
                    (packet.unwrap(), true)
                }
            };

            let mut buf = bytes.as_ref();

            let channel = buf.get_u8();
            let message_type = buf.get_u8();

            let protocol = channels[channel as usize];
            let message_type = &protocol.messages[message_type as usize];
            if let Ok(mut message) = jam_decode(message_type, &mut buf) {
                if false {
                    println!(
                        "[{:9.3}] {} {} {} {:?}",
                        start.elapsed().as_secs_f64(),
                        if from_server {
                            format!("{S2C}S → C{S2C:#}")
                        } else {
                            format!("{C2S}C → S{C2S:#}")
                        },
                        protocol.name,
                        message_type.name,
                        message
                    );
                }

                match message_type.id {
                    1 => {
                        for protocol_crc in message["0"].as_slice() {
                            let protocol_crc = protocol_crc.as_u32();
                            channels.push(
                                protocols
                                    .iter()
                                    .find(|protocol| protocol.crc == protocol_crc)
                                    .unwrap(),
                            );
                        }
                    }
                    20600 => {
                        let mut payload = Vec::new();
                        jam_encode(&message, &mut payload).unwrap();

                        let mut state = 0xED7C_37EA_8F5D_39F0u64;

                        for chunk in payload[1..].chunks_mut(8) {
                            for _ in 0..10 {
                                state = (state ^ 0xCBF2_9CE4_8422_2325)
                                    .wrapping_mul(0x0000_0100_0000_01B3);
                            }
                            for (byte, mask) in chunk.iter_mut().zip(state.to_le_bytes()) {
                                *byte ^= mask;
                            }
                        }

                        message = jam_decode(message_type, &mut payload.as_slice()).unwrap();

                        *message["0"].as_bool_mut() = false;

                        let value = &mut message["1"];

                        let c2s_seed = value["2"].as_u64().to_le_bytes();
                        let s2c_seed = value["3"].as_u64().to_le_bytes();

                        for value in value["5"].as_slice_mut() {
                            *value["0"].as_u16_mut() = 0;
                            for value in value["1"].as_slice_mut() {
                                *value.as_u8_mut() = 0;
                            }
                            for value in value["2"].as_slice_mut() {
                                *value.as_u8_mut() = 0;
                            }
                        }

                        let port = value["6"].as_u16();

                        let host = String::from_utf8(
                            value["7"]
                                .as_slice()
                                .iter()
                                .map(|value| value.as_u8())
                                .take_while(|&byte| byte != 0)
                                .collect::<Vec<_>>(),
                        )
                        .unwrap();

                        let c2s_key = std::array::from_fn(|i| value["9"].as_slice()[i].as_u8());
                        let s2c_key = std::array::from_fn(|i| value["10"].as_slice()[i].as_u8());

                        let addr = game::proxy(
                            SocketAddr::new(host.parse().unwrap(), port),
                            &c2s_key,
                            c2s_seed,
                            &s2c_key,
                            s2c_seed,
                        )
                        .await;

                        *value["6"].as_u16_mut() = addr.port();

                        let host = addr.ip().to_string();
                        let host = host.as_bytes();
                        for (i, value) in value["7"].as_slice_mut().iter_mut().enumerate() {
                            *value.as_u8_mut() = host.get(i).copied().unwrap_or(0);
                        }

                        let mut payload = BytesMut::new();
                        payload.put_u8(channel);
                        payload.put_u8(0);

                        jam_encode(&message, &mut (&mut payload).writer()).unwrap();
                        bytes = payload.freeze();
                    }
                    _ => {}
                }
            }

            if from_server {
                client_tx.send(bytes).await.unwrap();
            } else {
                server_tx.send(bytes).await.unwrap();
            }
        }
    });

    server_addr
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

fn pow(challenge: &[u8], difficulty: u32) -> u64 {
    let bytes = (difficulty / 8) as usize;
    let bits = difficulty % 8;
    let mask = ((1u16 << bits) - 1) as u8;

    let mut prefix = Sha1::new();
    prefix.update(challenge);

    for counter in 1..=u64::MAX {
        let mut hasher = prefix.clone();
        hasher.update(counter.to_le_bytes());
        let digest = hasher.finalize();
        if digest[..bytes].iter().all(|&b| b == 0) && (bits == 0 || digest[bytes] & mask == 0) {
            return counter;
        }
    }

    unreachable!()
}

pub struct Codec {
    encryptor: Panama,
    decryptor: Panama,
    decrypted: usize,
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

        let len = u32::from_be_bytes([0, src[0], src[1], src[2]]) as usize;

        if src.len() < 3 + len {
            return Ok(None);
        }

        src.advance(3);
        self.decrypted -= 3 + len;

        Ok(Some(src.split_to(len).freeze()))
    }
}

async fn forward<const N: usize>(src: &mut TcpStream, dst: &mut TcpStream) -> [u8; N] {
    let mut bytes = [0; N];
    src.read_exact(&mut bytes).await.unwrap();
    dst.write_all(&bytes).await.unwrap();
    bytes
}

pub fn jam_encode(value: &Value, buf: &mut impl Write) -> io::Result<()> {
    let mut writer = BitWriter::endian(buf, LittleEndian);
    value.encode(&mut writer)?;
    writer.byte_align()
}

impl Value {
    pub fn encode(&self, writer: &mut impl BitWrite) -> io::Result<()> {
        match self {
            Self::Bool(value) => writer.write_bit(*value),
            Self::U8(value) => {
                writer.byte_align().unwrap();
                writer.write_from(*value)
            }
            Self::U16(value) => {
                writer.byte_align().unwrap();
                writer.write_from(*value)
            }
            Self::U32(value) => {
                writer.byte_align().unwrap();
                writer.write_from(*value)
            }
            Self::U64(value) => {
                writer.byte_align().unwrap();
                writer.write_from(*value)
            }
            Self::F32(value) => {
                writer.byte_align().unwrap();
                writer.write_from(*value)
            }
            Self::F64(value) => {
                writer.byte_align().unwrap();
                writer.write_from(*value)
            }
            Self::String(value) => {
                writer.byte_align().unwrap();
                writer.write_bytes(value.as_bytes())?;
                writer.write_from(0u8)
            }
            Self::Struct(fields) => fields
                .iter()
                .try_for_each(|(_, value)| value.encode(writer)),
            Self::Object(bytes) => {
                writer.byte_align().unwrap();
                writer.write_from(bytes.len() as u32)?;
                writer.write_bytes(bytes)
            }
            Self::Array(values) | Self::ArrayFixed(values) => {
                if matches!(self, Self::Array(_)) {
                    writer.byte_align().unwrap();
                    writer.write_from(values.len() as u32)?;
                }

                values.iter().try_for_each(|value| value.encode(writer))
            }
        }
    }
}

pub fn jam_decode(message: &Message, buf: &mut &[u8]) -> io::Result<Value> {
    Ok(Value::Struct(jam_decode_fields(
        &message.fields,
        &mut BitReader::endian(buf, LittleEndian),
    )?))
}

fn jam_decode_value(
    type_name: &str,
    field: &jam::schema::Field,
    reader: &mut impl BitRead,
) -> io::Result<Value> {
    Ok(match type_name {
        "Bool" => Value::Bool(reader.read_bit()?),
        "U8" => {
            reader.byte_align();
            Value::U8(reader.read_to()?)
        }
        "U16" => {
            reader.byte_align();
            Value::U16(reader.read_to()?)
        }
        "U32" => {
            reader.byte_align();
            Value::U32(reader.read_to()?)
        }
        "U64" => {
            reader.byte_align();
            Value::U64(reader.read_to()?)
        }
        "F32" => {
            reader.byte_align();
            Value::F32(reader.read_to()?)
        }
        "F64" => {
            reader.byte_align();
            Value::F64(reader.read_to()?)
        }
        "String" => {
            let mut bytes = Vec::new();

            reader.byte_align();
            loop {
                match reader.read_to::<u8>()? {
                    0 => break,
                    byte => bytes.push(byte),
                }
            }

            Value::String(String::from_utf8_lossy(&bytes).into_owned())
        }
        "Struct" => Value::Struct(jam_decode_fields(&field.fields, reader)?),
        "Object" => {
            reader.byte_align();
            let size = reader.read_to::<u32>()? as usize;

            Value::Object(reader.read_to_vec(size)?)
        }
        "Array" => {
            let size = if field.size != 0 {
                field.size
            } else {
                reader.byte_align();
                reader.read_to::<u32>()? as usize
            };

            let type_name = field
                .type_name
                .as_deref()
                .ok_or(io::ErrorKind::InvalidData)?;

            let values = (0..size)
                .map(|_| jam_decode_value(type_name, field, reader))
                .collect::<io::Result<Vec<_>>>()?;

            if field.size == 0 {
                Value::Array(values)
            } else {
                Value::ArrayFixed(values)
            }
        }
        _ => return Err(io::ErrorKind::InvalidData.into()),
    })
}

fn jam_decode_fields(
    fields: &[Field],
    reader: &mut impl BitRead,
) -> io::Result<Vec<(String, Value)>> {
    fields
        .iter()
        .map(|field| {
            let value = jam_decode_value(&field.r#type, field, reader)?;
            Ok((field.name.clone(), value))
        })
        .collect()
}
