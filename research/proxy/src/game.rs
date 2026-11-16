use std::net::SocketAddr;
use std::time::Instant;
use std::{fs, io};

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::aes::Aes256;
use aes_gcm::{AesGcm, Nonce};
use bitstream_io::{BitRead, BitReader, LittleEndian};
use tokio::net::UdpSocket;

use crate::jam::Value;
use crate::jam::schema::{Field, Message};
use crate::{C2S, S2C, jam};

type Cipher = AesGcm<Aes256, U12, U12>;

pub async fn proxy(
    server_addr: SocketAddr,
    c2s_key: &[u8; 32],
    c2s_salt: [u8; 8],
    s2c_key: &[u8; 32],
    s2c_salt: [u8; 8],
) -> SocketAddr {
    let protocols = jam::schema::parse(&fs::read_to_string("research/jam.xml").unwrap());

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client.local_addr().unwrap();

    let server = UdpSocket::bind("0.0.0.0:0").await.unwrap();

    let c2s_cipher = Cipher::new(c2s_key.into());
    let s2c_cipher = Cipher::new(s2c_key.into());

    tokio::spawn(async move {
        let mut client_addr = None;
        let mut buf = vec![0u8; 65_535];

        let start = Instant::now();

        let channels = [
            "ClientInInstance",
            "ClientOutInstance",
            "ClientInCombat",
            "ClientInVoice",
            "ClientInStats",
        ]
        .map(|name| {
            protocols
                .iter()
                .find(|protocol| protocol.name == name)
                .unwrap()
        });

        loop {
            let from_server = tokio::select! {
                ready = client.readable() => {
                    ready.unwrap();
                    false
                }
                ready = server.readable() => {
                    ready.unwrap();
                    true
                }
            };

            let (len, addr) =
                match if from_server { &server } else { &client }.try_recv_from(&mut buf) {
                    Ok(packet) => packet,
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        continue;
                    }
                    Err(err) => panic!("UDP receive failed: {err}"),
                };

            if !from_server {
                client_addr = Some(addr)
            }

            let (cipher, salt) = if from_server {
                (&s2c_cipher, &s2c_salt)
            } else {
                (&c2s_cipher, &c2s_salt)
            };

            {
                let (header, payload) = buf[16..len].split_at_mut(34);

                let conn = u32::from_le_bytes(header[12..16].try_into().unwrap());
                let seq = u32::from_le_bytes(header[16..20].try_into().unwrap());

                cipher
                    .decrypt_inout_detached(
                        &nonce(salt, seq),
                        &header[12..],
                        (&mut *payload).into(),
                        header[..12].try_into().unwrap(),
                    )
                    .unwrap();

                if conn & 0xF == 1 {
                    let decompressed;
                    let data = if from_server {
                        let data = &payload[4..];
                        if data.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
                            let compressed_len =
                                u16::from_le_bytes(payload[..2].try_into().unwrap()) as usize;
                            let compressed = &data[..compressed_len];
                            decompressed = zstd::stream::decode_all(compressed).unwrap();
                            decompressed.as_slice()
                        } else {
                            data
                        }
                    } else {
                        payload.as_ref()
                    };

                    let mut reader = BitReader::endian(data, LittleEndian);

                    if from_server {
                        if reader.read_bit().unwrap() {
                            reader.read_unsigned::<18, u32>().unwrap()
                        } else if reader.read_bit().unwrap() {
                            reader.read_unsigned::<24, u32>().unwrap()
                        } else {
                            reader.read_unsigned::<32, u32>().unwrap()
                        };
                    }

                    if reader.read_bit().unwrap() {
                        let reliable = reader.read_unsigned::<4, u8>().unwrap();
                        let unreliable = reader.read_unsigned::<4, u8>().unwrap();

                        for index in 0..reliable + unreliable {
                            if index < reliable {
                                reader.read_unsigned::<32, u32>().unwrap();
                            }

                            let channel = reader.read_unsigned::<8, u8>().unwrap();
                            let message_type = reader.read_unsigned::<8, u8>().unwrap();

                            let protocol = channels[channel as usize];
                            let message_type = &protocol.messages[message_type as usize];
                            if matches!(message_type.id, 25000..=25002) {
                                break;
                            }

                            let message = jam_decode(message_type, &mut reader).unwrap();
                            if true {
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
                        }
                    }
                }

                header[33] = 0xAD;

                let tag = cipher
                    .encrypt_inout_detached(
                        &nonce(salt, seq),
                        &header[12..],
                        (&mut *payload).into(),
                    )
                    .unwrap();

                header[..12].copy_from_slice(&tag);
            }

            if from_server {
                if let Some(addr) = client_addr {
                    client.send_to(&buf[..len], addr).await.unwrap();
                }
            } else {
                server.send_to(&buf[..len], server_addr).await.unwrap();
            }
        }
    });

    client_addr
}

fn nonce(salt: &[u8; 8], seq: u32) -> Nonce<U12> {
    let mut nonce = Nonce::<U12>::default();
    nonce[..8].copy_from_slice(salt);
    nonce[8..].copy_from_slice(&seq.to_le_bytes());
    nonce
}

pub fn jam_decode(message: &Message, reader: &mut impl BitRead) -> io::Result<Value> {
    Ok(Value::Struct(jam_decode_fields(&message.fields, reader)?))
}

fn jam_decode_value(
    type_name: &str,
    field: &Field,
    reader: &mut impl BitRead,
) -> io::Result<Value> {
    Ok(match type_name {
        "Bool" => Value::Bool(reader.read_bit()?),
        "U8" => Value::U8(reader.read_to()?),
        "U16" => Value::U16(reader.read_to()?),
        "U32" => Value::U32(reader.read_to()?),
        "U64" => Value::U64(reader.read_to()?),
        "F32" => Value::F32(reader.read_to()?),
        "F64" => Value::F64(reader.read_to()?),
        "String" => {
            let size = if reader.read_bit()? {
                reader.read_unsigned::<11, u16>()? as usize
            } else {
                0
            };

            let mut bytes = Vec::with_capacity(size);

            for _ in 0..size {
                bytes.push(reader.read_to::<u8>()?);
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
            } else if !reader.read_bit()? {
                0
            } else if reader.read_bit()? {
                reader.read_unsigned::<8, u16>()? as usize
            } else {
                todo!()
            };

            let type_name = field
                .type_name
                .as_deref()
                .ok_or(io::ErrorKind::InvalidData)?;

            let mut values = Vec::with_capacity(size);

            for _ in 0..size {
                values.push(jam_decode_value(type_name, field, reader)?);
            }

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
