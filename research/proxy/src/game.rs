use std::net::SocketAddr;
use std::time::Instant;
use std::{fs, io};

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::aes::Aes256;
use aes_gcm::{AesGcm, Nonce};
use bitflags::bitflags;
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

        let start = Instant::now();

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

            let (header, payload) = buf[16..len].split_at(34);
            let mut payload = payload.to_owned();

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

                'decode: {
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
                                break 'decode;
                            }

                            let message = read_jam(message_type, &mut reader).unwrap();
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
                        }
                    }

                    if !from_server && let Some(input) = read_input(&mut reader).unwrap() {
                        println!("{:?}", input.frames.last().unwrap());
                    }
                }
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

pub fn read_jam(message: &Message, reader: &mut impl BitRead) -> io::Result<Value> {
    Ok(Value::Struct(read_jam_fields(&message.fields, reader)?))
}

fn read_jam_value(type_name: &str, field: &Field, reader: &mut impl BitRead) -> io::Result<Value> {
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
        "Struct" => Value::Struct(read_jam_fields(&field.fields, reader)?),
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
                values.push(read_jam_value(type_name, field, reader)?);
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

fn read_jam_fields(
    fields: &[Field],
    reader: &mut impl BitRead,
) -> io::Result<Vec<(String, Value)>> {
    fields
        .iter()
        .map(|field| {
            let value = read_jam_value(&field.r#type, field, reader)?;
            Ok((field.name.clone(), value))
        })
        .collect()
}

#[derive(Debug)]
pub struct Input {
    pub _0:     u16,
    pub _1:     u8,
    pub frames: Vec<InputFrame>,
}

#[derive(Debug, Clone)]
pub struct InputFrame {
    pub number:  u32,
    pub r#move:  [i8; 2],
    pub look:    [i8; 2],
    pub rotx:    i16,
    pub roty:    i16,
    pub buttons: Buttons,
    pub _6:      u8,
    pub _7:      u16,
}

bitflags! {
    #[derive(Debug, Clone)]
    pub struct Buttons: u32 {
        const FIRE_1    = 1 << 0;
        const FIRE_2    = 1 << 1;
        const INTERACT  = 1 << 2;
        const ABILITY_1 = 1 << 3;
        const ABILITY_2 = 1 << 4;
        const ABILITY_3 = 1 << 5;
        const JUMP      = 1 << 6;
        const CROUCH    = 1 << 7;
        const RELOAD    = 1 << 10;
        const MELEE     = 1 << 11;
        const GAMEPAD   = 1 << 15;
    }
}

fn read_input(reader: &mut impl BitRead) -> io::Result<Option<Input>> {
    if !reader.read_bit()? {
        return Ok(None);
    }

    reader.read_to::<u32>()?;

    let _0 = reader.read_to()?;
    let _1 = reader.read_to()?;

    let frame_count = reader.read_to::<u8>()?;
    let mut frames = Vec::with_capacity(frame_count as usize);
    frames.push(read_input_frame(reader)?);
    for _ in 1..frame_count {
        frames.push(read_input_frame_delta(reader, frames.last().unwrap())?);
    }

    Ok(Some(Input { _0, _1, frames }))
}

fn read_input_frame(reader: &mut impl BitRead) -> io::Result<InputFrame> {
    let number = reader.read_to()?;
    let r#move = read_axes(reader, [0, 0])?;
    let look = read_axes(reader, [0, 0])?;
    let rotx = reader.read_to()?;
    let roty = reader.read_to()?;
    let buttons = Buttons::from_bits_retain(reader.read::<24, u32>()?);
    let _6 = reader.read_to()?;
    let _7 = reader.read_to()?;

    Ok(InputFrame {
        number,
        r#move,
        look,
        rotx,
        roty,
        buttons,
        _6,
        _7,
    })
}

fn read_input_frame_delta(reader: &mut impl BitRead, frame: &InputFrame) -> io::Result<InputFrame> {
    let mut frame = frame.clone();

    frame.number = frame.number.wrapping_add(if reader.read_bit()? {
        if reader.read_bit()? {
            reader.read::<2, u32>()?
        } else if reader.read_bit()? {
            reader.read::<6, u32>()?
        } else {
            reader.read_to()?
        }
    } else {
        1
    });

    if !reader.read_bit()? {
        return Ok(frame);
    }

    frame.r#move = read_axes(reader, frame.r#move)?;

    frame.look = read_axes(reader, frame.look)?;

    if reader.read_bit()? {
        frame.rotx = frame.rotx.wrapping_add(if reader.read_bit()? {
            reader.read::<8, i16>()?
        } else if reader.read_bit()? {
            reader.read::<10, i16>()?
        } else {
            reader.read_to()?
        });
    }

    if reader.read_bit()? {
        frame.roty = frame.roty.wrapping_add(if reader.read_bit()? {
            reader.read::<8, i16>()?
        } else if reader.read_bit()? {
            reader.read::<10, i16>()?
        } else {
            reader.read_to()?
        });
    }

    if reader.read_bit()? {
        frame._7 = frame._7.wrapping_add(if reader.read_bit()? {
            reader.read::<5, u16>()?
        } else if reader.read_bit()? {
            reader.read::<8, u16>()?
        } else {
            reader.read_to()?
        });
    }

    if reader.read_bit()? {
        frame.buttons = Buttons::from_bits_retain(reader.read::<24, u32>()?);
    }

    if reader.read_bit()? {
        frame._6 = reader.read_to()?;
    }

    Ok(frame)
}

fn read_axes(reader: &mut impl BitRead, last: [i8; 2]) -> io::Result<[i8; 2]> {
    if !reader.read_bit()? {
        return Ok(last);
    }

    if reader.read_bit()? {
        const DIRECTIONS: [[i8; 2]; 8] = [
            [127, 0],
            [127, 127],
            [0, 127],
            [-127, 127],
            [-127, 0],
            [-127, -127],
            [0, -127],
            [127, -127],
        ];

        return if reader.read_bit()? {
            Ok(DIRECTIONS[reader.read::<3, u8>()? as usize])
        } else {
            Ok([0, 0])
        };
    }

    Ok([
        if reader.read_bit()? {
            reader.read_to()?
        } else {
            last[0]
        },
        if reader.read_bit()? {
            reader.read_to()?
        } else {
            last[1]
        },
    ])
}
