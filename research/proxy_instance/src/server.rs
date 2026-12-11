use std::io::{ErrorKind, Result};

use bitstream_io::{BitRead, BitReader, LittleEndian};

use crate::{S2C, jam};

#[derive(Debug)]
pub struct Packet {
    pub _0: u32,
    pub _1: u32,
    pub _2: u8,
    pub _3: Vec<u16>,
    pub entities: Vec<Entity>,
}

#[derive(Debug)]
pub struct Entity {
    pub id: u32,
    pub statescript: Option<Statescript>,
    pub _2: Option<()>,
    pub _3: Option<()>,
    pub _4: Option<()>,
    pub _5: EntityOperation,
}

#[derive(Debug)]
pub struct Statescript {
    pub _0: bool,
    pub _1: u32,
    pub _2: u32,
    pub _3: Option<u8>,
    pub _4: (),
}

#[derive(Debug)]
pub enum EntityOperation {
    None,
    Create(()),
    Update(()),
    Destroy,
}

pub fn read(buf: &[u8], channels: &[&jam::schema::Protocol]) -> Result<Packet> {
    let decompressed;
    let mut reader =
        BitReader::<_, LittleEndian>::new(if buf[4..].starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
            let compressed_len = u16::from_le_bytes(buf[..2].try_into().unwrap()) as usize;

            decompressed = zstd::stream::decode_all(&buf[4..][..compressed_len])?;
            decompressed.as_slice()
        } else {
            &buf[4..]
        });

    let _0 = if reader.read_bit()? {
        reader.read::<18, u32>()?
    } else if reader.read_bit()? {
        reader.read::<24, u32>()?
    } else {
        reader.read::<32, u32>()?
    };

    if reader.read_bit()? {
        let reliable = reader.read::<4, u8>()?;
        let unreliable = reader.read::<4, u8>()?;

        for index in 0..reliable + unreliable {
            if index < reliable {
                reader.read::<32, u32>()?;
            }

            let channel = reader.read::<8, u8>()?;
            let message_type = reader.read::<8, u8>()?;

            let protocol = channels[channel as usize];
            let message_type = &protocol.messages[message_type as usize];

            if matches!(message_type.id, 25000..=25002) {
                return Err(ErrorKind::Unsupported.into());
            }

            let message = jam::read(message_type, &mut reader)?;

            if false {
                println!(
                    "{S2C}S → C{S2C:#} {} {} {:?}",
                    protocol.name, message_type.name, message,
                );
            }
        }
    }

    let _1 = if reader.read_bit()? {
        reader.read::<18, u32>()?
    } else if reader.read_bit()? {
        reader.read::<24, u32>()?
    } else {
        reader.read::<32, u32>()?
    };

    let _2 = reader.read::<7, u8>()?;

    let mut _3 = Vec::new();
    while reader.read_bit()? {
        _3.push(reader.read::<16, u16>()?);
    }

    let entity_count = buf[3] as usize;
    let mut entities = Vec::with_capacity(entity_count);
    for _ in 0..entity_count {
        reader.read::<2, u8>()?;
        let id = 0x80000000 | reader.read::<16, u32>()?;

        if !reader.read_bit()? {
            return Err(ErrorKind::InvalidData.into());
        }

        if !reader.read_bit()? {
            return Err(ErrorKind::InvalidData.into());
        }

        let statescript = if reader.read_bit()? {
            let _0 = reader.read_bit()?;
            let _1 = if !reader.read_bit()? {
                reader.read::<16, u32>()?
            } else if !reader.read_bit()? {
                reader.read::<24, u32>()?
            } else {
                reader.read::<32, u32>()?
            };
            let _2 = if !reader.read_bit()? {
                reader.read::<8, u32>()?
            } else if !reader.read_bit()? {
                reader.read::<16, u32>()?
            } else {
                reader.read::<32, u32>()?
            };
            let _3 = if reader.read_bit()? {
                Some(reader.read::<6, u8>()?)
            } else {
                None
            };
            let bits = if !reader.read_bit()? {
                reader.read::<8, u32>()?
            } else if !reader.read_bit()? {
                reader.read::<16, u32>()?
            } else {
                reader.read::<32, u32>()?
            };
            reader.skip(bits)?;

            Some(Statescript {
                _0,
                _1,
                _2,
                _3,
                _4: (),
            })
        } else {
            None
        };

        if !reader.read_bit()? {
            return Err(ErrorKind::InvalidData.into());
        }

        if reader.read_bit()? {
            return Err(ErrorKind::Unsupported.into());
        }

        if reader.read_bit()? {
            return Err(ErrorKind::Unsupported.into());
        }

        if !reader.read_bit()? {
            return Err(ErrorKind::InvalidData.into());
        }

        let _4 = if reader.read_bit()? {
            let bits = reader.read::<12, u32>()? - 12;
            reader.skip(bits)?;
            Some(())
        } else {
            None
        };

        if !reader.read_bit()? {
            return Err(ErrorKind::InvalidData.into());
        }

        let _5 = match reader.read::<2, u8>()? {
            1 => {
                return Err(ErrorKind::Unsupported.into());
            }
            2 => {
                let bits = reader.read::<14, u32>()?;
                reader.skip(bits)?;
                EntityOperation::Update(())
            }
            3 => EntityOperation::Destroy,
            _ => EntityOperation::None,
        };

        if !reader.read_bit()? {
            return Err(ErrorKind::InvalidData.into());
        }

        entities.push(Entity {
            id,
            statescript,
            _2: None,
            _3: None,
            _4,
            _5,
        });
    }

    Ok(Packet {
        _0,
        _1,
        _2,
        _3,
        entities,
    })
}
