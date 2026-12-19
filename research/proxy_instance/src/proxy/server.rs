use std::io::{Cursor, ErrorKind, Result};

use bitstream_io::{BitRead, BitReader, Integer, LittleEndian, Primitive};

use super::jam;

#[derive(Debug)]
pub struct Packet {
    pub frame:     u32,
    pub messages:  Vec<(u32, jam::Value)>,
    pub frame_ack: u32,
    pub flags:     u8,
    pub _3:        Vec<u16>,
    pub entities:  Vec<Entity>,
}

#[derive(Debug)]
pub struct Entity {
    pub id:                u32,
    pub statescript:       Option<Statescript>,
    pub shot_events:       Option<Vec<ShotEvent>>,
    pub projectile_update: Option<ProjectileUpdate>,
    pub movement:          Option<(Vec<u8>, u8)>,
    pub operation:         EntityOperation,
}

pub fn read(channels: &[&jam_schema::Protocol], buf: &[u8]) -> Result<Packet> {
    let decompressed;
    let end;
    let mut reader = BitReader::<_, LittleEndian>::new(Cursor::new(
        if buf[4..].starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
            let compressed_len = u16::from_le_bytes(buf[..2].try_into().unwrap()) as usize;

            decompressed = zstd::stream::decode_all(&buf[4..][..compressed_len])?;

            end = decompressed.len() as u64 * 8 - (8 - buf[2] as u64);
            &decompressed[..]
        } else {
            end = (buf.len() - 4) as u64 * 8;
            &buf[4..]
        },
    ));

    let frame = read_1_2::<18, 24, u32>(&mut reader)?;

    let mut messages = Vec::new();

    if reader.read_bit()? {
        let reliable = reader.read::<4, u8>()?;
        let unreliable = reader.read::<4, u8>()?;

        for index in 0..reliable + unreliable {
            let seq = if index < reliable {
                reader.read_to::<u32>()?
            } else {
                u32::MAX
            };

            let channel = reader.read_to::<u8>()?;
            let message_type = reader.read_to::<u8>()?;

            let protocol = channels[channel as usize];
            let message_type = &protocol.messages[message_type as usize];

            messages.push((seq, jam::read(message_type, &mut reader)?));
        }
    }

    let frame_ack = read_1_2::<18, 24, u32>(&mut reader)?;
    let flags = reader.read::<7, u8>()?;

    let mut _3 = Vec::new();
    while reader.read_bit()? {
        _3.push(reader.read_to::<u16>()?);
    }

    let entity_count = buf[3] as usize;
    let mut entities = Vec::with_capacity(entity_count);
    for _ in 0..entity_count {
        if reader.position_in_bits()? >= end {
            break;
        }

        entities.push(read_entity(&mut reader)?);
    }

    Ok(Packet {
        frame,
        messages,
        frame_ack,
        flags,
        _3,
        entities,
    })
}

fn read_entity(reader: &mut impl BitRead) -> Result<Entity> {
    let id = 0x8000_0000
        | if reader.read_bit()? {
            reader.read::<17, u32>()?
        } else {
            reader.read::<30, u32>()?
        };

    if !reader.read_bit()? {
        return Ok(Entity {
            id,
            statescript: None,
            shot_events: None,
            projectile_update: None,
            movement: None,
            operation: EntityOperation::None,
        });
    }

    if !reader.read_bit()? {
        return Ok(Entity {
            id,
            statescript: None,
            shot_events: None,
            projectile_update: None,
            movement: None,
            operation: EntityOperation::None,
        });
    }

    let statescript = if reader.read_bit()? {
        Some(Statescript {
            _0: reader.read_bit()?,
            _1: read_0_2::<16, 24, u32>(reader)?,
            _2: read_0_2::<8, 16, u32>(reader)?,
            _3: if reader.read_bit()? {
                Some(reader.read::<6, u8>()?)
            } else {
                None
            },
            _4: {
                let bits = read_0_2::<8, 16, u32>(reader)?;
                read_bits(reader, bits)?
            },
        })
    } else {
        None
    };

    if !reader.read_bit()? {
        return Ok(Entity {
            id,
            statescript,
            shot_events: None,
            projectile_update: None,
            movement: None,
            operation: EntityOperation::None,
        });
    }

    let shot_events = read_shot_events(reader)?;

    let projectile_update = read_projectile_update(reader)?;

    if !reader.read_bit()? {
        return Ok(Entity {
            id,
            statescript,
            shot_events,
            projectile_update,
            movement: None,
            operation: EntityOperation::None,
        });
    }

    let movement = if reader.read_bit()? {
        let bits = reader.read::<12, u32>()? - 12;
        Some(read_bits(reader, bits)?)
    } else {
        None
    };

    if !reader.read_bit()? {
        return Ok(Entity {
            id,
            statescript,
            shot_events,
            projectile_update,
            movement,
            operation: EntityOperation::None,
        });
    }

    let operation = match reader.read::<2, u8>()? {
        1 => {
            let bits = reader.read::<14, u32>()?;
            EntityOperation::Create(read_bits(reader, bits)?)
        }
        2 => {
            let bits = reader.read::<14, u32>()?;
            EntityOperation::Update(read_bits(reader, bits)?)
        }
        3 => EntityOperation::Delete,
        _ => EntityOperation::None,
    };

    reader.read_bit()?;

    Ok(Entity {
        id,
        statescript,
        shot_events,
        projectile_update,
        movement,
        operation,
    })
}

#[derive(Debug)]
pub struct Statescript {
    pub _0: bool,
    pub _1: u32,
    pub _2: u32,
    pub _3: Option<u8>,
    pub _4: (Vec<u8>, u8),
}

#[derive(Debug)]
pub struct ShotEvent;

fn read_shot_events(reader: &mut impl BitRead) -> Result<Option<Vec<ShotEvent>>> {
    Err(ErrorKind::Unsupported.into()) // TODO
}

#[derive(Debug)]
pub struct ProjectileUpdate;

fn read_projectile_update(reader: &mut impl BitRead) -> Result<Option<ProjectileUpdate>> {
    Err(ErrorKind::Unsupported.into()) // TODO
}

#[derive(Debug)]
pub enum EntityOperation {
    None,
    Create((Vec<u8>, u8)),
    Update((Vec<u8>, u8)),
    Delete,
}

fn read_0_2<const A: u32, const B: u32, I: Integer + Primitive>(
    reader: &mut impl BitRead,
) -> Result<I> {
    if !reader.read_bit()? {
        reader.read::<A, I>()
    } else if !reader.read_bit()? {
        reader.read::<B, I>()
    } else {
        reader.read_to::<I>()
    }
}

fn read_1_2<const A: u32, const B: u32, I: Integer + Primitive>(
    reader: &mut impl BitRead,
) -> Result<I> {
    if reader.read_bit()? {
        reader.read::<A, I>()
    } else if reader.read_bit()? {
        reader.read::<B, I>()
    } else {
        reader.read_to::<I>()
    }
}

fn read_1_3_default<const A: u32, const B: u32, const C: u32, I: Integer + Primitive + Default>(
    reader: &mut impl BitRead,
) -> Result<I> {
    if !reader.read_bit()? {
        Ok(I::default())
    } else if reader.read_bit()? {
        reader.read::<A, I>()
    } else if reader.read_bit()? {
        reader.read::<B, I>()
    } else if reader.read_bit()? {
        reader.read::<C, I>()
    } else {
        reader.read_to::<I>()
    }
}

fn read_bits(reader: &mut impl BitRead, bits: u32) -> Result<(Vec<u8>, u8)> {
    let bytes = (bits / 8) as usize;
    let trailing_bits = bits % 8;

    let mut _bytes = vec![0u8; bytes + usize::from(trailing_bits != 0)];

    reader.read_bytes(&mut _bytes[..bytes])?;

    if trailing_bits != 0 {
        _bytes[bytes] = reader.read_var::<u8>(trailing_bits)?;
    }

    Ok((_bytes, trailing_bits as u8))
}
