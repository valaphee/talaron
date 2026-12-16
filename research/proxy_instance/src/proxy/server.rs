use std::io::{Cursor, ErrorKind, Result};

use bitstream_io::{BitRead, BitReader, LittleEndian};

use super::jam;

#[derive(Debug)]
pub struct Packet {
    pub frame:     u32,
    pub frame_ack: u32,
    pub flags:     u8,
    pub _3:        Vec<u16>,
    pub entities:  Vec<Entity>,
}

#[derive(Debug)]
pub struct Entity {
    pub id:          u32,
    pub statescript: Option<Statescript>,
    pub shots:       Option<Vec<Shot>>,
    pub projectile:  Option<Projectile>,
    pub movement:    Option<(Vec<u8>, u8)>,
    pub operation:   EntityOperation,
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
pub struct Shot {
    frame:     u32,
    ordinal:   u32,
    spread:    Option<f32>,
    _3:        (),
    _4:        u32,
    _5:        u32,
    _6:        u8,
    _7:        u32,
    _8:        Option<u32>,
    _9:        u32,
    origin:    [f32; 3],
    direction: u32,
    _12:       Option<[f32; 3]>,
    _13:       Option<Vec<Option<(bool, u32)>>>,
    _14:       (),
}

#[derive(Debug)]
pub struct Projectile {
    _0:       u32,
    _1:       u32,
    _2:       Option<u8>,
    _3:       bool,
    position: [f32; 3],
    velocity: Option<[f32; 3]>,
    _6:       Option<f32>,
    _7:       Option<u32>,
    _8:       (),
    _9:       Option<(u8, u32, bool)>,
    _10:      (),
    _11:      Option<u32>,
    _12:      Option<u32>,
    _13:      Option<u32>,
    _14:      (),
    _15:      Option<(u8, u32, u32)>,
    _16:      (),
    _17:      Option<(f32, f32, u32)>,
    _18:      (),
}

#[derive(Debug)]
pub enum EntityOperation {
    None,
    Create((Vec<u8>, u8)),
    Update((Vec<u8>, u8)),
    Delete,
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

    let frame = read_var_b::<18, 24, 32>(&mut reader)?;

    if reader.read_bit()? {
        let reliable = reader.read::<4, u8>()?;
        let unreliable = reader.read::<4, u8>()?;

        for index in 0..reliable + unreliable {
            if index < reliable {
                reader.read_to::<u32>()?;
            }

            let channel = reader.read_to::<u8>()?;
            let message_type = reader.read_to::<u8>()?;

            let protocol = channels[channel as usize];
            let message_type = &protocol.messages[message_type as usize];

            if matches!(message_type.id, 25000..=25002) {
                return Err(ErrorKind::Unsupported.into());
            }

            let _message = jam::read(message_type, &mut reader)?;
        }
    }

    let frame_ack = read_var_b::<18, 24, 32>(&mut reader)?;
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
        frame_ack,
        flags,
        _3,
        entities,
    })
}

fn read_entity(reader: &mut impl BitRead) -> Result<Entity> {
    let id = if reader.read_bit()? {
        reader.read::<17, u32>()?
    } else {
        reader.read::<30, u32>()?
    } | 0x8000_0000;

    if !reader.read_bit()? {
        return Ok(Entity {
            id,
            statescript: None,
            shots: None,
            projectile: None,
            movement: None,
            operation: EntityOperation::None,
        });
    }

    if !reader.read_bit()? {
        return Ok(Entity {
            id,
            statescript: None,
            shots: None,
            projectile: None,
            movement: None,
            operation: EntityOperation::None,
        });
    }

    let statescript = if reader.read_bit()? {
        Some(Statescript {
            _0: reader.read_bit()?,
            _1: read_var_a::<16, 24, 32>(reader)?,
            _2: read_var_a::<8, 16, 32>(reader)?,
            _3: if reader.read_bit()? {
                Some(reader.read::<6, u8>()?)
            } else {
                None
            },
            _4: {
                let bits = read_var_a::<8, 16, 32>(reader)?;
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
            shots: None,
            projectile: None,
            movement: None,
            operation: EntityOperation::None,
        });
    }

    let shots = read_shots(reader)?;
    let projectile = read_projectile(reader)?;

    if !reader.read_bit()? {
        return Ok(Entity {
            id,
            statescript,
            shots,
            projectile,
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
            shots,
            projectile,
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
        shots,
        projectile,
        movement,
        operation,
    })
}

fn read_shots(reader: &mut impl BitRead) -> Result<Option<Vec<Shot>>> {
    Ok(if reader.read_bit()? {
        let mut inner = Vec::<Shot>::new();
        while reader.read_bit()? {
            let frame = if let Some(last) = inner.last() {
                read_var_a::<4, 8, 32>(reader)? + last.frame
            } else {
                read_var_a::<8, 16, 32>(reader)?
            };
            let ordinal = read_var_a::<4, 8, 16>(reader)?;
            let spread = if reader.read_bit()? {
                Some(reader.read_to::<f32>()?)
            } else {
                None
            };
            let _3 = if reader.read_bit()? {
                return Err(ErrorKind::Unsupported.into());
            };
            let _4 = read_var_a::<4, 8, 16>(reader)?;
            let _5 = read_var_a::<4, 8, 16>(reader)?;
            let _6 = reader.read::<6, u8>()?;
            let _7 = read_var_a::<4, 8, 16>(reader)?;
            let _8 = if !reader.read_bit()? {
                Some(read_var_a::<4, 8, 16>(reader)?)
            } else {
                None
            };
            let _9 = read_var_a::<4, 8, 16>(reader)?;
            let origin = [
                reader.read_to::<f32>()?,
                reader.read_to::<f32>()?,
                reader.read_to::<f32>()?,
            ];
            let direction = reader.read_to::<u32>()?;
            let _12 = if reader.read_bit()? {
                Some([
                    reader.read_to::<f32>()?,
                    reader.read_to::<f32>()?,
                    reader.read_to::<f32>()?,
                ])
            } else {
                None
            };
            let _13 = if reader.read_bit()? {
                let count = read_var_a::<4, 8, 16>(reader)?;
                let mut inner = Vec::with_capacity(count as usize);
                if count != 0 {
                    let _0 = reader.read::<2, u8>()?;
                    let _1 = read_var_a::<8, 16, 32>(reader)?;
                    for _ in 1..count {
                        inner.push(if !reader.read_bit()? {
                            Some((reader.read_bit()?, read_var_a::<4, 8, 32>(reader)?))
                        } else {
                            None
                        })
                    }
                }
                Some(inner)
            } else {
                None
            };
            let _14 = if reader.read_bit()? {
                return Err(ErrorKind::Unsupported.into());
            };

            inner.push(Shot {
                frame,
                ordinal,
                spread,
                _3,
                _4,
                _5,
                _6,
                _7,
                _8,
                _9,
                origin,
                direction,
                _12,
                _13,
                _14,
            });
        }

        Some(inner)
    } else {
        None
    })
}

fn read_projectile(reader: &mut impl BitRead) -> Result<Option<Projectile>> {
    Ok(if reader.read_bit()? {
        let _0 = read_var_a::<8, 16, 32>(reader)?;
        let _1 = read_var_a::<8, 16, 32>(reader)?;
        let _2 = if reader.read_bit()? {
            Some(reader.read::<2, u8>()?)
        } else {
            None
        };
        let _3 = reader.read_bit()?;
        let position = [
            reader.read_to::<f32>()?,
            reader.read_to::<f32>()?,
            reader.read_to::<f32>()?,
        ];
        let velocity = if reader.read_bit()? {
            Some([
                reader.read_to::<f32>()?,
                reader.read_to::<f32>()?,
                reader.read_to::<f32>()?,
            ])
        } else {
            None
        };
        let _6 = if _2.is_none() && reader.read_bit()? {
            Some(reader.read_to::<f32>()?)
        } else {
            None
        };
        let _7 = if reader.read_bit()? {
            Some(read_var_b::<4, 8, 32>(reader)?)
        } else {
            None
        };
        let _8 = if reader.read::<2, u8>()? != 0 {
            return Err(ErrorKind::Unsupported.into());
        };
        let _9 = if reader.read_bit()? {
            Some((
                reader.read::<4, u8>()?,
                read_var_a::<8, 16, 32>(reader)?,
                reader.read_bit()?,
            ))
        } else {
            None
        };
        let _10 = if reader.read_bit()? {
            return Err(ErrorKind::Unsupported.into());
        };
        let _11 = if reader.read_bit()? {
            Some(read_var_b::<4, 8, 32>(reader)?)
        } else {
            None
        };
        let _12 = if _3 && reader.read_bit()? {
            Some(read_var_a::<16, 24, 32>(reader)?)
        } else {
            None
        };
        let _13 = if reader.read_bit()? {
            Some(reader.read::<18, u32>()?)
        } else {
            None
        };
        let _14 = if reader.read::<2, u8>()? != 0 {
            return Err(ErrorKind::Unsupported.into());
        };
        let _15 = if reader.read_bit()? {
            Some((
                reader.read::<2, u8>()?,
                read_var_a::<8, 16, 32>(reader)?,
                read_var_a::<8, 16, 32>(reader)?,
            ))
        } else {
            None
        };
        let _16 = if _2 == Some(3) && reader.read_bit()? {
            return Err(ErrorKind::Unsupported.into());
        };
        let _17 = if reader.read_bit()? {
            Some((
                reader.read_to::<f32>()?,
                reader.read_to::<f32>()?,
                read_var_a::<8, 16, 32>(reader)?,
            ))
        } else {
            None
        };
        let _18 = if !reader.read_bit()? {
            return Err(ErrorKind::Unsupported.into());
        };
        if reader.read_bit()? {
            if reader.read_bit()? {
                if reader.read::<6, u8>()? != 35 {
                    return Err(ErrorKind::Unsupported.into());
                }
                read_var_a::<8, 16, 32>(reader)?;
                if reader.read_bit()? {
                    read_var_a::<8, 16, 32>(reader)?;
                }
                match reader.read::<2, u8>()? {
                    0 => {}
                    3 => {
                        reader.read::<2, u8>()?;
                        read_var_a::<8, 16, 32>(reader)?;
                        reader.read::<2, u8>()?;
                        read_var_a::<8, 16, 32>(reader)?;
                    }
                    _ => return Err(ErrorKind::Unsupported.into()),
                }
                if reader.read_bit()? {
                    if !reader.read_bit()? {
                        return Err(ErrorKind::Unsupported.into());
                    }
                    Some([
                        reader.read_to::<f32>()?,
                        reader.read_to::<f32>()?,
                        reader.read_to::<f32>()?,
                    ])
                } else {
                    None
                };
                if !reader.read_bit()? {
                    return Err(ErrorKind::Unsupported.into());
                }
                reader.read::<32, u32>()?;
            } else if reader.read_bit()? {
                if reader.read::<2, u8>()? != 2 {
                    return Err(ErrorKind::Unsupported.into());
                }
                read_var_a::<8, 16, 32>(reader)?;
                if reader.read::<4, u8>()? != 0 {
                    return Err(ErrorKind::Unsupported.into());
                }
            }
        };

        Some(Projectile {
            _0,
            _1,
            _2,
            _3,
            position,
            velocity,
            _6,
            _7,
            _8,
            _9,
            _10,
            _11,
            _12,
            _13,
            _14,
            _15,
            _16,
            _17,
            _18,
        })
    } else {
        None
    })
}

fn read_var_a<const A: u32, const B: u32, const C: u32>(reader: &mut impl BitRead) -> Result<u32> {
    if !reader.read_bit()? {
        reader.read::<A, u32>()
    } else if !reader.read_bit()? {
        reader.read::<B, u32>()
    } else {
        reader.read::<C, u32>()
    }
}

fn read_var_b<const A: u32, const B: u32, const C: u32>(reader: &mut impl BitRead) -> Result<u32> {
    if reader.read_bit()? {
        reader.read::<A, u32>()
    } else if reader.read_bit()? {
        reader.read::<B, u32>()
    } else {
        reader.read::<C, u32>()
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

pub fn read_entity_create(reader: &mut impl BitRead) -> Result<()> {
    Ok(())
}

pub fn read_entity_update(reader: &mut impl BitRead) -> Result<()> {
    for _ in 0..reader.read_to::<u8>()? {
        match reader.read_to::<u8>()? {
            _ => return Err(ErrorKind::Unsupported.into()),
        }
    }

    Ok(())
}

pub fn read_movement(reader: &mut impl BitRead) -> Result<()> {
    Ok(())
}
