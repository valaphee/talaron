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

// TODO
#[derive(Debug)]
pub struct ShotEvent {
    pub frame:     u32,
    pub ordinal:   u16,
    pub spread:    Option<f32>,
    pub _3:        (),
    pub _4:        u16,
    pub _5:        u16,
    pub _6:        u8,
    pub _7:        u16,
    pub _8:        Option<u16>,
    pub _9:        u16,
    pub origin:    [f32; 3],
    pub direction: u32,
    pub _12:       Option<[f32; 3]>,
    pub _13:       Option<Vec<Option<(bool, u32)>>>,
    pub _14:       (),
}

// TODO
fn read_shot_events(reader: &mut impl BitRead) -> Result<Option<Vec<ShotEvent>>> {
    Ok(if reader.read_bit()? {
        let mut inner = Vec::<ShotEvent>::new();
        while reader.read_bit()? {
            let frame = if let Some(last) = inner.last() {
                read_0_2::<4, 8, u32>(reader)? + last.frame
            } else {
                read_0_2::<8, 16, u32>(reader)?
            };
            let ordinal = read_0_2::<4, 8, u16>(reader)?;
            let spread = if reader.read_bit()? {
                Some(reader.read_to::<f32>()?)
            } else {
                None
            };
            let _3 = if reader.read_bit()? {
                return Err(ErrorKind::Unsupported.into());
            };
            let _4 = read_0_2::<4, 8, u16>(reader)?;
            let _5 = read_0_2::<4, 8, u16>(reader)?;
            let _6 = reader.read::<6, u8>()?;
            let _7 = read_0_2::<4, 8, u16>(reader)?;
            let _8 = if !reader.read_bit()? {
                Some(read_0_2::<4, 8, u16>(reader)?)
            } else {
                None
            };
            let _9 = read_0_2::<4, 8, u16>(reader)?;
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
                let count = read_0_2::<4, 8, u16>(reader)?;
                let mut inner = Vec::with_capacity(count as usize);
                if count != 0 {
                    let _0 = reader.read::<2, u8>()?;
                    let _1 = read_0_2::<8, 16, u32>(reader)?;
                    for _ in 1..count {
                        inner.push(if !reader.read_bit()? {
                            Some((reader.read_bit()?, read_0_2::<4, 8, u32>(reader)?))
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

            inner.push(ShotEvent {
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

// TODO
#[derive(Debug)]
pub struct ProjectileUpdate {
    pub _0:       u32,
    pub _1:       u32,
    pub _2:       Option<u8>,
    pub _3:       bool,
    pub position: [f32; 3],
    pub velocity: Option<[f32; 3]>,
    pub _6:       Option<f32>,
    pub _7:       Option<u32>,
    pub _8:       (),
    pub _9:       Option<(u8, u32, bool)>,
    pub _10:      (),
    pub _11:      Option<u32>,
    pub _12:      Option<u32>,
    pub _13:      Option<u32>,
    pub _14:      (),
    pub _15:      Option<(u8, u32, u32)>,
    pub _16:      (),
    pub _17:      Option<(f32, f32, u32)>,
    pub _18:      bool,
    pub _19:      Option<ProjectileUpdate_0>,
}

// TODO
#[derive(Debug)]
pub enum ProjectileUpdate_0 {
    _0 {
        _0: u8,
        _1: u32,
        _2: Option<u32>,
        _3: Option<(u8, u32, u8, u32)>,
        _4: Option<[f32; 3]>,
        _5: Option<u32>,
    },
    _1 {
        _0: (),
        _1: Option<u32>,
        _2: (),
    },
    _2,
}

// TODO
fn read_projectile_update(reader: &mut impl BitRead) -> Result<Option<ProjectileUpdate>> {
    Ok(if reader.read_bit()? {
        let _0 = read_0_2::<8, 16, u32>(reader)?;
        let _1 = read_0_2::<8, 16, u32>(reader)?;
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
            Some(read_1_2::<4, 8, u32>(reader)?)
        } else {
            None
        };
        let _8 = if reader.read::<2, u8>()? != 0 {
            return Err(ErrorKind::Unsupported.into());
        };
        let _9 = if reader.read_bit()? {
            Some((
                reader.read::<4, u8>()?,
                read_0_2::<8, 16, u32>(reader)?,
                reader.read_bit()?,
            ))
        } else {
            None
        };
        let _10 = if reader.read_bit()? {
            return Err(ErrorKind::Unsupported.into());
        };
        let _11 = if reader.read_bit()? {
            Some(read_1_2::<4, 8, u32>(reader)?)
        } else {
            None
        };
        let _12 = if _3 && reader.read_bit()? {
            Some(read_0_2::<16, 24, u32>(reader)?)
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
                read_0_2::<8, 16, u32>(reader)?,
                read_0_2::<8, 16, u32>(reader)?,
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
                read_0_2::<8, 16, u32>(reader)?,
            ))
        } else {
            None
        };
        let _18 = reader.read_bit()?;
        let _19 = if reader.read_bit()? {
            Some(if reader.read_bit()? {
                let _0 = reader.read::<6, u8>()?;
                let _1 = read_0_2::<8, 16, u32>(reader)?;
                let _2 = if reader.read_bit()? {
                    Some(read_0_2::<8, 16, u32>(reader)?)
                } else {
                    None
                };
                let _3 = match reader.read::<2, u8>()? {
                    0 => None,
                    3 => Some((
                        reader.read::<2, u8>()?,
                        read_0_2::<8, 16, u32>(reader)?,
                        reader.read::<2, u8>()?,
                        read_0_2::<8, 16, u32>(reader)?,
                    )),
                    _ => return Err(ErrorKind::Unsupported.into()),
                };
                let _4 = if reader.read_bit()? {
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
                let _5 = if reader.read_bit()? {
                    Some(reader.read::<32, u32>()?)
                } else {
                    None
                };
                ProjectileUpdate_0::_0 {
                    _0,
                    _1,
                    _2,
                    _3,
                    _4,
                    _5,
                }
            } else if reader.read_bit()? {
                let _0 = if reader.read_bit()? {
                    return Err(ErrorKind::Unsupported.into());
                };
                let _1 = if reader.read_bit()? {
                    Some(read_0_2::<8, 16, u32>(reader)?)
                } else {
                    None
                };
                let _2 = if reader.read::<4, u8>()? != 0 {
                    return Err(ErrorKind::Unsupported.into());
                };
                ProjectileUpdate_0::_1 { _0, _1, _2 }
            } else {
                ProjectileUpdate_0::_2
            })
        } else {
            None
        };

        Some(ProjectileUpdate {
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
            _19,
        })
    } else {
        None
    })
}

// TODO
#[derive(Debug)]
pub struct Movement {
    pub frame:    u32,
    pub flags:    Option<u32>,
    pub _2:       Option<u8>,
    pub pitch:    i32,
    pub _4:       Option<(i32, i8, i8)>,
    pub throttle: [i8; 2],
    pub yaw:      i32,
    pub position: [i32; 3],
    pub velocity: Option<[i32; 3]>,
    pub _9:       Option<i32>,
}

// TODO
pub fn read_movement(reader: &mut impl BitRead) -> Result<Movement> {
    let frame = if !reader.read_bit()? {
        0
    } else {
        read_1_2::<4, 10, u32>(reader)?
    };
    let flags = if reader.read_bit()? {
        let mut value = 0u32;
        for i in 0..4 {
            if reader.read_bit()? {
                value |= reader.read::<8, u32>()? << (8 * i);
            }
        }
        Some(value)
    } else {
        None
    };
    if reader.read_bit()? {
        return Err(ErrorKind::Unsupported.into());
    }
    let _2 = if reader.read_bit()? {
        Some(reader.read::<5, u8>()?)
    } else {
        None
    };
    let pitch = read_1_3_default::<8, 10, 16, i32>(reader)?;
    let _4 = if reader.read_bit()? {
        Some((
            read_1_3_default::<8, 10, 16, i32>(reader)?,
            if reader.read_bit()? {
                reader.read::<8, i8>()?
            } else {
                0
            },
            if reader.read_bit()? {
                reader.read::<8, i8>()?
            } else {
                0
            },
        ))
    } else {
        None
    };
    let throttle = [
        if reader.read_bit()? {
            reader.read::<8, i8>()?
        } else {
            0
        },
        if reader.read_bit()? {
            reader.read::<8, i8>()?
        } else {
            0
        },
    ];
    let yaw = read_1_3_default::<8, 10, 16, i32>(reader)?;
    if reader.read::<2, u8>()? != 0 {
        return Err(ErrorKind::Unsupported.into());
    }
    let position = [
        read_1_3_default::<8, 10, 24, i32>(reader)?,
        read_1_3_default::<8, 10, 24, i32>(reader)?,
        read_1_3_default::<8, 10, 24, i32>(reader)?,
    ];
    let velocity = if reader.read_bit()? {
        Some([
            read_1_3_default::<8, 10, 24, i32>(reader)?,
            read_1_3_default::<8, 10, 24, i32>(reader)?,
            read_1_3_default::<8, 10, 24, i32>(reader)?,
        ])
    } else {
        None
    };
    let _9 = if reader.read_bit()? {
        if !reader.read_bit()? {
            return Err(ErrorKind::Unsupported.into());
        }
        Some(read_1_3_default::<8, 10, 24, i32>(reader)?)
    } else {
        None
    };

    Ok(Movement {
        frame,
        flags,
        _2,
        pitch,
        _4,
        throttle,
        yaw,
        position,
        velocity,
        _9,
    })
}

#[derive(Debug)]
pub enum EntityOperation {
    None,
    Create((Vec<u8>, u8)),
    Update((Vec<u8>, u8)),
    Delete,
}

// TODO
pub fn read_entity_create(reader: &mut impl BitRead) -> Result<()> {
    Ok(())
}

// TODO
pub fn read_entity_update(reader: &mut impl BitRead) -> Result<()> {
    for _ in 0..reader.read_to::<u8>()? {
        match reader.read_to::<u8>()? {
            _ => return Err(ErrorKind::Unsupported.into()),
        }
    }

    Ok(())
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
