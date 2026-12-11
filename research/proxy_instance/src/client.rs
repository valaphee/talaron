use std::io::Result;

use bitflags::bitflags;
use bitstream_io::{BitRead, BitReader, LittleEndian};

use crate::{C2S, jam};

#[derive(Debug)]
pub struct Packet {
    pub _0: u32,
    pub _1: u16,
    pub _2: u8,
    pub inputs: Vec<Input>,
}

#[derive(Debug, Clone)]
pub struct Input {
    pub _0: u32,
    pub r#move: [i8; 2],
    pub look: [i8; 2],
    pub rotx: i16,
    pub roty: i16,
    pub buttons: Buttons,
    pub _6: u8,
    pub _7: u16,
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

pub fn read(buf: &[u8], channels: &[&jam::schema::Protocol]) -> Result<Option<Packet>> {
    let mut reader = BitReader::<_, LittleEndian>::new(buf);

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

            let message = jam::read(message_type, &mut reader)?;

            if false {
                println!(
                    "{C2S}C → S{C2S:#} {} {} {:?}",
                    protocol.name, message_type.name, message,
                );
            }
        }
    }

    if !reader.read_bit()? {
        return Ok(None);
    }

    let _0 = reader.read_to()?;
    let _1 = reader.read_to()?;
    let _2 = reader.read_to()?;
    let input_count = reader.read_to::<u8>()?;

    let mut inputs = Vec::with_capacity(input_count as usize);

    if input_count != 0 {
        inputs.push(read_input(&mut reader)?);

        for _ in 1..input_count {
            inputs.push(read_input_delta(&mut reader, inputs.last().unwrap())?);
        }
    }

    Ok(Some(Packet { _0, _1, _2, inputs }))
}

fn read_input(reader: &mut impl BitRead) -> Result<Input> {
    Ok(Input {
        _0: reader.read_to()?,
        r#move: read_axes(reader, [0, 0])?,
        look: read_axes(reader, [0, 0])?,
        rotx: reader.read_to()?,
        roty: reader.read_to()?,
        buttons: Buttons::from_bits_retain(reader.read::<24, u32>()?),
        _6: reader.read_to()?,
        _7: reader.read_to()?,
    })
}

fn read_input_delta(reader: &mut impl BitRead, input: &Input) -> Result<Input> {
    let mut input = input.clone();

    input._0 = input._0.wrapping_add(if reader.read_bit()? {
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
        return Ok(input);
    }

    input.r#move = read_axes(reader, input.r#move)?;
    input.look = read_axes(reader, input.look)?;

    if reader.read_bit()? {
        input.rotx = input.rotx.wrapping_add(if reader.read_bit()? {
            reader.read::<8, i16>()?
        } else if reader.read_bit()? {
            reader.read::<10, i16>()?
        } else {
            reader.read_to()?
        });
    }

    if reader.read_bit()? {
        input.roty = input.roty.wrapping_add(if reader.read_bit()? {
            reader.read::<8, i16>()?
        } else if reader.read_bit()? {
            reader.read::<10, i16>()?
        } else {
            reader.read_to()?
        });
    }

    if reader.read_bit()? {
        input._7 = input._7.wrapping_add(if reader.read_bit()? {
            reader.read::<5, u16>()?
        } else if reader.read_bit()? {
            reader.read::<8, u16>()?
        } else {
            reader.read_to()?
        });
    }

    if reader.read_bit()? {
        input.buttons = Buttons::from_bits_retain(reader.read::<24, u32>()?);
    }

    if reader.read_bit()? {
        input._6 = reader.read_to()?;
    }

    Ok(input)
}

fn read_axes(reader: &mut impl BitRead, last: [i8; 2]) -> Result<[i8; 2]> {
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

        return Ok(if reader.read_bit()? {
            DIRECTIONS[reader.read::<3, u8>()? as usize]
        } else {
            [0, 0]
        });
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
