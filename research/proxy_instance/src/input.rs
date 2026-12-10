use std::io;

use bitflags::bitflags;
use bitstream_io::BitRead;

#[derive(Debug)]
pub struct Input {
    pub _0: u16,
    pub _1: u8,
    pub frames: Vec<InputFrame>,
}

#[derive(Debug, Clone)]
pub struct InputFrame {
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

pub fn read(reader: &mut impl BitRead) -> io::Result<Option<Input>> {
    if !reader.read_bit()? {
        return Ok(None);
    }

    reader.read_to::<u32>()?;

    let _0 = reader.read_to()?;
    let _1 = reader.read_to()?;
    let frame_count = reader.read_to::<u8>()?;

    let mut frames = Vec::with_capacity(frame_count as usize);

    if frame_count != 0 {
        frames.push(read_frame(reader)?);

        for _ in 1..frame_count {
            frames.push(read_frame_delta(reader, frames.last().unwrap())?);
        }
    }

    Ok(Some(Input { _0, _1, frames }))
}

fn read_frame(reader: &mut impl BitRead) -> io::Result<InputFrame> {
    Ok(InputFrame {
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

fn read_frame_delta(reader: &mut impl BitRead, frame: &InputFrame) -> io::Result<InputFrame> {
    let mut frame = frame.clone();

    frame._0 = frame._0.wrapping_add(if reader.read_bit()? {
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
