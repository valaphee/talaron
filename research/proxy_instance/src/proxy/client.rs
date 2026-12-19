use std::io::Result;

use bitflags::bitflags;
use bitstream_io::{BitRead, BitReader, LittleEndian};

use super::jam;

#[derive(Debug)]
pub struct Packet {
    pub messages: Vec<(u32, (u32, jam::Value))>,
    pub commands: Option<Commands>,
}

#[derive(Debug)]
pub struct Commands {
    pub _0:       u32,
    pub _1:       u16,
    pub _2:       u8,
    pub commands: Vec<Command>,
}

#[derive(Debug, Clone)]
pub struct Command {
    pub frame:    u32,
    pub throttle: [i8; 2],
    pub steering: [i8; 2],
    pub yaw:      i16,
    pub pitch:    i16,
    pub buttons:  Buttons,
    pub _6:       u8,
    pub _7:       u16,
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

pub fn read(channels: &[&jam_schema::Protocol], buf: &[u8]) -> Result<Packet> {
    let mut reader = BitReader::<_, LittleEndian>::new(buf);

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

            messages.push((
                seq,
                (message_type.id, jam::read(message_type, &mut reader)?),
            ));
        }
    }

    let commands = if reader.read_bit()? {
        let _0 = reader.read_to()?;
        let _1 = reader.read_to()?;
        let _2 = reader.read_to()?;

        let command_count = reader.read_to::<u8>()?;
        let mut commands = Vec::with_capacity(command_count as usize);
        if command_count != 0 {
            commands.push(read_command(&mut reader)?);
            for _ in 1..command_count {
                commands.push(read_command_delta(&mut reader, commands.last().unwrap())?);
            }
        }

        Some(Commands {
            _0,
            _1,
            _2,
            commands,
        })
    } else {
        None
    };

    Ok(Packet { messages, commands })
}

fn read_command(reader: &mut impl BitRead) -> Result<Command> {
    Ok(Command {
        frame:    reader.read_to()?,
        throttle: read_axes(reader, [0, 0])?,
        steering: read_axes(reader, [0, 0])?,
        yaw:      reader.read_to()?,
        pitch:    reader.read_to()?,
        buttons:  Buttons::from_bits_retain(reader.read::<24, u32>()?),
        _6:       reader.read_to()?,
        _7:       reader.read_to()?,
    })
}

fn read_command_delta(reader: &mut impl BitRead, command: &Command) -> Result<Command> {
    let mut command = command.clone();

    command.frame = command.frame.wrapping_add(if reader.read_bit()? {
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
        return Ok(command);
    }

    command.throttle = read_axes(reader, command.throttle)?;
    command.steering = read_axes(reader, command.steering)?;

    if reader.read_bit()? {
        command.yaw = command.yaw.wrapping_add(if reader.read_bit()? {
            reader.read::<8, i16>()?
        } else if reader.read_bit()? {
            reader.read::<10, i16>()?
        } else {
            reader.read_to()?
        });
    }

    if reader.read_bit()? {
        command.pitch = command.pitch.wrapping_add(if reader.read_bit()? {
            reader.read::<8, i16>()?
        } else if reader.read_bit()? {
            reader.read::<10, i16>()?
        } else {
            reader.read_to()?
        });
    }

    if reader.read_bit()? {
        command._7 = command._7.wrapping_add(if reader.read_bit()? {
            reader.read::<5, u16>()?
        } else if reader.read_bit()? {
            reader.read::<8, u16>()?
        } else {
            reader.read_to()?
        });
    }

    if reader.read_bit()? {
        command.buttons = Buttons::from_bits_retain(reader.read::<24, u32>()?);
    }

    if reader.read_bit()? {
        command._6 = reader.read_to()?;
    }

    Ok(command)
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
