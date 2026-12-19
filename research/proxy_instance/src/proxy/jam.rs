use std::io::{ErrorKind, Result};
use std::ops::{Index, IndexMut};

use bitstream_io::BitRead;

pub enum Value {
    Bool(bool),
    U8(u8),
    S8(i8),
    U16(u16),
    S16(i16),
    U32(u32),
    S32(i32),
    U64(u64),
    S64(i64),
    F32(f32),
    F64(f64),
    String(String),
    Struct(Vec<(String, Self)>),
    Object(Vec<u8>),
    Array(Vec<Self>),
    ArrayFixed(Vec<Self>),
}

impl Value {
    pub fn as_bool(&self) -> bool {
        let Self::Bool(value) = self else {
            panic!();
        };
        *value
    }

    pub fn as_bool_mut(&mut self) -> &mut bool {
        let Self::Bool(value) = self else {
            panic!();
        };
        value
    }

    pub fn as_u8(&self) -> u8 {
        let Self::U8(value) = self else {
            panic!();
        };
        *value
    }

    pub fn as_u8_mut(&mut self) -> &mut u8 {
        let Self::U8(value) = self else {
            panic!();
        };
        value
    }

    pub fn as_i8(&self) -> i8 {
        let Self::S8(value) = self else {
            panic!();
        };
        *value
    }

    pub fn as_i8_mut(&mut self) -> &mut i8 {
        let Self::S8(value) = self else {
            panic!();
        };
        value
    }

    pub fn as_u16(&self) -> u16 {
        let Self::U16(value) = self else {
            panic!();
        };
        *value
    }

    pub fn as_u16_mut(&mut self) -> &mut u16 {
        let Self::U16(value) = self else {
            panic!();
        };
        value
    }

    pub fn as_i16(&self) -> i16 {
        let Self::S16(value) = self else {
            panic!();
        };
        *value
    }

    pub fn as_i16_mut(&mut self) -> &mut i16 {
        let Self::S16(value) = self else {
            panic!();
        };
        value
    }

    pub fn as_u32(&self) -> u32 {
        let Self::U32(value) = self else {
            panic!();
        };
        *value
    }

    pub fn as_u32_mut(&mut self) -> &mut u32 {
        let Self::U32(value) = self else {
            panic!();
        };
        value
    }

    pub fn as_i32(&self) -> i32 {
        let Self::S32(value) = self else {
            panic!();
        };
        *value
    }

    pub fn as_i32_mut(&mut self) -> &mut i32 {
        let Self::S32(value) = self else {
            panic!();
        };
        value
    }

    pub fn as_u64(&self) -> u64 {
        let Self::U64(value) = self else {
            panic!();
        };
        *value
    }

    pub fn as_u64_mut(&mut self) -> &mut u64 {
        let Self::U64(value) = self else {
            panic!();
        };
        value
    }

    pub fn as_i64(&self) -> i64 {
        let Self::S64(value) = self else {
            panic!();
        };
        *value
    }

    pub fn as_i64_mut(&mut self) -> &mut i64 {
        let Self::S64(value) = self else {
            panic!();
        };
        value
    }

    pub fn as_f32(&self) -> f32 {
        let Self::F32(value) = self else {
            panic!();
        };
        *value
    }

    pub fn as_f32_mut(&mut self) -> &mut f32 {
        let Self::F32(value) = self else {
            panic!();
        };
        value
    }

    pub fn as_f64(&self) -> f64 {
        let Self::F64(value) = self else {
            panic!();
        };
        *value
    }

    pub fn as_f64_mut(&mut self) -> &mut f64 {
        let Self::F64(value) = self else {
            panic!();
        };
        value
    }

    pub fn as_string(&self) -> &String {
        let Self::String(value) = self else {
            panic!();
        };
        value
    }

    pub fn as_string_mut(&mut self) -> &mut String {
        let Self::String(value) = self else {
            panic!();
        };
        value
    }

    pub fn as_slice(&self) -> &[Self] {
        let (Self::Array(values) | Self::ArrayFixed(values)) = self else {
            panic!();
        };
        values
    }

    pub fn as_slice_mut(&mut self) -> &mut [Self] {
        let (Self::Array(values) | Self::ArrayFixed(values)) = self else {
            panic!();
        };
        values
    }
}

impl Index<&str> for Value {
    type Output = Self;

    fn index(&self, name: &str) -> &Self {
        let Self::Struct(fields) = self else {
            panic!();
        };

        &fields
            .iter()
            .find(|(field_name, _)| field_name == name)
            .unwrap()
            .1
    }
}

impl IndexMut<&str> for Value {
    fn index_mut(&mut self, name: &str) -> &mut Self {
        let Self::Struct(fields) = self else {
            panic!();
        };

        &mut fields
            .iter_mut()
            .find(|(field_name, _)| field_name == name)
            .unwrap()
            .1
    }
}

impl std::fmt::Debug for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bool(value) => value.fmt(f),
            Self::U8(value) => value.fmt(f),
            Self::S8(value) => value.fmt(f),
            Self::U16(value) => value.fmt(f),
            Self::S16(value) => value.fmt(f),
            Self::U32(value) => value.fmt(f),
            Self::S32(value) => value.fmt(f),
            Self::U64(value) => value.fmt(f),
            Self::S64(value) => value.fmt(f),
            Self::F32(value) => value.fmt(f),
            Self::F64(value) => value.fmt(f),
            Self::String(value) => value.fmt(f),
            Self::Struct(fields) => {
                let mut debug = f.debug_struct("");
                for (name, value) in fields {
                    debug.field(name, value);
                }
                debug.finish()
            }
            Self::Object(bytes) => {
                write!(f, "0x")?;
                for byte in bytes {
                    write!(f, "{byte:02x}")?;
                }
                Ok(())
            }
            Self::Array(values) | Self::ArrayFixed(values) => values.fmt(f),
        }
    }
}

pub fn read(message: &jam_schema::Message, reader: &mut impl BitRead) -> Result<Value> {
    Ok(Value::Struct(read_fields(&message.fields, reader)?))
}

fn read_value(
    type_name: &str,
    field: &jam_schema::Field,
    reader: &mut impl BitRead,
) -> Result<Value> {
    Ok(match (type_name, field.value) {
        ("Bool", 0) => Value::Bool(reader.read_bit()?),
        ("U8", 0) => Value::U8(reader.read_to()?),
        ("U8", 3 | 4) => Value::U8(reader.read::<1, u8>()?),
        ("S8", 0) => Value::S8(reader.read_to()?),
        ("U16", 0) => Value::U16(reader.read_to()?),
        ("U16", 5) => Value::U16(if !reader.read_bit()? {
            reader.read::<4, u16>()?
        } else if !reader.read_bit()? {
            reader.read::<8, u16>()?
        } else {
            reader.read_to()?
        }),
        ("S16", 0) => Value::S16(reader.read_to()?),
        ("U32", 0) => Value::U32(reader.read_to()?),
        ("S32", 0) => Value::S32(reader.read_to()?),
        ("U64", 0) => Value::U64(reader.read_to()?),
        ("S64", 0) => Value::S64(reader.read_to()?),
        ("F32", 0) => Value::F32(reader.read_to()?),
        ("F32", 6) => {
            if reader.read_bit()? {
                return Err(ErrorKind::Unsupported.into()); // TODO
            }
            return Ok(Value::U32(reader.read_to()?));
        }
        ("F32", 7) => return Ok(Value::U32(reader.read::<22, u32>()?)),
        ("F64", 0) => Value::F64(reader.read_to()?),
        ("String", 0) => {
            let size = if reader.read_bit()? {
                reader.read_unsigned::<11, u16>()? as usize
            } else {
                0
            };

            let bytes = (0..size)
                .map(|_| reader.read_to::<u8>())
                .collect::<Result<Vec<_>>>()?;

            Value::String(String::from_utf8_lossy(&bytes).into_owned())
        }
        ("Struct", 0) => Value::Struct(read_fields(&field.fields, reader)?),
        ("Struct", 1) => Value::Struct(if reader.read_bit()? {
            vec![
                (String::from("x"), Value::U32(reader.read::<22, u32>()?)),
                (String::from("y"), Value::U32(reader.read::<22, u32>()?)),
                (String::from("z"), Value::U32(reader.read::<22, u32>()?)),
            ]
        } else {
            vec![
                (String::from("x"), Value::U32(0)),
                (String::from("y"), Value::U32(0)),
                (String::from("z"), Value::U32(0)),
            ]
        }),
        ("Struct", 2) => Value::Struct(if reader.read_bit()? {
            vec![
                (String::from("x"), Value::U16(reader.read::<16, u16>()?)),
                (String::from("y"), Value::U16(reader.read::<16, u16>()?)),
                (String::from("z"), Value::U16(reader.read::<16, u16>()?)),
            ]
        } else {
            vec![
                (String::from("x"), Value::U32(0)),
                (String::from("y"), Value::U32(0)),
                (String::from("z"), Value::U32(0)),
            ]
        }),
        ("Struct", 8) => Value::Struct(vec![(
            String::from("id"),
            Value::U32(
                0x8000_0000
                    | reader.read::<2, u32>()? << 29
                    | if !reader.read_bit()? {
                        reader.read::<8, u32>()?
                    } else if !reader.read_bit()? {
                        reader.read::<16, u32>()?
                    } else {
                        reader.read::<32, u32>()?
                    },
            ),
        )]),
        ("Object", 0) => {
            reader.byte_align();
            let size = reader.read_to::<u32>()? as usize;

            Value::Object(reader.read_to_vec(size)?)
        }
        ("Array", 0 | 6) => {
            let size = if field.size != 0 {
                field.size
            } else if !reader.read_bit()? {
                0
            } else if reader.read_bit()? {
                reader.read_to::<u8>()? as usize
            } else if reader.read_bit()? {
                reader.read_to::<u16>()? as usize
            } else {
                reader.read_to::<u32>()? as usize
            };

            let type_name = field.type_name.as_deref().ok_or(ErrorKind::InvalidInput)?;

            let values = (0..size)
                .map(|_| read_value(type_name, field, reader))
                .collect::<Result<Vec<_>>>()?;

            if field.size == 0 {
                Value::Array(values)
            } else {
                Value::ArrayFixed(values)
            }
        }
        _ => return Err(ErrorKind::InvalidInput.into()),
    })
}

fn read_fields(
    fields: &[jam_schema::Field],
    reader: &mut impl BitRead,
) -> Result<Vec<(String, Value)>> {
    fields
        .iter()
        .map(|field| {
            Ok((
                field.name.clone(),
                read_value(&field.r#type, field, reader)?,
            ))
        })
        .collect()
}
