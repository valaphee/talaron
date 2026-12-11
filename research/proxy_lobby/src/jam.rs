use std::io::Write;
use std::ops::{Index, IndexMut};
use std::{fmt, io};

use bitstream_io::{BitRead, BitReader, BitWrite, BitWriter, LittleEndian};

use crate::FIELD;

pub mod schema;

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
    Struct(Vec<(String, Value)>),
    Object(Vec<u8>),
    Array(Vec<Value>),
    ArrayFixed(Vec<Value>),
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

    pub fn as_slice(&self) -> &[Value] {
        let (Self::Array(values) | Self::ArrayFixed(values)) = self else {
            panic!();
        };
        values
    }

    pub fn as_slice_mut(&mut self) -> &mut [Value] {
        let (Self::Array(values) | Self::ArrayFixed(values)) = self else {
            panic!();
        };
        values
    }
}

impl Index<&str> for Value {
    type Output = Value;

    fn index(&self, name: &str) -> &Self::Output {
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
    fn index_mut(&mut self, name: &str) -> &mut Self::Output {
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

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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
                    debug.field(&format!("{FIELD}{name}{FIELD:#}"), value);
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

pub fn write(value: &Value, buf: &mut impl Write) -> io::Result<()> {
    let mut writer = BitWriter::endian(buf, LittleEndian);

    write_value(value, &mut writer)?;
    writer.byte_align()
}

fn write_value(value: &Value, writer: &mut impl BitWrite) -> io::Result<()> {
    match value {
        Value::Bool(value) => writer.write_bit(*value),
        Value::U8(value) => {
            writer.byte_align().unwrap();
            writer.write_from(*value)
        }
        Value::S8(value) => {
            writer.byte_align().unwrap();
            writer.write_from(*value)
        }
        Value::U16(value) => {
            writer.byte_align().unwrap();
            writer.write_from(*value)
        }
        Value::S16(value) => {
            writer.byte_align().unwrap();
            writer.write_from(*value)
        }
        Value::U32(value) => {
            writer.byte_align().unwrap();
            writer.write_from(*value)
        }
        Value::S32(value) => {
            writer.byte_align().unwrap();
            writer.write_from(*value)
        }
        Value::U64(value) => {
            writer.byte_align().unwrap();
            writer.write_from(*value)
        }
        Value::S64(value) => {
            writer.byte_align().unwrap();
            writer.write_from(*value)
        }
        Value::F32(value) => {
            writer.byte_align().unwrap();
            writer.write_from(*value)
        }
        Value::F64(value) => {
            writer.byte_align().unwrap();
            writer.write_from(*value)
        }
        Value::String(value) => {
            writer.byte_align().unwrap();
            writer.write_bytes(value.as_bytes())?;
            writer.write_from(0u8)
        }
        Value::Struct(fields) => fields
            .iter()
            .try_for_each(|(_, value)| write_value(value, writer)),
        Value::Object(bytes) => {
            writer.byte_align().unwrap();
            writer.write_from(bytes.len() as u32)?;
            writer.write_bytes(bytes)
        }
        Value::Array(values) | Value::ArrayFixed(values) => {
            if matches!(value, Value::Array(_)) {
                writer.byte_align().unwrap();
                writer.write_from(values.len() as u32)?;
            }

            values
                .iter()
                .try_for_each(|value| write_value(value, writer))
        }
    }
}

pub fn read(message: &schema::Message, buf: &mut &[u8]) -> io::Result<Value> {
    Ok(Value::Struct(read_fields(
        &message.fields,
        &mut BitReader::endian(buf, LittleEndian),
    )?))
}

fn read_value(
    type_name: &str,
    field: &schema::Field,
    reader: &mut impl BitRead,
) -> io::Result<Value> {
    Ok(match type_name {
        "Bool" => Value::Bool(reader.read_bit()?),
        "U8" => {
            reader.byte_align();
            Value::U8(reader.read_to()?)
        }
        "S8" => {
            reader.byte_align();
            Value::S8(reader.read_to()?)
        }
        "U16" => {
            reader.byte_align();
            Value::U16(reader.read_to()?)
        }
        "S16" => {
            reader.byte_align();
            Value::S16(reader.read_to()?)
        }
        "U32" => {
            reader.byte_align();
            Value::U32(reader.read_to()?)
        }
        "S32" => {
            reader.byte_align();
            Value::S32(reader.read_to()?)
        }
        "U64" => {
            reader.byte_align();
            Value::U64(reader.read_to()?)
        }
        "S64" => {
            reader.byte_align();
            Value::S64(reader.read_to()?)
        }
        "F32" => {
            reader.byte_align();
            Value::F32(reader.read_to()?)
        }
        "F64" => {
            reader.byte_align();
            Value::F64(reader.read_to()?)
        }
        "String" => {
            reader.byte_align();

            let mut bytes = Vec::new();

            loop {
                match reader.read_to::<u8>()? {
                    0 => break,
                    byte => bytes.push(byte),
                }
            }

            Value::String(String::from_utf8_lossy(&bytes).into_owned())
        }
        "Struct" => Value::Struct(read_fields(&field.fields, reader)?),
        "Object" => {
            reader.byte_align();
            let size = reader.read_to::<u32>()? as usize;

            Value::Object(reader.read_to_vec(size)?)
        }
        "Array" => {
            let size = if field.size != 0 {
                field.size
            } else {
                reader.byte_align();
                reader.read_to::<u32>()? as usize
            };

            let type_name = field
                .type_name
                .as_deref()
                .ok_or(io::ErrorKind::InvalidData)?;

            let values = (0..size)
                .map(|_| read_value(type_name, field, reader))
                .collect::<io::Result<Vec<_>>>()?;

            if field.size == 0 {
                Value::Array(values)
            } else {
                Value::ArrayFixed(values)
            }
        }
        _ => return Err(io::ErrorKind::InvalidData.into()),
    })
}

fn read_fields(
    fields: &[schema::Field],
    reader: &mut impl BitRead,
) -> io::Result<Vec<(String, Value)>> {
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
