//! pc-v1 encodes arguments as an array, responses as [success: bool, value].
//! Never reserve space from an untrusted MessagePack length prefix.
use cyfs_process_chain::{
    FunctionResult, FunctionValue as V, MAX_FUNCTION_DEPTH, MAX_FUNCTION_VALUES, OrderedStringMap,
};
use rmp::{Marker, decode as de, encode as en};

const INVALID: &str = "invalid pc-v1 MessagePack";
const TOO_LARGE: &str = "Wasm input exceeds byte limit";

pub fn encode(args: &[V], limit: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut writer = Encoder {
        bytes: &mut out,
        left: MAX_FUNCTION_VALUES,
        limit,
    };
    writer.array(args, 0)?;
    if out.len() > limit {
        return Err(TOO_LARGE.into());
    }
    Ok(out)
}

struct Encoder<'a> {
    bytes: &'a mut Vec<u8>,
    left: usize,
    limit: usize,
}

impl Encoder<'_> {
    fn string(&mut self, s: &str) -> Result<(), String> {
        if s.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(TOO_LARGE.into());
        }
        en::write_str(self.bytes, s).map_err(|e| e.to_string())
    }

    fn array(&mut self, items: &[V], depth: usize) -> Result<(), String> {
        if items.len() > self.left {
            return Err("too many function values".into());
        }
        en::write_array_len(self.bytes, items.len() as u32).map_err(|e| e.to_string())?;
        for item in items {
            self.value(item, depth)?;
        }
        Ok(())
    }

    fn value(&mut self, value: &V, depth: usize) -> Result<(), String> {
        if self.bytes.len() >= self.limit {
            return Err(TOO_LARGE.into());
        }
        if depth > MAX_FUNCTION_DEPTH || self.left == 0 {
            return Err("function input exceeds structural limits".into());
        }
        self.left -= 1;
        match value {
            V::Null => en::write_nil(self.bytes).map_err(|e| e.to_string())?,
            V::Bool(v) => en::write_bool(self.bytes, *v).map_err(|e| e.to_string())?,
            V::Int(v) => {
                en::write_sint(self.bytes, *v).map_err(|e| e.to_string())?;
            }
            V::Float(v) if v.is_finite() => {
                en::write_f64(self.bytes, *v).map_err(|e| e.to_string())?
            }
            V::Float(_) => return Err("non-finite function input".into()),
            V::String(s) => self.string(s)?,
            V::List(items) => self.array(items, depth + 1)?,
            V::Map(map) => {
                if map.len() > self.left {
                    return Err("too many function values".into());
                }
                en::write_map_len(self.bytes, map.len() as u32).map_err(|e| e.to_string())?;
                for (key, value) in map {
                    self.string(key)?;
                    self.value(value, depth + 1)?;
                }
            }
        }
        Ok(())
    }
}

pub fn decode(mut bytes: &[u8]) -> Result<FunctionResult, String> {
    if de::read_array_len(&mut bytes).map_err(|_| INVALID)? != 2 {
        return Err("expected pc-v1 [success, value]".into());
    }
    let success = de::read_bool(&mut bytes).map_err(|_| INVALID)?;
    let mut remaining = MAX_FUNCTION_VALUES;
    let value = read_value(&mut bytes, 0, &mut remaining)?;
    if !bytes.is_empty() {
        return Err("trailing bytes in Wasm output".into());
    }
    Ok(if success {
        FunctionResult::Success(value)
    } else {
        FunctionResult::Error(value)
    })
}

fn read_string(bytes: &mut &[u8]) -> Result<String, String> {
    let (s, tail) = de::read_str_from_slice(*bytes).map_err(|_| INVALID)?;
    *bytes = tail;
    Ok(s.to_owned())
}

fn read_value(bytes: &mut &[u8], depth: usize, left: &mut usize) -> Result<V, String> {
    if depth > MAX_FUNCTION_DEPTH || *left == 0 {
        return Err("function output exceeds structural limits".into());
    }
    *left -= 1;
    use Marker::*;
    let marker = Marker::from_u8(*bytes.first().ok_or(INVALID)?);
    Ok(match marker {
        Null => {
            *bytes = &bytes[1..];
            V::Null
        }
        True | False => V::Bool(de::read_bool(bytes).map_err(|_| INVALID)?),
        FixPos(_) | FixNeg(_) | U8 | U16 | U32 | U64 | I8 | I16 | I32 | I64 => {
            V::Int(de::read_int(bytes).map_err(|_| INVALID)?)
        }
        F32 | F64 => {
            let v = if marker == F32 {
                de::read_f32(bytes).map_err(|_| INVALID)? as f64
            } else {
                de::read_f64(bytes).map_err(|_| INVALID)?
            };
            if !v.is_finite() {
                return Err("non-finite function output".into());
            }
            V::Float(v)
        }
        FixStr(_) | Str8 | Str16 | Str32 => V::String(read_string(bytes)?),
        FixArray(_) | Array16 | Array32 => {
            let n = de::read_array_len(bytes).map_err(|_| INVALID)? as usize;
            if n > *left {
                return Err("too many function values".into());
            }
            let mut items = Vec::new();
            for _ in 0..n {
                items.push(read_value(bytes, depth + 1, left)?);
            }
            V::List(items)
        }
        FixMap(_) | Map16 | Map32 => {
            let n = de::read_map_len(bytes).map_err(|_| INVALID)? as usize;
            if n > *left {
                return Err("too many function values".into());
            }
            let mut map = OrderedStringMap::new();
            for _ in 0..n {
                let key = read_string(bytes)?;
                if map
                    .insert(key, read_value(bytes, depth + 1, left)?)
                    .is_some()
                {
                    return Err("duplicate key in Wasm output".into());
                }
            }
            V::Map(map)
        }
        _ => return Err("unsupported pc-v1 MessagePack value".into()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_envelope_and_lengths_before_allocating() {
        for invalid in [
            &[][..],
            &[0x91, 0xc3],
            &[0x92, 1, 0],
            &[0x92, 0xc3, 1, 0],
            &[0x92, 0xc3, 0xa1, 0xff],
            &[0x92, 0xc3, 0x82, 0xa1, b'x', 1, 0xa1, b'x', 2],
            &[0x92, 0xc3, 0x81, 0x01, 1],
            &[0x92, 0xc3, 0xdd, 0xff, 0xff, 0xff, 0xff],
            &[0x92, 0xc3, 0xdb, 0xff, 0xff, 0xff, 0xff],
            &[0x92, 0xc3, 0xca, 0x7f, 0x80, 0, 0],
            &[
                0x92, 0xc3, 0xcf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            ],
        ] {
            assert!(decode(invalid).is_err(), "{invalid:?}");
        }
        let mut nested = vec![0x92, 0xc3];
        nested.extend([0x91; MAX_FUNCTION_DEPTH + 1]);
        nested.push(0xc0);
        assert!(decode(&nested).is_err());
        assert!(encode(&[V::Float(f64::NAN)], 64).is_err());
    }
}
