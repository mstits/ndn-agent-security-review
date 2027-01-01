//! Local protocol review. The agent fixture is compiled only for tests.
extern crate self as svs_v3_lab;
#[cfg(test)]
mod agent;
pub mod packet;
pub mod stream;
pub mod unix;
use bytes::Bytes;
use ndn_tlv::{TlvReader, TlvWriter};
const NAME: u64 = 7;
pub const MAX_BYTES: usize = 8800;
type Result<T> = std::result::Result<T, &'static str>;

fn take(reader: &mut TlvReader, expected: u64) -> Result<Bytes> {
    let (tag, value) = reader.read_tlv().map_err(|_| "invalid or incomplete TLV")?;
    if tag != expected {
        return Err("unexpected TLV type or field order");
    }
    Ok(value)
}

fn number(bytes: Bytes) -> Result<u64> {
    if !matches!(bytes.len(), 1 | 2 | 4 | 8) {
        return Err("invalid integer width");
    }
    let mut value = [0; 8];
    value[8 - bytes.len()..].copy_from_slice(&bytes);
    Ok(u64::from_be_bytes(value))
}

fn write_number(out: &mut TlvWriter, tag: u64, n: u64) {
    let width = match n {
        0..=255 => 1,
        256..=65535 => 2,
        65536..=0xffff_ffff => 4,
        _ => 8,
    };
    out.write_tlv(tag, &n.to_be_bytes()[8 - width..]);
}

fn check_name(value: &Bytes) -> Result<()> {
    let mut name = TlvReader::new(value.clone());
    while !name.is_empty() {
        let (typ, component) = name.read_tlv().map_err(|_| "invalid name component")?;
        if !(1..=65535).contains(&typ) || (matches!(typ, 1 | 2) && component.len() != 32) {
            return Err("invalid name component type or digest length");
        }
    }
    Ok(())
}
