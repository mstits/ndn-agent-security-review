//! Parameterized Interest and Data helpers.
use crate::{
    NAME, Result, number,
    packet::{finish, name_value, unwrap_tlv},
    take, write_number,
};
use bytes::Bytes;
use ndn_tlv::{TlvReader, TlvWriter};
use sha2::{Digest, Sha256};
/// The caller supplies signed Data named exactly group/v=3.
pub fn announcement(prefix: &[u8], data: &[u8]) -> Result<Bytes> {
    announcement_with_lifetime(prefix, data, 1000)
}

/// Parameterized Interest with a caller-selected lifetime for slower operations.
pub fn announcement_with_lifetime(prefix: &[u8], data: &[u8], millis: u32) -> Result<Bytes> {
    if millis == 0 {
        return Err("zero Interest lifetime");
    }
    let prefix = name_value(prefix)?;
    let mut nonce = [0; 4];
    getrandom::fill(&mut nonce).map_err(|_| "no nonce entropy")?;
    let mut tail = TlvWriter::new();
    tail.write_tlv(36, data);
    let tail = finish(tail)?;
    let mut out = TlvWriter::new();
    out.write_nested(5, |body| {
        body.write_nested(NAME, |n| {
            n.write_raw(&prefix);
            n.write_tlv(2, &Sha256::digest(&tail));
        });
        body.write_tlv(18, &[]);
        body.write_tlv(10, &nonce);
        write_number(body, 12, millis.into());
        body.write_raw(&tail);
    });
    finish(out)
}

/// Validate the outer Interest separately from authentication of inner Data.
pub fn parameters(wire: &[u8], prefix: &[u8]) -> Result<Bytes> {
    let bytes = unwrap_tlv(wire, 5)?;
    let mut fields = TlvReader::new(bytes.clone());
    let name = take(&mut fields, NAME)?;
    let base = name_value(prefix)?;
    if !name.starts_with(&base) {
        return Err("different group");
    }
    let digest = unwrap_tlv(&name[base.len()..], 2)?;
    if fields.peek_type() == Ok(18) && !take(&mut fields, 18)?.is_empty() {
        return Err("invalid MustBeFresh");
    }
    if take(&mut fields, 10)?.len() != 4 || number(take(&mut fields, 12)?)? == 0 {
        return Err("invalid Sync Interest");
    }
    if fields.peek_type() == Ok(34) && take(&mut fields, 34)?.len() != 1 {
        return Err("bad HopLimit");
    }
    let hash = Sha256::digest(&bytes[fields.position()..]);
    let data = take(&mut fields, 36)?;
    if !fields.is_empty() || hash[..] != digest[..] {
        return Err("bad parameter digest");
    }
    Ok(data)
}

/// Unauthenticated lookup hints. Never trust content or a key from this step.
pub fn hints(wire: &[u8]) -> Result<(Bytes, Bytes)> {
    let bytes = unwrap_tlv(wire, 6)?;
    let mut fields = TlvReader::new(bytes.clone());
    take(&mut fields, NAME)?;
    let name = bytes.slice(..fields.position());
    take(&mut fields, 20)?;
    take(&mut fields, 21)?;
    let mut info = TlvReader::new(take(&mut fields, 22)?);
    take(&mut info, 27)?;
    let locator = take(&mut info, 28)?;
    Ok((name, locator))
}
