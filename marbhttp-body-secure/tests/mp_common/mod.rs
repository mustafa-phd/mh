use marbhttp_body_secure::multipart::{MultipartError, MultipartFieldRules, SecureMultipartConfig, SecureMultipartDecoder};

#[path = "../../../marbhttp-body/tests/mp_common/driver.rs"]
mod shared;

pub type DecodedPart = (Vec<(Vec<u8>, Vec<u8>)>, Vec<u8>);

pub fn drive_secure_dec(dec: &mut SecureMultipartDecoder, wire: &[u8], chunk_size: usize) -> Result<Vec<DecodedPart>, MultipartError> {
    shared::drive_mp_step(dec, wire, chunk_size, None, |n, v, _| (n.to_vec(), v.to_vec()))
}

pub fn drive_secure_multipart(boundary: &[u8], wire: &[u8], cfg: SecureMultipartConfig, chunk_size: usize) -> Result<Vec<DecodedPart>, MultipartError> {
    drive_secure_dec(&mut SecureMultipartDecoder::new(boundary, cfg)?, wire, chunk_size)
}

pub fn drive_secure_with_rules(dec: &mut SecureMultipartDecoder, wire: &[u8], rules: &MultipartFieldRules<'_>) -> Result<Vec<shared::Part<()>>, MultipartError> {
    shared::drive_mp_step(dec, wire, usize::MAX, Some(rules), |_, _, _| ())
}
