use marbhttp_body_secure::multipart::{MultipartError, MultipartStep, SecureMultipartConfig, SecureMultipartDecoder};

pub type DecodedPart = (Vec<(Vec<u8>, Vec<u8>)>, Vec<u8>);

pub fn drive_secure_multipart(boundary: &[u8], wire: &[u8], cfg: SecureMultipartConfig, chunk_size: usize) -> Result<Vec<DecodedPart>, MultipartError> {
    let mut dec = SecureMultipartDecoder::new(boundary, cfg)?;
    let (mut cur, mut avail, mut parts, mut hdrs, mut body, mut in_part) = (0usize, chunk_size.min(wire.len()), Vec::new(), Vec::new(), Vec::new(), false);
    loop {
        match dec.step(&wire[cur..avail])? {
            MultipartStep::PartStart { consumed } => {
                assert!(!in_part);
                in_part = true;
                cur += consumed;
            }
            MultipartStep::Header { name, value, consumed } => {
                assert!(in_part);
                hdrs.push((name.to_vec(), value.to_vec()));
                cur += consumed;
            }
            MultipartStep::HeadersEnd { consumed } => {
                assert!(in_part);
                cur += consumed;
            }
            MultipartStep::Body { data, consumed } => {
                assert!(in_part);
                body.extend_from_slice(data);
                cur += consumed;
            }
            MultipartStep::PartEnd { consumed } => {
                assert!(in_part);
                parts.push((core::mem::take(&mut hdrs), core::mem::take(&mut body)));
                in_part = false;
                cur += consumed;
            }
            MultipartStep::Done { consumed } => {
                cur += consumed;
                avail = avail.max(cur);
                if avail >= wire.len() && cur >= wire.len() {
                    dec.finish_eof()?;
                    assert!(dec.is_done());
                    return Ok(parts);
                }
                avail = avail.saturating_add(chunk_size).min(wire.len());
            }
            MultipartStep::Incomplete { consumed } => {
                cur += consumed;
                avail = avail.max(cur);
                if consumed == 0 {
                    if avail >= wire.len() {
                        dec.finish_eof()?;
                        assert!(dec.is_done());
                        return Ok(parts);
                    }
                    avail = avail.saturating_add(chunk_size).min(wire.len());
                }
            }
        }
        avail = avail.max(cur);
    }
}
