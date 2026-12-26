use marbhttp_body::multipart::{MultipartDecoder, MultipartError, MultipartFieldRules, MultipartPolicy, MultipartStep};
pub type Part<H> = (Vec<H>, Vec<u8>);

pub fn drive_mp_step<P: MultipartPolicy, H>(
    dec: &mut MultipartDecoder<P>, wire: &[u8], chunk_size: usize, rules: Option<&MultipartFieldRules<'_>>, mut on_hdr: impl FnMut(&[u8], &[u8], bool) -> H,
) -> Result<Vec<Part<H>>, MultipartError> {
    let (mut cur, mut avail, mut parts, mut hdrs, mut body, mut in_part) = (0usize, chunk_size.min(wire.len()), Vec::new(), Vec::new(), Vec::new(), false);
    loop {
        match match rules {
            Some(r) => dec.step_with_rules(&wire[cur..avail], r)?,
            None => dec.step(&wire[cur..avail])?,
        } {
            MultipartStep::PartStart { consumed } => {
                assert!(!in_part);
                in_part = true;
                cur += consumed;
            }
            MultipartStep::Header { name, value, consumed } => {
                assert!(in_part);
                hdrs.push(on_hdr(name, value, dec.last_header_has_underscore()));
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
