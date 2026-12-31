pub mod driver;

use marbhttp_body::multipart::{MultipartConfig, MultipartDecoder, MultipartError, MultipartFieldRules};

pub use driver::Part;
pub type Hdr = (Vec<u8>, Vec<u8>);

pub fn drive_multipart<H>(boundary: &[u8], wire: &[u8], cfg: MultipartConfig, chunk_size: usize, on_hdr: impl FnMut(&[u8], &[u8], bool) -> H) -> Result<Vec<Part<H>>, MultipartError> {
    driver::drive_mp_step(&mut MultipartDecoder::new(boundary, cfg)?, wire, chunk_size, None, on_hdr)
}

pub fn drive_multipart_hdrs(boundary: &[u8], wire: &[u8], cfg: MultipartConfig, chunk_size: usize) -> Result<Vec<Part<Hdr>>, MultipartError> {
    drive_multipart(boundary, wire, cfg, chunk_size, |n, v, _| (n.to_vec(), v.to_vec()))
}

pub fn drive_multipart_dec<H>(dec: &mut MultipartDecoder, wire: &[u8], chunk_size: usize, on_hdr: impl FnMut(&[u8], &[u8], bool) -> H) -> Result<Vec<Part<H>>, MultipartError> {
    driver::drive_mp_step(dec, wire, chunk_size, None, on_hdr)
}

pub fn drive_multipart_with_rules(boundary: &[u8], wire: &[u8], cfg: MultipartConfig, rules: &MultipartFieldRules<'_>) -> Result<Vec<Part<()>>, MultipartError> {
    driver::drive_mp_step(&mut MultipartDecoder::new(boundary, cfg)?, wire, usize::MAX, Some(rules), |_, _, _| ())
}
