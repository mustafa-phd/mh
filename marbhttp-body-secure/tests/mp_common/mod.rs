use marbhttp_body_secure::multipart::{MultipartError, MultipartStep, SecureMultipartConfig, SecureMultipartDecoder};

#[path = "../../../marbhttp-body/tests/mp_common/driver.rs"]
mod shared;

pub type DecodedPart = (Vec<(Vec<u8>, Vec<u8>)>, Vec<u8>);

struct SecDriver(SecureMultipartDecoder);

impl shared::MpDriver for SecDriver {
    fn step<'a>(&mut self, buf: &'a [u8]) -> Result<MultipartStep<'a>, MultipartError> {
        self.0.step(buf)
    }
    fn finish_eof(&mut self) -> Result<(), MultipartError> {
        self.0.finish_eof()
    }
    fn is_done(&self) -> bool {
        self.0.is_done()
    }
}

pub fn drive_secure_multipart(boundary: &[u8], wire: &[u8], cfg: SecureMultipartConfig, chunk_size: usize) -> Result<Vec<DecodedPart>, MultipartError> {
    let mut dec = SecDriver(SecureMultipartDecoder::new(boundary, cfg)?);
    shared::drive_mp_driver(&mut dec, wire, chunk_size, |n, v, _| (n.to_vec(), v.to_vec()))
}
