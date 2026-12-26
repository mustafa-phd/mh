use marbhttp_body_secure::multipart::{MultipartError, MultipartFieldRules, MultipartStep, SecureMultipartConfig, SecureMultipartDecoder};

#[path = "../../../marbhttp-body/tests/mp_common/driver.rs"]
mod shared;

pub type DecodedPart = (Vec<(Vec<u8>, Vec<u8>)>, Vec<u8>);

struct SecDriver<'a>(&'a mut SecureMultipartDecoder);

impl shared::MpDriver for SecDriver<'_> {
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

pub fn drive_secure_dec(dec: &mut SecureMultipartDecoder, wire: &[u8], chunk_size: usize) -> Result<Vec<DecodedPart>, MultipartError> {
    let mut drv = SecDriver(dec);
    shared::drive_mp_driver(&mut drv, wire, chunk_size, |n, v, _| (n.to_vec(), v.to_vec()))
}

pub fn drive_secure_multipart(boundary: &[u8], wire: &[u8], cfg: SecureMultipartConfig, chunk_size: usize) -> Result<Vec<DecodedPart>, MultipartError> {
    let mut dec = SecureMultipartDecoder::new(boundary, cfg)?;
    drive_secure_dec(&mut dec, wire, chunk_size)
}

pub fn drive_secure_with_rules(dec: &mut SecureMultipartDecoder, wire: &[u8], rules: &MultipartFieldRules<'_>) -> Result<Vec<shared::Part<()>>, MultipartError> {
    struct SecRulesDriver<'a, 'r>(&'a mut SecureMultipartDecoder, &'r MultipartFieldRules<'r>);
    impl shared::MpDriver for SecRulesDriver<'_, '_> {
        fn step<'a>(&mut self, buf: &'a [u8]) -> Result<MultipartStep<'a>, MultipartError> {
            self.0.step_with_rules(buf, self.1)
        }
        fn finish_eof(&mut self) -> Result<(), MultipartError> {
            self.0.finish_eof()
        }
        fn is_done(&self) -> bool {
            self.0.is_done()
        }
    }
    let mut drv = SecRulesDriver(dec, rules);
    shared::drive_mp_driver(&mut drv, wire, usize::MAX, |_, _, _| ())
}
