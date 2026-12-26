mod driver;

use marbhttp_body::multipart::{MultipartConfig, MultipartDecoder, MultipartError, MultipartFieldRules, MultipartStep};

pub use driver::Part;

struct BodyDriver(MultipartDecoder);

impl driver::MpDriver for BodyDriver {
    fn step<'a>(&mut self, buf: &'a [u8]) -> Result<MultipartStep<'a>, MultipartError> {
        self.0.step(buf)
    }
    fn finish_eof(&mut self) -> Result<(), MultipartError> {
        self.0.finish_eof()
    }
    fn is_done(&self) -> bool {
        self.0.is_done()
    }
    fn last_header_has_underscore(&self) -> bool {
        self.0.last_header_has_underscore()
    }
}

struct BodyRulesDriver<'r>(MultipartDecoder, &'r MultipartFieldRules<'r>);

impl driver::MpDriver for BodyRulesDriver<'_> {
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

pub fn drive_multipart<H>(boundary: &[u8], wire: &[u8], cfg: MultipartConfig, chunk_size: usize, on_hdr: impl FnMut(&[u8], &[u8], bool) -> H) -> Result<Vec<Part<H>>, MultipartError> {
    let mut dec = BodyDriver(MultipartDecoder::new(boundary, cfg)?);
    driver::drive_mp_driver(&mut dec, wire, chunk_size, on_hdr)
}

pub fn drive_multipart_dec<H>(dec: &mut MultipartDecoder, wire: &[u8], chunk_size: usize, on_hdr: impl FnMut(&[u8], &[u8], bool) -> H) -> Result<Vec<Part<H>>, MultipartError> {
    struct BorrowDriver<'a>(&'a mut MultipartDecoder);
    impl driver::MpDriver for BorrowDriver<'_> {
        fn step<'a>(&mut self, buf: &'a [u8]) -> Result<MultipartStep<'a>, MultipartError> {
            self.0.step(buf)
        }
        fn finish_eof(&mut self) -> Result<(), MultipartError> {
            self.0.finish_eof()
        }
        fn is_done(&self) -> bool {
            self.0.is_done()
        }
        fn last_header_has_underscore(&self) -> bool {
            self.0.last_header_has_underscore()
        }
    }
    let mut drv = BorrowDriver(dec);
    driver::drive_mp_driver(&mut drv, wire, chunk_size, on_hdr)
}

pub fn drive_multipart_with_rules(boundary: &[u8], wire: &[u8], cfg: MultipartConfig, rules: &MultipartFieldRules<'_>) -> Result<Vec<Part<()>>, MultipartError> {
    let mut dec = BodyRulesDriver(MultipartDecoder::new(boundary, cfg)?, rules);
    driver::drive_mp_driver(&mut dec, wire, usize::MAX, |_, _, _| ())
}
