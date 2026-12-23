//! RFC 9114 §4.2/§4.3 HTTP/3 header validation integrated with `marbhttp-header-secure` and `marbhttp-header`.

pub use marbhttp_header_secure::binary_http::{Framing, RequestMethod};

use crate::error::H3Error;
use crate::qpack::QpackScratch;

marbhttp_header_secure::define_binary_http_validate!("HTTP/3", H3RequestHead, H3ResponseHead, QpackScratch, H3Error, true, false, validate_h3_request, validate_h3_response, validate_h3_trailers, |sc: &QpackScratch| sc
    .static_masks());
