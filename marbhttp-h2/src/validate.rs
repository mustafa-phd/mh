//! RFC 9113 §8.2/§8.3 HTTP/2 header validation integrated with `marbhttp-header-secure` and `marbhttp-header`.

pub use marbhttp_header_secure::binary_http::{Framing, RequestMethod};

use crate::error::H2Error;
use crate::hpack::HeaderBlockScratch;

marbhttp_header_secure::define_binary_http_validate!(
    "HTTP/2",
    H2RequestHead,
    H2ResponseHead,
    HeaderBlockScratch,
    H2Error,
    false,
    true,
    validate_h2_request,
    validate_h2_response,
    validate_h2_trailers,
    |_sc: &HeaderBlockScratch| (0, 0)
);
