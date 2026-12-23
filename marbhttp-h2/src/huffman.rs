//! RFC 7541 Appendix B static Huffman encoder and 12-bit 2-symbol bit-buffer decoder.

use alloc::vec::Vec;
use marbhttp_header_secure::huffman as shared;
pub use marbhttp_header_secure::huffman::{huffman_encode, huffman_encoded_len};

use crate::error::H2Error;

#[inline]
pub(crate) fn huffman_encode_shorter(input: &[u8], out: &mut Vec<u8>) -> Option<usize> {
    shared::huffman_encode_shorter(input, out)
}

/// Decodes RFC 7541 Appendix B Huffman-encoded bytes from `input` into `out`, enforcing `max_out_len`.
#[inline]
pub fn huffman_decode(input: &[u8], out: &mut Vec<u8>, max_out_len: usize) -> Result<(), H2Error> {
    shared::huffman_decode(input, out, max_out_len).map_err(|e| match e {
        shared::HuffmanError::InvalidCode => H2Error::InvalidHuffman,
        shared::HuffmanError::OutputTooLarge => H2Error::HeaderListTooLarge,
    })
}
