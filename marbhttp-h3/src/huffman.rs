//! RFC 7541 Appendix B / RFC 9204 §4.1.2 static Huffman encoder and 12-bit 2-symbol bit-buffer decoder.

use alloc::vec::Vec;
use marbhttp_header_secure::huffman as shared;
pub use marbhttp_header_secure::huffman::{huffman_encode, huffman_encoded_len};

use crate::error::H3Error;

#[inline(always)]
fn map_err(e: shared::HuffmanError) -> H3Error {
    match e {
        shared::HuffmanError::InvalidCode => H3Error::InvalidHuffman,
        shared::HuffmanError::OutputTooLarge => H3Error::FieldSectionTooLarge,
    }
}

#[inline]
pub(crate) fn huffman_encode_into_slice(input: &[u8], dst: &mut [u8]) -> Option<usize> {
    shared::huffman_encode_into_slice(input, dst)
}

#[inline]
pub(crate) fn huffman_decode_into_slice(input: &[u8], dst: &mut [u8]) -> Result<usize, H3Error> {
    shared::huffman_decode_into_slice(input, dst).map_err(map_err)
}

/// Decodes RFC 7541/9204 Huffman-encoded bytes from `input` into `out`, enforcing `max_out_len`.
#[inline]
pub fn huffman_decode(input: &[u8], out: &mut Vec<u8>, max_out_len: usize) -> Result<(), H3Error> {
    shared::huffman_decode(input, out, max_out_len).map_err(map_err)
}
