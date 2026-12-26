#![no_main]

use bench::diff_oracle::{
    verify_body_framing_parity, verify_chunked_parity, verify_cond_invariants, verify_h2_invariants, verify_h3_invariants, verify_header_map_invariants, verify_http_message_oracle, verify_range_parity,
    verify_request_oracle_and_validate_headers, verify_uri_invariants, ResponseOracle,
};
use libfuzzer_sys::fuzz_target;
use marbhttp_body_secure::{
    decode_secure_chunked_with_trailers, parse_trailer_header, CompactSecureBodyEncoder, CompactSecureBodyWriter, CompactSecureChunkedEncoder, Framing, SecureBodyConfig, SecureBodyEncoder, SecureChunkedEncoder,
};
use std::io::Write as _;

type OracleFn = fn(&[u8]) -> Result<(), String>;

fn verify_body_framing_and_compact_secure(buf: &[u8]) -> Result<(), String> {
    verify_body_framing_parity(buf)?;
    let cfg = SecureBodyConfig::default();
    let allowlist = parse_trailer_header(b"X-Digest").map_err(|e| format!("parse_trailer_header failed: {e}"))?;
    let policy = cfg.with_encode_allowlist(&allowlist);
    let trls = [(b"X-Digest".as_slice(), b"ok".as_slice())];

    let (mut ref_wire, mut compact_chunked_wire, mut compact_body_wire) = (Vec::new(), Vec::new(), Vec::new());
    let mut ref_enc = SecureBodyEncoder::new(Framing::Chunked);
    ref_enc.write(buf, &mut ref_wire).and_then(|_| ref_enc.finish_with_trailers(trls, &mut ref_wire)).map_err(|e| format!("SecureBodyEncoder failed: {e}"))?;

    let mut cc_enc = CompactSecureChunkedEncoder::with_policy(policy);
    cc_enc.write_chunk(buf, &mut compact_chunked_wire).and_then(|_| cc_enc.finish_with_trailers(trls, &mut compact_chunked_wire)).map_err(|e| format!("CompactSecureChunkedEncoder failed: {e}"))?;

    let mut cb_enc = CompactSecureBodyEncoder::with_policy(Framing::Chunked, policy);
    cb_enc.write(buf, &mut compact_body_wire).and_then(|_| cb_enc.finish_with_trailers(trls, &mut compact_body_wire)).map_err(|e| format!("CompactSecureBodyEncoder failed: {e}"))?;

    let mut cb_writer = CompactSecureBodyWriter::new(Vec::new(), CompactSecureBodyEncoder::with_policy(Framing::Chunked, policy));
    cb_writer.write_all(buf).map_err(|e| format!("CompactSecureBodyWriter write failed: {e}"))?;
    let writer_wire = cb_writer.finish_with_trailers(trls).map_err(|e| format!("CompactSecureBodyWriter finish failed: {e}"))?;

    if ref_wire != compact_chunked_wire || ref_wire != compact_body_wire || ref_wire != writer_wire {
        return Err("CompactSecure encoders diverged from SecureBodyEncoder".into());
    }

    let mut decoded = Vec::new();
    let res = decode_secure_chunked_with_trailers(&compact_chunked_wire, &cfg, |c| decoded.extend_from_slice(c)).map_err(|e| format!("CompactSecure wire failed decode: {e}"))?;
    if decoded != buf || res.trailers != b"X-Digest: ok\r\n" {
        return Err("CompactSecure roundtrip payload/trailer mismatch".into());
    }

    let split = buf.len() / 2;
    let fuzz_trls = [(&buf[..split], &buf[split..])];
    let (mut w_plain, mut w_compact) = (Vec::new(), Vec::new());
    let mut plain_chk = SecureChunkedEncoder::with_config(cfg);
    let mut compact_chk = CompactSecureChunkedEncoder::with_policy(cfg.with_optional_encode_allowlist(None));
    let r_plain = plain_chk.finish_with_trailers(fuzz_trls, &mut w_plain);
    let r_compact = compact_chk.finish_with_trailers(fuzz_trls, &mut w_compact);
    if r_plain.is_ok() != r_compact.is_ok() || (r_plain.is_ok() && w_plain != w_compact) {
        return Err("CompactSecureChunkedEncoder trailer verdict diverged from SecureChunkedEncoder".into());
    }
    Ok(())
}

// Aligned 1:1 with `bench/src/bin/fuzz_all.rs` (10 canonical modes):
// - Mode 0 covers HTTP/1.x request oracle + header security validation (`verify_validate_headers_secure`).
// - Mode 4 covers HTTP/1.x body framing/IO parity + `CompactSecure*` outbound encoders.
// - Mode 9 covers HTTP/3 framing, QPACK, QUIC, WebTransport, Capsules, and Server Push (`send_push_promise`).
const MODES: [OracleFn; 10] = [
    verify_request_oracle_and_validate_headers,
    verify_http_message_oracle::<ResponseOracle>,
    verify_header_map_invariants,
    verify_chunked_parity,
    verify_body_framing_and_compact_secure,
    verify_range_parity,
    verify_uri_invariants,
    verify_cond_invariants,
    verify_h2_invariants,
    verify_h3_invariants,
];

fuzz_target!(|data: &[u8]| {
    if let Some((&sel, rest)) = data.split_first() {
        let mode = (sel as usize) % MODES.len();
        if let Err(e) = MODES[mode](rest) {
            panic!("fuzz_all mode {mode} failed: {e}");
        }
    }
});
