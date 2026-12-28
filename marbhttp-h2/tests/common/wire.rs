use super::common::enc_frame;
use marbhttp_h2::{parse_frame, Frame, MIN_MAX_FRAME_SIZE};

pub fn set_ack_f() -> Vec<u8> {
    enc_frame(&Frame::Settings { ack: true, payload: &[] })
}

pub fn pf(wire: &[u8]) -> (Frame<'_>, usize) {
    parse_frame(wire, MIN_MAX_FRAME_SIZE).unwrap()
}

pub fn collect_frames(mut wire: &[u8]) -> Vec<Frame<'_>> {
    let mut out = Vec::new();
    while !wire.is_empty() {
        let (f, n) = parse_frame(wire, MIN_MAX_FRAME_SIZE).unwrap();
        out.push(f);
        wire = &wire[n..];
    }
    out
}
