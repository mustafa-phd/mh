use core::fmt::Debug;

use marbhttp_body::{
    decode_chunked_in_place_policy, decode_chunked_with_policy, decode_chunked_with_trailers_policy, BodyDecoder, BodyError, BodyPolicy, ChunkedDecoder, Framing, InPlaceChunkedDecoder, InPlaceStep, Step, Trailer,
};

pub type Run = (Vec<u8>, usize, Vec<u8>);
pub type TrailerPair = (Vec<u8>, Vec<u8>);
pub type TrailerRun = (usize, Vec<u8>, Vec<TrailerPair>);

pub fn drive<D, Err>(d: &mut D, w: &[u8], rs: usize, mut step: impl for<'a> FnMut(&mut D, &'a [u8]) -> Result<Step<'a>, Err>, mut eof: impl FnMut(&mut D) -> Result<(), Err>) -> Result<Run, Err> {
    let (mut cur, mut avail, mut body) = (0, if rs == 1 { 0 } else { rs.min(w.len()) }, Vec::new());
    loop {
        match step(d, &w[cur..avail])? {
            Step::Data { data, consumed } => {
                body.extend_from_slice(data);
                (cur, avail) = (cur + consumed, avail.max(cur + consumed));
            }
            Step::End { trailers, consumed } => return Ok((body, cur + consumed, trailers.to_vec())),
            Step::Incomplete { consumed } => {
                (cur, avail) = (cur + consumed, avail.max(cur + consumed));
                if consumed == 0 {
                    if avail >= w.len() {
                        eof(d)?;
                        return Ok((body, cur, Vec::new()));
                    }
                    avail = avail.saturating_add(rs).min(w.len());
                }
            }
        }
    }
}

pub fn drive_ch<P: BodyPolicy>(w: &[u8], c: P, rs: usize) -> Result<Run, P::Error>
where
    P::Error: PartialEq + Debug,
{
    let mut d = ChunkedDecoder::new(c);
    let r = drive(&mut d, w, rs, ChunkedDecoder::step, |_| Err(P::Error::from(BodyError::Incomplete)))?;
    assert!(d.is_done() && d.wire_read() == r.1 as u64 && d.total_read() == r.1 as u64 && d.finish_eof() == Ok(()));
    Ok(r)
}

pub fn drive_uni<P: BodyPolicy>(d: &mut BodyDecoder<P>, w: &[u8], rs: usize, eof: bool) -> Result<Run, P::Error>
where
    P::Error: PartialEq + Debug,
{
    let r = drive(d, w, rs, BodyDecoder::step, |d| if eof { d.finish_eof() } else { Err(P::Error::from(BodyError::Incomplete)) })?;
    assert!(d.is_done() && d.total_decoded() == r.0.len() as u64 && d.wire_read() == r.1 as u64 && d.remaining() == Some(0) && !d.needs_eof() && d.finish_eof() == Ok(()));
    Ok(r)
}

pub fn drive_ip<P: BodyPolicy>(w: &[u8], c: P, rs: usize) -> Result<Run, P::Error>
where
    P::Error: PartialEq + Debug,
{
    let (mut d, mut work, mut body, mut src, mut tot) = (InPlaceChunkedDecoder::new(c), Vec::new(), Vec::new(), 0, 0);
    loop {
        if src < w.len() {
            let n = (src + rs).min(w.len());
            work.extend_from_slice(&w[src..n]);
            src = n;
        }
        match d.step(&mut work)? {
            InPlaceStep::Incomplete { written, consumed } => {
                assert!(written <= consumed);
                body.extend_from_slice(&work[..written]);
                work.drain(..consumed);
                tot += consumed;
                if src >= w.len() && consumed == 0 {
                    return Err(P::Error::from(BodyError::Incomplete));
                }
            }
            InPlaceStep::End { written, consumed, trailers_start: ts, trailers_end: te } => {
                assert!(written <= ts && ts <= te && te <= consumed && d.is_done() && d.finish_eof() == Ok(()));
                body.extend_from_slice(&work[..written]);
                return Ok((body, tot + consumed, work[ts..te].to_vec()));
            }
        }
    }
}

pub fn all_err<P: BodyPolicy>(w: &[u8], c: P, e: P::Error)
where
    P::Error: Copy + PartialEq + Debug,
{
    let mut u = BodyDecoder::new(Framing::Chunked, c).unwrap();
    assert_eq!(
        [
            decode_chunked_with_policy(w, &c, |_| {}).unwrap_err(),
            decode_chunked_with_trailers_policy(w, &c, |_| {}).unwrap_err(),
            drive_ch(w, c, usize::MAX).unwrap_err(),
            drive_ch(w, c, 1).unwrap_err(),
            decode_chunked_in_place_policy(&mut w.to_vec(), &c).unwrap_err(),
            drive_ip(w, c, 1).unwrap_err(),
            drive_uni(&mut u, w, usize::MAX, false).unwrap_err(),
        ],
        [e; 7]
    );
}

pub fn drive_with_trailers<D, Err: Debug>(d: &mut D, wire: &[u8], split: usize, mut step: impl for<'a> FnMut(&mut D, &'a [u8], &mut dyn FnMut(Trailer<'a>)) -> Result<Step<'a>, Err>) -> TrailerRun {
    let (mut pos, mut have, mut body, mut trls) = (0usize, split.min(wire.len()), Vec::new(), Vec::new());
    loop {
        let mut cb = |t: Trailer<'_>| trls.push((t.name.to_vec(), t.value.to_vec()));
        match step(d, &wire[pos..have], &mut cb).unwrap() {
            Step::Data { data, consumed } => {
                body.extend_from_slice(data);
                pos += consumed;
            }
            Step::Incomplete { consumed } => {
                pos += consumed;
                assert!(have < wire.len());
                have = (have + split).min(wire.len());
            }
            Step::End { trailers, consumed } => {
                assert!(trailers.is_empty());
                pos += consumed;
                return (pos, body, trls);
            }
        }
    }
}
