use marbhttp_body::{
    decode_chunked_in_place_policy, decode_chunked_with_policy, decode_chunked_with_trailers_policy, BodyDecoder, BodyError, BodyPolicy, ChunkedDecoder, Framing, InPlaceChunkedDecoder, InPlaceStep, Step, Trailer,
};

pub type Run = (Vec<u8>, usize, Vec<u8>);
pub type TrlRun = (Vec<u8>, usize, Vec<(Vec<u8>, Vec<u8>)>);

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
    P::Error: core::fmt::Debug + PartialEq,
{
    let mut d = ChunkedDecoder::new(c);
    let r = drive(&mut d, w, rs, ChunkedDecoder::step, |_| Err(P::Error::from(BodyError::Incomplete)))?;
    assert!(d.is_done() && d.wire_read() == r.1 as u64 && d.total_read() == r.1 as u64 && d.finish_eof() == Ok(()));
    Ok(r)
}

pub fn drive_uni<P: BodyPolicy>(d: &mut BodyDecoder<P>, w: &[u8], rs: usize, eof: bool) -> Result<Run, P::Error>
where
    P::Error: core::fmt::Debug + PartialEq,
{
    let r = drive(d, w, rs, BodyDecoder::step, |d| if eof { d.finish_eof() } else { Err(P::Error::from(BodyError::Incomplete)) })?;
    assert!(d.is_done() && d.total_decoded() == r.0.len() as u64 && d.wire_read() == r.1 as u64 && d.remaining() == Some(0) && !d.needs_eof() && d.finish_eof() == Ok(()));
    Ok(r)
}

pub fn drive_ip<P: BodyPolicy>(w: &[u8], c: P, rs: usize) -> Result<Run, P::Error>
where
    P::Error: core::fmt::Debug + PartialEq,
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

pub fn drive_trl<D, Err: core::fmt::Debug>(d: &mut D, w: &[u8], split: usize, mut step: impl for<'a> FnMut(&mut D, &'a [u8], &mut dyn FnMut(Trailer<'a>)) -> Result<Step<'a>, Err>) -> TrlRun {
    let (mut pos, mut have, mut body, mut trls) = (0usize, split.min(w.len()), Vec::new(), Vec::new());
    loop {
        let res = step(d, &w[pos..have], &mut |t| trls.push((t.name.to_vec(), t.value.to_vec()))).unwrap();
        match res {
            Step::Data { data, consumed } => {
                body.extend_from_slice(data);
                pos += consumed;
            }
            Step::Incomplete { consumed } => {
                pos += consumed;
                assert!(have < w.len());
                have = (have + split).min(w.len());
            }
            Step::End { trailers, consumed } => {
                assert!(trailers.is_empty());
                return (body, pos + consumed, trls);
            }
        }
    }
}

pub fn all_err<P: BodyPolicy>(w: &[u8], c: P, e: P::Error)
where
    P::Error: Copy + core::fmt::Debug + PartialEq,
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
