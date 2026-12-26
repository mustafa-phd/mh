use core::fmt::Debug;
use marbhttp_body::*;
use marbhttp_header_secure::compact_items;

pub type Run = (Vec<u8>, usize, Vec<u8>);
pub type TrlRun = (Vec<u8>, usize, Vec<(Vec<u8>, Vec<u8>)>);

macro_rules! for_cases {
    (|$($p:ident $(: $t:ty)?),+| $body:block ; $($($v:expr),+);* $(;)?) => {{ let mut _f = |$($p $(: $t)?),+| $body; $(_f($($v),+);)* }};
}
macro_rules! eq {
    ($($a:expr => $b:expr);+ $(;)?) => {{ $(assert_eq!($a, $b);)+ }};
}
pub(crate) use {eq, for_cases};

compact_items! {
    pub fn drive<D, Err>(d: &mut D, w: &[u8], rs: usize, mut step: impl for<'a> FnMut(&mut D, &'a [u8]) -> Result<Step<'a>, Err>, mut eof: impl FnMut(&mut D) -> Result<(), Err>) -> Result<Run, Err> {
        let (mut cur, mut avail, mut body) = (0, if rs == 1 { 0 } else { rs.min(w.len()) }, Vec::new());
        loop {
            match step(d, &w[cur..avail])? {
                Step::Data { data, consumed } => { body.extend_from_slice(data); (cur, avail) = (cur + consumed, avail.max(cur + consumed)); }
                Step::End { trailers, consumed } => return Ok((body, cur + consumed, trailers.to_vec())),
                Step::Incomplete { consumed } => {
                    (cur, avail) = (cur + consumed, avail.max(cur + consumed));
                    if consumed == 0 { if avail >= w.len() { eof(d)?; return Ok((body, cur, Vec::new())); } avail = avail.saturating_add(rs).min(w.len()); }
                }
            }
        }
    }

    pub fn drive_ch<P: BodyPolicy<Error: Debug + PartialEq>>(w: &[u8], c: P, rs: usize) -> Result<Run, P::Error> {
        let mut d = ChunkedDecoder::new(c);
        let r = drive(&mut d, w, rs, ChunkedDecoder::step, |_| Err(P::Error::from(BodyError::Incomplete)))?;
        assert!(d.is_done() && d.wire_read() == r.1 as u64 && d.total_read() == r.1 as u64 && d.finish_eof() == Ok(()));
        Ok(r)
    }

    pub fn drive_uni<P: BodyPolicy<Error: Debug + PartialEq>>(d: &mut BodyDecoder<P>, w: &[u8], rs: usize, eof: bool) -> Result<Run, P::Error> {
        let r = drive(d, w, rs, BodyDecoder::step, |d| if eof { d.finish_eof() } else { Err(P::Error::from(BodyError::Incomplete)) })?;
        assert!(d.is_done() && d.total_decoded() == r.0.len() as u64 && d.wire_read() == r.1 as u64 && d.remaining() == Some(0) && !d.needs_eof() && d.finish_eof() == Ok(()));
        Ok(r)
    }

    pub fn drive_ip<P: BodyPolicy<Error: Debug + PartialEq>>(w: &[u8], c: P, rs: usize) -> Result<Run, P::Error> {
        let (mut d, mut work, mut body, mut src, mut tot) = (InPlaceChunkedDecoder::new(c), Vec::new(), Vec::new(), 0, 0);
        loop {
            if src < w.len() { let n = (src + rs).min(w.len()); work.extend_from_slice(&w[src..n]); src = n; }
            match d.step(&mut work)? {
                InPlaceStep::Incomplete { written, consumed } => {
                    assert!(written <= consumed); body.extend_from_slice(&work[..written]); work.drain(..consumed); tot += consumed;
                    if src >= w.len() && consumed == 0 { return Err(P::Error::from(BodyError::Incomplete)); }
                }
                InPlaceStep::End { written, consumed, trailers_start: ts, trailers_end: te } => {
                    assert!(written <= ts && ts <= te && te <= consumed && d.is_done() && d.finish_eof() == Ok(()));
                    body.extend_from_slice(&work[..written]); return Ok((body, tot + consumed, work[ts..te].to_vec()));
                }
            }
        }
    }

    pub fn drive_trl<D, Err: Debug>(d: &mut D, w: &[u8], split: usize, mut step: impl for<'a> FnMut(&mut D, &'a [u8], &mut dyn FnMut(Trailer<'a>)) -> Result<Step<'a>, Err>) -> TrlRun {
        let (mut pos, mut have, mut body, mut trls) = (0usize, split.min(w.len()), Vec::new(), Vec::new());
        loop {
            match step(d, &w[pos..have], &mut |t| trls.push((t.name.to_vec(), t.value.to_vec()))).unwrap() {
                Step::Data { data, consumed } => { body.extend_from_slice(data); pos += consumed; }
                Step::Incomplete { consumed } => { pos += consumed; assert!(have < w.len()); have = (have + split).min(w.len()); }
                Step::End { trailers, consumed } => { assert!(trailers.is_empty()); return (body, pos + consumed, trls); }
            }
        }
    }

    pub fn drive_trl_err<D, Err>(d: &mut D, w: &[u8], mut step: impl for<'a> FnMut(&mut D, &'a [u8], &mut dyn FnMut(Trailer<'a>)) -> Result<Step<'a>, Err>) -> (Err, Vec<Vec<u8>>) {
        let (mut pos, mut seen) = (0usize, Vec::new());
        loop {
            match step(d, &w[pos..], &mut |t| seen.push(t.name.to_vec())) {
                Ok(Step::Data { consumed, .. } | Step::Incomplete { consumed }) => pos += consumed,
                Ok(Step::End { .. }) => panic!("expected error"), Err(e) => return (e, seen),
            }
        }
    }

    pub fn all_err<P: BodyPolicy<Error: Copy + Debug + PartialEq>>(w: &[u8], c: P, e: P::Error) {
        let mut u = BodyDecoder::new(Framing::Chunked, c).unwrap();
        eq!(decode_chunked_with_policy(w, &c, |_| {}).unwrap_err() => e; decode_chunked_with_trailers_policy(w, &c, |_| {}).unwrap_err() => e; drive_ch(w, c, usize::MAX).unwrap_err() => e; drive_ch(w, c, 1).unwrap_err() => e; decode_chunked_in_place_policy(&mut w.to_vec(), &c).unwrap_err() => e; drive_ip(w, c, 1).unwrap_err() => e; drive_uni(&mut u, w, usize::MAX, false).unwrap_err() => e);
    }

    pub fn assert_unique_names(v: &[Vec<u8>]) { let mut u = v.to_vec(); u.sort(); u.dedup(); assert_eq!(v.len(), u.len(), "duplicate callback: {v:?}"); }

    pub fn assert_iter_fold_parity<P: BodyPolicy<Error: Debug + PartialEq>>(cases: &[(&[u8], P)]) {
        for &(raw, conf) in cases {
            let (mut it, mut f_out) = (TrailerIter::new(raw, conf), Vec::new());
            let n_out: Vec<_> = it.by_ref().collect();
            TrailerIter::new(raw, conf).for_each(|v| f_out.push(v));
            assert_eq!((f_out, it.next()), (n_out, None));
        }
    }

    pub fn assert_latch_err<P: BodyPolicy<Error: Copy + Debug + PartialEq>>(c: P, wire: &[u8], expected: P::Error) {
        let (mut ch, mut ip, mut bd) = (ChunkedDecoder::new(c), InPlaceChunkedDecoder::new(c), BodyDecoder::new(Framing::Chunked, c).unwrap());
        eq!(drive(&mut ch, wire, usize::MAX, ChunkedDecoder::step, |_| Err(P::Error::from(BodyError::Incomplete))) => Err(expected); ch.is_done() => false; ch.step(b"0\r\n\r\n") => Err(expected); ch.step_with_trailers(b"0\r\n\r\n", |_| {}) => Err(expected); ch.finish_eof() => Err(expected));
        ch.reset();
        eq!(ch.step(b"0\r\n\r\n") => Ok(Step::End { trailers: &[], consumed: 5 }); ip.step(&mut wire.to_vec()) => Err(expected); ip.step(&mut b"0\r\n\r\n".to_vec()) => Err(expected); ip.finish_eof() => Err(expected); drive(&mut bd, wire, usize::MAX, BodyDecoder::step, |_| Err(P::Error::from(BodyError::Incomplete))) => Err(expected); bd.step(b"0\r\n\r\n") => Err(expected); bd.step_with_trailers(b"0\r\n\r\n", |_| {}) => Err(expected); bd.finish_eof() => Err(expected));
    }

    pub fn assert_eof_latch<P: BodyPolicy<Error: Copy + Debug + PartialEq>>(c: P, partial: &[u8]) {
        let (inc, mut ch, mut ip, mut bd) = (P::Error::from(BodyError::Incomplete), ChunkedDecoder::new(c), InPlaceChunkedDecoder::new(c), BodyDecoder::new(Framing::Chunked, c).unwrap());
        let (_, _, _) = (ch.step(partial), ip.step(&mut partial.to_vec()), bd.step(partial));
        eq!(ch.finish_eof() => Err(inc); ip.finish_eof() => Err(inc); bd.finish_eof() => Err(inc); ch.step(b"0\r\n\r\n") => Err(inc); ip.step(&mut b"0\r\n\r\n".to_vec()) => Err(inc); bd.step(b"0\r\n\r\n") => Err(inc); ch.finish_eof() => Err(inc); ip.finish_eof() => Err(inc); bd.finish_eof() => Err(inc));
        assert!(!ch.is_done() && !ip.is_done() && !bd.is_done() && bd.is_errored() && !bd.can_keep_alive());
        ch.reset(); ip.reset(); bd.reset(Framing::Chunked).unwrap();
        eq!(ch.step(b"0\r\n\r\n") => Ok(Step::End { trailers: &[], consumed: 5 }); ip.step(&mut b"0\r\n\r\n".to_vec()) => Ok(InPlaceStep::End { written: 0, consumed: 5, trailers_start: 3, trailers_end: 3 }); bd.step(b"0\r\n\r\n") => Ok(Step::End { trailers: &[], consumed: 5 }));
    }

    pub fn overhead_trl_wire() -> Vec<u8> {
        let mut w = Vec::with_capacity(140_000);
        (0..20_475).for_each(|_| w.extend_from_slice(b"1\r\na\r\n"));
        w.extend_from_slice(b"0\r\nX-Alpha: 0123456789abcdef\r\nX-Beta: 0123456789abcdef\r\n\r\n"); w
    }

    pub fn drive_ip_trl<P: BodyPolicy<Error: Debug>>(w: &[u8], c: P, cap: usize) -> TrlRun {
        let (mut d, mut work, mut body, mut trls, mut src, mut tot) = (InPlaceChunkedDecoder::new(c), Vec::new(), Vec::new(), Vec::new(), 0, 0);
        loop {
            if src < w.len() && work.len() < cap { let n = (src + cap - work.len()).min(w.len()); work.extend_from_slice(&w[src..n]); src = n; }
            match d.step_with_trailers(&mut work, |t| trls.push((t.name.to_vec(), t.value.to_vec()))).unwrap() {
                InPlaceStep::Incomplete { written, consumed } => { body.extend_from_slice(&work[..written]); work.drain(..consumed); tot += consumed; }
                InPlaceStep::End { written, consumed, trailers_start, trailers_end } => { assert_eq!(trailers_start, trailers_end); body.extend_from_slice(&work[..written]); return (body, tot + consumed, trls); }
            }
        }
    }

    pub type MpRun<H> = (Vec<(Vec<H>, Vec<u8>)>, usize);
    pub fn drive_mp_step<H>(wire: &[u8], step_sz: usize, mut step: impl for<'a> FnMut(&'a [u8]) -> Result<multipart::MultipartStep<'a>, multipart::MultipartError>, mut on_hdr: impl FnMut(&[u8], &[u8]) -> H) -> Result<MpRun<H>, multipart::MultipartError> {
        let (mut cur, mut avail, mut parts, mut hdrs, mut body) = (0usize, step_sz.min(wire.len()), Vec::new(), Vec::new(), Vec::new());
        loop {
            match step(&wire[cur..avail])? {
                multipart::MultipartStep::PartStart { consumed } | multipart::MultipartStep::HeadersEnd { consumed } => cur += consumed,
                multipart::MultipartStep::Header { name, value, consumed } => { hdrs.push(on_hdr(name, value)); cur += consumed; }
                multipart::MultipartStep::Body { data, consumed } => { body.extend_from_slice(data); cur += consumed; }
                multipart::MultipartStep::PartEnd { consumed } => { parts.push((core::mem::take(&mut hdrs), core::mem::take(&mut body))); cur += consumed; }
                multipart::MultipartStep::Done { consumed } => return Ok((parts, cur + consumed)),
                multipart::MultipartStep::Incomplete { consumed } => { cur += consumed; assert!(avail < wire.len() || consumed > 0, "unexpected incomplete"); avail = avail.saturating_add(step_sz).min(wire.len()); }
            }
            if cur == avail && avail < wire.len() { avail = avail.saturating_add(step_sz).min(wire.len()); }
        }
    }

    pub fn assert_avx2_trailer_straddle<P: BodyPolicy<Error: Copy + Debug + PartialEq>>(cfg: P, bad_bytes: &[u8], bad_err: P::Error, bad_second_lines: &[(&[u8], P::Error)], mut on_ok_block: impl FnMut(&[u8]), mut on_bad_block: impl FnMut(&[u8], P::Error)) {
        for val_len in 8..=68 {
            let val = vec![b'a'; val_len];
            let block = [b"X-Hdr: ".as_slice(), &val, b"\r\n"].concat();
            let wire = [b"0\r\n".as_slice(), &block, b"\r\n"].concat();
            on_ok_block(&block);
            let dec = decode_chunked_with_trailers_policy(&wire, &cfg, |_| {}).unwrap();
            let trls: Vec<_> = TrailerIter::new(dec.trailers, cfg).map(|r| r.unwrap()).collect();
            assert_eq!(trls, vec![Trailer { name: b"X-Hdr", value: &val }]);
            let mut ip_buf = wire.clone();
            let ip = decode_chunked_in_place_policy(&mut ip_buf, &cfg).unwrap();
            assert_eq!(ip.trailers(&ip_buf), block.as_slice());

            for &bad_b in bad_bytes {
                for pos in [0, 15, 16, 31, 32, 33, 47, 48, 63, 64] {
                    if pos < val_len {
                        let mut bv = vec![b'v'; val_len];
                        bv[pos] = bad_b;
                        let bblock = [b"X-Bad: ".as_slice(), &bv, b"\r\n"].concat();
                        let bwire = [b"0\r\n".as_slice(), &bblock, b"\r\n"].concat();
                        on_bad_block(&bblock, bad_err);
                        assert_eq!(decode_chunked_with_trailers_policy(&bwire, &cfg, |_| {}), Err(bad_err), "val_len={val_len} bad_b={bad_b:#x} pos={pos}");
                        assert_eq!(decode_chunked_in_place_policy(&mut bwire.clone(), &cfg), Err(bad_err));
                        assert_eq!(ChunkedDecoder::new(cfg).step(&bwire), Err(bad_err));
                    }
                }
            }
        }
        for first_val_len in 8..=56 {
            let (v1, v2) = (vec![b'1'; first_val_len], b"straddle-val-1234567890".as_slice());
            let block = [b"X-One: ".as_slice(), &v1, b"\r\nX-Two: ", v2, b"\r\n"].concat();
            let wire = [b"0\r\n".as_slice(), &block, b"\r\n"].concat();
            on_ok_block(&block);
            let dec = decode_chunked_with_trailers_policy(&wire, &cfg, |_| {}).unwrap();
            let trls: Vec<_> = TrailerIter::new(dec.trailers, cfg).map(|r| r.unwrap()).collect();
            assert_eq!(trls, vec![Trailer { name: b"X-One", value: &v1 }, Trailer { name: b"X-Two", value: v2 }]);
            let mut ip_buf = wire.clone();
            assert_eq!(decode_chunked_in_place_policy(&mut ip_buf, &cfg).unwrap().trailers(&ip_buf), block.as_slice());

            for &(bad_line, err) in bad_second_lines {
                let bad_wire = [b"0\r\nX-One: ".as_slice(), &v1, b"\r\n", bad_line, b"\r\n\r\n"].concat();
                assert_eq!(decode_chunked_with_trailers_policy(&bad_wire, &cfg, |_| {}), Err(err));
                assert_eq!(decode_chunked_in_place_policy(&mut bad_wire.clone(), &cfg), Err(err));
                assert_eq!(ChunkedDecoder::new(cfg).step(&bad_wire), Err(err));
            }
        }
    }
}
