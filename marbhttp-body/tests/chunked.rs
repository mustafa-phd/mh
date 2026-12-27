mod common;

use common::*;
use marbhttp_body::*;
use marbhttp_header_secure::{Header as SpanHeader, Span};
use {BodyError as E, EncodeError as EE, Framing as F, RequestMethod as M};

const EMPTY_HDRS: [(&str, &[u8]); 0] = [];

fn parse_raw_http_head(raw: &[u8]) -> (u8, u16, Vec<SpanHeader>, usize) {
    let (end, eol) = (raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap(), raw.windows(2).position(|w| w == b"\r\n").unwrap());
    let first = &raw[..eol];
    let (ver, code) = if first.starts_with(b"HTTP/1.") {
        let sp = first.iter().position(|&b| b == b' ').unwrap();
        (first[7] - b'0', core::str::from_utf8(&first[sp + 1..sp + 4]).unwrap().parse().unwrap())
    } else {
        (first[first.windows(7).position(|w| w == b"HTTP/1.").unwrap() + 7] - b'0', 0)
    };
    let (mut hdrs, mut pos) = (Vec::new(), eol + 2);
    while pos < end {
        let nl = raw[pos..end].windows(2).position(|w| w == b"\r\n").map_or(end, |i| pos + i);
        let c = raw[pos..nl].iter().position(|&b| b == b':').unwrap() + pos;
        let vs = raw[c + 1..nl].iter().position(|b| !matches!(b, b' ' | b'\t')).map_or(nl, |i| c + 1 + i);
        let ve = raw[vs..nl].iter().rposition(|b| !matches!(b, b' ' | b'\t')).map_or(vs, |i| vs + i + 1);
        hdrs.push(SpanHeader { name: Span { off: pos as u32, len: (c - pos) as u32 }, value: Span { off: vs as u32, len: (ve - vs) as u32 } });
        pos = nl + 2;
    }
    (ver, code, hdrs, end + 4)
}

fn abusive(n: usize, term: bool) -> Vec<u8> {
    let mut b: Vec<u8> = (0..n).flat_map(|_| [b"1;".as_slice(), &[b'e'; 1023], b"\r\nX\r\n"].concat()).collect();
    if term {
        b.extend_from_slice(b"0\r\n\r\n");
    }
    b
}
fn pad_trl(n: usize) -> Vec<u8> {
    [b"X-Pad: ".as_slice(), &vec![b'a'; n], b"\r\n"].concat()
}
fn assert_copy<T: Copy>(_: T) {}

#[test]
fn chunk_size_extensions_cwe444_and_nonstrict_matrix() {
    let (c, ns, c4, b8) = (BodyConfig::default(), BodyConfig::default().with_strict_crlf(false), BodyConfig::default().with_max_extension(4), BodyConfig::default().with_max_extension(8));
    for_cases!(
        |w: &[u8], sz: u64, p: usize| { assert_eq!(parse_chunk_size_line(w, 0, &c), Ok((sz, p))); };
        b"0\r\n", 0, 3; b"f\r\n", 15, 3; b"40\r\n", 64, 4; b"400\r\n", 1024, 5; b"ffff\r\nXX", 0xffff, 6; b"10000\r\n", 0x10000, 7; b"40000\r\nP", 0x40000, 7;
        b"100000\r\n", 0x100000, 8; b"1234567\r\n", 0x1234567, 9; b"DeAdBeEf\r\n", 0xdead_beef, 10; b"ffffffffffffffff\r\n", u64::MAX, 18; b"5 ;ext\r\n", 5, 8; b"5\t;e\r\n", 5, 6; b"10000 \t;e\r\n", 0x10000, 11;
    );
    for_cases!(
        |w: &[u8], cf, e| { assert_eq!(parse_chunk_size_line(w, 0, &cf), Err(e)); };
        b"", c, E::Incomplete; b"a", c, E::Incomplete; b"ffff\r", c, E::Incomplete; b"10000\r", c, E::Incomplete; b"ffffffffffffffff", c, E::Incomplete; b"5 ", c, E::Incomplete;
        b"5 \r\n", c, E::MalformedChunkSize; b"5 x\r\n", c, E::MalformedChunkSize; b"5     \r\n", c4, E::MalformedChunkSize; b"10000\rX", c, E::MalformedChunkSize;
        b"10000000000000000\r\n", c, E::ChunkSizeOverflow; b"00000000000000001\r\n", c, E::ChunkSizeOverflow; b"5;123456789", b8, E::MalformedChunkExtension;
    );
    eq!(parse_chunk_size_line(b"10000\nD", 0, &c) => Err(E::MalformedChunkSize); parse_chunk_size_line(b"10000\nD", 0, &ns) => Ok((0x10000, 6)));
    for_cases!(
        |w: &[u8]| {
            let (mut out, mut ip) = (Vec::new(), w.to_vec());
            eq!(decode_chunked_with(w, &c, |s| out.extend_from_slice(s)) => Ok(w.len()); out.as_slice() => b"hello".as_slice(); drive_ch(w, c, 3).unwrap().0.as_slice() => b"hello".as_slice(); drive_ch(w, c, 1).unwrap().0.as_slice() => b"hello".as_slice(); decode_chunked_in_place(&mut ip, &c).unwrap().body(&ip) => b"hello".as_slice());
        };
        b"5;ext\r\nhello\r\n0\r\n\r\n"; b"5;ext=\"a;b\"\r\nhello\r\n0\r\n\r\n"; b"5;ext=\"a\\\"b;c\"\r\nhello\r\n0\r\n\r\n";
        b"5 ;a=1;b=2;flag\r\nhello\r\n0\r\n\r\n"; b"5\t;ext=\tval\r\nhello\r\n0;final=yes\r\n\r\n"; b"000000005\r\nhello\r\n0\r\n\r\n";
    );
    for_cases!(
        |w: &[u8], cf, e| { all_err(w, cf, e); };
        b"1;123456789\r\nx\r\n0\r\n\r\n", b8, E::MalformedChunkExtension; b"5\r\nhello\r\n0\r\n\r\n", c.with_max_body(4), E::BodyTooLarge;
        b"0\r\nbadline\r\n\r\n", c, E::MalformedTrailer; b"0\r\nX-1: a\r\nX-2: b\r\nX-3: c", c.with_max_trailers(2), E::MalformedTrailer;
    );
    let (lf, mut ip) = (b"5\nhello\n0\nX-T: v\nX-U: w\n\n", b"5\nhello\n0\nX-T: v\nX-U: w\n\n".to_vec());
    let (dec, ipr) = (decode_chunked_with_trailers(lf, &ns, |_| {}).unwrap(), decode_chunked_in_place(&mut ip, &ns).unwrap());
    eq!(dec.consumed => lf.len(); dec.trailers => b"X-T: v\nX-U: w\n".as_slice(); ipr.body(&ip) => b"hello".as_slice(); ipr.trailers(&ip) => b"X-T: v\nX-U: w\n".as_slice(); drive_ch(lf, ns, 1).unwrap() => (b"hello".to_vec(), lf.len(), b"X-T: v\nX-U: w\n".to_vec()); TrailerIter::new(dec.trailers, ns).map(Result::unwrap).collect::<Vec<_>>() => vec![Trailer { name: b"X-T", value: b"v" }, Trailer { name: b"X-U", value: b"w" }]);
}

#[test]
fn streaming_dos_trailers_framing_resets_and_diff() {
    let (c, c4m, c8, cr) = (BodyConfig::default(), BodyConfig::new().with_max_body(4 * 1024 * 1024), BodyConfig::default().with_max_trailer_line(8), BodyConfig::new().with_max_body(32).with_max_extension(8));
    for_cases!(
        |w: &[u8], e| { all_err(w, c, e); };
        b"-5\r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize; b"+5\r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize; b" 5\r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize; b"\t5\r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize;
        b"0x5\r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize; b"\r\n", E::MalformedChunkSize; b";ext\r\n0\r\n\r\n", E::MalformedChunkSize; b"5   \r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize;
        b"5\nhello\n0\n\n", E::MalformedChunkSize; b"10000000000000000\r\n", E::ChunkSizeOverflow; b"00000000000000001\r\n", E::ChunkSizeOverflow; b"5\r\nhello0\r\n\r\n", E::MissingChunkTerminator;
        b"5\r\nhello\n0\r\n\r\n", E::MissingChunkTerminator; b"5\r\nhello\rX0\r\n\r\n", E::MissingChunkTerminator; b"1;a\x00b\r\nx\r\n0\r\n\r\n", E::MalformedChunkExtension;
        b"1;a\x7fb\r\nx\r\n0\r\n\r\n", E::MalformedChunkExtension; b"5;====\"unterm\r\nhello\r\n0\r\n\r\n", E::MalformedChunkExtension; b"5;\r\nhello\r\n0\r\n\r\n", E::MalformedChunkExtension;
        b"5;=v\r\nhello\r\n0\r\n\r\n", E::MalformedChunkExtension; b"5;a=1 \r\nhello\r\n0\r\n\r\n", E::MalformedChunkExtension; b"5\r\nhello\r\n0\r\nX-T: v\n\r\n", E::MalformedTrailer;
        b"5\r\nhello\r\n0\r\nX-T: v\r\n\n", E::MalformedTrailer; b"5\r\nhel", E::Incomplete;
    );
    let ch_w = b"5;ext=1\r\nhello\r\n10\r\n0123456789abcdef\r\n1\r\n!\r\n0;end\r\nX-One: 1\r\nX-Two: two\r\n\r\nEXTRA";
    let exp = (b"hello0123456789abcdef!".to_vec(), ch_w.len() - 5, b"X-One: 1\r\nX-Two: two\r\n".to_vec());
    for win in [1usize, 2, 3, 5, 7, 11, 13, 17, 31] {
        eq!(drive_ch(ch_w, c, win).unwrap() => exp.clone(); drive_ip(ch_w, c, win).unwrap() => exp.clone(); drive_uni(&mut BodyDecoder::new(F::Chunked, c).unwrap(), ch_w, win, false).unwrap() => exp.clone(); drive_uni(&mut BodyDecoder::new(F::ContentLength(10), c).unwrap(), b"0123456789TAIL", win, false).unwrap().0 => b"0123456789".to_vec(); drive_uni(&mut BodyDecoder::new(F::CloseDelimited, c).unwrap(), b"close-stream-payload", win, true).unwrap().0 => b"close-stream-payload".to_vec());
    }
    let c8k = BodyConfig::new().with_max_extension(8192).with_max_trailer_line(8192);
    let (ext_w, trl_l) = ([b"5;e=".as_slice(), &[b'x'; 8180], b"\r\nhello\r\n0\r\n\r\n"].concat(), [b"X-Long: ".as_slice(), &[b'v'; 8180], b"\r\n"].concat());
    let (trl_w, mut d) = ([b"5\r\nhello\r\n0\r\n".as_slice(), &trl_l, b"\r\n"].concat(), ChunkedDecoder::new(c8k));
    let ext_step = if cfg!(debug_assertions) { 64usize } else { 1 };
    eq!(drive_ch(&ext_w, c8k, ext_step).unwrap().0 => b"hello".to_vec(); drive_ip(&ext_w, c8k, ext_step).unwrap().0 => b"hello".to_vec(); drive_uni(&mut BodyDecoder::new(F::Chunked, c8k).unwrap(), &ext_w, ext_step, false).unwrap().0 => b"hello".to_vec(); drive_ch(&trl_w, c8k, ext_step).unwrap().2 => trl_l.clone(); drive_ip(&trl_w, c8k, ext_step).unwrap().2 => trl_l.clone(); drive_uni(&mut BodyDecoder::new(F::Chunked, c8k).unwrap(), &trl_w, ext_step, false).unwrap().2 => trl_l; d.step(b"5;ext=abc") => Ok(Step::Incomplete { consumed: 0 }));
    all_err(&[b"5;e=".as_slice(), &[b'x'; 8191], b"\r\nhello\r\n0\r\n\r\n"].concat(), c8k, E::MalformedChunkExtension);
    all_err(&[b"0\r\nX-Long: ".as_slice(), &[b'v'; 8190], b"\r\n\r\n"].concat(), c8k, E::MalformedTrailer);
    d.reset();
    assert_eq!(drive_ch(b"2\r\nok\r\n0\r\n\r\n", c8k, 1).unwrap().0, b"ok");
    for_cases!(
        |hex: &[u8], sz: usize, win: usize| {
            let pay: Vec<u8> = (0..sz).map(|i| (i & 0xFF) as u8).collect();
            let wire = [hex, b"\r\n", &pay, b"\r\n0\r\nX-Sz: ok\r\n\r\n"].concat();
            let (mut eo, mut ip) = (Vec::with_capacity(sz), wire.clone());
            let (dec, ipr) = (decode_chunked_with_trailers(&wire, &c4m, |s| eo.extend_from_slice(s)).unwrap(), decode_chunked_in_place(&mut ip, &c4m).unwrap());
            eq!(dec.consumed => wire.len(); dec.trailers => b"X-Sz: ok\r\n".as_slice(); eo.as_slice() => pay.as_slice(); ipr.body(&ip) => pay.as_slice(); drive_ch(&wire, c4m, win).unwrap().0.as_slice() => pay.as_slice());
        };
        b"10000", 0x10000, 4096; b"40000", 0x40000, 16384; b"00010000", 0x10000, 7919;
    );
    let (mut big_w, mut big_b, big_chunks) = (Vec::new(), Vec::new(), if cfg!(debug_assertions) { 32usize } else { 160 });
    (0..big_chunks).for_each(|i| {
        let c = vec![(i as u8).wrapping_mul(31); 1024];
        big_w.extend_from_slice(&[b"400\r\n".as_slice(), &c, b"\r\n"].concat());
        big_b.extend_from_slice(&c);
    });
    big_w.extend_from_slice(b"0\r\nX-Big: ok\r\n\r\n");
    let exp_big = (big_b, big_w.len(), b"X-Big: ok\r\n".to_vec());
    [64usize, 1000, 1024, 4096, usize::MAX]
        .into_iter()
        .for_each(|w| eq!(drive_ch(&big_w, c4m, w).unwrap() => exp_big.clone(); drive_uni(&mut BodyDecoder::new(F::Chunked, c4m).unwrap(), &big_w, w, false).unwrap() => exp_big.clone()));
    assert_eq!(drive_ip(&big_w, c4m, 1000).unwrap(), exp_big);
    let (p6000, c_ov, ab90) = (pad_trl(6000), c.with_max_total_ext_bytes(usize::MAX).with_max_total_trailer_bytes(usize::MAX), abusive(90, true));
    eq!(decode_chunked_with(&ab90, &c, |_| {}) => Err(E::MalformedChunkExtension); decode_chunked_with(&ab90, &c_ov, |_| {}) => Ok(ab90.len()));
    for_cases!(
        |case: &[u8]| {
            let (mut d, mut cur) = (ChunkedDecoder::new(c_ov), 0);
            let err = loop { match d.step(&case[cur..]) { Ok(Step::Data { consumed, .. } | Step::Incomplete { consumed }) => cur += consumed, Err(e) => break e, Ok(Step::End { .. }) => panic!() } };
            eq!(decode_chunked_with(case, &c_ov, |_| {}).unwrap_err() => E::OverheadTooLarge; decode_chunked_with_trailers(case, &c_ov, |_| {}).unwrap_err() => E::OverheadTooLarge; decode_chunked_in_place(&mut case.to_vec(), &c_ov).unwrap_err() => E::OverheadTooLarge; err => E::OverheadTooLarge; d.is_done() => false);
        };
        &abusive(150, true); &[abusive(99, false).as_slice(), b"0\r\nX-P: ", &[b'p'; 600]].concat(); &[b"0\r\n".as_slice(), &p6000.repeat(17), b"X-Tail: ", &[b't'; 400]].concat(); &[b"0\r\n".as_slice(), &p6000.repeat(18)].concat();
    );
    let (mut cl, mut cd) = (ClDecoder::new(5, cr).unwrap(), CloseDelimitedDecoder::new(cr.with_max_body(5)));
    eq!(decode_cl(b"hello!", 5, &cr) => Ok(b"hello".as_slice()); decode_cl(b"hi", 5, &cr) => Err(E::Incomplete); decode_cl(b"a", 33, &cr) => Err(E::BodyTooLarge); cl.finish_eof() => Err(E::Incomplete); cl.step(b"hel") => Err(E::Incomplete); cl.reset(33, cr) => Err(E::BodyTooLarge); cl.is_done() => false; cl.step(b"x") => Err(E::BodyTooLarge); cd.step(b"12345") => Ok(Step::Data { data: b"12345", consumed: 5 }); cd.step(b"6") => Err(E::BodyTooLarge); cd.finish_eof() => Err(E::BodyTooLarge); cd.step(b"x") => Err(E::BodyTooLarge); cd.is_done() => false);
    cd.reset();
    let modes = [F::NoBody, F::ContentLength(5), F::Chunked, F::CloseDelimited];
    let run = |d: &mut BodyDecoder, f: F| {
        assert_eq!((d.framing(), d.config(), d.total_decoded()), (f, cr, 0));
        match f {
            F::NoBody => assert!(d.is_done() && d.step(b"X") == Ok(Step::End { trailers: &[], consumed: 0 })),
            F::ContentLength(5) => assert_eq!(drive_uni(d, b"helloX", 2, false).unwrap().0, b"hello"),
            F::Chunked => assert_eq!(drive_uni(d, b"3\r\nabc\r\n0\r\nX-T: 1\r\n\r\n", 3, false).unwrap(), (b"abc".to_vec(), 21, b"X-T: 1\r\n".to_vec())),
            F::CloseDelimited => assert_eq!(drive_uni(d, b"close", 2, true).unwrap().0, b"close"),
            _ => unreachable!(),
        }
    };
    for from in modes {
        for to in modes {
            let mut d = BodyDecoder::new(from, cr).unwrap();
            run(&mut d, from);
            d.reset(to).unwrap();
            run(&mut d, to);
        }
    }
    let (mut ch_d, mut ip_d, mut u_d) = (ChunkedDecoder::new(cr), InPlaceChunkedDecoder::new(cr), BodyDecoder::new(F::Chunked, cr).unwrap());
    eq!(ch_d.step(b"5\r\nhel") => Ok(Step::Data { data: b"hel", consumed: 6 }); ch_d.step(b"loXX") => Ok(Step::Data { data: b"lo", consumed: 2 }); ch_d.step(b"XX") => Err(E::MissingChunkTerminator));
    ch_d.reset();
    eq!(ch_d.total_decoded() => 0; ch_d.total_read() => 0; ch_d.is_done() => false; ch_d.step(b"3\r\nabc\r\n0\r\n\r\n") => Ok(Step::Data { data: b"abc", consumed: 8 }));
    assert!(matches!(ip_d.step(&mut b"5\r\nhel".to_vec()), Ok(InPlaceStep::Incomplete { written: 3, consumed: 6 })) && ip_d.step(&mut b"loXX".to_vec()) == Err(E::MissingChunkTerminator));
    ip_d.reset();
    let mut ok_ip = b"3\r\nabc\r\n0\r\n\r\n".to_vec();
    assert!(matches!(ip_d.step(&mut ok_ip), Ok(InPlaceStep::End { written: 3, consumed: 13, .. })) && &ok_ip[..3] == b"abc");
    assert_eq!(u_d.step(b"0\r\nbadtrailer\r\n\r\n"), Err(E::MalformedTrailer));
    u_d.reset(F::Chunked).unwrap();
    assert_eq!(drive_uni(&mut u_d, b"2\r\nok\r\n0\r\n\r\n", 2, false).unwrap().0, b"ok");
    let mut st = 0x12345678u64;
    let mut next = || {
        st = st.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        st >> 33
    };
    let prng_iters = if cfg!(debug_assertions) { 40usize } else { 200 };
    for _ in 0..prng_iters {
        let mut full = Vec::new();
        for _ in 0..(next() % 4) {
            let sz = (next() % 13) as usize;
            full.extend_from_slice(
                &[format!("{sz:x}").as_bytes(), [b"".as_slice(), b";ext", b";\x01bad"][(next() % 3) as usize], b"\r\n", &vec![b'a'; sz], [b"\r\n".as_slice(), b"XX", b"\n", b"\r\n"][(next() % 4) as usize]].concat(),
            );
        }
        full.extend_from_slice(&[b"0\r\n".as_slice(), [b"".as_slice(), b"X-T: v\r\n", b"bad\r\n"][(next() % 3) as usize], b"\r\n"].concat());
        let (inp, mut b) = (&full[..(next() % (full.len() as u64 + 1)) as usize], Vec::new());
        assert_eq!(decode_chunked_with(inp, &c, |s| b.extend_from_slice(s)).map(|n| (b, n)), drive_ch(inp, c, usize::MAX).map(|(b, n, _)| (b, n)));
    }
    let mut piped = b"5\r\nhello\r\n0\r\nX-A: 1\r\n\r\n".to_vec();
    let piped_n = piped.len();
    piped.resize(110_000, b'P');
    let ratio = |t: usize| {
        let mut v = [format!("{:x}\r\n", 34_133usize).as_bytes(), &vec![b'a'; 34_133], b"\r\n0\r\n"].concat();
        while v.len() + p6000.len() + 11 <= t {
            v.extend_from_slice(&p6000);
        }
        [v.as_slice(), &pad_trl(t - 11 - v.len()), b"\r\n"].concat()
    };
    let (mut d, pad, mut cur) = (ChunkedDecoder::new(c_ov), [abusive(99, false).as_slice(), b"1;", &[b'e'; 518], b"\r\nX\r\n"].concat(), 0);
    while cur < pad.len() {
        match d.step(&pad[cur..]).unwrap() {
            Step::Data { consumed, .. } | Step::Incomplete { consumed } => cur += consumed,
            Step::End { .. } => panic!(),
        }
    }
    let (fast_trl, exp_trl) = (b"5\r\nhello\r\n0\r\nX-Checksum: sha256=0123456789abcdef\r\nServer-Timing: db;dur=5\r\n\r\n", b"X-Checksum: sha256=0123456789abcdef\r\nServer-Timing: db;dur=5\r\n");
    let (dec, mut ip) = (decode_chunked_with_trailers(fast_trl, &c, |_| {}).unwrap(), fast_trl.to_vec());
    let ipr = decode_chunked_in_place(&mut ip, &c).unwrap();
    eq!(decode_chunked_with(&piped, &c, |_| {}) => Ok(piped_n); decode_chunked_in_place(&mut piped.clone(), &c).unwrap().consumed => piped_n; decode_chunked_with(&ratio(136_535), &c_ov, |_| {}) => Ok(136_535); decode_chunked_with(&ratio(136_536), &c_ov, |_| {}) => Err(E::OverheadTooLarge); d.wire_read() - d.total_decoded() >= 102_392 && d.wire_read() - d.total_decoded() < 102_400 => true; d.step(b"1\r\na\r\n0\r\n\r\n") => Err(E::OverheadTooLarge); dec.consumed => fast_trl.len(); dec.trailers => exp_trl.as_slice(); drive_ch(fast_trl, c, usize::MAX).unwrap().2.as_slice() => exp_trl.as_slice(); ipr.body(&ip) => b"hello".as_slice(); ipr.trailers(&ip) => exp_trl.as_slice());
    for_cases!(
        |line: &[u8], ec: usize, ee: usize, ea: usize| { assert_eq!(scan_trailer_line(line, 0, true, 8192), Ok(Some((ec, ee, ea)))); };
        b"a\tb:v\r\n", 3, 5, 7; b"a\x00b:v\r\n", 3, 5, 7; b"a:\x80\xff\r\n", 1, 4, 6; b"X-Long-Header: 0123456789abcdef\r\n", 13, 31, 33;
        b"01234567:89abcdef\r\n", 8, 17, 19; b"0123\t5:7\r\n", 6, 8, 10; b"0123\x00567:abcdef\x80\xff\r\n", 8, 17, 19;
    );
    eq!(scan_trailer_line(b"0123456789abcdef", 0, true, 8192) => Ok(None); scan_trailer_line(b"0123456789abcdef\r\n", 0, true, 8192) => Err(E::MalformedTrailer));
    (1..=20).for_each(|n| (0..=20).for_each(|v| assert_eq!(scan_trailer_line(&[vec![b'N'; n].as_slice(), b":", &vec![b'v'; v], b"\r\n"].concat(), 0, true, 8192), Ok(Some((n, n + 1 + v, n + 3 + v))))));
    let (w, mut body, mut trls) = (b"5\r\nhello\r\n0\r\nX-T:  v \t\r\nX-U: w\r\n\r\n", Vec::new(), Vec::new());
    eq!(decode_chunked_with_trailer_cb(w, &c, |s| body.extend_from_slice(s), |t| trls.push(t)) => Ok(w.len()); body.as_slice() => b"hello".as_slice(); trls => vec![Trailer { name: b"X-T", value: b"v" }, Trailer { name: b"X-U", value: b"w" }]; decode_chunked_with_trailer_cb(b"3\r\nabc\r\n0\r\n\r\n", &c, |_| {}, |_| panic!("unexpected trailer")) => Ok(13));
    assert_iter_fold_parity(&[(b"".as_slice(), c), (b"X-A: \t 1 \r\nX-B: 2\r\n", c), (b"X-A: 1\r\nbad\r\nX-C: 3\r\n", c), (b"X-A: 1\r\nX-B: 2\r\n", c.with_max_trailers(1)), (b"X-A: 123456\r\n", c8)]);
    for_cases!(
        |raw: &[u8], expected| { let (ver, _, hdrs, _) = parse_raw_http_head(raw); assert_eq!(framing_from_request_span_headers(raw, &hdrs, ver), expected); };
        b"POST /x HTTP/1.1\r\nContent-Length: 7\r\n\r\n", Ok(F::ContentLength(7)); b"POST /x HTTP/1.1\r\nContent-Length: 7\r\nContent-Length: 7\r\n\r\n", Err(E::FramingConflict);
        b"POST /x HTTP/1.1\r\nContent-Length: 7\r\nTransfer-Encoding: chunked\r\n\r\n", Err(E::FramingConflict); b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", Err(E::FramingConflict);
        b"POST /x HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n", Err(E::FramingConflict); b"POST /x HTTP/1.1\r\ntRaNsFeR-eNcOdInG: chunked\r\n\r\n", Ok(F::Chunked);
    );
    let (bad_span, ovf_span) = (SpanHeader { name: Span { off: 0, len: 99 }, value: Span { off: 0, len: 1 } }, SpanHeader { name: Span { off: u32::MAX, len: 5 }, value: Span { off: 0, len: 0 } });
    eq!(framing_from_span_headers(b"abc", &[bad_span], 1, F::NoBody) => Err(E::Incomplete); framing_from_span_headers(b"abc", &[ovf_span], 1, F::NoBody) => Err(E::Incomplete); framing_from_request_span_headers(b"abc", &[bad_span], 1) => Err(E::Incomplete));
    for_cases!(
        |raw: &[u8], method, expected| { let (ver, code, hdrs, _) = parse_raw_http_head(raw); assert_eq!(framing_from_response_span_headers(raw, &hdrs, ver, code, method), expected); };
        b"HTTP/1.1 100 Continue\r\nContent-Length: 5\r\n\r\n", M::Other, Err(E::FramingConflict); b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n", M::Other, Err(E::FramingConflict);
        b"HTTP/1.1 304 Not Modified\r\nContent-Length: 10\r\n\r\n", M::Other, Ok(F::NoBody); b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n", M::Head, Ok(F::NoBody);
        b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n", M::Connect, Err(E::FramingConflict); b"HTTP/1.1 200 OK\r\n\r\n", M::Connect, Ok(F::NoBody);
        b"HTTP/1.1 407 Proxy\r\nContent-Length: 15\r\n\r\n", M::Connect, Ok(F::ContentLength(15)); b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", M::Other, Ok(F::Chunked);
        b"HTTP/1.1 200 OK\r\n\r\n", M::Other, Ok(F::CloseDelimited); b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n", M::Other, Err(E::MalformedContentLength);
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", M::Other, Err(E::FramingConflict); b"HTTP/1.1 100 Continue\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", M::Other, Err(E::FramingConflict);
        b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", M::Other, Err(E::FramingConflict);
        b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", M::Other, Err(E::FramingConflict);
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", M::Head, Err(E::FramingConflict);
    );
    let (small, big_cl, conflict) = (BodyConfig::new().with_max_body(10), [("Content-Length", b"11".as_slice())], [("Content-Length", b"5".as_slice()), ("Transfer-Encoding", b"chunked".as_slice())]);
    let (mut d, req_raw, resp_raw) = (BodyDecoder::new(F::Chunked, cr).unwrap(), b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n");
    let ((req_ver, _, req_hdrs, hl), (resp_ver, resp_code, resp_hdrs, rhl)) = (parse_raw_http_head(req_raw), parse_raw_http_head(resp_raw));
    let (req_pairs, resp_pairs) = ([("Content-Length", b"5".as_slice())], [("Transfer-Encoding", b"chunked".as_slice())]);
    eq!(framing_from_request_headers_with_config(&big_cl, 1, &small) => Err(E::BodyTooLarge); framing_from_response_headers_with_config(&big_cl, 1, 200, M::Other, &small) => Err(E::BodyTooLarge); framing_from_response_headers_with_config(&big_cl, 1, 200, M::Head, &small) => Ok(F::NoBody); framing_from_response_headers_with_config(&big_cl, 1, 304, M::Other, &small) => Ok(F::NoBody); framing_from_response_headers(&conflict, 1, 204, M::Other) => Err(E::FramingConflict); framing_from_response_headers_with_config(&conflict, 1, 200, M::Head, &small) => Err(E::FramingConflict); M::from_bytes(b"HEAD") => M::Head; M::from_bytes(b"CONNECT") => M::Connect; M::from_bytes(b"head") => M::Other; d.reset(F::ContentLength(99)) => Err(E::BodyTooLarge); d.framing() => F::ContentLength(0); d.is_done() => false; d.is_errored() => true; drive_uni(&mut BodyDecoder::from_request_span_headers(req_raw, &req_hdrs, req_ver, cr).unwrap(), &req_raw[hl..], 3, false).unwrap().0 => b"hello".to_vec(); drive_uni(&mut BodyDecoder::from_response_span_headers(resp_raw, &resp_hdrs, resp_ver, resp_code, M::Other, cr).unwrap(), &resp_raw[rhl..], 3, false).unwrap().0 => b"abc".to_vec(); drive_uni(&mut BodyDecoder::from_request_headers(req_pairs, req_ver, cr).unwrap(), &req_raw[hl..], 3, false).unwrap().0 => b"hello".to_vec(); drive_uni(&mut BodyDecoder::from_response_headers(resp_pairs, resp_ver, resp_code, M::Other, cr).unwrap(), &resp_raw[rhl..], 3, false).unwrap().0 => b"abc".to_vec(); drive_uni(&mut BodyDecoder::from_span_headers(req_raw, &req_hdrs, req_ver, F::NoBody, cr).unwrap(), &req_raw[hl..], 3, false).unwrap().0 => b"hello".to_vec(); framing_from_response_headers(resp_pairs, 1, 200, M::Head) => Ok(F::NoBody));
    for e in [
        E::Incomplete,
        E::BodyTooLarge,
        E::MalformedChunkSize,
        E::ChunkSizeOverflow,
        E::MalformedChunkExtension,
        E::MissingChunkTerminator,
        E::MalformedTrailer,
        E::MalformedContentLength,
        E::FramingConflict,
        E::OverheadTooLarge,
    ] {
        assert!(!format!("{e}").is_empty() && format!("{e}") != format!("{e:?}"));
    }
    assert!(core::mem::size_of::<BodyDecoder>() < 136 && core::mem::size_of::<BodyEncoder>() <= 24);
    for_cases!(
        |hex: &[u8], sz: usize, win: usize| {
            let pay: Vec<u8> = (0..sz).map(|i| (i & 0xFF) as u8).collect();
            let wire = [hex, b"\r\n", &pay, b"\r\n0\r\n\r\n"].concat();
            eq!(drive_ch(&wire, c4m, win).unwrap().0 => pay.clone(); drive_uni(&mut BodyDecoder::new(F::Chunked, c4m).unwrap(), &wire, win, false).unwrap().0 => pay.clone(); drive_ip(&wire, c4m, win).unwrap().0 => pay);
        };
        b"a", 0xa, 3; b"1F", 0x1f, 7; b"3ff", 0x3ff, 64; b"1000", 0x1000, 1024; b"1a2B", 0x1a2b, 512; b"4000", 0x4000, 1024; b"10000", 0x10000, 4096;
    );
    for partial in [b"".as_slice(), b"5", b"5\r\nhe", b"5\r\nhello", b"5\r\nhello\r", b"5\r\nhello\r\n0\r\n", b"5\r\nhello\r\n0\r\nX-A: 1\r\n"] {
        let (mut ch, mut ip, mut uni) = (ChunkedDecoder::new(c), InPlaceChunkedDecoder::new(c), BodyDecoder::new(F::Chunked, c).unwrap());
        let (_, _, _) = (ch.step(partial), ip.step(&mut partial.to_vec()), uni.step(partial));
        eq!(ch.finish_eof() => Err(E::Incomplete); ip.finish_eof() => Err(E::Incomplete); uni.finish_eof() => Err(E::Incomplete));
    }
}

#[test]
fn decoder_accessors_drain_keepalive_and_stacked_te_framing() {
    let cfg = BodyConfig::new().with_max_body(64);
    assert_copy(cfg);
    assert!(!cfg.allow_te_list);
    let (ch, ip, mut cl, mut cd, mut d) = (ChunkedDecoder::new(cfg), InPlaceChunkedDecoder::new(cfg), ClDecoder::new(5, cfg).unwrap(), CloseDelimitedDecoder::new(cfg), BodyDecoder::new(F::NoBody, cfg).unwrap());
    eq!(ch.config() => cfg; ch.wire_read() => 0; ip.config() => cfg; ip.wire_read() => 0; cl.wire_read() => 0; cd.wire_read() => 0; cl.step(b"ab") => Ok(Step::Data { data: b"ab", consumed: 2 }); cd.step(b"xyz") => Ok(Step::Data { data: b"xyz", consumed: 3 }); cl.wire_read() => 2; cd.wire_read() => 3; d.remaining() => Some(0); d.wire_read() => 0; d.needs_eof() => false; d.config() => cfg; d.can_keep_alive() => true; d.is_errored() => false; d.drain(b"NEXT", 16) => Ok(DrainStep::Done { consumed: 0 }));
    d.reset(F::ContentLength(5)).unwrap();
    eq!(d.can_keep_alive() => false; d.remaining() => Some(5); d.wire_read() => 0; d.needs_eof() => false; d.step(b"hel") => Ok(Step::Data { data: b"hel", consumed: 3 }); d.remaining() => Some(2); d.wire_read() => 3; d.drain(b"loPIPELINED", 1) => Ok(DrainStep::LimitExceeded { consumed: 1 }); d.can_keep_alive() => false; d.drain(b"oPIPELINED", 8) => Ok(DrainStep::Done { consumed: 1 }); d.can_keep_alive() => true; d.remaining() => Some(0); d.wire_read() => 5);
    d.reset(F::Chunked).unwrap();
    eq!(d.remaining() => None; d.wire_read() => 0; d.needs_eof() => false; d.can_keep_alive() => false; d.step(b"5\r\nhel") => Ok(Step::Data { data: b"hel", consumed: 6 }); d.remaining() => None; d.wire_read() => 6; d.total_decoded() => 3; d.step(b"lo\r\n0\r\nX-T: 1\r\n\r\n") => Ok(Step::Data { data: b"lo", consumed: 4 }); d.step(b"0\r\nX-T: 1\r\n\r\n") => Ok(Step::End { trailers: b"X-T: 1\r\n", consumed: 13 }); d.remaining() => Some(0); d.wire_read() => 23; d.total_decoded() => 5; d.needs_eof() => false; d.can_keep_alive() => true);
    d.reset(F::Chunked).unwrap();
    eq!(d.drain(b"3\r\nabc\r\n0\r\n\r\nNEXT", 32) => Ok(DrainStep::Done { consumed: 13 }); d.can_keep_alive() => true; d.total_decoded() => 3; d.wire_read() => 13);
    d.reset(F::Chunked).unwrap();
    eq!(d.drain(b"5\r\nhe", 32) => Ok(DrainStep::Incomplete { consumed: 5 }); d.drain(b"llo\r\n0\r\n\r\n", 2) => Ok(DrainStep::LimitExceeded { consumed: 2 }); d.drain(b"o\r\n0\r\n\r\nNEXT", 16) => Ok(DrainStep::Done { consumed: 8 }); d.can_keep_alive() => true);
    d.reset(F::Chunked).unwrap();
    eq!(d.drain(b"ZZ\r\n", 16) => Err(E::MalformedChunkSize); d.is_errored() => true; d.can_keep_alive() => false; d.drain(b"0\r\n\r\n", 16) => Ok(DrainStep::LimitExceeded { consumed: 0 }));
    d.reset(F::CloseDelimited).unwrap();
    eq!(d.remaining() => None; d.wire_read() => 0; d.needs_eof() => true; d.can_keep_alive() => false; d.drain(b"abc", 16) => Ok(DrainStep::LimitExceeded { consumed: 0 }); d.step(b"abc") => Ok(Step::Data { data: b"abc", consumed: 3 }); d.finish_eof() => Ok(()); d.remaining() => Some(0); d.wire_read() => 3; d.needs_eof() => false; d.can_keep_alive() => false);
    d.reset(F::ContentLength(5)).unwrap();
    eq!(d.finish_eof() => Err(E::Incomplete); d.is_errored() => true; d.can_keep_alive() => false);
    d.reset(F::NoBody).unwrap();
    eq!(d.remaining() => Some(0); d.wire_read() => 0; d.needs_eof() => false; d.is_errored() => false; d.can_keep_alive() => true);
    let (strict, stacked, te, cl) = (BodyConfig::new(), BodyConfig::new().with_allow_te_list(true), "Transfer-Encoding", "Content-Length");
    let (ok_ch, fc, mcl) = (Ok(F::Chunked), Err(E::FramingConflict), Err(E::MalformedContentLength));
    assert!(stacked.allow_te_list);
    for_cases!(
        |pairs: &[(&str, &[u8])], ver: u8, exp_strict, exp_stacked| {
            eq!(framing_from_request_headers(pairs, ver) => exp_strict; framing_from_request_headers_with_config(pairs, ver, &strict) => exp_strict; framing_from_request_headers_with_config(pairs, ver, &stacked) => exp_stacked; framing_from_response_headers_with_config(pairs, ver, 200, M::Other, &stacked) => exp_stacked; BodyDecoder::from_request_headers(pairs, ver, strict).map(|u| u.framing()) => exp_strict; BodyDecoder::from_request_headers(pairs, ver, stacked).map(|u| u.framing()) => exp_stacked; BodyDecoder::from_response_headers(pairs, ver, 200, M::Other, stacked).map(|u| u.framing()) => exp_stacked);
        };
        &[(te, b"chunked")], 1, ok_ch, ok_ch; &[(te, b"chunked ")], 1, ok_ch, ok_ch; &[(te, b"chunked\t")], 1, ok_ch, ok_ch; &[(te, b" \tchunked \t")], 1, ok_ch, ok_ch;
        &[(te, b"   ")], 1, fc, fc; &[(te, b"chunked\x0b")], 1, fc, fc; &[(cl, b"5 ")], 1, Ok(F::ContentLength(5)), Ok(F::ContentLength(5)); &[(cl, b"5\t ")], 1, Ok(F::ContentLength(5)), Ok(F::ContentLength(5));
        &[(cl, b" \t42\t ")], 1, Ok(F::ContentLength(42)), Ok(F::ContentLength(42)); &[(cl, b"5 0")], 1, mcl, mcl; &[(cl, b"5\x0b")], 1, mcl, mcl; &[(cl, b"   ")], 1, mcl, mcl;
        &[(te, b"gzip, chunked")], 1, fc, ok_ch; &[(te, b"gzip, deflate, CHUNKED")], 1, fc, ok_ch; &[(te, b"x-gzip, compress, chunked")], 1, fc, ok_ch; &[(te, b" gzip , \t chunked ")], 1, fc, ok_ch;
        &[(te, b"gzip"), (te, b"chunked")], 1, fc, ok_ch; &[(te, b"gzip, deflate"), (te, b"compress, chunked")], 1, fc, ok_ch; &[(te, b"chunked, gzip")], 1, fc, fc; &[(te, b"chunked"), (te, b"gzip")], 1, fc, fc;
        &[(te, b"chunked, chunked")], 1, fc, fc; &[(te, b"chunked"), (te, b"chunked")], 1, fc, fc; &[(te, b"gzip, chunked, chunked")], 1, fc, fc; &[(te, b"gzip")], 1, fc, fc;
        &[(te, b"gzip, deflate")], 1, fc, fc; &[(te, b"")], 1, fc, fc; &[(te, b", chunked")], 1, fc, fc; &[(te, b"gzip, , chunked")], 1, fc, fc;
        &[(te, b"gzip, chunked,")], 1, fc, fc; &[(te, b"gzip"), (te, b""), (te, b"chunked")], 1, fc, fc; &[(te, b"bad token, chunked")], 1, fc, fc; &[(te, b"gzip;q=1, chunked")], 1, fc, fc;
        &[(te, b"gzip, chunked")], 0, fc, fc; &[(te, b"gzip, chunked"), (cl, b"5")], 1, fc, fc; &[(cl, b"5"), (te, b"gzip, chunked")], 1, fc, fc;
    );
    let (req_raw, resp_raw) =
        (b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked \r\n\r\n3\r\nabc\r\n0\r\n\r\n", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\t\r\n\r\n2\r\nok\r\n0\r\n\r\n");
    let ((req_ver, _, req_hdrs, hl), (resp_ver, resp_code, resp_hdrs, rhl)) = (parse_raw_http_head(req_raw), parse_raw_http_head(resp_raw));
    let (h_te_bad_cl, h_te_big_cl, h_mixed) =
        ([("Transfer-Encoding", b"chunked".as_slice()), ("Content-Length", b"abc")], [("Transfer-Encoding", b"chunked".as_slice()), ("Content-Length", b"99")], [("cOnTeNt-LeNgTh", b" \t12\t ".as_slice())]);
    eq!(framing_from_request_span_headers(req_raw, &req_hdrs, req_ver) => Err(E::FramingConflict); framing_from_response_span_headers(resp_raw, &resp_hdrs, resp_ver, resp_code, M::Other) => Err(E::FramingConflict); framing_from_request_span_headers_with_config(req_raw, &req_hdrs, req_ver, &stacked) => Ok(F::Chunked); framing_from_response_span_headers_with_config(resp_raw, &resp_hdrs, resp_ver, resp_code, M::Other, &stacked) => Ok(F::Chunked); framing_from_span_headers_with_config(req_raw, &req_hdrs, req_ver, F::NoBody, &stacked) => Ok(F::Chunked); framing_from_response_headers_with_config([("Transfer-Encoding", b"gzip, chunked".as_slice())], 1, 204, M::Other, &stacked) => Err(E::FramingConflict); drive_uni(&mut BodyDecoder::from_request_span_headers(req_raw, &req_hdrs, req_ver, stacked).unwrap(), &req_raw[hl..], 3, false).unwrap().0 => b"abc".to_vec(); drive_uni(&mut BodyDecoder::from_response_span_headers(resp_raw, &resp_hdrs, resp_ver, resp_code, M::Other, stacked).unwrap(), &resp_raw[rhl..], 3, false).unwrap().0 => b"ok".to_vec(); framing_from_request_headers(&h_te_bad_cl, 1) => Err(E::MalformedContentLength); framing_from_request_headers_with_config(&h_te_big_cl, 1, &cfg) => Err(E::BodyTooLarge); framing_from_request_headers(&h_mixed, 0) => Ok(F::ContentLength(12)); framing_from_request_headers(EMPTY_HDRS, 0) => Ok(F::NoBody); framing_from_response_headers(EMPTY_HDRS, 0, 200, M::Other) => Ok(F::CloseDelimited); framing_from_request_headers(&h_mixed, 2) => Err(E::FramingConflict));
}

#[test]
fn outbound_http1_body_encoder_roundtrip_and_errors() {
    eq!(chunk_encoded_len(0) => 0; chunk_encoded_len(5) => 10; chunk_encoded_len(16) => 22; chunk_encoded_len(255) => 261; chunk_encoded_len(256) => 263);
    let (mut stack, mut enc) = ([0u8; 128], ChunkedEncoder::new());
    let mut sink = SliceSink::new(&mut stack);
    eq!(enc.write_chunk(b"", &mut sink) => Ok(0); enc.write_chunk(b"hello", &mut sink) => Ok(10); enc.write_chunk(b" world!", &mut sink) => Ok(12); enc.finish_with_trailers([(b"X-Digest".as_slice(), b"sha256=ok".as_slice())], &mut sink) => Ok(26); enc.is_finished() => true; enc.total_payload() => 12; enc.wire_written() => 48; enc.write_chunk(b"x", &mut sink) => Err(EE::AlreadyFinished); enc.finish(&mut sink) => Err(EE::AlreadyFinished));
    let wire = sink.as_slice();
    eq!(wire => b"5\r\nhello\r\n7\r\n world!\r\n0\r\nX-Digest: sha256=ok\r\n\r\n".as_slice(); drive_ch(wire, BodyConfig::new(), 7).unwrap() => (b"hello world!".to_vec(), wire.len(), b"X-Digest: sha256=ok\r\n".to_vec()));
    let (mut small, mut trl_buf, mut cl_raw, mut cl) = ([0u8; 9], [0u8; 64], [0u8; 32], ClEncoder::new(5));
    let (mut ss, mut ts, mut out) = (SliceSink::new(&mut small), SliceSink::new(&mut trl_buf), SliceSink::new(&mut cl_raw));
    eq!(encode_chunk(b"hello", &mut ss) => Err(EE::SinkOverflow); ss.len() => 0; cl.write(b"", &mut out) => Ok(0); cl.write(b"hel", &mut out) => Ok(3); cl.remaining() => 2; cl.total_written() => 3; cl.is_finished() => false; cl.finish() => Err(EE::IncompleteBody); cl.write(b"lo!", &mut out) => Err(EE::LengthOverflow); cl.write(b"lo", &mut out) => Ok(2); cl.finish() => Ok(()); out.as_slice() => b"hello".as_slice());
    for_cases!(|n: &[u8], v: &[u8], err| { eq!(encode_chunk_end_with_trailers([(n, v)], &mut ts) => Err(err); ts.len() => 0); }; b"", b"v", EE::InvalidTrailerName; b"Bad Name", b"v", EE::InvalidTrailerName; b"X-Bad", b"val\r\nInject: 1", EE::InvalidTrailerValue);
    let (mut be, mut buf_raw) = (BodyEncoder::new(F::NoBody), [0u8; 64]);
    let mut buf = SliceSink::new(&mut buf_raw);
    eq!(be.framing() => F::NoBody; be.is_finished() => false; be.write(b"x", &mut buf) => Err(EE::LengthOverflow); be.finish_with_trailers([(b"X-T".as_slice(), b"1".as_slice())], &mut buf) => Err(EE::InvalidFraming); be.finish(&mut buf) => Ok(0); be.is_finished() => true; be.finish(&mut buf) => Err(EE::AlreadyFinished); be.write(b"", &mut buf) => Err(EE::AlreadyFinished); be.finish_with_trailers([(b"X-T".as_slice(), b"1".as_slice())], &mut buf) => Err(EE::AlreadyFinished));
    be.reset(F::ContentLength(0));
    eq!(be.is_finished() => false; be.finish(&mut buf) => Ok(0); be.is_finished() => true);
    be.reset(F::ContentLength(4));
    eq!(be.write(b"test", &mut buf) => Ok(4); be.is_finished() => false; be.finish(&mut buf) => Ok(0); be.is_finished() => true; be.finish(&mut buf) => Err(EE::AlreadyFinished); be.write(b"", &mut buf) => Err(EE::AlreadyFinished); buf.as_slice() => b"test".as_slice());
    buf.clear();
    be.reset(F::Chunked);
    eq!(be.write(b"abc", &mut buf) => Ok(8); be.finish(&mut buf) => Ok(5); buf.as_slice() => b"3\r\nabc\r\n0\r\n\r\n".as_slice(); be.total_payload() => 3; be.wire_written() => 13; be.is_finished() => true);
    buf.clear();
    be.reset(F::CloseDelimited);
    eq!(be.write(b"eof-data", &mut buf) => Ok(8); be.finish(&mut buf) => Ok(0); be.finish(&mut buf) => Err(EE::AlreadyFinished); be.write(b"more", &mut buf) => Err(EE::AlreadyFinished); buf.as_slice() => b"eof-data".as_slice());
    let (empty_v, fin_empty, fin_pay, mut venc) = (frame_chunk_vectored(b""), frame_final_chunk_vectored(b""), frame_final_chunk_vectored(b"bye"), ChunkedEncoder::new());
    eq!(empty_v.is_empty() => true; empty_v.is_final() => false; empty_v.wire_len() => 0; empty_v.slices() => [b"".as_slice(), b"", b""]; fin_empty.is_final() => true; fin_empty.slices() => [b"".as_slice(), b"", b"0\r\n\r\n"]; fin_empty.wire_len() => 5; fin_pay.is_final() => true; fin_pay.slices() => [b"3\r\n".as_slice(), b"bye", b"\r\n0\r\n\r\n"]; fin_pay.wire_len() => 13);
    let (v1, vf) = (venc.frame_chunk(b"hello world").unwrap(), venc.frame_final_chunk(b"!").unwrap());
    eq!(v1.prefix() => b"b\r\n".as_slice(); v1.payload() => b"hello world".as_slice(); v1.suffix() => b"\r\n".as_slice(); v1.wire_len() => 16; vf.slices() => [b"1\r\n".as_slice(), b"!", b"\r\n0\r\n\r\n"]; vf.wire_len() => 11; vf.is_final() => true; venc.is_finished() => true; venc.total_payload() => 12; venc.wire_written() => 27; venc.frame_chunk(b"x") => Err(EE::AlreadyFinished));
    #[cfg(feature = "std")]
    {
        use std::io::Write;
        let mut vw = Vec::new();
        eq!(vw.write_vectored(&v1.io_slices()).unwrap() => 16; vw.write_vectored(&vf.io_slices()).unwrap() => 11; drive_ch(&vw, BodyConfig::new(), 5).unwrap().0 => b"hello world!".to_vec());
    }
    be.reset(F::Chunked);
    eq!(be.frame_final_chunk(b"done").unwrap().slices() => [b"4\r\n".as_slice(), b"done", b"\r\n0\r\n\r\n"]; be.is_finished() => true; be.total_payload() => 4; be.wire_written() => 14);
    be.reset(F::ContentLength(5));
    eq!(be.frame_chunk(b"he").unwrap().slices() => [b"".as_slice(), b"he", b""]; be.frame_final_chunk(b"l") => Err(EE::IncompleteBody); be.frame_final_chunk(b"llo").unwrap().slices() => [b"".as_slice(), b"llo", b""]; be.is_finished() => true);
    be.reset(F::CloseDelimited);
    eq!(be.frame_chunk(b"ab").unwrap().slices() => [b"".as_slice(), b"ab", b""]; be.frame_final_chunk(b"cd").unwrap().slices() => [b"".as_slice(), b"cd", b""]; be.is_finished() => true; be.frame_chunk(b"e") => Err(EE::AlreadyFinished));
    be.reset(F::NoBody);
    eq!(be.frame_chunk(b"x") => Err(EE::LengthOverflow); be.frame_final_chunk(b"").unwrap().wire_len() => 0; be.frame_final_chunk(b"") => Err(EE::AlreadyFinished));
    for_cases!(
        |ver: u8, status: u16, method, cl, exp| { eq!(outbound_response_framing(ver, status, method, cl) => exp; BodyEncoder::for_response(ver, status, method, cl).map(|e| e.framing()) => exp); };
        1, 200, M::Other, None, Ok(F::Chunked); 0, 200, M::Other, None, Ok(F::CloseDelimited); 0, 200, M::Other, Some(5), Ok(F::ContentLength(5)); 1, 200, M::Other, Some(5), Ok(F::ContentLength(5));
        1, 100, M::Other, None, Ok(F::NoBody); 1, 100, M::Other, Some(0), Err(EE::InvalidFraming); 1, 204, M::Other, None, Ok(F::NoBody); 1, 204, M::Other, Some(5), Err(EE::InvalidFraming);
        1, 304, M::Other, Some(9), Ok(F::NoBody); 1, 200, M::Head, Some(9), Ok(F::NoBody); 1, 200, M::Connect, Some(9), Err(EE::InvalidFraming); 1, 200, M::Connect, None, Ok(F::NoBody);
        1, 407, M::Connect, Some(9), Ok(F::ContentLength(9)); 2, 200, M::Other, None, Err(EE::InvalidFraming); 1, 99, M::Other, None, Err(EE::InvalidFraming); 1, 1000, M::Other, None, Err(EE::InvalidFraming);
    );
    for_cases!(
        |ver: u8, cl, ch, exp| { eq!(outbound_request_framing(ver, cl, ch) => exp; BodyEncoder::for_request(ver, cl, ch).map(|e| e.framing()) => exp); };
        1, None, true, Ok(F::Chunked); 0, None, true, Err(EE::InvalidFraming); 1, Some(5), true, Err(EE::InvalidFraming); 1, Some(5), false, Ok(F::ContentLength(5));
        0, Some(5), false, Ok(F::ContentLength(5)); 1, None, false, Ok(F::NoBody); 0, None, false, Ok(F::NoBody); 2, None, false, Err(EE::InvalidFraming);
    );
    for e in [EE::SinkOverflow, EE::AlreadyFinished, EE::LengthOverflow, EE::IncompleteBody, EE::InvalidTrailerName, EE::InvalidTrailerValue, EE::ForbiddenTrailer, EE::InvalidFraming] {
        assert!(!format!("{e}").is_empty() && format!("{e}") != format!("{e:?}"));
    }
}

#[test]
fn followup_rollback_simd_and_limit_edges() {
    let (big, mut raw, mut ok_raw, v300, mut tbuf_raw, mut tiny) = (vec![b'a'; 300], [0u8; 310], [0u8; 320], vec![b'x'; 280], [0u8; 512], [0u8; 295]);
    let (mut ss, mut ok_ss, mut tbuf, mut tss) = (SliceSink::new(&mut raw), SliceSink::new(&mut ok_raw), SliceSink::new(&mut tbuf_raw), SliceSink::new(&mut tiny));
    ss.try_extend_from_slice(b"PRE:").unwrap();
    tbuf.try_extend_from_slice(b"KEEP").unwrap();
    tss.try_extend_from_slice(b"P:").unwrap();
    eq!(encode_chunk(&big, &mut ss) => Err(EE::SinkOverflow); ss.as_slice() => b"PRE:".as_slice(); encode_chunk(&big, &mut ok_ss).unwrap() => 307; ok_ss.len() => 307; encode_chunk_end_with_trailers([(b"X-Big".as_slice(), v300.as_slice()), (b"Bad Name", b"1")], &mut tbuf) => Err(EE::InvalidTrailerName); tbuf.as_slice() => b"KEEP".as_slice(); encode_chunk_end_with_trailers([(b"X-Big".as_slice(), v300.as_slice()), (b"X-Ok", b"bad\r\n")], &mut tbuf) => Err(EE::InvalidTrailerValue); tbuf.as_slice() => b"KEEP".as_slice(); encode_chunk_end_with_trailers([(b"X-Big".as_slice(), v300.as_slice())], &mut tss) => Err(EE::SinkOverflow); tss.as_slice() => b"P:".as_slice());
    let cfg = BodyConfig::new();
    for vlen in [23usize, 24, 25] {
        let mut wire = b"1\r\nz\r\n0\r\nX-A: ".to_vec();
        wire.extend(core::iter::repeat_n(b'v', vlen - 1));
        wire.extend_from_slice(b"\r\n\r\n");
        let (d, mut ip) = (decode_chunked_with_trailers(&wire, &cfg, |_| {}).unwrap(), wire.clone());
        let ipd = decode_chunked_in_place(&mut ip, &cfg).unwrap();
        eq!(d.consumed => wire.len(); ipd.consumed => wire.len(); ipd.decoded_len => 1; &ip[ipd.trailers_start..ipd.trailers_end] => d.trailers);
    }
    for cnt in [32usize, 33] {
        let mut wire = b"1\r\na\r\n0\r\n".to_vec();
        (0..cnt).for_each(|i| wire.extend_from_slice(format!("X-H{i}: v\r\n").as_bytes()));
        wire.extend_from_slice(b"\r\n");
        eq!(decode_chunked_with(&wire, &cfg, |_| {}) => Ok(wire.len()); decode_chunked_in_place(&mut wire.clone(), &cfg).map(|r| (r.decoded_len, r.consumed)) => Ok((1, wire.len())); decode_chunked_with(&wire, &BodyConfig::new().with_max_trailers(cnt - 1), |_| {}) => Err(E::MalformedTrailer));
    }
    let line36 = b"0\r\nX-Exact-Line: 0123456789012345678\r\n\r\n";
    let (z_body, z_ext, z_trl, z_line) = (BodyConfig::new().with_max_body(0), BodyConfig::new().with_max_extension(0), BodyConfig::new().with_max_trailers(0), BodyConfig::new().with_max_trailer_line(0));
    let (mut bd, mut bd0) = (BodyDecoder::new(F::ContentLength(4), cfg).unwrap(), BodyDecoder::new(F::ContentLength(0), cfg).unwrap());
    eq!(decode_chunked_with(line36, &BodyConfig::new().with_max_trailer_line(33), |_| {}) => Ok(line36.len()); decode_chunked_with(line36, &BodyConfig::new().with_max_trailer_line(32), |_| {}) => Err(E::MalformedTrailer); decode_chunked_with(b"0\r\n\r\n", &z_body, |_| {}) => Ok(5); decode_chunked_with(b"1\r\na\r\n0\r\n\r\n", &z_body, |_| {}) => Err(E::BodyTooLarge); decode_cl(b"", 0, &z_body) => Ok(b"".as_slice()); decode_cl(b"a", 1, &z_body) => Err(E::BodyTooLarge); decode_chunked_with(b"0\r\n\r\n", &z_ext, |_| {}) => Ok(5); decode_chunked_with(b"0;a\r\n\r\n", &z_ext, |_| {}) => Err(E::MalformedChunkExtension); decode_chunked_with(b"0\r\n\r\n", &z_trl, |_| {}) => Ok(5); decode_chunked_with(b"0\r\nX-A: 1\r\n\r\n", &z_trl, |_| {}) => Err(E::MalformedTrailer); decode_chunked_with(b"0\r\n\r\n", &z_line, |_| {}) => Ok(5); decode_chunked_with(b"0\r\nX:1\r\n\r\n", &z_line, |_| {}) => Err(E::MalformedTrailer); bd.drain(b"abcd", 0) => Ok(DrainStep::LimitExceeded { consumed: 0 }); bd0.is_done() => true; bd0.drain(b"", 0) => Ok(DrainStep::Done { consumed: 0 }));
    assert!(core::mem::size_of::<BodyEncoder<()>>() <= 32);
}

#[test]
fn chunked_pull_fast_path_datacrlf_terminal_and_overhead_boundaries() {
    let cfg = BodyConfig::new();
    for use_bd in [false, true] {
        let (mut cd, mut bd) = (ChunkedDecoder::new(cfg), BodyDecoder::new(F::Chunked, cfg).unwrap());
        let step = |cd: &mut ChunkedDecoder, bd: &mut BodyDecoder, b: &'static [u8]| if use_bd { bd.step(b) } else { cd.step(b) };
        eq!(step(&mut cd, &mut bd, b"5\r\nhello") => Ok(Step::Data { data: b"hello", consumed: 8 }); step(&mut cd, &mut bd, b"\r\n5\r\nworld") => Ok(Step::Data { data: b"world", consumed: 10 }); step(&mut cd, &mut bd, b"\r\n0\r\n\r\nEXTRA") => Ok(Step::End { trailers: &[], consumed: 7 }); step(&mut cd, &mut bd, b"EXTRA") => Ok(Step::End { trailers: &[], consumed: 0 }); if use_bd { (bd.is_done(), bd.total_decoded(), bd.wire_read()) } else { (cd.is_done(), cd.total_decoded(), cd.wire_read()) } => (true, 10, 25));
        cd.reset();
        bd.reset(F::Chunked).unwrap();
        eq!(step(&mut cd, &mut bd, b"3\r\nabc") => Ok(Step::Data { data: b"abc", consumed: 6 }); step(&mut cd, &mut bd, b"\r\n4\r\nde") => Ok(Step::Data { data: b"de", consumed: 7 }); step(&mut cd, &mut bd, b"fg") => Ok(Step::Data { data: b"fg", consumed: 2 }); step(&mut cd, &mut bd, b"\r") => Ok(Step::Incomplete { consumed: 0 }); step(&mut cd, &mut bd, b"\r\n0\r\n\r\n") => Ok(Step::End { trailers: &[], consumed: 7 }));
        cd.reset();
        bd.reset(F::Chunked).unwrap();
        eq!(step(&mut cd, &mut bd, b"1\r\nx") => Ok(Step::Data { data: b"x", consumed: 4 }); step(&mut cd, &mut bd, b"XX0\r\n\r\n") => Err(E::MissingChunkTerminator));
    }
    let (mut lcd, mut d0, mut dinc, mut d_ok, mut d_over) =
        (ChunkedDecoder::new(BodyConfig::new().with_strict_crlf(false)), ChunkedDecoder::new(BodyConfig::new().with_max_body(0)), ChunkedDecoder::new(cfg), ChunkedDecoder::new(cfg), ChunkedDecoder::new(cfg));
    eq!(lcd.step(b"2\r\nhi") => Ok(Step::Data { data: b"hi", consumed: 5 }); lcd.step(b"\n0\n\n") => Ok(Step::End { trailers: &[], consumed: 4 }); d0.step(b"0\r\n\r\nPIPE") => Ok(Step::End { trailers: &[], consumed: 5 }); d0.is_done() => true; d0.wire_read() => 5; ChunkedDecoder::new(cfg).step(b"0;ext=1\r\n\r\n") => Ok(Step::End { trailers: &[], consumed: 11 }); ChunkedDecoder::new(cfg).step(b"0\r\nX-A: 1\r\n\r\n") => Ok(Step::End { trailers: b"X-A: 1\r\n", consumed: 13 }); ChunkedDecoder::new(cfg).step(b"00\r\n\r\n") => Ok(Step::End { trailers: &[], consumed: 6 }); dinc.step(b"0\r\n\r") => Ok(Step::Incomplete { consumed: 3 }); dinc.step(b"\r\n") => Ok(Step::End { trailers: &[], consumed: 2 }));
    (0..20_478).for_each(|_| eq!(d_ok.step(b"1\r\na\r\n") => Ok(Step::Data { data: b"a", consumed: 6 }); d_over.step(b"1\r\na\r\n") => Ok(Step::Data { data: b"a", consumed: 6 })));
    eq!(d_ok.step(b"0\r\n\r\n") => Ok(Step::End { trailers: &[], consumed: 5 }); d_ok.wire_read() - d_ok.total_decoded() => 102_395; d_ok.is_done() => true; d_over.step(b"1\r\na") => Ok(Step::Data { data: b"a", consumed: 4 }); d_over.step(b"\r\n0\r\n\r\n") => Err(E::OverheadTooLarge));
}

#[test]
fn chunked_latching_response_framing_and_vectored_regressions() {
    let cfg = BodyConfig::new();
    let (mut bd, mut d_drain, mut ip_ov) = (BodyDecoder::new(F::Chunked, cfg.with_max_body(8)).unwrap(), BodyDecoder::new(F::Chunked, cfg).unwrap(), InPlaceChunkedDecoder::new(cfg));
    eq!(bd.step(b"9\r\n123456789\r\n") => Err(E::BodyTooLarge); bd.is_errored() => true; bd.is_done() => false; bd.can_keep_alive() => false; bd.step(b"0\r\n\r\n") => Err(E::BodyTooLarge); bd.finish_eof() => Err(E::BodyTooLarge); bd.reset(F::ContentLength(99)) => Err(E::BodyTooLarge); bd.is_errored() => true; bd.is_done() => false; bd.can_keep_alive() => false; bd.step(b"x") => Err(E::BodyTooLarge); d_drain.drain(b"5\r\nhello\r\n0\r\n\r\n", 2) => Ok(DrainStep::LimitExceeded { consumed: 0 }); d_drain.drain(b"5\r\nhello\r\n0\r\n\r\n", 15) => Ok(DrainStep::Done { consumed: 15 }));
    (0..20_478).for_each(|_| assert_eq!(ip_ov.step(&mut b"1\r\na\r\n".to_vec()), Ok(InPlaceStep::Incomplete { written: 1, consumed: 6 })));
    eq!(ip_ov.step(&mut b"1\r\na".to_vec()) => Ok(InPlaceStep::Incomplete { written: 1, consumed: 4 }); ip_ov.step(&mut b"\r\n0\r\n\r\n".to_vec()) => Err(E::OverheadTooLarge); InPlaceChunkedDecoder::new(cfg.with_max_extension(2)).step(&mut b"1;abcd\r\na\r\n".to_vec()) => Err(E::MalformedChunkExtension));
    [0u16, 99, 1000].into_iter().for_each(|s| assert_eq!(framing_from_response_headers(EMPTY_HDRS, 1, s, M::Other), Err(E::FramingConflict)));
    for &(status, method) in &[(100u16, M::Other), (101, M::Other), (204, M::Other), (200, M::Connect), (201, M::Connect)] {
        eq!(framing_from_response_headers(EMPTY_HDRS, 1, status, method) => Ok(F::NoBody); framing_from_response_headers([("Content-Length", b"0".as_slice())], 1, status, method) => Err(E::FramingConflict); framing_from_response_headers([("Transfer-Encoding", b"chunked".as_slice())], 1, status, method) => Err(E::FramingConflict));
    }
    eq!(BodyDecoder::from_response_headers(EMPTY_HDRS, 1, 101, M::Other, cfg).map(|d| (d.framing(), d.can_keep_alive())) => Ok((F::NoBody, false)); BodyDecoder::from_response_headers(EMPTY_HDRS, 1, 200, M::Connect, cfg).map(|d| (d.framing(), d.can_keep_alive())) => Ok((F::NoBody, false)); BodyDecoder::from_response_headers(EMPTY_HDRS, 1, 204, M::Other, cfg).map(|d| (d.framing(), d.can_keep_alive())) => Ok((F::NoBody, true)));
    for_cases!(
        |hex: &str, sz: usize| {
            let mut wire = format!("{hex}\r\n").into_bytes(); wire.resize(wire.len() + sz, b'x'); wire.extend_from_slice(b"\r\n0\r\n\r\n");
            let mut out = Vec::new();
            eq!(decode_chunked_with(&wire, &cfg, |s| out.extend_from_slice(s)) => Ok(wire.len()); out.len() => sz; drive_ch(&wire, cfg, 13).unwrap().0.len() => sz);
        };
        "a", 10; "F", 15; "1a", 26; "100", 256; "1000", 4096; "2aBc", 0x2abc;
    );
    for n in [31usize, 32, 33, 64, 65] {
        let mut wire = b"1\r\na\r\n0\r\n".to_vec();
        (0..n).for_each(|i| wire.extend_from_slice(format!("X-T{i}: val{i}\r\n").as_bytes()));
        wire.extend_from_slice(b"\r\n");
        let mut count = 0usize;
        eq!(decode_chunked_with_trailer_cb(&wire, &cfg.with_max_trailers(n * 20), |_| {}, |_| count += 1) => Ok(wire.len()); count => n);
    }
    struct CapSink(Vec<u8>, usize);
    impl ByteSink for CapSink {
        fn try_push(&mut self, b: u8) -> Result<(), SinkOverflow> {
            (self.0.len() < self.1).then(|| self.0.push(b)).ok_or(SinkOverflow)
        }
        fn try_extend_from_slice(&mut self, s: &[u8]) -> Result<(), SinkOverflow> {
            (self.0.len() + s.len() <= self.1).then(|| self.0.extend_from_slice(s)).ok_or(SinkOverflow)
        }
        fn len(&self) -> usize {
            self.0.len()
        }
        fn truncate(&mut self, len: usize) {
            self.0.truncate(len);
        }
    }
    let (mut cs, mut cs2) = (CapSink(b"PRE".to_vec(), 20), CapSink(b"P".to_vec(), 18));
    eq!(encode_chunk(b"hello", &mut cs) => Ok(10); cs.0.as_slice() => b"PRE5\r\nhello\r\n".as_slice(); encode_chunk(b"0123456789", &mut cs) => Err(EE::SinkOverflow); cs.0.as_slice() => b"PRE5\r\nhello\r\n".as_slice(); encode_chunk_end_with_trailers([(b"X-A".as_slice(), b"1".as_slice())], &mut cs2) => Ok(13); cs2.0.as_slice() => b"P0\r\nX-A: 1\r\n\r\n".as_slice(); encode_chunk_end_with_trailers([(b"X-TooLong".as_slice(), b"123456".as_slice())], &mut cs2) => Err(EE::SinkOverflow); cs2.0.as_slice() => b"P0\r\nX-A: 1\r\n\r\n".as_slice());
    let (mut vc, mut collected) = (frame_final_chunk_vectored(b"hello"), Vec::new());
    assert_eq!(vc.wire_len(), 15);
    for step in [1usize, 1, 2, 3, 2, 1, 4, 5] {
        let flat = vc.slices().concat();
        collected.extend_from_slice(&flat[..step.min(flat.len())]);
        vc.advance(step);
    }
    assert!(vc.is_empty() && vc.wire_len() == 0 && vc.slices() == [b"".as_slice(), b"", b""] && collected.as_slice() == b"5\r\nhello\r\n0\r\n\r\n");
    let (wire, exp_trls) = (b"5\r\nhello\r\n0\r\nX-One: 1\r\nX-Two: 2\r\n\r\n", vec![(b"X-One".to_vec(), b"1".to_vec()), (b"X-Two".to_vec(), b"2".to_vec())]);
    for split in [1usize, 2, 3, 5, 7, wire.len()] {
        let ((body, pos, trls), (ubody, upos, utrls)) = (
            drive_trl(&mut ChunkedDecoder::new(cfg), wire, split, |d, b, cb| d.step_with_trailers(b, cb)),
            drive_trl(&mut BodyDecoder::new(F::Chunked, cfg).unwrap(), wire, split, |u, b, cb| u.step_with_trailers(b, cb)),
        );
        eq!(pos => wire.len(); body.as_slice() => b"hello".as_slice(); trls => exp_trls.clone(); upos => wire.len(); ubody.as_slice() => b"hello".as_slice(); utrls => exp_trls.clone());
    }
}

#[test]
fn unified_request_method_into_header_pair_framing_and_non_chunked_trailers() {
    fn assert_same_type<T>(_: T, _: T) {}
    assert_same_type(RequestMethod::Head, marbhttp_header_secure::binary_http::RequestMethod::Head);
    assert_same_type(RequestMethod::Connect, marbhttp_header_secure::binary_http::RequestMethod::Connect);
    assert_same_type(RequestMethod::Other, marbhttp_header_secure::binary_http::RequestMethod::Other);
    let (cfg, str_cl, pair_cl) = (BodyConfig::new().with_max_body(64), [("Content-Length", b"12".as_slice())], [(b"Content-Length".as_slice(), b"12".as_slice())]);
    eq!(framing_from_headers(&str_cl, 1, F::NoBody) => Ok(F::ContentLength(12)); framing_from_headers(pair_cl, 1, F::NoBody) => Ok(F::ContentLength(12)); framing_from_headers_with_config(&str_cl, 1, F::NoBody, &cfg) => Ok(F::ContentLength(12)); framing_from_headers_with_config(pair_cl, 1, F::NoBody, &cfg) => Ok(F::ContentLength(12)); framing_from_request_headers(&str_cl, 1) => Ok(F::ContentLength(12)); framing_from_request_headers(pair_cl, 1) => Ok(F::ContentLength(12)); framing_from_request_headers_with_config(&str_cl, 1, &cfg) => Ok(F::ContentLength(12)); framing_from_request_headers_with_config(pair_cl, 1, &cfg) => Ok(F::ContentLength(12)); framing_from_response_headers(&str_cl, 1, 200, M::Other) => Ok(F::ContentLength(12)); framing_from_response_headers(pair_cl, 1, 200, M::Other) => Ok(F::ContentLength(12)); framing_from_response_headers(pair_cl, 1, 200, M::Head) => Ok(F::NoBody); framing_from_response_headers_with_config(&str_cl, 1, 200, M::Other, &cfg) => Ok(F::ContentLength(12)); framing_from_response_headers_with_config(pair_cl, 1, 200, M::Other, &cfg) => Ok(F::ContentLength(12)));
    let (mut raw, empty_trl) = ([0u8; 64], [(&b""[..], &b""[..]); 0]);
    let mut sink = SliceSink::new(&mut raw);
    for framing in [F::NoBody, F::ContentLength(0), F::CloseDelimited] {
        let mut be = BodyEncoder::new(framing);
        eq!(be.finish_with_trailers([(b"X-Checksum".as_slice(), b"ok".as_slice())], &mut sink) => Err(EncodeError::InvalidFraming); be.is_finished() => false; be.finish_with_trailers(empty_trl, &mut sink) => Ok(0); be.is_finished() => true);
    }
}

#[test]
fn p1_error_latching_premature_eof_and_rfc9112_response_framing() {
    let cfg = BodyConfig::new().with_max_body(8).with_max_extension(4);
    for_cases!(|wire: &[u8], expected| { assert_latch_err(cfg, wire, expected); }; b"Z\r\n", E::MalformedChunkSize; b"10000000000000000\r\n", E::ChunkSizeOverflow; b"1;12345\r\na\r\n", E::MalformedChunkExtension; b"9\r\n123456789\r\n", E::BodyTooLarge; b"5\r\nhelloXX", E::MissingChunkTerminator; b"0\r\nbadtrailer\r\n\r\n", E::MalformedTrailer);
    [b"".as_slice(), b"5\r\nhel", b"5\r\nhello", b"0\r\nX-A: 1\r\n"].into_iter().for_each(|p| assert_eof_latch(cfg, p));
    let (cl_h, te_h) = ([("Content-Length", b"5".as_slice())], [("Transfer-Encoding", b"chunked".as_slice())]);
    for code in [100u16, 101, 103, 199, 204] {
        eq!(framing_from_response_headers(EMPTY_HDRS, 1, code, M::Other) => Ok(F::NoBody); framing_from_response_headers(&cl_h, 1, code, M::Other) => Err(E::FramingConflict); framing_from_response_headers(&te_h, 1, code, M::Other) => Err(E::FramingConflict); BodyDecoder::from_response_headers(&cl_h, 1, code, M::Other, cfg).unwrap_err() => E::FramingConflict; BodyDecoder::from_response_headers(&te_h, 1, code, M::Other, cfg).unwrap_err() => E::FramingConflict);
    }
    let raw304_te = b"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n";
    let (v304, c304, h304, _) = parse_raw_http_head(raw304_te);
    eq!(framing_from_response_headers(&cl_h, 1, 304, M::Other) => Ok(F::NoBody); framing_from_response_headers(&te_h, 1, 304, M::Other) => Err(E::FramingConflict); BodyDecoder::from_response_headers(&te_h, 1, 304, M::Other, cfg).unwrap_err() => E::FramingConflict; framing_from_response_span_headers(raw304_te, &h304, v304, c304, M::Other) => Err(E::FramingConflict); BodyDecoder::from_response_span_headers(raw304_te, &h304, v304, c304, M::Other, cfg).unwrap_err() => E::FramingConflict);
}

#[test]
fn max_trailer_line_boundary_accounting() {
    for limit in [12usize, 40] {
        let (cfg, ns) = (BodyConfig::new().with_max_trailer_line(limit), BodyConfig::new().with_max_trailer_line(limit).with_strict_crlf(false));
        for len in [limit - 1, limit, limit + 1] {
            let val = vec![b'v'; len - 5];
            let (trl_crlf, trl_lf) = ([b"X-T: ".as_slice(), &val, b"\r\n"].concat(), [b"X-T: ".as_slice(), &val, b"\n"].concat());
            let (wire_crlf, wire_lf) = ([b"1\r\na\r\n0\r\n".as_slice(), &trl_crlf, b"\r\n"].concat(), [b"1\na\n0\n".as_slice(), &trl_lf, b"\n"].concat());
            if len <= limit {
                let (dec, mut seen, mut ip) = (decode_chunked_with_trailers(&wire_crlf, &cfg, |_| {}).unwrap(), Vec::new(), wire_crlf.clone());
                assert_eq!(decode_chunked_with_trailer_cb(&wire_crlf, &cfg, |_| {}, |t| seen.push(t)), Ok(wire_crlf.len()));
                let (ipr, exp_t) = (decode_chunked_in_place(&mut ip, &cfg).unwrap(), vec![Trailer { name: b"X-T", value: &val }]);
                eq!(dec.consumed => wire_crlf.len(); dec.trailers => trl_crlf.as_slice(); seen => exp_t.clone(); ipr.trailers(&ip) => trl_crlf.as_slice(); drive_ch(&wire_crlf, cfg, 1).unwrap().2 => trl_crlf.clone(); drive_ip(&wire_crlf, cfg, 1).unwrap().2 => trl_crlf.clone(); TrailerIter::new(&trl_crlf, cfg).collect::<Result<Vec<_>, _>>() => Ok(exp_t.clone()); drive_ch(&wire_lf, ns, 1).unwrap().2 => trl_lf; TrailerIter::new(&trl_lf, ns).collect::<Result<Vec<_>, _>>() => Ok(exp_t));
            } else {
                all_err(&wire_crlf, cfg, E::MalformedTrailer);
                all_err(&wire_lf, ns, E::MalformedTrailer);
                eq!(TrailerIter::new(&trl_crlf, cfg).next() => Some(Err(E::MalformedTrailer)); TrailerIter::new(&trl_lf, ns).next() => Some(Err(E::MalformedTrailer)));
            }
        }
    }
}

#[test]
fn no_duplicate_trailer_cb_on_overhead_error() {
    let (wire, cfg, mut seen) = (overhead_trl_wire(), BodyConfig::new(), Vec::new());
    assert_eq!(decode_chunked_with_trailer_cb(&wire, &cfg, |_| {}, |t| seen.push(t.name.to_vec())), Err(E::OverheadTooLarge));
    assert_unique_names(&seen);
    let (err, sseen) = drive_trl_err(&mut ChunkedDecoder::new(cfg), &wire, |d, b, cb| d.step_with_trailers(b, cb));
    assert_eq!(err, E::OverheadTooLarge);
    assert_unique_names(&sseen);
}

#[test]
fn chunk_extension_combined_bws_budget() {
    let (cfg8, ok8) = (BodyConfig::new().with_max_extension(8), b"5    ;123\r\nhello\r\n0\r\n\r\n");
    eq!(decode_chunked_with(ok8, &cfg8, |_| {}) => Ok(ok8.len()); drive_ch(ok8, cfg8, 1).unwrap().0.as_slice() => b"hello".as_slice(); drive_ip(ok8, cfg8, 1).unwrap().0.as_slice() => b"hello".as_slice(); decode_chunked_in_place(&mut ok8.to_vec(), &cfg8).unwrap().decoded_len => 5);
    for_cases!(
        |w: &[u8], cf| { all_err(w, cf, E::MalformedChunkExtension); };
        b"5    ;1234\r\nhello\r\n0\r\n\r\n", cfg8; b"5    ;a\r\nhello\r\n0\r\n\r\n", BodyConfig::new().with_max_extension(4); b"1;\r\nX\r\n0\r\n\r\n", BodyConfig::new().with_max_extension(0);
        b"1;a\r\nX\r\n0\r\n\r\n", BodyConfig::new().with_max_extension(1); b"1;a\r\nX\r\n1;a\r\nY\r\n0\r\n\r\n", BodyConfig::new().with_max_extension(2).with_max_total_ext_bytes(3);
    );
    assert_eq!(decode_chunked_with(b"1;a\r\nX\r\n0\r\n\r\n", &BodyConfig::new().with_max_extension(2), |_| {}), Ok(13));
}

#[test]
fn swar_validate_token_name_exhaustive() {
    let is_tchar = |b: u8| matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z');
    assert_eq!(marbhttp_body::validate_token_name(b""), None);
    let lens: Vec<usize> = if cfg!(debug_assertions) { vec![1, 2, 7, 8, 9, 15, 16, 17, 31, 32] } else { (1..=32).collect() };
    for len in lens {
        let mut buf = vec![b'a'; len];
        for b in 0u8..=255 {
            for pos in [0, len / 2, len - 1] {
                buf.fill(b'a');
                buf[pos] = b;
                assert_eq!(marbhttp_body::validate_token_name(&buf), is_tchar(b).then_some(b == b'_'), "len={len} pos={pos} b=0x{b:02x}");
            }
        }
    }
    [0x00u8, 0x1F, 0x20, 0x2C, 0x2D, 0x2E, 0x2F, 0x30, 0x39, 0x3A, 0x40, 0x41, 0x5A, 0x5B, 0x5F, 0x60, 0x61, 0x7A, 0x7B, 0x7F, 0x80, 0xFF].into_iter().for_each(|a| {
        [0x00u8, 0x2D, 0x30, 0x39, 0x41, 0x5A, 0x5F, 0x61, 0x7A, 0x7F, 0x80, 0xFF]
            .into_iter()
            .for_each(|b| assert_eq!(marbhttp_body::validate_token_name(&[a, b, b'X', b'-', b'9', b'z', b'A', b'0']), (is_tchar(a) && is_tchar(b)).then_some(a == b'_' || b == b'_'), "a=0x{a:02x} b=0x{b:02x}"));
    });
}

#[test]
fn large_buffered_chunked_over_100kib_dos_budget() {
    let mut wire = Vec::with_capacity(140_000);
    (0..132).for_each(|_| wire.extend_from_slice(&[b"400\r\n".as_slice(), &[b'x'; 1024], b"\r\n"].concat()));
    wire.extend_from_slice(b"0\r\n\r\n");
    let (cfg, mut total) = (BodyConfig::new(), 0usize);
    eq!(decode_chunked_with(&wire, &cfg, |s| total += s.len()) => Ok(wire.len()); total => 132 * 1024; decode_chunked_with(&wire, &BodyConfig::new().with_max_body(132 * 1024 - 1), |_| {}) => Err(E::BodyTooLarge));
    let trl_wire = b"5\r\nhello\r\n0\r\nX-One: 1234567890abcdef\r\nX-Two: 1234567890abcdef\r\n\r\n";
    let (_, cur, got) = drive_trl(&mut BodyDecoder::new(F::Chunked, cfg).unwrap(), trl_wire, trl_wire.len(), |d, b, cb| d.step_with_trailers(b, cb));
    eq!(cur => trl_wire.len(); got => vec![(b"X-One".to_vec(), b"1234567890abcdef".to_vec()), (b"X-Two".to_vec(), b"1234567890abcdef".to_vec())]);
}

#[test]
fn cumulative_extension_and_trailer_budgets_incremental_parsing() {
    let def = BodyConfig::new();
    let (ext_ok, ext_bad, cfg_ext) =
        (b"1;abcd\r\na\r\n1;abcd\r\nb\r\n1;abcd\r\nc\r\n0\r\n\r\n", b"1;abcd\r\na\r\n1;abcd\r\nb\r\n1;abcd\r\nc\r\n1;abcd\r\nd\r\n0\r\n\r\n", BodyConfig::new().with_max_extension(8).with_max_total_ext_bytes(15));
    eq!(def.max_total_ext_bytes => 16 * 1024; def.max_total_trailer_bytes => 16 * 1024; decode_chunked_with(ext_ok, &cfg_ext, |_| {}) => Ok(ext_ok.len()); decode_chunked_in_place(&mut ext_ok.to_vec(), &cfg_ext).unwrap().decoded_len => 3);
    [1usize, 2, 3, 5, 7, ext_ok.len()].into_iter().for_each(|s| eq!(drive_ch(ext_ok, cfg_ext, s).unwrap().0 => b"abc".to_vec(); drive_ip(ext_ok, cfg_ext, s).unwrap().0 => b"abc".to_vec()));
    all_err(ext_bad, cfg_ext, E::MalformedChunkExtension);
    let (cfg_ext_tight, ext_partial_bad) = (BodyConfig::new().with_max_extension(5).with_max_total_ext_bytes(5), b"1;abcdef\r\na\r\n0\r\n\r\n");
    all_err(ext_partial_bad, cfg_ext_tight, E::MalformedChunkExtension);
    for split in [1usize, 2, 3, 4] {
        let (mut d, mut pos) = (ChunkedDecoder::new(cfg_ext_tight), 0);
        let err = loop {
            let end = (pos + split).min(ext_partial_bad.len());
            match d.step(&ext_partial_bad[pos..end]) {
                Ok(Step::Data { consumed, .. } | Step::Incomplete { consumed }) => {
                    assert!(consumed > 0 || end < ext_partial_bad.len(), "stalled");
                    pos += consumed;
                    if consumed == 0 {
                        break d.step(&ext_partial_bad[pos..]).unwrap_err();
                    }
                }
                Ok(Step::End { .. }) => panic!("expected error"),
                Err(e) => break e,
            }
        };
        assert_eq!(err, E::MalformedChunkExtension);
    }
    let (trl_24, trl_36, cfg_trl) =
        (b"1\r\na\r\n0\r\nX-A: 12345\r\nX-B: 67890\r\n\r\n", b"1\r\na\r\n0\r\nX-A: 12345\r\nX-B: 67890\r\nX-C: abcde\r\n\r\n", BodyConfig::new().with_max_trailer_line(32).with_max_total_trailer_bytes(24));
    eq!(decode_chunked_with(trl_24, &cfg_trl, |_| {}) => Ok(trl_24.len()); decode_chunked_with_trailers(trl_24, &cfg_trl, |_| {}).unwrap().consumed => trl_24.len(); decode_chunked_in_place(&mut trl_24.to_vec(), &cfg_trl).unwrap().consumed => trl_24.len(); TrailerIter::new(b"X-A: 12345\r\nX-B: 67890\r\n", cfg_trl).collect::<Result<Vec<_>, _>>().unwrap().len() => 2; TrailerIter::new(b"X-A: 12345\r\nX-B: 67890\r\nX-C: abcde\r\n", cfg_trl).collect::<Result<Vec<_>, _>>() => Err(E::MalformedTrailer));
    [1usize, 3, 7, trl_24.len()]
        .into_iter()
        .for_each(|s| eq!(drive_ch(trl_24, cfg_trl, s).unwrap().2 => b"X-A: 12345\r\nX-B: 67890\r\n".to_vec(); drive_ip(trl_24, cfg_trl, s).unwrap().2 => b"X-A: 12345\r\nX-B: 67890\r\n".to_vec()));
    all_err(trl_36, cfg_trl, E::MalformedTrailer);
}

#[test]
fn size_hint_and_constant_memory_trailer_drain() {
    let (cfg, mut out) = (BodyConfig::new().with_max_body(100), [0u8; 16]);
    let (mut cl_d, mut cl_e, mut cd, mut ch, mut ip) =
        (ClDecoder::new(10, cfg).unwrap(), ClEncoder::new(5), CloseDelimitedDecoder::new(BodyConfig::new().with_max_body(50)), ChunkedDecoder::new(cfg), InPlaceChunkedDecoder::new(cfg));
    let (nb, mut bd_cl, mut be_ch) = (BodyDecoder::new(F::NoBody, cfg).unwrap(), BodyDecoder::new(F::ContentLength(4), cfg).unwrap(), BodyEncoder::new(F::Chunked));
    let mut sink = SliceSink::new(&mut out);
    eq!(cl_d.size_hint() => SizeHint { lower: 10, upper: Some(10) }; cl_d.size_hint().exact() => Some(10); cl_d.step(b"1234").unwrap() => Step::Data { data: b"1234", consumed: 4 }; cl_d.size_hint().exact() => Some(6); cl_d.step(b"567890").unwrap() => Step::Data { data: b"567890", consumed: 6 }; cl_d.step(b"").unwrap() => Step::End { trailers: &[], consumed: 0 }; cl_d.size_hint().exact() => Some(0); cl_e.size_hint().exact() => Some(5); cl_e.write(b"ab", &mut sink).unwrap() => 2; cl_e.size_hint().exact() => Some(3); cl_e.write(b"cde", &mut sink).unwrap() => 3; cl_e.size_hint().exact() => Some(0); cd.size_hint() => SizeHint { lower: 0, upper: Some(50) }; cd.size_hint().exact() => None; cd.step(b"hello") => Ok(Step::Data { data: b"hello", consumed: 5 }); cd.size_hint() => SizeHint { lower: 0, upper: Some(45) }; cd.finish_eof() => Ok(()); cd.size_hint().exact() => Some(0); ch.size_hint() => SizeHint { lower: 0, upper: Some(100) }; ch.step(b"5\r\nhe").unwrap() => Step::Data { data: b"he", consumed: 5 }; ch.size_hint() => SizeHint { lower: 3, upper: Some(98) }; ch.step(b"llo\r\n0\r\n\r\n").unwrap() => Step::Data { data: b"llo", consumed: 5 }; ch.size_hint() => SizeHint { lower: 0, upper: Some(95) }; ch.step(b"0\r\n\r\n").unwrap() => Step::End { trailers: &[], consumed: 5 }; ch.size_hint().exact() => Some(0); ip.size_hint() => SizeHint { lower: 0, upper: Some(100) }; ip.step(&mut b"5\r\nhe".to_vec()) => Ok(InPlaceStep::Incomplete { written: 2, consumed: 5 }); ip.size_hint() => SizeHint { lower: 3, upper: Some(98) }; ip.step(&mut b"llo\r\n0\r\n\r\n".to_vec()) => Ok(InPlaceStep::End { written: 3, trailers_start: 8, trailers_end: 8, consumed: 10 }); ip.size_hint().exact() => Some(0); nb.size_hint().exact() => Some(0); bd_cl.size_hint().exact() => Some(4); bd_cl.step(b"ab") => Ok(Step::Data { data: b"ab", consumed: 2 }); bd_cl.size_hint().exact() => Some(2); be_ch.size_hint() => SizeHint { lower: 0, upper: None }; be_ch.finish(&mut SliceSink::new(&mut out)) => Ok(5); be_ch.size_hint().exact() => Some(0));
    let wire = b"3\r\nabc\r\n0\r\nX-One: 111111\r\nX-Two: 222222\r\nX-Three: 333333\r\n\r\n";
    let (mut d, mut pos, mut steps, mut win) = (BodyDecoder::new(F::Chunked, BodyConfig::new()).unwrap(), 0usize, 0usize, 6usize);
    loop {
        match d.drain(&wire[pos..(pos + win).min(wire.len())], 64).unwrap() {
            DrainStep::Done { consumed } => {
                assert_eq!(pos + consumed, wire.len());
                break;
            }
            DrainStep::Incomplete { consumed } => {
                steps += usize::from(pos >= 11 && consumed > 0);
                (pos, win) = if consumed == 0 { (pos, win + 6) } else { (pos + consumed, 6) };
            }
            DrainStep::LimitExceeded { .. } => panic!("unexpected limit"),
        }
    }
    assert!(d.is_done() && steps >= 2, "expected incremental trailer drain progress, got {steps}");
}

#[test]
fn authoritative_keep_alive_and_resumable_trailers() {
    let cfg = BodyConfig::new();
    for_cases!(
        |hdrs: &[(&str, &[u8])], ver: u8, exp_ka: bool| {
            let mut with_cl = hdrs.to_vec(); with_cl.push(("Content-Length", b"0"));
            eq!(BodyDecoder::from_request_headers(hdrs, ver, cfg).unwrap().can_keep_alive() => exp_ka; BodyDecoder::from_response_headers(hdrs, ver, 204, M::Other, cfg).unwrap().can_keep_alive() => exp_ka; BodyDecoder::from_response_headers(hdrs, ver, 200, M::Other, cfg).unwrap().can_keep_alive() => false; BodyDecoder::from_response_headers(with_cl, ver, 200, M::Other, cfg).unwrap().can_keep_alive() => exp_ka; BodyDecoder::from_response_headers(hdrs, ver, 101, M::Other, cfg).unwrap().can_keep_alive() => false; BodyDecoder::from_response_headers(hdrs, ver, 200, M::Connect, cfg).unwrap().can_keep_alive() => false);
        };
        &[], 1, true; &[("Connection", b"close")], 1, false; &[("Connection", b"keep-alive")], 1, true; &[("Connection", b"keep-alive, close")], 1, false;
        &[("Connection", b"X-Foo"), ("Connection", b"CLOSE")], 1, false; &[], 0, false; &[("Connection", b"keep-alive")], 0, true; &[("Connection", b"Keep-Alive, X-Bar")], 0, true;
        &[("Connection", b"close")], 0, false; &[("Connection", b"keep-alive"), ("Connection", b"close")], 0, false;
    );
    let (raw_close, raw_10_ka) = (b"POST / HTTP/1.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", b"HTTP/1.0 204 No Content\r\nConnection: keep-alive\r\n\r\n");
    let ((v, _, h, _), (v10, c10, h10, _)) = (parse_raw_http_head(raw_close), parse_raw_http_head(raw_10_ka));
    let mut dk = BodyDecoder::new(F::NoBody, cfg).unwrap().with_keep_alive(false);
    eq!(BodyDecoder::from_request_span_headers(raw_close, &h, v, cfg).unwrap().can_keep_alive() => false; BodyDecoder::from_response_span_headers(raw_10_ka, &h10, v10, c10, M::Other, cfg).unwrap().can_keep_alive() => true; dk.can_keep_alive() => false);
    dk.reset_with_keep_alive(F::NoBody, true).unwrap();
    let single = [(b"X-Digest".as_slice(), b"sha256=abc".as_slice())];
    let mut rt_vec = ResumableTrailerEncoder::new(&single);
    let (mut vt, mut v_out) = (rt_vec.next_vectored().unwrap().unwrap(), Vec::new());
    eq!(dk.can_keep_alive() => true; vt.wire_len() => 27);
    while !vt.is_empty() {
        let flat = vt.slices().concat();
        v_out.extend_from_slice(&flat[..3.min(flat.len())]);
        vt.advance(3.min(flat.len()));
    }
    assert!(v_out == b"0\r\nX-Digest: sha256=abc\r\n\r\n" && rt_vec.next_vectored().unwrap().is_none() && rt_vec.is_finished());
    let trls = [(b"X-One".as_slice(), b"1111".as_slice()), (b"X-Two".as_slice(), b"222222".as_slice())];
    for sink_cap in [1usize, 4, 16, 64] {
        let (mut enc, mut wire, mut chunk_buf) = (ChunkedEncoder::new(), Vec::new(), [0u8; 32]);
        let mut cs = SliceSink::new(&mut chunk_buf);
        enc.write_chunk(b"hello", &mut cs).unwrap();
        wire.extend_from_slice(cs.as_slice());
        let (mut rt, mut scratch) = (enc.resumable_trailers(&trls).unwrap(), vec![0u8; sink_cap]);
        while !rt.is_finished() {
            let mut s = SliceSink::new(&mut scratch);
            assert!(rt.step(&mut s).unwrap() > 0);
            wire.extend_from_slice(s.as_slice());
        }
        eq!(wire.as_slice() => b"5\r\nhello\r\n0\r\nX-One: 1111\r\nX-Two: 222222\r\n\r\n".as_slice(); rt.wire_written() => 33; enc.is_finished() => true; drive_ch(&wire, BodyConfig::new(), 5).unwrap().0 => b"hello".to_vec());
    }
    assert_eq!(BodyEncoder::new(F::ContentLength(0)).resumable_trailers(&trls).err(), Some(EncodeError::InvalidFraming));
}

#[test]
fn atomic_resumable_split_trailers_inplace_and_expect100() {
    let (bad_trls, mut buf) = ([(b"X-Ok".as_slice(), b"good".as_slice()), (b"X-Bad\r\n".as_slice(), b"v".as_slice())], [0u8; 64]);
    let (mut rt1, mut rt2, mut s) = (ResumableTrailerEncoder::new(&bad_trls), ResumableTrailerEncoder::new(&bad_trls), SliceSink::new(&mut buf));
    eq!(rt1.step(&mut s) => Err(EE::InvalidTrailerName); s.as_slice().len() => 0; rt1.wire_written() => 0; rt2.next_vectored().map(|_| ()) => Err(EE::InvalidTrailerName); rt2.wire_written() => 0);
    let (trl_wire, cfg_line, cfg_tot) = (b"0\r\nX-A: 1234567890\r\nX-B: 1234567890\r\n\r\n", BodyConfig::new().with_max_trailer_line(14), BodyConfig::new().with_max_total_trailer_bytes(30));
    for win in [1usize, 3, 7, 15, usize::MAX] {
        eq!(drive_ch(trl_wire, cfg_line, win) => Err(E::MalformedTrailer); drive_ch(trl_wire, cfg_tot, win) => Err(E::MalformedTrailer));
    }
    let ip_wire = b"5\r\nhello\r\n0\r\nX-One: 1111111111\r\nX-Two: 2222222222\r\nX-Three: 3333333\r\n\r\n";
    let exp_trls = vec![(b"X-One".to_vec(), b"1111111111".to_vec()), (b"X-Two".to_vec(), b"2222222222".to_vec()), (b"X-Three".to_vec(), b"3333333".to_vec())];
    for cap in [20usize, 24, 32, 128] {
        assert_eq!(drive_ip_trl(ip_wire, BodyConfig::new(), cap), (b"hello".to_vec(), ip_wire.len(), exp_trls.clone()));
    }
    let (cfg, raw100) = (BodyConfig::new(), b"POST / HTTP/1.1\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n");
    let mut d = BodyDecoder::from_request_headers([("Content-Length", b"5".as_slice()), ("Expect", b"100-Continue")], 1, cfg).unwrap();
    assert!(d.expects_100_continue() && d.needs_100_continue());
    d.mark_100_continue_sent();
    let mut d2 = BodyDecoder::from_request_headers([("Content-Length", b"5".as_slice()), ("Expect", b"100-continue")], 1, cfg).unwrap();
    eq!(d.expects_100_continue() => true; d.needs_100_continue() => false; d2.step(b"he") => Ok(Step::Data { data: b"he", consumed: 2 }); d2.expects_100_continue() => true; d2.needs_100_continue() => false);
    d2.reset(F::ContentLength(5)).unwrap();
    let (v, _, h, _) = parse_raw_http_head(raw100);
    let (d3, d4) = (BodyDecoder::from_request_span_headers(raw100, &h, v, cfg).unwrap(), BodyDecoder::from_request_headers([("Content-Length", b"5".as_slice()), ("Expect", b"100-continue")], 0, cfg).unwrap());
    assert!(!d2.expects_100_continue() && !d2.needs_100_continue() && d3.expects_100_continue() && d3.needs_100_continue() && !d4.expects_100_continue() && !d4.needs_100_continue());
}

#[cfg(feature = "std")]
mod body_reader_trailers_drain {

    use std::io::{self, Cursor, ErrorKind, Read};

    use marbhttp_body::{BodyConfig, BodyDecoder, BodyError, BodyReader, Framing, Step};
    struct DripReader<'a> {
        data: &'a [u8],
        pos: usize,
        step: usize,
    }
    impl<'a> DripReader<'a> {
        fn new(data: &'a [u8], step: usize) -> Self {
            Self { data, pos: 0, step }
        }
    }
    impl Read for DripReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            let n = (self.data.len() - self.pos).min(self.step).min(buf.len());
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }
    fn collect_remaining<R: Read, P: marbhttp_body::BodyPolicy, const BUF: usize>(reader: BodyReader<R, P, BUF>) -> Vec<u8> {
        let mut rem = reader.buffered().to_vec();
        let (mut inner, _) = reader.into_inner();
        inner.read_to_end(&mut rem).unwrap();
        rem
    }
    struct FlakyIntrReader<'a> {
        data: &'a [u8],
        pos: usize,
        intr_every: usize,
        calls: usize,
    }
    impl<'a> FlakyIntrReader<'a> {
        fn new(data: &'a [u8], intr_every: usize) -> Self {
            Self { data, pos: 0, intr_every, calls: 0 }
        }
    }
    impl Read for FlakyIntrReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.intr_every > 0 && self.calls % self.intr_every == 1 {
                return Err(io::Error::new(ErrorKind::Interrupted, "simulated EINTR"));
            } else if self.pos >= self.data.len() {
                return Ok(0);
            }
            let n = (self.data.len() - self.pos).min(buf.len());
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    #[test]
    fn body_reader_preserves_trailers_and_take_trailers() {
        let wire = b"5\r\nhello\r\n0\r\nX-Digest: sha256=abc\r\nServer-Timing: db;dur=5\r\n\r\nGET /next HTTP/1.1\r\n";
        let mut reader: BodyReader<_> = BodyReader::new(DripReader::new(wire, 7), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
        let mut body = Vec::new();
        reader.read_to_end(&mut body).unwrap();
        assert_eq!(body, b"hello");
        assert_eq!(reader.trailers(), &[(b"X-Digest".to_vec(), b"sha256=abc".to_vec()), (b"Server-Timing".to_vec(), b"db;dur=5".to_vec())]);
        let taken = reader.take_trailers();
        assert!(taken.len() == 2 && reader.trailers().is_empty());
        assert_eq!(collect_remaining(reader), b"GET /next HTTP/1.1\r\n");
    }

    #[test]
    fn body_reader_spills_valid_8kib_trailer_line_and_16kib_block_with_default_4k_buf() {
        let (val1, val2) = (vec![b'a'; 8185], vec![b'b'; 8180]);
        let wire = [b"3\r\nabc\r\n0\r\nX-Big: ".as_slice(), &val1, b"\r\nX-Two: ", &val2, b"\r\n\r\nNEXT"].concat();
        let mut reader: BodyReader<_> = BodyReader::new(Cursor::new(wire), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
        let mut body = Vec::new();
        reader.read_to_end(&mut body).unwrap();
        assert_eq!((body.as_slice(), reader.trailers().len()), (b"abc".as_slice(), 2));
        assert_eq!((&reader.trailers()[0], &reader.trailers()[1]), (&(b"X-Big".to_vec(), val1), &(b"X-Two".to_vec(), val2)));
        assert_eq!(collect_remaining(reader), b"NEXT");
    }

    #[test]
    fn body_reader_rejects_trailer_line_over_policy_limit() {
        let wire = [b"0\r\nX-Big: ".as_slice(), &vec![b'z'; 8186], b"\r\n\r\n"].concat();
        let mut reader: BodyReader<_> = BodyReader::new(Cursor::new(wire), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
        let mut body = Vec::new();
        assert_eq!(reader.read_to_end(&mut body).unwrap_err().kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn body_reader_with_prefill_le_and_gt_buf_preserves_order() {
        let mut r1 = BodyReader::<_, BodyConfig, 16>::with_prefill(Cursor::new(b"worldPIPELINED".as_slice()), BodyDecoder::new(Framing::ContentLength(10), BodyConfig::new()).unwrap(), b"hello");
        let mut o1 = Vec::new();
        r1.read_to_end(&mut o1).unwrap();
        assert!(o1 == b"helloworld" && r1.buffered().is_empty() && collect_remaining(r1) == b"PIPELINED");
        let mut r2 = BodyReader::<_, BodyConfig, 8>::with_prefill(Cursor::new(b"HTTP/1.1\r\n".as_slice()), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap(), b"5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\nGET /2 ");
        let mut o2 = Vec::new();
        r2.read_to_end(&mut o2).unwrap();
        assert_eq!((o2.as_slice(), r2.buffered()), (b"helloworld".as_slice(), b"GET /2 ".as_slice()));
        let mut r3 = BodyReader::<_, BodyConfig, 8>::with_prefill(Cursor::new(b"abcdef\r\n0\r\n\r\nTAIL".as_slice()), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap(), b"10\r\n0123456789");
        let mut o3 = Vec::new();
        r3.read_to_end(&mut o3).unwrap();
        assert_eq!((o3.as_slice(), collect_remaining(r3).as_slice()), (b"0123456789abcdef".as_slice(), b"TAIL".as_slice()));
    }

    #[test]
    fn body_reader_drain_keep_alive_pipelined_and_edge_cases() {
        let wire = b"5\r\nhello\r\n5\r\nworld\r\n0\r\nX-T: 1\r\n\r\nGET /keepalive HTTP/1.1\r\n";
        let mut reader: BodyReader<_> = BodyReader::new(DripReader::new(wire, 9), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
        let mut first = [0u8; 3];
        assert_eq!((reader.read(&mut first).unwrap(), &first), (3, b"hel"));
        assert!(reader.drain(128).unwrap() && reader.decoder().can_keep_alive() && collect_remaining(reader) == b"GET /keepalive HTTP/1.1\r\n");
        let mut r_b: BodyReader<_> = BodyReader::new(Cursor::new(vec![b'x'; 100]), BodyDecoder::new(Framing::ContentLength(100), BodyConfig::new()).unwrap());
        assert!(!r_b.drain(16).unwrap() && !r_b.decoder().is_done());
        let mut r_c: BodyReader<_> = BodyReader::new(Cursor::new(b"abc".as_slice()), BodyDecoder::new(Framing::CloseDelimited, BodyConfig::new()).unwrap());
        assert!(!r_c.drain(64).unwrap());
        let mut r_e: BodyReader<_> = BodyReader::new(Cursor::new(b"ZZZ\r\n".as_slice()), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
        assert_eq!(r_e.read(&mut [0u8; 8]).unwrap_err().kind(), ErrorKind::InvalidData);
        assert!(!r_e.drain(64).unwrap());
    }

    #[test]
    fn body_reader_slice_window_and_direct_read_bypass_boundaries() {
        let mut payload = Vec::new();
        for i in 0..64u8 {
            payload.extend_from_slice(&[i; 64]);
        }
        let mut wire = payload.clone();
        wire.extend_from_slice(b"GET /next HTTP/1.1\r\n");
        let mut reader = BodyReader::<_, BodyConfig, 64>::new(FlakyIntrReader::new(&wire, 2), BodyDecoder::new(Framing::ContentLength(payload.len() as u64), BodyConfig::new()).unwrap());
        let (mut out, mut got) = (vec![0u8; 128], Vec::new());
        loop {
            let n = reader.read(&mut out).unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&out[..n]);
        }
        assert!(got == payload && reader.buffered().is_empty() && collect_remaining(reader) == b"GET /next HTTP/1.1\r\n");

        let mut rt = BodyReader::<_, BodyConfig, 64>::new(Cursor::new(b"helloPIPELINED".as_slice()), BodyDecoder::new(Framing::ContentLength(5), BodyConfig::new()).unwrap());
        let mut sm = [0u8; 8];
        assert_eq!(rt.read(&mut sm).unwrap(), 5);
        assert_eq!(&sm[..5], b"hello");
        assert_eq!(rt.read(&mut sm).unwrap(), 0);
        assert!(rt.buffered().is_empty() && collect_remaining(rt) == b"PIPELINED");

        let mut re = BodyReader::<_, BodyConfig, 16>::new(Cursor::new(b"short".as_slice()), BodyDecoder::new(Framing::ContentLength(32), BodyConfig::new()).unwrap());
        let mut big = [0u8; 32];
        assert_eq!((re.read(&mut big).unwrap(), re.read(&mut big).unwrap_err().kind()), (5, ErrorKind::InvalidData));

        let mut rc = BodyReader::<_, BodyConfig, 16>::with_prefill(Cursor::new(b"0123456789abcdef\r\n0\r\n\r\nNEXT".as_slice()), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap(), b"10\r\n");
        let mut bc = [0u8; 32];
        assert_eq!(rc.read(&mut bc).unwrap(), 16);
        assert_eq!(&bc[..16], b"0123456789abcdef");
        assert_eq!(rc.read(&mut bc).unwrap(), 0);
        assert_eq!(collect_remaining(rc), b"NEXT");

        let mut rw = BodyReader::<_, BodyConfig, 8>::with_prefill(Cursor::new(b"".as_slice()), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap(), b"10\r\n0123456789abcdef\r\n0\r\n\r\nPIPE");
        let (mut tiny, mut dec_out) = ([0u8; 3], Vec::new());
        loop {
            let n = rw.read(&mut tiny).unwrap();
            if n == 0 {
                break;
            }
            dec_out.extend_from_slice(&tiny[..n]);
        }
        assert_eq!((dec_out.as_slice(), rw.buffered()), (b"0123456789abcdef".as_slice(), b"PIPE".as_slice()));

        let mut rm = BodyReader::<_, BodyConfig, 8>::with_prefill(Cursor::new(b"".as_slice()), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap(), b"10\r\n0123456789abcdef\r\n0\r\n\r\n");
        assert_eq!((rm.read(&mut tiny).unwrap(), &tiny), (3, b"012"));
        assert!(rm.drain(64).unwrap() && rm.buffered().is_empty());
    }

    #[test]
    fn body_reader_close_delimited_max_body_exact_and_overflow() {
        let cfg = BodyConfig::new().with_max_body(10);
        let mut r_ok = BodyReader::<_, BodyConfig, 4>::new(Cursor::new(b"0123456789".as_slice()), BodyDecoder::new(Framing::CloseDelimited, cfg).unwrap());
        let mut out = Vec::new();
        r_ok.read_to_end(&mut out).unwrap();
        assert!(out == b"0123456789" && r_ok.decoder().is_done());
        let mut r_ov = BodyReader::<_, BodyConfig, 4>::new(Cursor::new(b"0123456789X".as_slice()), BodyDecoder::new(Framing::CloseDelimited, cfg).unwrap());
        let mut buf = [0u8; 16];
        assert_eq!((r_ov.read(&mut buf).unwrap(), &buf[..10]), (10, b"0123456789".as_slice()));
        assert!(r_ov.read(&mut buf).unwrap_err().kind() == ErrorKind::InvalidData && r_ov.decoder().is_errored());
    }

    #[test]
    fn body_decoder_step_variable_chunks_partial_trailers_overhead_and_latching() {
        let (mut wire, mut expected) = (Vec::new(), Vec::new());
        for (idx, &sz) in [64usize, 128, 73, 256, 19, 512, 100, 333].iter().enumerate() {
            let chunk = vec![b'a' + (idx as u8 % 26); sz];
            wire.extend_from_slice(format!("{sz:x}\r\n").as_bytes());
            wire.extend_from_slice(&chunk);
            wire.extend_from_slice(b"\r\n");
            expected.extend_from_slice(&chunk);
        }
        wire.extend_from_slice(b"0\r\nX-Check: ok\r\n\r\n");
        for split in [wire.len(), 37, 113, 256] {
            let (mut dec, mut pos, mut out, mut trailers) = (BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap(), 0, Vec::new(), Vec::new());
            while !dec.is_done() {
                let end = (pos + split).min(wire.len());
                match dec.step(&wire[pos..end]).unwrap() {
                    Step::Data { data, consumed } => {
                        out.extend_from_slice(data);
                        pos += consumed;
                    }
                    Step::End { trailers: t, consumed } => {
                        trailers.extend_from_slice(t);
                        pos += consumed;
                    }
                    Step::Incomplete { consumed } => {
                        pos += consumed;
                        assert!(end < wire.len(), "unexpected Incomplete at end of buffer");
                    }
                }
            }
            assert_eq!((out.as_slice(), trailers.as_slice(), pos), (expected.as_slice(), b"X-Check: ok\r\n".as_slice(), wire.len()));
        }
        let mut dec_err = BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap();
        assert_eq!((dec_err.step(b"GG\r\n"), dec_err.step(b"5\r\nhello\r\n0\r\n\r\n"), dec_err.is_errored()), (Err(BodyError::MalformedChunkSize), Err(BodyError::MalformedChunkSize), true));
    }
}

mod chunked_expect_vectored_and_io_ergonomics {
    use marbhttp_body::{BodyConfig, BodyDecoder, BodyEncoder, BodyError, Framing, RequestMethod, Step};
    use marbhttp_header_secure::{SecureMetadata, SecureOutcome, SecureResponseOutcome, Span};

    #[test]
    fn expect_417_and_keep_alive_reset_ergonomics() {
        let cfg = BodyConfig::new();
        for bad_expect in [b"".as_slice(), b"   ", b"200-ok", b"100-continue, unknown", b"100-continue; foo=bar"] {
            assert_eq!(BodyDecoder::from_request_headers([(b"Content-Length".as_slice(), b"5".as_slice()), (b"Expect", bad_expect)], 1, cfg).unwrap_err(), BodyError::ExpectationFailed);
        }
        let mut dec = BodyDecoder::from_request_headers([(b"Content-Length".as_slice(), b"5".as_slice()), (b"Expect", b"100-Continue")], 1, cfg).unwrap();
        assert!(dec.expects_100_continue() && dec.needs_100_continue() && dec.step(b"hello") == Ok(Step::Data { data: b"hello", consumed: 5 }) && dec.is_done());
        assert!(!BodyDecoder::from_request_headers([(b"Content-Length".as_slice(), b"2".as_slice()), (b"Expect", b"100-continue")], 0, cfg).unwrap().expects_100_continue());
        dec.reset_with_keep_alive_and_expect(Framing::ContentLength(3), true, false).unwrap();
        assert!(!dec.expects_100_continue() && !dec.can_keep_alive() && dec.step(b"abc") == Ok(Step::Data { data: b"abc", consumed: 3 }) && dec.is_done() && dec.can_keep_alive());
        dec.reset_from_request_headers([(b"Content-Length".as_slice(), b"2".as_slice()), (b"Expect", b"100-continue")], 1).unwrap();
        assert!(dec.expects_100_continue() && dec.step(b"hi") == Ok(Step::Data { data: b"hi", consumed: 2 }));
        assert_eq!(dec.reset_from_request_headers([(b"Expect".as_slice(), b"bogus".as_slice())], 1), Err(BodyError::ExpectationFailed));
        assert!(dec.is_errored() && dec.step(b"x") == Err(BodyError::ExpectationFailed));
        dec.reset_from_response_headers([(b"Content-Length".as_slice(), b"4".as_slice())], 1, 200, RequestMethod::Other).unwrap();
        assert!(!dec.expects_100_continue() && !dec.is_errored() && dec.step(b"done") == Ok(Step::Data { data: b"done", consumed: 4 }) && dec.is_done());
        let mut req_out = SecureOutcome::_from_meta(0, Span::default(), Span::default(), 1, 0, SecureMetadata::_new(Some(3), false, None, None, false, Default::default()));
        req_out.expect_100_continue = true;
        dec.reset_from_secure_outcome(&req_out).unwrap();
        assert!(dec.expects_100_continue() && dec.step(b"xyz") == Ok(Step::Data { data: b"xyz", consumed: 3 }));
        let resp_out = SecureResponseOutcome::_from_meta(0, 1, 200, Span::default(), 0, SecureMetadata::_new(Some(2), false, None, None, false, Default::default()));
        dec.reset_from_secure_response_outcome(&resp_out, RequestMethod::Other).unwrap();
        assert!(!dec.expects_100_continue() && dec.step(b"ok") == Ok(Step::Data { data: b"ok", consumed: 2 }));
    }

    #[test]
    fn vectored_chunk_write_into_edges() {
        let mut enc = BodyEncoder::new(Framing::Chunked);
        let mut chunk = enc.frame_chunk(b"hello").unwrap();
        let (mut small, mut exact, mut rem, mut fin_buf) = ([0u8; 9], [0u8; 10], [0u8; 16], [0u8; 32]);
        assert_eq!((chunk.wire_len(), chunk.write_into(&mut small), chunk.wire_len()), (10, None, 10));
        assert_eq!((chunk.write_into(&mut exact), exact.as_slice()), (Some(10), b"5\r\nhello\r\n".as_slice()));
        chunk.advance(4);
        assert_eq!((chunk.write_into(&mut rem), &rem[..6]), (Some(6), b"ello\r\n".as_slice()));
        let n = enc.frame_final_chunk(b"end").unwrap().write_into(&mut fin_buf).unwrap();
        assert_eq!(&fin_buf[..n], b"3\r\nend\r\n0\r\n\r\n");
    }

    #[cfg(feature = "std")]
    mod std_io_tests {
        use marbhttp_body::{BodyConfig, BodyDecoder, BodyEncoder, BodyReader, BodyWriter, Framing};
        use std::io::{self, Cursor, ErrorKind, Read, Write};

        struct ShortWriter {
            out: Vec<u8>,
            max_write: usize,
        }
        impl Write for ShortWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                let n = buf.len().min(self.max_write);
                self.out.extend_from_slice(&buf[..n]);
                Ok(n)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        #[test]
        fn body_reader_chunked_cl_close_delimited_pipelining_and_tiny_reads() {
            let wire = b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trl: 1\r\n\r\nGET /next HTTP/1.1\r\n";
            let mut reader = BodyReader::<_, _, 64>::new(Cursor::new(&wire[..]), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
            let (mut out, mut small) = (Vec::new(), [0u8; 2]);
            loop {
                let n = reader.read(&mut small).unwrap();
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&small[..n]);
            }
            assert!(out == b"hello world" && reader.decoder().is_done() && reader.buffered() == b"GET /next HTTP/1.1\r\n");
            let mut r_cl = BodyReader::<_, _, 32>::new(Cursor::new(b"short".as_slice()), BodyDecoder::new(Framing::ContentLength(10), BodyConfig::new()).unwrap());
            let mut tmp = Vec::new();
            assert_eq!((r_cl.read_to_end(&mut tmp).unwrap_err().kind(), tmp.as_slice()), (ErrorKind::InvalidData, b"short".as_slice()));
            let mut r_cd = BodyReader::<_, _, 16>::new(Cursor::new(b"until-eof".as_slice()), BodyDecoder::new(Framing::CloseDelimited, BodyConfig::new()).unwrap());
            let mut cd_out = Vec::new();
            r_cd.read_to_end(&mut cd_out).unwrap();
            assert_eq!(cd_out, b"until-eof");
        }
        #[test]
        fn body_writer_chunked_cl_short_writes_and_trailers() {
            let mut w = BodyWriter::new(ShortWriter { out: Vec::new(), max_write: 3 }, BodyEncoder::new(Framing::Chunked));
            w.write_all(b"hello").unwrap();
            w.write_all(b" world").unwrap();
            w.flush().unwrap();
            assert_eq!(w.finish_with_trailers([(b"X-Digest".as_slice(), b"ok".as_slice())]).unwrap().out, b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Digest: ok\r\n\r\n");
            let mut w_cl = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::ContentLength(5)));
            w_cl.write_all(b"abc").unwrap();
            assert_eq!(w_cl.write(b"def").unwrap_err().kind(), ErrorKind::InvalidInput);
            let mut w_cl2 = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::ContentLength(5)));
            w_cl2.write_all(b"abc").unwrap();
            assert_eq!(w_cl2.finish().unwrap_err().kind(), ErrorKind::InvalidInput);
            let mut w_ok = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::ContentLength(5)));
            w_ok.write_all(b"hello").unwrap();
            assert_eq!(w_ok.finish().unwrap(), b"hello");
        }
    }
}

mod chunked_trailer_drain_and_io_guards {
    use marbhttp_body::{decode_chunked_in_place, decode_chunked_with, decode_chunked_with_trailers, BodyConfig, BodyDecoder, BodyError, DrainStep, Framing, InPlaceChunkedDecoder, TrailerIter};
    #[test]
    fn truncated_malformed_trailers_rejected_across_decoders() {
        let cfg = BodyConfig::new();
        for bad in [&b"0\r\nfoo\r"[..], b"0\r\n:bar\r", b"0\r\nfoo\n"] {
            assert_eq!(
                (decode_chunked_with(bad, &cfg, |_| {}), decode_chunked_with_trailers(bad, &cfg, |_| {}), decode_chunked_in_place(&mut bad.to_vec(), &cfg)),
                (Err(BodyError::MalformedTrailer), Err(BodyError::MalformedTrailer), Err(BodyError::MalformedTrailer))
            );
            for split in [1usize, 3, bad.len()] {
                assert_eq!(crate::common::drive_ch(bad, cfg, split), Err(BodyError::MalformedTrailer));
            }
            assert_eq!(InPlaceChunkedDecoder::new(cfg).step(&mut bad.to_vec()), Err(BodyError::MalformedTrailer));
        }
        assert_eq!((decode_chunked_with(b"0\r\n:bar", &cfg, |_| {}), decode_chunked_with(b"0\r\nfoo", &cfg, |_| {})), (Err(BodyError::Incomplete), Err(BodyError::Incomplete)));
    }

    #[test]
    fn varied_size_chunked_and_cl_drain_o1_semantics() {
        let (cfg, mut wire, mut expected, mut out) = (BodyConfig::new(), Vec::new(), Vec::new(), Vec::new());
        for sz in [1usize, 13, 255, 7, 1024, 33, 512, 3, 4096, 17] {
            let chunk = vec![(sz as u8).wrapping_mul(31); sz];
            wire.extend_from_slice(format!("{sz:x}\r\n").as_bytes());
            wire.extend_from_slice(&chunk);
            expected.extend_from_slice(&chunk);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\n\r\n");
        assert_eq!((decode_chunked_with(&wire, &cfg, |d| out.extend_from_slice(d)), out.as_slice()), (Ok(wire.len()), expected.as_slice()));
        for split in [17usize, 64, 1024, wire.len()] {
            assert_eq!(crate::common::drive_uni(&mut BodyDecoder::new(Framing::Chunked, cfg).unwrap(), &wire, split, false).unwrap().0, expected);
        }
        let mut cl = BodyDecoder::new(Framing::ContentLength(10), cfg).unwrap();
        assert_eq!((cl.drain(b"0123456789EXTRA", 6), cl.size_hint().exact()), (Ok(DrainStep::LimitExceeded { consumed: 6 }), Some(4)));
        assert_eq!((cl.drain(b"67", 10), cl.drain(b"89NEXT", 10), cl.is_done()), (Ok(DrainStep::Incomplete { consumed: 2 }), Ok(DrainStep::Done { consumed: 2 }), true));
    }

    #[test]
    fn htab_trailer_values_accepted_by_trailer_iter() {
        let raw = format!("X-Tab: a\t{}\tb\r\n", "x".repeat(64));
        let trls: Vec<_> = TrailerIter::new(raw.as_bytes(), BodyConfig::new())
            .map(|t| {
                let t = t.unwrap();
                (t.name.to_vec(), t.value.to_vec())
            })
            .collect();
        assert!(trls.len() == 1 && trls[0].0 == b"X-Tab" && trls[0].1.contains(&b'\t'));
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn collect_body_bounded_cl_chunked_and_close() {
        use marbhttp_body::collect_body_bounded;
        let cfg = BodyConfig::new().with_max_body(16);
        let (c, n) = collect_body_bounded(Framing::Chunked, b"5\r\nhello\r\n0\r\nX-A: 1\r\n\r\nNEXT", cfg).unwrap();
        assert_eq!((c.body.as_slice(), n, c.trailers.as_slice()), (b"hello".as_slice(), 23, &[(b"X-A".to_vec(), b"1".to_vec())][..]));
        let (c2, n2) = collect_body_bounded(Framing::CloseDelimited, b"eof-body", cfg).unwrap();
        assert_eq!((c2.body.as_slice(), n2), (b"eof-body".as_slice(), 8));
        assert_eq!(collect_body_bounded(Framing::ContentLength(20), b"12345678901234567890", cfg), Err(BodyError::BodyTooLarge));
    }

    #[cfg(feature = "std")]
    #[test]
    fn body_reader_bufread_and_keep_alive_into_parts() {
        use marbhttp_body::{BodyEncoder, BodyReader, BodyWriter};
        use std::io::{BufRead, Cursor, Write};
        let wire = b"6\r\nline1\n\r\n6\r\nline2\n\r\n0\r\nX-T: ok\r\n\r\nGET /next HTTP/1.1\r\n";
        let mut r = BodyReader::<_, _, 4096>::new(Cursor::new(&wire[..]), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
        let (mut l1, mut l2, mut eof) = (String::new(), String::new(), String::new());
        assert_eq!((r.read_line(&mut l1).unwrap(), r.read_line(&mut l2).unwrap(), l1.as_str(), l2.as_str(), r.read_line(&mut eof).unwrap()), (6, 6, "line1\n", "line2\n", 0));
        assert_eq!((r.trailers(), r.remaining_wire()), (&[(b"X-T".to_vec(), b"ok".to_vec())][..], b"GET /next HTTP/1.1\r\n".as_slice()));
        let (_inner, dec, rem, trls) = r.into_parts();
        assert!(dec.is_done() && rem == b"GET /next HTTP/1.1\r\n" && trls == vec![(b"X-T".to_vec(), b"ok".to_vec())]);
        let mut w = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::Chunked));
        w.write_all(b"hi").unwrap();
        assert!(w.encoder_mut().total_payload() == 2 && !w.get_ref().is_empty() && w.get_mut().len() == 7 && w.finish().unwrap() == b"2\r\nhi\r\n0\r\n\r\n");
        let mut r_mut = BodyReader::<_, _, 32>::new(Cursor::new(b"hello".as_slice()), BodyDecoder::new(Framing::ContentLength(5), BodyConfig::new()).unwrap());
        assert_eq!((r_mut.get_mut().position(), r_mut.decoder_mut().framing()), (0, Framing::ContentLength(5)));
    }
}

mod chunked_long_hex_overhead_and_short_trailer_guards {
    use marbhttp_body::{
        decode_chunked_in_place, decode_chunked_with, decode_chunked_with_trailer_cb_policy, decode_cl_with_policy, encode_chunk_end, BodyConfig, BodyDecoder, BodyEncoder, BodyError, ChunkedDecoder, ChunkedEncoder,
        EncodeError, EncodePolicy, Framing, RequestMethod, SliceSink, Step, Trailer, TrailerIter, VectoredChunk,
    };
    #[test]
    fn chunked_long_hex_varied_sizes_and_split_reads() {
        let (big, mut wire) = (vec![b'x'; 0x10005], Vec::new());
        wire.extend_from_slice(b"10005;ext=1\r\n");
        wire.extend_from_slice(&big);
        wire.extend_from_slice(b"\r\n0000000000000005\r\nhello\r\n");
        let mut expected = big.clone();
        expected.extend_from_slice(b"hello");
        for (i, &sz) in [1usize, 3, 7, 13, 29, 64, 17, 513, 9, 4097, 2].iter().enumerate() {
            let chunk: Vec<u8> = (0..sz).map(|j| b'a' + ((i + j) % 26) as u8).collect();
            wire.extend_from_slice(format!("{sz:x}{}\r\n", if i % 3 == 0 { ";k=v" } else { "" }).as_bytes());
            wire.extend_from_slice(&chunk);
            wire.extend_from_slice(b"\r\n");
            expected.extend_from_slice(&chunk);
        }
        wire.extend_from_slice(b"0\r\n\r\n");
        let (cfg, mut eager) = (BodyConfig::new().with_max_body(1 << 20), Vec::new());
        assert_eq!((decode_chunked_with(&wire, &cfg, |d| eager.extend_from_slice(d)).unwrap(), eager.as_slice()), (wire.len(), expected.as_slice()));
        let steps: &[usize] = if cfg!(debug_assertions) { &[64, 1024, 4096, wire.len()] } else { &[1, 7, 64, 1024, 4096, wire.len()] };
        for &step_sz in steps {
            let (mut dec, mut bdec) = (ChunkedDecoder::new(cfg), BodyDecoder::new(Framing::Chunked, cfg).unwrap());
            let out = crate::common::check_split(&mut dec, &wire, step_sz, ChunkedDecoder::step, ChunkedDecoder::wire_read, ChunkedDecoder::is_done);
            assert_eq!((dec.finish_eof(), out.as_slice()), (Ok(()), expected.as_slice()), "ChunkedDecoder mismatch at step_sz={step_sz}");
            let bout = crate::common::check_split(&mut bdec, &wire, step_sz, BodyDecoder::step, BodyDecoder::wire_read, BodyDecoder::is_done);
            assert_eq!((bdec.finish_eof(), bout.as_slice()), (Ok(()), expected.as_slice()), "BodyDecoder mismatch at step_sz={step_sz}");
        }
        assert_eq!((decode_chunked_with(b"10000000000000000\r\n", &cfg, |_| {}), decode_chunked_with(b"ffffffffffffffff\r\n", &cfg, |_| {})), (Err(BodyError::ChunkSizeOverflow), Err(BodyError::BodyTooLarge)));
    }

    #[test]
    fn chunked_pull_enforces_overhead_limit_on_extensions() {
        let cfg = BodyConfig::new().with_max_extension(2048).with_max_total_ext_bytes(200_000).with_max_body(1 << 20);
        let wire = [format!("1;a={}\r\nx\r\n", "b".repeat(1000)).repeat(120).into_bytes(), b"0\r\n\r\n".to_vec()].concat();
        assert_eq!(crate::common::drive_ch(&wire, cfg, wire.len()), Err(BodyError::OverheadTooLarge));
        let mut bdec = BodyDecoder::new(Framing::Chunked, cfg).unwrap();
        assert_eq!(crate::common::drive_uni(&mut bdec, &wire, wire.len(), false), Err(BodyError::OverheadTooLarge));
        assert!(bdec.is_errored());
    }

    #[test]
    fn short_trailer_lines_under_32_bytes_and_ctl_validation() {
        let (short_trls, cfg) = (b"a: 1\r\nx-b: 2\r\nx-16-byte-hdr: val\r\nx-32-byte-trailer-header-name: ok-value\r\n", BodyConfig::new());
        let items: Vec<_> = TrailerIter::new(short_trls, cfg)
            .map(|r| {
                let t = r.unwrap();
                (t.name, t.value)
            })
            .collect();
        assert_eq!(items, vec![(b"a".as_slice(), b"1".as_slice()), (b"x-b", b"2"), (b"x-16-byte-hdr", b"val"), (b"x-32-byte-trailer-header-name", b"ok-value")]);
        let chunked = [b"4\r\ndata\r\n0\r\n".as_slice(), short_trls, b"\r\n"].concat();
        let (mut trls, mut dec, mut pos) = (Vec::new(), ChunkedDecoder::new(cfg), 0);
        loop {
            match dec.step_with_trailers(&chunked[pos..], |t| trls.push((t.name.to_vec(), t.value.to_vec()))).unwrap() {
                Step::Data { consumed, .. } | Step::Incomplete { consumed } => pos += consumed,
                Step::End { consumed, .. } => {
                    pos += consumed;
                    break;
                }
            }
        }
        assert_eq!((pos, trls.len()), (chunked.len(), 4));
        assert!(TrailerIter::new(b": 1\r\n", cfg).any(|r| r == Err(BodyError::MalformedTrailer)) && TrailerIter::new(b"no-colon\r\n", cfg).any(|r| r == Err(BodyError::MalformedTrailer)));
    }

    #[test]
    fn core_framing_encoding_and_policy_api_coverage() {
        let (mut end_buf, mut tiny_end) = ([0u8; 8], [0u8; 4]);
        let mut end_sink = SliceSink::new(&mut end_buf);
        assert_eq!((encode_chunk_end(&mut end_sink), end_sink.as_slice(), encode_chunk_end(&mut SliceSink::new(&mut tiny_end))), (Ok(5), b"0\r\n\r\n".as_slice(), Err(EncodeError::SinkOverflow)));
        let (mut vf, mut full_vf) = (VectoredChunk::new_final(b"hello"), [0u8; 15]);
        assert!(vf.is_final() && vf.wire_len() == 15 && vf.write_into(&mut full_vf) == Some(15) && &full_vf == b"5\r\nhello\r\n0\r\n\r\n");
        vf.advance(5);
        assert_eq!(vf.wire_len(), 10);
        vf.advance(10);
        assert!(vf.is_empty());
        let trailers = [(b"X-T".as_slice(), b"val".as_slice())];
        let (mut vt, mut collected, mut part_buf) = (marbhttp_body::ResumableTrailerEncoder::new(&trailers).next_vectored().unwrap().unwrap(), Vec::new(), [0u8; 4]);
        while !vt.is_empty() {
            let mut ps = SliceSink::new(&mut part_buf);
            assert!(vt.write_partial(&mut ps) > 0);
            collected.extend_from_slice(ps.as_slice());
        }
        assert_eq!(collected, b"0\r\nX-T: val\r\n\r\n");
        let mut ip_buf = *b"3\r\nabc\r\n0\r\nX-R: 1\r\n\r\n";
        let ip = decode_chunked_in_place(&mut ip_buf, &BodyConfig::new()).unwrap();
        assert_eq!(&ip_buf[ip.trailers_range()], b"X-R: 1\r\n");
        let d100 = BodyDecoder::new(Framing::ContentLength(4), BodyConfig::new()).unwrap().with_expect_100_continue(true);
        assert!(d100.expects_100_continue() && d100.needs_100_continue());
        let d_no100 = d100.with_expect_100_continue(false);
        assert!(!d_no100.expects_100_continue() && !d_no100.needs_100_continue());
        #[derive(Clone, Copy)]
        struct DenyAllPolicy(bool);
        impl EncodePolicy for DenyAllPolicy {
            fn check_trailer(&self, _: usize, _: usize, _: &[u8], _: &[u8], _: bool) -> Result<(), EncodeError> {
                if self.0 {
                    Err(EncodeError::ForbiddenTrailer)
                } else {
                    Ok(())
                }
            }
        }
        let mut ebuf = [0u8; 64];
        let mut enc_resp = BodyEncoder::for_response_with_policy(1, 200, RequestMethod::Other, None, DenyAllPolicy(true)).unwrap();
        assert_eq!((enc_resp.framing(), enc_resp.finish_with_trailers([(b"X-A".as_slice(), b"1".as_slice())], &mut SliceSink::new(&mut ebuf))), (Framing::Chunked, Err(EncodeError::ForbiddenTrailer)));
        let mut enc_req = BodyEncoder::for_request_with_policy(1, None, true, DenyAllPolicy(false)).unwrap();
        assert_eq!((enc_req.framing(), enc_req.finish_with_trailers([(b"X-A".as_slice(), b"1".as_slice())], &mut SliceSink::new(&mut ebuf))), (Framing::Chunked, Ok(13)));
        let mut ce = ChunkedEncoder::with_policy(DenyAllPolicy(true));
        assert_eq!(ce.finish_with_trailers([(b"X-A".as_slice(), b"1".as_slice())], &mut SliceSink::new(&mut ebuf)), Err(EncodeError::ForbiddenTrailer));
        assert_eq!(ce.set_policy(DenyAllPolicy(false)).finish_with_trailers([(b"X-A".as_slice(), b"1".as_slice())], &mut SliceSink::new(&mut ebuf)), Ok(13));
        let cfg = BodyConfig::new().with_max_body(16);
        assert_eq!(
            (decode_cl_with_policy(b"hello!", 5, &cfg), decode_cl_with_policy(b"hi", 5, &cfg), decode_cl_with_policy(b"x", 17, &cfg)),
            (Ok(b"hello".as_slice()), Err(BodyError::Incomplete), Err(BodyError::BodyTooLarge))
        );
        let (mut body_out, mut trl_out, w) = (Vec::new(), Vec::new(), b"2\r\nhi\r\n0\r\nX-P: ok\r\n\r\n");
        assert_eq!(decode_chunked_with_trailer_cb_policy(w, &cfg, |d| body_out.extend_from_slice(d), |t: Trailer<'_>| trl_out.push((t.name.to_vec(), t.value.to_vec()))), Ok(w.len()));
        assert_eq!((body_out.as_slice(), trl_out.as_slice()), (b"hi".as_slice(), [(b"X-P".to_vec(), b"ok".to_vec())].as_slice()));
    }
}

#[path = "common/hash.rs"]
mod hash_util;

mod chunked_trailer_and_hash_guards {
    use super::hash_util::assert_hash_eq;
    use marbhttp_body::{decode_chunked_with_trailers, BodyConfig, BodyError, DecodedChunked, DrainStep, EncodeError, InPlaceDecoded, InPlaceStep, SizeHint, Step, Trailer, TrailerIter};
    #[test]
    fn avx2_trailer_straddle_boundaries_16_to_68_bytes() {
        let cfg = BodyConfig::new();
        crate::common::assert_avx2_trailer_straddle(cfg, b"\r\n", BodyError::MalformedTrailer, &[(b"NoColonLine", BodyError::MalformedTrailer)], |_| {}, |_, _| {});
        for val_len in 8..=68 {
            for tab_pos in [0, 15, 16, 31, 32, 33, 47, 48, 63, 64] {
                if tab_pos < val_len {
                    let mut tv = vec![b'v'; val_len];
                    tv[tab_pos] = b'\t';
                    let tw = [b"0\r\nX-Tab: ".as_slice(), &tv, b"\r\n\r\n"].concat();
                    let tdec = decode_chunked_with_trailers(&tw, &cfg, |_| {}).unwrap();
                    assert_eq!(TrailerIter::new(tdec.trailers, cfg).collect::<Result<Vec<_>, _>>().unwrap().len(), 1);
                }
            }
        }
    }

    #[test]
    fn core_body_types_implement_hash_eq_clone_debug() {
        assert_hash_eq(BodyError::BodyTooLarge);
        assert_hash_eq(EncodeError::InvalidTrailerName);
        assert_hash_eq(BodyConfig::new());
        assert_hash_eq(SizeHint::with_exact(42));
        assert_hash_eq(Step::Data { data: b"hi", consumed: 2 });
        assert_hash_eq(DrainStep::Done { consumed: 5 });
        assert_hash_eq(InPlaceStep::End { written: 0, trailers_start: 0, trailers_end: 0, consumed: 5 });
        assert_hash_eq(DecodedChunked { consumed: 5, trailers: b"" });
        assert_hash_eq(Trailer { name: b"X-A", value: b"1" });
        assert_hash_eq(InPlaceDecoded { decoded_len: 0, trailers_start: 0, trailers_end: 0, consumed: 5 });
    }

    #[test]
    fn body_decoder_fixed_eof_drain_and_long_hdr_guard_regressions() {
        use marbhttp_body::{decode_chunked_with, BodyDecoder, BodyEncoder, ChunkedEncoder, Framing, SliceSink};
        let cfg = BodyConfig::new();
        let mut cl = BodyDecoder::new(Framing::ContentLength(5), cfg).unwrap();
        assert_eq!(
            (cl.step(b""), cl.step(b"hello"), cl.step(b""), cl.is_done()),
            (Ok(Step::Incomplete { consumed: 0 }), Ok(Step::Data { data: b"hello", consumed: 5 }), Ok(Step::End { trailers: b"", consumed: 0 }), true)
        );
        let mut close = BodyDecoder::new(Framing::CloseDelimited, cfg).unwrap();
        assert_eq!((close.step(b"hello"), close.step(b""), close.is_done()), (Ok(Step::Data { data: b"hello", consumed: 5 }), Ok(Step::Incomplete { consumed: 0 }), false));
        close.finish_eof().unwrap();
        assert_eq!(close.step(b""), Ok(Step::End { trailers: b"", consumed: 0 }));
        let mut close0 = BodyDecoder::new(Framing::CloseDelimited, cfg.with_max_body(0)).unwrap();
        assert_eq!((close0.step(b""), close0.step(b"x")), (Ok(Step::Incomplete { consumed: 0 }), Err(BodyError::BodyTooLarge)));
        let wire = [b"4\r\nabcd\r\n".repeat(8), b"0\r\nX-Check: ok\r\n\r\n".to_vec()].concat();
        let mut bd = BodyDecoder::new(Framing::Chunked, cfg).unwrap();
        assert_eq!((bd.drain(&wire, wire.len()), bd.is_done()), (Ok(DrainStep::Done { consumed: wire.len() }), true));
        for (input, expected) in [(b"0\r\n\r\n".as_slice(), b"".as_slice()), (b"00000\r\n\r\n", b""), (b"00001\r\nA\r\n0\r\n\r\n", b"A"), (b"1\r\nx\r\n0\r\nX-T: 1\r\n\r\n", b"x")] {
            let mut got = Vec::new();
            assert_eq!((decode_chunked_with(input, &cfg, |d| got.extend_from_slice(d)), got.as_slice()), (Ok(input.len()), expected));
            for split in 1..=7 {
                assert_eq!(crate::common::drive_ch(input, cfg, split).unwrap().0.as_slice(), expected);
            }
        }
        for hdr in [b"10000\r\n".as_slice(), b"10000;k=v\r\n".as_slice()] {
            let w = [hdr, &vec![b'z'; 0x10000], b"\r\n0\r\n\r\n"].concat();
            let mut out = Vec::new();
            assert_eq!((decode_chunked_with(&w, &cfg, |d| out.extend_from_slice(d)), out.len()), (Ok(w.len()), 0x10000));
            assert_eq!(crate::common::drive_ch(&w, cfg, w.len()).unwrap().0.len(), 0x10000);
        }
        for name_len in 15..=29 {
            let name = vec![b'A'; name_len];
            let line = [name.as_slice(), b":1\r\n"].concat();
            if line.len() <= 31 {
                let wire = [b"0\r\n".as_slice(), &line, b"\r\n"].concat();
                let dec = decode_chunked_with_trailers(&wire, &cfg, |_| {}).unwrap();
                assert_eq!(TrailerIter::new(dec.trailers, cfg).collect::<Result<Vec<_>, _>>().unwrap(), vec![Trailer { name: name.as_slice(), value: b"1" }]);
            }
        }
        assert_eq!(decode_chunked_with_trailers(b"0\r\nX-VeryLongNameNoC\r\nA: b\r\n\r\n", &cfg, |_| {}), Err(BodyError::MalformedTrailer));
        let (mut ce, mut be, mut out) = (ChunkedEncoder::new(), BodyEncoder::new(Framing::ContentLength(3)), [0u8; 16]);
        let (_a, _c): (&(), &()) = (ce.policy_ref(), be.policy_ref());
        let (_b, _d): (&mut (), &mut ()) = (ce.policy_mut(), be.policy_mut());
        assert_eq!(be.write(b"abc", &mut SliceSink::new(&mut out)), Ok(3));
        assert_eq!(be.finish(&mut SliceSink::new(&mut out)), Ok(0));
        be.reset(Framing::Chunked);
        assert!(!be.is_finished() && be.framing() == Framing::Chunked);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn body_decoder_collect_bounded_all_framings() {
        use marbhttp_body::{BodyDecoder, Framing};
        let cfg = BodyConfig::new();
        let (c, n) = BodyDecoder::new(Framing::NoBody, cfg).unwrap().collect_bounded(b"extra").unwrap();
        assert_eq!((c.body.as_slice(), c.trailers.len(), n), (b"".as_slice(), 0, 0));
        assert_eq!(BodyDecoder::new(Framing::ContentLength(5), cfg).unwrap().collect_bounded(b"hi"), Err(BodyError::Incomplete));
        let (c, n) = BodyDecoder::new(Framing::ContentLength(5), cfg).unwrap().collect_bounded(b"helloXYZ").unwrap();
        assert_eq!((c.body.as_slice(), n), (b"hello".as_slice(), 5));
        let mut close = BodyDecoder::new(Framing::CloseDelimited, cfg).unwrap();
        let (c, n) = close.collect_bounded(b"world").unwrap();
        assert_eq!((c.body.as_slice(), n, close.is_done()), (b"world".as_slice(), 5, true));
        let w = b"2\r\nhi\r\n0\r\nContent-Signature: ok\r\n\r\n";
        let (c, n) = BodyDecoder::new(Framing::Chunked, cfg).unwrap().collect_bounded(w).unwrap();
        assert_eq!((c.body.as_slice(), c.trailers.as_slice(), n), (b"hi".as_slice(), [(b"Content-Signature".to_vec(), b"ok".to_vec())].as_slice(), w.len()));
    }

    #[cfg(feature = "std")]
    #[test]
    fn body_reader_fill_window_chunked_and_non_chunked() {
        use marbhttp_body::{BodyDecoder, BodyReader, Framing};
        use std::io::{BufRead, Cursor, Read};
        let cfg = BodyConfig::new();
        let w = b"5\r\nhello\r\n0\r\nX-Checksum-SHA256: ok\r\n\r\nNEXT";
        let mut r = BodyReader::<_, _, 16>::new(Cursor::new(w.as_slice()), BodyDecoder::new(Framing::Chunked, cfg).unwrap());
        let mut body = Vec::new();
        r.read_to_end(&mut body).unwrap();
        assert_eq!((body.as_slice(), r.trailers(), r.buffered()), (b"hello".as_slice(), [(b"X-Checksum-SHA256".to_vec(), b"ok".to_vec())].as_slice(), b"NEXT".as_slice()));
        let mut r_cl = BodyReader::<_, _, 8>::new(Cursor::new(b"abcdefNEXT".as_slice()), BodyDecoder::new(Framing::ContentLength(6), cfg).unwrap());
        let mut cl_body = Vec::new();
        while !r_cl.fill_buf().unwrap().is_empty() {
            let chunk = r_cl.fill_buf().unwrap().to_vec();
            cl_body.extend_from_slice(&chunk);
            r_cl.consume(chunk.len());
        }
        assert_eq!((cl_body.as_slice(), r_cl.buffered()), (b"abcdef".as_slice(), b"NE".as_slice()));
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn body_decoder_collect_bounded_single_pass_chunked_latching_and_resumable_incomplete() {
        use marbhttp_body::{BodyDecoder, BodyError, Framing};
        let (cfg, wire) = (BodyConfig::new().with_max_body(64), b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-A: 1\r\nX-B: 2\r\n\r\nNEXT");
        let mut dec = BodyDecoder::new(Framing::Chunked, cfg).unwrap();
        let (col, consumed) = dec.collect_bounded(wire).unwrap();
        assert_eq!(
            (col.body.as_slice(), col.trailers.as_slice(), consumed, dec.is_done(), dec.total_decoded(), &wire[consumed..]),
            (b"hello world".as_slice(), [(b"X-A".to_vec(), b"1".to_vec()), (b"X-B".to_vec(), b"2".to_vec())].as_slice(), wire.len() - 4, true, 11, b"NEXT".as_slice())
        );
        let mut dec_inc = BodyDecoder::new(Framing::Chunked, cfg).unwrap();
        assert_eq!((dec_inc.collect_bounded(&wire[..12]), dec_inc.is_done()), (Err(BodyError::Incomplete), false));
        let (col2, consumed2) = dec_inc.collect_bounded(wire).unwrap();
        assert_eq!((col2.body.as_slice(), consumed2, dec_inc.is_done()), (b"hello world".as_slice(), wire.len() - 4, true));
        let mut dec_err = BodyDecoder::new(Framing::Chunked, BodyConfig::new().with_max_body(4)).unwrap();
        assert_eq!((dec_err.collect_bounded(b"5\r\nhello\r\n0\r\n\r\n"), dec_err.collect_bounded(b"1\r\na\r\n0\r\n\r\n")), (Err(BodyError::BodyTooLarge), Err(BodyError::BodyTooLarge)));
    }

    #[test]
    fn decode_chunked_truncated_oversized_chunk_under_100kib_returns_body_too_large() {
        let wire = [b"10\r\n0123456789abcdef\r\n".repeat(5), b"20\r\npartial_only".to_vec()].concat();
        assert_eq!(marbhttp_body::decode_chunked_with(&wire, &BodyConfig::new().with_max_body(96), |_| {}), Err(BodyError::BodyTooLarge));
    }

    #[cfg(feature = "std")]
    #[test]
    fn body_reader_next_frame_coalesces_buffered_chunks_and_handles_spill_cap() {
        use marbhttp_body::{Body, BodyDecoder, BodyFrame, BodyReader, Framing};
        use std::io::{self, Cursor, ErrorKind, Read};
        struct CountingReader<'a> {
            data: &'a [u8],
            pos: usize,
            reads: usize,
        }
        impl Read for CountingReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.reads += 1;
                let rem = &self.data[self.pos..];
                let n = rem.len().min(buf.len());
                buf[..n].copy_from_slice(&rem[..n]);
                self.pos += n;
                Ok(n)
            }
        }
        let wire = b"1\r\na\r\n1\r\nb\r\n1\r\nc\r\n1\r\nd\r\n1\r\ne\r\n0\r\nX-T: ok\r\n\r\n";
        let mut reader = BodyReader::<_, _, 64>::new(CountingReader { data: wire, pos: 0, reads: 0 }, BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
        assert_eq!(
            (reader.next_frame().unwrap(), reader.next_frame().unwrap(), reader.next_frame().unwrap(), reader.into_inner().0.reads),
            (Some(BodyFrame::Data(b"abcde".to_vec())), Some(BodyFrame::Trailers(vec![(b"X-T".to_vec(), b"ok".to_vec())])), None, 1)
        );
        let huge_trailer = [b"0\r\nX-Huge: ".as_slice(), &[b'z'; 512], b"\r\n\r\n"].concat();
        let mut r_cap = BodyReader::<_, _, 16>::new(Cursor::new(huge_trailer), BodyDecoder::new(Framing::Chunked, BodyConfig::new().with_max_trailer_line(64)).unwrap());
        assert_eq!(r_cap.read_to_end(&mut Vec::new()).unwrap_err().kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn in_place_chunked_fast_paths_extensions_long_hex_and_zero_chunk() {
        use marbhttp_body::{decode_chunked_in_place, InPlaceChunkedDecoder, InPlaceStep};
        let (cfg, payload_64k) = (BodyConfig::new().with_max_body(256 * 1024).with_max_extension(64), vec![b'A'; 0x10000]);
        let wire = [b"5;a=1\r\nhello\r\n10000;k=v\r\n".as_slice(), &payload_64k, b"\r\n0\r\n\r\n"].concat();
        let mut buf_one = wire.clone();
        let d = decode_chunked_in_place(&mut buf_one, &cfg).unwrap();
        assert_eq!(
            (d.decoded_len, d.consumed, d.trailers_start, d.trailers_end, &buf_one[..5], &buf_one[5..5 + 0x10000]),
            (5 + 0x10000, wire.len(), wire.len() - 2, wire.len() - 2, b"hello".as_slice(), payload_64k.as_slice())
        );
        let mut wire_trl = b"5;ext=ok\r\nworld\r\n0\r\nX-Trl: 1\r\n\r\n".to_vec();
        assert!(matches!(InPlaceChunkedDecoder::new(cfg).step(&mut wire_trl).unwrap(), InPlaceStep::End { written: 5, consumed, .. } if consumed == wire_trl.len()) && &wire_trl[..5] == b"world");
    }

    #[cfg(feature = "std")]
    #[test]
    fn body_writer_finish_with_trailers_atomicity_empty_small_and_large() {
        use marbhttp_body::{BodyEncoder, BodyWriter, Framing};
        use std::io::{ErrorKind, Write};
        let (mut w_empty, mut w_small, big_val) = (BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::Chunked)), BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::Chunked)), vec![b'v'; 2500]);
        w_empty.write_all(b"hi").unwrap();
        w_small.write_all(b"ok").unwrap();
        assert_eq!(
            (w_empty.finish_with_trailers(core::iter::empty::<(&[u8], &[u8])>()).unwrap().as_slice(), w_small.finish_with_trailers([(b"X-A".as_slice(), b"1".as_slice())]).unwrap().as_slice()),
            (b"2\r\nhi\r\n0\r\n\r\n".as_slice(), b"2\r\nok\r\n0\r\nX-A: 1\r\n\r\n".as_slice())
        );
        let (mut sink_small, mut sink_large) = (Vec::new(), Vec::new());
        assert_eq!(
            (
                BodyWriter::new(&mut sink_small, BodyEncoder::new(Framing::Chunked)).finish_with_trailers([(b"X-Good".as_slice(), b"1".as_slice()), (b"Bad Name".as_slice(), b"2".as_slice())]).unwrap_err().kind(),
                sink_small.is_empty()
            ),
            (ErrorKind::InvalidInput, true)
        );
        let out_large = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::Chunked)).finish_with_trailers([(b"X-Big".as_slice(), big_val.as_slice())]).unwrap();
        assert!(out_large.starts_with(b"0\r\nX-Big: ") && out_large.ends_with(b"\r\n\r\n"));
        assert_eq!(
            (
                BodyWriter::new(&mut sink_large, BodyEncoder::new(Framing::Chunked)).finish_with_trailers([(b"X-Big".as_slice(), big_val.as_slice()), (b"X-Bad\r\n".as_slice(), b"x".as_slice())]).unwrap_err().kind(),
                sink_large.is_empty()
            ),
            (ErrorKind::InvalidInput, true)
        );
    }

    #[test]
    fn response_framing_conversion_parity() {
        use marbhttp_body::Framing as F;
        use marbhttp_header_secure::ResponseFraming as RF;
        let to_f: fn(RF) -> F = From::from;
        let to_rf: fn(F) -> RF = From::from;
        for (rf, f) in [(RF::NoBody, F::NoBody), (RF::ContentLength(0), F::ContentLength(0)), (RF::ContentLength(42), F::ContentLength(42)), (RF::Chunked, F::Chunked), (RF::CloseDelimited, F::CloseDelimited)] {
            assert_eq!((to_f(rf), to_rf(f)), (f, rf));
        }
    }

    #[test]
    fn body_decoder_interleaved_step_trailers_drain_max_body_no_bypass_or_underflow() {
        use marbhttp_body::{BodyDecoder, DrainStep, Framing, Step};
        let (chunk, mut dec) = (b"10\r\n0123456789abcdef\r\n", BodyDecoder::new(Framing::Chunked, BodyConfig::new().with_max_body(48)).unwrap());
        let wire = [chunk.repeat(4), b"0\r\n\r\n".to_vec()].concat();
        let Step::Data { data: d1, consumed: c1 } = dec.step(&wire).unwrap() else { panic!("expected Data") };
        assert_eq!((d1.len(), dec.total_decoded()), (16, 16));
        let Step::Data { data: d2, consumed: c2 } = dec.step_with_trailers(&wire[c1..], |_| {}).unwrap() else { panic!("expected Data") };
        assert_eq!((d2.len(), dec.total_decoded()), (16, 32));
        let Step::Data { data: d3, consumed: c3 } = dec.step(&wire[c1 + c2..]).unwrap() else { panic!("expected Data") };
        assert_eq!((d3.len(), dec.total_decoded()), (16, 48));
        assert_eq!((dec.step(&wire[c1 + c2 + c3..]), dec.is_errored(), dec.total_decoded()), (Err(BodyError::BodyTooLarge), true, 48));
        assert_eq!((dec.step(&wire[c1 + c2 + c3..]), dec.finish_eof()), (Err(BodyError::BodyTooLarge), Err(BodyError::BodyTooLarge)));
        dec.reset(Framing::Chunked).unwrap();
        assert!(!dec.is_errored() && dec.total_decoded() == 0);
        assert_eq!((dec.drain(&wire, chunk.len()).unwrap(), dec.total_decoded()), (DrainStep::LimitExceeded { consumed: chunk.len() }, 16));
        let Step::Data { consumed: a, .. } = dec.step(&wire[chunk.len()..]).unwrap() else { panic!() };
        let Step::Data { consumed: b, .. } = dec.step(&wire[chunk.len() + a..]).unwrap() else { panic!() };
        assert_eq!((dec.total_decoded(), dec.step(&wire[chunk.len() + a + b..])), (48, Err(BodyError::BodyTooLarge)));
    }

    #[test]
    fn chunked_ext_cache_varying_sizes_and_trailer_line_cap() {
        use marbhttp_body::{ChunkedDecoder, Step};
        let wire = b"10;ext=1\r\n0123456789abcdef\r\n10\r\nfedcba9876543210\r\n5\r\nhello\r\n0\r\nX-Ok: yes\r\n\r\n";
        for step_sz in [1, 3, 7, 19, wire.len()] {
            let (mut dec, mut off, mut out, mut end) = (ChunkedDecoder::new(BodyConfig::new()), 0usize, Vec::new(), step_sz.min(wire.len()));
            loop {
                match dec.step(&wire[off..end]).unwrap() {
                    Step::Data { data, consumed } => {
                        out.extend_from_slice(data);
                        off += consumed;
                    }
                    Step::End { consumed, .. } => {
                        off += consumed;
                        break;
                    }
                    Step::Incomplete { consumed } => {
                        off += consumed;
                        assert!(end < wire.len());
                        end = (end + step_sz).min(wire.len());
                    }
                }
                end = end.max(off);
            }
            assert_eq!((off, out.as_slice()), (wire.len(), b"0123456789abcdeffedcba9876543210hello".as_slice()));
        }
        let bad = [b"0\r\nX-Big: ".as_slice(), &[b'a'; 1024], b"\r\n\r\n"].concat();
        assert_eq!(ChunkedDecoder::new(BodyConfig::new().with_max_trailer_line(64)).step(&bad), Err(BodyError::MalformedTrailer));
    }

    #[test]
    fn body_decoder_needs_eof_false_after_error_and_eof() {
        use marbhttp_body::{BodyDecoder, Framing};
        let mut dec = BodyDecoder::new(Framing::CloseDelimited, BodyConfig::new().with_max_body(4)).unwrap();
        assert!(dec.needs_eof() && !dec.is_errored());
        assert_eq!(dec.step(b"12345"), Err(BodyError::BodyTooLarge));
        assert!(dec.is_errored() && !dec.needs_eof());
        dec.reset(Framing::CloseDelimited).unwrap();
        assert!(dec.needs_eof() && !dec.is_errored());
        dec.finish_eof().unwrap();
        assert!(!dec.needs_eof() && dec.is_done());
    }

    #[test]
    fn tight_max_body_chunked_batch_clamping_drain_and_pull_trailers() {
        use marbhttp_body::{decode_chunked_with, BodyDecoder, ChunkedDecoder, DrainStep, Framing, Step};
        // 16 identical 16-byte chunks = 256 body bytes + pipelined trailing bytes.
        let chunk = b"10\r\n0123456789abcdef\r\n";
        let mut wire = Vec::new();
        for _ in 0..16 {
            wire.extend_from_slice(chunk);
        }
        let body_end = wire.len() + 5;
        wire.extend_from_slice(b"0\r\n\r\nGET /next HTTP/1.1\r\n");

        let mut out = Vec::new();
        assert_eq!(decode_chunked_with(&wire, &BodyConfig::new().with_max_body(256), |d| out.extend_from_slice(d)), Ok(body_end));
        assert_eq!(out.len(), 256);
        for limit in [255u64, 128, 16, 15, 0] {
            assert_eq!(decode_chunked_with(&wire, &BodyConfig::new().with_max_body(limit), |_| {}), Err(BodyError::BodyTooLarge), "limit={limit}");
        }
        // Long chunk header under tight max_body.
        let long_hdr = b"0000000010\r\n0123456789abcdef\r\n0\r\n\r\n";
        assert_eq!(decode_chunked_with(long_hdr, &BodyConfig::new().with_max_body(16), |_| {}), Ok(long_hdr.len()));
        assert_eq!(decode_chunked_with(long_hdr, &BodyConfig::new().with_max_body(15), |_| {}), Err(BodyError::BodyTooLarge));

        // BodyDecoder::drain eager fast path: complete with pipelined bytes, incomplete, error, limit.
        let mut bd = BodyDecoder::new(Framing::Chunked, BodyConfig::new().with_max_body(256)).unwrap();
        assert_eq!(bd.drain(&wire, 1024), Ok(DrainStep::Done { consumed: body_end }));
        assert!(bd.is_done() && bd.total_decoded() == 256);
        bd.reset(Framing::Chunked).unwrap();
        assert_eq!(bd.drain(&wire[..body_end - 2], 1024), Ok(DrainStep::Incomplete { consumed: body_end - 2 }));
        assert_eq!(bd.drain(b"\r\n", 1024), Ok(DrainStep::Done { consumed: 2 }));
        bd.reset(Framing::Chunked).unwrap();
        assert_eq!(bd.drain(b"5\r\nhelloXX", 64), Err(BodyError::MissingChunkTerminator));
        assert!(bd.is_errored());
        bd.reset(Framing::Chunked).unwrap();
        assert!(matches!(bd.drain(&wire, 20), Ok(DrainStep::LimitExceeded { .. })));

        // Pull decoder: DataCrlf -> 0\r\n<trailers>\r\n across split boundary.
        let mut cd = ChunkedDecoder::new(BodyConfig::new());
        assert_eq!(cd.step(b"5\r\nhello"), Ok(Step::Data { data: b"hello", consumed: 8 }));
        let trl_tail = b"\r\n0\r\nX-A: 1\r\nX-B: 2\r\n\r\nNEXT";
        assert_eq!(cd.step(trl_tail), Ok(Step::End { trailers: b"X-A: 1\r\nX-B: 2\r\n", consumed: trl_tail.len() - 4 }));
        assert!(cd.is_done());
    }

    #[test]
    fn te_list_parser_fast_path_and_chunked_drain_incremental_splits() {
        use marbhttp_body::{framing_from_headers_with_config, BodyDecoder, Framing};
        let te_cfg = BodyConfig::new().with_allow_te_list(true);
        for te in [b"chunked".as_slice(), b"  chunked  ", b"\tCHUNKED\t", b"gzip, chunked", b"gzip , deflate , chunked", b"br,\tchunked "] {
            assert_eq!(framing_from_headers_with_config([(b"Transfer-Encoding".as_slice(), te)], 1, Framing::NoBody, &te_cfg), Ok(Framing::Chunked));
        }
        for te in [b"".as_slice(), b"   ", b"gzip", b"chunked, gzip", b"chunked, chunked", b"gzip, , chunked", b", chunked", b"gzip, chunked,", b"bad token, chunked"] {
            assert_eq!(framing_from_headers_with_config([(b"Transfer-Encoding".as_slice(), te)], 1, Framing::NoBody, &te_cfg), Err(BodyError::FramingConflict));
        }
        let wire = b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trl: 1\r\n\r\n";
        for chunk_sz in [1usize, 2, 3, 7, 13, wire.len()] {
            let (mut dec, mut start, mut end, mut drained) = (BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap(), 0usize, 0usize, 0usize);
            while !dec.is_done() {
                if end < wire.len() {
                    end = (end + chunk_sz).min(wire.len());
                }
                let (used, done) = match dec.drain(&wire[start..end], 16).unwrap() {
                    DrainStep::Done { consumed } => (consumed, true),
                    DrainStep::LimitExceeded { consumed } | DrainStep::Incomplete { consumed } => (consumed, false),
                };
                start += used;
                drained += used;
                if done {
                    break;
                }
                assert!(used > 0 || end < wire.len(), "stalled draining chunked body with chunk_sz={chunk_sz}");
            }
            assert!(dec.is_done() && drained == wire.len());
        }
        assert!(matches!(BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap().drain(wire, 4).unwrap(), DrainStep::LimitExceeded { .. }));
        assert_eq!(crate::common::drive_uni(&mut BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap(), wire, wire.len(), false).unwrap().0, b"hello world");
    }
}
