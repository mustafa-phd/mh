#[path = "common/test_sink.rs"]
mod test_sink;

mod common;

use common::*;
use marbhttp_body::*;
use marbhttp_header_secure::{compact_items, Header as SpanHeader, Span};
use {BodyError as E, EncodeError as EE, Framing as F, RequestMethod as M};

const EMPTY_HDRS: [(&str, &[u8]); 0] = [];

compact_items! {
    fn parse_raw_http_head(raw: &[u8]) -> (u8, u16, Vec<SpanHeader>, usize) {
        let (end, eol) = (raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap(), raw.windows(2).position(|w| w == b"\r\n").unwrap());
        let first = &raw[..eol];
        let (ver, code) = if first.starts_with(b"HTTP/1.") {
            let sp = first.iter().position(|&b| b == b' ').unwrap();
            (first[7] - b'0', core::str::from_utf8(&first[sp + 1..sp + 4]).unwrap().parse().unwrap())
        } else { (first[first.windows(7).position(|w| w == b"HTTP/1.").unwrap() + 7] - b'0', 0) };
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
        if term { b.extend_from_slice(b"0\r\n\r\n"); }
        b
    }
    fn pad_trl(n: usize) -> Vec<u8> { [b"X-Pad: ".as_slice(), &vec![b'a'; n], b"\r\n"].concat() }
    fn assert_copy<T: Copy>(_: T) {}

    #[test] fn chunk_size_extensions_cwe444_and_nonstrict_matrix() {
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

    #[test] fn streaming_dos_trailers_framing_resets_and_diff() {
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
        eq!(drive_ch(&ext_w, c8k, 1).unwrap().0 => b"hello".to_vec(); drive_ip(&ext_w, c8k, 1).unwrap().0 => b"hello".to_vec(); drive_uni(&mut BodyDecoder::new(F::Chunked, c8k).unwrap(), &ext_w, 1, false).unwrap().0 => b"hello".to_vec(); drive_ch(&trl_w, c8k, 1).unwrap().2 => trl_l.clone(); drive_ip(&trl_w, c8k, 1).unwrap().2 => trl_l.clone(); drive_uni(&mut BodyDecoder::new(F::Chunked, c8k).unwrap(), &trl_w, 1, false).unwrap().2 => trl_l; d.step(b"5;ext=abc") => Ok(Step::Incomplete { consumed: 0 }));
        all_err(&[b"5;e=".as_slice(), &[b'x'; 8191], b"\r\nhello\r\n0\r\n\r\n"].concat(), c8k, E::MalformedChunkExtension);
        all_err(&[b"0\r\nX-Long: ".as_slice(), &[b'v'; 8190], b"\r\n\r\n"].concat(), c8k, E::MalformedTrailer);
        d.reset(); assert_eq!(drive_ch(b"2\r\nok\r\n0\r\n\r\n", c8k, 1).unwrap().0, b"ok");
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
        let (mut big_w, mut big_b) = (Vec::new(), Vec::new());
        (0..160usize).for_each(|i| { let c = vec![(i as u8).wrapping_mul(31); 1024]; big_w.extend_from_slice(&[b"400\r\n".as_slice(), &c, b"\r\n"].concat()); big_b.extend_from_slice(&c); });
        big_w.extend_from_slice(b"0\r\nX-Big: ok\r\n\r\n");
        let exp_big = (big_b, big_w.len(), b"X-Big: ok\r\n".to_vec());
        [64usize, 1000, 1024, 4096, usize::MAX].into_iter().for_each(|w| eq!(drive_ch(&big_w, c4m, w).unwrap() => exp_big.clone(); drive_uni(&mut BodyDecoder::new(F::Chunked, c4m).unwrap(), &big_w, w, false).unwrap() => exp_big.clone()));
        assert_eq!(drive_ip(&big_w, c4m, 1000).unwrap(), exp_big);
        let (p6000, c_ov) = (pad_trl(6000), c.with_max_total_ext_bytes(usize::MAX).with_max_total_trailer_bytes(usize::MAX));
        eq!(decode_chunked_with(&abusive(90, true), &c, |_| {}) => Err(E::MalformedChunkExtension); decode_chunked_with(&abusive(90, true), &c_ov, |_| {}).is_ok() => true);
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
        for from in modes { for to in modes { let mut d = BodyDecoder::new(from, cr).unwrap(); run(&mut d, from); d.reset(to).unwrap(); run(&mut d, to); } }
        let (mut ch_d, mut ip_d, mut u_d) = (ChunkedDecoder::new(cr), InPlaceChunkedDecoder::new(cr), BodyDecoder::new(F::Chunked, cr).unwrap());
        eq!(ch_d.step(b"5\r\nhel") => Ok(Step::Data { data: b"hel", consumed: 6 }); ch_d.step(b"loXX") => Ok(Step::Data { data: b"lo", consumed: 2 }); ch_d.step(b"XX") => Err(E::MissingChunkTerminator));
        ch_d.reset();
        eq!(ch_d.total_decoded() => 0; ch_d.total_read() => 0; ch_d.is_done() => false; ch_d.step(b"3\r\nabc\r\n0\r\n\r\n") => Ok(Step::Data { data: b"abc", consumed: 8 }));
        assert!(matches!(ip_d.step(&mut b"5\r\nhel".to_vec()), Ok(InPlaceStep::Incomplete { written: 3, consumed: 6 })) && ip_d.step(&mut b"loXX".to_vec()) == Err(E::MissingChunkTerminator));
        ip_d.reset();
        let mut ok_ip = b"3\r\nabc\r\n0\r\n\r\n".to_vec();
        assert!(matches!(ip_d.step(&mut ok_ip), Ok(InPlaceStep::End { written: 3, consumed: 13, .. })) && &ok_ip[..3] == b"abc");
        assert_eq!(u_d.step(b"0\r\nbadtrailer\r\n\r\n"), Err(E::MalformedTrailer));
        u_d.reset(F::Chunked).unwrap(); assert_eq!(drive_uni(&mut u_d, b"2\r\nok\r\n0\r\n\r\n", 2, false).unwrap().0, b"ok");
        let mut st = 0x12345678u64;
        let mut next = || { st = st.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); st >> 33 };
        for _ in 0..200 {
            let mut full = Vec::new();
            for _ in 0..(next() % 4) {
                let sz = (next() % 13) as usize;
                full.extend_from_slice(&[format!("{sz:x}").as_bytes(), [b"".as_slice(), b";ext", b";\x01bad"][(next() % 3) as usize], b"\r\n", &vec![b'a'; sz], [b"\r\n".as_slice(), b"XX", b"\n", b"\r\n"][(next() % 4) as usize]].concat());
            }
            full.extend_from_slice(&[b"0\r\n".as_slice(), [b"".as_slice(), b"X-T: v\r\n", b"bad\r\n"][(next() % 3) as usize], b"\r\n"].concat());
            let (inp, mut b) = (&full[..(next() % (full.len() as u64 + 1)) as usize], Vec::new());
            assert_eq!(decode_chunked_with(inp, &c, |s| b.extend_from_slice(s)).map(|n| (b, n)), drive_ch(inp, c, usize::MAX).map(|(b, n, _)| (b, n)));
        }
        let mut piped = b"5\r\nhello\r\n0\r\nX-A: 1\r\n\r\n".to_vec();
        let piped_n = piped.len(); piped.resize(110_000, b'P');
        let ratio = |t: usize| { let mut v = [format!("{:x}\r\n", 34_133usize).as_bytes(), &vec![b'a'; 34_133], b"\r\n0\r\n"].concat(); while v.len() + p6000.len() + 11 <= t { v.extend_from_slice(&p6000); } [v.as_slice(), &pad_trl(t - 11 - v.len()), b"\r\n"].concat() };
        let (mut d, pad, mut cur) = (ChunkedDecoder::new(c_ov), [abusive(99, false).as_slice(), b"1;", &[b'e'; 518], b"\r\nX\r\n"].concat(), 0);
        while cur < pad.len() { match d.step(&pad[cur..]).unwrap() { Step::Data { consumed, .. } | Step::Incomplete { consumed } => cur += consumed, Step::End { .. } => panic!() } }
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
        for e in [E::Incomplete, E::BodyTooLarge, E::MalformedChunkSize, E::ChunkSizeOverflow, E::MalformedChunkExtension, E::MissingChunkTerminator, E::MalformedTrailer, E::MalformedContentLength, E::FramingConflict, E::OverheadTooLarge] {
            assert!(!format!("{e}").is_empty() && format!("{e}") != format!("{e:?}"));
        }
        assert!(core::mem::size_of::<BodyDecoder>() < 136);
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

    #[test] fn decoder_accessors_drain_keepalive_and_stacked_te_framing() {
        let cfg = BodyConfig::new().with_max_body(64);
        assert_copy(cfg); assert!(!cfg.allow_te_list);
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
        let (req_raw, resp_raw) = (b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked \r\n\r\n3\r\nabc\r\n0\r\n\r\n", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\t\r\n\r\n2\r\nok\r\n0\r\n\r\n");
        let ((req_ver, _, req_hdrs, hl), (resp_ver, resp_code, resp_hdrs, rhl)) = (parse_raw_http_head(req_raw), parse_raw_http_head(resp_raw));
        let (h_te_bad_cl, h_te_big_cl, h_mixed) = ([("Transfer-Encoding", b"chunked".as_slice()), ("Content-Length", b"abc")], [("Transfer-Encoding", b"chunked".as_slice()), ("Content-Length", b"99")], [("cOnTeNt-LeNgTh", b" \t12\t ".as_slice())]);
        eq!(framing_from_request_span_headers(req_raw, &req_hdrs, req_ver) => Err(E::FramingConflict); framing_from_response_span_headers(resp_raw, &resp_hdrs, resp_ver, resp_code, M::Other) => Err(E::FramingConflict); framing_from_request_span_headers_with_config(req_raw, &req_hdrs, req_ver, &stacked) => Ok(F::Chunked); framing_from_response_span_headers_with_config(resp_raw, &resp_hdrs, resp_ver, resp_code, M::Other, &stacked) => Ok(F::Chunked); framing_from_span_headers_with_config(req_raw, &req_hdrs, req_ver, F::NoBody, &stacked) => Ok(F::Chunked); framing_from_response_headers_with_config([("Transfer-Encoding", b"gzip, chunked".as_slice())], 1, 204, M::Other, &stacked) => Err(E::FramingConflict); drive_uni(&mut BodyDecoder::from_request_span_headers(req_raw, &req_hdrs, req_ver, stacked).unwrap(), &req_raw[hl..], 3, false).unwrap().0 => b"abc".to_vec(); drive_uni(&mut BodyDecoder::from_response_span_headers(resp_raw, &resp_hdrs, resp_ver, resp_code, M::Other, stacked).unwrap(), &resp_raw[rhl..], 3, false).unwrap().0 => b"ok".to_vec(); framing_from_request_headers(&h_te_bad_cl, 1) => Err(E::MalformedContentLength); framing_from_request_headers_with_config(&h_te_big_cl, 1, &cfg) => Err(E::BodyTooLarge); framing_from_request_headers(&h_mixed, 0) => Ok(F::ContentLength(12)); framing_from_request_headers(EMPTY_HDRS, 0) => Ok(F::NoBody); framing_from_response_headers(EMPTY_HDRS, 0, 200, M::Other) => Ok(F::CloseDelimited); framing_from_request_headers(&h_mixed, 2) => Err(E::FramingConflict));
    }

    #[test] fn outbound_http1_body_encoder_roundtrip_and_errors() {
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
        be.reset(F::ContentLength(0)); eq!(be.is_finished() => false; be.finish(&mut buf) => Ok(0); be.is_finished() => true);
        be.reset(F::ContentLength(4)); eq!(be.write(b"test", &mut buf) => Ok(4); be.is_finished() => false; be.finish(&mut buf) => Ok(0); be.is_finished() => true; be.finish(&mut buf) => Err(EE::AlreadyFinished); be.write(b"", &mut buf) => Err(EE::AlreadyFinished); buf.as_slice() => b"test".as_slice());
        buf.clear(); be.reset(F::Chunked); eq!(be.write(b"abc", &mut buf) => Ok(8); be.finish(&mut buf) => Ok(5); buf.as_slice() => b"3\r\nabc\r\n0\r\n\r\n".as_slice(); be.total_payload() => 3; be.wire_written() => 13; be.is_finished() => true);
        buf.clear(); be.reset(F::CloseDelimited); eq!(be.write(b"eof-data", &mut buf) => Ok(8); be.finish(&mut buf) => Ok(0); be.finish(&mut buf) => Err(EE::AlreadyFinished); be.write(b"more", &mut buf) => Err(EE::AlreadyFinished); buf.as_slice() => b"eof-data".as_slice());
        let (empty_v, fin_empty, fin_pay, mut venc) = (frame_chunk_vectored(b""), frame_final_chunk_vectored(b""), frame_final_chunk_vectored(b"bye"), ChunkedEncoder::new());
        eq!(empty_v.is_empty() => true; empty_v.is_final() => false; empty_v.wire_len() => 0; empty_v.slices() => [b"".as_slice(), b"", b""]; fin_empty.is_final() => true; fin_empty.slices() => [b"".as_slice(), b"", b"0\r\n\r\n"]; fin_empty.wire_len() => 5; fin_pay.is_final() => true; fin_pay.slices() => [b"3\r\n".as_slice(), b"bye", b"\r\n0\r\n\r\n"]; fin_pay.wire_len() => 13);
        let (v1, vf) = (venc.frame_chunk(b"hello world").unwrap(), venc.frame_final_chunk(b"!").unwrap());
        eq!(v1.prefix() => b"b\r\n".as_slice(); v1.payload() => b"hello world".as_slice(); v1.suffix() => b"\r\n".as_slice(); v1.wire_len() => 16; vf.slices() => [b"1\r\n".as_slice(), b"!", b"\r\n0\r\n\r\n"]; vf.wire_len() => 11; vf.is_final() => true; venc.is_finished() => true; venc.total_payload() => 12; venc.wire_written() => 27; venc.frame_chunk(b"x") => Err(EE::AlreadyFinished));
        #[cfg(feature = "std")] { use std::io::Write; let mut vw = Vec::new(); eq!(vw.write_vectored(&v1.io_slices()).unwrap() => 16; vw.write_vectored(&vf.io_slices()).unwrap() => 11; drive_ch(&vw, BodyConfig::new(), 5).unwrap().0 => b"hello world!".to_vec()); }
        be.reset(F::Chunked); eq!(be.frame_final_chunk(b"done").unwrap().slices() => [b"4\r\n".as_slice(), b"done", b"\r\n0\r\n\r\n"]; be.is_finished() => true; be.total_payload() => 4; be.wire_written() => 14);
        be.reset(F::ContentLength(5)); eq!(be.frame_chunk(b"he").unwrap().slices() => [b"".as_slice(), b"he", b""]; be.frame_final_chunk(b"l") => Err(EE::IncompleteBody); be.frame_final_chunk(b"llo").unwrap().slices() => [b"".as_slice(), b"llo", b""]; be.is_finished() => true);
        be.reset(F::CloseDelimited); eq!(be.frame_chunk(b"ab").unwrap().slices() => [b"".as_slice(), b"ab", b""]; be.frame_final_chunk(b"cd").unwrap().slices() => [b"".as_slice(), b"cd", b""]; be.is_finished() => true; be.frame_chunk(b"e") => Err(EE::AlreadyFinished));
        be.reset(F::NoBody); eq!(be.frame_chunk(b"x") => Err(EE::LengthOverflow); be.frame_final_chunk(b"").unwrap().wire_len() => 0; be.frame_final_chunk(b"") => Err(EE::AlreadyFinished));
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

    #[test] fn followup_rollback_simd_and_limit_edges() {
        let (big, mut raw, mut ok_raw, v300, mut tbuf_raw, mut tiny) = (vec![b'a'; 300], [0u8; 310], [0u8; 320], vec![b'x'; 280], [0u8; 512], [0u8; 295]);
        let (mut ss, mut ok_ss, mut tbuf, mut tss) = (SliceSink::new(&mut raw), SliceSink::new(&mut ok_raw), SliceSink::new(&mut tbuf_raw), SliceSink::new(&mut tiny));
        ss.try_extend_from_slice(b"PRE:").unwrap(); tbuf.try_extend_from_slice(b"KEEP").unwrap(); tss.try_extend_from_slice(b"P:").unwrap();
        eq!(encode_chunk(&big, &mut ss) => Err(EE::SinkOverflow); ss.as_slice() => b"PRE:".as_slice(); encode_chunk(&big, &mut ok_ss).unwrap() => 307; ok_ss.len() => 307; encode_chunk_end_with_trailers([(b"X-Big".as_slice(), v300.as_slice()), (b"Bad Name", b"1")], &mut tbuf) => Err(EE::InvalidTrailerName); tbuf.as_slice() => b"KEEP".as_slice(); encode_chunk_end_with_trailers([(b"X-Big".as_slice(), v300.as_slice()), (b"X-Ok", b"bad\r\n")], &mut tbuf) => Err(EE::InvalidTrailerValue); tbuf.as_slice() => b"KEEP".as_slice(); encode_chunk_end_with_trailers([(b"X-Big".as_slice(), v300.as_slice())], &mut tss) => Err(EE::SinkOverflow); tss.as_slice() => b"P:".as_slice());
        let cfg = BodyConfig::new();
        for vlen in [23usize, 24, 25] {
            let mut wire = b"1\r\nz\r\n0\r\nX-A: ".to_vec(); wire.extend(core::iter::repeat_n(b'v', vlen - 1)); wire.extend_from_slice(b"\r\n\r\n");
            let (d, mut ip) = (decode_chunked_with_trailers(&wire, &cfg, |_| {}).unwrap(), wire.clone());
            let ipd = decode_chunked_in_place(&mut ip, &cfg).unwrap();
            eq!(d.consumed => wire.len(); ipd.consumed => wire.len(); ipd.decoded_len => 1; &ip[ipd.trailers_start..ipd.trailers_end] => d.trailers);
        }
        for cnt in [32usize, 33] {
            let mut wire = b"1\r\na\r\n0\r\n".to_vec();
            (0..cnt).for_each(|i| wire.extend_from_slice(format!("X-H{i}: v\r\n").as_bytes())); wire.extend_from_slice(b"\r\n");
            eq!(decode_chunked_with(&wire, &cfg, |_| {}) => Ok(wire.len()); decode_chunked_in_place(&mut wire.clone(), &cfg).map(|r| (r.decoded_len, r.consumed)) => Ok((1, wire.len())); decode_chunked_with(&wire, &BodyConfig::new().with_max_trailers(cnt - 1), |_| {}) => Err(E::MalformedTrailer));
        }
        let line36 = b"0\r\nX-Exact-Line: 0123456789012345678\r\n\r\n";
        let (z_body, z_ext, z_trl, z_line) = (BodyConfig::new().with_max_body(0), BodyConfig::new().with_max_extension(0), BodyConfig::new().with_max_trailers(0), BodyConfig::new().with_max_trailer_line(0));
        let (mut bd, mut bd0) = (BodyDecoder::new(F::ContentLength(4), cfg).unwrap(), BodyDecoder::new(F::ContentLength(0), cfg).unwrap());
        eq!(decode_chunked_with(line36, &BodyConfig::new().with_max_trailer_line(33), |_| {}) => Ok(line36.len()); decode_chunked_with(line36, &BodyConfig::new().with_max_trailer_line(32), |_| {}) => Err(E::MalformedTrailer); decode_chunked_with(b"0\r\n\r\n", &z_body, |_| {}) => Ok(5); decode_chunked_with(b"1\r\na\r\n0\r\n\r\n", &z_body, |_| {}) => Err(E::BodyTooLarge); decode_cl(b"", 0, &z_body) => Ok(b"".as_slice()); decode_cl(b"a", 1, &z_body) => Err(E::BodyTooLarge); decode_chunked_with(b"0\r\n\r\n", &z_ext, |_| {}) => Ok(5); decode_chunked_with(b"0;a\r\n\r\n", &z_ext, |_| {}) => Err(E::MalformedChunkExtension); decode_chunked_with(b"0\r\n\r\n", &z_trl, |_| {}) => Ok(5); decode_chunked_with(b"0\r\nX-A: 1\r\n\r\n", &z_trl, |_| {}) => Err(E::MalformedTrailer); decode_chunked_with(b"0\r\n\r\n", &z_line, |_| {}) => Ok(5); decode_chunked_with(b"0\r\nX:1\r\n\r\n", &z_line, |_| {}) => Err(E::MalformedTrailer); bd.drain(b"abcd", 0) => Ok(DrainStep::LimitExceeded { consumed: 0 }); bd0.is_done() => true; bd0.drain(b"", 0) => Ok(DrainStep::Done { consumed: 0 }));
        assert!(core::mem::size_of::<BodyEncoder<()>>() <= 32);
    }

    #[test] fn chunked_pull_fast_path_datacrlf_terminal_and_overhead_boundaries() {
        let cfg = BodyConfig::new();
        for use_bd in [false, true] {
            let (mut cd, mut bd) = (ChunkedDecoder::new(cfg), BodyDecoder::new(F::Chunked, cfg).unwrap());
            let step = |cd: &mut ChunkedDecoder, bd: &mut BodyDecoder, b: &'static [u8]| if use_bd { bd.step(b) } else { cd.step(b) };
            eq!(step(&mut cd, &mut bd, b"5\r\nhello") => Ok(Step::Data { data: b"hello", consumed: 8 }); step(&mut cd, &mut bd, b"\r\n5\r\nworld") => Ok(Step::Data { data: b"world", consumed: 10 }); step(&mut cd, &mut bd, b"\r\n0\r\n\r\nEXTRA") => Ok(Step::End { trailers: &[], consumed: 7 }); step(&mut cd, &mut bd, b"EXTRA") => Ok(Step::End { trailers: &[], consumed: 0 }); if use_bd { (bd.is_done(), bd.total_decoded(), bd.wire_read()) } else { (cd.is_done(), cd.total_decoded(), cd.wire_read()) } => (true, 10, 25));
            cd.reset(); bd.reset(F::Chunked).unwrap();
            eq!(step(&mut cd, &mut bd, b"3\r\nabc") => Ok(Step::Data { data: b"abc", consumed: 6 }); step(&mut cd, &mut bd, b"\r\n4\r\nde") => Ok(Step::Data { data: b"de", consumed: 7 }); step(&mut cd, &mut bd, b"fg") => Ok(Step::Data { data: b"fg", consumed: 2 }); step(&mut cd, &mut bd, b"\r") => Ok(Step::Incomplete { consumed: 0 }); step(&mut cd, &mut bd, b"\r\n0\r\n\r\n") => Ok(Step::End { trailers: &[], consumed: 7 }));
            cd.reset(); bd.reset(F::Chunked).unwrap();
            eq!(step(&mut cd, &mut bd, b"1\r\nx") => Ok(Step::Data { data: b"x", consumed: 4 }); step(&mut cd, &mut bd, b"XX0\r\n\r\n") => Err(E::MissingChunkTerminator));
        }
        let (mut lcd, mut d0, mut dinc, mut d_ok, mut d_over) = (ChunkedDecoder::new(BodyConfig::new().with_strict_crlf(false)), ChunkedDecoder::new(BodyConfig::new().with_max_body(0)), ChunkedDecoder::new(cfg), ChunkedDecoder::new(cfg), ChunkedDecoder::new(cfg));
        eq!(lcd.step(b"2\r\nhi") => Ok(Step::Data { data: b"hi", consumed: 5 }); lcd.step(b"\n0\n\n") => Ok(Step::End { trailers: &[], consumed: 4 }); d0.step(b"0\r\n\r\nPIPE") => Ok(Step::End { trailers: &[], consumed: 5 }); d0.is_done() => true; d0.wire_read() => 5; ChunkedDecoder::new(cfg).step(b"0;ext=1\r\n\r\n") => Ok(Step::End { trailers: &[], consumed: 11 }); ChunkedDecoder::new(cfg).step(b"0\r\nX-A: 1\r\n\r\n") => Ok(Step::End { trailers: b"X-A: 1\r\n", consumed: 13 }); ChunkedDecoder::new(cfg).step(b"00\r\n\r\n") => Ok(Step::End { trailers: &[], consumed: 6 }); dinc.step(b"0\r\n\r") => Ok(Step::Incomplete { consumed: 3 }); dinc.step(b"\r\n") => Ok(Step::End { trailers: &[], consumed: 2 }));
        (0..20_478).for_each(|_| eq!(d_ok.step(b"1\r\na\r\n") => Ok(Step::Data { data: b"a", consumed: 6 }); d_over.step(b"1\r\na\r\n") => Ok(Step::Data { data: b"a", consumed: 6 })));
        eq!(d_ok.step(b"0\r\n\r\n") => Ok(Step::End { trailers: &[], consumed: 5 }); d_ok.wire_read() - d_ok.total_decoded() => 102_395; d_ok.is_done() => true; d_over.step(b"1\r\na") => Ok(Step::Data { data: b"a", consumed: 4 }); d_over.step(b"\r\n0\r\n\r\n") => Err(E::OverheadTooLarge));
    }

    #[test] fn cycle16_wave2_hardening_and_regressions() {
        let cfg = BodyConfig::new();
        let (mut bd, mut d_drain, mut ip_ov) = (BodyDecoder::new(F::Chunked, cfg.with_max_body(8)).unwrap(), BodyDecoder::new(F::Chunked, cfg).unwrap(), InPlaceChunkedDecoder::new(cfg));
        eq!(bd.step(b"9\r\n123456789\r\n") => Err(E::BodyTooLarge); bd.is_errored() => true; bd.is_done() => false; bd.can_keep_alive() => false; bd.step(b"0\r\n\r\n").is_err() => true; bd.finish_eof().is_err() => true; bd.reset(F::ContentLength(99)) => Err(E::BodyTooLarge); bd.is_errored() => true; bd.is_done() => false; bd.can_keep_alive() => false; bd.step(b"x").is_err() => true; d_drain.drain(b"5\r\nhello\r\n0\r\n\r\n", 2) => Ok(DrainStep::LimitExceeded { consumed: 0 }); d_drain.drain(b"5\r\nhello\r\n0\r\n\r\n", 15) => Ok(DrainStep::Done { consumed: 15 }));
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
            (0..n).for_each(|i| wire.extend_from_slice(format!("X-T{i}: val{i}\r\n").as_bytes())); wire.extend_from_slice(b"\r\n");
            let mut count = 0usize;
            eq!(decode_chunked_with_trailer_cb(&wire, &cfg.with_max_trailers(n * 20), |_| {}, |_| count += 1) => Ok(wire.len()); count => n);
        }
        struct CapSink(Vec<u8>, usize);
        impl ByteSink for CapSink {
            fn try_push(&mut self, b: u8) -> Result<(), SinkOverflow> { (self.0.len() < self.1).then(|| self.0.push(b)).ok_or(SinkOverflow) }
            fn try_extend_from_slice(&mut self, s: &[u8]) -> Result<(), SinkOverflow> { (self.0.len() + s.len() <= self.1).then(|| self.0.extend_from_slice(s)).ok_or(SinkOverflow) }
            fn len(&self) -> usize { self.0.len() }
            fn truncate(&mut self, len: usize) { self.0.truncate(len); }
        }
        let (mut cs, mut cs2) = (CapSink(b"PRE".to_vec(), 20), CapSink(b"P".to_vec(), 18));
        eq!(encode_chunk(b"hello", &mut cs) => Ok(10); cs.0.as_slice() => b"PRE5\r\nhello\r\n".as_slice(); encode_chunk(b"0123456789", &mut cs) => Err(EE::SinkOverflow); cs.0.as_slice() => b"PRE5\r\nhello\r\n".as_slice(); encode_chunk_end_with_trailers([(b"X-A".as_slice(), b"1".as_slice())], &mut cs2) => Ok(13); cs2.0.as_slice() => b"P0\r\nX-A: 1\r\n\r\n".as_slice(); encode_chunk_end_with_trailers([(b"X-TooLong".as_slice(), b"123456".as_slice())], &mut cs2) => Err(EE::SinkOverflow); cs2.0.as_slice() => b"P0\r\nX-A: 1\r\n\r\n".as_slice());
        let (mut vc, mut collected) = (frame_final_chunk_vectored(b"hello"), Vec::new());
        assert_eq!(vc.wire_len(), 15);
        for step in [1usize, 1, 2, 3, 2, 1, 4, 5] { let flat = vc.slices().concat(); collected.extend_from_slice(&flat[..step.min(flat.len())]); vc.advance(step); }
        assert!(vc.is_empty() && vc.wire_len() == 0 && vc.slices() == [b"".as_slice(), b"", b""] && collected.as_slice() == b"5\r\nhello\r\n0\r\n\r\n");
        let (wire, exp_trls) = (b"5\r\nhello\r\n0\r\nX-One: 1\r\nX-Two: 2\r\n\r\n", vec![(b"X-One".to_vec(), b"1".to_vec()), (b"X-Two".to_vec(), b"2".to_vec())]);
        for split in [1usize, 2, 3, 5, 7, wire.len()] {
            let ((body, pos, trls), (ubody, upos, utrls)) = (drive_trl(&mut ChunkedDecoder::new(cfg), wire, split, |d, b, cb| d.step_with_trailers(b, cb)), drive_trl(&mut BodyDecoder::new(F::Chunked, cfg).unwrap(), wire, split, |u, b, cb| u.step_with_trailers(b, cb)));
            eq!(pos => wire.len(); body.as_slice() => b"hello".as_slice(); trls => exp_trls.clone(); upos => wire.len(); ubody.as_slice() => b"hello".as_slice(); utrls => exp_trls.clone());
        }
    }

    #[test] fn unified_request_method_into_header_pair_framing_and_non_chunked_trailers() {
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

    #[test] fn p1_error_latching_premature_eof_and_rfc9112_response_framing() {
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

    #[test] fn max_trailer_line_boundary_accounting() {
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
                    all_err(&wire_crlf, cfg, E::MalformedTrailer); all_err(&wire_lf, ns, E::MalformedTrailer);
                    eq!(TrailerIter::new(&trl_crlf, cfg).next() => Some(Err(E::MalformedTrailer)); TrailerIter::new(&trl_lf, ns).next() => Some(Err(E::MalformedTrailer)));
                }
            }
        }
    }

    #[test] fn no_duplicate_trailer_cb_on_overhead_error() {
        let (wire, cfg, mut seen) = (overhead_trl_wire(), BodyConfig::new(), Vec::new());
        assert_eq!(decode_chunked_with_trailer_cb(&wire, &cfg, |_| {}, |t| seen.push(t.name.to_vec())), Err(E::OverheadTooLarge));
        assert_unique_names(&seen);
        let (err, sseen) = drive_trl_err(&mut ChunkedDecoder::new(cfg), &wire, |d, b, cb| d.step_with_trailers(b, cb));
        assert_eq!(err, E::OverheadTooLarge); assert_unique_names(&sseen);
    }

    #[test] fn chunk_extension_combined_bws_budget() {
        let (cfg8, ok8) = (BodyConfig::new().with_max_extension(8), b"5    ;123\r\nhello\r\n0\r\n\r\n");
        eq!(decode_chunked_with(ok8, &cfg8, |_| {}) => Ok(ok8.len()); drive_ch(ok8, cfg8, 1).unwrap().0.as_slice() => b"hello".as_slice(); drive_ip(ok8, cfg8, 1).unwrap().0.as_slice() => b"hello".as_slice(); decode_chunked_in_place(&mut ok8.to_vec(), &cfg8).unwrap().decoded_len => 5);
        for_cases!(
            |w: &[u8], cf| { all_err(w, cf, E::MalformedChunkExtension); };
            b"5    ;1234\r\nhello\r\n0\r\n\r\n", cfg8; b"5    ;a\r\nhello\r\n0\r\n\r\n", BodyConfig::new().with_max_extension(4); b"1;\r\nX\r\n0\r\n\r\n", BodyConfig::new().with_max_extension(0);
            b"1;a\r\nX\r\n0\r\n\r\n", BodyConfig::new().with_max_extension(1); b"1;a\r\nX\r\n1;a\r\nY\r\n0\r\n\r\n", BodyConfig::new().with_max_extension(2).with_max_total_ext_bytes(3);
        );
        assert_eq!(decode_chunked_with(b"1;a\r\nX\r\n0\r\n\r\n", &BodyConfig::new().with_max_extension(2), |_| {}), Ok(13));
    }

    #[test] fn swar_validate_token_name_exhaustive() {
        let is_tchar = |b: u8| matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z');
        assert_eq!(marbhttp_body::validate_token_name(b""), None);
        for len in 1..=32usize {
            let mut buf = vec![b'a'; len];
            for b in 0u8..=255 { for pos in [0, len / 2, len - 1] { buf.fill(b'a'); buf[pos] = b; assert_eq!(marbhttp_body::validate_token_name(&buf), is_tchar(b).then_some(b == b'_'), "len={len} pos={pos} b=0x{b:02x}"); } }
        }
        [0x00u8, 0x1F, 0x20, 0x2C, 0x2D, 0x2E, 0x2F, 0x30, 0x39, 0x3A, 0x40, 0x41, 0x5A, 0x5B, 0x5F, 0x60, 0x61, 0x7A, 0x7B, 0x7F, 0x80, 0xFF].into_iter().for_each(|a| {
            [0x00u8, 0x2D, 0x30, 0x39, 0x41, 0x5A, 0x5F, 0x61, 0x7A, 0x7F, 0x80, 0xFF].into_iter().for_each(|b| assert_eq!(marbhttp_body::validate_token_name(&[a, b, b'X', b'-', b'9', b'z', b'A', b'0']), (is_tchar(a) && is_tchar(b)).then_some(a == b'_' || b == b'_'), "a=0x{a:02x} b=0x{b:02x}"));
        });
    }

    #[test] fn large_buffered_chunked_over_100kib_dos_budget() {
        let mut wire = Vec::with_capacity(140_000);
        (0..132).for_each(|_| wire.extend_from_slice(&[b"400\r\n".as_slice(), &[b'x'; 1024], b"\r\n"].concat()));
        wire.extend_from_slice(b"0\r\n\r\n");
        let (cfg, mut total) = (BodyConfig::new(), 0usize);
        eq!(decode_chunked_with(&wire, &cfg, |s| total += s.len()) => Ok(wire.len()); total => 132 * 1024; decode_chunked_with(&wire, &BodyConfig::new().with_max_body(132 * 1024 - 1), |_| {}) => Err(E::BodyTooLarge));
        let trl_wire = b"5\r\nhello\r\n0\r\nX-One: 1234567890abcdef\r\nX-Two: 1234567890abcdef\r\n\r\n";
        let (_, cur, got) = drive_trl(&mut BodyDecoder::new(F::Chunked, cfg).unwrap(), trl_wire, trl_wire.len(), |d, b, cb| d.step_with_trailers(b, cb));
        eq!(cur => trl_wire.len(); got => vec![(b"X-One".to_vec(), b"1234567890abcdef".to_vec()), (b"X-Two".to_vec(), b"1234567890abcdef".to_vec())]);
    }

    #[test] fn cycle20_wave1_cumulative_budgets_and_incremental_parsing() {
        let def = BodyConfig::new();
        let (ext_ok, ext_bad, cfg_ext) = (b"1;abcd\r\na\r\n1;abcd\r\nb\r\n1;abcd\r\nc\r\n0\r\n\r\n", b"1;abcd\r\na\r\n1;abcd\r\nb\r\n1;abcd\r\nc\r\n1;abcd\r\nd\r\n0\r\n\r\n", BodyConfig::new().with_max_extension(8).with_max_total_ext_bytes(15));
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
                    Ok(Step::Data { consumed, .. } | Step::Incomplete { consumed }) => { assert!(consumed > 0 || end < ext_partial_bad.len(), "stalled"); pos += consumed; if consumed == 0 { break d.step(&ext_partial_bad[pos..]).unwrap_err(); } }
                    Ok(Step::End { .. }) => panic!("expected error"), Err(e) => break e,
                }
            };
            assert_eq!(err, E::MalformedChunkExtension);
        }
        let (trl_24, trl_36, cfg_trl) = (b"1\r\na\r\n0\r\nX-A: 12345\r\nX-B: 67890\r\n\r\n", b"1\r\na\r\n0\r\nX-A: 12345\r\nX-B: 67890\r\nX-C: abcde\r\n\r\n", BodyConfig::new().with_max_trailer_line(32).with_max_total_trailer_bytes(24));
        eq!(decode_chunked_with(trl_24, &cfg_trl, |_| {}) => Ok(trl_24.len()); decode_chunked_with_trailers(trl_24, &cfg_trl, |_| {}).unwrap().consumed => trl_24.len(); decode_chunked_in_place(&mut trl_24.to_vec(), &cfg_trl).unwrap().consumed => trl_24.len(); TrailerIter::new(b"X-A: 12345\r\nX-B: 67890\r\n", cfg_trl).collect::<Result<Vec<_>, _>>().unwrap().len() => 2; TrailerIter::new(b"X-A: 12345\r\nX-B: 67890\r\nX-C: abcde\r\n", cfg_trl).collect::<Result<Vec<_>, _>>() => Err(E::MalformedTrailer));
        [1usize, 3, 7, trl_24.len()].into_iter().for_each(|s| eq!(drive_ch(trl_24, cfg_trl, s).unwrap().2 => b"X-A: 12345\r\nX-B: 67890\r\n".to_vec(); drive_ip(trl_24, cfg_trl, s).unwrap().2 => b"X-A: 12345\r\nX-B: 67890\r\n".to_vec()));
        all_err(trl_36, cfg_trl, E::MalformedTrailer);
    }

    #[test] fn cycle20_wave1_size_hint_and_constant_memory_trailer_drain() {
        let (cfg, mut out) = (BodyConfig::new().with_max_body(100), [0u8; 16]);
        let (mut cl_d, mut cl_e, mut cd, mut ch, mut ip) = (ClDecoder::new(10, cfg).unwrap(), ClEncoder::new(5), CloseDelimitedDecoder::new(BodyConfig::new().with_max_body(50)), ChunkedDecoder::new(cfg), InPlaceChunkedDecoder::new(cfg));
        let (nb, mut bd_cl, mut be_ch) = (BodyDecoder::new(F::NoBody, cfg).unwrap(), BodyDecoder::new(F::ContentLength(4), cfg).unwrap(), BodyEncoder::new(F::Chunked));
        let mut sink = SliceSink::new(&mut out);
        eq!(cl_d.size_hint() => SizeHint { lower: 10, upper: Some(10) }; cl_d.size_hint().exact() => Some(10); cl_d.step(b"1234").unwrap() => Step::Data { data: b"1234", consumed: 4 }; cl_d.size_hint().exact() => Some(6); cl_d.step(b"567890").unwrap() => Step::Data { data: b"567890", consumed: 6 }; cl_d.step(b"").unwrap() => Step::End { trailers: &[], consumed: 0 }; cl_d.size_hint().exact() => Some(0); cl_e.size_hint().exact() => Some(5); cl_e.write(b"ab", &mut sink).unwrap() => 2; cl_e.size_hint().exact() => Some(3); cl_e.write(b"cde", &mut sink).unwrap() => 3; cl_e.size_hint().exact() => Some(0); cd.size_hint() => SizeHint { lower: 0, upper: Some(50) }; cd.size_hint().exact() => None; cd.step(b"hello").is_ok() => true; cd.size_hint() => SizeHint { lower: 0, upper: Some(45) }; cd.finish_eof().is_ok() => true; cd.size_hint().exact() => Some(0); ch.size_hint() => SizeHint { lower: 0, upper: Some(100) }; ch.step(b"5\r\nhe").unwrap() => Step::Data { data: b"he", consumed: 5 }; ch.size_hint() => SizeHint { lower: 3, upper: Some(98) }; ch.step(b"llo\r\n0\r\n\r\n").unwrap() => Step::Data { data: b"llo", consumed: 5 }; ch.size_hint() => SizeHint { lower: 0, upper: Some(95) }; ch.step(b"0\r\n\r\n").unwrap() => Step::End { trailers: &[], consumed: 5 }; ch.size_hint().exact() => Some(0); ip.size_hint() => SizeHint { lower: 0, upper: Some(100) }; ip.step(&mut b"5\r\nhe".to_vec()).is_ok() => true; ip.size_hint() => SizeHint { lower: 3, upper: Some(98) }; ip.step(&mut b"llo\r\n0\r\n\r\n".to_vec()).is_ok() => true; ip.size_hint().exact() => Some(0); nb.size_hint().exact() => Some(0); bd_cl.size_hint().exact() => Some(4); bd_cl.step(b"ab").is_ok() => true; bd_cl.size_hint().exact() => Some(2); be_ch.size_hint() => SizeHint { lower: 0, upper: None }; be_ch.finish(&mut SliceSink::new(&mut out)).is_ok() => true; be_ch.size_hint().exact() => Some(0));
        let wire = b"3\r\nabc\r\n0\r\nX-One: 111111\r\nX-Two: 222222\r\nX-Three: 333333\r\n\r\n";
        let (mut d, mut pos, mut steps, mut win) = (BodyDecoder::new(F::Chunked, BodyConfig::new()).unwrap(), 0usize, 0usize, 6usize);
        loop {
            match d.drain(&wire[pos..(pos + win).min(wire.len())], 64).unwrap() {
                DrainStep::Done { consumed } => { assert_eq!(pos + consumed, wire.len()); break; }
                DrainStep::Incomplete { consumed } => { steps += usize::from(pos >= 11 && consumed > 0); (pos, win) = if consumed == 0 { (pos, win + 6) } else { (pos + consumed, 6) }; }
                DrainStep::LimitExceeded { .. } => panic!("unexpected limit"),
            }
        }
        assert!(d.is_done() && steps >= 2, "expected incremental trailer drain progress, got {steps}");
    }

    #[test] fn cycle20_wave1_authoritative_keep_alive_and_resumable_trailers() {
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
        while !vt.is_empty() { let flat = vt.slices().concat(); v_out.extend_from_slice(&flat[..3.min(flat.len())]); vt.advance(3.min(flat.len())); }
        assert!(v_out == b"0\r\nX-Digest: sha256=abc\r\n\r\n" && rt_vec.next_vectored().unwrap().is_none() && rt_vec.is_finished());
        let trls = [(b"X-One".as_slice(), b"1111".as_slice()), (b"X-Two".as_slice(), b"222222".as_slice())];
        for sink_cap in [1usize, 4, 16, 64] {
            let (mut enc, mut wire, mut chunk_buf) = (ChunkedEncoder::new(), Vec::new(), [0u8; 32]);
            let mut cs = SliceSink::new(&mut chunk_buf); enc.write_chunk(b"hello", &mut cs).unwrap(); wire.extend_from_slice(cs.as_slice());
            let (mut rt, mut scratch) = (enc.resumable_trailers(&trls).unwrap(), vec![0u8; sink_cap]);
            while !rt.is_finished() { let mut s = SliceSink::new(&mut scratch); assert!(rt.step(&mut s).unwrap() > 0); wire.extend_from_slice(s.as_slice()); }
            eq!(wire.as_slice() => b"5\r\nhello\r\n0\r\nX-One: 1111\r\nX-Two: 222222\r\n\r\n".as_slice(); rt.wire_written() => 33; enc.is_finished() => true; drive_ch(&wire, BodyConfig::new(), 5).unwrap().0 => b"hello".to_vec());
        }
        assert_eq!(BodyEncoder::new(F::ContentLength(0)).resumable_trailers(&trls).err(), Some(EncodeError::InvalidFraming));
    }

    #[test] fn cycle20_wave4_atomic_resumable_split_trl_inplace_and_expect100() {
        let (bad_trls, mut buf) = ([(b"X-Ok".as_slice(), b"good".as_slice()), (b"X-Bad\r\n".as_slice(), b"v".as_slice())], [0u8; 64]);
        let (mut rt1, mut rt2, mut s) = (ResumableTrailerEncoder::new(&bad_trls), ResumableTrailerEncoder::new(&bad_trls), SliceSink::new(&mut buf));
        eq!(rt1.step(&mut s) => Err(EE::InvalidTrailerName); s.as_slice().len() => 0; rt1.wire_written() => 0; rt2.next_vectored().map(|_| ()) => Err(EE::InvalidTrailerName); rt2.wire_written() => 0);
        let (trl_wire, cfg_line, cfg_tot) = (b"0\r\nX-A: 1234567890\r\nX-B: 1234567890\r\n\r\n", BodyConfig::new().with_max_trailer_line(14), BodyConfig::new().with_max_total_trailer_bytes(30));
        for win in [1usize, 3, 7, 15, usize::MAX] { eq!(drive_ch(trl_wire, cfg_line, win) => Err(E::MalformedTrailer); drive_ch(trl_wire, cfg_tot, win) => Err(E::MalformedTrailer)); }
        let ip_wire = b"5\r\nhello\r\n0\r\nX-One: 1111111111\r\nX-Two: 2222222222\r\nX-Three: 3333333\r\n\r\n";
        let exp_trls = vec![(b"X-One".to_vec(), b"1111111111".to_vec()), (b"X-Two".to_vec(), b"2222222222".to_vec()), (b"X-Three".to_vec(), b"3333333".to_vec())];
        for cap in [20usize, 24, 32, 128] { assert_eq!(drive_ip_trl(ip_wire, BodyConfig::new(), cap), (b"hello".to_vec(), ip_wire.len(), exp_trls.clone())); }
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
}

#[cfg(feature = "std")]
mod body_reader_trailers_drain {

    use std::io::{self, Cursor, ErrorKind, Read};

    use marbhttp_body::{BodyConfig, BodyDecoder, BodyError, BodyReader, Framing, Step};
    use marbhttp_header_secure::compact_items;

    compact_items! {
        struct DripReader<'a> { data: &'a [u8], pos: usize, step: usize }
        impl<'a> DripReader<'a> { fn new(data: &'a [u8], step: usize) -> Self { Self { data, pos: 0, step } } }
        impl Read for DripReader<'_> { fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> { if self.pos >= self.data.len() { return Ok(0); } let n = (self.data.len() - self.pos).min(self.step).min(buf.len()); buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]); self.pos += n; Ok(n) } }
        fn collect_remaining<R: Read, P: marbhttp_body::BodyPolicy, const BUF: usize>(reader: BodyReader<R, P, BUF>) -> Vec<u8> { let mut rem = reader.buffered().to_vec(); let (mut inner, _) = reader.into_inner(); inner.read_to_end(&mut rem).unwrap(); rem }
        struct FlakyIntrReader<'a> { data: &'a [u8], pos: usize, intr_every: usize, calls: usize }
        impl<'a> FlakyIntrReader<'a> { fn new(data: &'a [u8], intr_every: usize) -> Self { Self { data, pos: 0, intr_every, calls: 0 } } }
        impl Read for FlakyIntrReader<'_> { fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> { self.calls += 1; if self.intr_every > 0 && self.calls % self.intr_every == 1 { return Err(io::Error::new(ErrorKind::Interrupted, "simulated EINTR")); } else if self.pos >= self.data.len() { return Ok(0); } let n = (self.data.len() - self.pos).min(buf.len()); buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]); self.pos += n; Ok(n) } }

        #[test] fn body_reader_preserves_trailers_and_take_trailers() {
            let wire = b"5\r\nhello\r\n0\r\nX-Digest: sha256=abc\r\nServer-Timing: db;dur=5\r\n\r\nGET /next HTTP/1.1\r\n";
            let mut reader: BodyReader<_> = BodyReader::new(DripReader::new(wire, 7), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
            let mut body = Vec::new(); reader.read_to_end(&mut body).unwrap();
            assert_eq!(body, b"hello");
            assert_eq!(reader.trailers(), &[(b"X-Digest".to_vec(), b"sha256=abc".to_vec()), (b"Server-Timing".to_vec(), b"db;dur=5".to_vec())]);
            let taken = reader.take_trailers(); assert!(taken.len() == 2 && reader.trailers().is_empty());
            assert_eq!(collect_remaining(reader), b"GET /next HTTP/1.1\r\n");
        }

        #[test] fn body_reader_spills_valid_8kib_trailer_line_and_16kib_block_with_default_4k_buf() {
            let (val1, val2) = (vec![b'a'; 8185], vec![b'b'; 8180]);
            let wire = [b"3\r\nabc\r\n0\r\nX-Big: ".as_slice(), &val1, b"\r\nX-Two: ", &val2, b"\r\n\r\nNEXT"].concat();
            let mut reader: BodyReader<_> = BodyReader::new(Cursor::new(wire), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
            let mut body = Vec::new(); reader.read_to_end(&mut body).unwrap();
            assert_eq!((body.as_slice(), reader.trailers().len()), (b"abc".as_slice(), 2));
            assert_eq!((&reader.trailers()[0], &reader.trailers()[1]), (&(b"X-Big".to_vec(), val1), &(b"X-Two".to_vec(), val2)));
            assert_eq!(collect_remaining(reader), b"NEXT");
        }

        #[test] fn body_reader_rejects_trailer_line_over_policy_limit() {
            let wire = [b"0\r\nX-Big: ".as_slice(), &vec![b'z'; 8186], b"\r\n\r\n"].concat();
            let mut reader: BodyReader<_> = BodyReader::new(Cursor::new(wire), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
            let mut body = Vec::new(); assert_eq!(reader.read_to_end(&mut body).unwrap_err().kind(), ErrorKind::InvalidData);
        }

        #[test] fn body_reader_with_prefill_le_and_gt_buf_preserves_order() {
            let mut r1 = BodyReader::<_, BodyConfig, 16>::with_prefill(Cursor::new(b"worldPIPELINED".as_slice()), BodyDecoder::new(Framing::ContentLength(10), BodyConfig::new()).unwrap(), b"hello");
            let mut o1 = Vec::new(); r1.read_to_end(&mut o1).unwrap();
            assert!(o1 == b"helloworld" && r1.buffered().is_empty() && collect_remaining(r1) == b"PIPELINED");
            let mut r2 = BodyReader::<_, BodyConfig, 8>::with_prefill(Cursor::new(b"HTTP/1.1\r\n".as_slice()), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap(), b"5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\nGET /2 ");
            let mut o2 = Vec::new(); r2.read_to_end(&mut o2).unwrap();
            assert_eq!((o2.as_slice(), r2.buffered()), (b"helloworld".as_slice(), b"GET /2 ".as_slice()));
            let mut r3 = BodyReader::<_, BodyConfig, 8>::with_prefill(Cursor::new(b"abcdef\r\n0\r\n\r\nTAIL".as_slice()), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap(), b"10\r\n0123456789");
            let mut o3 = Vec::new(); r3.read_to_end(&mut o3).unwrap();
            assert_eq!((o3.as_slice(), collect_remaining(r3).as_slice()), (b"0123456789abcdef".as_slice(), b"TAIL".as_slice()));
        }

        #[test] fn body_reader_drain_keep_alive_pipelined_and_edge_cases() {
            let wire = b"5\r\nhello\r\n5\r\nworld\r\n0\r\nX-T: 1\r\n\r\nGET /keepalive HTTP/1.1\r\n";
            let mut reader: BodyReader<_> = BodyReader::new(DripReader::new(wire, 9), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
            let mut first = [0u8; 3]; assert_eq!((reader.read(&mut first).unwrap(), &first), (3, b"hel"));
            assert!(reader.drain(128).unwrap() && reader.decoder().can_keep_alive() && collect_remaining(reader) == b"GET /keepalive HTTP/1.1\r\n");
            let mut r_b: BodyReader<_> = BodyReader::new(Cursor::new(vec![b'x'; 100]), BodyDecoder::new(Framing::ContentLength(100), BodyConfig::new()).unwrap());
            assert!(!r_b.drain(16).unwrap() && !r_b.decoder().is_done());
            let mut r_c: BodyReader<_> = BodyReader::new(Cursor::new(b"abc".as_slice()), BodyDecoder::new(Framing::CloseDelimited, BodyConfig::new()).unwrap());
            assert!(!r_c.drain(64).unwrap());
            let mut r_e: BodyReader<_> = BodyReader::new(Cursor::new(b"ZZZ\r\n".as_slice()), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
            assert!(r_e.read(&mut [0u8; 8]).is_err() && !r_e.drain(64).unwrap());
        }

        #[test] fn body_reader_slice_window_and_direct_read_bypass_boundaries() {
            let mut payload = Vec::new(); for i in 0..64u8 { payload.extend_from_slice(&[i; 64]); }
            let mut wire = payload.clone(); wire.extend_from_slice(b"GET /next HTTP/1.1\r\n");
            let mut reader = BodyReader::<_, BodyConfig, 64>::new(FlakyIntrReader::new(&wire, 2), BodyDecoder::new(Framing::ContentLength(payload.len() as u64), BodyConfig::new()).unwrap());
            let (mut out, mut got) = (vec![0u8; 128], Vec::new());
            loop { let n = reader.read(&mut out).unwrap(); if n == 0 { break; } got.extend_from_slice(&out[..n]); }
            assert!(got == payload && reader.buffered().is_empty() && collect_remaining(reader) == b"GET /next HTTP/1.1\r\n");

            let mut rt = BodyReader::<_, BodyConfig, 64>::new(Cursor::new(b"helloPIPELINED".as_slice()), BodyDecoder::new(Framing::ContentLength(5), BodyConfig::new()).unwrap());
            let mut sm = [0u8; 8]; assert_eq!(rt.read(&mut sm).unwrap(), 5); assert_eq!(&sm[..5], b"hello"); assert_eq!(rt.read(&mut sm).unwrap(), 0);
            assert!(rt.buffered().is_empty() && collect_remaining(rt) == b"PIPELINED");

            let mut re = BodyReader::<_, BodyConfig, 16>::new(Cursor::new(b"short".as_slice()), BodyDecoder::new(Framing::ContentLength(32), BodyConfig::new()).unwrap());
            let mut big = [0u8; 32]; assert_eq!((re.read(&mut big).unwrap(), re.read(&mut big).unwrap_err().kind()), (5, ErrorKind::InvalidData));

            let mut rc = BodyReader::<_, BodyConfig, 16>::with_prefill(Cursor::new(b"0123456789abcdef\r\n0\r\n\r\nNEXT".as_slice()), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap(), b"10\r\n");
            let mut bc = [0u8; 32]; assert_eq!(rc.read(&mut bc).unwrap(), 16); assert_eq!(&bc[..16], b"0123456789abcdef"); assert_eq!(rc.read(&mut bc).unwrap(), 0);
            assert_eq!(collect_remaining(rc), b"NEXT");

            let mut rw = BodyReader::<_, BodyConfig, 8>::with_prefill(Cursor::new(b"".as_slice()), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap(), b"10\r\n0123456789abcdef\r\n0\r\n\r\nPIPE");
            let (mut tiny, mut dec_out) = ([0u8; 3], Vec::new());
            loop { let n = rw.read(&mut tiny).unwrap(); if n == 0 { break; } dec_out.extend_from_slice(&tiny[..n]); }
            assert_eq!((dec_out.as_slice(), rw.buffered()), (b"0123456789abcdef".as_slice(), b"PIPE".as_slice()));

            let mut rm = BodyReader::<_, BodyConfig, 8>::with_prefill(Cursor::new(b"".as_slice()), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap(), b"10\r\n0123456789abcdef\r\n0\r\n\r\n");
            assert_eq!((rm.read(&mut tiny).unwrap(), &tiny), (3, b"012"));
            assert!(rm.drain(64).unwrap() && rm.buffered().is_empty());
        }

        #[test] fn body_reader_close_delimited_max_body_exact_and_overflow() {
            let cfg = BodyConfig::new().with_max_body(10);
            let mut r_ok = BodyReader::<_, BodyConfig, 4>::new(Cursor::new(b"0123456789".as_slice()), BodyDecoder::new(Framing::CloseDelimited, cfg).unwrap());
            let mut out = Vec::new(); r_ok.read_to_end(&mut out).unwrap();
            assert!(out == b"0123456789" && r_ok.decoder().is_done());
            let mut r_ov = BodyReader::<_, BodyConfig, 4>::new(Cursor::new(b"0123456789X".as_slice()), BodyDecoder::new(Framing::CloseDelimited, cfg).unwrap());
            let mut buf = [0u8; 16]; assert_eq!((r_ov.read(&mut buf).unwrap(), &buf[..10]), (10, b"0123456789".as_slice()));
            assert!(r_ov.read(&mut buf).unwrap_err().kind() == ErrorKind::InvalidData && r_ov.decoder().is_errored());
        }

        #[test] fn body_decoder_step_variable_chunks_partial_trailers_overhead_and_latching() {
            let (mut wire, mut expected) = (Vec::new(), Vec::new());
            for (idx, &sz) in [64usize, 128, 73, 256, 19, 512, 100, 333].iter().enumerate() {
                let chunk = vec![b'a' + (idx as u8 % 26); sz];
                wire.extend_from_slice(format!("{sz:x}\r\n").as_bytes()); wire.extend_from_slice(&chunk); wire.extend_from_slice(b"\r\n"); expected.extend_from_slice(&chunk);
            }
            wire.extend_from_slice(b"0\r\nX-Check: ok\r\n\r\n");
            for split in [wire.len(), 37, 113, 256] {
                let (mut dec, mut pos, mut out, mut trailers) = (BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap(), 0, Vec::new(), Vec::new());
                while !dec.is_done() {
                    let end = (pos + split).min(wire.len());
                    match dec.step(&wire[pos..end]).unwrap() {
                        Step::Data { data, consumed } => { out.extend_from_slice(data); pos += consumed; }
                        Step::End { trailers: t, consumed } => { trailers.extend_from_slice(t); pos += consumed; }
                        Step::Incomplete { consumed } => { pos += consumed; assert!(end < wire.len(), "unexpected Incomplete at end of buffer"); }
                    }
                }
                assert_eq!((out.as_slice(), trailers.as_slice(), pos), (expected.as_slice(), b"X-Check: ok\r\n".as_slice(), wire.len()));
            }
            let mut dec_err = BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap();
            assert_eq!((dec_err.step(b"GG\r\n"), dec_err.step(b"5\r\nhello\r\n0\r\n\r\n"), dec_err.is_errored()), (Err(BodyError::MalformedChunkSize), Err(BodyError::MalformedChunkSize), true));
        }
    }
}

mod wave9g_ergonomics {
    use marbhttp_body::multipart::{
        decode_rfc8187_utf8, extract_multipart_boundary, parse_content_disposition, unescape_quoted_string, MultipartConfig, MultipartDecoder, MultipartEncoder, MultipartError, MultipartStep,
    };
    use marbhttp_body::{BodyConfig, BodyDecoder, BodyEncoder, BodyError, Framing, RequestMethod, SliceSink, Step};
    use marbhttp_header_secure::{compact_items, SecureMetadata, SecureOutcome, SecureResponseOutcome, Span};

    compact_items! {
        #[test] fn extract_multipart_boundary_and_from_content_type_matrix() {
            for &(ct, exp) in &[
                (b"multipart/form-data; boundary=abc123".as_slice(), b"abc123".as_slice()), (b"MULTIPART/FORM-DATA; BOUNDARY=\"quoted-bnd\"", b"quoted-bnd"),
                (b"multipart/mixed; charset=utf-8; boundary=\"a-b_c\"; foo=bar", b"a-b_c"), (b"multipart/byteranges; boundary=\"----WebKitFormBoundary'()+_,-./:=?\"", b"----WebKitFormBoundary'()+_,-./:=?"),
                (b"multipart/form-data; boundary=\"a b\"", b"a b"), (b"multipart/form-data;\t boundary=\"x\"", b"x"),
            ] { assert_eq!((extract_multipart_boundary(ct, 70).unwrap(), MultipartDecoder::from_content_type(ct, MultipartConfig::new()).unwrap().boundary()), (exp, exp)); }
            let escaped_ct = b"multipart/form-data; boundary=\"a\\-b\"";
            assert_eq!((extract_multipart_boundary(escaped_ct, 70), MultipartDecoder::from_content_type(escaped_ct, MultipartConfig::new()).unwrap().boundary()), (Err(MultipartError::InvalidBoundary), b"a-b".as_slice()));
            let long_ct = [b"multipart/form-data; boundary=".as_slice(), &[b'x'; 71]].concat();
            for &ct in &[
                b"".as_slice(), b"text/plain; boundary=abc", b"multipart/; boundary=abc", b"multipart/form-data", b"multipart/form-data; charset=utf-8",
                b"multipart/form-data; boundary=", b"multipart/form-data; boundary=\"\"", b"multipart/form-data; boundary=abc; boundary=def",
                b"multipart/form-data; boundary=abc; BOUNDARY=abc", b"multipart/form-data; boundary=abc def", b"multipart/form-data; boundary=a;b=c; boundary=d",
                b"multipart/form-data; boundary=\"unclosed", b"multipart/form-data; boundary=\"trailing \"", b"multipart/form-data; boundary=\"ok\"garbage",
                b"multipart/form-data; boundary=bad(tspecial)", b"multipart/form-data; boundary=bad\x01ctl", b"multipart/form-data; boundary=\"bad\x7fctl\"",
                b"multipart/form-data; boundary=\"bad\\\"", long_ct.as_slice(),
            ] { assert_eq!((extract_multipart_boundary(ct, 70), MultipartDecoder::from_content_type(ct, MultipartConfig::new()).unwrap_err()), (Err(MultipartError::InvalidBoundary), MultipartError::InvalidBoundary), "ct={ct:?}"); }
            assert_eq!(extract_multipart_boundary(b"multipart/form-data; boundary=abcd", 3), Err(MultipartError::InvalidBoundary));
        }

        #[test] fn rfc8187_and_quoted_filename_decoding_and_precedence() {
            let (mut out, mut small) = ([0u8; 128], [0u8; 4]);
            assert_eq!(decode_rfc8187_utf8(b"UTF-8''caf%C3%A9%20%F0%9F%93%84.pdf", &mut out).unwrap(), "café 📄.pdf"); assert_eq!(decode_rfc8187_utf8(b"utf-8'en-US'hello%20world.txt", &mut out).unwrap(), "hello world.txt");
            for bad in [b"ISO-8859-1''%A3.txt".as_slice(), b"UTF-8'no-second-quote", b"UTF-8''bad%2", b"UTF-8''bad%ZZ.txt", b"UTF-8''%FF%FE.bin", b"UTF-8''bad space.txt"] { assert_eq!(decode_rfc8187_utf8(bad, &mut out), Err(MultipartError::InvalidContentDisposition)); }
            assert_eq!(decode_rfc8187_utf8(b"UTF-8''abcdef", &mut small), Err(MultipartError::SinkOverflow)); assert_eq!(unescape_quoted_string(br#"a\"b\\c"#, &mut out).unwrap(), br#"a"b\c"#);
            assert_eq!(unescape_quoted_string(b"dangling\\", &mut out), Err(MultipartError::InvalidContentDisposition)); assert_eq!(unescape_quoted_string(b"abcdef", &mut small), Err(MultipartError::SinkOverflow));
            let cd_both = parse_content_disposition(br#"form-data; name="doc"; filename="fallback\"name.txt"; filename*=UTF-8''%E2%9C%93.txt"#).unwrap();
            assert_eq!(cd_both.decode_filename_ext(&mut out).unwrap(), Some("✓.txt")); assert_eq!(cd_both.unescape_filename(&mut out).unwrap(), Some(br#"fallback"name.txt"#.as_slice())); assert_eq!(cd_both.resolved_filename(&mut out).unwrap(), Some("✓.txt"));
            let cd_only_fn = parse_content_disposition(br#"form-data; name="doc"; filename="a\"b.txt""#).unwrap();
            assert_eq!(cd_only_fn.decode_filename_ext(&mut out), Ok(None)); assert_eq!(cd_only_fn.resolved_filename(&mut out).unwrap(), Some(r#"a"b.txt"#)); assert_eq!(parse_content_disposition(b"form-data; name=\"field\"").unwrap().resolved_filename(&mut out), Ok(None));
        }

        #[test] fn start_form_part_utf8_roundtrip_and_ctl_rollback() {
            let ct = b"multipart/form-data; boundary=\"wave9g-utf8-bnd\"";
            let (mut wire_buf, mut enc) = ([0u8; 1024], MultipartEncoder::new(extract_multipart_boundary(ct, 70).unwrap()).unwrap());
            let mut sink = SliceSink::new(&mut wire_buf);
            for bad in ["bad\r\n.txt", "bad\x00.txt"] { assert_eq!(enc.start_form_part_utf8(b"f", Some(bad), None, [], &mut sink), Err(MultipartError::InvalidField)); }
            assert_eq!((sink.as_slice().len(), enc.wire_written()), (0, 0));
            let orig_name = "résumé \"2026\" 日本語.pdf";
            enc.start_form_part_utf8(b"upload", Some(orig_name), Some(b"application/pdf"), [], &mut sink).unwrap();
            enc.write_body(b"%PDF-1.7", &mut sink).unwrap(); enc.finish(&mut sink).unwrap();
            let (wire, mut dec, mut cur, mut cd_val, mut body) = (sink.as_slice(), MultipartDecoder::from_content_type(ct, MultipartConfig::new()).unwrap(), 0, Vec::new(), Vec::new());
            loop { match dec.step(&wire[cur..]).unwrap() { MultipartStep::PartStart { consumed } | MultipartStep::HeadersEnd { consumed } | MultipartStep::PartEnd { consumed } => cur += consumed, MultipartStep::Header { name, value, consumed } => { if name.eq_ignore_ascii_case(b"Content-Disposition") { cd_val = value.to_vec(); } cur += consumed; } MultipartStep::Body { data, consumed } => { body.extend_from_slice(data); cur += consumed; } MultipartStep::Done { consumed } => { cur += consumed; break; } MultipartStep::Incomplete { .. } => panic!("unexpected incomplete") } }
            assert_eq!((cur, body.as_slice()), (wire.len(), b"%PDF-1.7".as_slice()));
            let (cd, mut resolved) = (parse_content_disposition(&cd_val).unwrap(), [0u8; 128]);
            assert!(cd.name == Some(b"upload".as_slice()) && cd.filename.is_some() && cd.filename_ext.is_some() && cd.resolved_filename(&mut resolved).unwrap() == Some(orig_name));
        }

        #[test] fn expect_417_and_keep_alive_reset_ergonomics() {
            let cfg = BodyConfig::new();
            for bad_expect in [b"".as_slice(), b"   ", b"200-ok", b"100-continue, unknown", b"100-continue; foo=bar"] { assert_eq!(BodyDecoder::from_request_headers([(b"Content-Length".as_slice(), b"5".as_slice()), (b"Expect", bad_expect)], 1, cfg).unwrap_err(), BodyError::ExpectationFailed); }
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
            req_out.expect_100_continue = true; dec.reset_from_secure_outcome(&req_out).unwrap();
            assert!(dec.expects_100_continue() && dec.step(b"xyz") == Ok(Step::Data { data: b"xyz", consumed: 3 }));
            let resp_out = SecureResponseOutcome::_from_meta(0, 1, 200, Span::default(), 0, SecureMetadata::_new(Some(2), false, None, None, false, Default::default()));
            dec.reset_from_secure_response_outcome(&resp_out, RequestMethod::Other).unwrap();
            assert!(!dec.expects_100_continue() && dec.step(b"ok") == Ok(Step::Data { data: b"ok", consumed: 2 }));
        }

        #[test] fn vectored_chunk_write_into_edges() {
            let mut enc = BodyEncoder::new(Framing::Chunked); let mut chunk = enc.frame_chunk(b"hello").unwrap();
            let (mut small, mut exact, mut rem, mut fin_buf) = ([0u8; 9], [0u8; 10], [0u8; 16], [0u8; 32]);
            assert_eq!((chunk.wire_len(), chunk.write_into(&mut small), chunk.wire_len()), (10, None, 10));
            assert_eq!((chunk.write_into(&mut exact), exact.as_slice()), (Some(10), b"5\r\nhello\r\n".as_slice()));
            chunk.advance(4); assert_eq!((chunk.write_into(&mut rem), &rem[..6]), (Some(6), b"ello\r\n".as_slice()));
            let n = enc.frame_final_chunk(b"end").unwrap().write_into(&mut fin_buf).unwrap(); assert_eq!(&fin_buf[..n], b"3\r\nend\r\n0\r\n\r\n");
        }
    }

    #[cfg(feature = "std")]
    mod std_io_tests {
        use marbhttp_body::{BodyConfig, BodyDecoder, BodyEncoder, BodyReader, BodyWriter, Framing};
        use marbhttp_header_secure::compact_items;
        use std::io::{self, Cursor, ErrorKind, Read, Write};

        compact_items! {
            struct ShortWriter { out: Vec<u8>, max_write: usize }
            impl Write for ShortWriter { fn write(&mut self, buf: &[u8]) -> io::Result<usize> { let n = buf.len().min(self.max_write); self.out.extend_from_slice(&buf[..n]); Ok(n) } fn flush(&mut self) -> io::Result<()> { Ok(()) } }
            #[test] fn body_reader_chunked_cl_close_delimited_pipelining_and_tiny_reads() {
                let wire = b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trl: 1\r\n\r\nGET /next HTTP/1.1\r\n";
                let mut reader = BodyReader::<_, _, 64>::new(Cursor::new(&wire[..]), BodyDecoder::new(Framing::Chunked, BodyConfig::new()).unwrap());
                let (mut out, mut small) = (Vec::new(), [0u8; 2]);
                loop { let n = reader.read(&mut small).unwrap(); if n == 0 { break; } out.extend_from_slice(&small[..n]); }
                assert!(out == b"hello world" && reader.decoder().is_done() && reader.buffered() == b"GET /next HTTP/1.1\r\n");
                let mut r_cl = BodyReader::<_, _, 32>::new(Cursor::new(b"short".as_slice()), BodyDecoder::new(Framing::ContentLength(10), BodyConfig::new()).unwrap());
                let mut tmp = Vec::new(); assert_eq!((r_cl.read_to_end(&mut tmp).unwrap_err().kind(), tmp.as_slice()), (ErrorKind::InvalidData, b"short".as_slice()));
                let mut r_cd = BodyReader::<_, _, 16>::new(Cursor::new(b"until-eof".as_slice()), BodyDecoder::new(Framing::CloseDelimited, BodyConfig::new()).unwrap());
                let mut cd_out = Vec::new(); r_cd.read_to_end(&mut cd_out).unwrap(); assert_eq!(cd_out, b"until-eof");
            }
            #[test] fn body_writer_chunked_cl_short_writes_and_trailers() {
                let mut w = BodyWriter::new(ShortWriter { out: Vec::new(), max_write: 3 }, BodyEncoder::new(Framing::Chunked));
                w.write_all(b"hello").unwrap(); w.write_all(b" world").unwrap(); w.flush().unwrap();
                assert_eq!(w.finish_with_trailers([(b"X-Digest".as_slice(), b"ok".as_slice())]).unwrap().out, b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Digest: ok\r\n\r\n");
                let mut w_cl = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::ContentLength(5)));
                w_cl.write_all(b"abc").unwrap(); assert_eq!(w_cl.write(b"def").unwrap_err().kind(), ErrorKind::InvalidInput);
                let mut w_cl2 = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::ContentLength(5)));
                w_cl2.write_all(b"abc").unwrap(); assert_eq!(w_cl2.finish().unwrap_err().kind(), ErrorKind::InvalidInput);
                let mut w_ok = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::ContentLength(5)));
                w_ok.write_all(b"hello").unwrap(); assert_eq!(w_ok.finish().unwrap(), b"hello");
            }
        }
    }
}

mod wave16_guards {
    use marbhttp_body::{
        decode_chunked_in_place, decode_chunked_with, decode_chunked_with_trailers,
        form::{FormConfig, FormDecoder, FormEncoder, FormError, FormStep},
        multipart::{parse_content_disposition, FieldRule, FormPartSpec, MultipartConfig, MultipartDecoder, MultipartEncoder, MultipartError, MultipartFieldRules, MultipartStep},
        sse::{SseConfig, SseDecoder, SseEncoder, SseError, SseStep},
        BodyConfig, BodyDecoder, BodyError, ChunkedDecoder, DrainStep, Framing, InPlaceChunkedDecoder, Step, TrailerIter,
    };
    use marbhttp_header_secure::SliceSink;

    use super::test_sink::TestSink;

    #[test]
    fn sse_incremental_cursor_split_and_long_unknown_field() {
        // 4 KiB data line fed 16 bytes at a time, plus 4 KiB unknown field without colon
        let mut wire = Vec::new();
        wire.extend_from_slice(b"data: ");
        wire.extend(core::iter::repeat_n(b'a', 4096));
        wire.extend_from_slice(b"\r\n");
        wire.extend(core::iter::repeat_n(b'z', 4096));
        wire.extend_from_slice(b"\nretry: 1500\n\n");

        let cfg = SseConfig::new().with_max_line_bytes(8192).with_max_event_bytes(16384);
        for chunk in [1usize, 16, 64, wire.len()] {
            let mut dec = SseDecoder::new(cfg);
            let (mut cur, mut avail, mut got_data, mut got_retry, mut dispatched) = (0usize, chunk.min(wire.len()), Vec::new(), None, false);
            loop {
                match dec.step(&wire[cur..avail]).unwrap() {
                    SseStep::Data { data, consumed } => {
                        got_data.extend_from_slice(data);
                        cur += consumed;
                    }
                    SseStep::Retry { millis, consumed } => {
                        got_retry = Some(millis);
                        cur += consumed;
                    }
                    SseStep::Dispatch { consumed } => {
                        dispatched = true;
                        cur += consumed;
                    }
                    SseStep::Incomplete { consumed } => {
                        cur += consumed;
                        if avail >= wire.len() {
                            break;
                        }
                        avail = (avail + chunk).min(wire.len());
                    }
                    SseStep::EventType { consumed, .. } | SseStep::Id { consumed, .. } | SseStep::Comment { consumed, .. } => {
                        cur += consumed;
                    }
                }
                avail = avail.max(cur);
            }
            assert_eq!(got_data.len(), 4096);
            assert_eq!(got_retry, Some(1500));
            assert!(dispatched);
            dec.finish_eof().unwrap();
        }

        // LineTooLong triggers incrementally without waiting for newline
        let mut dec = SseDecoder::new(SseConfig::new().with_max_line_bytes(10));
        assert_eq!(dec.step(b"data: 1234"), Ok(SseStep::Incomplete { consumed: 0 }));
        assert_eq!(dec.step(b"data: 12345"), Err(SseError::LineTooLong));
    }

    #[test]
    fn multipart_kmp_fallback_adversarial_boundaries_strict_and_lenient() {
        for (boundary, strict) in
            [([b'a'; 69].into_iter().chain(*b"b").collect::<Vec<u8>>(), true), ([b'a'; 68].into_iter().chain(*b"--").collect::<Vec<u8>>(), true), ([b'a'; 69].into_iter().chain(*b"b").collect::<Vec<u8>>(), false)]
        {
            let mut payload = Vec::with_capacity(16384);
            for _ in 0..200 {
                payload.extend_from_slice(b"\r\n--");
                payload.extend(core::iter::repeat_n(b'a', 68));
                payload.push(b'x');
            }
            let mut wire = TestSink::default();
            let mut enc = MultipartEncoder::new(&boundary).unwrap();
            enc.start_form_part(b"f", None, None, [], &mut wire).unwrap();
            enc.write_body(&payload, &mut wire).unwrap();
            enc.finish(&mut wire).unwrap();
            let wire = wire.0;

            let cfg = MultipartConfig::new().with_strict_crlf(strict);
            for step_sz in [37usize, 512, wire.len()] {
                let mut dec = MultipartDecoder::new(&boundary, cfg).unwrap();
                let (mut cur, mut avail, mut body) = (0usize, step_sz.min(wire.len()), Vec::new());
                loop {
                    match dec.step(&wire[cur..avail]).unwrap() {
                        MultipartStep::Body { data, consumed } => {
                            body.extend_from_slice(data);
                            cur += consumed;
                        }
                        MultipartStep::Done { .. } => break,
                        MultipartStep::Incomplete { consumed } => {
                            cur += consumed;
                            avail = avail.max(cur);
                            if consumed == 0 {
                                assert!(avail < wire.len());
                                avail = (avail + step_sz).min(wire.len());
                            }
                        }
                        MultipartStep::PartStart { consumed } | MultipartStep::Header { consumed, .. } | MultipartStep::HeadersEnd { consumed } | MultipartStep::PartEnd { consumed } => {
                            cur += consumed;
                        }
                    }
                    avail = avail.max(cur);
                }
                dec.finish_eof().unwrap();
                assert_eq!(body, payload);
            }
        }
    }

    #[test]
    fn truncated_malformed_trailers_rejected_across_decoders() {
        let cfg = BodyConfig::new();
        for bad in [&b"0\r\nfoo\r"[..], b"0\r\n:bar\r", b"0\r\nfoo\n"] {
            assert_eq!(decode_chunked_with(bad, &cfg, |_| {}), Err(BodyError::MalformedTrailer));
            assert_eq!(decode_chunked_with_trailers(bad, &cfg, |_| {}), Err(BodyError::MalformedTrailer));
            let mut copy = bad.to_vec();
            assert_eq!(decode_chunked_in_place(&mut copy, &cfg), Err(BodyError::MalformedTrailer));
            for split in [1usize, 3, bad.len()] {
                let mut d = ChunkedDecoder::new(cfg);
                let (mut cur, mut avail, mut got_err) = (0usize, split.min(bad.len()), None);
                loop {
                    match d.step(&bad[cur..avail]) {
                        Ok(Step::Incomplete { consumed }) => {
                            cur += consumed;
                            if avail >= bad.len() {
                                break;
                            }
                            avail = (avail + split).min(bad.len());
                        }
                        Err(e) => {
                            got_err = Some(e);
                            break;
                        }
                        Ok(other) => panic!("unexpected step {other:?}"),
                    }
                    avail = avail.max(cur);
                }
                assert_eq!(got_err, Some(BodyError::MalformedTrailer));
            }
            let mut ip = InPlaceChunkedDecoder::new(cfg);
            let mut buf = bad.to_vec();
            assert_eq!(ip.step(&mut buf), Err(BodyError::MalformedTrailer));
        }
        // Incomplete trailer without CR/LF remains Incomplete
        assert_eq!(decode_chunked_with(b"0\r\n:bar", &cfg, |_| {}), Err(BodyError::Incomplete));
        assert_eq!(decode_chunked_with(b"0\r\nfoo", &cfg, |_| {}), Err(BodyError::Incomplete));
    }

    #[test]
    fn varied_size_chunked_and_cl_drain_o1_semantics() {
        let cfg = BodyConfig::new();
        let mut wire = Vec::new();
        let mut expected = Vec::new();
        for sz in [1usize, 13, 255, 7, 1024, 33, 512, 3, 4096, 17] {
            wire.extend_from_slice(format!("{sz:x}\r\n").as_bytes());
            let chunk = vec![(sz as u8).wrapping_mul(31); sz];
            wire.extend_from_slice(&chunk);
            expected.extend_from_slice(&chunk);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\n\r\n");

        let mut out = Vec::new();
        assert_eq!(decode_chunked_with(&wire, &cfg, |d| out.extend_from_slice(d)), Ok(wire.len()));
        assert_eq!(out, expected);

        for split in [17usize, 64, 1024, wire.len()] {
            let mut d = BodyDecoder::new(Framing::Chunked, cfg).unwrap();
            let (mut cur, mut avail, mut acc) = (0usize, split.min(wire.len()), Vec::new());
            loop {
                match d.step(&wire[cur..avail]).unwrap() {
                    Step::Data { data, consumed } => {
                        acc.extend_from_slice(data);
                        cur += consumed;
                    }
                    Step::End { consumed, .. } => {
                        cur += consumed;
                        break;
                    }
                    Step::Incomplete { consumed } => {
                        cur += consumed;
                        avail = (avail + split).min(wire.len());
                    }
                }
                avail = avail.max(cur);
            }
            assert_eq!((cur, acc), (wire.len(), expected.clone()));
        }

        // Content-Length O(1) drain: Done, Incomplete, LimitExceeded
        let mut cl = BodyDecoder::new(Framing::ContentLength(10), cfg).unwrap();
        assert_eq!(cl.drain(b"0123456789EXTRA", 6), Ok(DrainStep::LimitExceeded { consumed: 6 }));
        assert_eq!(cl.size_hint().exact(), Some(4));
        assert_eq!(cl.drain(b"67", 10), Ok(DrainStep::Incomplete { consumed: 2 }));
        assert_eq!(cl.drain(b"89NEXT", 10), Ok(DrainStep::Done { consumed: 2 }));
        assert!(cl.is_done());
    }

    #[test]
    fn form_encoder_single_pass_and_sse_encoder_retry_and_data() {
        let mut enc = FormEncoder::new();
        let mut out = TestSink::default();
        enc.field(b"simple_key", b"plain_val-1.2*3", &mut out).unwrap();
        enc.field(b"hello world", b"a+b=c&d\xC3\xA9", &mut out).unwrap();
        let out = out.0;
        assert_eq!(out, b"simple_key=plain_val-1.2*3&hello+world=a%2Bb%3Dc%26d%C3%A9");

        // Roundtrip with FormDecoder
        let mut dec = FormDecoder::new(FormConfig::new());
        let (mut cur, mut pairs, mut k, mut v) = (0usize, Vec::new(), Vec::new(), Vec::new());
        loop {
            match dec.step(&out[cur..]).unwrap() {
                FormStep::Name { data, consumed } => {
                    k.extend_from_slice(data);
                    cur += consumed;
                }
                FormStep::Value { data, consumed } => {
                    v.extend_from_slice(data);
                    cur += consumed;
                }
                FormStep::FieldEnd { consumed } => {
                    pairs.push((core::mem::take(&mut k), core::mem::take(&mut v)));
                    cur += consumed;
                }
                FormStep::End { .. } => break,
                FormStep::Incomplete { .. } => break,
            }
        }
        if let FormStep::FieldEnd { .. } = dec.finish().unwrap() {
            pairs.push((core::mem::take(&mut k), core::mem::take(&mut v)));
        }
        assert_eq!(pairs, vec![(b"simple_key".to_vec(), b"plain_val-1.2*3".to_vec()), (b"hello world".to_vec(), b"a+b=c&d\xC3\xA9".to_vec())]);

        // Rollback on tiny sink
        let mut tiny = [0u8; 4];
        let mut sink = SliceSink::new(&mut tiny);
        assert_eq!(enc.field(b"k", b"12345", &mut sink), Err(FormError::SinkOverflow));
        assert_eq!(sink.as_slice(), b"");

        // SseEncoder retry + multi-line data
        let mut se = SseEncoder::new();
        let mut sout = TestSink::default();
        se.retry(4200, &mut sout).unwrap();
        se.data(b"line1\r\nline2\rline3\n", &mut sout).unwrap();
        se.end_event(&mut sout).unwrap();
        assert_eq!(sout.0, b"retry: 4200\ndata: line1\ndata: line2\ndata: line3\ndata:\n\n");
    }

    #[test]
    fn htab_trailer_values_and_multipart_rules_and_encoder_ergonomics() {
        // HTAB in trailer value is valid RFC 9110; CTL after HTAB is still rejected in secure crate
        let raw = format!("X-Tab: a\t{}\tb\r\n", "x".repeat(64));
        let mut trls = Vec::new();
        for t in TrailerIter::new(raw.as_bytes(), BodyConfig::new()) {
            let t = t.unwrap();
            trls.push((t.name.to_vec(), t.value.to_vec()));
        }
        assert_eq!(trls.len(), 1);
        assert_eq!(trls[0].0, b"X-Tab");
        assert!(trls[0].1.contains(&b'\t'));

        // MultipartEncoder ergonomics: write_content_type, content_type_len, form_data_wire_len, start_form_part_escaped
        let bnd = b"b+nd:1"; // contains ':' (non-tchar -> must be quoted!)
        let mut enc = MultipartEncoder::new(bnd).unwrap();
        let mut ct = TestSink::default();
        let ct_len = enc.write_content_type(&mut ct).unwrap();
        assert_eq!(ct_len, enc.content_type_len());
        assert_eq!(ct.0, b"multipart/form-data; boundary=\"b+nd:1\"");

        let specs = [FormPartSpec::new(b"meta\"1", 5), FormPartSpec::new(b"file\\a", 7).with_filename(b"a\"b\\c.txt").with_content_type(b"text/plain")];
        let expected_wire_len = MultipartEncoder::form_data_wire_len(bnd, &specs).unwrap();
        let mut wire = TestSink::default();
        enc.start_form_part_escaped(b"meta\"1", None, None, [], &mut wire).unwrap();
        enc.write_body(b"hello", &mut wire).unwrap();
        enc.start_form_part_escaped(b"file\\a", Some(b"a\"b\\c.txt"), Some(b"text/plain"), [], &mut wire).unwrap();
        enc.write_body(b"1234567", &mut wire).unwrap();
        enc.finish(&mut wire).unwrap();
        let wire = wire.0;
        assert_eq!(wire.len() as u64, expected_wire_len);

        // Per-field rules: allowlist + per-field max_body
        static RULES_SLICE: &[FieldRule<'static>] = &[FieldRule::new(b"meta\"1").with_max_body(5), FieldRule::new(b"file\\a").with_max_body(10)];
        let rules = MultipartFieldRules::allowlist(RULES_SLICE);
        let mut dec = MultipartDecoder::new(bnd, MultipartConfig::new()).unwrap().with_field_rules(rules);
        let (mut cur, mut filenames) = (0usize, Vec::new());
        loop {
            match dec.step(&wire[cur..]).unwrap() {
                MultipartStep::Header { name, value, consumed } => {
                    if name.eq_ignore_ascii_case(b"content-disposition") {
                        let cd = parse_content_disposition(value).unwrap();
                        let mut tmp = [0u8; 64];
                        if let Some(f) = cd.unescape_filename(&mut tmp).unwrap() {
                            filenames.push(f.to_vec());
                        }
                    }
                    cur += consumed;
                }
                MultipartStep::Done { .. } => break,
                MultipartStep::PartStart { consumed } | MultipartStep::HeadersEnd { consumed } | MultipartStep::Body { consumed, .. } | MultipartStep::PartEnd { consumed } | MultipartStep::Incomplete { consumed } => {
                    cur += consumed;
                }
            }
        }
        assert_eq!(filenames, vec![b"a\"b\\c.txt".to_vec()]);

        // Per-field size limit exceeded
        let tight = [FieldRule::new(b"meta\"1").with_max_body(4), FieldRule::new(b"file\\a")];
        let tight_rules = MultipartFieldRules::allowlist(&tight);
        let mut dec2 = MultipartDecoder::new(bnd, MultipartConfig::new()).unwrap();
        let mut cur = 0usize;
        let err = loop {
            match dec2.step_with_rules(&wire[cur..], &tight_rules) {
                Ok(MultipartStep::Done { .. }) => panic!("expected PartBodyTooLarge"),
                Ok(
                    MultipartStep::PartStart { consumed }
                    | MultipartStep::Header { consumed, .. }
                    | MultipartStep::HeadersEnd { consumed }
                    | MultipartStep::Body { consumed, .. }
                    | MultipartStep::PartEnd { consumed }
                    | MultipartStep::Incomplete { consumed },
                ) => cur += consumed,
                Err(e) => break e,
            }
        };
        assert_eq!(err, MultipartError::PartBodyTooLarge);

        // Unlisted field rejected with FieldNotAllowed
        let only_one = [FieldRule::new(b"meta\"1")];
        let only_rules = MultipartFieldRules::allowlist(&only_one);
        let mut dec3 = MultipartDecoder::new(bnd, MultipartConfig::new()).unwrap();
        let mut cur = 0usize;
        let err3 = loop {
            match dec3.step_with_rules(&wire[cur..], &only_rules) {
                Ok(MultipartStep::Done { .. }) => panic!("expected FieldNotAllowed"),
                Ok(
                    MultipartStep::PartStart { consumed }
                    | MultipartStep::Header { consumed, .. }
                    | MultipartStep::HeadersEnd { consumed }
                    | MultipartStep::Body { consumed, .. }
                    | MultipartStep::PartEnd { consumed }
                    | MultipartStep::Incomplete { consumed },
                ) => cur += consumed,
                Err(e) => break e,
            }
        };
        assert_eq!(err3, MultipartError::FieldNotAllowed);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn collect_body_bounded_cl_chunked_and_close() {
        use marbhttp_body::collect_body_bounded;
        let cfg = BodyConfig::new().with_max_body(16);
        let (c, n) = collect_body_bounded(Framing::Chunked, b"5\r\nhello\r\n0\r\nX-A: 1\r\n\r\nNEXT", cfg).unwrap();
        assert_eq!((c.body.as_slice(), n, c.trailers.len()), (b"hello".as_slice(), 23, 1));
        assert_eq!(c.trailers[0], (b"X-A".to_vec(), b"1".to_vec()));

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
        let mut l1 = String::new();
        let mut l2 = String::new();
        assert_eq!(r.read_line(&mut l1).unwrap(), 6);
        assert_eq!(r.read_line(&mut l2).unwrap(), 6);
        assert_eq!((l1.as_str(), l2.as_str()), ("line1\n", "line2\n"));
        let mut eof = String::new();
        assert_eq!(r.read_line(&mut eof).unwrap(), 0);
        assert_eq!(r.trailers(), &[(b"X-T".to_vec(), b"ok".to_vec())]);
        assert_eq!(r.remaining_wire(), b"GET /next HTTP/1.1\r\n");
        let (_inner, dec, rem, trls) = r.into_parts();
        assert!(dec.is_done());
        assert_eq!(rem, b"GET /next HTTP/1.1\r\n");
        assert_eq!(trls, vec![(b"X-T".to_vec(), b"ok".to_vec())]);

        let mut w = BodyWriter::new(Vec::new(), BodyEncoder::new(Framing::Chunked));
        w.write_all(b"hi").unwrap();
        assert_eq!(w.encoder_mut().total_payload(), 2);
        assert!(!w.get_ref().is_empty());
        let out = w.finish().unwrap();
        assert_eq!(out, b"2\r\nhi\r\n0\r\n\r\n");
    }

    #[test]
    fn wave24b_form_iter_single_pass_and_multipart_inline_ctl() {
        use marbhttp_body::{form::FormIter, multipart::extract_multipart_boundary};

        type Pair<'a> = (&'a [u8], &'a [u8]);
        let cases: &[(&[u8], &[Pair<'_>])] = &[
            (b"", &[]),
            (b"&&&", &[]),
            (b"&&a=1&&b&&=val&&c=x=y&", &[(b"a", b"1"), (b"b", b""), (b"", b"val"), (b"c", b"x=y")]),
            (
                b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb&key_only_longer_than_thirty_two_bytes_xyz",
                &[(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"), (b"key_only_longer_than_thirty_two_bytes_xyz", b"")],
            ),
        ];
        for &(raw, expected) in cases {
            let got: Vec<_> = FormIter::new(raw).collect();
            assert_eq!(got.as_slice(), expected);
        }

        // Inline CTL validation in parse_content_disposition and extract_multipart_boundary
        assert_eq!(parse_content_disposition(b"form-data; name=\"a\tb\""), Err(MultipartError::InvalidContentDisposition));
        assert_eq!(parse_content_disposition(b"form-data; name=\"a\x01b\""), Err(MultipartError::InvalidContentDisposition));
        assert_eq!(parse_content_disposition(b"form-data; name=\"a\x7fb\""), Err(MultipartError::InvalidContentDisposition));
        assert_eq!(parse_content_disposition(b"form-data; name=\"a\\\x00b\""), Err(MultipartError::InvalidContentDisposition));
        assert_eq!(extract_multipart_boundary(b"multipart/form-data; boundary=\"a\x01b\"", 70), Err(MultipartError::InvalidBoundary));
        assert_eq!(extract_multipart_boundary(b"multipart/form-data; x=\"\x7f\"; boundary=abc", 70), Err(MultipartError::InvalidBoundary));
        assert_eq!(extract_multipart_boundary(b"multipart/form-data; x=\"ok\t1\"; boundary=abc", 70), Ok(b"abc".as_slice()));
    }
}

mod wave25b_guards {
    use marbhttp_body::form::{FormConfig, FormDecoder, FormEncoder, FormStep};
    use marbhttp_body::multipart::{MultipartConfig, MultipartDecoder, MultipartEncoder, MultipartError, MultipartStep};
    use marbhttp_body::sse::{SseConfig, SseDecoder, SseError, SseStep};
    use marbhttp_body::{decode_chunked_with, BodyConfig, BodyDecoder, BodyError, ChunkedDecoder, Framing, SliceSink, Step, TrailerIter};
    use marbhttp_header_secure::compact_items;

    compact_items! {
        #[test] fn chunked_long_hex_varied_sizes_and_split_reads() {
            let big = vec![b'x'; 0x10005];
            let mut wire = Vec::new();
            wire.extend_from_slice(b"10005;ext=1\r\n");
            wire.extend_from_slice(&big);
            wire.extend_from_slice(b"\r\n0000000000000005\r\nhello\r\n");
            let varied: &[usize] = &[1, 3, 7, 13, 29, 64, 17, 513, 9, 4097, 2];
            let mut expected = big.clone();
            expected.extend_from_slice(b"hello");
            for (i, &sz) in varied.iter().enumerate() {
                let chunk: Vec<u8> = (0..sz).map(|j| b'a' + ((i + j) % 26) as u8).collect();
                let ext = if i % 3 == 0 { ";k=v" } else { "" };
                wire.extend_from_slice(format!("{sz:x}{ext}\r\n").as_bytes());
                wire.extend_from_slice(&chunk);
                wire.extend_from_slice(b"\r\n");
                expected.extend_from_slice(&chunk);
            }
            wire.extend_from_slice(b"0\r\n\r\n");

            let cfg = BodyConfig::new().with_max_body(1 << 20);
            let mut eager = Vec::new();
            let consumed = decode_chunked_with(&wire, &cfg, |d| eager.extend_from_slice(d)).unwrap();
            assert_eq!((consumed, eager.as_slice()), (wire.len(), expected.as_slice()));

            for step_sz in [1, 7, 64, 1024, 4096, wire.len()] {
                let (mut dec, mut bdec, mut pos, mut end, mut out, mut bout) = (
                    ChunkedDecoder::new(cfg),
                    BodyDecoder::new(Framing::Chunked, cfg).unwrap(),
                    0usize,
                    step_sz.min(wire.len()),
                    Vec::new(),
                    Vec::new(),
                );
                while !dec.is_done() {
                    match dec.step(&wire[pos..end]).unwrap() {
                        Step::Data { data, consumed } => { out.extend_from_slice(data); pos += consumed; }
                        Step::End { consumed, .. } => { pos += consumed; assert_eq!(dec.wire_read(), pos as u64); break; }
                        Step::Incomplete { consumed } => { pos += consumed; end = (end + step_sz).min(wire.len()); }
                    }
                    assert_eq!(dec.wire_read(), pos as u64);
                    if pos == end { end = (end + step_sz).min(wire.len()); }
                }
                assert!(dec.is_done() && dec.finish_eof().is_ok());
                assert_eq!(out, expected, "ChunkedDecoder mismatch at step_sz={step_sz}");

                let (mut bpos, mut bend) = (0usize, step_sz.min(wire.len()));
                while !bdec.is_done() {
                    match bdec.step(&wire[bpos..bend]).unwrap() {
                        Step::Data { data, consumed } => { bout.extend_from_slice(data); bpos += consumed; }
                        Step::End { consumed, .. } => { bpos += consumed; assert_eq!(bdec.wire_read(), bpos as u64); break; }
                        Step::Incomplete { consumed } => { bpos += consumed; bend = (bend + step_sz).min(wire.len()); }
                    }
                    assert_eq!(bdec.wire_read(), bpos as u64);
                    if bpos == bend { bend = (bend + step_sz).min(wire.len()); }
                }
                assert!(bdec.is_done() && bdec.finish_eof().is_ok());
                assert_eq!(bout, expected, "BodyDecoder mismatch at step_sz={step_sz}");
            }

            assert_eq!(decode_chunked_with(b"10000000000000000\r\n", &cfg, |_| {}), Err(BodyError::ChunkSizeOverflow));
            assert_eq!(decode_chunked_with(b"ffffffffffffffff\r\n", &cfg, |_| {}), Err(BodyError::BodyTooLarge));
        }

        #[test] fn chunked_pull_enforces_overhead_limit_on_extensions() {
            let cfg = BodyConfig::new().with_max_extension(2048).with_max_total_ext_bytes(200_000).with_max_body(1 << 20);
            let mut wire = Vec::new();
            let ext = format!("1;a={}\r\nx\r\n", "b".repeat(1000));
            for _ in 0..120 { wire.extend_from_slice(ext.as_bytes()); }
            wire.extend_from_slice(b"0\r\n\r\n");

            let mut dec = ChunkedDecoder::new(cfg);
            let mut pos = 0usize;
            let mut err = None;
            while pos < wire.len() {
                match dec.step(&wire[pos..]) {
                    Ok(Step::Data { consumed, .. }) => pos += consumed,
                    Ok(Step::End { .. } | Step::Incomplete { .. }) => break,
                    Err(e) => { err = Some(e); break; }
                }
            }
            assert_eq!(err, Some(BodyError::OverheadTooLarge));

            let mut bdec = BodyDecoder::new(Framing::Chunked, cfg).unwrap();
            let mut bpos = 0usize;
            let mut berr = None;
            while bpos < wire.len() {
                match bdec.step(&wire[bpos..]) {
                    Ok(Step::Data { consumed, .. }) => bpos += consumed,
                    Ok(Step::End { .. } | Step::Incomplete { .. }) => break,
                    Err(e) => { berr = Some(e); break; }
                }
            }
            assert_eq!(berr, Some(BodyError::OverheadTooLarge));
            assert!(bdec.is_errored());
        }

        #[test] fn sse_enforces_all_limits_on_split_and_buffered_paths() {
            let mut dec = SseDecoder::new(SseConfig::new().with_max_line_bytes(16));
            assert_eq!(dec.step(&[b'a'; 32]), Err(SseError::LineTooLong));

            let mut dec2 = SseDecoder::new(SseConfig::new().with_max_line_bytes(16));
            assert_eq!(dec2.step(&[b'a'; 10]), Ok(SseStep::Incomplete { consumed: 0 }));
            assert_eq!(dec2.step(&[b'a'; 17]), Err(SseError::LineTooLong));

            let mut dec3 = SseDecoder::new(SseConfig::new().with_max_stream_bytes(20));
            assert_eq!(dec3.step(b"data: 123456\n"), Ok(SseStep::Data { data: b"123456", consumed: 13 }));
            assert_eq!(dec3.step(b"data: 789012"), Err(SseError::StreamTooLarge));

            let mut dec4 = SseDecoder::new(SseConfig::new().with_max_comment_bytes(8));
            assert_eq!(dec4.step(b":123456789"), Err(SseError::CommentTooLarge));

            let mut dec5 = SseDecoder::new(SseConfig::new().with_max_event_bytes(20));
            assert_eq!(dec5.step(b"data: 12345678\n"), Ok(SseStep::Data { data: b"12345678", consumed: 15 }));
            assert_eq!(dec5.step(b"data: 90123"), Err(SseError::EventTooLarge));
        }

        #[test] fn multipart_large_crlf_json_and_adversarial_near_matches() {
            let bnd = b"----WebKitFormBoundary7MA4YWxkTrZu0gW";
            let mut json_body = Vec::with_capacity(65_536);
            for i in 0..2000 { json_body.extend_from_slice(format!("{{\"id\":{i},\"ok\":true}}\r\n").as_bytes()); }
            let mut adv_body = Vec::with_capacity(32_768);
            for _ in 0..800 { adv_body.extend_from_slice(b"\r\n------WebKitFormBoundary7MA4YWxkTrZu0gX"); }
            let wire = [
                b"--".as_slice(), bnd, b"\r\nContent-Disposition: form-data; name=\"j\"\r\n\r\n", &json_body,
                b"\r\n--", bnd, b"\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n", &adv_body,
                b"\r\n--", bnd, b"--\r\n",
            ].concat();
            for step_sz in [64, 4096, wire.len()] {
                let mut dec = MultipartDecoder::new(bnd, MultipartConfig::new().with_max_part_body(1 << 20).with_max_total_body(1 << 21)).unwrap();
                let (mut pos, mut end, mut parts, mut cur_body) = (0usize, step_sz.min(wire.len()), Vec::new(), Vec::new());
                while !dec.is_done() {
                    match dec.step(&wire[pos..end]).unwrap() {
                        MultipartStep::PartStart { consumed } => { cur_body.clear(); pos += consumed; }
                        MultipartStep::Header { consumed, .. } | MultipartStep::HeadersEnd { consumed } => pos += consumed,
                        MultipartStep::Body { data, consumed } => { cur_body.extend_from_slice(data); pos += consumed; }
                        MultipartStep::PartEnd { consumed } => { parts.push(core::mem::take(&mut cur_body)); pos += consumed; }
                        MultipartStep::Done { consumed } => { assert_eq!(pos + consumed, wire.len()); break; }
                        MultipartStep::Incomplete { consumed } => { pos += consumed; end = (end + step_sz).min(wire.len()); }
                    }
                    if pos == end { end = (end + step_sz).min(wire.len()); }
                }
                assert!(dec.is_done());
                assert_eq!(parts.len(), 2);
                assert_eq!(parts[0], json_body);
                assert_eq!(parts[1], adv_body);
            }
        }

        #[test] fn short_trailer_lines_under_32_bytes_and_ctl_validation() {
            let short_trls = b"a: 1\r\nx-b: 2\r\nx-16-byte-hdr: val\r\nx-32-byte-trailer-header-name: ok-value\r\n";
            let cfg = BodyConfig::new();
            let items: Vec<_> = TrailerIter::new(short_trls, cfg).map(|r| { let t = r.unwrap(); (t.name, t.value) }).collect();
            assert_eq!(items, vec![
                (b"a".as_slice(), b"1".as_slice()),
                (b"x-b".as_slice(), b"2".as_slice()),
                (b"x-16-byte-hdr".as_slice(), b"val".as_slice()),
                (b"x-32-byte-trailer-header-name".as_slice(), b"ok-value".as_slice()),
            ]);
            let mut chunked = b"4\r\ndata\r\n0\r\n".to_vec();
            chunked.extend_from_slice(short_trls);
            chunked.extend_from_slice(b"\r\n");
            let mut trls = Vec::new();
            let mut dec = ChunkedDecoder::new(cfg);
            let mut pos = 0;
            loop {
                match dec.step_with_trailers(&chunked[pos..], |t| trls.push((t.name.to_vec(), t.value.to_vec()))).unwrap() {
                    Step::Data { consumed, .. } | Step::Incomplete { consumed } => pos += consumed,
                    Step::End { consumed, .. } => { pos += consumed; break; }
                }
            }
            assert_eq!((pos, trls.len()), (chunked.len(), 4));
            assert!(TrailerIter::new(b": 1\r\n", cfg).any(|r| r == Err(BodyError::MalformedTrailer)));
            assert!(TrailerIter::new(b"no-colon\r\n", cfg).any(|r| r == Err(BodyError::MalformedTrailer)));
        }

        #[test] fn form_encoder_and_multipart_encoder_utf8_and_ctl_guards() {
            let mut enc = FormEncoder::new();
            let mut buf = [0u8; 512];
            let mut sink = SliceSink::new(&mut buf);
            let expected_pairs: &[(&[u8], &[u8])] = &[
                (b"k", b"v"),
                (b"short_key", b"a b+c&d=e"),
                (b"medium_key_16_bb", b"0123456789abcdef value!"),
                (b"long_key_over_32_bytes_pure_safe_chars", b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa b"),
            ];
            for &(k, v) in expected_pairs { enc.field(k, v, &mut sink).unwrap(); }
            let encoded = sink.as_slice();
            let mut dec = FormDecoder::new(FormConfig::new());
            let (mut pos, mut pairs, mut ck, mut cv) = (0usize, Vec::new(), Vec::new(), Vec::new());
            while pos < encoded.len() {
                match dec.step(&encoded[pos..]).unwrap() {
                    FormStep::Name { data, consumed } => { ck.extend_from_slice(data); pos += consumed; }
                    FormStep::Value { data, consumed } => { cv.extend_from_slice(data); pos += consumed; }
                    FormStep::FieldEnd { consumed } => { pairs.push((core::mem::take(&mut ck), core::mem::take(&mut cv))); pos += consumed; }
                    FormStep::Incomplete { consumed } | FormStep::End { consumed } => { assert_eq!(pos + consumed, encoded.len()); break; }
                }
            }
            loop {
                match dec.finish().unwrap() {
                    FormStep::FieldEnd { .. } => pairs.push((core::mem::take(&mut ck), core::mem::take(&mut cv))),
                    FormStep::End { .. } => break,
                    _ => {}
                }
            }
            assert_eq!(pairs.len(), expected_pairs.len());
            for (got, &(ek, ev)) in pairs.iter().zip(expected_pairs) { assert_eq!((got.0.as_slice(), got.1.as_slice()), (ek, ev)); }

            let mut menc = MultipartEncoder::new(b"bnd").unwrap();
            let mut mbuf = [0u8; 512];
            let mut msink = SliceSink::new(&mut mbuf);
            menc.start_form_part_utf8(b"file1", Some("caf\u{e9}.txt"), Some(b"text/plain"), [], &mut msink).unwrap();
            let out = core::str::from_utf8(msink.as_slice()).unwrap();
            assert!(out.contains("name=\"file1\""));
            assert!(out.contains("filename=\"caf__.txt\"; filename*=UTF-8''caf%C3%A9.txt"));

            for bad in ["bad\0name.txt", "bad\tname.txt", "bad\rname.txt", "bad\nname.txt", "bad\x7fname.txt"] {
                let mut e = MultipartEncoder::new(b"bnd").unwrap();
                let mut b = [0u8; 256];
                let mut s = SliceSink::new(&mut b);
                assert_eq!(e.start_form_part_utf8(b"f", Some(bad), None, [], &mut s), Err(MultipartError::InvalidField));
                let mut e2 = MultipartEncoder::new(b"bnd").unwrap();
                let mut b2 = [0u8; 256];
                let mut s2 = SliceSink::new(&mut b2);
                assert_eq!(e2.start_form_part(b"f", Some(bad.as_bytes()), None, [], &mut s2), Err(MultipartError::InvalidField));
            }
        }
    }
}

#[path = "common/hash.rs"]
mod hash_util;

mod chunked_trailer_and_hash_guards {
    use super::hash_util::assert_hash_eq;
    use marbhttp_body::{
        decode_chunked_in_place, decode_chunked_with_trailers, BodyConfig, BodyError, ChunkedDecoder, DecodedChunked, DrainStep, EncodeError, InPlaceDecoded, InPlaceStep, SizeHint, Step, Trailer, TrailerIter,
    };

    #[test]
    fn avx2_trailer_straddle_boundaries_16_to_68_bytes() {
        let cfg = BodyConfig::new();
        // Test every total trailer line length across 16B, 32B, 48B, 64B SIMD boundaries
        for val_len in 8..=68 {
            let val = vec![b'a'; val_len];
            let wire = [b"0\r\nX-Hdr: ".as_slice(), &val, b"\r\n\r\n"].concat();
            let dec = decode_chunked_with_trailers(&wire, &cfg, |_| {}).unwrap();
            let trls: Vec<_> = TrailerIter::new(dec.trailers, cfg).map(|r| r.unwrap()).collect();
            assert_eq!(trls, vec![Trailer { name: b"X-Hdr", value: &val }]);

            let mut ip_buf = wire.clone();
            let ip = decode_chunked_in_place(&mut ip_buf, &cfg).unwrap();
            assert_eq!(ip.trailers(&ip_buf), &wire[3..wire.len() - 2]);

            // HTAB at straddle positions is valid RFC 9110
            for tab_pos in [0, 15, 16, 31, 32, 33, 47, 48, 63, 64] {
                if tab_pos < val_len {
                    let mut tv = vec![b'v'; val_len];
                    tv[tab_pos] = b'\t';
                    let twire = [b"0\r\nX-Tab: ".as_slice(), &tv, b"\r\n\r\n"].concat();
                    let tdec = decode_chunked_with_trailers(&twire, &cfg, |_| {}).unwrap();
                    let ttrls: Vec<_> = TrailerIter::new(tdec.trailers, cfg).map(|r| r.unwrap()).collect();
                    assert_eq!(ttrls.len(), 1);
                }
            }

            // Bare CR and bare LF at straddle positions rejected across all decoders
            for bad_eol in *b"\r\n" {
                for bad_pos in [0, 15, 16, 31, 32, 33, 47, 48, 63, 64] {
                    if bad_pos < val_len {
                        let mut bv = vec![b'v'; val_len];
                        bv[bad_pos] = bad_eol;
                        let bwire = [b"0\r\nX-Eol: ".as_slice(), &bv, b"\r\n\r\n"].concat();
                        assert_eq!(decode_chunked_with_trailers(&bwire, &cfg, |_| {}), Err(BodyError::MalformedTrailer), "val_len={val_len} bad_eol={bad_eol:#x} bad_pos={bad_pos}");
                        let mut ip_bad = bwire.clone();
                        assert_eq!(decode_chunked_in_place(&mut ip_bad, &cfg), Err(BodyError::MalformedTrailer));
                        let mut pull = ChunkedDecoder::new(cfg);
                        assert_eq!(pull.step(&bwire), Err(BodyError::MalformedTrailer));
                    }
                }
            }
        }

        // Multi-line 16-to-64-byte AVX2 straddles: first line length sweeps 16..=64 so the second
        // trailer's name, colon, value, and terminating CRLF straddle 16/32/48/64-byte SIMD lanes.
        for first_val_len in 8..=56 {
            let v1 = vec![b'1'; first_val_len];
            let v2 = b"straddle-val-1234567890";
            let trl = [b"X-One: ".as_slice(), &v1, b"\r\nX-Two: ", v2, b"\r\n"].concat();
            let wire = [b"0\r\n".as_slice(), &trl, b"\r\n"].concat();
            let dec = decode_chunked_with_trailers(&wire, &cfg, |_| {}).unwrap();
            let trls: Vec<_> = TrailerIter::new(dec.trailers, cfg).map(|r| r.unwrap()).collect();
            assert_eq!(trls, vec![Trailer { name: b"X-One", value: &v1 }, Trailer { name: b"X-Two", value: v2 }]);
            let mut ip_buf = wire.clone();
            let ip = decode_chunked_in_place(&mut ip_buf, &cfg).unwrap();
            assert_eq!(ip.trailers(&ip_buf), trl.as_slice());

            // Second trailer missing colon at straddled offset must be rejected by all decoders
            let bad_wire = [b"0\r\nX-One: ".as_slice(), &v1, b"\r\nNoColonLine\r\n\r\n"].concat();
            assert_eq!(decode_chunked_with_trailers(&bad_wire, &cfg, |_| {}), Err(BodyError::MalformedTrailer));
            assert_eq!(decode_chunked_in_place(&mut bad_wire.clone(), &cfg), Err(BodyError::MalformedTrailer));
            assert_eq!(ChunkedDecoder::new(cfg).step(&bad_wire), Err(BodyError::MalformedTrailer));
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
}
