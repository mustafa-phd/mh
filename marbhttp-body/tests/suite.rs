mod common;

use common::*;
use marbhttp_body::*;
use marbhttp_header_secure::{Header as SpanHeader, Span};
use {BodyError as E, Framing as F, RequestMethod as M};

const EMPTY_HDRS: [(&str, &[u8]); 0] = [];

fn parse_raw_http_head(raw: &[u8]) -> (u8, u16, Vec<SpanHeader>, usize) {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("missing header terminator");
    let first_eol = raw.windows(2).position(|w| w == b"\r\n").expect("missing start-line CRLF");
    let first = &raw[..first_eol];
    let (ver, code) = if first.starts_with(b"HTTP/1.") {
        let ver = first[7] - b'0';
        let sp = first.iter().position(|&b| b == b' ').unwrap();
        let code = core::str::from_utf8(&first[sp + 1..sp + 4]).unwrap().parse::<u16>().unwrap();
        (ver, code)
    } else {
        let ver_idx = first.windows(7).position(|w| w == b"HTTP/1.").unwrap() + 7;
        (first[ver_idx] - b'0', 0)
    };
    let mut hdrs = Vec::new();
    let mut pos = first_eol + 2;
    while pos < end {
        let nl = raw[pos..end].windows(2).position(|w| w == b"\r\n").map(|i| pos + i).unwrap_or(end);
        let colon = raw[pos..nl].iter().position(|&b| b == b':').unwrap() + pos;
        let mut vs = colon + 1;
        while vs < nl && matches!(raw[vs], b' ' | b'\t') {
            vs += 1;
        }
        let mut ve = nl;
        while ve > vs && matches!(raw[ve - 1], b' ' | b'\t') {
            ve -= 1;
        }
        hdrs.push(SpanHeader { name: Span { off: pos as u32, len: (colon - pos) as u32 }, value: Span { off: vs as u32, len: (ve - vs) as u32 } });
        pos = nl + 2;
    }
    (ver, code, hdrs, end + 4)
}

fn abusive(n: usize, term: bool) -> Vec<u8> {
    let mut b: Vec<u8> = (0..n).flat_map(|_| [b"1;".as_slice(), &[b'e'; 1024], b"\r\nX\r\n"].concat()).collect();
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
    for &(w, sz, p) in &[
        (b"0\r\n".as_slice(), 0u64, 3usize),
        (b"f\r\n", 15, 3),
        (b"40\r\n", 64, 4),
        (b"400\r\n", 1024, 5),
        (b"ffff\r\nXX", 0xffff, 6),
        (b"10000\r\n", 0x10000, 7),
        (b"40000\r\nP", 0x40000, 7),
        (b"100000\r\n", 0x100000, 8),
        (b"1234567\r\n", 0x1234567, 9),
        (b"DeAdBeEf\r\n", 0xdead_beef, 10),
        (b"ffffffffffffffff\r\n", u64::MAX, 18),
        (b"5 ;ext\r\n", 5, 8),
        (b"5\t;e\r\n", 5, 6),
        (b"10000 \t;e\r\n", 0x10000, 11),
    ] {
        assert_eq!(parse_chunk_size_line(w, 0, &c), Ok((sz, p)));
    }
    for &(w, cf, e) in &[
        (b"".as_slice(), c, E::Incomplete),
        (b"a", c, E::Incomplete),
        (b"ffff\r", c, E::Incomplete),
        (b"10000\r", c, E::Incomplete),
        (b"ffffffffffffffff", c, E::Incomplete),
        (b"5 ", c, E::Incomplete),
        (b"5 \r\n", c, E::MalformedChunkSize),
        (b"5 x\r\n", c, E::MalformedChunkSize),
        (b"5     \r\n", c4, E::MalformedChunkSize),
        (b"10000\rX", c, E::MalformedChunkSize),
        (b"10000000000000000\r\n", c, E::ChunkSizeOverflow),
        (b"00000000000000001\r\n", c, E::ChunkSizeOverflow),
        (b"5;123456789", b8, E::MalformedChunkExtension),
    ] {
        assert_eq!(parse_chunk_size_line(w, 0, &cf), Err(e));
    }
    assert_eq!((parse_chunk_size_line(b"10000\nD", 0, &c), parse_chunk_size_line(b"10000\nD", 0, &ns)), (Err(E::MalformedChunkSize), Ok((0x10000, 6))));
    for w in [
        b"5;ext\r\nhello\r\n0\r\n\r\n".as_slice(),
        b"5;ext=\"a;b\"\r\nhello\r\n0\r\n\r\n",
        b"5;ext=\"a\\\"b;c\"\r\nhello\r\n0\r\n\r\n",
        b"5 ;a=1;b=2;flag\r\nhello\r\n0\r\n\r\n",
        b"5\t;ext=\tval\r\nhello\r\n0;final=yes\r\n\r\n",
        b"000000005\r\nhello\r\n0\r\n\r\n",
    ] {
        let (mut out, mut ip) = (Vec::new(), w.to_vec());
        assert_eq!((decode_chunked_with(w, &c, |s| out.extend_from_slice(s)), out.as_slice()), (Ok(w.len()), b"hello".as_slice()));
        assert_eq!(
            (drive_ch(w, c, 3).unwrap().0.as_slice(), drive_ch(w, c, 1).unwrap().0.as_slice(), decode_chunked_in_place(&mut ip, &c).unwrap().body(&ip)),
            (b"hello".as_slice(), b"hello".as_slice(), b"hello".as_slice())
        );
    }
    all_err(b"1;123456789\r\nx\r\n0\r\n\r\n", b8, E::MalformedChunkExtension);
    all_err(b"5\r\nhello\r\n0\r\n\r\n", c.with_max_body(4), E::BodyTooLarge);
    all_err(b"0\r\nbadline\r\n\r\n", c, E::MalformedTrailer);
    all_err(b"0\r\nX-1: a\r\nX-2: b\r\nX-3: c", c.with_max_trailers(2), E::MalformedTrailer);
    let (lf, mut ip) = (b"5\nhello\n0\nX-T: v\nX-U: w\n\n", b"5\nhello\n0\nX-T: v\nX-U: w\n\n".to_vec());
    let (dec, ipr) = (decode_chunked_with_trailers(lf, &ns, |_| {}).unwrap(), decode_chunked_in_place(&mut ip, &ns).unwrap());
    assert_eq!((dec.consumed, dec.trailers, ipr.body(&ip), ipr.trailers(&ip)), (lf.len(), b"X-T: v\nX-U: w\n".as_slice(), b"hello".as_slice(), b"X-T: v\nX-U: w\n".as_slice()));
    assert_eq!(drive_ch(lf, ns, 1).unwrap(), (b"hello".to_vec(), lf.len(), b"X-T: v\nX-U: w\n".to_vec()));
    assert_eq!(TrailerIter::new(dec.trailers, ns).map(Result::unwrap).collect::<Vec<_>>(), vec![Trailer { name: b"X-T", value: b"v" }, Trailer { name: b"X-U", value: b"w" }]);
}

#[test]
fn streaming_dos_trailers_framing_resets_and_diff() {
    let (c, c4m, c8, cr) = (BodyConfig::default(), BodyConfig::new().with_max_body(4 * 1024 * 1024), BodyConfig::default().with_max_trailer_line(8), BodyConfig::new().with_max_body(32).with_max_extension(8));
    for &(w, e) in &[
        (b"-5\r\nhello\r\n0\r\n\r\n".as_slice(), E::MalformedChunkSize),
        (b"+5\r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize),
        (b" 5\r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize),
        (b"\t5\r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize),
        (b"0x5\r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize),
        (b"\r\n", E::MalformedChunkSize),
        (b";ext\r\n0\r\n\r\n", E::MalformedChunkSize),
        (b"5   \r\nhello\r\n0\r\n\r\n", E::MalformedChunkSize),
        (b"5\nhello\n0\n\n", E::MalformedChunkSize),
        (b"10000000000000000\r\n", E::ChunkSizeOverflow),
        (b"00000000000000001\r\n", E::ChunkSizeOverflow),
        (b"5\r\nhello0\r\n\r\n", E::MissingChunkTerminator),
        (b"5\r\nhello\n0\r\n\r\n", E::MissingChunkTerminator),
        (b"5\r\nhello\rX0\r\n\r\n", E::MissingChunkTerminator),
        (b"1;a\x00b\r\nx\r\n0\r\n\r\n", E::MalformedChunkExtension),
        (b"1;a\x7fb\r\nx\r\n0\r\n\r\n", E::MalformedChunkExtension),
        (b"5;====\"unterm\r\nhello\r\n0\r\n\r\n", E::MalformedChunkExtension),
        (b"5;\r\nhello\r\n0\r\n\r\n", E::MalformedChunkExtension),
        (b"5;=v\r\nhello\r\n0\r\n\r\n", E::MalformedChunkExtension),
        (b"5;a=1 \r\nhello\r\n0\r\n\r\n", E::MalformedChunkExtension),
        (b"5\r\nhello\r\n0\r\nX-T: v\n\r\n", E::MalformedTrailer),
        (b"5\r\nhello\r\n0\r\nX-T: v\r\n\n", E::MalformedTrailer),
        (b"5\r\nhel", E::Incomplete),
    ] {
        all_err(w, c, e);
    }
    let ch_w = b"5;ext=1\r\nhello\r\n10\r\n0123456789abcdef\r\n1\r\n!\r\n0;end\r\nX-One: 1\r\nX-Two: two\r\n\r\nEXTRA";
    let exp = (b"hello0123456789abcdef!".to_vec(), ch_w.len() - 5, b"X-One: 1\r\nX-Two: two\r\n".to_vec());
    for win in [1usize, 2, 3, 5, 7, 11, 13, 17, 31] {
        assert_eq!((drive_ch(ch_w, c, win).unwrap(), drive_ip(ch_w, c, win).unwrap(), drive_uni(&mut BodyDecoder::new(F::Chunked, c).unwrap(), ch_w, win, false).unwrap()), (exp.clone(), exp.clone(), exp.clone()));
        assert_eq!(
            (
                drive_uni(&mut BodyDecoder::new(F::ContentLength(10), c).unwrap(), b"0123456789TAIL", win, false).unwrap().0,
                drive_uni(&mut BodyDecoder::new(F::CloseDelimited, c).unwrap(), b"close-stream-payload", win, true).unwrap().0
            ),
            (b"0123456789".to_vec(), b"close-stream-payload".to_vec())
        );
    }
    // P1 streaming quadratic-rescan DoS regression: 8 KiB chunk extension & 8 KiB trailer line fed 1 byte at a time.
    {
        let c8k = BodyConfig::new().with_max_extension(8192).with_max_trailer_line(8192);
        let ext_wire = [b"5;e=".as_slice(), &[b'x'; 8180], b"\r\nhello\r\n0\r\n\r\n"].concat();
        let trl_line = [b"X-Long: ".as_slice(), &[b'v'; 8180], b"\r\n"].concat();
        let trl_wire = [b"5\r\nhello\r\n0\r\n".as_slice(), &trl_line, b"\r\n"].concat();
        assert_eq!(
            (drive_ch(&ext_wire, c8k, 1).unwrap().0, drive_ip(&ext_wire, c8k, 1).unwrap().0, drive_uni(&mut BodyDecoder::new(F::Chunked, c8k).unwrap(), &ext_wire, 1, false).unwrap().0),
            (b"hello".to_vec(), b"hello".to_vec(), b"hello".to_vec())
        );
        assert_eq!(
            (drive_ch(&trl_wire, c8k, 1).unwrap().2, drive_ip(&trl_wire, c8k, 1).unwrap().2, drive_uni(&mut BodyDecoder::new(F::Chunked, c8k).unwrap(), &trl_wire, 1, false).unwrap().2),
            (trl_line.clone(), trl_line.clone(), trl_line)
        );
        all_err(&[b"5;e=".as_slice(), &[b'x'; 8191], b"\r\nhello\r\n0\r\n\r\n"].concat(), c8k, E::MalformedChunkExtension);
        all_err(&[b"0\r\nX-Long: ".as_slice(), &[b'v'; 8190], b"\r\n\r\n"].concat(), c8k, E::MalformedTrailer);
        let mut d = ChunkedDecoder::new(c8k);
        assert_eq!(d.step(b"5;ext=abc"), Ok(Step::Incomplete { consumed: 0 }));
        d.reset();
        assert_eq!(drive_ch(b"2\r\nok\r\n0\r\n\r\n", c8k, 1).unwrap().0, b"ok");
    }
    for &(hex, sz, win) in &[(b"10000".as_slice(), 0x10000usize, 4096usize), (b"40000", 0x40000, 16384), (b"00010000", 0x10000, 7919)] {
        let pay: Vec<u8> = (0..sz).map(|i| (i & 0xFF) as u8).collect();
        let wire = [hex, b"\r\n", &pay, b"\r\n0\r\nX-Sz: ok\r\n\r\n"].concat();
        let (mut eo, mut ip) = (Vec::with_capacity(sz), wire.clone());
        let (dec, ipr) = (decode_chunked_with_trailers(&wire, &c4m, |s| eo.extend_from_slice(s)).unwrap(), decode_chunked_in_place(&mut ip, &c4m).unwrap());
        assert_eq!((dec.consumed, dec.trailers, eo.as_slice(), ipr.body(&ip), drive_ch(&wire, c4m, win).unwrap().0.as_slice()), (wire.len(), b"X-Sz: ok\r\n".as_slice(), pay.as_slice(), pay.as_slice(), pay.as_slice()));
    }
    // >100 KiB multi-chunk stream crossing 102,400B wire threshold under split-buffer reads.
    {
        let (mut big_w, mut big_b) = (Vec::new(), Vec::new());
        for i in 0..160usize {
            let chunk = vec![(i as u8).wrapping_mul(31); 1024];
            big_w.extend_from_slice(&[b"400\r\n".as_slice(), &chunk, b"\r\n"].concat());
            big_b.extend_from_slice(&chunk);
        }
        big_w.extend_from_slice(b"0\r\nX-Big: ok\r\n\r\n");
        let exp_big = (big_b, big_w.len(), b"X-Big: ok\r\n".to_vec());
        for win in [64usize, 1000, 1024, 4096, usize::MAX] {
            assert_eq!((drive_ch(&big_w, c4m, win).unwrap(), drive_uni(&mut BodyDecoder::new(F::Chunked, c4m).unwrap(), &big_w, win, false).unwrap()), (exp_big.clone(), exp_big.clone()));
        }
        assert_eq!(drive_ip(&big_w, c4m, 1000).unwrap(), exp_big);
    }
    let p6000 = pad_trl(6000);
    let c_ov = c.with_max_total_ext_bytes(usize::MAX).with_max_total_trailer_bytes(usize::MAX);
    assert_eq!(decode_chunked_with(&abusive(90, true), &c, |_| {}), Err(E::MalformedChunkExtension));
    assert!(decode_chunked_with(&abusive(90, true), &c_ov, |_| {}).is_ok());
    for case in [
        &abusive(150, true),
        &[abusive(99, false).as_slice(), b"0\r\nX-P: ", &[b'p'; 600]].concat(),
        &[b"0\r\n".as_slice(), &p6000.repeat(17), b"X-Tail: ", &[b't'; 400]].concat(),
        &[b"0\r\n".as_slice(), &p6000.repeat(18)].concat(),
    ] {
        assert_eq!(
            [decode_chunked_with(case, &c_ov, |_| {}).unwrap_err(), decode_chunked_with_trailers(case, &c_ov, |_| {}).unwrap_err(), decode_chunked_in_place(&mut case.clone(), &c_ov).unwrap_err()],
            [E::OverheadTooLarge; 3]
        );
        let (mut d, mut cur) = (ChunkedDecoder::new(c_ov), 0);
        let err = loop {
            match d.step(&case[cur..]) {
                Ok(Step::Data { consumed, .. } | Step::Incomplete { consumed }) => cur += consumed,
                Err(e) => break e,
                Ok(Step::End { .. }) => panic!(),
            }
        };
        assert!(err == E::OverheadTooLarge && !d.is_done());
    }
    assert_eq!((decode_cl(b"hello!", 5, &cr), decode_cl(b"hi", 5, &cr), decode_cl(b"a", 33, &cr)), (Ok(b"hello".as_slice()), Err(E::Incomplete), Err(E::BodyTooLarge)));
    let (mut cl, mut cd) = (ClDecoder::new(5, cr).unwrap(), CloseDelimitedDecoder::new(cr.with_max_body(5)));
    assert_eq!(
        (cl.finish_eof(), cl.step(b"hel"), cl.reset(33, cr), cl.is_done(), cl.step(b"x"), cd.step(b"12345"), cd.step(b"6"), cd.finish_eof(), cd.step(b"x"), cd.is_done()),
        (
            Err(E::Incomplete),
            Err(E::Incomplete),
            Err(E::BodyTooLarge),
            false,
            Err(E::BodyTooLarge),
            Ok(Step::Data { data: b"12345", consumed: 5 }),
            Err(E::BodyTooLarge),
            Err(E::BodyTooLarge),
            Err(E::BodyTooLarge),
            false
        )
    );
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
    for &from in &modes {
        for &to in &modes {
            let mut d = BodyDecoder::new(from, cr).unwrap();
            run(&mut d, from);
            d.reset(to).unwrap();
            run(&mut d, to);
        }
    }
    // Reset safety after mid-stream errors.
    let (mut ch_d, mut ip_d, mut u_d) = (ChunkedDecoder::new(cr), InPlaceChunkedDecoder::new(cr), BodyDecoder::new(F::Chunked, cr).unwrap());
    assert_eq!((ch_d.step(b"5\r\nhel"), ch_d.step(b"loXX"), ch_d.step(b"XX")), (Ok(Step::Data { data: b"hel", consumed: 6 }), Ok(Step::Data { data: b"lo", consumed: 2 }), Err(E::MissingChunkTerminator)));
    ch_d.reset();
    assert_eq!((ch_d.total_decoded(), ch_d.total_read(), ch_d.is_done(), ch_d.step(b"3\r\nabc\r\n0\r\n\r\n")), (0, 0, false, Ok(Step::Data { data: b"abc", consumed: 8 })));
    assert!(matches!(ip_d.step(&mut b"5\r\nhel".to_vec()), Ok(InPlaceStep::Incomplete { written: 3, consumed: 6 })));
    assert_eq!(ip_d.step(&mut b"loXX".to_vec()), Err(E::MissingChunkTerminator));
    ip_d.reset();
    let mut ok_ip = b"3\r\nabc\r\n0\r\n\r\n".to_vec();
    assert!(matches!(ip_d.step(&mut ok_ip), Ok(InPlaceStep::End { written: 3, consumed: 13, .. })) && &ok_ip[..3] == b"abc");
    assert_eq!(u_d.step(b"0\r\nbadtrailer\r\n\r\n"), Err(E::MalformedTrailer));
    u_d.reset(F::Chunked).unwrap();
    assert_eq!(drive_uni(&mut u_d, b"2\r\nok\r\n0\r\n\r\n", 2, false).unwrap().0, b"ok");
    // Differential fuzz against streaming decoder.
    let mut st = 0x12345678u64;
    let mut next = || {
        st = st.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        st >> 33
    };
    for _ in 0..200 {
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
    // Pipelined bytes, overhead ratio boundary, and 102,392..102,400 boundary.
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
    assert_eq!((decode_chunked_with(&piped, &c, |_| {}), decode_chunked_in_place(&mut piped.clone(), &c).unwrap().consumed), (Ok(piped_n), piped_n));
    assert_eq!((decode_chunked_with(&ratio(136_535), &c_ov, |_| {}), decode_chunked_with(&ratio(136_536), &c_ov, |_| {})), (Ok(136_535), Err(E::OverheadTooLarge)));
    {
        let (mut d, mut pad, mut cur) = (ChunkedDecoder::new(c_ov), [abusive(99, false).as_slice(), b"1;", &[b'e'; 419], b"\r\nX\r\n"].concat(), 0);
        while cur < pad.len() {
            match d.step(&pad[cur..]).unwrap() {
                Step::Data { consumed, .. } | Step::Incomplete { consumed } => cur += consumed,
                Step::End { .. } => panic!(),
            }
        }
        pad.clear();
        assert!(d.wire_read() - d.total_decoded() >= 102_392 && d.wire_read() - d.total_decoded() < 102_400 && d.step(b"1\r\na\r\n0\r\n\r\n") == Err(E::OverheadTooLarge));
    }
    // SIMD fast trailer path (>= 32B) including one-shot decode_chunked_in_place.
    {
        let fast_trl = b"5\r\nhello\r\n0\r\nX-Checksum: sha256=0123456789abcdef\r\nServer-Timing: db;dur=5\r\n\r\n";
        let exp_trl = b"X-Checksum: sha256=0123456789abcdef\r\nServer-Timing: db;dur=5\r\n";
        let (dec, mut ip) = (decode_chunked_with_trailers(fast_trl, &c, |_| {}).unwrap(), fast_trl.to_vec());
        let ipr = decode_chunked_in_place(&mut ip, &c).unwrap();
        assert_eq!(
            (dec.consumed, dec.trailers, drive_ch(fast_trl, c, usize::MAX).unwrap().2.as_slice(), ipr.body(&ip), ipr.trailers(&ip)),
            (fast_trl.len(), exp_trl.as_slice(), exp_trl.as_slice(), b"hello".as_slice(), exp_trl.as_slice())
        );
    }
    // SWAR trailer scanner coverage + single-pass callback + TrailerIter fold parity.
    for &(line, ec, ee, ea) in &[
        (b"a\tb:v\r\n".as_slice(), 3usize, 5usize, 7usize),
        (b"a\x00b:v\r\n", 3, 5, 7),
        (b"a:\x80\xff\r\n", 1, 4, 6),
        (b"X-Long-Header: 0123456789abcdef\r\n", 13, 31, 33),
        (b"01234567:89abcdef\r\n", 8, 17, 19),
        (b"0123\t5:7\r\n", 6, 8, 10),
        (b"0123\x00567:abcdef\x80\xff\r\n", 8, 17, 19),
    ] {
        assert_eq!(scan_trailer_line(line, 0, true, 8192), Ok(Some((ec, ee, ea))));
    }
    assert_eq!((scan_trailer_line(b"0123456789abcdef", 0, true, 8192), scan_trailer_line(b"0123456789abcdef\r\n", 0, true, 8192)), (Ok(None), Err(E::MalformedTrailer)));
    (1..=20).for_each(|n| (0..=20).for_each(|v| assert_eq!(scan_trailer_line(&[vec![b'N'; n].as_slice(), b":", &vec![b'v'; v], b"\r\n"].concat(), 0, true, 8192), Ok(Some((n, n + 1 + v, n + 3 + v))))));
    {
        let (w, mut body, mut trls) = (b"5\r\nhello\r\n0\r\nX-T:  v \t\r\nX-U: w\r\n\r\n", Vec::new(), Vec::new());
        assert_eq!(decode_chunked_with_trailer_cb(w, &c, |s| body.extend_from_slice(s), |t| trls.push(t)), Ok(w.len()));
        assert_eq!((body.as_slice(), trls), (b"hello".as_slice(), vec![Trailer { name: b"X-T", value: b"v" }, Trailer { name: b"X-U", value: b"w" }]));
        assert_eq!(decode_chunked_with_trailer_cb(b"3\r\nabc\r\n0\r\n\r\n", &c, |_| {}, |_| panic!("unexpected trailer")), Ok(13));
    }
    for &(raw, conf) in &[(b"".as_slice(), c), (b"X-A: \t 1 \r\nX-B: 2\r\n", c), (b"X-A: 1\r\nbad\r\nX-C: 3\r\n", c), (b"X-A: 1\r\nX-B: 2\r\n", c.with_max_trailers(1)), (b"X-A: 123456\r\n", c8)] {
        let (mut it, mut f_out) = (TrailerIter::new(raw, conf), Vec::new());
        let n_out: Vec<_> = it.by_ref().collect();
        TrailerIter::new(raw, conf).for_each(|v| f_out.push(v));
        assert_eq!((f_out, it.next()), (n_out, None));
    }
    // CWE-444 framing conflict, SpanHeader non-panic, and response framing matrix.
    for &(raw, expected) in &[
        (b"POST /x HTTP/1.1\r\nContent-Length: 7\r\n\r\n".as_slice(), Ok(F::ContentLength(7))),
        (b"POST /x HTTP/1.1\r\nContent-Length: 7\r\nContent-Length: 7\r\n\r\n", Err(E::FramingConflict)),
        (b"POST /x HTTP/1.1\r\nContent-Length: 7\r\nTransfer-Encoding: chunked\r\n\r\n", Err(E::FramingConflict)),
        (b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", Err(E::FramingConflict)),
        (b"POST /x HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n", Err(E::FramingConflict)),
        (b"POST /x HTTP/1.1\r\ntRaNsFeR-eNcOdInG: chunked\r\n\r\n", Ok(F::Chunked)),
    ] {
        let (ver, _, hdrs, _) = parse_raw_http_head(raw);
        assert_eq!(framing_from_request_span_headers(raw, &hdrs, ver), expected);
    }
    let bad_span = SpanHeader { name: Span { off: 0, len: 99 }, value: Span { off: 0, len: 1 } };
    let ovf_span = SpanHeader { name: Span { off: u32::MAX, len: 5 }, value: Span { off: 0, len: 0 } };
    assert_eq!(
        (framing_from_span_headers(b"abc", &[bad_span], 1, F::NoBody), framing_from_span_headers(b"abc", &[ovf_span], 1, F::NoBody), framing_from_request_span_headers(b"abc", &[bad_span], 1)),
        (Err(E::Incomplete), Err(E::Incomplete), Err(E::Incomplete))
    );
    for &(raw, method, expected) in &[
        (b"HTTP/1.1 100 Continue\r\nContent-Length: 5\r\n\r\n".as_slice(), M::Other, Err(E::FramingConflict)),
        (b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n", M::Other, Err(E::FramingConflict)),
        (b"HTTP/1.1 304 Not Modified\r\nContent-Length: 10\r\n\r\n", M::Other, Ok(F::NoBody)),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n", M::Head, Ok(F::NoBody)),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n", M::Connect, Err(E::FramingConflict)),
        (b"HTTP/1.1 200 OK\r\n\r\n", M::Connect, Ok(F::NoBody)),
        (b"HTTP/1.1 407 Proxy\r\nContent-Length: 15\r\n\r\n", M::Connect, Ok(F::ContentLength(15))),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", M::Other, Ok(F::Chunked)),
        (b"HTTP/1.1 200 OK\r\n\r\n", M::Other, Ok(F::CloseDelimited)),
        (b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n", M::Other, Err(E::MalformedContentLength)),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", M::Other, Err(E::FramingConflict)),
        (b"HTTP/1.1 100 Continue\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", M::Other, Err(E::FramingConflict)),
        (b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", M::Other, Err(E::FramingConflict)),
        (b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", M::Other, Err(E::FramingConflict)),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", M::Head, Err(E::FramingConflict)),
    ] {
        let (ver, code, hdrs, _) = parse_raw_http_head(raw);
        assert_eq!(framing_from_response_span_headers(raw, &hdrs, ver, code, method), expected);
    }
    let small = BodyConfig::new().with_max_body(10);
    let big_cl = [("Content-Length", b"11".as_slice())];
    let conflict = [("Content-Length", b"5".as_slice()), ("Transfer-Encoding", b"chunked".as_slice())];
    assert_eq!(
        (
            framing_from_request_headers_with_config(&big_cl, 1, &small),
            framing_from_response_headers_with_config(&big_cl, 1, 200, M::Other, &small),
            framing_from_response_headers_with_config(&big_cl, 1, 200, M::Head, &small),
            framing_from_response_headers_with_config(&big_cl, 1, 304, M::Other, &small),
            framing_from_response_headers(&conflict, 1, 204, M::Other),
            framing_from_response_headers_with_config(&conflict, 1, 200, M::Head, &small),
        ),
        (Err(E::BodyTooLarge), Err(E::BodyTooLarge), Ok(F::NoBody), Ok(F::NoBody), Err(E::FramingConflict), Err(E::FramingConflict))
    );
    let (mut d, req_raw, resp_raw) = (BodyDecoder::new(F::Chunked, cr).unwrap(), b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n");
    let (req_ver, _, req_hdrs, hl) = parse_raw_http_head(req_raw);
    let (resp_ver, resp_code, resp_hdrs, rhl) = parse_raw_http_head(resp_raw);
    let req_pairs = [("Content-Length", b"5".as_slice())];
    let resp_pairs = [("Transfer-Encoding", b"chunked".as_slice())];
    assert_eq!(
        (M::from_bytes(b"HEAD"), M::from_bytes(b"CONNECT"), M::from_bytes(b"head"), d.reset(F::ContentLength(99)), d.framing(), d.is_done(), d.is_errored()),
        (M::Head, M::Connect, M::Other, Err(E::BodyTooLarge), F::ContentLength(0), false, true)
    );
    assert_eq!(drive_uni(&mut BodyDecoder::from_request_span_headers(req_raw, &req_hdrs, req_ver, cr).unwrap(), &req_raw[hl..], 3, false).unwrap().0, b"hello");
    assert_eq!(drive_uni(&mut BodyDecoder::from_response_span_headers(resp_raw, &resp_hdrs, resp_ver, resp_code, M::Other, cr).unwrap(), &resp_raw[rhl..], 3, false).unwrap().0, b"abc");
    assert_eq!(drive_uni(&mut BodyDecoder::from_request_headers(req_pairs, req_ver, cr).unwrap(), &req_raw[hl..], 3, false).unwrap().0, b"hello");
    assert_eq!(drive_uni(&mut BodyDecoder::from_response_headers(resp_pairs, resp_ver, resp_code, M::Other, cr).unwrap(), &resp_raw[rhl..], 3, false).unwrap().0, b"abc");
    assert_eq!(drive_uni(&mut BodyDecoder::from_span_headers(req_raw, &req_hdrs, req_ver, F::NoBody, cr).unwrap(), &req_raw[hl..], 3, false).unwrap().0, b"hello");
    assert_eq!(framing_from_response_headers(resp_pairs, 1, 200, M::Head), Ok(F::NoBody));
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
    assert!(core::mem::size_of::<BodyDecoder>() < 136);
    for &(hex, sz, win) in &[(b"a".as_slice(), 0xausize, 3usize), (b"1F", 0x1f, 7), (b"3ff", 0x3ff, 64), (b"1000", 0x1000, 1024), (b"1a2B", 0x1a2b, 512), (b"4000", 0x4000, 1024), (b"10000", 0x10000, 4096)] {
        let pay: Vec<u8> = (0..sz).map(|i| (i & 0xFF) as u8).collect();
        let wire = [hex, b"\r\n", &pay, b"\r\n0\r\n\r\n"].concat();
        assert_eq!((drive_ch(&wire, c4m, win).unwrap().0, drive_uni(&mut BodyDecoder::new(F::Chunked, c4m).unwrap(), &wire, win, false).unwrap().0, drive_ip(&wire, c4m, win).unwrap().0), (pay.clone(), pay.clone(), pay));
    }
    for partial in [b"".as_slice(), b"5", b"5\r\nhe", b"5\r\nhello", b"5\r\nhello\r", b"5\r\nhello\r\n0\r\n", b"5\r\nhello\r\n0\r\nX-A: 1\r\n"] {
        let (mut ch, mut ip, mut uni) = (ChunkedDecoder::new(c), InPlaceChunkedDecoder::new(c), BodyDecoder::new(F::Chunked, c).unwrap());
        let (_, _, _) = (ch.step(partial), ip.step(&mut partial.to_vec()), uni.step(partial));
        assert_eq!((ch.finish_eof(), ip.finish_eof(), uni.finish_eof()), (Err(E::Incomplete), Err(E::Incomplete), Err(E::Incomplete)));
    }
}

#[test]
fn decoder_accessors_drain_keepalive_and_stacked_te_framing() {
    let cfg = BodyConfig::new().with_max_body(64);
    assert_copy(cfg);
    assert!(!cfg.allow_te_list);
    let (ch, ip, mut cl, mut cd) = (ChunkedDecoder::new(cfg), InPlaceChunkedDecoder::new(cfg), ClDecoder::new(5, cfg).unwrap(), CloseDelimitedDecoder::new(cfg));
    assert_eq!((ch.config(), ch.wire_read(), ip.config(), ip.wire_read(), cl.wire_read(), cd.wire_read()), (cfg, 0, cfg, 0, 0, 0));
    assert_eq!((cl.step(b"ab"), cd.step(b"xyz"), cl.wire_read(), cd.wire_read()), (Ok(Step::Data { data: b"ab", consumed: 2 }), Ok(Step::Data { data: b"xyz", consumed: 3 }), 2, 3));
    let mut d = BodyDecoder::new(F::NoBody, cfg).unwrap();
    assert_eq!((d.remaining(), d.wire_read(), d.needs_eof(), d.config(), d.can_keep_alive(), d.is_errored(), d.drain(b"NEXT", 16)), (Some(0), 0, false, cfg, true, false, Ok(DrainStep::Done { consumed: 0 })));
    d.reset(F::ContentLength(5)).unwrap();
    assert!(!d.can_keep_alive());
    assert_eq!((d.remaining(), d.wire_read(), d.needs_eof(), d.step(b"hel"), d.remaining(), d.wire_read()), (Some(5), 0, false, Ok(Step::Data { data: b"hel", consumed: 3 }), Some(2), 3));
    assert_eq!(
        (d.drain(b"loPIPELINED", 1), d.can_keep_alive(), d.drain(b"oPIPELINED", 8), d.can_keep_alive(), d.remaining(), d.wire_read()),
        (Ok(DrainStep::LimitExceeded { consumed: 1 }), false, Ok(DrainStep::Done { consumed: 1 }), true, Some(0), 5)
    );
    d.reset(F::Chunked).unwrap();
    assert_eq!((d.remaining(), d.wire_read(), d.needs_eof(), d.can_keep_alive(), d.step(b"5\r\nhel")), (None, 0, false, false, Ok(Step::Data { data: b"hel", consumed: 6 })));
    assert_eq!((d.remaining(), d.wire_read(), d.total_decoded(), d.step(b"lo\r\n0\r\nX-T: 1\r\n\r\n")), (None, 6, 3, Ok(Step::Data { data: b"lo", consumed: 4 })));
    assert_eq!(
        (d.step(b"0\r\nX-T: 1\r\n\r\n"), d.remaining(), d.wire_read(), d.total_decoded(), d.needs_eof(), d.can_keep_alive()),
        (Ok(Step::End { trailers: b"X-T: 1\r\n", consumed: 13 }), Some(0), 23, 5, false, true)
    );
    // Bounded chunked drain leaving pipelined bytes untouched + partial + budget exceeded + error state.
    d.reset(F::Chunked).unwrap();
    assert_eq!((d.drain(b"3\r\nabc\r\n0\r\n\r\nNEXT", 32), d.can_keep_alive(), d.total_decoded(), d.wire_read()), (Ok(DrainStep::Done { consumed: 13 }), true, 3, 13));
    d.reset(F::Chunked).unwrap();
    assert_eq!(
        (d.drain(b"5\r\nhe", 32), d.drain(b"llo\r\n0\r\n\r\n", 2), d.drain(b"o\r\n0\r\n\r\nNEXT", 16), d.can_keep_alive()),
        (Ok(DrainStep::Incomplete { consumed: 5 }), Ok(DrainStep::LimitExceeded { consumed: 2 }), Ok(DrainStep::Done { consumed: 8 }), true)
    );
    d.reset(F::Chunked).unwrap();
    assert_eq!((d.drain(b"ZZ\r\n", 16), d.is_errored(), d.can_keep_alive(), d.drain(b"0\r\n\r\n", 16)), (Err(E::MalformedChunkSize), true, false, Ok(DrainStep::LimitExceeded { consumed: 0 })));
    // CloseDelimited is never keep-alive eligible and drain immediately returns LimitExceeded.
    d.reset(F::CloseDelimited).unwrap();
    assert_eq!(
        (d.remaining(), d.wire_read(), d.needs_eof(), d.can_keep_alive(), d.drain(b"abc", 16), d.step(b"abc")),
        (None, 0, true, false, Ok(DrainStep::LimitExceeded { consumed: 0 }), Ok(Step::Data { data: b"abc", consumed: 3 }))
    );
    assert_eq!((d.finish_eof(), d.remaining(), d.wire_read(), d.needs_eof(), d.can_keep_alive()), (Ok(()), Some(0), 3, false, false));
    d.reset(F::ContentLength(5)).unwrap();
    assert_eq!((d.finish_eof(), d.is_errored(), d.can_keep_alive()), (Err(E::Incomplete), true, false));
    d.reset(F::NoBody).unwrap();
    assert_eq!((d.remaining(), d.wire_read(), d.needs_eof(), d.is_errored(), d.can_keep_alive()), (Some(0), 0, false, false, true));

    // Stacked TE & OWS matrix.
    let (strict, stacked) = (BodyConfig::new(), BodyConfig::new().with_allow_te_list(true));
    assert!(stacked.allow_te_list);
    type TeCase<'a> = (&'a [(&'a str, &'a [u8])], u8, Result<F, E>, Result<F, E>);
    let te_cases: &[TeCase<'_>] = &[
        (&[("Transfer-Encoding", b"chunked")], 1, Ok(F::Chunked), Ok(F::Chunked)),
        (&[("Transfer-Encoding", b"chunked ")], 1, Ok(F::Chunked), Ok(F::Chunked)),
        (&[("Transfer-Encoding", b"chunked\t")], 1, Ok(F::Chunked), Ok(F::Chunked)),
        (&[("Transfer-Encoding", b" \tchunked \t")], 1, Ok(F::Chunked), Ok(F::Chunked)),
        (&[("Transfer-Encoding", b"   ")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"chunked\x0b")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Content-Length", b"5 ")], 1, Ok(F::ContentLength(5)), Ok(F::ContentLength(5))),
        (&[("Content-Length", b"5\t ")], 1, Ok(F::ContentLength(5)), Ok(F::ContentLength(5))),
        (&[("Content-Length", b" \t42\t ")], 1, Ok(F::ContentLength(42)), Ok(F::ContentLength(42))),
        (&[("Content-Length", b"5 0")], 1, Err(E::MalformedContentLength), Err(E::MalformedContentLength)),
        (&[("Content-Length", b"5\x0b")], 1, Err(E::MalformedContentLength), Err(E::MalformedContentLength)),
        (&[("Content-Length", b"   ")], 1, Err(E::MalformedContentLength), Err(E::MalformedContentLength)),
        (&[("Transfer-Encoding", b"gzip, chunked")], 1, Err(E::FramingConflict), Ok(F::Chunked)),
        (&[("Transfer-Encoding", b"gzip, deflate, CHUNKED")], 1, Err(E::FramingConflict), Ok(F::Chunked)),
        (&[("Transfer-Encoding", b"x-gzip, compress, chunked")], 1, Err(E::FramingConflict), Ok(F::Chunked)),
        (&[("Transfer-Encoding", b" gzip , \t chunked ")], 1, Err(E::FramingConflict), Ok(F::Chunked)),
        (&[("Transfer-Encoding", b"gzip"), ("Transfer-Encoding", b"chunked")], 1, Err(E::FramingConflict), Ok(F::Chunked)),
        (&[("Transfer-Encoding", b"gzip, deflate"), ("Transfer-Encoding", b"compress, chunked")], 1, Err(E::FramingConflict), Ok(F::Chunked)),
        (&[("Transfer-Encoding", b"chunked, gzip")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"chunked"), ("Transfer-Encoding", b"gzip")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"chunked, chunked")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"chunked"), ("Transfer-Encoding", b"chunked")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"gzip, chunked, chunked")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"gzip")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"gzip, deflate")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b", chunked")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"gzip, , chunked")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"gzip, chunked,")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"gzip"), ("Transfer-Encoding", b""), ("Transfer-Encoding", b"chunked")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"bad token, chunked")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"gzip;q=1, chunked")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"gzip, chunked")], 0, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Transfer-Encoding", b"gzip, chunked"), ("Content-Length", b"5")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
        (&[("Content-Length", b"5"), ("Transfer-Encoding", b"gzip, chunked")], 1, Err(E::FramingConflict), Err(E::FramingConflict)),
    ];
    for &(pairs, ver, exp_strict, exp_stacked) in te_cases {
        assert_eq!(
            (
                framing_from_request_headers(pairs, ver),
                framing_from_request_headers_with_config(pairs, ver, &strict),
                framing_from_request_headers_with_config(pairs, ver, &stacked),
                framing_from_response_headers_with_config(pairs, ver, 200, M::Other, &stacked)
            ),
            (exp_strict, exp_strict, exp_stacked, exp_stacked)
        );
        assert_eq!(
            (
                BodyDecoder::from_request_headers(pairs, ver, strict).map(|u| u.framing()),
                BodyDecoder::from_request_headers(pairs, ver, stacked).map(|u| u.framing()),
                BodyDecoder::from_response_headers(pairs, ver, 200, M::Other, stacked).map(|u| u.framing())
            ),
            (exp_strict, exp_stacked, exp_stacked)
        );
    }
    let (req_raw, resp_raw) =
        (b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked \r\n\r\n3\r\nabc\r\n0\r\n\r\n", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\t\r\n\r\n2\r\nok\r\n0\r\n\r\n");
    let (req_ver, _, req_hdrs, hl) = parse_raw_http_head(req_raw);
    let (resp_ver, resp_code, resp_hdrs, rhl) = parse_raw_http_head(resp_raw);
    assert_eq!(
        (framing_from_request_span_headers(req_raw, &req_hdrs, req_ver), framing_from_response_span_headers(resp_raw, &resp_hdrs, resp_ver, resp_code, M::Other)),
        (Err(E::FramingConflict), Err(E::FramingConflict))
    );
    assert_eq!(
        (
            framing_from_request_span_headers_with_config(req_raw, &req_hdrs, req_ver, &stacked),
            framing_from_response_span_headers_with_config(resp_raw, &resp_hdrs, resp_ver, resp_code, M::Other, &stacked),
            framing_from_span_headers_with_config(req_raw, &req_hdrs, req_ver, F::NoBody, &stacked)
        ),
        (Ok(F::Chunked), Ok(F::Chunked), Ok(F::Chunked))
    );
    assert_eq!(framing_from_response_headers_with_config([("Transfer-Encoding", b"gzip, chunked".as_slice())], 1, 204, M::Other, &stacked), Err(E::FramingConflict));
    assert_eq!(
        (
            drive_uni(&mut BodyDecoder::from_request_span_headers(req_raw, &req_hdrs, req_ver, stacked).unwrap(), &req_raw[hl..], 3, false).unwrap().0,
            drive_uni(&mut BodyDecoder::from_response_span_headers(resp_raw, &resp_hdrs, resp_ver, resp_code, M::Other, stacked).unwrap(), &resp_raw[rhl..], 3, false).unwrap().0
        ),
        (b"abc".to_vec(), b"ok".to_vec())
    );
    let h_te_bad_cl = [("Transfer-Encoding", b"chunked".as_slice()), ("Content-Length", b"abc".as_slice())];
    let h_te_big_cl = [("Transfer-Encoding", b"chunked".as_slice()), ("Content-Length", b"99".as_slice())];
    let h_mixed = [("cOnTeNt-LeNgTh", b" \t12\t ".as_slice())];
    assert_eq!(
        (
            framing_from_request_headers(&h_te_bad_cl, 1),
            framing_from_request_headers_with_config(&h_te_big_cl, 1, &cfg),
            framing_from_request_headers(&h_mixed, 0),
            framing_from_request_headers(EMPTY_HDRS, 0),
            framing_from_response_headers(EMPTY_HDRS, 0, 200, M::Other),
            framing_from_request_headers(&h_mixed, 2)
        ),
        (Err(E::MalformedContentLength), Err(E::BodyTooLarge), Ok(F::ContentLength(12)), Ok(F::NoBody), Ok(F::CloseDelimited), Err(E::FramingConflict))
    );
}

#[test]
fn outbound_http1_body_encoder_roundtrip_and_errors() {
    assert_eq!((chunk_encoded_len(0), chunk_encoded_len(5), chunk_encoded_len(16), chunk_encoded_len(255), chunk_encoded_len(256)), (0, 10, 22, 261, 263));
    let (mut stack, mut enc) = ([0u8; 128], ChunkedEncoder::new());
    let mut sink = SliceSink::new(&mut stack);
    assert_eq!(
        (enc.write_chunk(b"", &mut sink), enc.write_chunk(b"hello", &mut sink), enc.write_chunk(b" world!", &mut sink), enc.finish_with_trailers([(b"X-Digest".as_slice(), b"sha256=ok".as_slice())], &mut sink)),
        (Ok(0), Ok(10), Ok(12), Ok(26))
    );
    assert_eq!((enc.is_finished(), enc.total_payload(), enc.wire_written(), enc.write_chunk(b"x", &mut sink), enc.finish(&mut sink)), (true, 12, 48, Err(EncodeError::AlreadyFinished), Err(EncodeError::AlreadyFinished)));
    let wire = sink.as_slice();
    assert_eq!(wire, b"5\r\nhello\r\n7\r\n world!\r\n0\r\nX-Digest: sha256=ok\r\n\r\n");
    assert_eq!(drive_ch(wire, BodyConfig::new(), 7).unwrap(), (b"hello world!".to_vec(), wire.len(), b"X-Digest: sha256=ok\r\n".to_vec()));

    let (mut small, mut trl_buf) = ([0u8; 9], [0u8; 64]);
    let (mut ss, mut ts) = (SliceSink::new(&mut small), SliceSink::new(&mut trl_buf));
    assert_eq!((encode_chunk(b"hello", &mut ss), ss.len()), (Err(EncodeError::SinkOverflow), 0));
    for (n, v, err) in [(b"".as_slice(), b"v".as_slice(), EncodeError::InvalidTrailerName), (b"Bad Name", b"v", EncodeError::InvalidTrailerName), (b"X-Bad", b"val\r\nInject: 1", EncodeError::InvalidTrailerValue)] {
        assert_eq!((encode_chunk_end_with_trailers([(n, v)], &mut ts), ts.len()), (Err(err), 0));
    }
    let (mut cl_raw, mut cl) = ([0u8; 32], ClEncoder::new(5));
    let mut out = SliceSink::new(&mut cl_raw);
    assert_eq!((cl.write(b"", &mut out), cl.write(b"hel", &mut out), cl.remaining(), cl.total_written(), cl.is_finished()), (Ok(0), Ok(3), 2, 3, false));
    assert_eq!((cl.finish(), cl.write(b"lo!", &mut out), cl.write(b"lo", &mut out), cl.finish(), out.as_slice()), (Err(EncodeError::IncompleteBody), Err(EncodeError::LengthOverflow), Ok(2), Ok(()), b"hello".as_slice()));

    let (mut be, mut buf_raw) = (BodyEncoder::new(F::NoBody), [0u8; 64]);
    let mut buf = SliceSink::new(&mut buf_raw);
    assert_eq!((be.framing(), be.is_finished(), be.write(b"x", &mut buf)), (F::NoBody, false, Err(EncodeError::LengthOverflow)));
    assert_eq!(
        (
            be.finish_with_trailers([(b"X-T".as_slice(), b"1".as_slice())], &mut buf),
            be.finish(&mut buf),
            be.is_finished(),
            be.finish(&mut buf),
            be.write(b"", &mut buf),
            be.finish_with_trailers([(b"X-T".as_slice(), b"1".as_slice())], &mut buf)
        ),
        (Err(EncodeError::InvalidFraming), Ok(0), true, Err(EncodeError::AlreadyFinished), Err(EncodeError::AlreadyFinished), Err(EncodeError::AlreadyFinished))
    );
    be.reset(F::ContentLength(0));
    assert_eq!((be.is_finished(), be.finish(&mut buf), be.is_finished()), (false, Ok(0), true));
    be.reset(F::ContentLength(4));
    assert_eq!(
        (be.write(b"test", &mut buf), be.is_finished(), be.finish(&mut buf), be.is_finished(), be.finish(&mut buf), be.write(b"", &mut buf), buf.as_slice()),
        (Ok(4), false, Ok(0), true, Err(EncodeError::AlreadyFinished), Err(EncodeError::AlreadyFinished), b"test".as_slice())
    );
    buf.clear();
    be.reset(F::Chunked);
    assert_eq!((be.write(b"abc", &mut buf), be.finish(&mut buf), buf.as_slice(), be.total_payload(), be.wire_written(), be.is_finished()), (Ok(8), Ok(5), b"3\r\nabc\r\n0\r\n\r\n".as_slice(), 3, 13, true));
    buf.clear();
    be.reset(F::CloseDelimited);
    assert_eq!(
        (be.write(b"eof-data", &mut buf), be.finish(&mut buf), be.finish(&mut buf), be.write(b"more", &mut buf), buf.as_slice()),
        (Ok(8), Ok(0), Err(EncodeError::AlreadyFinished), Err(EncodeError::AlreadyFinished), b"eof-data".as_slice())
    );

    // Zero-copy VectoredChunk + coalesced final chunk + unified BodyEncoder vectored framing.
    let (empty_v, fin_empty, fin_pay, mut venc) = (frame_chunk_vectored(b""), frame_final_chunk_vectored(b""), frame_final_chunk_vectored(b"bye"), ChunkedEncoder::new());
    assert!(empty_v.is_empty() && !empty_v.is_final() && empty_v.wire_len() == 0 && empty_v.slices() == [b"".as_slice(), b"", b""]);
    assert!(fin_empty.is_final() && fin_empty.slices() == [b"".as_slice(), b"", b"0\r\n\r\n"] && fin_empty.wire_len() == 5);
    assert!(fin_pay.is_final() && fin_pay.slices() == [b"3\r\n".as_slice(), b"bye", b"\r\n0\r\n\r\n"] && fin_pay.wire_len() == 13);
    let v1 = venc.frame_chunk(b"hello world").unwrap();
    assert_eq!((v1.prefix(), v1.payload(), v1.suffix(), v1.wire_len(), venc.total_payload(), venc.wire_written()), (b"b\r\n".as_slice(), b"hello world".as_slice(), b"\r\n".as_slice(), 16, 11, 16));
    let vf = venc.frame_final_chunk(b"!").unwrap();
    assert_eq!(
        (vf.slices(), vf.wire_len(), vf.is_final(), venc.is_finished(), venc.total_payload(), venc.wire_written(), venc.frame_chunk(b"x")),
        ([b"1\r\n".as_slice(), b"!", b"\r\n0\r\n\r\n"], 11, true, true, 12, 27, Err(EncodeError::AlreadyFinished))
    );
    #[cfg(feature = "std")]
    {
        use std::io::Write;
        let mut vw = Vec::new();
        assert_eq!((vw.write_vectored(&v1.io_slices()).unwrap(), vw.write_vectored(&vf.io_slices()).unwrap()), (16, 11));
        assert_eq!(drive_ch(&vw, BodyConfig::new(), 5).unwrap().0, b"hello world!");
    }
    be.reset(F::Chunked);
    let bvf = be.frame_final_chunk(b"done").unwrap();
    assert_eq!((bvf.slices(), be.is_finished(), be.total_payload(), be.wire_written()), ([b"4\r\n".as_slice(), b"done", b"\r\n0\r\n\r\n"], true, 4, 14));
    be.reset(F::ContentLength(5));
    assert_eq!(
        (be.frame_chunk(b"he").unwrap().slices(), be.frame_final_chunk(b"l"), be.frame_final_chunk(b"llo").unwrap().slices(), be.is_finished()),
        ([b"".as_slice(), b"he", b""], Err(EncodeError::IncompleteBody), [b"".as_slice(), b"llo", b""], true)
    );
    be.reset(F::CloseDelimited);
    assert_eq!(
        (be.frame_chunk(b"ab").unwrap().slices(), be.frame_final_chunk(b"cd").unwrap().slices(), be.is_finished(), be.frame_chunk(b"e")),
        ([b"".as_slice(), b"ab", b""], [b"".as_slice(), b"cd", b""], true, Err(EncodeError::AlreadyFinished))
    );
    be.reset(F::NoBody);
    assert_eq!((be.frame_chunk(b"x"), be.frame_final_chunk(b"").unwrap().wire_len(), be.frame_final_chunk(b"")), (Err(EncodeError::LengthOverflow), 0, Err(EncodeError::AlreadyFinished)));

    // Outbound RFC 9112 framing derivation (preventing HTTP/1.0 chunked and invalid combinations).
    for &(ver, status, method, cl, exp) in &[
        (1u8, 200u16, M::Other, None, Ok(F::Chunked)),
        (0, 200, M::Other, None, Ok(F::CloseDelimited)),
        (0, 200, M::Other, Some(5), Ok(F::ContentLength(5))),
        (1, 200, M::Other, Some(5), Ok(F::ContentLength(5))),
        (1, 100, M::Other, None, Ok(F::NoBody)),
        (1, 100, M::Other, Some(0), Err(EncodeError::InvalidFraming)),
        (1, 204, M::Other, None, Ok(F::NoBody)),
        (1, 204, M::Other, Some(5), Err(EncodeError::InvalidFraming)),
        (1, 304, M::Other, Some(9), Ok(F::NoBody)),
        (1, 200, M::Head, Some(9), Ok(F::NoBody)),
        (1, 200, M::Connect, Some(9), Err(EncodeError::InvalidFraming)),
        (1, 200, M::Connect, None, Ok(F::NoBody)),
        (1, 407, M::Connect, Some(9), Ok(F::ContentLength(9))),
        (2, 200, M::Other, None, Err(EncodeError::InvalidFraming)),
        (1, 99, M::Other, None, Err(EncodeError::InvalidFraming)),
        (1, 1000, M::Other, None, Err(EncodeError::InvalidFraming)),
    ] {
        assert_eq!((outbound_response_framing(ver, status, method, cl), BodyEncoder::for_response(ver, status, method, cl).map(|e| e.framing())), (exp, exp));
    }
    for &(ver, cl, ch, exp) in &[
        (1u8, None, true, Ok(F::Chunked)),
        (0, None, true, Err(EncodeError::InvalidFraming)),
        (1, Some(5), true, Err(EncodeError::InvalidFraming)),
        (1, Some(5), false, Ok(F::ContentLength(5))),
        (0, Some(5), false, Ok(F::ContentLength(5))),
        (1, None, false, Ok(F::NoBody)),
        (0, None, false, Ok(F::NoBody)),
        (2, None, false, Err(EncodeError::InvalidFraming)),
    ] {
        assert_eq!((outbound_request_framing(ver, cl, ch), BodyEncoder::for_request(ver, cl, ch).map(|e| e.framing())), (exp, exp));
    }
    for e in [
        EncodeError::SinkOverflow,
        EncodeError::AlreadyFinished,
        EncodeError::LengthOverflow,
        EncodeError::IncompleteBody,
        EncodeError::InvalidTrailerName,
        EncodeError::InvalidTrailerValue,
        EncodeError::ForbiddenTrailer,
        EncodeError::InvalidFraming,
    ] {
        assert!(!format!("{e}").is_empty() && format!("{e}") != format!("{e:?}"));
    }
}

#[test]
fn followup_rollback_simd_and_limit_edges() {
    // >256B chunk & trailer encoder rollbacks preserve pre-existing sink prefix cleanly.
    let big = vec![b'a'; 300];
    let mut raw = [0u8; 310];
    let mut ss = SliceSink::new(&mut raw);
    ss.try_extend_from_slice(b"PRE:").unwrap();
    assert_eq!((encode_chunk(&big, &mut ss), ss.as_slice()), (Err(EncodeError::SinkOverflow), b"PRE:".as_slice()));
    let mut ok_raw = [0u8; 320];
    let mut ok_ss = SliceSink::new(&mut ok_raw);
    let n = encode_chunk(&big, &mut ok_ss).unwrap();
    assert_eq!((n, ok_ss.len()), (3 + 2 + 300 + 2, 307));

    let v300 = vec![b'x'; 280];
    let mut tbuf_raw = [0u8; 512];
    let mut tbuf = SliceSink::new(&mut tbuf_raw);
    tbuf.try_extend_from_slice(b"KEEP").unwrap();
    assert_eq!(encode_chunk_end_with_trailers([(b"X-Big".as_slice(), v300.as_slice()), (b"Bad Name", b"1")], &mut tbuf), Err(EncodeError::InvalidTrailerName));
    assert_eq!(tbuf.as_slice(), b"KEEP");
    assert_eq!(encode_chunk_end_with_trailers([(b"X-Big".as_slice(), v300.as_slice()), (b"X-Ok", b"bad\r\n")], &mut tbuf), Err(EncodeError::InvalidTrailerValue));
    assert_eq!(tbuf.as_slice(), b"KEEP");
    let mut tiny = [0u8; 295];
    let mut tss = SliceSink::new(&mut tiny);
    tss.try_extend_from_slice(b"P:").unwrap();
    assert_eq!((encode_chunk_end_with_trailers([(b"X-Big".as_slice(), v300.as_slice())], &mut tss), tss.as_slice()), (Err(EncodeError::SinkOverflow), b"P:".as_slice()));

    // >=32B SIMD trailer block boundaries (31B, 32B, 33B) and >32 trailer header count fallback.
    let cfg = BodyConfig::new();
    for vlen in [23usize, 24, 25] {
        let mut wire = b"1\r\nz\r\n0\r\nX-A: ".to_vec();
        wire.extend(core::iter::repeat_n(b'v', vlen - 1));
        wire.extend_from_slice(b"\r\n\r\n");
        let mut ip = wire.clone();
        let d = decode_chunked_with_trailers(&wire, &cfg, |_| {}).unwrap();
        let ipd = decode_chunked_in_place(&mut ip, &cfg).unwrap();
        assert_eq!((d.consumed, ipd.consumed, ipd.decoded_len, &ip[ipd.trailers_start..ipd.trailers_end]), (wire.len(), wire.len(), 1, d.trailers));
    }
    for cnt in [32usize, 33] {
        let mut wire = b"1\r\na\r\n0\r\n".to_vec();
        for i in 0..cnt {
            wire.extend_from_slice(format!("X-H{i}: v\r\n").as_bytes());
        }
        wire.extend_from_slice(b"\r\n");
        let mut ip = wire.clone();
        assert_eq!(decode_chunked_with(&wire, &cfg, |_| {}), Ok(wire.len()));
        assert_eq!(decode_chunked_in_place(&mut ip, &cfg).map(|r| (r.decoded_len, r.consumed)), Ok((1, wire.len())));
        let tight = BodyConfig::new().with_max_trailers(cnt - 1);
        assert_eq!(decode_chunked_with(&wire, &tight, |_| {}), Err(E::MalformedTrailer));
    }
    // Exact max_trailer_line boundary (== ok, +1 err) across >=32B SIMD path.
    let line36 = b"0\r\nX-Exact-Line: 0123456789012345678\r\n\r\n"; // line len = 33
    assert_eq!(decode_chunked_with(line36, &BodyConfig::new().with_max_trailer_line(33), |_| {}), Ok(line36.len()));
    assert_eq!(decode_chunked_with(line36, &BodyConfig::new().with_max_trailer_line(32), |_| {}), Err(E::MalformedTrailer));

    // Exact zero/max limit edges.
    let z_body = BodyConfig::new().with_max_body(0);
    assert_eq!((decode_chunked_with(b"0\r\n\r\n", &z_body, |_| {}), decode_chunked_with(b"1\r\na\r\n0\r\n\r\n", &z_body, |_| {})), (Ok(5), Err(E::BodyTooLarge)));
    assert_eq!((decode_cl(b"", 0, &z_body), decode_cl(b"a", 1, &z_body)), (Ok(b"".as_slice()), Err(E::BodyTooLarge)));
    let z_ext = BodyConfig::new().with_max_extension(0);
    assert_eq!((decode_chunked_with(b"0\r\n\r\n", &z_ext, |_| {}), decode_chunked_with(b"0;a\r\n\r\n", &z_ext, |_| {})), (Ok(5), Err(E::MalformedChunkExtension)));
    let z_trl = BodyConfig::new().with_max_trailers(0);
    assert_eq!((decode_chunked_with(b"0\r\n\r\n", &z_trl, |_| {}), decode_chunked_with(b"0\r\nX-A: 1\r\n\r\n", &z_trl, |_| {})), (Ok(5), Err(E::MalformedTrailer)));
    let z_line = BodyConfig::new().with_max_trailer_line(0);
    assert_eq!((decode_chunked_with(b"0\r\n\r\n", &z_line, |_| {}), decode_chunked_with(b"0\r\nX:1\r\n\r\n", &z_line, |_| {})), (Ok(5), Err(E::MalformedTrailer)));
    let mut bd = BodyDecoder::new(F::ContentLength(4), BodyConfig::new()).unwrap();
    assert_eq!(bd.drain(b"abcd", 0), Ok(DrainStep::LimitExceeded { consumed: 0 }));
    let mut bd0 = BodyDecoder::new(F::ContentLength(0), BodyConfig::new()).unwrap();
    assert_eq!((bd0.is_done(), bd0.drain(b"", 0)), (true, Ok(DrainStep::Done { consumed: 0 })));
    assert!(core::mem::size_of::<BodyEncoder<()>>() <= 32);
}

#[test]
fn chunked_pull_fast_path_datacrlf_terminal_and_overhead_boundaries() {
    let cfg = BodyConfig::new();

    // 1. Split PS::DataCrlf boundary: \r\n followed by next chunk or terminal 0\r\n\r\n in same step().
    for use_bd in [false, true] {
        let mut cd = ChunkedDecoder::new(cfg);
        let mut bd = BodyDecoder::new(F::Chunked, cfg).unwrap();
        macro_rules! do_step {
            ($buf:expr) => {
                if use_bd {
                    bd.step($buf)
                } else {
                    cd.step($buf)
                }
            };
        }
        assert_eq!(do_step!(b"5\r\nhello"), Ok(Step::Data { data: b"hello", consumed: 8 }));
        assert_eq!(do_step!(b"\r\n5\r\nworld"), Ok(Step::Data { data: b"world", consumed: 10 }));
        assert_eq!(do_step!(b"\r\n0\r\n\r\nEXTRA"), Ok(Step::End { trailers: &[], consumed: 7 }));
        assert_eq!(if use_bd { (bd.is_done(), bd.total_decoded(), bd.wire_read()) } else { (cd.is_done(), cd.total_decoded(), cd.wire_read()) }, (true, 10, 25));
        assert_eq!(do_step!(b"EXTRA"), Ok(Step::End { trailers: &[], consumed: 0 }));

        // DataCrlf with partial next payload, incomplete \r, invalid terminator, and lenient \n.
        cd.reset();
        bd.reset(F::Chunked).unwrap();
        assert_eq!(do_step!(b"3\r\nabc"), Ok(Step::Data { data: b"abc", consumed: 6 }));
        assert_eq!(do_step!(b"\r\n4\r\nde"), Ok(Step::Data { data: b"de", consumed: 7 }));
        assert_eq!(do_step!(b"fg"), Ok(Step::Data { data: b"fg", consumed: 2 }));
        assert_eq!(do_step!(b"\r"), Ok(Step::Incomplete { consumed: 0 }));
        assert_eq!(do_step!(b"\r\n0\r\n\r\n"), Ok(Step::End { trailers: &[], consumed: 7 }));

        cd.reset();
        bd.reset(F::Chunked).unwrap();
        assert_eq!(do_step!(b"1\r\nx"), Ok(Step::Data { data: b"x", consumed: 4 }));
        assert_eq!(do_step!(b"XX0\r\n\r\n"), Err(E::MissingChunkTerminator));
    }
    let lenient = BodyConfig::new().with_strict_crlf(false);
    let mut lcd = ChunkedDecoder::new(lenient);
    assert_eq!(lcd.step(b"2\r\nhi"), Ok(Step::Data { data: b"hi", consumed: 5 }));
    assert_eq!(lcd.step(b"\n0\n\n"), Ok(Step::End { trailers: &[], consumed: 4 }));

    // 2. Inline 0\r\n\r\n (standalone, max_body=0) vs slow-path fallbacks (extensions, trailers, 00, incomplete).
    let mut d0 = ChunkedDecoder::new(BodyConfig::new().with_max_body(0));
    assert_eq!(d0.step(b"0\r\n\r\nPIPE"), Ok(Step::End { trailers: &[], consumed: 5 }));
    assert_eq!((d0.is_done(), d0.wire_read()), (true, 5));

    let mut dext = ChunkedDecoder::new(cfg);
    assert_eq!(dext.step(b"0;ext=1\r\n\r\n"), Ok(Step::End { trailers: &[], consumed: 11 }));
    let mut dtrl = ChunkedDecoder::new(cfg);
    assert_eq!(dtrl.step(b"0\r\nX-A: 1\r\n\r\n"), Ok(Step::End { trailers: b"X-A: 1\r\n", consumed: 13 }));
    let mut d00 = ChunkedDecoder::new(cfg);
    assert_eq!(d00.step(b"00\r\n\r\n"), Ok(Step::End { trailers: &[], consumed: 6 }));
    let mut dinc = ChunkedDecoder::new(cfg);
    assert_eq!(dinc.step(b"0\r\n\r"), Ok(Step::Incomplete { consumed: 3 }));
    assert_eq!(dinc.step(b"\r\n"), Ok(Step::End { trailers: &[], consumed: 2 }));

    // 3. Exact OverheadTooLarge boundary (102,400 overhead bytes) across DataCrlf and terminal 0\r\n\r\n.
    // 1-byte chunk "1\r\na\r\n" has 5 overhead bytes (6 wire, 1 payload).
    // 20,478 chunks => read=122,868, total=20,478, overhead=102,390 (enters slow path for exact 102,400 check).
    let mut d_ok = ChunkedDecoder::new(cfg);
    for _ in 0..20_478 {
        assert_eq!(d_ok.step(b"1\r\na\r\n"), Ok(Step::Data { data: b"a", consumed: 6 }));
    }
    // +5 overhead from 0\r\n\r\n => overhead = 102,395 < 102,400 => succeeds.
    assert_eq!(d_ok.step(b"0\r\n\r\n"), Ok(Step::End { trailers: &[], consumed: 5 }));
    assert_eq!((d_ok.wire_read() - d_ok.total_decoded(), d_ok.is_done()), (102_395, true));

    // 20,479 chunks => overhead = 102,395; then split DataCrlf + 0\r\n\r\n (+7 overhead => 102,402 >= 102,400) => OverheadTooLarge.
    let mut d_over = ChunkedDecoder::new(cfg);
    for _ in 0..20_478 {
        assert_eq!(d_over.step(b"1\r\na\r\n"), Ok(Step::Data { data: b"a", consumed: 6 }));
    }
    assert_eq!(d_over.step(b"1\r\na"), Ok(Step::Data { data: b"a", consumed: 4 }));
    // overhead is now 102,393; "\r\n0\r\n\r\n" adds 7 => 102,400 >= 102,400 and total < read/4 => OverheadTooLarge!
    assert_eq!(d_over.step(b"\r\n0\r\n\r\n"), Err(E::OverheadTooLarge));
}

#[test]
fn cycle16_wave2_hardening_and_regressions() {
    let cfg = BodyConfig::new();

    // 1. Terminal error latching across ChunkedDecoder, InPlaceChunkedDecoder, ClDecoder, CloseDelimitedDecoder, BodyDecoder.
    let mut ch = ChunkedDecoder::new(cfg);
    assert_eq!(ch.step(b"Z\r\n"), Err(E::MalformedChunkSize));
    assert!(!ch.is_done());
    assert!(ch.step(b"0\r\n\r\n").is_err());
    assert!(ch.finish_eof().is_err());
    ch.reset();
    assert_eq!(ch.step(b"0\r\n\r\n"), Ok(Step::End { trailers: &[], consumed: 5 }));

    let mut ip = InPlaceChunkedDecoder::new(cfg);
    let mut bad = *b"5\r\nhelloXX";
    assert_eq!(ip.step(&mut bad), Err(E::MissingChunkTerminator));
    assert!(!ip.is_done());
    let mut ok_end = *b"0\r\n\r\n";
    assert!(ip.step(&mut ok_end).is_err());
    assert!(ip.finish_eof().is_err());
    ip.reset();
    assert_eq!(ip.step(&mut ok_end), Ok(InPlaceStep::End { written: 0, consumed: 5, trailers_start: 3, trailers_end: 3 }));

    let mut bd = BodyDecoder::new(F::Chunked, cfg.with_max_body(8)).unwrap();
    assert_eq!(bd.step(b"9\r\n123456789\r\n"), Err(E::BodyTooLarge));
    assert!(bd.is_errored() && !bd.is_done() && !bd.can_keep_alive());
    assert!(bd.step(b"0\r\n\r\n").is_err());
    assert!(bd.finish_eof().is_err());
    assert_eq!(bd.reset(F::ContentLength(99)), Err(E::BodyTooLarge));
    assert!(bd.is_errored() && !bd.is_done() && !bd.can_keep_alive());
    assert!(bd.step(b"x").is_err());

    // 2. Bounded BodyDecoder::drain on split chunk headers (no infinite Incomplete { consumed: 0 } loop).
    let mut d_drain = BodyDecoder::new(F::Chunked, cfg).unwrap();
    assert_eq!(d_drain.drain(b"5\r\nhello\r\n0\r\n\r\n", 2), Ok(DrainStep::LimitExceeded { consumed: 0 }));
    assert_eq!(d_drain.drain(b"5\r\nhello\r\n0\r\n\r\n", 15), Ok(DrainStep::Done { consumed: 15 }));

    // 3. InPlaceChunkedDecoder overhead enforcement & non-Incomplete incremental size error propagation.
    let mut ip_ov = InPlaceChunkedDecoder::new(cfg);
    for _ in 0..20_478 {
        let mut chunk = *b"1\r\na\r\n";
        assert_eq!(ip_ov.step(&mut chunk), Ok(InPlaceStep::Incomplete { written: 1, consumed: 6 }));
    }
    let mut c_last = *b"1\r\na";
    assert_eq!(ip_ov.step(&mut c_last), Ok(InPlaceStep::Incomplete { written: 1, consumed: 4 }));
    let mut c_end = *b"\r\n0\r\n\r\n";
    assert_eq!(ip_ov.step(&mut c_end), Err(E::OverheadTooLarge));

    let mut ip_ext = InPlaceChunkedDecoder::new(cfg.with_max_extension(2));
    let mut bad_ext = *b"1;abcd\r\na\r\n";
    assert_eq!(ip_ext.step(&mut bad_ext), Err(E::MalformedChunkExtension));

    // 4. Response framing parity: reject status <100 / >999 and CL/TE on 1xx, 204, 2xx CONNECT.
    for bad_status in [0u16, 99, 1000] {
        assert_eq!(framing_from_response_headers(EMPTY_HDRS, 1, bad_status, M::Other), Err(E::FramingConflict));
    }
    for &(status, method) in &[(100u16, M::Other), (101, M::Other), (204, M::Other), (200, M::Connect), (201, M::Connect)] {
        assert_eq!(framing_from_response_headers(EMPTY_HDRS, 1, status, method), Ok(F::NoBody));
        assert_eq!(framing_from_response_headers([("Content-Length", b"0".as_slice())], 1, status, method), Err(E::FramingConflict));
        assert_eq!(framing_from_response_headers([("Transfer-Encoding", b"chunked".as_slice())], 1, status, method), Err(E::FramingConflict));
    }

    // 5. 101 Switching Protocols & 2xx CONNECT disable keep-alive in BodyDecoder::from_response*.
    let d101 = BodyDecoder::from_response_headers(EMPTY_HDRS, 1, 101, M::Other, cfg).unwrap();
    assert_eq!((d101.framing(), d101.can_keep_alive()), (F::NoBody, false));
    let d200_conn = BodyDecoder::from_response_headers(EMPTY_HDRS, 1, 200, M::Connect, cfg).unwrap();
    assert_eq!((d200_conn.framing(), d200_conn.can_keep_alive()), (F::NoBody, false));
    let d204 = BodyDecoder::from_response_headers(EMPTY_HDRS, 1, 204, M::Other, cfg).unwrap();
    assert_eq!((d204.framing(), d204.can_keep_alive()), (F::NoBody, true));

    // 6. 1..=4 hex digit chunks (lowercase + uppercase, 0x1000/0x2000/0x4000) across eager, pull, and split.
    for &(hex, sz) in &[("a", 10usize), ("F", 15), ("1a", 26), ("100", 256), ("1000", 4096), ("2aBc", 0x2abc)] {
        let mut wire = format!("{hex}\r\n").into_bytes();
        wire.resize(wire.len() + sz, b'x');
        wire.extend_from_slice(b"\r\n0\r\n\r\n");
        let mut out = Vec::new();
        assert_eq!(decode_chunked_with(&wire, &cfg, |s| out.extend_from_slice(s)), Ok(wire.len()));
        assert_eq!(out.len(), sz);
        assert_eq!(drive_ch(&wire, cfg, 13).unwrap().0.len(), sz);
    }

    // 7. Wide SIMD trailer validation (31, 32, 33, 64, 65 trailers) via both trailers_slice_cb and decode_chunked_with.
    for &n in &[31usize, 32, 33, 64, 65] {
        let mut trl = Vec::new();
        for i in 0..n {
            trl.extend_from_slice(format!("X-T{i}: val{i}\r\n").as_bytes());
        }
        let mut wire = b"1\r\na\r\n0\r\n".to_vec();
        wire.extend_from_slice(&trl);
        wire.extend_from_slice(b"\r\n");
        let c = cfg.with_max_trailers(n * 20);
        let mut count = 0usize;
        assert_eq!(decode_chunked_with_trailer_cb(&wire, &c, |_| {}, |_| count += 1), Ok(wire.len()));
        assert_eq!(count, n);
    }

    // 8. ByteSink custom fallback (non-SliceSink) + rollback on overflow in encode_chunk & encode_chunk_end_with_trailers.
    struct CapSink {
        buf: Vec<u8>,
        cap: usize,
    }
    impl ByteSink for CapSink {
        fn try_push(&mut self, byte: u8) -> Result<(), SinkOverflow> {
            if self.buf.len() >= self.cap {
                return Err(SinkOverflow);
            }
            self.buf.push(byte);
            Ok(())
        }
        fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SinkOverflow> {
            if self.buf.len() + bytes.len() > self.cap {
                return Err(SinkOverflow);
            }
            self.buf.extend_from_slice(bytes);
            Ok(())
        }
        fn len(&self) -> usize {
            self.buf.len()
        }
        fn truncate(&mut self, len: usize) {
            self.buf.truncate(len);
        }
    }
    let mut cs = CapSink { buf: b"PRE".to_vec(), cap: 20 };
    assert_eq!(encode_chunk(b"hello", &mut cs), Ok(10));
    assert_eq!(cs.buf.as_slice(), b"PRE5\r\nhello\r\n");
    assert_eq!(encode_chunk(b"0123456789", &mut cs), Err(EncodeError::SinkOverflow));
    assert_eq!(cs.buf.as_slice(), b"PRE5\r\nhello\r\n");
    let mut cs2 = CapSink { buf: b"P".to_vec(), cap: 18 };
    assert_eq!(encode_chunk_end_with_trailers([(b"X-A".as_slice(), b"1".as_slice())], &mut cs2), Ok(13));
    assert_eq!(cs2.buf.as_slice(), b"P0\r\nX-A: 1\r\n\r\n");
    assert_eq!(encode_chunk_end_with_trailers([(b"X-TooLong".as_slice(), b"123456".as_slice())], &mut cs2), Err(EncodeError::SinkOverflow));
    assert_eq!(cs2.buf.as_slice(), b"P0\r\nX-A: 1\r\n\r\n");

    // 9. VectoredChunk::advance across prefix, payload, suffix, and final-chunk boundaries.
    let mut vc = frame_final_chunk_vectored(b"hello");
    assert_eq!(vc.wire_len(), 15);
    let mut collected = Vec::new();
    for step in [1usize, 1, 2, 3, 2, 1, 4, 5] {
        if vc.is_empty() {
            break;
        }
        let mut flat = Vec::new();
        for s in vc.slices() {
            flat.extend_from_slice(s);
        }
        let take = step.min(flat.len());
        collected.extend_from_slice(&flat[..take]);
        vc.advance(step);
    }
    assert!(vc.is_empty() && vc.wire_len() == 0 && vc.slices() == [b"".as_slice(), b"", b""]);
    assert_eq!(collected.as_slice(), b"5\r\nhello\r\n0\r\n\r\n");

    // 10. Incremental step_with_trailers on ChunkedDecoder and BodyDecoder with tiny splits.
    let wire = b"5\r\nhello\r\n0\r\nX-One: 1\r\nX-Two: 2\r\n\r\n";
    let exp_trls = vec![(b"X-One".to_vec(), b"1".to_vec()), (b"X-Two".to_vec(), b"2".to_vec())];
    for split in [1usize, 2, 3, 5, 7, wire.len()] {
        let mut d = ChunkedDecoder::new(cfg);
        let (body, pos, trls) = drive_trl(&mut d, wire, split, |d, b, cb| d.step_with_trailers(b, cb));
        assert_eq!((pos, body.as_slice(), trls), (wire.len(), b"hello".as_slice(), exp_trls.clone()));

        let mut u = BodyDecoder::new(F::Chunked, cfg).unwrap();
        let (ubody, upos, utrls) = drive_trl(&mut u, wire, split, |u, b, cb| u.step_with_trailers(b, cb));
        assert_eq!((upos, ubody.as_slice(), utrls), (wire.len(), b"hello".as_slice(), exp_trls.clone()));
    }
}

#[test]
fn unified_request_method_into_header_pair_framing_and_non_chunked_trailers() {
    fn assert_same_type<T>(_: T, _: T) {}
    assert_same_type(RequestMethod::Head, marbhttp_header_secure::binary_http::RequestMethod::Head);
    assert_same_type(RequestMethod::Connect, marbhttp_header_secure::binary_http::RequestMethod::Connect);
    assert_same_type(RequestMethod::Other, marbhttp_header_secure::binary_http::RequestMethod::Other);

    let cfg = BodyConfig::new().with_max_body(64);
    let str_cl = [("Content-Length", b"12".as_slice())];
    let pair_cl = [(b"Content-Length".as_slice(), b"12".as_slice())];
    assert_eq!(framing_from_headers(&str_cl, 1, F::NoBody), Ok(F::ContentLength(12)));
    assert_eq!(framing_from_headers(pair_cl, 1, F::NoBody), Ok(F::ContentLength(12)));
    assert_eq!(framing_from_headers_with_config(&str_cl, 1, F::NoBody, &cfg), Ok(F::ContentLength(12)));
    assert_eq!(framing_from_headers_with_config(pair_cl, 1, F::NoBody, &cfg), Ok(F::ContentLength(12)));
    assert_eq!(framing_from_request_headers(&str_cl, 1), Ok(F::ContentLength(12)));
    assert_eq!(framing_from_request_headers(pair_cl, 1), Ok(F::ContentLength(12)));
    assert_eq!(framing_from_request_headers_with_config(&str_cl, 1, &cfg), Ok(F::ContentLength(12)));
    assert_eq!(framing_from_request_headers_with_config(pair_cl, 1, &cfg), Ok(F::ContentLength(12)));
    assert_eq!(framing_from_response_headers(&str_cl, 1, 200, M::Other), Ok(F::ContentLength(12)));
    assert_eq!(framing_from_response_headers(pair_cl, 1, 200, M::Other), Ok(F::ContentLength(12)));
    assert_eq!(framing_from_response_headers(pair_cl, 1, 200, M::Head), Ok(F::NoBody));
    assert_eq!(framing_from_response_headers_with_config(&str_cl, 1, 200, M::Other, &cfg), Ok(F::ContentLength(12)));
    assert_eq!(framing_from_response_headers_with_config(pair_cl, 1, 200, M::Other, &cfg), Ok(F::ContentLength(12)));

    let mut raw = [0u8; 64];
    let mut sink = SliceSink::new(&mut raw);
    for framing in [F::NoBody, F::ContentLength(0), F::CloseDelimited] {
        let mut be = BodyEncoder::new(framing);
        assert_eq!(be.finish_with_trailers([(b"X-Checksum".as_slice(), b"ok".as_slice())], &mut sink), Err(EncodeError::InvalidFraming));
        assert!(!be.is_finished());
        let empty_trl: [(&[u8], &[u8]); 0] = [];
        assert_eq!(be.finish_with_trailers(empty_trl, &mut sink), Ok(0));
        assert!(be.is_finished());
    }
}

#[test]
fn p1_error_latching_premature_eof_and_rfc9112_response_framing() {
    let cfg = BodyConfig::new().with_max_body(8).with_max_extension(4);

    // 1. InPlaceChunkedDecoder & ChunkedDecoder & BodyDecoder preserve exact latched errors (never FramingConflict).
    for &(wire, expected) in &[
        (b"Z\r\n".as_slice(), E::MalformedChunkSize),
        (b"10000000000000000\r\n", E::ChunkSizeOverflow),
        (b"1;12345\r\na\r\n", E::MalformedChunkExtension),
        (b"9\r\n123456789\r\n", E::BodyTooLarge),
        (b"5\r\nhelloXX", E::MissingChunkTerminator),
        (b"0\r\nbadtrailer\r\n\r\n", E::MalformedTrailer),
    ] {
        let mut ip = InPlaceChunkedDecoder::new(cfg);
        assert_eq!(ip.step(&mut wire.to_vec()), Err(expected));
        assert_eq!(ip.step(&mut b"0\r\n\r\n".to_vec()), Err(expected));
        assert_eq!(ip.finish_eof(), Err(expected));

        let mut ch = ChunkedDecoder::new(cfg);
        assert_eq!(drive(&mut ch, wire, usize::MAX, ChunkedDecoder::step, |_| Err(E::Incomplete)), Err(expected));
        assert_eq!(ch.step(b"0\r\n\r\n"), Err(expected));
        assert_eq!(ch.finish_eof(), Err(expected));

        let mut bd = BodyDecoder::new(F::Chunked, cfg).unwrap();
        assert_eq!(drive(&mut bd, wire, usize::MAX, BodyDecoder::step, |_| Err(E::Incomplete)), Err(expected));
        assert_eq!(bd.step(b"0\r\n\r\n"), Err(expected));
        assert_eq!(bd.finish_eof(), Err(expected));
    }

    // 2. Premature EOF latches Incomplete terminally on ChunkedDecoder, InPlaceChunkedDecoder, and BodyDecoder.
    for partial in [b"".as_slice(), b"5\r\nhel", b"5\r\nhello", b"0\r\nX-A: 1\r\n"] {
        let (mut ch, mut ip, mut bd) = (ChunkedDecoder::new(cfg), InPlaceChunkedDecoder::new(cfg), BodyDecoder::new(F::Chunked, cfg).unwrap());
        let (_, _, _) = (ch.step(partial), ip.step(&mut partial.to_vec()), bd.step(partial));
        assert_eq!((ch.finish_eof(), ip.finish_eof(), bd.finish_eof()), (Err(E::Incomplete), Err(E::Incomplete), Err(E::Incomplete)));
        assert_eq!((ch.step(b"0\r\n\r\n"), ip.step(&mut b"0\r\n\r\n".to_vec()), bd.step(b"0\r\n\r\n")), (Err(E::Incomplete), Err(E::Incomplete), Err(E::Incomplete)));
        assert_eq!((ch.finish_eof(), ip.finish_eof(), bd.finish_eof()), (Err(E::Incomplete), Err(E::Incomplete), Err(E::Incomplete)));
        assert!(!ch.is_done() && !ip.is_done() && !bd.is_done() && bd.is_errored() && !bd.can_keep_alive());
        ch.reset();
        ip.reset();
        bd.reset(F::Chunked).unwrap();
        assert_eq!(ch.step(b"0\r\n\r\n"), Ok(Step::End { trailers: &[], consumed: 5 }));
        assert_eq!(ip.step(&mut b"0\r\n\r\n".to_vec()), Ok(InPlaceStep::End { written: 0, consumed: 5, trailers_start: 3, trailers_end: 3 }));
        assert_eq!(bd.step(b"0\r\n\r\n"), Ok(Step::End { trailers: &[], consumed: 5 }));
    }

    // 3. RFC 9112 / marbhttp-header-secure alignment: reject 1xx+CL/TE, 204+CL/TE, 304+TE; allow 304+CL.
    let cl_h = [("Content-Length", b"5".as_slice())];
    let te_h = [("Transfer-Encoding", b"chunked".as_slice())];
    for code in [100u16, 101, 103, 199, 204] {
        assert_eq!(framing_from_response_headers(EMPTY_HDRS, 1, code, M::Other), Ok(F::NoBody));
        assert_eq!(framing_from_response_headers(&cl_h, 1, code, M::Other), Err(E::FramingConflict));
        assert_eq!(framing_from_response_headers(&te_h, 1, code, M::Other), Err(E::FramingConflict));
        assert_eq!(BodyDecoder::from_response_headers(&cl_h, 1, code, M::Other, cfg).unwrap_err(), E::FramingConflict);
        assert_eq!(BodyDecoder::from_response_headers(&te_h, 1, code, M::Other, cfg).unwrap_err(), E::FramingConflict);
    }
    assert_eq!(framing_from_response_headers(&cl_h, 1, 304, M::Other), Ok(F::NoBody));
    assert_eq!(framing_from_response_headers(&te_h, 1, 304, M::Other), Err(E::FramingConflict));
    assert_eq!(BodyDecoder::from_response_headers(&te_h, 1, 304, M::Other, cfg).unwrap_err(), E::FramingConflict);
    let raw304_te = b"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n";
    let (v304, c304, h304, _) = parse_raw_http_head(raw304_te);
    assert_eq!(framing_from_response_span_headers(raw304_te, &h304, v304, c304, M::Other), Err(E::FramingConflict));
    assert_eq!(BodyDecoder::from_response_span_headers(raw304_te, &h304, v304, c304, M::Other, cfg).unwrap_err(), E::FramingConflict);
}

#[test]
fn max_trailer_line_boundary_accounting() {
    for limit in [12usize, 40] {
        let cfg = BodyConfig::new().with_max_trailer_line(limit);
        let ns = cfg.with_strict_crlf(false);
        for len in [limit - 1, limit, limit + 1] {
            let val = vec![b'v'; len - 5]; // "X-T: " is 5 bytes; total excluding EOL is `len`
            let trl_crlf = [b"X-T: ".as_slice(), &val, b"\r\n"].concat();
            let wire_crlf = [b"1\r\na\r\n0\r\n".as_slice(), &trl_crlf, b"\r\n"].concat();
            let trl_lf = [b"X-T: ".as_slice(), &val, b"\n"].concat();
            let wire_lf = [b"1\na\n0\n".as_slice(), &trl_lf, b"\n"].concat();
            if len <= limit {
                let dec = decode_chunked_with_trailers(&wire_crlf, &cfg, |_| {}).unwrap();
                let mut seen = Vec::new();
                assert_eq!(decode_chunked_with_trailer_cb(&wire_crlf, &cfg, |_| {}, |t| seen.push(t)), Ok(wire_crlf.len()));
                let mut ip = wire_crlf.clone();
                let ipr = decode_chunked_in_place(&mut ip, &cfg).unwrap();
                assert_eq!(
                    (dec.consumed, dec.trailers, seen, ipr.trailers(&ip), drive_ch(&wire_crlf, cfg, 1).unwrap().2, drive_ip(&wire_crlf, cfg, 1).unwrap().2),
                    (wire_crlf.len(), trl_crlf.as_slice(), vec![Trailer { name: b"X-T", value: &val }], trl_crlf.as_slice(), trl_crlf.clone(), trl_crlf.clone())
                );
                assert_eq!(TrailerIter::new(&trl_crlf, cfg).collect::<Result<Vec<_>, _>>(), Ok(vec![Trailer { name: b"X-T", value: &val }]));
                assert_eq!(drive_ch(&wire_lf, ns, 1).unwrap().2, trl_lf);
                assert_eq!(TrailerIter::new(&trl_lf, ns).collect::<Result<Vec<_>, _>>(), Ok(vec![Trailer { name: b"X-T", value: &val }]));
            } else {
                all_err(&wire_crlf, cfg, E::MalformedTrailer);
                assert_eq!(TrailerIter::new(&trl_crlf, cfg).next(), Some(Err(E::MalformedTrailer)));
                all_err(&wire_lf, ns, E::MalformedTrailer);
                assert_eq!(TrailerIter::new(&trl_lf, ns).next(), Some(Err(E::MalformedTrailer)));
            }
        }
    }
}

#[test]
fn no_duplicate_trailer_cb_on_overhead_error() {
    // Build a wire stream where overhead is just below 102,400 before a >=32B trailer block,
    // so the trailer block triggers OverheadTooLarge inside the SIMD trailer fast path.
    let mut wire = Vec::with_capacity(140_000);
    // Each "1\r\na\r\n" has 6 wire bytes and 1 decoded byte (5 overhead bytes).
    // 20,475 chunks => 122,850 wire, 20,475 decoded, overhead = 102,375 (just under 102,400) and 20,475 < 122,850/4.
    for _ in 0..20_475 {
        wire.extend_from_slice(b"1\r\na\r\n");
    }
    let trl = b"0\r\nX-Alpha: 0123456789abcdef\r\nX-Beta: 0123456789abcdef\r\n\r\n";
    wire.extend_from_slice(trl);
    let cfg = BodyConfig::new();
    let mut seen = Vec::new();
    assert_eq!(decode_chunked_with_trailer_cb(&wire, &cfg, |_| {}, |t| seen.push(t.name.to_vec())), Err(E::OverheadTooLarge));
    // Every trailer name observed before the error must appear at most once (no duplicate callback!).
    let mut unique = seen.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(seen.len(), unique.len(), "duplicate trailer callback fired: {seen:?}");

    // Same check on streaming ChunkedDecoder::step_with_trailers (full buffer).
    let mut dec = ChunkedDecoder::new(cfg);
    let mut pos = 0usize;
    let mut stream_seen = Vec::new();
    let err = loop {
        match dec.step_with_trailers(&wire[pos..], |t| stream_seen.push(t.name.to_vec())) {
            Ok(Step::Data { consumed, .. }) | Ok(Step::Incomplete { consumed }) => pos += consumed,
            Ok(Step::End { .. }) => panic!("expected OverheadTooLarge"),
            Err(e) => break e,
        }
    };
    assert_eq!(err, E::OverheadTooLarge);
    let mut stream_unique = stream_seen.clone();
    stream_unique.sort();
    stream_unique.dedup();
    assert_eq!(stream_seen.len(), stream_unique.len(), "duplicate streaming trailer callback: {stream_seen:?}");
}

#[test]
fn chunk_extension_combined_bws_budget() {
    // Pre-semicolon BWS and post-semicolon extension share a single `max_extension` byte budget.
    let cfg8 = BodyConfig::new().with_max_extension(8);
    // 4 spaces + 4 post-semicolon bytes = 8 bytes (exact limit) -> accepted on every decoder including 1-byte split.
    let ok8 = b"5    ;1234\r\nhello\r\n0\r\n\r\n";
    assert_eq!(decode_chunked_with(ok8, &cfg8, |_| {}), Ok(ok8.len()));
    assert_eq!(drive_ch(ok8, cfg8, 1).unwrap().0, b"hello");
    assert_eq!(drive_ip(ok8, cfg8, 1).unwrap().0, b"hello");
    let mut ip_ok = ok8.to_vec();
    assert_eq!(decode_chunked_in_place(&mut ip_ok, &cfg8).unwrap().decoded_len, 5);

    // 4 spaces + 5 post-semicolon bytes = 9 bytes (> 8) -> rejected as MalformedChunkExtension everywhere.
    let bad9 = b"5    ;12345\r\nhello\r\n0\r\n\r\n";
    all_err(bad9, cfg8, E::MalformedChunkExtension);

    // 4 spaces + ";a" = 6 bytes with max_extension = 4 -> rejected everywhere.
    let cfg4 = BodyConfig::new().with_max_extension(4);
    let bad6 = b"5    ;a\r\nhello\r\n0\r\n\r\n";
    all_err(bad6, cfg4, E::MalformedChunkExtension);
}

#[test]
fn swar_validate_token_name_exhaustive() {
    let is_tchar = |b: u8| matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z');
    assert_eq!(marbhttp_body::validate_token_name(b""), None);
    // All 256 byte values across all lengths 1..=32 (covering scalar, 4..=7, 8..=16, >16 SWAR paths).
    for len in 1..=32usize {
        for b in 0u8..=255 {
            let mut buf = vec![b'a'; len];
            for pos in [0, len / 2, len - 1] {
                buf.fill(b'a');
                buf[pos] = b;
                let expected = is_tchar(b).then_some(b == b'_');
                assert_eq!(marbhttp_body::validate_token_name(&buf), expected, "len={len} pos={pos} b=0x{b:02x}");
            }
        }
    }
    // Adjacent-byte borrow/carry stress test across 8-byte words.
    for a in [0x00u8, 0x1F, 0x20, 0x2C, 0x2D, 0x2E, 0x2F, 0x30, 0x39, 0x3A, 0x40, 0x41, 0x5A, 0x5B, 0x5F, 0x60, 0x61, 0x7A, 0x7B, 0x7F, 0x80, 0xFF] {
        for b in [0x00u8, 0x2D, 0x30, 0x39, 0x41, 0x5A, 0x5F, 0x61, 0x7A, 0x7F, 0x80, 0xFF] {
            let pair = [a, b, b'X', b'-', b'9', b'z', b'A', b'0'];
            let expected = (is_tchar(a) && is_tchar(b)).then_some(a == b'_' || b == b'_');
            assert_eq!(marbhttp_body::validate_token_name(&pair), expected, "a=0x{a:02x} b=0x{b:02x}");
        }
    }
}

#[test]
fn large_buffered_chunked_over_100kib_dos_budget() {
    // Valid 132 KiB payload (132 x 1024B chunks) exercises the CHK == true fast path.
    let mut wire = Vec::with_capacity(140_000);
    for _ in 0..132 {
        wire.extend_from_slice(b"400\r\n");
        wire.extend_from_slice(&[b'x'; 1024]);
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"0\r\n\r\n");
    let cfg = BodyConfig::new();
    let mut total = 0usize;
    assert_eq!(decode_chunked_with(&wire, &cfg, |s| total += s.len()), Ok(wire.len()));
    assert_eq!(total, 132 * 1024);

    // Same payload with max_body just below 132 KiB must still return BodyTooLarge.
    let tight = BodyConfig::new().with_max_body(132 * 1024 - 1);
    assert_eq!(decode_chunked_with(&wire, &tight, |_| {}), Err(E::BodyTooLarge));

    // Streaming step_with_trailers delivers each trailer exactly once (including fast path and overhead error).
    let trl_wire = b"5\r\nhello\r\n0\r\nX-One: 1234567890abcdef\r\nX-Two: 1234567890abcdef\r\n\r\n";
    let (mut dec, mut cur, mut got) = (BodyDecoder::new(F::Chunked, cfg).unwrap(), 0usize, Vec::new());
    loop {
        match dec.step_with_trailers(&trl_wire[cur..], |t| got.push((t.name.to_vec(), t.value.to_vec()))).unwrap() {
            Step::Data { consumed, .. } | Step::Incomplete { consumed } => cur += consumed,
            Step::End { consumed, .. } => {
                cur += consumed;
                break;
            }
        }
    }
    assert_eq!(cur, trl_wire.len());
    assert_eq!(got, vec![(b"X-One".to_vec(), b"1234567890abcdef".to_vec()), (b"X-Two".to_vec(), b"1234567890abcdef".to_vec())]);
}

#[test]
fn cycle20_wave1_cumulative_budgets_and_incremental_parsing() {
    let def = BodyConfig::new();
    assert_eq!((def.max_total_ext_bytes, def.max_total_trailer_bytes), (16 * 1024, 16 * 1024));

    // Cumulative extension budget across multiple chunks whose individual extensions fit max_extension.
    // Each chunk "1;abcd\r\na\r\n" has 5 extension bytes (';' + 4 bytes). 3 chunks = 15B, 4 chunks = 20B.
    let ext_ok = b"1;abcd\r\na\r\n1;abcd\r\nb\r\n1;abcd\r\nc\r\n0\r\n\r\n";
    let ext_bad = b"1;abcd\r\na\r\n1;abcd\r\nb\r\n1;abcd\r\nc\r\n1;abcd\r\nd\r\n0\r\n\r\n";
    let cfg_ext = BodyConfig::new().with_max_extension(8).with_max_total_ext_bytes(15);
    assert_eq!(decode_chunked_with(ext_ok, &cfg_ext, |_| {}), Ok(ext_ok.len()));
    assert_eq!(decode_chunked_in_place(&mut ext_ok.to_vec(), &cfg_ext).unwrap().decoded_len, 3);
    for split in [1usize, 2, 3, 5, 7, ext_ok.len()] {
        assert_eq!(drive_ch(ext_ok, cfg_ext, split).unwrap().0, b"abc");
        assert_eq!(drive_ip(ext_ok, cfg_ext, split).unwrap().0, b"abc");
    }
    all_err(ext_bad, cfg_ext, E::MalformedChunkExtension);

    // Partial chunk-size lines split mid-extension must not clobber per-line or cumulative ext_bytes.
    let cfg_ext_tight = BodyConfig::new().with_max_extension(5).with_max_total_ext_bytes(5);
    let ext_partial_bad = b"1;abcdef\r\na\r\n0\r\n\r\n";
    all_err(ext_partial_bad, cfg_ext_tight, E::MalformedChunkExtension);
    for split in [1usize, 2, 3, 4] {
        let mut d = ChunkedDecoder::new(cfg_ext_tight);
        let mut pos = 0;
        let err = loop {
            let end = (pos + split).min(ext_partial_bad.len());
            match d.step(&ext_partial_bad[pos..end]) {
                Ok(Step::Data { consumed, .. } | Step::Incomplete { consumed }) => {
                    if consumed == 0 && end == ext_partial_bad.len() {
                        panic!("stalled");
                    }
                    pos += consumed;
                    if consumed == 0 {
                        // Feed a larger slice on next iteration (typical caller buffer growth).
                        let err = d.step(&ext_partial_bad[pos..]).unwrap_err();
                        break err;
                    }
                }
                Ok(Step::End { .. }) => panic!("expected error"),
                Err(e) => break e,
            }
        };
        assert_eq!(err, E::MalformedChunkExtension);
    }

    // Cumulative trailer byte budget across buffered, streaming, in-place, and TrailerIter.
    // "X-A: 12345\r\n" is 12 wire bytes; 2 lines = 24B, 3 lines = 36B.
    let trl_24 = b"1\r\na\r\n0\r\nX-A: 12345\r\nX-B: 67890\r\n\r\n";
    let trl_36 = b"1\r\na\r\n0\r\nX-A: 12345\r\nX-B: 67890\r\nX-C: abcde\r\n\r\n";
    let cfg_trl = BodyConfig::new().with_max_trailer_line(32).with_max_total_trailer_bytes(24);
    assert_eq!(decode_chunked_with(trl_24, &cfg_trl, |_| {}), Ok(trl_24.len()));
    assert_eq!(decode_chunked_with_trailers(trl_24, &cfg_trl, |_| {}).unwrap().consumed, trl_24.len());
    assert_eq!(decode_chunked_in_place(&mut trl_24.to_vec(), &cfg_trl).unwrap().consumed, trl_24.len());
    assert_eq!(TrailerIter::new(b"X-A: 12345\r\nX-B: 67890\r\n", cfg_trl).collect::<Result<Vec<_>, _>>().unwrap().len(), 2);
    for split in [1usize, 3, 7, trl_24.len()] {
        assert_eq!(drive_ch(trl_24, cfg_trl, split).unwrap().2, b"X-A: 12345\r\nX-B: 67890\r\n");
        assert_eq!(drive_ip(trl_24, cfg_trl, split).unwrap().2, b"X-A: 12345\r\nX-B: 67890\r\n");
    }
    all_err(trl_36, cfg_trl, E::MalformedTrailer);
    assert_eq!(TrailerIter::new(b"X-A: 12345\r\nX-B: 67890\r\nX-C: abcde\r\n", cfg_trl).collect::<Result<Vec<_>, _>>(), Err(E::MalformedTrailer));
}

#[test]
fn cycle20_wave1_size_hint_and_constant_memory_trailer_drain() {
    let cfg = BodyConfig::new().with_max_body(100);

    // ClDecoder / ClEncoder SizeHint
    let mut cl_d = ClDecoder::new(10, cfg).unwrap();
    assert_eq!((cl_d.size_hint(), cl_d.size_hint().exact()), (SizeHint { lower: 10, upper: Some(10) }, Some(10)));
    assert_eq!(cl_d.step(b"1234").unwrap(), Step::Data { data: b"1234", consumed: 4 });
    assert_eq!(cl_d.size_hint().exact(), Some(6));
    assert_eq!(cl_d.step(b"567890").unwrap(), Step::Data { data: b"567890", consumed: 6 });
    assert_eq!(cl_d.step(b"").unwrap(), Step::End { trailers: &[], consumed: 0 });
    assert_eq!(cl_d.size_hint().exact(), Some(0));

    let mut cl_e = ClEncoder::new(5);
    assert_eq!(cl_e.size_hint().exact(), Some(5));
    let mut out = [0u8; 16];
    let mut sink = SliceSink::new(&mut out);
    cl_e.write(b"ab", &mut sink).unwrap();
    assert_eq!(cl_e.size_hint().exact(), Some(3));
    cl_e.write(b"cde", &mut sink).unwrap();
    assert_eq!(cl_e.size_hint().exact(), Some(0));

    // CloseDelimitedDecoder SizeHint
    let mut cd = CloseDelimitedDecoder::new(BodyConfig::new().with_max_body(50));
    assert_eq!((cd.size_hint(), cd.size_hint().exact()), (SizeHint { lower: 0, upper: Some(50) }, None));
    let _ = cd.step(b"hello").unwrap();
    assert_eq!(cd.size_hint(), SizeHint { lower: 0, upper: Some(45) });
    cd.finish_eof().unwrap();
    assert_eq!(cd.size_hint().exact(), Some(0));

    // ChunkedDecoder & InPlaceChunkedDecoder SizeHint
    let mut ch = ChunkedDecoder::new(cfg);
    assert_eq!(ch.size_hint(), SizeHint { lower: 0, upper: Some(100) });
    assert_eq!(ch.step(b"5\r\nhe").unwrap(), Step::Data { data: b"he", consumed: 5 });
    assert_eq!(ch.size_hint(), SizeHint { lower: 3, upper: Some(98) });
    assert_eq!(ch.step(b"llo\r\n0\r\n\r\n").unwrap(), Step::Data { data: b"llo", consumed: 5 });
    assert_eq!(ch.size_hint(), SizeHint { lower: 0, upper: Some(95) });
    assert_eq!(ch.step(b"0\r\n\r\n").unwrap(), Step::End { trailers: &[], consumed: 5 });
    assert_eq!(ch.size_hint().exact(), Some(0));

    let mut ip = InPlaceChunkedDecoder::new(cfg);
    assert_eq!(ip.size_hint(), SizeHint { lower: 0, upper: Some(100) });
    let mut buf1 = *b"5\r\nhe";
    let _ = ip.step(&mut buf1).unwrap();
    assert_eq!(ip.size_hint(), SizeHint { lower: 3, upper: Some(98) });
    let mut buf2 = *b"llo\r\n0\r\n\r\n";
    let _ = ip.step(&mut buf2).unwrap();
    assert_eq!(ip.size_hint().exact(), Some(0));

    // BodyDecoder & BodyEncoder SizeHint
    let nb = BodyDecoder::new(F::NoBody, cfg).unwrap();
    assert_eq!(nb.size_hint().exact(), Some(0));
    let mut bd_cl = BodyDecoder::new(F::ContentLength(4), cfg).unwrap();
    assert_eq!(bd_cl.size_hint().exact(), Some(4));
    let _ = bd_cl.step(b"ab").unwrap();
    assert_eq!(bd_cl.size_hint().exact(), Some(2));

    let mut be_ch = BodyEncoder::new(F::Chunked);
    assert_eq!(be_ch.size_hint(), SizeHint { lower: 0, upper: None });
    be_ch.finish(&mut SliceSink::new(&mut out)).unwrap();
    assert_eq!(be_ch.size_hint().exact(), Some(0));

    // Constant-memory streaming trailer drain: feed a chunked body with multi-line trailers in 6-byte slices.
    let wire = b"3\r\nabc\r\n0\r\nX-One: 111111\r\nX-Two: 222222\r\nX-Three: 333333\r\n\r\n";
    let mut d = BodyDecoder::new(F::Chunked, BodyConfig::new()).unwrap();
    let mut pos = 0usize;
    let mut trailer_incremental_steps = 0usize;
    let mut win = 6usize;
    loop {
        let end = (pos + win).min(wire.len());
        match d.drain(&wire[pos..end], 64).unwrap() {
            DrainStep::Done { consumed } => {
                assert!(pos + consumed == wire.len());
                break;
            }
            DrainStep::Incomplete { consumed } => {
                if pos >= 11 && consumed > 0 {
                    trailer_incremental_steps += 1;
                }
                if consumed == 0 {
                    win += 6;
                } else {
                    pos += consumed;
                    win = 6;
                }
            }
            DrainStep::LimitExceeded { .. } => panic!("unexpected limit"),
        }
    }
    assert!(d.is_done() && trailer_incremental_steps >= 2, "expected incremental trailer drain progress, got {trailer_incremental_steps}");
}

#[test]
fn cycle20_wave1_authoritative_keep_alive_and_resumable_trailers() {
    let cfg = BodyConfig::new();

    // 1. Authoritative can_keep_alive matrix across HTTP/1.0, HTTP/1.1, Connection tokens, and response types.
    type HdrPair<'a> = (&'a str, &'a [u8]);
    let cases: &[(&[HdrPair<'_>], u8, bool)] = &[
        (&[], 1, true),
        (&[("Connection", b"close")], 1, false),
        (&[("Connection", b"keep-alive")], 1, true),
        (&[("Connection", b"keep-alive, close")], 1, false),
        (&[("Connection", b"X-Foo"), ("Connection", b"CLOSE")], 1, false),
        (&[], 0, false),
        (&[("Connection", b"keep-alive")], 0, true),
        (&[("Connection", b"Keep-Alive, X-Bar")], 0, true),
        (&[("Connection", b"close")], 0, false),
        (&[("Connection", b"keep-alive"), ("Connection", b"close")], 0, false),
    ];
    for &(hdrs, ver, exp_ka) in cases {
        let d_req = BodyDecoder::from_request_headers(hdrs, ver, cfg).unwrap();
        assert_eq!(d_req.can_keep_alive(), exp_ka, "req hdrs={hdrs:?} ver={ver}");

        // 204 No Content has NoBody -> persists iff Connection + version allow it.
        let d_204 = BodyDecoder::from_response_headers(hdrs, ver, 204, M::Other, cfg).unwrap();
        assert_eq!(d_204.can_keep_alive(), exp_ka, "204 hdrs={hdrs:?} ver={ver}");

        // 200 OK without CL/TE is CloseDelimited -> NEVER keep-alive.
        let d_200_cd = BodyDecoder::from_response_headers(hdrs, ver, 200, M::Other, cfg).unwrap();
        assert!(!d_200_cd.can_keep_alive(), "200 CloseDelimited must never keep-alive");

        // 200 OK with Content-Length: 0 -> persists iff Connection + version allow it.
        let mut with_cl = hdrs.to_vec();
        with_cl.push(("Content-Length", b"0"));
        let d_200_cl = BodyDecoder::from_response_headers(with_cl, ver, 200, M::Other, cfg).unwrap();
        assert_eq!(d_200_cl.can_keep_alive(), exp_ka, "200 CL=0 hdrs={hdrs:?} ver={ver}");

        // 101 Switching Protocols & 200 CONNECT -> NEVER keep-alive.
        assert!(!BodyDecoder::from_response_headers(hdrs, ver, 101, M::Other, cfg).unwrap().can_keep_alive());
        assert!(!BodyDecoder::from_response_headers(hdrs, ver, 200, M::Connect, cfg).unwrap().can_keep_alive());
    }

    // Span header constructors also honor Connection + version.
    let raw_close = b"POST / HTTP/1.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let (v, _, h, _) = parse_raw_http_head(raw_close);
    assert!(!BodyDecoder::from_request_span_headers(raw_close, &h, v, cfg).unwrap().can_keep_alive());
    let raw_10_ka = b"HTTP/1.0 204 No Content\r\nConnection: keep-alive\r\n\r\n";
    let (v10, c10, h10, _) = parse_raw_http_head(raw_10_ka);
    assert!(BodyDecoder::from_response_span_headers(raw_10_ka, &h10, v10, c10, M::Other, cfg).unwrap().can_keep_alive());

    // with_keep_alive & reset_with_keep_alive
    let mut dk = BodyDecoder::new(F::NoBody, cfg).unwrap().with_keep_alive(false);
    assert!(!dk.can_keep_alive());
    dk.reset_with_keep_alive(F::NoBody, true).unwrap();
    assert!(dk.can_keep_alive());

    // 2. VectoredTrailer & ResumableTrailerEncoder into tiny fixed SliceSinks (1B, 4B, 16B).
    let single = [(b"X-Digest".as_slice(), b"sha256=abc".as_slice())];
    let mut rt_vec = ResumableTrailerEncoder::new(&single);
    let mut vt = rt_vec.next_vectored().unwrap().unwrap();
    assert_eq!(vt.wire_len(), 27); // "0\r\nX-Digest: sha256=abc\r\n\r\n"
    let mut v_out = Vec::new();
    while !vt.is_empty() {
        let mut flat = Vec::new();
        for s in vt.slices() {
            flat.extend_from_slice(s);
        }
        let take = 3.min(flat.len());
        v_out.extend_from_slice(&flat[..take]);
        vt.advance(take);
    }
    assert_eq!(v_out, b"0\r\nX-Digest: sha256=abc\r\n\r\n");
    assert!(rt_vec.next_vectored().unwrap().is_none() && rt_vec.is_finished());

    let trls = [(b"X-One".as_slice(), b"1111".as_slice()), (b"X-Two".as_slice(), b"222222".as_slice())];
    for sink_cap in [1usize, 4, 16, 64] {
        let mut enc = ChunkedEncoder::new();
        let mut wire = Vec::new();
        let mut chunk_buf = [0u8; 32];
        let mut cs = SliceSink::new(&mut chunk_buf);
        enc.write_chunk(b"hello", &mut cs).unwrap();
        wire.extend_from_slice(cs.as_slice());

        let mut rt = enc.resumable_trailers(&trls).unwrap();
        let mut scratch = vec![0u8; sink_cap];
        while !rt.is_finished() {
            let mut s = SliceSink::new(&mut scratch);
            let w = rt.step(&mut s).unwrap();
            assert!(w > 0);
            wire.extend_from_slice(s.as_slice());
        }
        assert_eq!(wire, b"5\r\nhello\r\n0\r\nX-One: 1111\r\nX-Two: 222222\r\n\r\n");
        assert_eq!(rt.wire_written(), 33);
        assert!(enc.is_finished());
        assert_eq!(drive_ch(&wire, BodyConfig::new(), 5).unwrap().0, b"hello");
    }

    // BodyEncoder::resumable_trailers rejects non-Chunked framing.
    let mut be_cl = BodyEncoder::new(F::ContentLength(0));
    assert_eq!(be_cl.resumable_trailers(&trls).err(), Some(EncodeError::InvalidFraming));
}
