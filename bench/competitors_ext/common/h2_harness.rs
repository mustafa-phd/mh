macro_rules! define_h2_harness {
    (
        parser: $parser:literal, bytes: $bytes:ty, bytes_mut: $bytes_mut:ty, header_name: $hdr_name:ty,
        head_parse: $head_parse:path, decode_mode: $mode:ident,
        new_header: |$nk:ident, $nv:ident| $new_hdr:expr,
        load_frame: |$fh:ident, $ps:ident, $pb:ident, $fl:ident| $load_frame:expr,
        validate_hpack: |$vd:ident, $vr:ident, $vs:ident, $vh:ident| $val_hpack:expr $(,)?
    ) => {
        fn parse_h2_headers(raw: &[u8]) -> Vec<hpack::Header<Option<$hdr_name>>> {
            timing::parse_kv_headers(raw).into_iter().map(|($nk, $nv)| {
                let hdr = ($new_hdr).unwrap_or_else(|e| { eprintln!("HEADER PARSE FAIL [{}]: {e:?}", $parser); std::process::exit(1); });
                match hdr {
                    hpack::Header::Field { name, value } => hpack::Header::Field { name: Some(name), value },
                    hpack::Header::Authority(v) => hpack::Header::Authority(v),
                    hpack::Header::Method(m) => hpack::Header::Method(m),
                    hpack::Header::Scheme(v) => hpack::Header::Scheme(v),
                    hpack::Header::Path(v) => hpack::Header::Path(v),
                    hpack::Header::Protocol(p) => hpack::Header::Protocol(p),
                    hpack::Header::Status(s) => hpack::Header::Status(s),
                }
            }).collect()
        }
        fn header_weight(hdr: hpack::Header<$hdr_name>) -> usize {
            match hdr {
                hpack::Header::Field { name, value } => name.as_str().len() + value.len(),
                hpack::Header::Authority(v) => 10 + v.len(),
                hpack::Header::Method(m) => 7 + m.as_str().len(),
                hpack::Header::Scheme(v) => 7 + v.len(),
                hpack::Header::Path(v) => 5 + v.len(),
                hpack::Header::Protocol(p) => 9 + p.as_str().len(),
                hpack::Header::Status(_) => 10,
            }
        }
        fn encode_hpack_once(enc: &mut hpack::Encoder, headers: &[hpack::Header<Option<$hdr_name>>], dst: &mut $bytes_mut) -> usize {
            dst.clear(); enc.encode(headers.iter().cloned(), dst); dst.len()
        }
        fn decode_h2_frame_header_once(buf: &[u8]) -> usize {
            if buf.len() < 9 { return 0; }
            let len = ((buf[0] as usize) << 16) | ((buf[1] as usize) << 8) | (buf[2] as usize);
            let head = $head_parse(&buf[..9]);
            len + (u32::from(head.stream_id()) as usize) + (head.flag() as usize) + 1
        }
        fn validate_hpack_once($vd: &mut hpack::Decoder, $vr: &[u8], $vs: &mut $bytes_mut, expected_count: usize) -> usize {
            let $vh = $head_parse(&[0, 0, 0, 1, 0x04, 0, 0, 0, 1]);
            let Some((pseudo, fields)) = (|| -> Option<_> { $val_hpack })() else { return 0 };
            if pseudo.method.is_none() || pseudo.scheme.is_none() || pseudo.path.is_none() { return 0; }
            let cnt = fields.len() + usize::from(pseudo.method.is_some()) + usize::from(pseudo.scheme.is_some()) + usize::from(pseudo.authority.is_some()) + usize::from(pseudo.path.is_some()) + usize::from(pseudo.status.is_some()) + usize::from(pseudo.protocol.is_some());
            if expected_count != 0 && cnt != expected_count { 0 } else { cnt + fields.len() }
        }
        define_h2_harness!(@decode $mode, $bytes, $bytes_mut);
        fn decode_h2_frames_once(buf: &$bytes, expected_frames: usize) -> usize {
            let (mut pos, mut acc, mut frames) = (0usize, 0usize, 0usize);
            while pos + 9 <= buf.len() {
                let $fl = ((buf[pos] as usize) << 16) | ((buf[pos + 1] as usize) << 8) | (buf[pos + 2] as usize);
                let $fh = $head_parse(&buf[pos..pos + 9]);
                pos += 9;
                if pos + $fl > buf.len() || $fl > 16_384 { return 0; }
                let ($ps, $pb) = (&buf[pos..pos + $fl], buf.slice(pos..pos + $fl));
                pos += $fl;
                let Some(v) = ($load_frame) else { return 0 };
                acc += v; frames += 1;
            }
            if pos != buf.len() || frames != expected_frames { 0 } else { acc }
        }
        fn main() {
            let payloads = timing::init_ext_bench(concat!($parser, "-bench"));
            for p in &payloads {
                match (p.kind.as_str(), p.name.as_str()) {
                    ("h2", _) => define_h2_harness!(@run_decode $mode, $parser, $bytes, $bytes_mut, p),
                    ("h2-validate", "hpack_validate") => {
                        let (mut dec, mut scratch) = (hpack::Decoder::new(4096), <$bytes_mut>::with_capacity(p.wire_bytes + 64));
                        timing::run_ext_row("h2", &p.name, $parser, p.wire_bytes, || validate_hpack_once(&mut dec, std::hint::black_box(&p.raw), &mut scratch, p.expected_count));
                    }
                    ("h2-encode", _) => {
                        let headers = parse_h2_headers(&p.raw);
                        let (mut enc, mut dst) = (if p.init.is_some() { hpack::Encoder::new(4096, 4096) } else { hpack::Encoder::new(0, 0) }, <$bytes_mut>::with_capacity(1024));
                        if p.init.is_some() && encode_hpack_once(&mut enc, &headers, &mut dst) == 0 { eprintln!("WARM ENCODE FAIL [{}] on {}", $parser, p.name); std::process::exit(1); }
                        timing::run_ext_row("h2", &p.name, $parser, p.wire_bytes, || encode_hpack_once(&mut enc, std::hint::black_box(&headers), &mut dst));
                    }
                    ("h2-frame", "h2-frame-decode") => {
                        let wire = <$bytes>::copy_from_slice(&p.raw);
                        timing::run_ext_row("h2", &p.name, $parser, p.wire_bytes, || decode_h2_frames_once(std::hint::black_box(&wire), p.expected_count));
                    }
                    ("h2-frame", "frame_header_decode") => timing::run_ext_row("h2", &p.name, $parser, p.wire_bytes, || decode_h2_frame_header_once(std::hint::black_box(&p.raw))),
                    ("h2-frame", "frame_header_encode") => {
                        if p.raw.len() < 9 { eprintln!("FRAME HEADER PARSE FAIL [{}] on {}", $parser, p.name); std::process::exit(1); }
                        let len = ((p.raw[0] as usize) << 16) | ((p.raw[1] as usize) << 8) | (p.raw[2] as usize);
                        let head = $head_parse(&p.raw[..9]);
                        let mut dst = <$bytes_mut>::with_capacity(16);
                        timing::run_ext_row("h2", &p.name, $parser, p.wire_bytes, || {
                            dst.clear();
                            std::hint::black_box(&head).encode(std::hint::black_box(len), &mut dst);
                            if dst.len() < 9 { 0 } else { (dst[0] as usize) + (dst[8] as usize) + dst.len() }
                        });
                    }
                    _ => {}
                }
            }
        }
    };
    (@decode cursor_cf, $bytes:ty, $bytes_mut:ty) => {
        fn decode_hpack_once(dec: &mut hpack::Decoder, raw: &[u8], scratch: &mut $bytes_mut, expected_count: usize) -> usize {
            scratch.clear(); scratch.extend_from_slice(raw);
            let (mut cur, mut acc, mut count) = (std::io::Cursor::new(scratch), 0usize, 0usize);
            if dec.decode(&mut cur, |hdr| { count += 1; acc += header_weight(hdr); std::ops::ControlFlow::Continue(()) }).is_err() || (expected_count != 0 && count != expected_count) { 0 } else { acc }
        }
    };
    (@decode cursor, $bytes:ty, $bytes_mut:ty) => {
        fn decode_hpack_once(dec: &mut hpack::Decoder, raw: &[u8], scratch: &mut $bytes_mut, expected_count: usize) -> usize {
            scratch.clear(); scratch.extend_from_slice(raw);
            let (mut cur, mut acc, mut count) = (std::io::Cursor::new(scratch), 0usize, 0usize);
            if dec.decode(&mut cur, |hdr| { count += 1; acc += header_weight(hdr); }).is_err() || (expected_count != 0 && count != expected_count) { 0 } else { acc }
        }
    };
    (@decode bytes, $bytes:ty, $bytes_mut:ty) => {
        fn decode_hpack_once(dec: &mut hpack::Decoder, raw: &$bytes, expected_count: usize) -> usize {
            let (mut cur, mut acc, mut count) = (raw.clone(), 0usize, 0usize);
            if dec.decode(&mut cur, |hdr| { count += 1; acc += header_weight(hdr); }).is_err() || (expected_count != 0 && count != expected_count) { 0 } else { acc }
        }
    };
    (@run_decode bytes, $parser:literal, $bytes:ty, $bytes_mut:ty, $p:ident) => {{
        let mut dec = hpack::Decoder::new(4096);
        if let Some(init) = &$p.init { if decode_hpack_once(&mut dec, &<$bytes>::copy_from_slice(init), 0) == 0 { eprintln!("WARM FAIL [{}] on {}", $parser, $p.name); std::process::exit(1); } }
        let raw_bytes = <$bytes>::copy_from_slice(&$p.raw);
        timing::run_ext_row("h2", &$p.name, $parser, $p.wire_bytes, || decode_hpack_once(&mut dec, std::hint::black_box(&raw_bytes), $p.expected_count));
    }};
    (@run_decode $cursor_mode:ident, $parser:literal, $bytes:ty, $bytes_mut:ty, $p:ident) => {{
        let (mut dec, mut scratch) = (hpack::Decoder::new(4096), <$bytes_mut>::with_capacity($p.wire_bytes + 64));
        if let Some(init) = &$p.init { if decode_hpack_once(&mut dec, init, &mut scratch, 0) == 0 { eprintln!("WARM FAIL [{}] on {}", $parser, $p.name); std::process::exit(1); } }
        timing::run_ext_row("h2", &$p.name, $parser, $p.wire_bytes, || decode_hpack_once(&mut dec, std::hint::black_box(&$p.raw), &mut scratch, $p.expected_count));
    }};
}
