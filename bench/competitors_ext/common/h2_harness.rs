macro_rules! define_h2_harness {
    (
        parser: $parser:literal, bytes: $bytes:ty, bytes_mut: $bytes_mut:ty, header_name: $hdr_name:ty,
        head_parse: $head_parse:path, decode_mode: $mode:ident,
        new_header: |$nk:ident, $nv:ident| $new_hdr:expr,
        load_frame: |$fh:ident, $ps:ident, $pb:ident, $fl:ident| $load_frame:expr,
        validate_hpack: |$vd:ident, $vr:ident, $vs:ident, $ve:ident| $val_hpack:expr $(,)?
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
        fn validate_hpack_once($vd: &mut hpack::Decoder, $vr: &[u8], $vs: &mut $bytes_mut, $ve: usize) -> usize {
            $val_hpack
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
        struct H2ConnRunner {
            dec: hpack::Decoder,
            scratch: $bytes_mut,
            wire: Vec<u8>,
            stream_slots: Vec<(usize, u32)>,
            open_streams: Vec<u32>,
            reset_iters: usize,
            sid_stride: u32,
            iters: usize,
            next_sid: u32,
            last_sid: u32,
            conn_window: usize,
            expected_frames: usize,
        }
        impl H2ConnRunner {
            fn new(wire: &[u8], reset_iters: usize, expected_frames: usize) -> Self {
                let (mut pos, mut slots, mut max_slot) = (0usize, Vec::with_capacity(16), 0u32);
                while pos + 9 <= wire.len() {
                    let fl = ((wire[pos] as usize) << 16) | ((wire[pos + 1] as usize) << 8) | (wire[pos + 2] as usize);
                    let sid = (((wire[pos + 5] & 0x7f) as u32) << 24) | ((wire[pos + 6] as u32) << 16) | ((wire[pos + 7] as u32) << 8) | (wire[pos + 8] as u32);
                    if sid != 0 {
                        let slot = (sid - 1) / 2;
                        slots.push((pos + 5, slot));
                        if slot > max_slot { max_slot = slot; }
                    }
                    pos += 9 + fl;
                }
                Self {
                    dec: hpack::Decoder::new(4096),
                    scratch: <$bytes_mut>::with_capacity(256),
                    wire: wire.to_vec(),
                    stream_slots: slots,
                    open_streams: Vec::with_capacity(16),
                    reset_iters,
                    sid_stride: (max_slot + 1) * 2,
                    iters: 0,
                    next_sid: 1,
                    last_sid: 0,
                    conn_window: 65_535,
                    expected_frames,
                }
            }
            fn step(&mut self) -> usize {
                if self.iters >= self.reset_iters {
                    self.dec = hpack::Decoder::new(4096);
                    self.open_streams.clear();
                    self.iters = 0;
                    self.next_sid = 1;
                    self.last_sid = 0;
                    self.conn_window = 65_535;
                }
                let base = self.next_sid;
                for &(off, slot) in &self.stream_slots {
                    self.wire[off..off + 4].copy_from_slice(&((base + slot * 2) & 0x7fff_ffff).to_be_bytes());
                }
                self.next_sid += self.sid_stride;
                self.iters += 1;
                let (mut pos, mut acc, mut frames) = (0usize, 0usize, 0usize);
                while pos + 9 <= self.wire.len() {
                    let $fl = ((self.wire[pos] as usize) << 16) | ((self.wire[pos + 1] as usize) << 8) | (self.wire[pos + 2] as usize);
                    let ftype = self.wire[pos + 3];
                    let flags = self.wire[pos + 4];
                    let $fh = $head_parse(&self.wire[pos..pos + 9]);
                    let sid = u32::from($fh.stream_id());
                    pos += 9;
                    if pos + $fl > self.wire.len() || $fl > 16_384 { return 0; }
                    let $ps = &self.wire[pos..pos + $fl];
                    pos += $fl;
                    match ftype {
                        0x01 => {
                            if sid == 0 || (sid & 1) == 0 || sid <= self.last_sid { return 0; }
                            self.last_sid = sid;
                            let v = validate_hpack_once(&mut self.dec, $ps, &mut self.scratch, 0);
                            if v == 0 { return 0; }
                            if (flags & 0x01) == 0 { self.open_streams.push(sid); }
                            acc += v;
                        }
                        0x00 => {
                            let Some(idx) = self.open_streams.iter().position(|&s| s == sid) else { return 0 };
                            if $fl > self.conn_window { return 0; }
                            self.conn_window -= $fl;
                            if (flags & 0x01) != 0 { self.open_streams.swap_remove(idx); }
                            let $pb = <$bytes>::copy_from_slice($ps);
                            let Some(v) = ($load_frame) else { return 0 };
                            acc += v;
                        }
                        _ => {
                            let $pb = <$bytes>::copy_from_slice($ps);
                            let Some(v) = ($load_frame) else { return 0 };
                            acc += v;
                        }
                    }
                    frames += 1;
                }
                if pos != self.wire.len() || frames != self.expected_frames || !self.open_streams.is_empty() { 0 } else { pos + acc }
            }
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
                    ("h2-conn", "e2e_h2_conn") => {
                        let mut runner = H2ConnRunner::new(&p.raw, 256, p.expected_count);
                        timing::run_ext_row("h2", &p.name, $parser, p.wire_bytes, || runner.step());
                    }
                    ("h2-conn", "h2_stress_multistream") => {
                        let mut runner = H2ConnRunner::new(&p.raw, 64, p.expected_count);
                        timing::run_ext_row("h2", &p.name, $parser, p.wire_bytes, || runner.step());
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
