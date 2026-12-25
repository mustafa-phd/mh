macro_rules! define_h2_harness {
    (
        parser: $parser:literal, bytes: $bytes:ty, bytes_mut: $bytes_mut:ty, header_name: $hdr_name:ty,
        head_parse: $head_parse:path, decode_mode: $mode:ident,
        new_header: |$nk:ident, $nv:ident| $new_hdr:expr,
        load_frame: |$fh:ident, $ps:ident, $pb:ident, $fl:ident| $load_frame:expr,
        validate_hpack: |$vd:ident, $vr:ident, $vs:ident| $val_hpack:expr $(,)?
    ) => {
        fn u24_be(b: &[u8]) -> usize { ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize) }
        fn parse_h2_headers(raw: &[u8]) -> Vec<hpack::Header<Option<$hdr_name>>> {
            timing::parse_kv_headers(raw).into_iter().map(|($nk, $nv)| {
                match ($new_hdr).unwrap_or_else(|e| { eprintln!("HEADER PARSE FAIL [{}]: {e:?}", $parser); std::process::exit(1); }) {
                    hpack::Header::Field { name, value } => hpack::Header::Field { name: Some(name), value },
                    hpack::Header::Authority(v) => hpack::Header::Authority(v), hpack::Header::Method(m) => hpack::Header::Method(m),
                    hpack::Header::Scheme(v) => hpack::Header::Scheme(v), hpack::Header::Path(v) => hpack::Header::Path(v),
                    hpack::Header::Protocol(p) => hpack::Header::Protocol(p), hpack::Header::Status(s) => hpack::Header::Status(s),
                }
            }).collect()
        }
        fn header_weight(hdr: hpack::Header<$hdr_name>) -> usize {
            match hdr {
                hpack::Header::Field { name, value } => name.as_str().len() + value.len(), hpack::Header::Authority(v) => 10 + v.len(),
                hpack::Header::Method(m) => 7 + m.as_str().len(), hpack::Header::Scheme(v) => 7 + v.len(),
                hpack::Header::Path(v) => 5 + v.len(), hpack::Header::Protocol(p) => 9 + p.as_str().len(), hpack::Header::Status(_) => 10,
            }
        }
        fn encode_hpack_once(enc: &mut hpack::Encoder, headers: &[hpack::Header<Option<$hdr_name>>], dst: &mut $bytes_mut) -> usize { dst.clear(); enc.encode(headers.iter().cloned(), dst); dst.len() }
        fn decode_h2_frame_header_once(buf: &[u8]) -> usize {
            if buf.len() < 9 { return 0; }
            let head = $head_parse(&buf[..9]);
            u24_be(buf) + (u32::from(head.stream_id()) as usize) + (head.flag() as usize) + 1
        }
        fn validate_hpack_once($vd: &mut hpack::Decoder, $vr: &[u8], $vs: &mut $bytes_mut, expected_count: usize) -> usize {
            let Some((pseudo, fields)) = (|| { $val_hpack })() else { return 0 };
            if pseudo.method.is_none() || pseudo.scheme.is_none() || pseudo.path.is_none() { return 0; }
            let cnt = fields.len() + [pseudo.method.is_some(), pseudo.scheme.is_some(), pseudo.authority.is_some(), pseudo.path.is_some(), pseudo.status.is_some(), pseudo.protocol.is_some()].into_iter().filter(|&b| b).count();
            if expected_count != 0 && cnt != expected_count { 0 } else { cnt + fields.len() }
        }
        define_h2_harness!(@decode $mode, $bytes, $bytes_mut);
        fn decode_h2_frames_once(buf: &$bytes, expected_frames: usize) -> usize {
            let (mut pos, mut acc, mut frames) = (0usize, 0usize, 0usize);
            while pos + 9 <= buf.len() {
                let ($fl, $fh) = (u24_be(&buf[pos..]), $head_parse(&buf[pos..pos + 9]));
                pos += 9;
                if pos + $fl > buf.len() || $fl > 16_384 { return 0; }
                let ($ps, $pb) = (&buf[pos..pos + $fl], buf.slice(pos..pos + $fl));
                pos += $fl;
                let Some(v) = ($load_frame) else { return 0 };
                acc += v; frames += 1;
            }
            if pos != buf.len() || frames != expected_frames { 0 } else { acc }
        }
        struct H2ConnRunner { dec: hpack::Decoder, scratch: $bytes_mut, wire: Vec<u8>, stream_slots: Vec<(usize, u32)>, open_streams: Vec<u32>, reset_iters: usize, sid_stride: u32, iters: usize, next_sid: u32, last_sid: u32, conn_window: usize, expected_frames: usize }
        impl H2ConnRunner {
            fn new(wire: &[u8], reset_iters: usize, expected_frames: usize) -> Self {
                let (mut pos, mut slots, mut max_slot) = (0usize, Vec::with_capacity(16), 0u32);
                while pos + 9 <= wire.len() {
                    let (fl, sid) = (u24_be(&wire[pos..]), u32::from_be_bytes([wire[pos + 5] & 0x7f, wire[pos + 6], wire[pos + 7], wire[pos + 8]]));
                    if sid != 0 { let slot = (sid - 1) / 2; slots.push((pos + 5, slot)); max_slot = max_slot.max(slot); }
                    pos += 9 + fl;
                }
                Self { dec: hpack::Decoder::new(4096), scratch: <$bytes_mut>::with_capacity(256), wire: wire.to_vec(), stream_slots: slots, open_streams: Vec::with_capacity(16), reset_iters, sid_stride: (max_slot + 1) * 2, iters: 0, next_sid: 1, last_sid: 0, conn_window: 65_535, expected_frames }
            }
            fn step(&mut self) -> usize {
                if self.iters >= self.reset_iters {
                    (self.dec, self.iters, self.next_sid, self.last_sid, self.conn_window) = (hpack::Decoder::new(4096), 0, 1, 0, 65_535);
                    self.open_streams.clear();
                }
                let base = self.next_sid;
                for &(off, slot) in &self.stream_slots { self.wire[off..off + 4].copy_from_slice(&((base + slot * 2) & 0x7fff_ffff).to_be_bytes()); }
                (self.next_sid, self.iters) = (self.next_sid + self.sid_stride, self.iters + 1);
                let (mut pos, mut acc, mut frames) = (0usize, 0usize, 0usize);
                while pos + 9 <= self.wire.len() {
                    let ($fl, ftype, flags, $fh) = (u24_be(&self.wire[pos..]), self.wire[pos + 3], self.wire[pos + 4], $head_parse(&self.wire[pos..pos + 9]));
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
                        _ => { let $pb = <$bytes>::copy_from_slice($ps); let Some(v) = ($load_frame) else { return 0 }; acc += v; }
                    }
                    frames += 1;
                }
                if pos != self.wire.len() || frames != self.expected_frames || !self.open_streams.is_empty() { 0 } else { pos + acc }
            }
        }
        fn main() {
            for p in &timing::init_ext_bench(concat!($parser, "-bench")) {
                match (p.kind.as_str(), p.name.as_str()) {
                    ("h2", _) => define_h2_harness!(@run_decode $mode, $parser, $bytes, $bytes_mut, p),
                    ("h2-validate", "hpack_validate") => {
                        let (mut dec, mut scratch) = (hpack::Decoder::new(4096), <$bytes_mut>::with_capacity(p.wire_bytes + 64));
                        timing::run_ext_row("h2", &p.name, $parser, p.wire_bytes, || validate_hpack_once(&mut dec, std::hint::black_box(&p.raw), &mut scratch, p.expected_count));
                    }
                    ("h2-encode", _) => {
                        let (headers, mut dst) = (parse_h2_headers(&p.raw), <$bytes_mut>::with_capacity(1024));
                        let mut enc = if p.init.is_some() { hpack::Encoder::new(4096, 4096) } else { hpack::Encoder::new(0, 0) };
                        if p.init.is_some() && encode_hpack_once(&mut enc, &headers, &mut dst) == 0 { eprintln!("WARM ENCODE FAIL [{}] on {}", $parser, p.name); std::process::exit(1); }
                        timing::run_ext_row("h2", &p.name, $parser, p.wire_bytes, || encode_hpack_once(&mut enc, std::hint::black_box(&headers), &mut dst));
                    }
                    ("h2-frame", "h2-frame-decode") => { let w = <$bytes>::copy_from_slice(&p.raw); timing::run_ext_row("h2", &p.name, $parser, p.wire_bytes, || decode_h2_frames_once(std::hint::black_box(&w), p.expected_count)); }
                    ("h2-frame", "frame_header_decode") => timing::run_ext_row("h2", &p.name, $parser, p.wire_bytes, || decode_h2_frame_header_once(std::hint::black_box(&p.raw))),
                    ("h2-frame", "frame_header_encode") => {
                        if p.raw.len() < 9 { eprintln!("FRAME HEADER PARSE FAIL [{}] on {}", $parser, p.name); std::process::exit(1); }
                        let (len, head, mut dst) = (u24_be(&p.raw), $head_parse(&p.raw[..9]), <$bytes_mut>::with_capacity(16));
                        timing::run_ext_row("h2", &p.name, $parser, p.wire_bytes, || { dst.clear(); std::hint::black_box(&head).encode(std::hint::black_box(len), &mut dst); if dst.len() < 9 { 0 } else { (dst[0] as usize) + (dst[8] as usize) + dst.len() } });
                    }
                    ("h2-conn", "e2e_h2_conn") => { let mut r = H2ConnRunner::new(&p.raw, 256, p.expected_count); timing::run_ext_row("h2", &p.name, $parser, p.wire_bytes, || r.step()); }
                    ("h2-conn", "h2_stress_multistream") => { let mut r = H2ConnRunner::new(&p.raw, 64, p.expected_count); timing::run_ext_row("h2", &p.name, $parser, p.wire_bytes, || r.step()); }
                    _ => {}
                }
            }
        }
    };
    (@decode cursor_cf, $b:ty, $bm:ty) => { define_h2_harness!(@decode_cur $bm, std::ops::ControlFlow::Continue(())); };
    (@decode cursor, $b:ty, $bm:ty) => { define_h2_harness!(@decode_cur $bm, ()); };
    (@decode_cur $bm:ty, $ret:expr) => {
        fn decode_hpack_once(dec: &mut hpack::Decoder, raw: &[u8], scratch: &mut $bm, expected_count: usize) -> usize {
            scratch.clear(); scratch.extend_from_slice(raw);
            let (mut cur, mut acc, mut count) = (std::io::Cursor::new(scratch), 0usize, 0usize);
            if dec.decode(&mut cur, |hdr| { count += 1; acc += header_weight(hdr); $ret }).is_err() || (expected_count != 0 && count != expected_count) { 0 } else { acc }
        }
    };
    (@decode bytes, $b:ty, $bm:ty) => {
        fn decode_hpack_once(dec: &mut hpack::Decoder, raw: &$b, expected_count: usize) -> usize {
            let (mut cur, mut acc, mut count) = (raw.clone(), 0usize, 0usize);
            if dec.decode(&mut cur, |hdr| { count += 1; acc += header_weight(hdr); }).is_err() || (expected_count != 0 && count != expected_count) { 0 } else { acc }
        }
    };
    (@run_decode bytes, $parser:literal, $b:ty, $bm:ty, $p:ident) => {{
        let mut dec = hpack::Decoder::new(4096);
        if let Some(init) = &$p.init { if decode_hpack_once(&mut dec, &<$b>::copy_from_slice(init), 0) == 0 { eprintln!("WARM FAIL [{}] on {}", $parser, $p.name); std::process::exit(1); } }
        let raw_bytes = <$b>::copy_from_slice(&$p.raw);
        timing::run_ext_row("h2", &$p.name, $parser, $p.wire_bytes, || decode_hpack_once(&mut dec, std::hint::black_box(&raw_bytes), $p.expected_count));
    }};
    (@run_decode $cm:ident, $parser:literal, $b:ty, $bm:ty, $p:ident) => {{
        let (mut dec, mut scratch) = (hpack::Decoder::new(4096), <$bm>::with_capacity($p.wire_bytes + 64));
        if let Some(init) = &$p.init { if decode_hpack_once(&mut dec, init, &mut scratch, 0) == 0 { eprintln!("WARM FAIL [{}] on {}", $parser, $p.name); std::process::exit(1); } }
        timing::run_ext_row("h2", &$p.name, $parser, $p.wire_bytes, || decode_hpack_once(&mut dec, std::hint::black_box(&$p.raw), &mut scratch, $p.expected_count));
    }};
}
