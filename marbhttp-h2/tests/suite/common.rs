pub struct NoClaimSink {
    pub buf: Vec<u8>,
    pub cap: usize,
}
impl NoClaimSink {
    pub const fn new(cap: usize) -> Self {
        Self { buf: Vec::new(), cap }
    }
}
impl marbhttp_header_secure::ByteSink for NoClaimSink {
    fn try_push(&mut self, byte: u8) -> Result<(), marbhttp_header_secure::SinkOverflow> {
        if self.buf.len() >= self.cap {
            return Err(marbhttp_header_secure::SinkOverflow);
        }
        self.buf.push(byte);
        Ok(())
    }
    fn try_extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), marbhttp_header_secure::SinkOverflow> {
        if self.buf.len() + bytes.len() > self.cap {
            return Err(marbhttp_header_secure::SinkOverflow);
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
#[cfg(feature = "std")]
pub struct ShortWriter {
    pub out: Vec<u8>,
    pub max_write: usize,
    pub interrupt_every: usize,
    pub interrupt_once: bool,
    calls: usize,
}
#[cfg(feature = "std")]
impl ShortWriter {
    pub const fn new(max_write: usize) -> Self {
        Self { out: Vec::new(), max_write, interrupt_every: 0, interrupt_once: false, calls: 0 }
    }
    fn maybe_interrupt(&mut self) -> std::io::Result<()> {
        if self.interrupt_once {
            self.interrupt_once = false;
            return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "simulated eintr"));
        }
        if self.interrupt_every > 0 {
            self.calls += 1;
            if self.calls % self.interrupt_every == 1 {
                return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "simulated eintr"));
            }
        }
        Ok(())
    }
}
#[cfg(feature = "std")]
impl std::io::Write for ShortWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.max_write == 0 {
            return Ok(0);
        }
        self.maybe_interrupt()?;
        let n = buf.len().min(self.max_write);
        self.out.extend_from_slice(&buf[..n]);
        Ok(n)
    }
    fn write_vectored(&mut self, bufs: &[std::io::IoSlice<'_>]) -> std::io::Result<usize> {
        if self.max_write == 0 {
            return Ok(0);
        }
        self.maybe_interrupt()?;
        let (mut rem, mut total) = (self.max_write, 0usize);
        for b in bufs {
            if rem == 0 {
                break;
            }
            let take = b.len().min(rem);
            self.out.extend_from_slice(&b[..take]);
            total += take;
            rem -= take;
        }
        Ok(total)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

use marbhttp_h2::*;

pub const STATUS_200: &[(&[u8], &[u8])] = &[(b":status", b"200")];

pub fn h2_cfg() -> H2Config {
    H2Config::new()
}

pub fn srv() -> H2Connection {
    H2Connection::new(H2Config::new())
}

pub fn srv_cfg(cfg: H2Config) -> H2Connection {
    H2Connection::new(cfg)
}

pub fn srv_max_streams(max_streams: u32) -> H2Connection {
    H2Connection::new(H2Config::new().with_max_concurrent_streams(max_streams))
}

pub fn cli() -> H2Connection {
    H2Connection::new_client(H2Config::new())
}

pub fn cli_cfg(cfg: H2Config) -> H2Connection {
    H2Connection::new_client(cfg)
}

pub fn cli_srv() -> (H2Connection, H2Connection) {
    (cli(), srv())
}

pub fn cli_srv_cfg(c: H2Config, s: H2Config) -> (H2Connection, H2Connection) {
    (cli_cfg(c), srv_cfg(s))
}

pub fn hash_of<T: core::hash::Hash>(v: &T) -> u64 {
    use core::hash::Hasher;
    let mut h = std::collections::hash_map::DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}

pub fn enc_frame(f: &Frame<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    encode_frame(f, &mut out).unwrap();
    out
}

pub fn enc_headers(h: &[(&[u8], &[u8])], table_size: usize) -> Vec<u8> {
    let (mut enc, mut blk) = (HpackEncoder::new(table_size), Vec::new());
    enc.encode_into(h, &mut blk);
    blk
}

pub fn hdr_f(sid: u32, end_stream: bool, end_headers: bool, block: &[u8]) -> Vec<u8> {
    enc_frame(&Frame::Headers { stream_id: sid, end_stream, end_headers, priority: None, header_block: block, pad_len: 0 })
}

pub fn data_f(sid: u32, end_stream: bool, data: &[u8]) -> Vec<u8> {
    enc_frame(&Frame::Data { stream_id: sid, end_stream, data, pad_len: 0 })
}

pub fn rst_f(sid: u32) -> Vec<u8> {
    enc_frame(&Frame::RstStream { stream_id: sid, error_code: ErrorCode::Cancel })
}

pub fn wu_f(stream_id: u32, increment: u32) -> Vec<u8> {
    enc_frame(&Frame::WindowUpdate { stream_id, increment })
}

pub fn ping_f(ack: bool, opaque_data: [u8; 8]) -> Vec<u8> {
    enc_frame(&Frame::Ping { ack, opaque_data })
}

pub fn goaway_f(last_stream_id: u32) -> Vec<u8> {
    enc_frame(&Frame::GoAway { last_stream_id, error_code: ErrorCode::NoError, debug_data: b"" })
}

pub fn cont_f(stream_id: u32, end_headers: bool, header_block: &[u8]) -> Vec<u8> {
    enc_frame(&Frame::Continuation { stream_id, end_headers, header_block })
}

pub fn pp_f(stream_id: u32, end_headers: bool, promised_stream_id: u32, header_block: &[u8]) -> Vec<u8> {
    enc_frame(&Frame::PushPromise { stream_id, end_headers, promised_stream_id, header_block, pad_len: 0 })
}

pub fn prio_upd_f(push: bool, prioritized_element_id: u32, priority_field_value: &[u8]) -> Vec<u8> {
    enc_frame(&Frame::PriorityUpdate { push, prioritized_element_id, priority_field_value })
}

pub fn enc_raw_settings_hdr(flags: u8, sid: u32, pairs: &[(u16, u32)]) -> Vec<u8> {
    let len = pairs.len() * 6;
    let mut out = Vec::with_capacity(9 + len);
    out.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8, FrameType::Settings.as_u8(), flags]);
    out.extend_from_slice(&sid.to_be_bytes());
    for &(id, val) in pairs {
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&val.to_be_bytes());
    }
    out
}

pub fn enc_raw_settings(pairs: &[(u16, u32)]) -> Vec<u8> {
    enc_raw_settings_hdr(0, 0, pairs)
}

pub fn feed_capsule_collect(srv: &mut H2Connection, sid: u32, data: &[u8], end_stream: bool) -> Vec<(u32, u64, Vec<u8>)> {
    let mut out = Vec::new();
    srv.feed_capsule_data(sid, data, end_stream, |e, _| {
        if let H2Event::Capsule { stream_id, capsule } = e {
            out.push((stream_id, capsule.capsule_type(), capsule.payload().to_vec()));
        }
    })
    .unwrap();
    out
}

pub fn req_f(sid: u32, method: &[u8], path: &[u8], end_stream: bool) -> Vec<u8> {
    let block = enc_headers(&[(b":method", method), (b":scheme", b"https"), (b":authority", b"example.test"), (b":path", path)], 4096);
    hdr_f(sid, end_stream, true, &block)
}

pub fn set_f(settings: &[Setting]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_settings(settings, &mut out).unwrap();
    out
}

pub fn set1(id: SettingId, value: u32) -> Vec<u8> {
    set_f(&[Setting { id, value }])
}

pub fn send_set1(conn: &mut H2Connection, id: SettingId, value: u32, out: &mut Vec<u8>) -> Result<usize, H2Error> {
    conn.send_settings(&[Setting { id, value }], out)
}

pub fn has_hdr(sc: &HeaderBlockScratch, k: &[u8], v: &[u8]) -> bool {
    sc.iter().any(|(a, b)| a == k && b == v)
}

pub fn hdr_val<'a>(sc: &'a HeaderBlockScratch, k: &[u8]) -> Option<&'a [u8]> {
    sc.iter().find(|&(a, _)| a == k).map(|(_, b)| b)
}

pub fn has_no_hdr(sc: &HeaderBlockScratch, k: &[u8]) -> bool {
    sc.iter().all(|(a, _)| a != k)
}

pub fn assert_scratch_eq(sc: &HeaderBlockScratch, expected: &[(&[u8], &[u8])]) {
    assert_eq!(sc.iter().collect::<Vec<_>>(), expected);
}

pub fn dec_into(dec: &mut HpackDecoder, wire: &[u8], sc: &mut HeaderBlockScratch) {
    dec.decode_into(wire, sc, 65_536).unwrap();
}

pub fn enc_lit_hdr(prefix: u8, name: &[u8], val: &[u8], out: &mut Vec<u8>) {
    out.push(prefix);
    encode_int(name.len(), 7, 0x00, out);
    out.extend_from_slice(name);
    encode_int(val.len(), 7, 0x00, out);
    out.extend_from_slice(val);
}

pub fn feed_n(conn: &mut H2Connection, wire: &[u8], n: usize) {
    for _ in 0..n {
        conn.feed_frame(wire).unwrap();
    }
}

pub fn iws_f(value: u32) -> Vec<u8> {
    set1(SettingId::InitialWindowSize, value)
}

pub fn set_ack_f() -> Vec<u8> {
    enc_frame(&Frame::Settings { ack: true, payload: &[] })
}

pub fn pf(wire: &[u8]) -> (Frame<'_>, usize) {
    parse_frame(wire, MIN_MAX_FRAME_SIZE).unwrap()
}

pub fn collect_frames(wire: &[u8]) -> Vec<Frame<'_>> {
    let (mut frames, mut pos) = (Vec::new(), 0);
    while pos < wire.len() {
        let (f, n) = pf(&wire[pos..]);
        frames.push(f);
        pos += n;
    }
    frames
}

pub fn feed_all<'a>(c: &mut H2Connection, w: &'a [u8], mut f: impl FnMut(H2Event<'a>)) {
    let mut pos = 0;
    while pos < w.len() {
        let (ev, n) = c.feed_frame(&w[pos..]).unwrap();
        pos += n;
        f(ev);
    }
}

pub fn get4<'a>(auth: &'a [u8], path: &'a [u8]) -> [(&'a [u8], &'a [u8]); 4] {
    [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", auth), (b":path", path)]
}

pub fn get5<'a>(auth: &'a [u8], path: &'a [u8], k: &'a [u8], v: &'a [u8]) -> [(&'a [u8], &'a [u8]); 5] {
    [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", auth), (b":path", path), (k, v)]
}

pub fn post4<'a>(auth: &'a [u8], path: &'a [u8]) -> [(&'a [u8], &'a [u8]); 4] {
    [(b":method", b"POST"), (b":scheme", b"https"), (b":authority", auth), (b":path", path)]
}

pub fn post5<'a>(auth: &'a [u8], path: &'a [u8], k: &'a [u8], v: &'a [u8]) -> [(&'a [u8], &'a [u8]); 5] {
    [(b":method", b"POST"), (b":scheme", b"https"), (b":authority", auth), (b":path", path), (k, v)]
}

pub fn open_stream(conn: &mut H2Connection, sid: u32, method: &[u8], path: &[u8], end_stream: bool) {
    let blk = enc_headers(&[(b":method", method), (b":scheme", b"https"), (b":authority", b"api.example.com"), (b":path", path)], 0);
    conn.feed_frame(&hdr_f(sid, end_stream, true, &blk)).unwrap();
}

pub fn ext_connect_pair(srv_cfg: H2Config) -> (H2Connection, H2Connection) {
    let (mut srv, mut cli, mut wire) = (H2Connection::new(srv_cfg.with_enable_connect_protocol(true)), H2Connection::new_client(H2Config::new()), Vec::new());
    srv.send_local_settings(&mut wire).unwrap();
    cli.feed_frame(&wire).unwrap();
    (srv, cli)
}

pub fn open_ext_connect(cli: &mut H2Connection, srv: &mut H2Connection, path: &[u8]) -> u32 {
    let mut wire = Vec::new();
    let sid = cli.send_request(&[(b":method", b"CONNECT"), (b":protocol", b"connect-udp"), (b":scheme", b"https"), (b":authority", b"proxy.test"), (b":path", path)], false, &mut wire).unwrap();
    srv.feed_frame(&wire).unwrap();
    wire.clear();
    srv.send_response(sid, STATUS_200, false, &mut wire).unwrap();
    cli.feed_frame(&wire).unwrap();
    sid
}

pub fn upg_ok(cfg: H2Config, raw: &[u8]) -> (H2Connection, H2RequestHead, usize) {
    H2Connection::from_h2c_upgrade(cfg, raw).unwrap()
}

pub fn upg_ok_def(raw: &[u8]) -> (H2Connection, H2RequestHead, usize) {
    upg_ok(H2Config::new(), raw)
}

pub fn upg_err(cfg: H2Config, raw: &[u8]) -> H2Error {
    H2Connection::from_h2c_upgrade(cfg, raw).unwrap_err()
}

pub fn upg_err_def(raw: &[u8]) -> H2Error {
    upg_err(H2Config::new(), raw)
}

pub fn b64url_no_pad(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_base64url_no_pad(input, &mut out);
    out
}

pub fn encode_settings_b64(pairs: &[(u16, u32)]) -> String {
    let mut raw = Vec::with_capacity(pairs.len() * 6);
    for &(id, val) in pairs {
        raw.extend_from_slice(&id.to_be_bytes());
        raw.extend_from_slice(&val.to_be_bytes());
    }
    String::from_utf8(b64url_no_pad(&raw)).unwrap()
}

pub fn upg_req(method: &str, target: &str, host: &str, settings_b64: &str, extra_headers: &str) -> Vec<u8> {
    format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: {settings_b64}\r\n{extra_headers}\r\n").into_bytes()
}

pub fn root_req(method: &str, host: &str, settings_b64: &str, extra: &str) -> Vec<u8> {
    upg_req(method, "/", host, settings_b64, extra)
}

pub fn send_req_feed(cli: &mut H2Connection, srv: &mut H2Connection, hdrs: &[(&[u8], &[u8])], end: bool) -> (u32, H2RequestHead, usize) {
    let mut wire = Vec::new();
    let sid = cli.send_request(hdrs, end, &mut wire).unwrap();
    let (H2Event::RequestHeaders { stream_id, head, end_stream }, consumed) = srv.feed_frame(&wire).unwrap() else { panic!("expected RequestHeaders") };
    assert_eq!((stream_id, end_stream, consumed), (sid, end, wire.len()));
    (sid, head, wire.len())
}

pub fn send_req_sid(cli: &mut H2Connection, srv: &mut H2Connection, hdrs: &[(&[u8], &[u8])], end: bool) -> u32 {
    send_req_feed(cli, srv, hdrs, end).0
}

pub fn send_resp_feed(srv: &mut H2Connection, cli: &mut H2Connection, sid: u32, hdrs: &[(&[u8], &[u8])], end: bool) -> usize {
    let mut wire = Vec::new();
    let n = srv.send_response(sid, hdrs, end, &mut wire).unwrap();
    cli.feed_frame(&wire).unwrap();
    n
}

pub fn exchange_settings(from: &mut H2Connection, to: &mut H2Connection, settings: &[Setting]) {
    let (mut wire, mut ack) = (Vec::new(), Vec::new());
    from.send_settings(settings, &mut wire).unwrap();
    to.feed_frame_into(&wire, &mut ack).unwrap();
    assert_eq!(from.feed_frame(&ack).unwrap().0, H2Event::Settings { ack: true });
}

pub fn exchange_iws(from: &mut H2Connection, to: &mut H2Connection, value: u32) {
    exchange_settings(from, to, &[Setting { id: SettingId::InitialWindowSize, value }]);
}

pub fn enc_dec_sc(table_size: usize) -> (HpackEncoder, HpackDecoder, HeaderBlockScratch) {
    (HpackEncoder::new(table_size), HpackDecoder::new(table_size), HeaderBlockScratch::new())
}

pub fn rt_decode(enc: &mut HpackEncoder, dec: &mut HpackDecoder, sc: &mut HeaderBlockScratch, hdrs: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut wire = Vec::new();
    enc.encode_into(hdrs, &mut wire);
    dec.decode_into(&wire, sc, 65_536).unwrap();
    wire
}

pub fn owned_req(method: &str, auth: &str, path: &str, extra: impl IntoIterator<Item = (String, String)>) -> Vec<(String, String)> {
    let mut v = vec![(":method".into(), method.into()), (":scheme".into(), "https".into()), (":authority".into(), auth.into()), (":path".into(), path.into())];
    v.extend(extra);
    v
}

pub fn as_pairs(owned: &[(String, String)]) -> Vec<(&[u8], &[u8])> {
    owned.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect()
}

pub fn as_mode_pairs(owned: &[(String, String, IndexingMode)]) -> Vec<(&[u8], &[u8], IndexingMode)> {
    owned.iter().map(|(k, v, m)| (k.as_bytes(), v.as_bytes(), *m)).collect()
}

pub fn check_sink(cap: usize, f: impl FnOnce(&mut SliceSink<'_>) -> Result<usize, H2Error>, exp: Result<usize, H2Error>) {
    let mut buf = vec![0xA5u8; cap];
    let mut sink = SliceSink::new(&mut buf);
    assert_eq!(f(&mut sink), exp);
    assert_eq!(sink.into_written().len(), exp.unwrap_or(0));
}

pub fn assert_sink_too_small(cap: usize, f: impl FnOnce(&mut SliceSink<'_>) -> Result<usize, H2Error>) {
    check_sink(cap, f, Err(H2Error::BufferTooSmall));
}

pub fn hm_from(entries: &[(&[u8], &[u8], bool)]) -> HeaderMap {
    let mut hm = HeaderMap::new();
    for &(k, v, sens) in entries {
        if sens {
            hm.append_sensitive(k, v).unwrap()
        } else {
            hm.append(k, v).unwrap()
        }
    }
    hm
}

pub fn req_head(method: &[u8], target: &[u8], hdrs: &[(&[u8], &[u8], bool)]) -> RequestHead {
    RequestHead::new(method, target).unwrap().with_headers(hm_from(hdrs))
}

pub fn resp_head(status: u16, hdrs: &[(&[u8], &[u8], bool)]) -> ResponseHead {
    ResponseHead::new(status).unwrap().with_headers(hm_from(hdrs))
}

pub fn feed_req(srv: &mut H2Connection, wire: &[u8]) -> (u32, H2RequestHead, bool) {
    let (H2Event::RequestHeaders { stream_id, head, end_stream }, _) = srv.feed_frame(wire).unwrap() else { panic!("expected RequestHeaders") };
    (stream_id, head, end_stream)
}

pub fn feed_resp(cli: &mut H2Connection, wire: &[u8]) -> (u32, H2ResponseHead, bool) {
    let (H2Event::Response { stream_id, head, end_stream }, _) = cli.feed_frame(wire).unwrap() else { panic!("expected Response") };
    (stream_id, head, end_stream)
}

pub fn feed_info(cli: &mut H2Connection, wire: &[u8]) -> (u32, H2ResponseHead) {
    let (H2Event::InformationalResponse { stream_id, head }, _) = cli.feed_frame(wire).unwrap() else { panic!("expected InformationalResponse") };
    (stream_id, head)
}

pub fn send_req_head_feed(cli: &mut H2Connection, srv: &mut H2Connection, head: &RequestHead, scheme: &[u8], auth: Option<&[u8]>, end: bool) -> (u32, H2RequestHead, usize) {
    let mut wire = Vec::new();
    let sid = cli.send_request_head(head, scheme, auth, end, &mut wire).unwrap();
    let (stream_id, rh, es) = feed_req(srv, &wire);
    assert_eq!((stream_id, es), (sid, end));
    (sid, rh, wire.len())
}

pub fn send_resp_head_feed(srv: &mut H2Connection, cli: &mut H2Connection, sid: u32, head: &ResponseHead, end: bool) -> (u32, H2ResponseHead, bool) {
    let mut wire = Vec::new();
    assert!(srv.send_response_head(sid, head, end, &mut wire).unwrap() > 0);
    feed_resp(cli, &wire)
}

pub fn send_info_head_feed(srv: &mut H2Connection, cli: &mut H2Connection, sid: u32, head: &ResponseHead) -> (u32, H2ResponseHead) {
    let mut wire = Vec::new();
    assert!(srv.send_response_head(sid, head, false, &mut wire).unwrap() > 0);
    feed_info(cli, &wire)
}

pub fn feed_err_out(conn: &mut H2Connection, wire: &[u8]) -> (FeedError, Vec<u8>) {
    let mut out = Vec::new();
    let fe = conn.feed_frame_into(wire, &mut out).unwrap_err();
    (fe, out)
}

#[cfg(feature = "tokio-async")]
pub fn block_on<F: core::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(f)
}
