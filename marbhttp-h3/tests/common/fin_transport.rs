use marbhttp_h3::{H3Config, H3Connection, H3ErrorCode, H3TransportDriver, QuicTransport, TransportEvent};

marbhttp_header_secure::compact_items! {
#[derive(Default)] pub struct LegacyMockTransport { pub uni: Vec<(u64, Vec<u8>)>, pub bidi: Vec<(u64, Vec<u8>, bool)> }
impl QuicTransport for LegacyMockTransport {
    type Error = ();
    fn send_uni_stream(&mut self, sid: u64, d: &[u8]) -> Result<usize, ()> { self.uni.push((sid, d.to_vec())); Ok(d.len()) }
    fn send_bidi_stream(&mut self, sid: u64, d: &[u8], fin: bool) -> Result<usize, ()> { self.bidi.push((sid, d.to_vec(), fin)); Ok(d.len()) }
    fn close_connection(&mut self, _: H3ErrorCode, _: &[u8]) -> Result<(), ()> { Ok(()) }
}
#[derive(Default)] pub struct FinMockTransport { pub uni: Vec<(u64, Vec<u8>, bool)>, pub bidi: Vec<(u64, Vec<u8>, bool)>, pub write_budget: Option<usize> }
impl FinMockTransport {
    fn collect_stream(e: &[(u64, Vec<u8>, bool)], sid: u64) -> (Vec<u8>, bool) { e.iter().filter(|(id, _, _)| *id == sid).fold((Vec::new(), false), |(mut o, f), (_, d, df)| { o.extend_from_slice(d); (o, f || *df) }) }
    pub fn uni_stream(&self, sid: u64) -> (Vec<u8>, bool) { Self::collect_stream(&self.uni, sid) }
    pub fn bidi_stream(&self, sid: u64) -> (Vec<u8>, bool) { Self::collect_stream(&self.bidi, sid) }
    pub fn bidi_write_order(&self) -> Vec<u64> { self.bidi.iter().map(|(id, _, _)| *id).collect() }
    fn push_budgeted(budget: &mut Option<usize>, dest: &mut Vec<(u64, Vec<u8>, bool)>, sid: u64, data: &[u8], fin: bool) -> usize { let lim = budget.unwrap_or(usize::MAX); if lim == 0 { return 0; } let n = data.len().min(lim); if let Some(b) = budget.as_mut() { *b -= n; } let df = fin && n == data.len(); if n > 0 || df { dest.push((sid, data[..n].to_vec(), df)); } n }
    fn push_fin(budget: Option<usize>, dest: &mut Vec<(u64, Vec<u8>, bool)>, sid: u64) -> bool { if budget == Some(0) { return false; } dest.push((sid, Vec::new(), true)); true }
}
impl QuicTransport for FinMockTransport {
    type Error = ();
    fn send_uni_stream(&mut self, sid: u64, d: &[u8]) -> Result<usize, ()> { self.send_uni_stream_fin(sid, d, false) }
    fn send_uni_stream_fin(&mut self, sid: u64, d: &[u8], fin: bool) -> Result<usize, ()> { Ok(Self::push_budgeted(&mut self.write_budget, &mut self.uni, sid, d, fin)) }
    fn send_uni_fin(&mut self, sid: u64) -> Result<bool, ()> { Ok(Self::push_fin(self.write_budget, &mut self.uni, sid)) }
    fn send_bidi_stream(&mut self, sid: u64, d: &[u8], fin: bool) -> Result<usize, ()> { Ok(Self::push_budgeted(&mut self.write_budget, &mut self.bidi, sid, d, fin)) }
    fn send_bidi_fin(&mut self, sid: u64) -> Result<bool, ()> { Ok(Self::push_fin(self.write_budget, &mut self.bidi, sid)) }
    fn close_connection(&mut self, _: H3ErrorCode, _: &[u8]) -> Result<(), ()> { Ok(()) }
}
pub fn setup_driver_pair(cfg: H3Config) -> (H3TransportDriver, FinMockTransport, H3TransportDriver, FinMockTransport) {
    let (mut cdrv, mut sdrv, mut ctr, mut str_tr) = (H3TransportDriver::new(H3Connection::new_client_established(cfg)), H3TransportDriver::new(H3Connection::new_established(cfg)), FinMockTransport::default(), FinMockTransport::default());
    cdrv.open_local_control_stream(&mut ctr, 2).unwrap(); sdrv.open_local_control_stream(&mut str_tr, 3).unwrap();
    sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 2, data: &ctr.uni_stream(2).0, fin: false }, |_, _| {}).unwrap();
    cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 3, data: &str_tr.uni_stream(3).0, fin: false }, |_, _| {}).unwrap();
    (cdrv, ctr, sdrv, str_tr)
}
}
