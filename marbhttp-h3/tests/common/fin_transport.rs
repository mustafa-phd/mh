use crate::common::MockTransport;
use marbhttp_h3::{H3Config, H3Connection, H3ErrorCode, H3TransportDriver, QuicTransport, TransportEvent};

marbhttp_header_secure::compact_items! {
#[derive(Default)] pub struct LegacyMockTransport { pub uni: Vec<(u64, Vec<u8>)>, pub bidi: Vec<(u64, Vec<u8>, bool)> }
impl QuicTransport for LegacyMockTransport {
    type Error = ();
    fn send_uni_stream(&mut self, sid: u64, d: &[u8]) -> Result<usize, ()> { self.uni.push((sid, d.to_vec())); Ok(d.len()) }
    fn send_bidi_stream(&mut self, sid: u64, d: &[u8], fin: bool) -> Result<usize, ()> { self.bidi.push((sid, d.to_vec(), fin)); Ok(d.len()) }
    fn close_connection(&mut self, _: H3ErrorCode, _: &[u8]) -> Result<(), ()> { Ok(()) }
}
fn collect_stream(e: &[(u64, Vec<u8>, bool)], sid: u64) -> (Vec<u8>, bool) { e.iter().filter(|(id, _, _)| *id == sid).fold((Vec::new(), false), |(mut o, f), (_, d, df)| { o.extend_from_slice(d); (o, f || *df) }) }
pub fn uni_stream(tr: &MockTransport, sid: u64) -> (Vec<u8>, bool) { collect_stream(&tr.uni_fin, sid) }
pub fn bidi_stream(tr: &MockTransport, sid: u64) -> (Vec<u8>, bool) { collect_stream(&tr.bidi, sid) }
pub fn bidi_write_order(tr: &MockTransport) -> Vec<u64> { tr.bidi.iter().map(|(id, _, _)| *id).collect() }
pub fn setup_driver_pair(cfg: H3Config) -> (H3TransportDriver, MockTransport, H3TransportDriver, MockTransport) {
    let (mut cdrv, mut sdrv, mut ctr, mut str_tr) = (H3TransportDriver::new(H3Connection::new_client_established(cfg)), H3TransportDriver::new(H3Connection::new_established(cfg)), MockTransport::default(), MockTransport::default());
    cdrv.open_local_control_stream(&mut ctr, 2).unwrap(); sdrv.open_local_control_stream(&mut str_tr, 3).unwrap();
    sdrv.process_event(&mut str_tr, TransportEvent::UniStreamData { stream_id: 2, data: &uni_stream(&ctr, 2).0, fin: false }, |_, _| {}).unwrap();
    cdrv.process_event(&mut ctr, TransportEvent::UniStreamData { stream_id: 3, data: &uni_stream(&str_tr, 3).0, fin: false }, |_, _| {}).unwrap();
    (cdrv, ctr, sdrv, str_tr)
}
}
