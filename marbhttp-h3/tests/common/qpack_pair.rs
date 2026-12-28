use crate::common::{cli_cfg, srv_cfg};
use marbhttp_h3::{H3Config, H3Connection, QpackDecoder, QpackEncoder, QpackScratch};

pub struct QpackPair {
    pub enc: QpackEncoder,
    pub dec: QpackDecoder,
    pub es: Vec<u8>,
    pub sc: QpackScratch,
}

impl QpackPair {
    pub fn new(cap: usize, huff: bool, max_blocked: u64) -> Self {
        Self { enc: QpackEncoder::new(cap, huff), dec: QpackDecoder::new(cap, max_blocked), es: Vec::new(), sc: QpackScratch::new() }
    }

    pub fn sync_es(&mut self) {
        if !self.es.is_empty() {
            self.dec.feed_encoder_stream(&self.es).unwrap();
            self.es.clear();
        }
    }

    pub fn rt(&mut self, hdrs: &[(&[u8], &[u8])], use_es: bool) -> (Vec<u8>, u64) {
        let mut wire = Vec::new();
        self.enc.encode_field_section(hdrs, &mut wire, use_es.then_some(&mut self.es));
        if use_es {
            self.sync_es();
        }
        let ric = self.dec.decode_field_section(&wire, &mut self.sc, 65_536).unwrap();
        (wire, ric)
    }

    pub fn rt_eq(&mut self, hdrs: &[(&[u8], &[u8])], use_es: bool) -> (Vec<u8>, u64) {
        let res = self.rt(hdrs, use_es);
        hdrs_eq(&self.sc, hdrs);
        res
    }
}

pub fn hdrs_eq(sc: &QpackScratch, exp: &[(&[u8], &[u8])]) {
    assert_eq!(sc.iter().collect::<Vec<_>>(), exp);
}

pub fn exchange_ctrl(cfg: H3Config) -> (H3Connection, H3Connection) {
    let (mut cli_c, mut srv_c, mut c_ctrl, mut s_ctrl) = (cli_cfg(cfg), srv_cfg(cfg), Vec::new(), Vec::new());
    cli_c.encode_local_control_stream(&mut c_ctrl).unwrap();
    srv_c.encode_local_control_stream(&mut s_ctrl).unwrap();
    let (_, nc) = srv_c.open_uni_stream(2, &c_ctrl).unwrap();
    srv_c.feed_control_frame(&c_ctrl[nc..]).unwrap();
    let (_, ns) = cli_c.open_uni_stream(3, &s_ctrl).unwrap();
    cli_c.feed_control_frame(&s_ctrl[ns..]).unwrap();
    (cli_c, srv_c)
}
