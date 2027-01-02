extern crate alloc;

mod common;
#[path = "common/qpack_pair.rs"]
mod qpack_pair;
#[cfg(feature = "tokio-quiche")]
#[path = "common/quiche_loopback.rs"]
mod quiche_loopback;
#[cfg(feature = "quinn")]
#[path = "common/quinn_loopback.rs"]
mod quinn_loopback;
#[cfg(feature = "quinn-proto")]
#[path = "common/quinn_proto_loopback.rs"]
mod quinn_proto_loopback;
#[cfg(any(feature = "tokio-quiche", feature = "quinn"))]
#[path = "common/test_cert.rs"]
mod test_cert;
#[path = "common/wt.rs"]
mod wt;

#[path = "cases/conformance_and_parity.rs"]
mod conformance_and_parity;
#[path = "cases/conn.rs"]
mod conn;
#[path = "cases/ext_uni_qlog_stats.rs"]
mod ext_uni_qlog_stats;
#[path = "cases/masque.rs"]
mod masque;
#[path = "cases/p1_p2_insights.rs"]
mod p1_p2_insights;
#[path = "cases/perf_and_compaction.rs"]
mod perf_and_compaction;
#[path = "cases/push_wt_capsules.rs"]
mod push_wt_capsules;
#[path = "cases/qpack.rs"]
mod qpack;
#[cfg(feature = "quinn")]
#[path = "cases/quinn_async.rs"]
mod quinn_async;
#[path = "cases/transport.rs"]
mod transport;
#[path = "cases/wave122b.rs"]
mod wave122b;
#[path = "cases/wave124_h3.rs"]
mod wave124_h3;
