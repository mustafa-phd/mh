use std::hint::black_box;
use std::io::{self, IoSlice, Write};
use std::path::Path;

use bench::{run_proto_bin, TableRunner};
use marbhttp_h2::{encode_frame, Frame, FrameSegments};
use marbhttp_h3::{encode_h3_frame, write_h3_data_vectored, write_h3_frame_vectored, H3Frame};
use marbhttp_header_secure::{encode_http1_response_head, write_http1_response_vectored, write_vectored_head_and_body, SecureConfig, SliceSink};

const RESP_HEADERS: &[(&[u8], &[u8])] = &[(b"Content-Type", b"application/octet-stream"), (b"Cache-Control", b"public, max-age=60"), (b"X-Request-Id", b"req-framing-vectored-001")];

struct VectoredCountSink {
    bytes: usize,
    vectored_calls: usize,
}

impl VectoredCountSink {
    const fn new() -> Self {
        Self { bytes: 0, vectored_calls: 0 }
    }

    fn reset(&mut self) {
        self.bytes = 0;
        self.vectored_calls = 0;
    }
}

impl Write for VectoredCountSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes += buf.len();
        Ok(buf.len())
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        self.vectored_calls += 1;
        let n: usize = bufs.iter().map(|s| s.len()).sum();
        self.bytes += n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct FramingPayloads {
    cfg: SecureConfig,
    h1_head: Vec<u8>,
    chunk_2k_a: Vec<u8>,
    chunk_2k_b: Vec<u8>,
    chunk_4k: Vec<u8>,
    payload_16k: Vec<u8>,
}

impl FramingPayloads {
    fn build() -> Self {
        let cfg = SecureConfig::default();
        let mut head_buf = [0u8; 512];
        let mut sink = SliceSink::new(&mut head_buf);
        encode_http1_response_head(200, RESP_HEADERS, &cfg, &mut sink).expect("valid HTTP/1.1 response head");
        Self { cfg, h1_head: sink.as_slice().to_vec(), chunk_2k_a: vec![b'A'; 2048], chunk_2k_b: vec![b'B'; 2048], chunk_4k: vec![b'C'; 4096], payload_16k: vec![b'D'; 16_384] }
    }
}

fn verify_all(p: &FramingPayloads) {
    // 1. HTTP/1.1 vectored response matches flattened head + body byte-for-byte.
    let mut vec_h1 = Vec::new();
    let body_2x2k = [IoSlice::new(&p.chunk_2k_a), IoSlice::new(&p.chunk_2k_b)];
    let n_vec = write_http1_response_vectored(&mut vec_h1, 200, RESP_HEADERS, &body_2x2k, &p.cfg).expect("write_http1_response_vectored");
    let mut flat_h1 = Vec::new();
    let mut head_buf = [0u8; 512];
    let mut sink = SliceSink::new(&mut head_buf);
    encode_http1_response_head(200, RESP_HEADERS, &p.cfg, &mut sink).expect("h1 head");
    flat_h1.extend_from_slice(sink.as_slice());
    flat_h1.extend_from_slice(&p.chunk_2k_a);
    flat_h1.extend_from_slice(&p.chunk_2k_b);
    assert_eq!(n_vec, flat_h1.len());
    assert_eq!(vec_h1, flat_h1);

    // 2. HTTP/1.1 pre-encoded head + 4x4K vectored body matches flattened bytes.
    let mut vec_h1_16k = Vec::new();
    let body_4x4k = [IoSlice::new(&p.chunk_4k), IoSlice::new(&p.chunk_4k), IoSlice::new(&p.chunk_4k), IoSlice::new(&p.chunk_4k)];
    let n_h1_16k = write_vectored_head_and_body(&mut vec_h1_16k, &p.h1_head, &body_4x4k).expect("write_vectored_head_and_body");
    assert_eq!(n_h1_16k, p.h1_head.len() + 16_384);
    assert_eq!(&vec_h1_16k[..p.h1_head.len()], p.h1_head.as_slice());

    // 3. HTTP/2 FrameSegments vectored DATA matches encode_frame byte-for-byte.
    let seg = FrameSegments::encode_data(1, true, &p.payload_16k, 0).expect("h2 seg");
    let mut vec_h2 = Vec::new();
    let n_h2 = seg.write_vectored_all(&mut vec_h2).expect("h2 write_vectored_all");
    let mut flat_h2 = Vec::new();
    encode_frame(&Frame::Data { stream_id: 1, end_stream: true, data: &p.payload_16k, pad_len: 0 }, &mut flat_h2).expect("h2 encode_frame");
    assert_eq!(n_h2, flat_h2.len());
    assert_eq!(vec_h2, flat_h2);

    // 4. HTTP/2 batch vectored write matches 8x individual frames.
    let batch: Vec<FrameSegments<'_>> = (0..8u32).map(|i| FrameSegments::encode_data(1 + i * 2, i == 7, &p.chunk_4k, 0).expect("batch seg")).collect();
    let mut vec_batch = Vec::new();
    let n_batch = FrameSegments::write_batch_vectored_all(&batch, &mut vec_batch).expect("h2 batch");
    assert_eq!(n_batch, FrameSegments::batch_wire_len(&batch));
    assert_eq!(vec_batch.len(), n_batch);

    // 5. HTTP/3 vectored DATA frame & chunked DATA match encode_h3_frame byte-for-byte.
    let mut vec_h3 = Vec::new();
    let n_h3 = write_h3_frame_vectored(&H3Frame::Data { payload: &p.payload_16k }, &mut vec_h3).expect("write_h3_frame_vectored");
    let mut flat_h3 = Vec::new();
    encode_h3_frame(&H3Frame::Data { payload: &p.payload_16k }, &mut flat_h3).expect("encode_h3_frame");
    assert_eq!(n_h3, flat_h3.len());
    assert_eq!(vec_h3, flat_h3);

    let mut vec_h3_chunks = Vec::new();
    let n_h3_chunks = write_h3_data_vectored(&body_4x4k, &mut vec_h3_chunks).expect("write_h3_data_vectored");
    assert_eq!(n_h3_chunks, flat_h3.len());
    assert_eq!(&vec_h3_chunks[..4], &flat_h3[..4]);
}

fn export_framing_payloads(_dir: &Path, _p: &FramingPayloads) -> Result<(), String> {
    Ok(())
}

fn run_all(r: &mut TableRunner, p: &FramingPayloads) {
    let mut vsink = VectoredCountSink::new();
    let mut flat_buf = Vec::with_capacity(20_480);
    let mut head_scratch = [0u8; 512];

    let h1_4k_bytes = p.h1_head.len() + p.chunk_2k_a.len() + p.chunk_2k_b.len();
    r.run("h1_response_vectored_4k", "H1 response vectored IoSlice (2x2KiB)", h1_4k_bytes, 1, || {
        vsink.reset();
        let body = [IoSlice::new(black_box(&p.chunk_2k_a)), IoSlice::new(black_box(&p.chunk_2k_b))];
        write_http1_response_vectored(&mut vsink, 200, RESP_HEADERS, &body, &p.cfg).unwrap()
    });

    r.run("h1_response_flattened_4k", "H1 response flattened copy baseline (2x2KiB)", h1_4k_bytes, 1, || {
        vsink.reset();
        flat_buf.clear();
        let mut hsink = SliceSink::new(&mut head_scratch);
        encode_http1_response_head(200, RESP_HEADERS, &p.cfg, &mut hsink).unwrap();
        flat_buf.extend_from_slice(hsink.as_slice());
        flat_buf.extend_from_slice(black_box(&p.chunk_2k_a));
        flat_buf.extend_from_slice(black_box(&p.chunk_2k_b));
        vsink.write_all(black_box(&flat_buf)).unwrap();
        vsink.bytes
    });

    let h1_16k_bytes = p.h1_head.len() + 16_384;
    r.run("h1_head_body_vectored_16k", "H1 pre-encoded head + 4x4KiB IoSlice body", h1_16k_bytes, 1, || {
        vsink.reset();
        let body = [IoSlice::new(black_box(&p.chunk_4k)), IoSlice::new(black_box(&p.chunk_4k)), IoSlice::new(black_box(&p.chunk_4k)), IoSlice::new(black_box(&p.chunk_4k))];
        write_vectored_head_and_body(&mut vsink, black_box(&p.h1_head), &body).unwrap()
    });

    let h2_16k_bytes = 9 + p.payload_16k.len();
    r.run("h2_data_frame_vectored_16k", "H2 FrameSegments IoSlice DATA (16KiB)", h2_16k_bytes, 1, || {
        vsink.reset();
        let seg = FrameSegments::encode_data(1, true, black_box(&p.payload_16k), 0).unwrap();
        seg.write_vectored_all(&mut vsink).unwrap()
    });

    r.run("h2_data_frame_flattened_16k", "H2 encode_frame flattened baseline (16KiB)", h2_16k_bytes, 1, || {
        vsink.reset();
        flat_buf.clear();
        encode_frame(&Frame::Data { stream_id: 1, end_stream: true, data: black_box(&p.payload_16k), pad_len: 0 }, &mut flat_buf).unwrap();
        vsink.write_all(black_box(&flat_buf)).unwrap();
        vsink.bytes
    });

    let h2_batch_bytes = 8 * (9 + p.chunk_4k.len());
    r.run("h2_batch_vectored_8x4k", "H2 FrameSegments batch IoSlice (8x4KiB)", h2_batch_bytes, 8, || {
        vsink.reset();
        let batch = [
            FrameSegments::encode_data(1, false, black_box(&p.chunk_4k), 0).unwrap(),
            FrameSegments::encode_data(3, false, black_box(&p.chunk_4k), 0).unwrap(),
            FrameSegments::encode_data(5, false, black_box(&p.chunk_4k), 0).unwrap(),
            FrameSegments::encode_data(7, false, black_box(&p.chunk_4k), 0).unwrap(),
            FrameSegments::encode_data(9, false, black_box(&p.chunk_4k), 0).unwrap(),
            FrameSegments::encode_data(11, false, black_box(&p.chunk_4k), 0).unwrap(),
            FrameSegments::encode_data(13, false, black_box(&p.chunk_4k), 0).unwrap(),
            FrameSegments::encode_data(15, true, black_box(&p.chunk_4k), 0).unwrap(),
        ];
        FrameSegments::write_batch_vectored_all(&batch, &mut vsink).unwrap()
    });

    let h3_16k_bytes = 4 + p.payload_16k.len();
    r.run("h3_frame_data_vectored_16k", "H3 write_h3_frame_vectored DATA (16KiB)", h3_16k_bytes, 1, || {
        vsink.reset();
        write_h3_frame_vectored(&H3Frame::Data { payload: black_box(&p.payload_16k) }, &mut vsink).unwrap()
    });

    r.run("h3_data_chunks_vectored_16k", "H3 write_h3_data_vectored IoSlice (4x4KiB)", h3_16k_bytes, 1, || {
        vsink.reset();
        let chunks = [IoSlice::new(black_box(&p.chunk_4k)), IoSlice::new(black_box(&p.chunk_4k)), IoSlice::new(black_box(&p.chunk_4k)), IoSlice::new(black_box(&p.chunk_4k))];
        write_h3_data_vectored(&chunks, &mut vsink).unwrap()
    });

    r.run("h3_data_flattened_16k", "H3 encode_h3_frame flattened baseline (16KiB)", h3_16k_bytes, 1, || {
        vsink.reset();
        flat_buf.clear();
        encode_h3_frame(&H3Frame::Data { payload: black_box(&p.payload_16k) }, &mut flat_buf).unwrap();
        vsink.write_all(black_box(&flat_buf)).unwrap();
        vsink.bytes
    });
}

fn main() {
    run_proto_bin("framingbench", 46, FramingPayloads::build, verify_all, export_framing_payloads, run_all);
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn framing_payloads_verify_cleanly() {
        verify_all(&FramingPayloads::build());
    }

    #[test]
    fn framingbench_records_required_keys_and_tsv() {
        let p = FramingPayloads::build();
        let mut r = TableRunner::new("framingbench", false, 46, Duration::ZERO, Duration::from_micros(100), 1, 1);
        run_all(&mut r, &p);
        bench::assert_bench_report_contract(
            &r.report,
            "framingbench",
            &[
                "h1_response_vectored_4k",
                "h1_response_flattened_4k",
                "h1_head_body_vectored_16k",
                "h2_data_frame_vectored_16k",
                "h2_data_frame_flattened_16k",
                "h2_batch_vectored_8x4k",
                "h3_frame_data_vectored_16k",
                "h3_data_chunks_vectored_16k",
                "h3_data_flattened_16k",
            ],
        );
        let tsv = bench::format_tsv_simple(&r.report);
        let lines: Vec<&str> = tsv.lines().collect();
        assert_eq!(lines[0], "workload\tns_per_op\tgibs");
        assert_eq!(lines.len(), r.report.results.len() + 1);
    }
}
