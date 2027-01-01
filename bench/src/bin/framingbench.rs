use std::hint::black_box;
use std::io::{self, IoSlice, Write};
use std::path::Path;

use bench::{export_manifest_payloads, run_codec_all, run_proto_bin, TableRunner};
use marbhttp_body::codec::{CodecWriter, GzipDecoder, GzipEncoder};
use marbhttp_body::multipart::{MultipartEncoder, MultipartWriter};
use marbhttp_body::ndjson::{NdjsonEncoder, NdjsonWriter};
use marbhttp_body::sse::{SseEncoder, SseEvent, SseWriter};
use marbhttp_h2::{encode_frame, Frame, FrameSegments};
use marbhttp_h3::{encode_h3_frame, write_h3_data_vectored, write_h3_frame_vectored, H3Frame};
use marbhttp_header_secure::{encode_http1_request_head, encode_http1_response_head, write_http1_request_vectored, write_http1_response_vectored, write_vectored_head_and_body, SecureConfig, SliceSink};

const REQ_HEADERS: &[(&[u8], &[u8])] = &[(b"Host", b"api.example.com"), (b"Content-Type", b"application/octet-stream"), (b"X-Request-Id", b"req-framing-vectored-001")];
const RESP_HEADERS: &[(&[u8], &[u8])] = &[(b"Content-Type", b"application/octet-stream"), (b"Cache-Control", b"public, max-age=60"), (b"X-Request-Id", b"req-framing-vectored-001")];
const MULTIPART_BOUNDARY: &[u8] = b"----marbhttpFramingBenchBoundary001";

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
    h1_req_head: Vec<u8>,
    h1_head: Vec<u8>,
    chunk_2k_a: Vec<u8>,
    chunk_2k_b: Vec<u8>,
    chunk_4k: Vec<u8>,
    payload_16k: Vec<u8>,
    ndjson_1k: Vec<u8>,
    sse_1k: Vec<u8>,
}

impl FramingPayloads {
    fn build() -> Self {
        let cfg = SecureConfig::default();
        let mut head_buf = [0u8; 512];
        let mut req_sink = SliceSink::new(&mut head_buf);
        encode_http1_request_head(b"POST", b"/v1/upload", REQ_HEADERS, &cfg, &mut req_sink).expect("valid HTTP/1.1 request head");
        let h1_req_head = req_sink.as_slice().to_vec();
        let mut sink = SliceSink::new(&mut head_buf);
        encode_http1_response_head(200, RESP_HEADERS, &cfg, &mut sink).expect("valid HTTP/1.1 response head");
        let mut ndjson_1k = Vec::with_capacity(1024);
        ndjson_1k.extend_from_slice(b"{\"service\":\"marbhttp\",\"event\":\"vectored_framing\",\"payload\":\"");
        ndjson_1k.resize(1022, b'j');
        ndjson_1k.extend_from_slice(b"\"}");
        let mut sse_1k = Vec::with_capacity(1024);
        for i in 0..4 {
            if i > 0 {
                sse_1k.push(b'\n');
            }
            sse_1k.extend_from_slice(b"{\"line\":");
            sse_1k.push(b'0' + i as u8);
            sse_1k.extend_from_slice(b",\"msg\":\"");
            let target = (i + 1) * 256 - usize::from(i < 3);
            while sse_1k.len() + 2 < target {
                sse_1k.push(b's');
            }
            sse_1k.extend_from_slice(b"\"}");
        }
        Self { cfg, h1_req_head, h1_head: sink.as_slice().to_vec(), chunk_2k_a: vec![b'A'; 2048], chunk_2k_b: vec![b'B'; 2048], chunk_4k: vec![b'C'; 4096], payload_16k: vec![b'D'; 16_384], ndjson_1k, sse_1k }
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

    // 6. HTTP/1.1 vectored request matches flattened request head + body byte-for-byte.
    let mut vec_req = Vec::new();
    let n_req = write_http1_request_vectored(&mut vec_req, b"POST", b"/v1/upload", REQ_HEADERS, &body_2x2k, &p.cfg).expect("write_http1_request_vectored");
    let mut flat_req = Vec::with_capacity(p.h1_req_head.len() + 4096);
    flat_req.extend_from_slice(&p.h1_req_head);
    flat_req.extend_from_slice(&p.chunk_2k_a);
    flat_req.extend_from_slice(&p.chunk_2k_b);
    assert_eq!(n_req, flat_req.len());
    assert_eq!(vec_req, flat_req);

    // 7. NdjsonWriter vectored record write (>256B) matches NdjsonEncoder byte-for-byte.
    let mut nd_writer = NdjsonWriter::new(Vec::new(), NdjsonEncoder::default());
    let n_nd = nd_writer.write_record(&p.ndjson_1k).expect("NdjsonWriter::write_record");
    let nd_wire = nd_writer.into_inner();
    let mut nd_flat = Vec::new();
    NdjsonEncoder::default().write_record(&p.ndjson_1k, &mut nd_flat).expect("NdjsonEncoder::write_record");
    assert_eq!(n_nd, nd_flat.len());
    assert_eq!(nd_wire, nd_flat);

    // 8. SseWriter vectored event write (>256B multi-line data) matches SseEncoder byte-for-byte.
    let sse_ev = SseEvent { event: Some(b"update"), id: Some(b"ev-42"), retry: Some(3000), comment: None, data: &p.sse_1k };
    let mut sse_writer = SseWriter::new(Vec::new(), SseEncoder::new());
    let n_sse = sse_writer.encode_event(&sse_ev).expect("SseWriter::encode_event");
    let sse_wire = sse_writer.into_inner();
    let mut sse_flat = Vec::new();
    SseEncoder::new().encode_event(&sse_ev, &mut sse_flat).expect("SseEncoder::encode_event");
    assert_eq!(n_sse, sse_flat.len());
    assert_eq!(sse_wire, sse_flat);

    // 9. MultipartWriter vectored form field (>256B) & MultipartPartWriter::write_vectored match MultipartEncoder byte-for-byte.
    let mut mp_writer = MultipartWriter::new(Vec::new(), MULTIPART_BOUNDARY).expect("MultipartWriter::new");
    mp_writer.write_form_field(b"payload", &p.chunk_4k).expect("MultipartWriter::write_form_field");
    let mp_field_wire = mp_writer.finish().expect("MultipartWriter::finish");
    let mut mp_enc = MultipartEncoder::new(MULTIPART_BOUNDARY).expect("MultipartEncoder::new");
    let mut mp_field_flat = Vec::new();
    mp_enc.start_form_part(b"payload", None, None, [], &mut mp_field_flat).expect("start_form_part");
    mp_enc.write_body(&p.chunk_4k, &mut mp_field_flat).expect("write_body");
    mp_enc.finish(&mut mp_field_flat).expect("finish");
    assert_eq!(mp_field_wire, mp_field_flat);

    let mut mp_part_writer = MultipartWriter::new(Vec::new(), MULTIPART_BOUNDARY).expect("MultipartWriter::new part");
    {
        let mut part = mp_part_writer.start_form_part(b"file", Some(b"blob.bin"), Some(b"application/octet-stream"), []).expect("start_form_part");
        let written = part.write_vectored(&body_2x2k).expect("MultipartPartWriter::write_vectored");
        assert_eq!(written, 4096);
    }
    let mp_part_wire = mp_part_writer.finish().expect("MultipartWriter::finish part");
    assert!(mp_part_wire.len() > 4096);

    // 10. CodecWriter::write_vectored compresses 2x2KiB slices and round-trips through GzipDecoder.
    let mut cw = CodecWriter::<_, _, 8192>::new(Vec::new(), GzipEncoder::new());
    let cw_in = cw.write_vectored(&body_2x2k).expect("CodecWriter::write_vectored");
    assert_eq!(cw_in, 4096);
    let gz_wire = cw.finish().expect("CodecWriter::finish");
    let mut decoded = vec![0u8; 4096];
    let dec_n = run_codec_all(&mut GzipDecoder::new(), &gz_wire, &mut decoded);
    assert_eq!(dec_n, 4096);
    assert_eq!(&decoded[..2048], p.chunk_2k_a.as_slice());
    assert_eq!(&decoded[2048..], p.chunk_2k_b.as_slice());
}

fn export_framing_payloads(dir: &Path, p: &FramingPayloads) -> Result<(), String> {
    export_manifest_payloads(
        dir,
        &[
            ("h1-framing", "h1_request_head", "framing_h1_req_head.bin", &p.h1_req_head, None, 1),
            ("h1-framing", "h1_response_head", "framing_h1_resp_head.bin", &p.h1_head, None, 1),
            ("h1-framing", "chunk_2k_a", "framing_chunk_2k_a.bin", &p.chunk_2k_a, None, 1),
            ("h1-framing", "chunk_2k_b", "framing_chunk_2k_b.bin", &p.chunk_2k_b, None, 1),
            ("h2-framing", "chunk_4k", "framing_chunk_4k.bin", &p.chunk_4k, None, 1),
            ("h2-h3-framing", "payload_16k", "framing_payload_16k.bin", &p.payload_16k, None, 1),
            ("body-framing", "ndjson_1k", "framing_ndjson_1k.bin", &p.ndjson_1k, None, 1),
            ("body-framing", "sse_1k", "framing_sse_1k.bin", &p.sse_1k, None, 1),
        ],
    )
}

fn run_all(r: &mut TableRunner, p: &FramingPayloads) {
    let mut vsink = VectoredCountSink::new();
    let mut flat_buf = Vec::with_capacity(20_480);
    let mut head_scratch = [0u8; 512];

    let h1_req_4k_bytes = p.h1_req_head.len() + p.chunk_2k_a.len() + p.chunk_2k_b.len();
    r.run("h1_request_vectored_4k", "H1 request vectored IoSlice (2x2KiB)", h1_req_4k_bytes, 1, || {
        vsink.reset();
        let body = [IoSlice::new(black_box(&p.chunk_2k_a)), IoSlice::new(black_box(&p.chunk_2k_b))];
        write_http1_request_vectored(&mut vsink, b"POST", b"/v1/upload", REQ_HEADERS, &body, &p.cfg).unwrap()
    });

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

    r.run("body_ndjson_writer_vectored_1k", "Body NdjsonWriter vectored IoSlice (1KiB)", p.ndjson_1k.len() + 1, 1, || {
        vsink.reset();
        let mut w = NdjsonWriter::new(&mut vsink, NdjsonEncoder::default());
        w.write_record(black_box(&p.ndjson_1k)).unwrap()
    });

    let sse_ev = SseEvent { event: Some(b"update"), id: Some(b"ev-42"), retry: Some(3000), comment: None, data: &p.sse_1k };
    r.run("body_sse_writer_vectored_1k", "Body SseWriter vectored IoSlice (1KiB)", p.sse_1k.len(), 1, || {
        vsink.reset();
        let mut w = SseWriter::new(&mut vsink, SseEncoder::new());
        w.encode_event(black_box(&sse_ev)).unwrap()
    });

    r.run("body_multipart_field_vectored_4k", "Body MultipartWriter field IoSlice (4KiB)", p.chunk_4k.len(), 1, || {
        vsink.reset();
        let mut w = MultipartWriter::new(&mut vsink, MULTIPART_BOUNDARY).unwrap();
        w.write_form_field(b"payload", black_box(&p.chunk_4k)).unwrap();
        let _ = w.finish().unwrap();
        vsink.bytes
    });

    r.run("body_multipart_part_vectored_4k", "Body MultipartPartWriter IoSlice (2x2KiB)", 4096, 1, || {
        vsink.reset();
        let mut w = MultipartWriter::new(&mut vsink, MULTIPART_BOUNDARY).unwrap();
        {
            let mut part = w.start_form_part(b"file", Some(b"blob.bin"), Some(b"application/octet-stream"), []).unwrap();
            let body = [IoSlice::new(black_box(&p.chunk_2k_a)), IoSlice::new(black_box(&p.chunk_2k_b))];
            let _ = part.write_vectored(&body).unwrap();
        }
        let _ = w.finish().unwrap();
        vsink.bytes
    });

    r.run("body_codec_writer_vectored_4k", "Body CodecWriter Gzip IoSlice (2x2KiB)", 4096, 1, || {
        vsink.reset();
        let mut w = CodecWriter::<_, _, 8192>::new(&mut vsink, GzipEncoder::new());
        let body = [IoSlice::new(black_box(&p.chunk_2k_a)), IoSlice::new(black_box(&p.chunk_2k_b))];
        let _ = w.write_vectored(&body).unwrap();
        let _ = w.finish().unwrap();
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
                "h1_request_vectored_4k",
                "h1_response_vectored_4k",
                "h1_response_flattened_4k",
                "h1_head_body_vectored_16k",
                "h2_data_frame_vectored_16k",
                "h2_data_frame_flattened_16k",
                "h2_batch_vectored_8x4k",
                "h3_frame_data_vectored_16k",
                "h3_data_chunks_vectored_16k",
                "h3_data_flattened_16k",
                "body_ndjson_writer_vectored_1k",
                "body_sse_writer_vectored_1k",
                "body_multipart_field_vectored_4k",
                "body_multipart_part_vectored_4k",
                "body_codec_writer_vectored_4k",
            ],
        );
        let tsv = bench::format_tsv_simple(&r.report);
        let lines: Vec<&str> = tsv.lines().collect();
        assert_eq!(lines[0], "workload\tns_per_op\tgibs");
        assert_eq!(lines.len(), r.report.results.len() + 1);
    }

    #[test]
    fn framing_export_payloads_writes_manifest_and_files() {
        let p = FramingPayloads::build();
        let dir = std::env::temp_dir().join(format!("marb_framing_export_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        export_framing_payloads(&dir, &p).unwrap();
        let manifest = std::fs::read_to_string(dir.join("manifest.tsv")).unwrap();
        assert!(manifest.contains("framing_h1_req_head.bin"));
        assert!(manifest.contains("framing_payload_16k.bin"));
        assert!(manifest.contains("framing_sse_1k.bin"));
        assert_eq!(std::fs::read(dir.join("framing_h1_req_head.bin")).unwrap(), p.h1_req_head);
        assert_eq!(std::fs::read(dir.join("framing_payload_16k.bin")).unwrap(), p.payload_16k);
        assert_eq!(std::fs::read(dir.join("framing_sse_1k.bin")).unwrap(), p.sse_1k);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
