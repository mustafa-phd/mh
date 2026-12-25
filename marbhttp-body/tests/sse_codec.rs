use marbhttp_body::sse::{SseConfig, SseDecoder, SseEncoder, SseError, SseStep};
use marbhttp_body::SliceSink;
use marbhttp_header_secure::compact_items;

compact_items! {
    #[derive(Debug, PartialEq, Eq)] enum Ev { Data(Vec<u8>), Event(Vec<u8>), Id(Vec<u8>), Retry(u64), Comment(Vec<u8>), Dispatch }
    fn decode_sse_chunked(input: &[u8], chunk_size: usize, cfg: SseConfig) -> Result<Vec<Ev>, SseError> {
        let (mut dec, mut out, mut buf, mut pos) = (SseDecoder::new(cfg), Vec::new(), Vec::new(), 0usize);
        while pos < input.len() {
            let end = (pos + chunk_size).min(input.len()); buf.extend_from_slice(&input[pos..end]); pos = end;
            loop { match dec.step(&buf)? {
                SseStep::Data { data, consumed } => { out.push(Ev::Data(data.to_vec())); buf.drain(..consumed); }
                SseStep::EventType { event, consumed } => { out.push(Ev::Event(event.to_vec())); buf.drain(..consumed); }
                SseStep::Id { id, consumed } => { out.push(Ev::Id(id.to_vec())); buf.drain(..consumed); }
                SseStep::Retry { millis, consumed } => { out.push(Ev::Retry(millis)); buf.drain(..consumed); }
                SseStep::Comment { comment, consumed } => { out.push(Ev::Comment(comment.to_vec())); buf.drain(..consumed); }
                SseStep::Dispatch { consumed } => { out.push(Ev::Dispatch); buf.drain(..consumed); }
                SseStep::Incomplete { consumed } => { buf.drain(..consumed); break; }
            } }
        }
        dec.finish_eof()?; Ok(out)
    }

    #[test] fn sse_decoder_bom_line_endings_split_crlf_and_whatwg_rules() {
        let stream = b"\xEF\xBB\xBF: ping\r\nevent:  two-spaces\rdata: line1\r\ndata:line2\nunknown: ignored\r\nretry: not-a-number\nretry: 1500\r\nid: 42\r\n\r\ndata\n\n";
        let expected = vec![Ev::Comment(b" ping".to_vec()), Ev::Event(b" two-spaces".to_vec()), Ev::Data(b"line1".to_vec()), Ev::Data(b"line2".to_vec()), Ev::Retry(1500), Ev::Id(b"42".to_vec()), Ev::Dispatch, Ev::Data(b"".to_vec()), Ev::Dispatch];
        for chunk in [1usize, 2, 3, 7, 32, stream.len()] { assert_eq!(decode_sse_chunked(stream, chunk, SseConfig::new()).unwrap(), expected, "chunk={chunk}"); }
    }

    #[test] fn sse_decoder_rejects_nul_in_id_and_enforces_limits() {
        for (wire, chunk, cfg, err) in [
            (b"id: abc\x00def\n\n".as_slice(), 1, SseConfig::new(), SseError::InvalidField), (b"data: 1234567890\n", 4, SseConfig::new().with_max_line_bytes(8), SseError::LineTooLong),
            (b"data: a\ndata: b\ndata: c\n", 5, SseConfig::new().with_max_fields_per_event(2), SseError::TooManyFields), (b"data: 12345\ndata: 67890\n", 8, SseConfig::new().with_max_event_bytes(16), SseError::EventTooLarge),
            (b": 123456789\n", 4, SseConfig::new().with_max_comment_bytes(5), SseError::CommentTooLarge), (b"data: hello\n\n", 3, SseConfig::new().with_max_stream_bytes(8), SseError::StreamTooLarge),
        ] { assert_eq!(decode_sse_chunked(wire, chunk, cfg), Err(err)); }
    }

    #[test] fn sse_encoder_injection_safety_and_roundtrip() {
        let (mut raw, mut enc) = ([0u8; 256], SseEncoder::new()); let mut sink = SliceSink::new(&mut raw);
        for bad in [b"a\nb".as_slice(), b"a\rb", b"a\x00b"] { assert_eq!((enc.event(bad, &mut sink), enc.id(bad, &mut sink), enc.comment(bad, &mut sink)), (Err(SseError::InvalidField), Err(SseError::InvalidField), Err(SseError::InvalidField))); }
        assert_eq!((sink.as_slice().len(), enc.wire_written()), (0, 0));
        enc.keep_alive(&mut sink).unwrap(); enc.comment(b"hello", &mut sink).unwrap(); enc.event(b"token", &mut sink).unwrap(); enc.id(b"evt-1", &mut sink).unwrap();
        enc.retry(3000, &mut sink).unwrap(); enc.data(b"line1\r\nline2\nline3\rline4", &mut sink).unwrap(); enc.end_event(&mut sink).unwrap();
        assert_eq!(sink.as_slice(), b":\n: hello\nevent: token\nid: evt-1\nretry: 3000\ndata: line1\ndata: line2\ndata: line3\ndata: line4\n\n");
        assert_eq!(decode_sse_chunked(sink.as_slice(), 1, SseConfig::new()).unwrap(), vec![Ev::Comment(b"".to_vec()), Ev::Comment(b" hello".to_vec()), Ev::Event(b"token".to_vec()), Ev::Id(b"evt-1".to_vec()), Ev::Retry(3000), Ev::Data(b"line1".to_vec()), Ev::Data(b"line2".to_vec()), Ev::Data(b"line3".to_vec()), Ev::Data(b"line4".to_vec()), Ev::Dispatch]);
    }
}
