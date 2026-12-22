#![no_main]
use libfuzzer_sys::fuzz_target;
use marbhttp_body::{decode_chunked_with_trailers, BodyConfig};
use marbhttp_body_secure::{
    decode_secure_chunked_in_place, decode_secure_chunked_with_trailers, decode_secure_cl,
    InPlaceStep, SecureBodyConfig, SecureBodyDecoder, SecureBodyError, SecureChunkedDecoder,
    SecureClDecoder, SecureCloseDelimitedDecoder, SecureFraming, SecureInPlaceChunkedDecoder, Step,
};

fn run_pull_secure_chunked(
    data: &[u8],
    cfg: SecureBodyConfig,
    step_cap: usize,
) -> Result<(Vec<u8>, Vec<u8>, usize), SecureBodyError> {
    let mut dec = SecureChunkedDecoder::new(cfg);
    let mut pos = 0usize;
    let mut available = step_cap.min(data.len());
    let mut body = Vec::new();
    loop {
        match dec.step(&data[pos..available])? {
            Step::Data { data: chunk, consumed } => {
                body.extend_from_slice(chunk);
                pos += consumed;
            }
            Step::End { trailers, consumed } => {
                let trailers = trailers.to_vec();
                pos += consumed;
                dec.finish_eof()?;
                return Ok((body, trailers, pos));
            }
            Step::Incomplete { consumed } => {
                pos += consumed;
                if available < data.len() {
                    available = (available + step_cap).min(data.len());
                } else if consumed == 0 || pos >= data.len() {
                    return Err(SecureBodyError::Incomplete);
                }
            }
        }
    }
}

fn run_unified_secure_chunked(
    data: &[u8],
    cfg: SecureBodyConfig,
) -> Result<(Vec<u8>, Vec<u8>, usize), SecureBodyError> {
    let mut dec = SecureBodyDecoder::new(SecureFraming::Chunked, cfg)?;
    let mut pos = 0usize;
    let mut body = Vec::new();
    loop {
        match dec.step(&data[pos..])? {
            Step::Data { data: chunk, consumed } => {
                body.extend_from_slice(chunk);
                pos += consumed;
            }
            Step::End { trailers, consumed } => {
                let trailers = trailers.to_vec();
                pos += consumed;
                dec.finish_eof()?;
                return Ok((body, trailers, pos));
            }
            Step::Incomplete { .. } => return Err(SecureBodyError::Incomplete),
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let scfg = SecureBodyConfig::default();

    // 1. Secure chunked: eager vs pull (full & trickle) vs in-place (one-shot & step) vs unified
    let mut eager_body = Vec::new();
    let eager = decode_secure_chunked_with_trailers(data, &scfg, |s| eager_body.extend_from_slice(s))
        .map(|d| (eager_body, d.trailers.to_vec(), d.consumed));
    let pull_full = run_pull_secure_chunked(data, scfg, data.len().max(1));
    let pull_trickle = run_pull_secure_chunked(data, scfg, 7);
    let unified = run_unified_secure_chunked(data, scfg);

    let mut ip_buf = data.to_vec();
    let in_place = decode_secure_chunked_in_place(&mut ip_buf, &scfg).map(|d| {
        (
            d.body(&ip_buf).to_vec(),
            d.trailers(&ip_buf).to_vec(),
            d.consumed,
        )
    });

    let mut ip_step_buf = data.to_vec();
    let mut ip_dec = SecureInPlaceChunkedDecoder::new(scfg);
    let in_place_step = match ip_dec.step(&mut ip_step_buf) {
        Ok(InPlaceStep::End {
            written,
            consumed,
            trailers_start,
            trailers_end,
        }) => Ok((
            ip_step_buf[..written].to_vec(),
            ip_step_buf[trailers_start..trailers_end].to_vec(),
            consumed,
        )),
        Ok(InPlaceStep::Incomplete { .. }) => Err(SecureBodyError::Incomplete),
        Err(e) => Err(e),
    };

    assert_eq!(eager, pull_full);
    assert_eq!(eager, pull_trickle);
    assert_eq!(eager, unified);
    assert_eq!(eager, in_place);
    assert_eq!(eager, in_place_step);

    // Monotonicity: if secure chunked accepts, marbhttp-body must accept with identical output
    if let Ok((sec_body, sec_trailers, sec_consumed)) = eager {
        let mut norm_body = Vec::new();
        let norm = decode_chunked_with_trailers(data, &BodyConfig::default(), |s| {
            norm_body.extend_from_slice(s);
        })
        .expect("marbhttp-body-secure accepted what marbhttp-body rejected");
        assert_eq!(norm_body, sec_body);
        assert_eq!(norm.trailers, sec_trailers.as_slice());
        assert_eq!(norm.consumed, sec_consumed);
    }

    // 2. Secure CL eager vs pull vs unified
    let cl_len = data.len() as u64;
    let cl_eager = decode_secure_cl(data, cl_len, &scfg).expect("exact CL decode");
    let mut cl_pull = SecureClDecoder::new(cl_len, scfg).expect("SecureClDecoder::new");
    let mut cl_out = Vec::new();
    let mut pos = 0usize;
    loop {
        match cl_pull.step(&data[pos..]).expect("CL pull step") {
            Step::Data { data: chunk, consumed } => {
                cl_out.extend_from_slice(chunk);
                pos += consumed;
            }
            Step::End { consumed, .. } => {
                pos += consumed;
                break;
            }
            Step::Incomplete { .. } => panic!("unexpected Incomplete on exact CL"),
        }
    }
    assert_eq!(cl_out.as_slice(), cl_eager);
    assert_eq!(pos, data.len());

    // 3. Secure close-delimited + unified SecureBodyDecoder reset path
    let mut cd = SecureCloseDelimitedDecoder::new(scfg);
    let _ = cd.step(data);
    let _ = cd.finish_eof();

    if let Ok(mut unified_dec) = SecureBodyDecoder::new(SecureFraming::ContentLength(cl_len), scfg) {
        let _ = unified_dec.step(data);
        let _ = unified_dec.reset(SecureFraming::CloseDelimited);
        let _ = unified_dec.step(data);
        let _ = unified_dec.finish_eof();
    }
});
