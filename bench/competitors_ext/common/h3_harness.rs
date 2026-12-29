use crate::timing;
use std::hint::black_box;

pub fn skip_dynamic_h3(p: &timing::ExtPayload, parser: &str, reason: &str) -> bool {
    if matches!(p.kind.as_str(), "h3" | "h3-encode") && p.init.is_some() {
        timing::print_tsv_skipped("h3", &p.name, parser, p.wire_bytes, reason);
        return true;
    }
    false
}

pub fn run_h3_varied_decode<F>(p: &timing::ExtPayload, parser: &str, dyn_skip_reason: &str, mut decode_one: F)
where
    F: FnMut(&[u8], usize) -> usize,
{
    let items = timing::unpack_varied_payloads(&p.raw);
    let wb = items.first().map_or(p.wire_bytes, |b| b.len());
    if p.init.is_some() {
        timing::print_tsv_skipped("h3", &p.name, parser, wb, dyn_skip_reason);
    } else {
        timing::run_ext_varied_row("h3", &p.name, parser, items.len(), wb, |i| decode_one(black_box(items[i]), p.expected_count));
    }
}

pub fn run_h3_encode<H, P, E>(p: &timing::ExtPayload, parser: &str, parse_hdr: P, mut encode_batch: E)
where
    P: Fn(&[u8], &[u8]) -> H,
    E: FnMut(&[H]) -> usize,
{
    let hs: Vec<H> = timing::parse_kv_headers(&p.raw).into_iter().map(|(k, v)| parse_hdr(k, v)).collect();
    timing::run_ext_row("h3", &p.name, parser, p.wire_bytes, || encode_batch(black_box(hs.as_slice())));
}

pub fn run_h3_varied_encode<H, P, E>(p: &timing::ExtPayload, parser: &str, dyn_skip_reason: &str, parse_hdr: P, mut encode_batch: E)
where
    P: Fn(&[u8], &[u8]) -> H,
    E: FnMut(&[H]) -> usize,
{
    let items = timing::unpack_varied_payloads(&p.raw);
    let wb = items.first().map_or(p.wire_bytes, |b| b.len());
    if p.init.is_some() {
        timing::print_tsv_skipped("h3", &p.name, parser, wb, dyn_skip_reason);
    } else {
        let batches: Vec<Vec<H>> = items.iter().map(|b| timing::parse_kv_headers(b).into_iter().map(|(k, v)| parse_hdr(k, v)).collect()).collect();
        timing::run_ext_varied_row("h3", &p.name, parser, batches.len(), wb, |i| encode_batch(black_box(batches[i].as_slice())));
    }
}

pub fn skip_h3_unsupported(p: &timing::ExtPayload, parser: &str) {
    match p.kind.as_str() {
        "h3-validate" => timing::print_tsv_skipped("h3", &p.name, parser, p.wire_bytes, "no_standalone_h3_validator"),
        "h3-conn" => timing::print_tsv_skipped("h3", &p.name, parser, p.wire_bytes, "no_standalone_h3_conn"),
        "h3-conn-varied" => {
            let items = timing::unpack_varied_payloads(&p.raw);
            let wb = items.first().map_or(p.wire_bytes, |b| b.len());
            timing::print_tsv_skipped("h3", &p.name, parser, wb, "no_standalone_h3_conn");
        }
        _ => {}
    }
}
