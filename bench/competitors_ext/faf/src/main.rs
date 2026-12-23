mod timing;

fn main() {
    runner::run(&timing::init_ext_bench("faf-bench"));
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse4.2"))]
#[path = "."]
mod runner {
    use crate::timing::{self, ExtPayload};
    use std::hint::black_box;
    mod faf_parser;

    #[inline]
    fn parse_once(buf: &[u8], len: usize) -> (isize, usize, usize) {
        let (mut m, mut ml, mut p, mut pl) = (std::ptr::null(), 0, std::ptr::null(), 0);
        (unsafe { faf_parser::parse_request_path_pipelined_simd(buf.as_ptr() as *const i8, len, &mut m, &mut ml, &mut p, &mut pl) }, ml, pl)
    }

    pub fn run(payloads: &[ExtPayload]) {
        let padded: Vec<_> = payloads
            .iter()
            .filter(|p| p.kind == "head")
            .map(|p| {
                let mut b = p.raw.clone();
                b.resize(p.wire_bytes + 64, 0);
                (p, b)
            })
            .collect();
        for (p, b) in &padded {
            let (c, ml, pl) = parse_once(b, p.wire_bytes);
            if c != p.wire_bytes as isize || ml != 3 || pl == 0 {
                eprintln!("PARITY FAIL [faf] on {}: consumed={c} (expected {}), method_len={ml}, path_len={pl}", p.name, p.wire_bytes);
                std::process::exit(1);
            }
        }
        for (p, b) in &padded {
            timing::run_ext_row("head", &p.name, "faf", p.wire_bytes, || parse_once(black_box(b), p.wire_bytes).0 as usize);
        }
    }
}

#[cfg(not(all(target_arch = "x86_64", target_feature = "sse4.2")))]
mod runner {
    use crate::timing::{self, ExtPayload};
    pub fn run(payloads: &[ExtPayload]) {
        payloads.iter().filter(|p| p.kind == "head").for_each(|p| timing::print_tsv_skipped("head", &p.name, "faf", p.wire_bytes, "requires_x86_64_sse42"));
    }
}
