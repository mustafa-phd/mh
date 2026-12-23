#![no_main]
use libfuzzer_sys::fuzz_target;
macro_rules! def { ($($i:item)*) => { $($i)* }; }
def! {
    use marbhttp_header::{lazy, span::{self, Request}};
    fn run(data: &[u8]) {
        if let Ok((head, n)) = lazy::parse_head(data) {
            let he = head.headers_end as usize;
            assert!(head.headers_start <= head.headers_end && (n == he + 2 || n == he + 1));
            let mut out = Request::default();
            if let Ok(m) = span::parse_request(data, &mut out) {
                assert_eq!(n, m);
                let mut seen: Vec<Vec<u8>> = Vec::new();
                for h in out.headers_slice() {
                    let name = h.name.as_slice(data);
                    let lower: Vec<u8> = name.iter().map(u8::to_ascii_lowercase).collect();
                    if !seen.contains(&lower) { seen.push(lower); assert_eq!(lazy::get_header(data, &head, name).expect("lazy lookup lost a parsed header"), h.value); }
                }
            }
        }
    }
}
fuzz_target!(|data: &[u8]| run(data));
