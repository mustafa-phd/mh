#[cfg(all(unix, not(miri)))]
mod guard_page {
    use core::ffi::c_void;
    use core::mem::MaybeUninit;
    use marbhttp_header::{
        lazy,
        range::{parse_byte_ranges_into, ByteRangeSpec},
        span::{
            self, parse_headers as span_parse_headers, parse_request, parse_request_secure, parse_request_secure_default, parse_requests_batch, parse_requests_batch_uninit, parse_requests_secure_batch,
            parse_requests_secure_batch_uninit, parse_response, parse_response_secure, parse_response_secure_default, parse_responses_batch, parse_responses_batch_uninit, parse_responses_secure_batch,
            parse_responses_secure_batch_uninit, Header as SpanHeader, RequestN, ResponseN, SecureConfig, SecureOutcome, SecureResponseOutcome,
        },
        uri::parse_target_bytes,
        Header, Request, Response, EMPTY_HEADER,
    };

    const PROT_NONE: i32 = 0x0;
    const PROT_READ: i32 = 0x1;
    const PROT_WRITE: i32 = 0x2;
    const MAP_PRIVATE: i32 = 0x02;
    #[cfg(target_os = "linux")]
    const MAP_ANON: i32 = 0x20;
    #[cfg(not(target_os = "linux"))]
    const MAP_ANON: i32 = 0x1000;
    #[cfg(target_os = "linux")]
    const SC_PAGESIZE: i32 = 30;
    #[cfg(not(target_os = "linux"))]
    const SC_PAGESIZE: i32 = 29;

    unsafe extern "C" {
        fn sysconf(name: i32) -> isize;
        fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, offset: isize) -> *mut c_void;
        fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
        fn munmap(addr: *mut c_void, len: usize) -> i32;
    }

    /// Two contiguous OS pages: page 0 is readable/writable, page 1 is `PROT_NONE` (guard page).
    /// Any out-of-bounds read past the end of page 0 triggers an immediate `SIGSEGV`.
    struct GuardPageBuf {
        base: *mut u8,
        page_size: usize,
    }

    impl GuardPageBuf {
        fn new() -> Self {
            // SAFETY: `sysconf(SC_PAGESIZE)` is a standard POSIX query with no pointer arguments.
            let ps = unsafe { sysconf(SC_PAGESIZE) };
            let page_size = if ps > 0 { ps as usize } else { 4096 };
            let total = page_size * 2;
            // SAFETY: Anonymous private mapping of 2 pages; checked for `MAP_FAILED` immediately.
            let ptr = unsafe { mmap(core::ptr::null_mut(), total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0) };
            assert_ne!(ptr, core::ptr::without_provenance_mut::<c_void>(usize::MAX), "mmap failed");
            // SAFETY: `ptr` points to 2 mapped pages; protecting the second page with `PROT_NONE` creates a hard guard page.
            let rc = unsafe { mprotect(ptr.cast::<u8>().add(page_size).cast::<c_void>(), page_size, PROT_NONE) };
            assert_eq!(rc, 0, "mprotect(PROT_NONE) failed");
            Self { base: ptr.cast::<u8>(), page_size }
        }

        /// Places `input` ending `trail` bytes before the `PROT_NONE` guard page (`trail = 0` means
        /// the very next byte after `input` is unmapped).
        fn place_before_guard(&mut self, input: &[u8], trail: usize) -> &[u8] {
            assert!(input.len() + trail <= self.page_size, "input exceeds page size");
            let start = self.page_size - input.len() - trail;
            // SAFETY: `start + input.len() + trail == self.page_size`, strictly within page 0 (RW).
            unsafe {
                let dst = self.base.add(start);
                core::ptr::copy_nonoverlapping(input.as_ptr(), dst, input.len());
                if trail > 0 {
                    core::ptr::write_bytes(dst.add(input.len()), 0xFF, trail);
                }
                core::slice::from_raw_parts(dst, input.len())
            }
        }
    }

    impl Drop for GuardPageBuf {
        fn drop(&mut self) {
            // SAFETY: `self.base` was returned by `mmap` with length `self.page_size * 2`.
            unsafe {
                let _ = munmap(self.base.cast::<c_void>(), self.page_size * 2);
            }
        }
    }

    #[test]
    fn guard_page_zero_overread_requests_and_lazy_all_tiers() {
        let mut gp = GuardPageBuf::new();
        let cfg = SecureConfig::default();
        let payloads: &[&[u8]] = &[
            b"",
            b"G",
            b"GET / HTTP/1.1\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
            b"GET /items?q=1 HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n",
            b"POST /api/v1/upload HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: 42\r\n\r\n",
            concat!(
                "GET /deep/path/segment?alpha=1&beta=2 HTTP/1.1\r\n",
                "Host: edge.example.org\r\n",
                "X-Exact-16-Bytes: value-at-16\r\n",
                "X-Long-Header-Value: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n",
                "X-Trailing-Check:   trimmed-value  \r\n",
                "User-Agent: marbhttp-test/1.0\r\n\r\n",
            )
            .as_bytes(),
            b"GET / HTTP/1.1\r\nBad Name: oops\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: example.com\r\n",
        ];

        crate::tiers::for_each_tier(|_cap| {
            for &msg in payloads {
                for trail in 0..64 {
                    let sl = gp.place_before_guard(msg, trail);
                    let mut sreq = RequestN::<32>::default();
                    let _ = parse_request(sl, &mut sreq);
                    let _ = parse_request_secure_default(sl, &mut sreq);
                    let _ = parse_request_secure(sl, &mut sreq, &cfg);

                    let mut hdrs = [EMPTY_HEADER; 32];
                    let mut creq = Request::new(&mut hdrs);
                    let _ = creq.parse(sl);

                    let mut uhdrs: [MaybeUninit<Header<'_>>; 32] = [const { MaybeUninit::uninit() }; 32];
                    let mut creq_u = Request::new(&mut []);
                    let _ = creq_u.parse_with_uninit_headers(sl, &mut uhdrs);

                    if let Ok((head, _)) = lazy::parse_head(sl) {
                        let _ = lazy::get_header(sl, &head, b"Host");
                        let _ = lazy::get_header_checked(sl, &head, b"User-Agent");
                    }
                }
            }
            // Also test every truncated prefix right against the guard page (trail = 0).
            let full = payloads[5];
            for len in 0..=full.len() {
                let sl = gp.place_before_guard(&full[..len], 0);
                let mut sreq = RequestN::<16>::default();
                let _ = parse_request(sl, &mut sreq);
                let _ = parse_request_secure_default(sl, &mut sreq);
                let _ = lazy::parse_head(sl);
                let mut hdrs = [EMPTY_HEADER; 16];
                let mut creq = Request::new(&mut hdrs);
                let _ = creq.parse(sl);
            }
        });
    }

    #[test]
    fn guard_page_zero_overread_responses_headers_uri_range_and_batches_all_tiers() {
        let mut gp = GuardPageBuf::new();
        let cfg = SecureConfig::default();

        let resps: &[&[u8]] = &[
            b"",
            b"HTTP/1.1 200 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            concat!(
                "HTTP/1.1 200 OK\r\n",
                "Content-Type: text/html; charset=utf-8\r\n",
                "Set-Cookie: session=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n",
                "Cache-Control: public, max-age=3600\r\n\r\n",
            )
            .as_bytes(),
            b"HTTP/1.1 200 OK\r\nBad\x00Hdr: 1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n",
        ];
        let hdr_blocks: &[&[u8]] = &[b"\r\n", b"Host: a.b\r\n\r\n", b"Host: example.com\r\nX-Very-Long-Header-Name-Over-32-Bytes: 0123456789abcdef0123456789abcdef\r\n\r\n", b"Bad\x00Name: val\r\n\r\n"];
        let uris: &[&[u8]] = &[
            b"/",
            b"/api/v1/items?a=1&b=2",
            b"/api/v1/items/hello%20world/0123456789abcdef0123456789abcdef?k=v",
            b"http://example.com:8080/path?q=1",
            b"https://[2001:0db8:85a3:0000:0000:8a2e:0370:7334]:8443/v1/test?k=1",
            b"http://sub1.sub2.sub3.example-long-domain-name-0123456789abcdef.example.com/x",
            b"http://example.com/bad%2Gpct",
        ];
        let ranges: &[&[u8]] = &[b"bytes=0-0", b"bytes=0-499, 500-999, 1000-1499", b"bytes=0-1,2-3,4-5,6-7,8-9,10-11,12-13,14-15,16-, -50", b"bytes=10-5"];
        let req_pipe = b"GET /a HTTP/1.1\r\nHost: a.com\r\n\r\nGET /b HTTP/1.1\r\nHost: b.com\r\nAccept: */*\r\n\r\n";
        let resp_pipe = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nHTTP/1.1 204 No Content\r\nServer: mh\r\n\r\n";

        crate::tiers::for_each_tier(|_cap| {
            for &msg in resps {
                for trail in 0..64 {
                    let sl = gp.place_before_guard(msg, trail);
                    let mut sresp = ResponseN::<32>::default();
                    let _ = parse_response(sl, &mut sresp);
                    let _ = parse_response_secure_default(sl, &mut sresp);
                    let _ = parse_response_secure(sl, &mut sresp, &cfg);

                    let mut hdrs = [EMPTY_HEADER; 32];
                    let mut cresp = Response::new(&mut hdrs);
                    let _ = cresp.parse(sl);

                    let mut uhdrs: [MaybeUninit<Header<'_>>; 32] = [const { MaybeUninit::uninit() }; 32];
                    let mut cresp_u = Response::new(&mut []);
                    let _ = cresp_u.parse_with_uninit_headers(sl, &mut uhdrs);
                }
            }
            for &blk in hdr_blocks {
                for trail in 0..64 {
                    let sl = gp.place_before_guard(blk, trail);
                    let mut ch = [EMPTY_HEADER; 16];
                    let _ = marbhttp_header::parse_headers(sl, &mut ch);
                    let mut sh = [SpanHeader::default(); 16];
                    let _ = span_parse_headers(sl, &mut sh);
                }
            }
            for &u in uris {
                for trail in 0..64 {
                    let sl = gp.place_before_guard(u, trail);
                    let _ = parse_target_bytes(sl);
                }
            }
            for &r in ranges {
                for trail in 0..64 {
                    let sl = gp.place_before_guard(r, trail);
                    let mut out = [ByteRangeSpec::From(0); 16];
                    let _ = parse_byte_ranges_into(sl, &mut out);
                }
            }
            for trail in 0..64 {
                let rsl = gp.place_before_guard(req_pipe, trail);
                let mut r_init: [RequestN<8>; 4] = core::array::from_fn(|_| RequestN::default());
                let _ = parse_requests_batch(rsl, &mut r_init);
                let mut r_uninit = [const { MaybeUninit::<RequestN<8>>::uninit() }; 4];
                let _ = parse_requests_batch_uninit(rsl, &mut r_uninit);
                let mut r_out: [Option<SecureOutcome>; 4] = [None; 4];
                let _ = parse_requests_secure_batch(rsl, &mut r_init, &mut r_out, &cfg);
                let mut r_uout: [Option<SecureOutcome>; 4] = [None; 4];
                let _ = parse_requests_secure_batch_uninit(rsl, &mut r_uninit, &mut r_uout, &cfg);
                let mut l_out = [lazy::LazyHead::default(); 4];
                let _ = lazy::parse_heads_batch(rsl, &mut l_out);

                let psl = gp.place_before_guard(resp_pipe, trail);
                let mut p_init: [ResponseN<8>; 4] = core::array::from_fn(|_| ResponseN::default());
                let _ = parse_responses_batch(psl, &mut p_init);
                let mut p_uninit = [const { MaybeUninit::<ResponseN<8>>::uninit() }; 4];
                let _ = parse_responses_batch_uninit(psl, &mut p_uninit);
                let mut p_out: [Option<SecureResponseOutcome>; 4] = [None; 4];
                let _ = parse_responses_secure_batch(psl, &mut p_init, &mut p_out, &cfg);
                let mut p_uout: [Option<SecureResponseOutcome>; 4] = [None; 4];
                let _ = parse_responses_secure_batch_uninit(psl, &mut p_uninit, &mut p_uout, &cfg);
            }
            // Verify span::parse_headers on every prefix right at trail = 0 as well.
            let full_hdr = hdr_blocks[2];
            for len in 0..=full_hdr.len() {
                let sl = gp.place_before_guard(&full_hdr[..len], 0);
                let mut sh = [SpanHeader::default(); 8];
                let _ = span::parse_headers(sl, &mut sh);
            }
        });
    }
}
