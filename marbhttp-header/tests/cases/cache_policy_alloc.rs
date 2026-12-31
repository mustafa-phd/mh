//! Allocation-count regression tests for `marbhttp_header::cache::CachePolicy`.

#[cfg(feature = "alloc")]
mod alloc_checks {
    use core::alloc::{GlobalAlloc, Layout};
    use core::cell::Cell;
    use marbhttp_header::cache::{CacheOptions, CachePolicy, CacheRequest, CacheResponse};
    use std::alloc::System;

    struct CountingAlloc;

    std::thread_local! {
        static THREAD_ALLOC_CALLS: Cell<usize> = const { Cell::new(0) };
    }

    #[inline(always)]
    fn record_alloc() {
        let _ = THREAD_ALLOC_CALLS.try_with(|c| c.set(c.get().wrapping_add(1)));
    }

    // SAFETY: `CountingAlloc` delegates every allocation operation directly to `std::alloc::System`.
    unsafe impl GlobalAlloc for CountingAlloc {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            record_alloc();
            // SAFETY: caller upholds `GlobalAlloc::alloc` invariants; delegating to `System`.
            unsafe { System.alloc(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: caller upholds `GlobalAlloc::dealloc` invariants; delegating to `System`.
            unsafe { System.dealloc(ptr, layout) }
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            record_alloc();
            // SAFETY: caller upholds `GlobalAlloc::realloc` invariants; delegating to `System`.
            unsafe { System.realloc(ptr, layout, new_size) }
        }
    }

    #[global_allocator]
    static GLOBAL: CountingAlloc = CountingAlloc;

    fn count_allocs<R>(f: impl FnOnce() -> R) -> (R, usize) {
        let before = THREAD_ALLOC_CALLS.with(Cell::get);
        let res = f();
        let after = THREAD_ALLOC_CALLS.with(Cell::get);
        (res, after.wrapping_sub(before))
    }

    const T0: u64 = 1_445_412_480;
    const DATE_T0: &[u8] = b"Wed, 21 Oct 2015 07:28:00 GMT";
    const DATE_T1: &[u8] = b"Wed, 21 Oct 2015 07:38:00 GMT";

    #[test]
    fn cache_policy_allocation_budgets() {
        let req = CacheRequest::new(b"GET", b"/api/v1/items?page=1", &[(b"Host", b"api.example.com"), (b"Accept-Encoding", b"gzip, br"), (b"Accept-Language", b"en-US")]);

        // 1. Non-storable responses (no-store, POST, private in shared cache, oversized) -> 0 allocations!
        let resp_no_store = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Cache-Control", b"no-store"), (b"ETag", b"\"v1\""), (b"Vary", b"Accept-Encoding")]);
        let (p_ns, allocs_ns) = count_allocs(|| CachePolicy::new(&req, &resp_no_store, T0));
        assert!(!p_ns.is_storable());
        assert_eq!(allocs_ns, 0, "non-storable no-store response must not allocate");

        let post_req = CacheRequest::new(b"POST", b"/api/v1/items", &[(b"Host", b"api.example.com")]);
        let resp_ok = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Cache-Control", b"public, max-age=300"), (b"ETag", b"\"v1\"")]);
        let (p_post, allocs_post) = count_allocs(|| CachePolicy::new(&post_req, &resp_ok, T0));
        assert!(!p_post.is_storable());
        assert_eq!(allocs_post, 0, "non-storable POST response must not allocate");

        let tiny_opts = CacheOptions::shared().with_max_stored_bytes(4);
        let (p_tiny, allocs_tiny) = count_allocs(|| CachePolicy::with_options(&req, &resp_ok, tiny_opts, T0, T0));
        assert!(!p_tiny.is_storable());
        assert_eq!(allocs_tiny, 0, "oversized response failing max_stored_bytes must not allocate");

        // 2. Storable response with NO Vary -> exactly 1 heap allocation (single pre-sized arena buf, 0 for vary)
        let (p_no_vary, allocs_no_vary) = count_allocs(|| CachePolicy::new(&req, &resp_ok, T0));
        assert!(p_no_vary.is_storable());
        assert_eq!(allocs_no_vary, 1, "storable policy without Vary should do exactly 1 exact allocation");

        // 3. Storable response with multi-field Vary -> exactly 1 heap allocation (packed Vary metadata + arena buf)
        let resp_vary = CacheResponse::new(200, &[(b"Date", DATE_T0), (b"Cache-Control", b"public, max-age=300"), (b"ETag", b"\"v1\""), (b"Vary", b"Accept-Encoding, Accept-Language")]);
        let (p_vary, allocs_vary) = count_allocs(|| CachePolicy::new(&req, &resp_vary, T0));
        assert!(p_vary.is_storable());
        assert_eq!(allocs_vary, 1, "storable policy with Vary should do exactly 1 exact allocation (packed buf)");

        // 4. Cache hit matching & freshness checks -> 0 heap allocations
        let (hit, allocs_hit) = count_allocs(|| p_vary.satisfies_without_revalidation(&req, T0 + 60));
        assert!(hit);
        assert_eq!(allocs_hit, 0, "satisfies_without_revalidation must not allocate");

        let (matched, allocs_match) = count_allocs(|| p_vary.matches_request(&req));
        assert!(matched);
        assert_eq!(allocs_match, 0, "matches_request must not allocate");

        // 5. 304 revalidation with no-store -> 0 heap allocations
        let resp_304_ns = CacheResponse::new(304, &[(b"Date", DATE_T1), (b"Cache-Control", b"no-store")]);
        let (res_304_ns, allocs_304_ns) = count_allocs(|| p_vary.revalidated_policy(&req, &resp_304_ns, T0 + 600));
        assert!(!res_304_ns.modified);
        assert!(!res_304_ns.policy.is_storable());
        assert_eq!(allocs_304_ns, 0, "non-storable 304 revalidation must not allocate");

        // 6. 304 revalidation with unchanged ETag and no Vary -> 1 allocation for no-vary policy, 2 for vary policy
        let resp_304_ok = CacheResponse::new(304, &[(b"Date", DATE_T1), (b"Cache-Control", b"public, max-age=600")]);
        let (res_304_nv, allocs_304_nv) = count_allocs(|| p_no_vary.revalidated_policy(&req, &resp_304_ok, T0 + 600));
        assert!(!res_304_nv.modified);
        assert!(res_304_nv.policy.is_storable());
        assert_eq!(allocs_304_nv, 1, "304 refresh without Vary should clone buf in 1 allocation");

        let (res_304_v, allocs_304_v) = count_allocs(|| p_vary.revalidated_policy(&req, &resp_304_ok, T0 + 600));
        assert!(!res_304_v.modified);
        assert!(res_304_v.policy.is_storable());
        assert_eq!(allocs_304_v, 1, "304 refresh with unchanged Vary should clone packed buf in 1 allocation");

        // 7. 304 revalidation on a non-storable policy -> 0 heap allocations and stays non-storable
        let (res_304_from_ns, allocs_304_from_ns) = count_allocs(|| p_ns.revalidated_policy(&req, &resp_304_ok, T0 + 600));
        assert!(!res_304_from_ns.modified);
        assert!(!res_304_from_ns.policy.is_storable());
        assert_eq!(allocs_304_from_ns, 0, "304 revalidation on non-storable policy must not allocate");
    }
}
